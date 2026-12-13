//! SQLite-backed state transitions. The write transaction includes the trie, blocks and receipts.
use std::{
    cell::{OnceCell, RefCell},
    collections::{HashMap, VecDeque},
    path::Path,
    rc::Rc,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    amm::{Asset, Pool, pool_key},
    auth::{PublicKey, SigningKey},
    chain::*,
    circuit::{self, Environment, Program, STATE_CELLS},
    merkle::{self, Changes, Path as MerklePath, Trie},
    proof::{self, Call, PreparedCircuit, Transfer},
    staking::{self, Bond, Exit, StakeRules},
    storage,
    types::{Amount, GWEI, Id, NATIVE, UNIT, address, hash, public},
};

const SCHEMA:&str="
CREATE TABLE IF NOT EXISTS metadata (name TEXT PRIMARY KEY, bytes BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS blocks (height INTEGER PRIMARY KEY, bytes BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS receipts (id BLOB PRIMARY KEY, bytes BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS votes (
    height INTEGER NOT NULL, round INTEGER NOT NULL, phase INTEGER NOT NULL, hash BLOB NOT NULL,
    PRIMARY KEY(height,round,phase)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS proposals (
    height INTEGER NOT NULL, round INTEGER NOT NULL, bytes BLOB NOT NULL, PRIMARY KEY(height,round)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS locks (height INTEGER PRIMARY KEY, bytes BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS pending (seq INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE, bytes BLOB NOT NULL);";

const JSON_DB: i64 = 4;
const DB_VERSION: i64 = 5;
const CERTIFICATES: &str = "CREATE TABLE IF NOT EXISTS certificates (
    height INTEGER PRIMARY KEY, bytes BLOB NOT NULL, receipt_ids BLOB
)";

fn packed(db: &Connection) -> Result<bool> {
    Ok(db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))? == DB_VERSION)
}

const KEY_CACHE: usize = 64;
const PENDING_LIMIT: i64 = 2048;
const PENDING_BYTES: i64 = 32 * 1024 * 1024;

/// The caller supplies wallet indices, never wallet names or secret key paths.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicCall {
    #[serde(default)]
    pub signer: usize,
    #[serde(default)]
    pub slot: u64,
    pub public: Vec<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapOrder {
    #[serde(default)]
    pub signer: usize,
    pub input: Asset,
    pub min_out: Amount,
}

const BOOTSTRAP: &[(&str, &str)] = &[
    (
        "field_add",
        "LOAD r0 pub0\nLOAD r1 pub1\nADD r0 r0 r1\nWRITE r0\nHALT\n",
    ),
    (
        "private_range",
        "LOAD r0 priv0\nRANGE_CHECK r0 16\nWRITE 1\nHALT\n",
    ),
];

fn setup(db: &Connection) -> Result<()> {
    db.busy_timeout(Duration::from_secs(5))?;
    db.pragma_update(None, "synchronous", "FULL")?;
    Ok(())
}
#[derive(Clone, Copy)]
struct Roots {
    state: Id,
    registry: Id,
}
impl From<&Header> for Roots {
    fn from(h: &Header) -> Self {
        Self {
            state: h.state_root,
            registry: h.registry_root,
        }
    }
}
impl Roots {
    fn empty() -> Self {
        Self {
            state: crate::state_proof::EMPTY,
            registry: crate::state_proof::EMPTY,
        }
    }
}
fn get_value<T: DeserializeOwned>(tree: &Trie<'_>, root: Id, key: Id) -> Result<Option<T>> {
    tree.lookup(root, key)?
        .map(|b| Ok(serde_json::from_slice(&b)?))
        .transpose()
}
fn set_value<T: Serialize>(tree: &Trie<'_>, root: &mut Id, key: Id, value: &T) -> Result<()> {
    tree.insert(root, key, &serde_json::to_vec(value)?)
}

pub use crate::state_proof::{balance_key, signer_key, token_key};

pub fn account_key(a: Id) -> Id {
    hash("Shera v1 account key", &[&a.0])
}
fn registered_key(tree: &Trie<'_>, root: Id, id: Id) -> Result<Option<PublicKey>> {
    get_value(tree, root, signer_key(id))
}
pub fn slot_key(template: Id, owner: Id, slot: u64) -> Id {
    hash(
        "Shera v1 circuit state key",
        &[&template.0, &owner.0, &slot.to_le_bytes()],
    )
}
fn balance(tree: &Trie<'_>, root: Id, a: Id, symbol: &str) -> Result<u128> {
    Ok(get_value::<Amount>(tree, root, balance_key(a, symbol))?
        .unwrap_or_default()
        .0)
}
fn set_balance(tree: &Trie<'_>, root: &mut Id, a: Id, symbol: &str, n: u128) -> Result<()> {
    set_value(tree, root, balance_key(a, symbol), &Amount(n))
}
fn add_balance(tree: &Trie<'_>, root: &mut Id, a: Id, symbol: &str, n: u128) -> Result<()> {
    let value = balance(tree, *root, a, symbol)?
        .checked_add(n)
        .context("balance overflow")?;
    set_balance(tree, root, a, symbol, value)
}
fn sub_balance(tree: &Trie<'_>, root: &mut Id, a: Id, symbol: &str, n: u128) -> Result<()> {
    let value = balance(tree, *root, a, symbol)?
        .checked_sub(n)
        .context("insufficient balance")?;
    set_balance(tree, root, a, symbol, value)
}
fn account(tree: &Trie<'_>, root: Id, a: Id) -> Result<Account> {
    Ok(get_value(tree, root, account_key(a))?.unwrap_or_default())
}
fn token(tree: &Trie<'_>, root: Id, symbol: &str) -> Result<Token> {
    get_value(tree, root, token_key(symbol))?.with_context(|| format!("unknown token {symbol}"))
}
fn pool(tree: &Trie<'_>, root: Id, id: Id) -> Result<Pool> {
    get_value(tree, root, pool_key(id))?.context("unknown pool")
}
fn write_token(tree: &Trie<'_>, root: &mut Id, t: &Token) -> Result<()> {
    set_value(tree, root, token_key(&t.symbol), t)?;
    tree.record("token", t.symbol.clone(), t)
}
fn template(tree: &Trie<'_>, root: Id, id: Id) -> Result<Template> {
    get_value(tree, root, id)?.with_context(|| format!("unknown template {id}"))
}
fn slot(tree: &Trie<'_>, root: Id, t: &Template, caller: Id, slot: u64) -> Result<u64> {
    Ok(get_value(tree, root, slot_key(t.id, t.owner(caller), slot))?.unwrap_or_default())
}
fn slot_span(base: u64, count: u8) -> Result<std::ops::RangeInclusive<u64>> {
    ensure!(
        (1..=STATE_CELLS as u8).contains(&count),
        "invalid template state cell count"
    );
    let last = base
        .checked_add(u64::from(count) - 1)
        .context("template slot span overflows")?;
    Ok(base..=last)
}
fn read_cells(
    tree: &Trie<'_>,
    root: Id,
    t: &Template,
    caller: Id,
    base: u64,
) -> Result<[u64; STATE_CELLS]> {
    let mut cells = [0; STATE_CELLS];
    for (dst, slot_id) in cells.iter_mut().zip(slot_span(base, t.cells)?) {
        *dst = slot(tree, root, t, caller, slot_id)?;
    }
    Ok(cells)
}
fn resolve_program(tree: &Trie<'_>, root: Id, source: &str) -> Result<Program> {
    // A registered callee only points to templates that already existed on deployment.
    // Bound both recursion and total expansion when rebuilding reusable prover data.
    fn resolve(
        tree: &Trie<'_>,
        root: Id,
        src: &str,
        depth: usize,
        budget: &std::cell::Cell<usize>,
    ) -> Result<Program> {
        ensure!(depth <= 16, "template call depth exceeds 16");
        let left = budget
            .get()
            .checked_sub(src.len())
            .context("expanded template source exceeds compiler budget")?;
        budget.set(left);
        circuit::compile(src, &|id| {
            let callee = template(tree, root, id)?;
            resolve(tree, root, &callee.source, depth + 1, budget)
        })
    }
    resolve(
        tree,
        root,
        source,
        0,
        &std::cell::Cell::new(circuit::MAX_SOURCE * 16),
    )
}
fn save_template(tree: &Trie<'_>, root: &mut Id, t: &Template) -> Result<()> {
    set_value(tree, root, t.id, t)?;
    tree.record("template", t.id.to_string(), t)
}
pub fn bond_key(validator: Id) -> Id {
    hash("Shera v2 validator bond", &[&validator.0])
}
fn bond(tree: &Trie<'_>, root: Id, validator: Id) -> Result<Option<Bond>> {
    get_value(tree, root, bond_key(validator))
}
fn save_bond(tree: &Trie<'_>, root: &mut Id, key: Id, record: &Bond) -> Result<()> {
    set_value(tree, root, bond_key(key), record)?;
    if record.amount.0 == 0 {
        tree.remove("bond", key.to_string());
    } else {
        tree.record("bond", key.to_string(), record)?;
    }
    Ok(())
}
fn settle_epoch(
    tree: &Trie<'_>,
    state: &mut Id,
    rules: Option<&StakeRules>,
    height: u64,
    time: u64,
    current: &ValidatorSet,
) -> Result<Option<ValidatorSet>> {
    let Some(rules) = rules.filter(|r| r.epoch_ends_at(height)) else {
        return Ok(None);
    };
    let target = height.checked_add(1).context("stake height exhausted")?;
    let mut entries: Vec<Bond> = tree.list("bond")?;
    for entry in &mut entries {
        if let Some(exit) = &mut entry.exit
            && exit.inactive_from == target
            && exit.withdraw_after.is_none()
        {
            exit.withdraw_after = Some(
                time.checked_add(rules.withdrawal_delay_ms)
                    .context("withdrawal timestamp overflows")?,
            );
            save_bond(tree, state, entry.validator_key.id(), entry)?;
        }
    }
    let mut candidates = entries
        .iter()
        .filter(|b| b.active_at(target))
        .map(Bond::validator)
        .collect::<Result<Vec<_>>>()?;
    ensure!(!candidates.is_empty(), "no bonded validators would remain");
    candidates.sort_by(|a, b| b.power.cmp(&a.power).then(a.key.cmp(&b.key)));
    candidates.truncate(MAX_VALIDATORS);
    candidates.sort_by_key(|v| v.key);
    let candidate = ValidatorSet {
        members: candidates,
    };
    candidate.validate()?;
    Ok((candidate != *current).then_some(candidate))
}
fn synthesis(
    source: String,
    scope: Scope,
    name: String,
    version: u32,
    creator: Option<Id>,
    height: u64,
    program: &Program,
) -> Result<Template> {
    Ok(Template {
        id: Template::address(scope, &source),
        source,
        scope,
        name,
        version,
        creator,
        height,
        key: proof::verification_key(program)?,
        steps: program.len() as u16,
        public: program.public as u8,
        private: program.private as u8,
        cells: program.cells as u8,
    })
}
fn metadata<T: DeserializeOwned>(db: &Connection, name: &str) -> Result<T> {
    let bytes: Vec<u8> =
        db.query_row("SELECT bytes FROM metadata WHERE name=?", [name], |row| {
            row.get(0)
        })?;
    Ok(serde_json::from_slice(&bytes)?)
}
fn set_metadata<T: Serialize>(db: &Connection, name: &str, data: &T) -> Result<()> {
    db.execute("INSERT INTO metadata(name,bytes) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET bytes=excluded.bytes",
        params![name,serde_json::to_vec(data)?])?;
    Ok(())
}

fn body_window(db: &Connection) -> Result<Option<u64>> {
    let bytes: Option<Vec<u8>> = db
        .query_row(
            "SELECT bytes FROM metadata WHERE name='body_window'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    bytes.map(|b| Ok(serde_json::from_slice(&b)?)).transpose()
}

fn stored_header(db: &Connection, height: u64) -> Result<Option<Header>> {
    #[derive(Deserialize)]
    struct Projection {
        header: Header,
    }
    let sql = if height != 0 && (packed(db)? || body_window(db)?.is_some()) {
        "SELECT bytes FROM certificates WHERE height=?"
    } else {
        "SELECT bytes FROM blocks WHERE height=?"
    };
    let row: Option<Projection> = load_row(db, sql, i64::try_from(height)?)?;
    Ok(row.map(|r| r.header))
}

pub struct Ledger {
    db: Connection,
    genesis: Genesis,
    id: Id,
    prepared: RefCell<VecDeque<(Id, Arc<PreparedCircuit>)>>,
    transitions: Arc<TransitionCache>,
}

// One validated block per node, shared by its independent SQLite connections.
#[derive(Default)]
struct TransitionCache(Mutex<Option<Arc<Transition>>>);

struct Transition {
    height: u64,
    header: Id,
    changes: Changes,
    receipts: Vec<Receipt>,
}

impl TransitionCache {
    // Call after checking the full body and current parent against the header.
    fn check(
        &self,
        db: &Connection,
        genesis: &Genesis,
        parent: &Header,
        current: &ValidatorSet,
        block: &Block,
    ) -> Result<Arc<Transition>> {
        let header = block.header.id()?;
        if let Ok(cache) = self.0.lock()
            && let Some(prior) = cache.as_ref().filter(|t| t.header == header)
        {
            return Ok(prior.clone());
        }
        let transition = Arc::new(validate_transition(
            db, genesis, parent, current, block, header,
        )?);
        self.remember(transition.clone());
        Ok(transition)
    }
    fn remember(&self, transition: Arc<Transition>) {
        if let Ok(mut cache) = self.0.lock()
            && cache.as_ref().is_none_or(|t| t.height <= transition.height)
        {
            *cache = Some(transition);
        }
    }
    fn finalized(&self, height: u64) {
        if let Ok(mut cache) = self.0.lock()
            && cache.as_ref().is_some_and(|t| t.height <= height)
        {
            *cache = None;
        }
    }
}
impl Ledger {
    pub fn initialize(path: &Path, genesis: Genesis) -> Result<Self> {
        genesis.validate()?;
        let id = genesis.id()?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let mut db =
            Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        setup(&db)?;
        let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
        ensure!(
            matches!(version, 0 | JSON_DB | DB_VERSION),
            "incompatible database version. Protocol 2 uses a fresh ML-DSA chain"
        );
        db.pragma_update(None, "journal_mode", "WAL")?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(merkle::SCHEMA)?;
        tx.execute_batch(SCHEMA)?;
        let existing: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM metadata WHERE name='genesis')",
            [],
            |r| r.get(0),
        )?;
        if existing {
            let old: Genesis = metadata(&tx, "genesis")?;
            ensure!(
                old == genesis,
                "database already belongs to a different genesis"
            );
        } else {
            let tree = Trie::new(&tx);
            let mut roots = Roots::empty();
            for validator in &genesis.validators {
                set_value(
                    &tree,
                    &mut roots.state,
                    signer_key(validator.key),
                    &validator.public_key,
                )?;
            }
            write_token(&tree, &mut roots.state, &Token::native())?;
            for (a, n) in &genesis.allocations {
                set_balance(&tree, &mut roots.state, *a, NATIVE, n.0)?;
            }
            let committee = genesis.committee();
            let set_id = committee.id()?;
            if genesis.staking.is_some() {
                for v in &committee.members {
                    let owner = address(v.key);
                    let locked = u128::from(v.power) * UNIT;
                    sub_balance(&tree, &mut roots.state, owner, NATIVE, locked)?;
                    let b = Bond {
                        owner,
                        validator_key: v.public_key.clone(),
                        amount: Amount(locked),
                        peer: v.peer,
                        activates: 0,
                        exit: None,
                    };
                    save_bond(&tree, &mut roots.state, v.key, &b)?;
                }
            }
            set_metadata(&tx, "committee", &committee)?;
            for &(name, code) in BOOTSTRAP {
                let program = resolve_program(&tree, roots.registry, code)?;
                let t = synthesis(
                    code.to_owned(),
                    Scope::Account,
                    name.to_owned(),
                    1,
                    None,
                    0,
                    &program,
                )?;
                save_template(&tree, &mut roots.registry, &t)?;
            }
            tree.flush([roots.state, roots.registry])?;
            let header = Header {
                protocol: genesis.protocol,
                genesis: id,
                height: 0,
                round: 0,
                parent: Id::default(),
                time: genesis.timestamp,
                producer: Id::default(),
                validators: set_id,
                next_validators: set_id,
                state_root: roots.state,
                registry_root: roots.registry,
                tx_root: tx_root(&[])?,
                transfer_proof_hash: Id::default(),
                tx_count: 0,
                gas_used: 0,
                base_fee: Amount(GWEI),
            };
            store_block(
                &tx,
                &Block {
                    header,
                    transactions: Vec::new(),
                    transfer_proof: None,
                    proposal: None,
                    certificate: Vec::new(),
                    final_round: None,
                    next_committee: None,
                },
            )?;
            set_metadata(&tx, "genesis", &genesis)?;
        }
        // A schema 4 node can continue using its original JSON database.
        // Only newly created nodes opt in to compact records.
        if version != JSON_DB {
            tx.execute_batch(CERTIFICATES)?;
            tx.pragma_update(None, "user_version", DB_VERSION)?;
        }
        tx.commit()?;
        Ok(Self {
            db,
            genesis,
            id,
            prepared: RefCell::default(),
            transitions: Arc::default(),
        })
    }
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_cache(path, Arc::default())
    }
    pub(crate) fn open_worker(&self, path: &Path) -> Result<Self> {
        Self::open_with_cache(path, self.transitions.clone())
    }
    fn open_with_cache(path: &Path, transitions: Arc<TransitionCache>) -> Result<Self> {
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .with_context(|| format!("opening {} (run shera init first)", path.display()))?;
        setup(&db)?;
        let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
        ensure!(
            matches!(version, JSON_DB | DB_VERSION),
            "database is uninitialized or belongs to another protocol version"
        );
        let genesis: Genesis = metadata(&db, "genesis")?;
        genesis.validate()?;
        let id = genesis.id()?;
        Ok(Self {
            db,
            genesis,
            id,
            prepared: RefCell::default(),
            transitions,
        })
    }
    pub fn genesis(&self) -> &Genesis {
        &self.genesis
    }
    pub fn id(&self) -> Id {
        self.id
    }
    pub fn head(&self) -> Result<Header> {
        metadata(&self.db, "head")
    }
    /// Opt in at genesis. Body retention is local and never changes block validity.
    pub fn retain_blocks(&mut self, count: u64) -> Result<()> {
        ensure!(count > 0, "keep at least one finalized block");
        let db = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let head: Header = metadata(&db, "head")?;
        ensure!(
            head.height == 0,
            "configure body retention before the first block"
        );
        db.execute_batch(CERTIFICATES)?;
        set_metadata(&db, "body_window", &count)?;
        db.commit()?;
        Ok(())
    }
    pub fn light_checkpoint(&self) -> Result<crate::light::LightClient> {
        let snapshot = self.db.unchecked_transaction()?;
        let initial: Block = load_row(&snapshot, "SELECT bytes FROM blocks WHERE height=?", 0)?
            .context("missing genesis block")?;
        let checkpoint = crate::light::LightClient {
            genesis: self.genesis.clone(),
            genesis_hash: initial.header.id()?,
            header: metadata(&snapshot, "head")?,
            committee: metadata(&snapshot, "committee")?,
        };
        checkpoint.check_checkpoint()?;
        Ok(checkpoint)
    }
    pub fn committee(&self) -> Result<ValidatorSet> {
        metadata(&self.db, "committee")
    }
    pub fn bond(&self, id: Id) -> Result<Option<Bond>> {
        bond(&Trie::new(&self.db), self.head()?.state_root, id)
    }
    pub fn bonds(&self) -> Result<Vec<Bond>> {
        merkle::list(&self.db, "bond")
    }
    pub fn block(&self, height: u64) -> Result<Option<Block>> {
        if height != 0 && packed(&self.db)? {
            let mut query = self.db.prepare_cached(
                "SELECT c.bytes, b.bytes FROM blocks b JOIN certificates c USING(height) WHERE b.height=?"
            )?;
            let mut rows = query.query([i64::try_from(height)?])?;
            let Some(row) = rows.next()? else {
                return Ok(None);
            };
            let cert = serde_json::from_slice(row.get_ref(0)?.as_blob()?)?;
            return Ok(Some(storage::block(cert, row.get_ref(1)?.as_blob()?)?));
        }
        load_row(
            &self.db,
            "SELECT bytes FROM blocks WHERE height=?",
            i64::try_from(height)?,
        )
    }
    pub(crate) fn certified_headers(&self, start: u64, count: u64) -> Result<Vec<CertifiedHeader>> {
        ensure!(
            start > 0 && (1..=crate::transport::HEADERS_PER_PAGE).contains(&count),
            "invalid header range"
        );
        // A projection of the stored block. Serde skips transactions and proof data.
        #[derive(Deserialize)]
        struct StoredCertificate {
            header: Header,
            proposal: Approval,
            certificate: Vec<Approval>,
            final_round: u32,
            next_committee: Option<ValidatorSet>,
        }
        let sql = if packed(&self.db)? || body_window(&self.db)?.is_some() {
            "SELECT bytes FROM certificates WHERE height>=? ORDER BY height LIMIT ?"
        } else {
            "SELECT bytes FROM blocks WHERE height>=? ORDER BY height LIMIT ?"
        };
        let mut statement = self.db.prepare_cached(sql)?;
        let mut rows = statement.query(params![i64::try_from(start)?, i64::try_from(count)?])?;
        let mut headers = Vec::with_capacity(count as usize);
        while let Some(row) = rows.next()? {
            let stored: StoredCertificate = serde_json::from_slice(row.get_ref(0)?.as_blob()?)?;
            headers.push(CertifiedHeader {
                header: stored.header,
                proposal: stored.proposal,
                certificate: stored.certificate,
                final_round: stored.final_round,
                next_committee: stored.next_committee,
            });
        }
        Ok(headers)
    }
    pub fn receipt(&self, id: Id) -> Result<Option<Receipt>> {
        read_receipt(&self.db, id, packed(&self.db)?)
    }
    pub(crate) fn receipts(&self, ids: &[Id]) -> Result<Vec<Option<Receipt>>> {
        ensure!(ids.len() <= MAX_BLOCK_TXS, "too many receipt lookups");
        let db = self.db.unchecked_transaction()?;
        let compact = packed(&db)?;
        ids.iter()
            .map(|&id| read_receipt(&db, id, compact))
            .collect()
    }
    pub fn account(&self, a: Id) -> Result<Account> {
        account(&Trie::new(&self.db), self.head()?.state_root, a)
    }
    pub fn balance(&self, a: Id, symbol: &str) -> Result<u128> {
        balance(&Trie::new(&self.db), self.head()?.state_root, a, symbol)
    }
    pub fn token(&self, symbol: &str) -> Result<Token> {
        token(&Trie::new(&self.db), self.head()?.state_root, symbol)
    }
    pub fn pool(&self, id: Id) -> Result<Pool> {
        pool(&Trie::new(&self.db), self.head()?.state_root, id)
    }
    pub fn tokens(&self) -> Result<Vec<Token>> {
        merkle::list(&self.db, "token")
    }
    pub fn templates(&self) -> Result<Vec<Template>> {
        merkle::list(&self.db, "template")
    }
    pub fn template(&self, id: Id) -> Result<Template> {
        template(&Trie::new(&self.db), self.head()?.registry_root, id)
    }
    pub fn compile(&self, source: &str) -> Result<Program> {
        resolve_program(&Trie::new(&self.db), self.head()?.registry_root, source)
    }
    pub fn slot(&self, id: Id, caller: Id, key: u64) -> Result<u64> {
        let head = self.head()?;
        let tree = Trie::new(&self.db);
        slot(
            &tree,
            head.state_root,
            &template(&tree, head.registry_root, id)?,
            caller,
            key,
        )
    }
    pub fn path(&self, height: u64, key: Id, registry: bool) -> Result<MerklePath> {
        let header = stored_header(&self.db, height)?.context("header not found")?;
        merkle::prove(
            &self.db,
            if registry {
                header.registry_root
            } else {
                header.state_root
            },
            key,
        )
    }
    fn prepared(&self, tree: &Trie<'_>, root: Id, t: &Template) -> Result<Arc<PreparedCircuit>> {
        let mut cache = self.prepared.borrow_mut();
        if let Some(i) = cache.iter().position(|(id, _)| *id == t.id) {
            let entry = cache.remove(i).expect("cached position exists");
            let result = entry.1.clone();
            cache.push_back(entry);
            return Ok(result);
        }
        let program = resolve_program(tree, root, &t.source)?;
        let height = program.height();
        // The expanded preprocessing matrices grow linearly with the trace height.
        while cache
            .iter()
            .map(|(_, p)| p.program().height())
            .sum::<usize>()
            + height
            > 2048
        {
            cache.pop_front();
        }
        let setup = Arc::new(PreparedCircuit::new(program)?);
        ensure!(
            setup.key() == t.key,
            "local compiler disagrees with the registered key"
        );
        cache.push_back((t.id, setup.clone()));
        Ok(setup)
    }
    /// Prepare a complete, signed envelope using a consistent snapshot of the current tip.
    pub fn prove_transaction(
        &self,
        intent: Intent,
        keys: &[&SigningKey],
        witness: &[u64],
        policy_witness: &[u64],
    ) -> Result<SignedTx> {
        self.prepare_transaction(intent, keys, witness, policy_witness, false)
    }
    /// Authorize a transfer for batched proving by the proposer, or prove it locally.
    pub fn prepare_transaction(
        &self,
        mut intent: Intent,
        keys: &[&SigningKey],
        witness: &[u64],
        policy_witness: &[u64],
        defer_transfer: bool,
    ) -> Result<SignedTx> {
        let db = self.db.unchecked_transaction()?;
        let tree = Trie::new(&db);
        let head: Header = metadata(&db, "head")?;
        ensure!(
            intent.anchor == head.anchor()?,
            "transaction requires the current tip"
        );
        intent.action.check_protocol(head.protocol)?;
        intent.action.validate_shape()?;
        // The output is part of the signed intent, so evaluate it before deriving the transcript.
        let caller = intent.sender;
        let height = intent.anchor.height;
        let prepared = if let Action::Call {
            template: id,
            slot: s,
            public,
            outputs,
        } = &mut intent.action
        {
            let t = template(&tree, head.registry_root, *id)?;
            let p = self.prepared(&tree, head.registry_root, &t)?;
            let old = read_cells(&tree, head.state_root, &t, caller, *s)?;
            let env = Environment {
                caller,
                slot: *s,
                height,
            };
            let input = Call {
                context: Id::default(),
                env,
                public,
                old,
            };
            let result = proof::evaluate(p.program(), input, witness)?;
            *outputs = result[..usize::from(t.cells)].to_vec();
            Some((p, old, env))
        } else {
            ensure!(witness.is_empty(), "only circuit calls accept a witness");
            None
        };
        let action_proof = match &intent.action {
            Action::Send { .. } | Action::Faucet { .. } if defer_transfer => {
                ActionProof::DeferredTransfer
            }
            Action::Send { to, symbol, amount } => {
                ActionProof::Transfer(prove_send(&tree, &head, &intent, *to, symbol, amount.0)?)
            }
            Action::Faucet { to, amount } => {
                ActionProof::Transfer(prove_send(&tree, &head, &intent, *to, NATIVE, amount.0)?)
            }
            Action::Call {
                public, outputs, ..
            } => {
                let (p, old, env) = prepared.context("missing circuit preprocessing")?;
                let (after, stark) = p.prove(
                    Call {
                        context: intent.action_context()?,
                        env,
                        public,
                        old,
                    },
                    witness,
                )?;
                ensure!(
                    after == proof::state_cells(outputs)?,
                    "inconsistent circuit output"
                );
                ActionProof::Circuit {
                    stark: ProofBytes(stark),
                }
            }
            _ => ActionProof::None,
        };
        let a = account(&tree, head.state_root, intent.sender)?;
        let policy_proof = if let Some(template_id) = a.policy.as_ref().and_then(|p| p.template) {
            let t = template(&tree, head.registry_root, template_id)?;
            let p = self.prepared(&tree, head.registry_root, &t)?;
            let inputs = intent.action.policy_inputs(intent.id()?);
            let public = inputs
                .get(..usize::from(t.public))
                .context("wallet template has too many public inputs")?;
            let env = Environment {
                caller,
                slot: 0,
                height,
            };
            let (accept, stark) = p.prove(
                Call {
                    context: intent.policy_context()?,
                    env,
                    public,
                    old: [0; STATE_CELLS],
                },
                policy_witness,
            )?;
            ensure!(
                accept == proof::one_cell(1),
                "wallet policy declined the transaction"
            );
            Some(ProofBytes(stark))
        } else {
            ensure!(policy_witness.is_empty(), "wallet has no circuit policy");
            None
        };
        let mut tx = SignedTx {
            intent,
            approvals: Vec::new(),
            action_proof,
            policy_proof,
        };
        let message = tx.authorization()?;
        for key in keys {
            let approval = Approval::new(key, message);
            let approval = if registered_key(&tree, head.state_root, approval.key)?.is_some() {
                approval
            } else {
                approval.with_public_key(key)
            };
            tx.approvals.push(approval);
        }
        tx.approvals.sort_by_key(|a| a.key);
        tx.verify_approvals(&a, |id| registered_key(&tree, head.state_root, id))?;
        Ok(tx)
    }
    /// Sign an ordered sequence against a single snapshot. The transient trie
    /// includes prior calls, fees and nonces, but no writes reach the database.
    pub fn prepare_public_calls(
        &self,
        id: Id,
        keys: &[SigningKey],
        calls: Vec<PublicCall>,
    ) -> Result<Vec<SignedTx>> {
        self.prepare_ordered(
            keys,
            calls.into_iter().map(|call| {
                (
                    call.signer,
                    Action::Call {
                        template: id,
                        slot: call.slot,
                        public: call.public,
                        outputs: Vec::new(),
                    },
                )
            }),
        )
    }

    pub fn prepare_swaps(
        &self,
        pool: Id,
        keys: &[SigningKey],
        orders: Vec<SwapOrder>,
    ) -> Result<Vec<SignedTx>> {
        self.prepare_ordered(
            keys,
            orders.into_iter().map(|order| {
                (
                    order.signer,
                    Action::Swap {
                        pool,
                        input: order.input,
                        min_out: order.min_out,
                    },
                )
            }),
        )
    }

    fn prepare_ordered(
        &self,
        keys: &[SigningKey],
        calls: impl ExactSizeIterator<Item = (usize, Action)>,
    ) -> Result<Vec<SignedTx>> {
        ensure!(
            (1..=MAX_BLOCK_TXS).contains(&calls.len()),
            "invalid batch size"
        );
        let db = self.db.unchecked_transaction()?;
        let tree = Trie::new(&db);
        let head: Header = metadata(&db, "head")?;
        let mut roots = Roots::from(&head);
        tree.stage_state(&mut roots.state);
        // Public calls carry no priority fee and cannot read time or producer.
        let ex = Execution::new(&tree, &self.genesis, &head, Id::default(), head.time)?;
        let fee_cap = Amount(ex.base_fee.checked_mul(2).context("fee cap overflow")?);
        let mut batch = Vec::with_capacity(calls.len());
        let mut signing = Vec::with_capacity(calls.len());
        let mut gas = 0;
        for (signer, mut action) in calls {
            let key = keys.get(signer).context("unknown signer index")?;
            let sender = address(public(key));
            let (gas_limit, action_proof) = match &mut action {
                Action::Call {
                    template,
                    slot,
                    public,
                    outputs,
                } => {
                    let cached = ex.load_template(*template)?;
                    let t = &cached.template;
                    let call = Call {
                        env: Environment {
                            caller: sender,
                            slot: *slot,
                            height: ex.anchor.height,
                        },
                        context: Id::default(),
                        public,
                        old: read_cells(&tree, roots.state, t, sender, *slot)?,
                    };
                    let result = proof::evaluate(ex.public_program(&cached)?, call, &[])?;
                    *outputs = result[..usize::from(t.cells)].to_vec();
                    (action.gas(Some(t), false)?, ActionProof::PublicExecution)
                }
                Action::Swap { .. } => (action.gas(None, false)?, ActionProof::None),
                _ => bail!("invalid batch action"),
            };
            gas += gas_limit;
            ensure!(gas <= BLOCK_GAS_LIMIT, "batch exceeds block gas limit");
            let sender_account = account(&tree, roots.state, sender)?;
            let tx = SignedTx {
                intent: Intent {
                    anchor: ex.anchor.clone(),
                    sender,
                    nonce: sender_account.nonce,
                    gas_limit,
                    fee_cap,
                    tip: Amount(0),
                    action,
                },
                action_proof,
                approvals: Vec::new(),
                policy_proof: None,
            };
            // The wallet's private scratch state is discarded. Only calls
            // and swaps can enter here. Neither can replace the signer policy.
            if let Some(policy) = &sender_account.policy {
                ensure!(
                    policy.threshold == 1 && policy.keys.binary_search(&public(key)).is_ok(),
                    "batch signer cannot satisfy wallet policy"
                );
            }
            tx.intent.action.validate_shape()?;
            tx.intent.action.check_protocol(head.protocol)?;
            ex.execute(&mut roots, &tx, sender_account, false)?;
            signing.push((key, ex.parent_key(public(key))?.is_none()));
            batch.push(tx);
        }
        // No SQLite snapshot or mutable VM state is needed for signing.
        drop(ex);
        drop(tree);
        drop(db);
        sign_ordered_batch(&mut batch, &signing, body_budget(head.protocol))?;
        Ok(batch)
    }

    /// Standalone mode still validates and certifies a normal network block.
    pub fn seal(
        &mut self,
        key: &SigningKey,
        transactions: Vec<SignedTx>,
    ) -> Result<(Block, Vec<Receipt>)> {
        self.seal_one(key, transactions, None)?
            .context("a network block is already reserved at this height")
    }
    /// A fixed validator with no peers has no intermediate messages to release.
    /// Persist both vote records and the certified result in a single transaction.
    /// Fall back to the full round protocol for any outstanding reservation.
    pub(crate) fn seal_pending(
        &mut self,
        key: &SigningKey,
        head: &Header,
        round: u32,
        time: u64,
    ) -> Result<bool> {
        ensure!(
            self.genesis.staking.is_none(),
            "staking requires network rounds"
        );
        Ok(self
            .seal_one(key, Vec::new(), Some((head, round, time)))?
            .is_some())
    }

    fn seal_one(
        &mut self,
        key: &SigningKey,
        transactions: Vec<SignedTx>,
        slot: Option<(&Header, u32, u64)>,
    ) -> Result<Option<(Block, Vec<Receipt>)>> {
        let db = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let parent: Header = metadata(&db, "head")?;
        let current: ValidatorSet = metadata(&db, "committee")?;
        ensure!(
            current.members.len() == 1,
            "use the network to form a multi-validator certificate"
        );
        let height = i64::try_from(parent.anchor()?.height)?;
        let reserved: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM proposals WHERE height=?1)
                 OR EXISTS(SELECT 1 FROM votes WHERE height=?1)
                 OR EXISTS(SELECT 1 FROM locks WHERE height=?1)",
            [height],
            |r| r.get(0),
        )?;
        if reserved {
            return Ok(None);
        }
        let (transactions, round, now) = match slot {
            Some((head, round, time)) => {
                ensure!(head == &parent, "slot parent changed");
                (pending(&db)?, round, time)
            }
            None => (transactions, 0, next_time(&self.genesis, &parent)?),
        };
        let (mut block, mut transition) = assemble(
            &db,
            &self.genesis,
            &parent,
            &current,
            key,
            transactions,
            AssemblyOptions {
                now,
                round,
                skip_invalid: slot.is_some(),
            },
        )?;
        // Deferred sends change the envelope during assembly. Check the
        // completed proof and all resulting debits before authorizing a vote.
        if block.transfer_proof.is_some() {
            transition = validate_transition(
                &db,
                &self.genesis,
                &parent,
                &current,
                &block,
                transition.header,
            )?;
        }
        if slot.is_some() {
            let prevote = Approval::new(key, block.header.vote_message(round, Phase::Prevote)?);
            current.verify_votes(&block.header, round, Phase::Prevote, &[prevote])?;
            remember_vote(&db, height, round, Phase::Prevote, transition.header)?;
            remember_vote(&db, height, round, Phase::Precommit, transition.header)?;
        }
        block.certificate = vec![Approval::new(
            key,
            block.header.vote_message(round, Phase::Precommit)?,
        )];
        block.final_round = Some(round);
        block.verify_certified(&parent, &self.genesis, &current)?;
        transition.changes.apply(&db)?;
        commit_block(&db, &block, &transition.receipts)?;
        db.commit()?;
        self.transitions.finalized(block.header.height);
        Ok(Some((block, transition.receipts)))
    }
    pub fn locked(&self) -> Result<Option<LockedBlock>> {
        let height = i64::try_from(self.head()?.anchor()?.height)?;
        load_row(&self.db, "SELECT bytes FROM locks WHERE height=?", height)
    }
    pub fn propose(
        &mut self,
        key: &SigningKey,
        round: u32,
        time: u64,
        carry: Option<LockedBlock>,
    ) -> Result<RoundProposal> {
        let db = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let parent: Header = metadata(&db, "head")?;
        let current: ValidatorSet = metadata(&db, "committee")?;
        let height = parent.anchor()?.height;
        ensure!(
            public(key) == current.leader(height, round),
            "this validator is outside its round"
        );
        let h = i64::try_from(height)?;
        let cached: Option<Vec<u8>> = db
            .query_row(
                "SELECT bytes FROM proposals WHERE height=? AND round=?",
                params![h, round],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(bytes) = cached {
            return Ok(serde_json::from_slice(&bytes)?);
        }
        let mut executed = None;
        let (block, justification) = if let Some(locked) = carry {
            locked.verify(&parent, &self.genesis, &current)?;
            ensure!(
                locked.prevotes.round < round,
                "cannot re-propose from this or a later round"
            );
            (locked.block, Some(locked.prevotes))
        } else {
            let txs = pending(&db)?;
            let (block, transition) = assemble(
                &db,
                &self.genesis,
                &parent,
                &current,
                key,
                txs,
                AssemblyOptions {
                    round,
                    now: time,
                    skip_invalid: true,
                },
            )?;
            // Deferred transfers rewrite the envelope during assembly. Always
            // replay those blocks and verify the finished batch proof.
            if block.transfer_proof.is_none() {
                executed = Some(transition);
            }
            (block, None)
        };
        let approval = Approval::new(
            key,
            RoundProposal::message(round, &block, justification.as_ref().map(|p| p.round))?,
        );
        let proposal = RoundProposal {
            round,
            block,
            justification,
            approval,
        };
        db.execute(
            "INSERT INTO proposals(height,round,bytes) VALUES(?,?,?)",
            params![h, round, serde_json::to_vec(&proposal)?],
        )?;
        db.commit()?;
        if let Some(transition) = executed {
            self.transitions.remember(Arc::new(transition));
        }
        Ok(proposal)
    }
    pub fn prevote(&mut self, key: &SigningKey, proposal: &RoundProposal) -> Result<Approval> {
        let db = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let parent: Header = metadata(&db, "head")?;
        let current: ValidatorSet = metadata(&db, "committee")?;
        current.check_validator(public(key))?;
        proposal.verify(&parent, &self.genesis, &current)?;
        let block = &proposal.block;
        let header = &block.header;
        let height = i64::try_from(header.height)?;
        let round = proposal.round;
        let hash = header.id()?;
        if !has_vote(&db, height, round, Phase::Prevote, hash)? {
            if let Some(lock) =
                load_row::<LockedBlock>(&db, "SELECT bytes FROM locks WHERE height=?", height)?
            {
                ensure!(
                    lock.block.header.id()? == hash
                        || proposal
                            .justification
                            .as_ref()
                            .is_some_and(|q| q.round >= lock.prevotes.round),
                    "proposal does not match the validator lock"
                );
            }
            self.transitions
                .check(&db, &self.genesis, &parent, &current, block)?;
            remember_vote(&db, height, round, Phase::Prevote, hash)?;
        }
        db.commit()?;
        Ok(Approval::new(
            key,
            header.vote_message(round, Phase::Prevote)?,
        ))
    }
    pub fn precommit(&mut self, key: &SigningKey, request: &PrecommitRequest) -> Result<Approval> {
        self.precommit_proposal(key, &request.proposal, &request.prevotes)
    }
    pub(crate) fn precommit_proposal(
        &mut self,
        key: &SigningKey,
        proposal: &RoundProposal,
        prevotes: &PrevoteCertificate,
    ) -> Result<Approval> {
        let db = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let parent: Header = metadata(&db, "head")?;
        let current: ValidatorSet = metadata(&db, "committee")?;
        current.check_validator(public(key))?;
        proposal.verify(&parent, &self.genesis, &current)?;
        let block = &proposal.block;
        let header = &block.header;
        let height = i64::try_from(header.height)?;
        let round = proposal.round;
        let hash = header.id()?;
        ensure!(
            prevotes.round == round,
            "prevote certificate is for another round"
        );
        prevotes.verify(&current, header)?;
        if !has_vote(&db, height, round, Phase::Precommit, hash)? {
            let prevote = vote_at(&db, height, round, Phase::Prevote)?;
            if prevote != Some(hash) {
                self.transitions
                    .check(&db, &self.genesis, &parent, &current, block)?;
            }
            let locked = LockedBlock {
                block: block.clone(),
                prevotes: prevotes.clone(),
            };
            db.execute("INSERT INTO locks(height,bytes) VALUES(?,?) ON CONFLICT(height) DO UPDATE SET bytes=excluded.bytes",
                params![height,serde_json::to_vec(&locked)?])?;
            remember_vote(&db, height, round, Phase::Precommit, hash)?;
        }
        db.commit()?;
        Ok(Approval::new(
            key,
            header.vote_message(round, Phase::Precommit)?,
        ))
    }
    pub fn accept(&mut self, block: &Block) -> Result<()> {
        let db = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let parent: Header = metadata(&db, "head")?;
        if block.header.height <= parent.height {
            ensure!(
                stored_header(&db, block.header.height)?.as_ref() == Some(&block.header),
                "block conflicts with finalized history"
            );
            return Ok(());
        }
        let current: ValidatorSet = metadata(&db, "committee")?;
        block.verify_certified(&parent, &self.genesis, &current)?;
        let transition = self
            .transitions
            .check(&db, &self.genesis, &parent, &current, block)?;
        transition.changes.apply(&db)?;
        commit_block(&db, block, &transition.receipts)?;
        db.commit()?;
        self.transitions.finalized(block.header.height);
        Ok(())
    }
    pub fn pending(&self) -> Result<Vec<SignedTx>> {
        pending(&self.db)
    }
    pub(crate) fn has_pending(&self) -> Result<bool> {
        Ok(self
            .db
            .query_row("SELECT EXISTS(SELECT 1 FROM pending)", [], |r| r.get(0))?)
    }
    pub fn enqueue(&mut self, tx: &SignedTx) -> Result<Id> {
        self.enqueue_batch(std::slice::from_ref(tx))?
            .pop()
            .context("transaction was not admitted")
    }
    pub fn enqueue_batch(&mut self, txs: &[SignedTx]) -> Result<Vec<Id>> {
        ensure!(!txs.is_empty(), "empty submission batch");
        self.admit(txs, false)
    }
    pub(crate) fn import_pending(&mut self, txs: &[SignedTx]) -> Result<()> {
        self.admit(txs, true)?;
        Ok(())
    }
    fn admit(&mut self, txs: &[SignedTx], skip_invalid: bool) -> Result<Vec<Id>> {
        ensure!(
            txs.len() <= PENDING_LIMIT as usize,
            "too many pending transactions"
        );
        if txs.is_empty() {
            return Ok(Vec::new());
        }
        let db = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut ids = Vec::with_capacity(txs.len());
        {
            let head: Header = metadata(&db, "head")?;
            let anchor = head.anchor()?;
            let fee = head.child_fee()?;
            let tree = Trie::new(&db);
            let ex = Execution::new(&tree, &self.genesis, &head, Id::default(), head.time)?;
            let (mut count, mut len): (i64, i64) = db.query_row(
                "SELECT count(*), COALESCE(sum(length(bytes)),0) FROM pending",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let mut lookup = db.prepare_cached("SELECT bytes FROM pending WHERE id=?")?;
            let mut insert = db.prepare_cached("INSERT INTO pending(id,bytes) VALUES(?,?)")?;
            if !skip_invalid && count == 0 {
                ex.verify_batch_signatures(txs)?;
            }
            for tx in txs {
                let checked = (|| -> Result<_> {
                    ensure!(tx.intent.anchor == anchor, "stale transaction anchor");
                    tx.intent.action.check_protocol(head.protocol)?;
                    if matches!(tx.action_proof, ActionProof::PublicExecution) {
                        ensure!(
                            head.protocol == VERSION,
                            "public execution needs protocol 3"
                        );
                        let Action::Call { template: id, .. } = &tx.intent.action else {
                            bail!("public execution requires a template call");
                        };
                        ensure!(
                            ex.load_template(*id)?.template.private == 0,
                            "private inputs require a proof"
                        );
                    }
                    ensure!(
                        !matches!(tx.action_proof, ActionProof::BatchTransfer { .. }),
                        "envelope carries a block-only transfer witness"
                    );
                    let bytes = serde_json::to_vec(tx)?;
                    ensure!(bytes.len() <= MAX_TX_BYTES, "transaction above byte limit");
                    let id = tx.intent.id()?;
                    let prior: Option<Vec<u8>> = lookup.query_row([id], |r| r.get(0)).optional()?;
                    if prior.as_deref() == Some(bytes.as_slice()) {
                        return Ok((id, None));
                    }
                    tx.intent.action.validate_shape()?;
                    let acct = account(&tree, head.state_root, tx.intent.sender)?;
                    tx.verify_approvals(&acct, |key| ex.parent_key(key))?;
                    ensure!(
                        tx.intent.nonce >= acct.nonce
                            && tx.intent.nonce.saturating_sub(acct.nonce) <= MAX_BLOCK_TXS as u64,
                        "transaction nonce outside pending window"
                    );
                    ensure!(
                        tx.intent.fee_cap.0 >= fee && tx.intent.gas_limit <= BLOCK_GAS_LIMIT,
                        "invalid fee or gas limit"
                    );
                    if prior.is_some() {
                        return Ok((id, None));
                    }
                    ensure!(
                        count < PENDING_LIMIT && len + bytes.len() as i64 <= PENDING_BYTES,
                        "pending pool is full"
                    );
                    Ok((id, Some(bytes)))
                })();
                match checked {
                    Ok((id, bytes)) => {
                        if let Some(bytes) = bytes {
                            insert.execute(params![id, &bytes])?;
                            count += 1;
                            len += bytes.len() as i64;
                        }
                        ids.push(id);
                    }
                    Err(e) if skip_invalid && e.downcast_ref::<rusqlite::Error>().is_none() => {}
                    Err(e) => return Err(e),
                }
            }
        }
        db.commit()?;
        Ok(ids)
    }
}
// Keep the caller as a worker and use at most one additional core. Each
// chunk writes disjoint slots so completion order cannot change the batch.
fn sign_ordered_batch(
    batch: &mut [SignedTx],
    signing: &[(&SigningKey, bool)],
    budget: usize,
) -> Result<()> {
    fn sign(txs: &mut [SignedTx], keys: &[(&SigningKey, bool)]) -> Result<usize> {
        let mut bytes = 0;
        for (tx, &(key, include_key)) in txs.iter_mut().zip(keys) {
            let message = tx.authorization()?;
            let mut approval = Approval::new(key, message);
            approval.verify_with_key(key.verifying_key(), message)?;
            if include_key {
                approval = approval.with_public_key(key);
            }
            tx.approvals.push(approval);
            bytes += encoded_len(tx)? + 160;
        }
        Ok(bytes)
    }
    ensure!(batch.len() == signing.len(), "missing batch signing key");
    let bytes = if parallel_batch(batch.len()) {
        let half = batch.len() / 2;
        let (left, right) = batch.split_at_mut(half);
        let (first, last) = signing.split_at(half);
        let parallel = std::thread::scope(|scope| -> Result<Option<usize>> {
            let Ok(worker) = std::thread::Builder::new().spawn_scoped(scope, || sign(left, first))
            else {
                return Ok(None);
            };
            let local = sign(right, last);
            Ok(Some(
                worker
                    .join()
                    .map_err(|_| anyhow::anyhow!("signing worker failed"))??
                    + local?,
            ))
        })?;
        match parallel {
            Some(bytes) => bytes,
            None => sign(batch, signing)?,
        }
    } else {
        sign(batch, signing)?
    };
    ensure!(bytes <= budget, "batch exceeds block byte budget");
    Ok(())
}

fn parallel_batch(count: usize) -> bool {
    (32..=MAX_BLOCK_TXS).contains(&count)
        && std::thread::available_parallelism().is_ok_and(|n| n.get() > 1)
}

fn vote_at(db: &Connection, height: i64, round: u32, phase: Phase) -> Result<Option<Id>> {
    Ok(db
        .query_row(
            "SELECT hash FROM votes WHERE height=? AND round=? AND phase=?",
            params![height, round, phase.number()],
            |r| r.get(0),
        )
        .optional()?)
}
fn has_vote(db: &Connection, height: i64, round: u32, phase: Phase, hash: Id) -> Result<bool> {
    let latest: Option<u32> = db.query_row(
        "SELECT MAX(round) FROM votes WHERE height=?",
        [height],
        |r| r.get(0),
    )?;
    ensure!(
        latest.is_none_or(|max| round >= max),
        "validator already advanced past this round"
    );
    if let Some(prior) = vote_at(db, height, round, phase)? {
        ensure!(
            prior == hash,
            "validator already voted for another block in this phase and round"
        );
        Ok(true)
    } else {
        Ok(false)
    }
}
fn remember_vote(db: &Connection, height: i64, round: u32, phase: Phase, hash: Id) -> Result<()> {
    db.execute(
        "INSERT INTO votes(height,round,phase,hash) VALUES(?,?,?,?)",
        params![height, round, phase.number(), hash],
    )?;
    Ok(())
}
fn pending(db: &Connection) -> Result<Vec<SignedTx>> {
    let mut statement = db.prepare("SELECT bytes FROM pending ORDER BY seq")?;
    let mut rows = statement.query([])?;
    let mut txs = Vec::new();
    let mut bytes = 0;
    while let Some(row) = rows.next()? {
        let raw = row.get_ref(0)?.as_blob()?;
        bytes += raw.len();
        if bytes > MAX_BLOCK_BYTES {
            break;
        }
        txs.push(serde_json::from_slice(raw)?);
    }
    Ok(txs)
}
fn load_row<T: DeserializeOwned>(
    db: &Connection,
    sql: &str,
    id: impl rusqlite::ToSql,
) -> Result<Option<T>> {
    let bytes: Option<Vec<u8>> = db.query_row(sql, [id], |r| r.get(0)).optional()?;
    bytes.map(|v| Ok(serde_json::from_slice(&v)?)).transpose()
}
fn read_receipt(db: &Connection, id: Id, compact: bool) -> Result<Option<Receipt>> {
    let mut stmt = db.prepare_cached("SELECT bytes FROM receipts WHERE id=?")?;
    let mut rows = stmt.query([id])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let bytes = row.get_ref(0)?.as_blob()?;
    Ok(Some(if compact {
        storage::receipt(id, bytes)?
    } else {
        serde_json::from_slice(bytes)?
    }))
}

fn store_block(db: &Connection, block: &Block) -> Result<()> {
    db.execute(
        "INSERT INTO blocks(height,bytes) VALUES(?,?)",
        params![
            i64::try_from(block.header.height)?,
            if block.header.height != 0 && packed(db)? {
                storage::body(block)?
            } else {
                serde_json::to_vec(block)?
            }
        ],
    )?;
    set_metadata(db, "head", &block.header)
}
fn commit_block(db: &Connection, block: &Block, receipts: &[Receipt]) -> Result<()> {
    store_block(db, block)?;
    let compact = packed(db)?;
    let window = body_window(db)?;
    if compact || window.is_some() {
        retain_history(db, block, receipts, window)?;
    }
    if let Some(next) = &block.next_committee {
        set_metadata(db, "committee", next)?;
    }
    {
        let mut stmt = db.prepare_cached("INSERT INTO receipts(id,bytes) VALUES(?,?)")?;
        for r in receipts {
            let bytes = if compact {
                storage::outcome(r)?
            } else {
                serde_json::to_vec(r)?
            };
            stmt.execute(params![r.hash, bytes])?;
        }
    }
    db.execute("DELETE FROM pending", [])?;
    let height = i64::try_from(block.header.height)?;
    db.execute("DELETE FROM proposals WHERE height<=?", [height])?;
    db.execute("DELETE FROM locks WHERE height<=?", [height])?;
    Ok(())
}

// In the same SQLite transaction as finality, expire just one old body and
// its receipts. The compact ID list avoids decoding a multi-MiB old block.
fn retain_history(
    db: &Connection,
    block: &Block,
    receipts: &[Receipt],
    window: Option<u64>,
) -> Result<()> {
    let height = block.header.height;
    let certificate = CertifiedHeader::try_from(block)?;
    let ids: Option<Vec<u8>> = window.map(|_| receipts.iter().flat_map(|r| r.hash.0).collect());
    db.execute(
        "INSERT INTO certificates(height,bytes,receipt_ids) VALUES(?,?,?)",
        params![
            i64::try_from(height)?,
            serde_json::to_vec(&certificate)?,
            ids
        ],
    )?;
    if let Some(window) = window
        && height > window
    {
        let expired = i64::try_from(height - window)?;
        let old: Vec<u8> = db.query_row(
            "SELECT receipt_ids FROM certificates WHERE height=?",
            [expired],
            |r| r.get(0),
        )?;
        let (ids, remainder) = old.as_chunks::<32>();
        ensure!(remainder.is_empty(), "malformed receipt index");
        let mut remove = db.prepare_cached("DELETE FROM receipts WHERE id=?")?;
        for id in ids {
            ensure!(
                remove.execute([Id(*id)])? == 1,
                "missing historical receipt"
            );
        }
        db.execute(
            "UPDATE certificates SET receipt_ids=NULL WHERE height=?",
            [expired],
        )?;
        ensure!(
            db.execute("DELETE FROM blocks WHERE height=?", [expired])? == 1,
            "missing historical block"
        );
    }
    Ok(())
}
fn prove_send(
    tree: &Trie<'_>,
    head: &Header,
    intent: &Intent,
    to: Id,
    symbol: &str,
    n: u128,
) -> Result<SendProof> {
    ensure!(intent.sender != to, "cannot transfer to the sender");
    token(tree, head.state_root, symbol)?;
    let from = balance(tree, head.state_root, intent.sender, symbol)?;
    let dest = balance(tree, head.state_root, to, symbol)?;
    let debit_after = from
        .checked_sub(n)
        .context("insufficient transfer balance")?;
    let credit_after = dest.checked_add(n).context("recipient balance overflow")?;
    let stark = proof::prove_transfer(
        intent.action_context()?,
        Transfer {
            debit_before: from,
            amount: n,
            debit_after,
            credit_before: dest,
            credit_after,
        },
    )?;
    Ok(SendProof {
        debit_after: Amount(debit_after),
        credit_after: Amount(credit_after),
        stark: ProofBytes(stark),
    })
}
fn next_time(g: &Genesis, parent: &Header) -> Result<u64> {
    parent
        .time
        .checked_add(g.block_millis)
        .context("timestamp overflow")
}

struct CachedTemplate {
    template: Template,
    program: OnceCell<Program>,
}

struct Execution<'a> {
    tree: &'a Trie<'a>,
    genesis: &'a Genesis,
    parent: &'a Header,
    producer: Id,
    time: u64,
    anchor: Anchor,
    base_fee: u128,
    key_cache: RefCell<HashMap<Id, PublicKey>>,
    // At most one expanded program per execution, bound to the parent registry.
    last_template: RefCell<Option<Rc<CachedTemplate>>>,
}
impl Execution<'_> {
    fn new<'a>(
        tree: &'a Trie<'a>,
        genesis: &'a Genesis,
        parent: &'a Header,
        producer: Id,
        time: u64,
    ) -> Result<Execution<'a>> {
        Ok(Execution {
            tree,
            genesis,
            parent,
            producer,
            time,
            anchor: parent.anchor()?,
            base_fee: parent.child_fee()?,
            key_cache: RefCell::default(),
            last_template: RefCell::default(),
        })
    }
    fn load_template(&self, id: Id) -> Result<Rc<CachedTemplate>> {
        if let Some(entry) = self
            .last_template
            .borrow()
            .as_ref()
            .filter(|e| e.template.id == id)
        {
            return Ok(Rc::clone(entry));
        }
        let entry = Rc::new(CachedTemplate {
            template: template(self.tree, self.parent.registry_root, id)?,
            program: OnceCell::new(),
        });
        self.last_template.replace(Some(Rc::clone(&entry)));
        Ok(entry)
    }
    fn public_program<'a>(&self, entry: &'a CachedTemplate) -> Result<&'a Program> {
        ensure!(
            self.genesis.protocol == VERSION,
            "public execution needs protocol 3"
        );
        let t = &entry.template;
        ensure!(t.private == 0, "private inputs require a proof");
        if let Some(program) = entry.program.get() {
            return Ok(program);
        }
        let program = resolve_program(self.tree, self.parent.registry_root, &t.source)?;
        ensure!(
            program.private_inputs() == 0
                && program.public_inputs() == usize::from(t.public)
                && program.len() == usize::from(t.steps)
                && program.state_cells() == usize::from(t.cells),
            "registered program metadata mismatch"
        );
        Ok(entry.program.get_or_init(|| program))
    }
    fn parent_key(&self, id: Id) -> Result<Option<PublicKey>> {
        if let Some(key) = self.key_cache.borrow().get(&id) {
            return Ok(Some(key.clone()));
        }
        let key = registered_key(self.tree, self.parent.state_root, id)?;
        if let Some(k) = &key
            && self.key_cache.borrow().len() < KEY_CACHE
        {
            self.key_cache.borrow_mut().insert(id, k.clone());
        }
        Ok(key)
    }
    // A batch of compact wallet references can be checked before ordered
    // execution. Only positive signature results are reused. Both admission
    // and replay still check authorization against the relevant account.
    fn verify_batch_signatures(&self, txs: &[SignedTx]) -> Result<()> {
        if !parallel_batch(txs.len()) {
            return Ok(());
        }
        let mut keys = HashMap::new();
        for tx in txs {
            let [approval] = tx.approvals.as_slice() else {
                return Ok(());
            };
            if tx.intent.anchor != self.anchor
                || approval.public_key.is_some()
                || tx.policy_proof.is_some()
                || !matches!(
                    tx.action_proof,
                    ActionProof::None | ActionProof::PublicExecution
                )
            {
                return Ok(());
            }
            if keys.len() == KEY_CACHE && !keys.contains_key(&approval.key) {
                return Ok(());
            }
            if let std::collections::hash_map::Entry::Vacant(entry) = keys.entry(approval.key) {
                let Some(key) = self.parent_key(approval.key)? else {
                    return Ok(());
                };
                entry.insert(key);
            }
        }
        let verify = |chunk: &[SignedTx]| -> Result<()> {
            for tx in chunk {
                let approval = &tx.approvals[0];
                keys[&approval.key].verify_wallet(tx.authorization()?, &approval.signature)?;
            }
            Ok(())
        };
        let (first, last) = txs.split_at(txs.len() / 2);
        std::thread::scope(|scope| -> Result<()> {
            let Ok(worker) = std::thread::Builder::new().spawn_scoped(scope, || verify(last))
            else {
                // The ordinary sequential checks remain authoritative.
                return Ok(());
            };
            let local = verify(first);
            worker
                .join()
                .map_err(|_| anyhow::anyhow!("verification worker failed"))??;
            local
        })
    }
    fn apply(
        &self,
        roots: &mut Roots,
        tx: &SignedTx,
        proposing: bool,
    ) -> Result<(Receipt, Option<Transfer>)> {
        let i = &tx.intent;
        ensure!(
            i.anchor == self.anchor,
            "transaction is bound to another parent"
        );
        i.action.check_protocol(self.genesis.protocol)?;
        i.action.validate_shape()?;
        let account = account(self.tree, roots.state, i.sender)?;
        ensure!(account.nonce == i.nonce, "invalid wallet nonce");
        tx.verify_approvals(&account, |id| self.parent_key(id))?;
        self.execute(roots, tx, account, proposing)
    }

    // Consensus always enters through apply. Wallet previews use only their
    // own read snapshot and sign the complete ordered result before returning.
    fn execute(
        &self,
        roots: &mut Roots,
        tx: &SignedTx,
        mut a: Account,
        proposing: bool,
    ) -> Result<(Receipt, Option<Transfer>)> {
        let Self {
            tree,
            genesis,
            parent,
            producer,
            time,
            base_fee,
            ..
        } = *self;
        let i = &tx.intent;
        match (a.policy.as_ref().and_then(|p| p.template), &tx.policy_proof) {
            (Some(id), Some(stark)) => {
                let t = template(tree, parent.registry_root, id)?;
                let inputs = i.action.policy_inputs(i.id()?);
                let relevant = inputs
                    .get(..usize::from(t.public))
                    .context("wallet template has too many public inputs")?;

                let env = Environment {
                    caller: i.sender,
                    slot: 0,
                    height: i.anchor.height,
                };
                let call = Call {
                    env,
                    context: i.policy_context()?,
                    public: relevant,
                    old: [0; STATE_CELLS],
                };
                proof::verify_call_in(t.key, call, proof::one_cell(1), &stark.0)?;
            }
            (None, None) => {}
            _ => bail!("wrong wallet policy proof"),
        }
        let call_template = if let Action::Call { template: id, .. } = &i.action {
            Some(self.load_template(*id)?)
        } else {
            None
        };
        let gas = i.action.gas(
            call_template.as_ref().map(|c| &c.template),
            tx.policy_proof.is_some(),
        )?;
        let (registration, native_value) = match &i.action {
            Action::Send { symbol, amount, .. } if symbol == NATIVE => (0, amount.0),
            Action::OpenPool { a, b } => (0, a.native().max(b.native())),
            Action::Swap { input, .. } => (0, input.native()),
            Action::Faucet { amount, .. } | Action::Bond { amount, .. } => (0, amount.0),
            Action::Deploy { .. } | Action::CreateToken { .. } => (REGISTER_FEE, 0),
            _ => (0, 0),
        };
        ensure!(
            i.gas_limit >= gas && i.gas_limit <= BLOCK_GAS_LIMIT,
            "gas limit below {gas} or above block limit"
        );
        ensure!(i.fee_cap.0 >= base_fee, "fee cap below base fee");
        let reserve = i
            .fee_cap
            .0
            .checked_mul(u128::from(i.gas_limit))
            .and_then(|v| v.checked_add(registration))
            .and_then(|v| v.checked_add(native_value))
            .context("fee reservation overflow")?;
        ensure!(
            balance(tree, roots.state, i.sender, NATIVE)? >= reserve,
            "insufficient SHERA for value and fee cap"
        );
        let tip = i.tip.0.min(i.fee_cap.0 - base_fee) * u128::from(gas);
        let base = base_fee * u128::from(gas);
        let mut registration_burn = registration;
        let mut batched = None;
        let mut swap_output = None;
        let output = match (&i.action, &tx.action_proof) {
            (Action::OpenPool { a, b }, ActionProof::None) => {
                let id = i.id()?;
                for asset in [a, b] {
                    token(tree, roots.state, &asset.symbol)?;
                    sub_balance(
                        tree,
                        &mut roots.state,
                        i.sender,
                        &asset.symbol,
                        asset.amount.0,
                    )?;
                }
                let pool = Pool {
                    owner: i.sender,
                    a: a.clone(),
                    b: b.clone(),
                };
                set_value(tree, &mut roots.state, pool_key(id), &pool)?;
                Some(id)
            }
            (
                Action::Swap {
                    pool: id,
                    input,
                    min_out,
                },
                ActionProof::None,
            ) => {
                let mut p = pool(tree, roots.state, *id)?;
                let received = p.swap(input, *min_out)?;
                sub_balance(
                    tree,
                    &mut roots.state,
                    i.sender,
                    &input.symbol,
                    input.amount.0,
                )?;
                add_balance(
                    tree,
                    &mut roots.state,
                    i.sender,
                    &received.symbol,
                    received.amount.0,
                )?;
                set_value(tree, &mut roots.state, pool_key(*id), &p)?;
                swap_output = Some(received);
                Some(*id)
            }
            (Action::ClosePool { pool: id }, ActionProof::None) => {
                let mut p = pool(tree, roots.state, *id)?;
                ensure!(
                    p.owner == i.sender,
                    "only the liquidity provider can close a pool"
                );
                for asset in [&mut p.a, &mut p.b] {
                    ensure!(asset.amount.0 > 0, "pool already closed");
                    add_balance(
                        tree,
                        &mut roots.state,
                        i.sender,
                        &asset.symbol,
                        asset.amount.0,
                    )?;
                    asset.amount = Amount(0);
                }
                set_value(tree, &mut roots.state, pool_key(*id), &p)?;
                Some(*id)
            }
            (Action::Send { to, symbol, amount }, p) => {
                batched = self.apply_send(
                    roots,
                    i,
                    SendTerms {
                        to: *to,
                        symbol,
                        amount: amount.0,
                    },
                    p,
                    proposing,
                )?;
                None
            }
            (Action::Faucet { to, amount }, p) => {
                ensure!(
                    genesis.faucet == Some(i.sender) && amount.0 <= genesis.faucet_limit.0,
                    "invalid faucet request"
                );
                batched = self.apply_send(
                    roots,
                    i,
                    SendTerms {
                        to: *to,
                        symbol: NATIVE,
                        amount: amount.0,
                    },
                    p,
                    proposing,
                )?;
                None
            }
            (
                Action::CreateToken {
                    name,
                    symbol,
                    decimals,
                    supply,
                },
                ActionProof::None,
            ) => {
                ensure!(
                    get_value::<Token>(tree, roots.state, token_key(symbol))?.is_none(),
                    "token symbol already registered"
                );
                let id = hash(
                    "Shera v1 custom token id",
                    &[&parent.genesis.0, symbol.as_bytes()],
                );
                write_token(
                    tree,
                    &mut roots.state,
                    &Token {
                        id,
                        name: name.clone(),
                        symbol: symbol.clone(),
                        decimals: *decimals,
                        supply: *supply,
                        issuer: Some(i.sender),
                    },
                )?;
                set_balance(tree, &mut roots.state, i.sender, symbol, supply.0)?;
                Some(id)
            }
            (
                Action::Deploy {
                    name,
                    version,
                    scope,
                    source,
                },
                ActionProof::None,
            ) => {
                let id = Template::address(*scope, source);
                ensure!(
                    get_value::<Template>(tree, roots.registry, id)?.is_none(),
                    "template already deployed"
                );
                let version_key = hash(
                    "Shera v1 template version",
                    &[&i.sender.0, name.as_bytes(), &version.to_le_bytes()],
                );
                ensure!(
                    get_value::<Id>(tree, roots.registry, version_key)?.is_none(),
                    "template name and version already exist"
                );
                let p = resolve_program(tree, parent.registry_root, source)?;
                let t = synthesis(
                    source.clone(),
                    *scope,
                    name.clone(),
                    *version,
                    Some(i.sender),
                    i.anchor.height,
                    &p,
                )?;
                save_template(tree, &mut roots.registry, &t)?;
                set_value(tree, &mut roots.registry, version_key, &id)?;
                registration_burn = registration * 4 / 5;
                Some(id)
            }
            (
                Action::Call {
                    template: id,
                    slot: s,
                    public,
                    outputs,
                },
                witness,
            ) => {
                let entry = call_template.as_ref().context("missing call template")?;
                let t = &entry.template;
                ensure!(
                    public.len() == usize::from(t.public),
                    "incorrect template public inputs"
                );
                ensure!(
                    outputs.len() == usize::from(t.cells),
                    "incorrect template output count"
                );
                let old = read_cells(tree, roots.state, t, i.sender, *s)?;

                let env = Environment {
                    caller: i.sender,
                    slot: *s,
                    height: i.anchor.height,
                };
                let call = Call {
                    env,
                    context: i.action_context()?,
                    public,
                    old,
                };
                let expected = proof::state_cells(outputs)?;
                match witness {
                    ActionProof::Circuit { stark } => {
                        proof::verify_call_in(t.key, call, expected, &stark.0)?
                    }
                    ActionProof::PublicExecution => {
                        ensure!(
                            proof::evaluate(self.public_program(entry)?, call, &[])? == expected,
                            "public execution output mismatch"
                        );
                    }
                    _ => bail!("invalid template call witness"),
                }
                let owner = t.owner(i.sender);
                for (value, cell) in outputs.iter().zip(slot_span(*s, t.cells)?) {
                    set_value(tree, &mut roots.state, slot_key(*id, owner, cell), value)?;
                }
                Some(*id)
            }
            (
                Action::Bond {
                    validator_key,
                    amount,
                    possession,
                    peer,
                },
                ActionProof::None,
            ) => {
                let rules = genesis
                    .staking
                    .as_ref()
                    .context("this network has a fixed validator set")?;
                let id = validator_key.id();
                validator_key.verify(
                    staking::possession_message(parent.genesis, i.sender, id, *peer),
                    possession,
                )?;
                let existing = bond(tree, roots.state, id)?.filter(|b| b.amount.0 > 0);
                let mut record = if let Some(record) = existing {
                    ensure!(
                        record.owner == i.sender && record.exit.is_none(),
                        "bond belongs to another owner or is exiting"
                    );
                    record
                } else {
                    ensure!(
                        amount.0 >= rules.minimum_bond.0,
                        "below minimum validator bond"
                    );
                    let slots = tree.list::<Bond>("bond")?.len();
                    ensure!(
                        slots < staking::MAX_STAKERS,
                        "validator candidate registry is full"
                    );
                    Bond {
                        owner: i.sender,
                        validator_key: validator_key.clone(),
                        amount: Amount(0),
                        activates: rules.next_committee_height(i.anchor.height)?,
                        peer: *peer,
                        exit: None,
                    }
                };
                record.peer = *peer;
                record.amount.0 = record
                    .amount
                    .0
                    .checked_add(amount.0)
                    .context("bond amount overflow")?;
                sub_balance(tree, &mut roots.state, i.sender, NATIVE, amount.0)?;
                save_bond(tree, &mut roots.state, id, &record)?;
                Some(id)
            }
            (Action::Unbond { validator }, ActionProof::None) => {
                let rules = genesis
                    .staking
                    .as_ref()
                    .context("this network has a fixed validator set")?;
                let mut record =
                    bond(tree, roots.state, *validator)?.context("unknown validator bond")?;
                ensure!(
                    record.owner == i.sender && record.amount.0 > 0 && record.exit.is_none(),
                    "bond cannot exit"
                );
                let inactive_from = rules.next_committee_height(i.anchor.height)?;
                let entries: Vec<Bond> = tree.list("bond")?;
                ensure!(
                    entries
                        .iter()
                        .any(|b| b.validator_key.id() != *validator && b.active_at(inactive_from)),
                    "unbonding would leave the next committee empty"
                );
                record.exit = Some(Exit {
                    inactive_from,
                    withdraw_after: None,
                });
                save_bond(tree, &mut roots.state, *validator, &record)?;
                Some(*validator)
            }
            (Action::Withdraw { validator }, ActionProof::None) => {
                let mut record =
                    bond(tree, roots.state, *validator)?.context("unknown validator bond")?;
                let exit = record.exit.context("begin unbonding before withdrawal")?;
                ensure!(
                    record.owner == i.sender && record.amount.0 > 0,
                    "only the bond owner can withdraw the available stake"
                );
                ensure!(
                    i.anchor.height >= exit.inactive_from
                        && exit.withdraw_after.is_some_and(|unlock| time >= unlock),
                    "stake is still locked"
                );
                add_balance(tree, &mut roots.state, i.sender, NATIVE, record.amount.0)?;
                record.amount = Amount(0);
                save_bond(tree, &mut roots.state, *validator, &record)?;
                Some(*validator)
            }
            (Action::SetPolicy { policy }, ActionProof::None) => {
                if let Some(id) = policy.as_ref().and_then(|p| p.template) {
                    let t = template(tree, parent.registry_root, id)?;
                    ensure!(
                        t.public <= 13 && t.cells == 1,
                        "wallet policy needs at most 13 public inputs and one output cell"
                    );
                }
                a.policy = policy.clone();
                None
            }
            _ => bail!("transaction proof does not match the action"),
        };
        sub_balance(
            tree,
            &mut roots.state,
            i.sender,
            NATIVE,
            base + tip + registration,
        )?;
        if tip > 0 {
            add_balance(tree, &mut roots.state, address(producer), NATIVE, tip)?;
        }
        let maintenance = registration - registration_burn;
        if maintenance > 0 {
            add_balance(
                tree,
                &mut roots.state,
                genesis.maintenance,
                NATIVE,
                maintenance,
            )?;
        }
        let burned = base + registration_burn;
        a.nonce = a.nonce.checked_add(1).context("wallet nonce exhausted")?;
        for approval in &tx.approvals {
            if let Some(key) = &approval.public_key
                && registered_key(tree, roots.state, approval.key)?.is_none()
            {
                set_value(tree, &mut roots.state, signer_key(approval.key), key)?;
            }
        }
        set_value(tree, &mut roots.state, account_key(i.sender), &a)?;
        let receipt = Receipt {
            hash: i.id()?,
            height: i.anchor.height,
            sender: i.sender,
            gas_used: gas,
            fee: Amount(base + tip + registration),
            burned: Amount(burned),
            output,
            swap_output,
        };
        Ok((receipt, batched))
    }
    fn apply_send(
        &self,
        roots: &mut Roots,
        i: &Intent,
        terms: SendTerms<'_>,
        proof: &ActionProof,
        proposing: bool,
    ) -> Result<Option<Transfer>> {
        let SendTerms { to, symbol, amount } = terms;
        ensure!(to != i.sender, "cannot transfer to the sender");
        let tree = self.tree;
        token(tree, roots.state, symbol)?;
        let debit_before = balance(tree, roots.state, i.sender, symbol)?;
        let credit_before = balance(tree, roots.state, to, symbol)?;
        let (debit_after, credit_after) = match proof {
            ActionProof::Transfer(p) => (p.debit_after.0, p.credit_after.0),
            ActionProof::DeferredTransfer if proposing => (
                debit_before
                    .checked_sub(amount)
                    .context("insufficient transfer balance")?,
                credit_before
                    .checked_add(amount)
                    .context("recipient balance overflow")?,
            ),
            ActionProof::BatchTransfer {
                debit_after,
                credit_after,
            } if !proposing => (debit_after.0, credit_after.0),
            _ => bail!("wrong transfer witness for this stage"),
        };
        let t = Transfer {
            debit_before,
            amount,
            debit_after,
            credit_before,
            credit_after,
        };
        let batch = if let ActionProof::Transfer(p) = proof {
            proof::verify_transfer(i.action_context()?, t, &p.stark.0)?;
            None
        } else {
            Some(t)
        };
        set_balance(tree, &mut roots.state, i.sender, symbol, debit_after)?;
        set_balance(tree, &mut roots.state, to, symbol, credit_after)?;
        Ok(batch)
    }
}
struct SendTerms<'a> {
    to: Id,
    symbol: &'a str,
    amount: u128,
}

fn record_burns(tree: &Trie<'_>, roots: &mut Roots, receipts: &[Receipt]) -> Result<()> {
    let burned = receipts
        .iter()
        .try_fold(0u128, |total, r| total.checked_add(r.burned.0))
        .context("block burn total overflow")?;
    if burned > 0 {
        let mut native = token(tree, roots.state, NATIVE)?;
        native.supply.0 = native
            .supply
            .0
            .checked_sub(burned)
            .context("native supply below fee burn")?;
        write_token(tree, &mut roots.state, &native)?;
    }
    Ok(())
}
fn validate_transition(
    db: &Connection,
    g: &Genesis,
    parent: &Header,
    current: &ValidatorSet,
    block: &Block,
    header: Id,
) -> Result<Transition> {
    let mut roots = Roots::from(parent);
    let tree = Trie::new(db);
    tree.stage_state(&mut roots.state);
    let ex = Execution::new(&tree, g, parent, block.header.producer, block.header.time)?;
    ex.verify_batch_signatures(&block.transactions)?;
    let mut gas = 0;
    let mut receipts = Vec::new();
    let mut transfers = Vec::new();
    for tx in &block.transactions {
        let (r, batch) = ex.apply(&mut roots, tx, false)?;
        gas += r.gas_used;
        ensure!(gas <= BLOCK_GAS_LIMIT, "block gas exhaustion");
        if let Some(t) = batch {
            transfers.push(t);
        }
        receipts.push(r);
    }
    if transfers.is_empty() {
        ensure!(block.transfer_proof.is_none(), "unexpected batch proof");
    } else {
        let batch = block
            .transfer_proof
            .as_ref()
            .context("missing batch transfer proof")?;
        proof::verify_batch(
            transfer_batch_context(block.header.parent, block.header.tx_root),
            &transfers,
            &batch.0,
        )?;
    }
    record_burns(&tree, &mut roots, &receipts)?;
    let next = settle_epoch(
        &tree,
        &mut roots.state,
        g.staking.as_ref(),
        block.header.height,
        block.header.time,
        current,
    )?;
    tree.finish_state(&mut roots.state)?;
    ensure!(
        next == block.next_committee,
        "committee announcement differs from bonded state"
    );
    ensure!(
        gas == block.header.gas_used
            && roots.state == block.header.state_root
            && roots.registry == block.header.registry_root,
        "computed transition does not match the block header"
    );
    Ok(Transition {
        height: block.header.height,
        header,
        changes: tree.changes([roots.state, roots.registry]),
        receipts,
    })
}

struct AssemblyOptions {
    now: u64,
    round: u32,
    skip_invalid: bool,
}
fn body_budget(protocol: u16) -> usize {
    block_byte_limit(protocol) - 2 * proof::MAX_PROOF - MAX_CERT_BYTES - 32768
}

fn assemble(
    db: &Connection,
    g: &Genesis,
    parent: &Header,
    current: &ValidatorSet,
    key: &SigningKey,
    candidates: Vec<SignedTx>,
    options: AssemblyOptions,
) -> Result<(Block, Transition)> {
    let AssemblyOptions {
        now,
        round,
        skip_invalid,
    } = options;
    ensure!(
        skip_invalid || candidates.len() <= MAX_BLOCK_TXS,
        "too many transactions"
    );
    let mut roots = Roots::from(parent);
    let tree = Trie::new(db);
    tree.stage_state(&mut roots.state);
    let ex = Execution::new(&tree, g, parent, public(key), now)?;
    let mut chosen = Vec::new();
    let mut receipts = Vec::new();
    let mut transfers = Vec::new();
    let mut gas = 0;
    let mut bytes = 0;
    for mut tx in candidates {
        let size = encoded_len(&tx)?;
        if chosen.len() == MAX_BLOCK_TXS {
            break;
        }
        if bytes + size > body_budget(g.protocol) {
            ensure!(skip_invalid, "block body exceeds byte budget");
            continue;
        }
        let mut post = roots;
        let checkpoint = tree.checkpoint();
        let applied = ex.apply(&mut post, &tx, true).and_then(|(receipt, batch)| {
            ensure!(
                gas + receipt.gas_used <= BLOCK_GAS_LIMIT,
                "block gas exhaustion"
            );
            ensure!(
                batch.is_none() || transfers.len() < proof::MAX_BATCH_TRANSFERS,
                "too many batch transfers"
            );
            Ok((receipt, batch))
        });
        match applied {
            Ok((receipt, batch)) => {
                roots = post;
                gas += receipt.gas_used;
                bytes += size + 160;
                if let Some(t) = batch {
                    tx.action_proof = ActionProof::BatchTransfer {
                        debit_after: Amount(t.debit_after),
                        credit_after: Amount(t.credit_after),
                    };
                    transfers.push(t);
                }
                chosen.push(tx);
                receipts.push(receipt);
            }
            Err(e) if skip_invalid && e.downcast_ref::<rusqlite::Error>().is_none() => {
                tree.rollback(checkpoint);
            }
            Err(e) => return Err(e),
        }
    }
    record_burns(&tree, &mut roots, &receipts)?;
    let tx_root = tx_root(&chosen)?;
    let parent_id = parent.id()?;
    let transfer_proof = if transfers.is_empty() {
        None
    } else {
        let batch = proof::prove_batch(transfer_batch_context(parent_id, tx_root), &transfers)?;
        Some(ProofBytes(batch))
    };
    let height = parent.anchor()?.height;
    let next_committee = settle_epoch(
        &tree,
        &mut roots.state,
        g.staking.as_ref(),
        height,
        now,
        current,
    )?;
    tree.finish_state(&mut roots.state)?;
    let validators = current.id()?;
    let next_validators = next_committee
        .as_ref()
        .map(ValidatorSet::id)
        .transpose()?
        .unwrap_or(validators);
    let header = Header {
        protocol: g.protocol,
        genesis: parent.genesis,
        height: parent.anchor()?.height,
        parent: parent_id,
        time: now,
        round,
        producer: public(key),
        validators,
        next_validators,
        state_root: roots.state,
        registry_root: roots.registry,
        tx_root,
        transfer_proof_hash: transfer_proof_hash(transfer_proof.as_ref()),
        tx_count: chosen.len() as u32,
        gas_used: gas,
        base_fee: Amount(parent.child_fee()?),
    };
    header.verify_child(parent, g, current)?;
    let proposal = Some(Approval::new(key, header.proposal_message()?));
    let block = Block {
        header,
        transactions: chosen,
        transfer_proof,
        proposal,
        certificate: Vec::new(),
        final_round: None,
        next_committee,
    };
    block.check_body()?;
    let transition = Transition {
        height,
        header: block.header.id()?,
        changes: tree.changes([roots.state, roots.registry]),
        receipts,
    };
    Ok((block, transition))
}
