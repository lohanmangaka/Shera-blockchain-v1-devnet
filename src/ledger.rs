//! SQLite-backed state transitions. The write transaction includes the state, blocks and receipts.
use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    path::Path,
    rc::Rc,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    auth::{PublicKey, SigningKey},
    chain::*,
    circuit::{self, Environment, Program, STATE_CELLS},
    contract::{self, Contract},
    merkle::{
        self, Changes, Index, Nodes, Path as MerklePath, Space, StateChanges, StatePage, Trie,
    },
    proof::{self, Call, PreparedCircuit},
    staking::{self, Bond, Exit, StakeRules},
    state_proof::{contract_account, contract_key, token_count_key, token_number_key},
    storage,
    types::{Amount, GWEI, Id, NATIVE, NATIVE_ASSET, UNIT, address, decode, encode, hash, public},
};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS metadata (name TEXT PRIMARY KEY, bytes BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS blocks (height INTEGER PRIMARY KEY, bytes BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS certificates (
    height INTEGER PRIMARY KEY, bytes BLOB NOT NULL,
    handoff INTEGER NOT NULL, receipts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS certificates_handoff ON certificates(handoff, height);
CREATE TABLE IF NOT EXISTS receipts (id INTEGER PRIMARY KEY, bytes BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS receipt_index (
    part INTEGER, hash INTEGER, id INTEGER, PRIMARY KEY(part,hash,id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS votes (
    height INTEGER NOT NULL, round INTEGER NOT NULL, phase INTEGER NOT NULL, hash BLOB NOT NULL,
    PRIMARY KEY(height,round,phase)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS proposals (
    height INTEGER NOT NULL, round INTEGER NOT NULL, bytes BLOB NOT NULL, PRIMARY KEY(height,round)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS locks (height INTEGER PRIMARY KEY, bytes BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS pending (
    seq INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE, sender BLOB NOT NULL,
    nonce INTEGER NOT NULL, expires INTEGER NOT NULL, bytes BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS pending_sender ON pending(sender, nonce);
CREATE INDEX IF NOT EXISTS pending_expiry ON pending(expires);";

/// The layout of the tables. A node syncs a fresh database when it changes.
const DB_VERSION: i64 = 8;
/// Receipts in one part of their index, as a power of two. Hashes arrive in
/// random order, so a block touches most pages of the newest part. A small one
/// keeps that cheap, and old parts are dropped whole.
const PART: u32 = if cfg!(test) { 2 } else { 15 };

const KEY_CACHE: usize = 64;
/// Threads that check a batch's signatures before ordered execution.
const MAX_VERIFY_THREADS: usize = 8;
/// About four full blocks. A full pool still takes transactions that let
/// queued ones run, up to a quarter more.
const PENDING_LIMIT: i64 = 8192;
const PENDING_BYTES: i64 = 32 * 1024 * 1024;

/// How a wallet signs a batch.
#[derive(Clone, Copy, Debug)]
pub struct BatchOptions {
    /// Heights until the transactions expire.
    pub lifetime: u64,
    /// Most transactions in the batch. A batch of at most one block must
    /// also fit one block's bytes.
    pub limit: usize,
    /// Fee cap per gas. `None` uses twice the next base fee.
    pub fee_cap: Option<Amount>,
}

/// One contract call in a signed batch. The caller supplies wallet indices,
/// never wallet names or secret key paths.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractCall {
    #[serde(default)]
    pub signer: usize,
    #[serde(default)]
    pub args: Vec<Amount>,
    #[serde(default)]
    pub accounts: Vec<Id>,
    #[serde(default)]
    pub deposits: Vec<Deposit>,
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
/// The state and registry roots that a header commits.
fn roots(h: &Header) -> [Id; 2] {
    [h.state_root, h.registry_root]
}
/// The pending pool had no room. A peer can offer the transaction again later.
#[derive(Debug)]
struct PoolFull;
impl std::fmt::Display for PoolFull {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("pending pool is full")
    }
}
impl std::error::Error for PoolFull {}
/// A database failure stops the node. Every other action error is a
/// deterministic failure that the block records and charges.
fn is_fatal(e: &anyhow::Error) -> bool {
    e.chain()
        .any(|cause| cause.is::<rusqlite::Error>() || cause.is::<merkle::Damaged>())
}
fn get_value<T: DeserializeOwned>(tree: &Trie<'_>, key: Id) -> Result<Option<T>> {
    tree.get(Space::State, key)?.map(|b| decode(&b)).transpose()
}
fn set_value<T: Serialize>(tree: &Trie<'_>, key: Id, value: &T) -> Result<()> {
    tree.set(Space::State, key, encode(value)?);
    Ok(())
}

pub use crate::state_proof::{account_key, balance_key, signer_key, token_key};

fn registered_key(tree: &Trie<'_>, id: Id) -> Result<Option<PublicKey>> {
    get_value(tree, signer_key(id))
}
pub fn slot_key(template: Id, owner: Id, slot: u64) -> Id {
    hash(
        "Shera v1 circuit state key",
        &[&template.0, &owner.0, &slot.to_le_bytes()],
    )
}
fn balance(tree: &Trie<'_>, a: Id, asset: u64) -> Result<u128> {
    Ok(get_value::<Amount>(tree, balance_key(a, asset))?
        .unwrap_or_default()
        .0)
}
fn set_balance(tree: &Trie<'_>, a: Id, asset: u64, n: u128) -> Result<()> {
    set_value(tree, balance_key(a, asset), &Amount(n))
}
fn add_balance(tree: &Trie<'_>, a: Id, asset: u64, n: u128) -> Result<()> {
    let value = balance(tree, a, asset)?
        .checked_add(n)
        .context("balance overflow")?;
    set_balance(tree, a, asset, value)
}
fn sub_balance(tree: &Trie<'_>, a: Id, asset: u64, n: u128) -> Result<()> {
    let Some(value) = balance(tree, a, asset)?.checked_sub(n) else {
        bail!("insufficient {} balance", symbol(tree, asset)?);
    };
    set_balance(tree, a, asset, value)
}
fn account(tree: &Trie<'_>, a: Id) -> Result<Account> {
    Ok(get_value(tree, account_key(a))?.unwrap_or_default())
}
fn token(tree: &Trie<'_>, symbol: &str) -> Result<Token> {
    get_value(tree, token_key(symbol))?.with_context(|| format!("unknown token {symbol}"))
}
fn symbol(tree: &Trie<'_>, asset: u64) -> Result<String> {
    get_value(tree, token_number_key(asset))?
        .with_context(|| format!("unknown asset number {asset}"))
}
fn write_token(tree: &Trie<'_>, t: &Token) -> Result<()> {
    set_value(tree, token_key(&t.symbol), t)?;
    set_value(tree, token_number_key(t.number), &t.symbol)?;
    tree.record("token", t.symbol.clone(), t)
}
/// A template in the parent block's registry. No transaction can use one
/// that its own block deploys.
fn template(tree: &Trie<'_>, id: Id) -> Result<Template> {
    let bytes = tree
        .parent(Space::Registry, id)?
        .with_context(|| format!("unknown template {id}"))?;
    decode(&bytes)
}
fn slot(tree: &Trie<'_>, t: &Template, caller: Id, slot: u64) -> Result<u64> {
    Ok(get_value(tree, slot_key(t.id, t.owner(caller), slot))?.unwrap_or_default())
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
fn read_cells(tree: &Trie<'_>, t: &Template, caller: Id, base: u64) -> Result<[u64; STATE_CELLS]> {
    let mut cells = [0; STATE_CELLS];
    for (dst, slot_id) in cells.iter_mut().zip(slot_span(base, t.cells)?) {
        *dst = slot(tree, t, caller, slot_id)?;
    }
    Ok(cells)
}
fn resolve_program(tree: &Trie<'_>, source: &str) -> Result<Program> {
    // A registered callee only points to templates that already existed on deployment.
    // Bound both recursion and total expansion when rebuilding reusable prover data.
    fn resolve(
        tree: &Trie<'_>,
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
            let callee = template(tree, id)?;
            ensure!(
                callee.kind != Kind::Contract,
                "TEMPLATE_CALL needs a private template"
            );
            resolve(tree, &callee.source, depth + 1, budget)
        })
    }
    resolve(
        tree,
        source,
        0,
        &std::cell::Cell::new(circuit::MAX_SOURCE * 16),
    )
}
fn save_template(tree: &Trie<'_>, t: &Template) -> Result<()> {
    tree.set(Space::Registry, t.id, encode(t)?);
    tree.record("template", t.id.to_string(), t)
}
pub fn bond_key(validator: Id) -> Id {
    hash("Shera v2 validator bond", &[&validator.0])
}
/// Holds the sorted keys of every bond with a positive amount. Elections
/// read it from authenticated state, so a snapshot carries it.
pub fn bond_index_key() -> Id {
    hash("Shera v4 bond index", &[])
}
fn bond(tree: &Trie<'_>, validator: Id) -> Result<Option<Bond>> {
    get_value(tree, bond_key(validator))
}
fn bond_index(tree: &Trie<'_>) -> Result<Vec<Id>> {
    Ok(get_value(tree, bond_index_key())?.unwrap_or_default())
}
fn bonds_in_state(tree: &Trie<'_>) -> Result<Vec<Bond>> {
    bond_index(tree)?
        .into_iter()
        .map(|id| bond(tree, id)?.context("bond index names a missing bond"))
        .collect()
}
fn save_bond(tree: &Trie<'_>, key: Id, record: &Bond) -> Result<()> {
    set_value(tree, bond_key(key), record)?;
    let mut index = bond_index(tree)?;
    match (record.amount.0 > 0, index.binary_search(&key)) {
        (true, Err(at)) => index.insert(at, key),
        (false, Ok(at)) => {
            index.remove(at);
        }
        _ => return Ok(()),
    }
    set_value(tree, bond_index_key(), &index)
}
fn settle_epoch(
    tree: &Trie<'_>,
    rules: Option<&StakeRules>,
    height: u64,
    time: u64,
    current: &ValidatorSet,
) -> Result<Option<ValidatorSet>> {
    let Some(rules) = rules.filter(|r| r.epoch_ends_at(height)) else {
        return Ok(None);
    };
    let target = height.checked_add(1).context("stake height exhausted")?;
    let mut entries = bonds_in_state(tree)?;
    for entry in &mut entries {
        if let Some(exit) = &mut entry.exit
            && exit.inactive_from == target
            && exit.withdraw_after.is_none()
        {
            exit.withdraw_after = Some(
                time.checked_add(rules.withdrawal_delay_ms)
                    .context("withdrawal timestamp overflows")?,
            );
            save_bond(tree, entry.validator_key.id(), entry)?;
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
/// Registry metadata for a deployment. Private kinds carry a STARK key.
struct Registration<'a> {
    source: &'a str,
    kind: Kind,
    name: &'a str,
    version: u32,
    creator: Option<Id>,
    height: u64,
}
impl Registration<'_> {
    fn private(&self, program: &Program) -> Result<Template> {
        Ok(Template {
            id: Template::address(self.kind, self.source),
            name: self.name.to_owned(),
            version: self.version,
            creator: self.creator,
            height: self.height,
            source: self.source.to_owned(),
            kind: self.kind,
            key: Some(proof::verification_key(program)?),
            steps: program.len() as u16,
            public: program.public_inputs() as u8,
            private: program.private_inputs() as u8,
            cells: program.state_cells() as u8,
        })
    }
    fn contract(&self, code: &Contract) -> Template {
        Template {
            id: Template::address(Kind::Contract, self.source),
            name: self.name.to_owned(),
            version: self.version,
            creator: self.creator,
            height: self.height,
            source: self.source.to_owned(),
            kind: Kind::Contract,
            key: None,
            steps: code.len() as u16,
            public: 0,
            private: 0,
            cells: 0,
        }
    }
}
fn find_metadata<T: DeserializeOwned>(db: &Connection, name: &str) -> Result<Option<T>> {
    let bytes: Option<Vec<u8>> = db
        .query_row("SELECT bytes FROM metadata WHERE name=?", [name], |row| {
            row.get(0)
        })
        .optional()?;
    bytes.map(|b| Ok(serde_json::from_slice(&b)?)).transpose()
}
fn metadata<T: DeserializeOwned>(db: &Connection, name: &str) -> Result<T> {
    find_metadata(db, name)?.with_context(|| format!("the database has no {name} record"))
}
fn set_metadata<T: Serialize>(db: &Connection, name: &str, data: &T) -> Result<()> {
    db.execute("INSERT INTO metadata(name,bytes) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET bytes=excluded.bytes",
        params![name,serde_json::to_vec(data)?])?;
    Ok(())
}

/// A database that is still downloading its state is not a ledger yet.
fn ensure_complete(db: &Connection) -> Result<()> {
    ensure!(
        find_metadata::<Progress>(db, "import")?.is_none(),
        "this database is still downloading its state. Continue with `node snapshot`"
    );
    Ok(())
}

fn stored_header(db: &Connection, height: u64) -> Result<Option<Header>> {
    if height == 0 {
        let genesis: Option<Block> = load_row(db, "SELECT bytes FROM blocks WHERE height=?", 0)?;
        return Ok(genesis.map(|b| b.header));
    }
    let row: Option<CertifiedHeader> = load_row(
        db,
        "SELECT bytes FROM certificates WHERE height=?",
        i64::try_from(height)?,
    )?;
    Ok(row.map(|r| r.header))
}

pub struct Ledger {
    db: Connection,
    genesis: Genesis,
    id: Id,
    prepared: RefCell<VecDeque<(Id, Arc<PreparedCircuit>)>>,
    transitions: Arc<TransitionCache>,
    index: Arc<Index>,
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
        index: &Index,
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
            db, index, genesis, parent, current, block, header,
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
        Self::create(path, genesis, None)
    }
    /// Create a chain's database, or reopen it. One that downloads its state
    /// from height `import` on stays marked until the state is complete.
    fn create(path: &Path, genesis: Genesis, import: Option<u64>) -> Result<Self> {
        genesis.validate()?;
        let id = genesis.id()?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let mut db =
            Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        setup(&db)?;
        let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
        let tables: i64 = db.query_row("SELECT COUNT(*) FROM sqlite_schema", [], |r| r.get(0))?;
        ensure!(
            version == DB_VERSION || (version, tables) == (0, 0),
            "this file holds another database or storage format. Sync a new one from a peer"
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
            match import {
                None => ensure_complete(&tx)?,
                Some(_) => ensure!(
                    find_metadata::<Progress>(&tx, "import")?.is_some(),
                    "a snapshot needs a new database"
                ),
            }
        } else {
            if let Some(from) = import {
                set_metadata(&tx, "import", &Progress::new(from))?;
            }
            let tree = Trie::new(&tx);
            for validator in &genesis.validators {
                set_value(&tree, signer_key(validator.key), &validator.public_key)?;
            }
            write_token(&tree, &Token::native())?;
            set_value(&tree, token_count_key(), &1u64)?;
            for (a, n) in &genesis.allocations {
                set_balance(&tree, *a, NATIVE_ASSET, n.0)?;
            }
            let committee = genesis.committee();
            let set_id = committee.id()?;
            if genesis.staking.is_some() {
                for v in &committee.members {
                    let owner = address(v.key);
                    let locked = u128::from(v.power) * UNIT;
                    sub_balance(&tree, owner, NATIVE_ASSET, locked)?;
                    let b = Bond {
                        owner,
                        validator_key: v.public_key.clone(),
                        amount: Amount(locked),
                        peer: v.peer,
                        activates: 0,
                        exit: None,
                    };
                    save_bond(&tree, v.key, &b)?;
                }
            }
            set_metadata(&tx, "committee", &committee)?;
            for &(name, code) in BOOTSTRAP {
                let program = resolve_program(&tree, code)?;
                let t = Registration {
                    source: code,
                    kind: Kind::Account,
                    name,
                    version: 1,
                    creator: None,
                    height: 0,
                }
                .private(&program)?;
                save_template(&tree, &t)?;
            }
            let changes = tree.finish(&Nodes::default())?;
            changes.apply(&tx, None)?;
            let [state_root, registry_root] = changes.roots;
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
                state_root,
                registry_root,
                tx_root: tx_root(&[])?,
                receipt_root: receipt_root(&[])?,
                tx_count: 0,
                gas_used: 0,
                base_fee: Amount(GWEI),
            };
            store_block(
                &tx,
                &Block {
                    header,
                    transactions: Vec::new(),
                    proposal: None,
                    certificate: Vec::new(),
                    final_round: None,
                    next_committee: None,
                },
            )?;
            set_metadata(&tx, "genesis", &genesis)?;
        }
        tx.pragma_update(None, "user_version", DB_VERSION)?;
        tx.commit()?;
        Ok(Self {
            db,
            genesis,
            id,
            prepared: RefCell::default(),
            transitions: Arc::default(),
            index: Arc::default(),
        })
    }
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_shared(path, Arc::default(), Arc::default())
    }
    pub(crate) fn open_worker(&self, path: &Path) -> Result<Self> {
        Self::open_shared(path, self.transitions.clone(), self.index.clone())
    }
    fn open_shared(
        path: &Path,
        transitions: Arc<TransitionCache>,
        index: Arc<Index>,
    ) -> Result<Self> {
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .with_context(|| format!("opening {} (run shera init first)", path.display()))?;
        setup(&db)?;
        let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
        ensure!(
            version == DB_VERSION,
            "database is uninitialized or has another storage format"
        );
        ensure_complete(&db)?;
        let genesis: Genesis = metadata(&db, "genesis")?;
        genesis.validate()?;
        let id = genesis.id()?;
        Ok(Self {
            db,
            genesis,
            id,
            prepared: RefCell::default(),
            transitions,
            index,
        })
    }
    pub fn genesis(&self) -> &Genesis {
        &self.genesis
    }
    /// The chain identifier every transaction signs.
    pub fn id(&self) -> Id {
        self.id
    }
    pub fn head(&self) -> Result<Header> {
        metadata(&self.db, "head")
    }
    /// Read the head's entries in one transaction.
    fn read<T>(&self, query: impl FnOnce(&Trie<'_>) -> Result<T>) -> Result<T> {
        let db = self.db.unchecked_transaction()?;
        query(&Trie::new(&db))
    }
    /// The head with the nodes of its trees, in one transaction.
    fn trees(&self) -> Result<(Transaction<'_>, Header, Arc<Nodes>)> {
        let mut index = self.index.hold()?;
        let db = self.db.unchecked_transaction()?;
        let head: Header = metadata(&db, "head")?;
        let nodes = index.at(&db, head.height, roots(&head))?;
        Ok((db, head, nodes))
    }
    /// Read the nodes of both trees into memory. The first block or proof
    /// otherwise does so, which takes a while once the state is large.
    pub fn load_index(&self) -> Result<()> {
        self.trees().map(drop)
    }
    /// Keep the bodies and receipts of this many recent blocks from now on, and
    /// delete older ones. This is local and never changes block validity.
    pub fn retain_blocks(&mut self, count: u64) -> Result<()> {
        ensure!(count > 0, "keep at least one finalized block");
        let db = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let head: Header = metadata(&db, "head")?;
        set_metadata(&db, "body_window", &count)?;
        expire(&db, head.height, count)?;
        db.commit()?;
        Ok(())
    }
    pub fn light_checkpoint(&self) -> Result<crate::light::LightClient> {
        let snapshot = self.db.unchecked_transaction()?;
        let initial = stored_header(&snapshot, 0)?.context("missing genesis block")?;
        let checkpoint = crate::light::LightClient {
            genesis: self.genesis.clone(),
            genesis_hash: initial.id()?,
            header: metadata(&snapshot, "head")?,
            committee: metadata(&snapshot, "committee")?,
            last: None,
        };
        checkpoint.check_checkpoint()?;
        Ok(checkpoint)
    }
    pub fn committee(&self) -> Result<ValidatorSet> {
        metadata(&self.db, "committee")
    }
    pub fn bond(&self, id: Id) -> Result<Option<Bond>> {
        self.read(|tree| bond(tree, id))
    }
    pub fn bonds(&self) -> Result<Vec<Bond>> {
        self.read(bonds_in_state)
    }
    pub fn block(&self, height: u64) -> Result<Option<Block>> {
        if height == 0 {
            return load_row(&self.db, "SELECT bytes FROM blocks WHERE height=?", 0);
        }
        let mut query = self.db.prepare_cached(
            "SELECT c.bytes, b.bytes FROM blocks b JOIN certificates c USING(height) WHERE b.height=?",
        )?;
        let mut rows = query.query([i64::try_from(height)?])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let cert: CertifiedHeader = decode(row.get_ref(0)?.as_blob()?)?;
        Ok(Some(storage::block(cert, row.get_ref(1)?.as_blob()?)?))
    }
    pub(crate) fn certified_headers(&self, start: u64, count: u64) -> Result<Vec<CertifiedHeader>> {
        ensure!(
            start > 0 && (1..=crate::transport::HEADERS_PER_PAGE).contains(&count),
            "invalid header range"
        );
        let mut statement = self.db.prepare_cached(
            "SELECT bytes FROM certificates WHERE height>=? ORDER BY height LIMIT ?",
        )?;
        let mut rows = statement.query(params![i64::try_from(start)?, i64::try_from(count)?])?;
        let mut headers = Vec::with_capacity(count as usize);
        while let Some(row) = rows.next()? {
            headers.push(decode(row.get_ref(0)?.as_blob()?)?);
        }
        Ok(headers)
    }
    /// Certified headers that hand off the committee, after a height.
    pub(crate) fn handoffs(&self, after: u64, count: u64) -> Result<Vec<CertifiedHeader>> {
        ensure!(
            (1..=crate::transport::HANDOFFS_PER_PAGE).contains(&count),
            "invalid handoff range"
        );
        let mut statement = self.db.prepare_cached(
            "SELECT bytes FROM certificates WHERE handoff=1 AND height>? ORDER BY height LIMIT ?",
        )?;
        let mut rows = statement.query(params![i64::try_from(after)?, i64::try_from(count)?])?;
        let mut headers = Vec::with_capacity(count as usize);
        while let Some(row) = rows.next()? {
            headers.push(decode(row.get_ref(0)?.as_blob()?)?);
        }
        Ok(headers)
    }
    pub fn receipt(&self, id: Id) -> Result<Option<Receipt>> {
        read_receipt(&self.db, id)
    }
    pub(crate) fn receipts(&self, ids: &[Id]) -> Result<Vec<Option<Receipt>>> {
        ensure!(ids.len() <= MAX_BLOCK_TXS, "too many receipt lookups");
        let db = self.db.unchecked_transaction()?;
        ids.iter().map(|&id| read_receipt(&db, id)).collect()
    }
    pub fn account(&self, a: Id) -> Result<Account> {
        self.read(|tree| account(tree, a))
    }
    /// The next nonce for a sender, after its finalized and locally pending transactions.
    pub fn next_nonce(&self, sender: Id) -> Result<u64> {
        let finalized = self.account(sender)?.nonce;
        let pending: Option<i64> = self.db.query_row(
            "SELECT MAX(nonce) FROM pending WHERE sender=?",
            [sender],
            |r| r.get(0),
        )?;
        Ok(match pending {
            Some(n) => finalized.max(u64::try_from(n)? + 1),
            None => finalized,
        })
    }
    pub fn balance(&self, a: Id, symbol: &str) -> Result<u128> {
        self.read(|tree| match get_value::<Token>(tree, token_key(symbol))? {
            Some(asset) => balance(tree, a, asset.number),
            None => Ok(0),
        })
    }
    pub fn token(&self, symbol: &str) -> Result<Token> {
        self.read(|tree| token(tree, symbol))
    }
    pub fn tokens(&self) -> Result<Vec<Token>> {
        merkle::list(&self.db, "token")
    }
    pub fn templates(&self) -> Result<Vec<Template>> {
        merkle::list(&self.db, "template")
    }
    pub fn template(&self, id: Id) -> Result<Template> {
        self.read(|tree| template(tree, id))
    }
    /// Compile private template source against the current registry.
    pub fn compile(&self, source: &str) -> Result<Program> {
        self.read(|tree| resolve_program(tree, source))
    }
    pub fn slot(&self, id: Id, caller: Id, key: u64) -> Result<u64> {
        self.read(|tree| slot(tree, &template(tree, id)?, caller, key))
    }
    /// A contract storage value, global when `owner` is None.
    pub fn contract_value(&self, contract: Id, owner: Option<Id>, key: u128) -> Result<u128> {
        let key = contract_key(contract, owner, key);
        let value: Option<Amount> = self.read(|tree| get_value(tree, key))?;
        Ok(value.unwrap_or_default().0)
    }
    /// A Merkle path at a height, if every later change is still stored.
    pub fn path(&self, height: u64, key: Id, registry: bool) -> Result<MerklePath> {
        self.path_within(height, key, registry, usize::MAX)
    }
    /// The same for a peer. Rebuilding an older height stops after about
    /// `budget` bytes of changes.
    pub(crate) fn path_within(
        &self,
        height: u64,
        key: Id,
        registry: bool,
        budget: usize,
    ) -> Result<MerklePath> {
        let (db, _, nodes) = self.trees()?;
        let header = stored_header(&db, height)?.context("header not found")?;
        let past = nodes.rebuild(&db, height, budget)?;
        ensure!(
            past.roots == roots(&header),
            "the stored changes do not lead back to height {height}"
        );
        let space = if registry {
            Space::Registry
        } else {
            Space::State
        };
        nodes.prove(&db, &past, space, key)
    }
    /// Part of a tree at the head, for a joining node.
    pub fn page(&self, space: Space, start: u64) -> Result<(Header, StatePage)> {
        let (db, head, nodes) = self.trees()?;
        let page = nodes.page(&db, space, start)?;
        Ok((head, page))
    }
    /// What blocks after a height changed, for a joining node.
    pub fn changes(&self, after: u64) -> Result<(Header, StateChanges)> {
        let db = self.db.unchecked_transaction()?;
        let head: Header = metadata(&db, "head")?;
        let changes = merkle::changes_after(&db, after, head.height)?;
        Ok((head, changes))
    }
    fn prepared(&self, tree: &Trie<'_>, t: &Template) -> Result<Arc<PreparedCircuit>> {
        let mut cache = self.prepared.borrow_mut();
        if let Some(i) = cache.iter().position(|(id, _)| *id == t.id) {
            let entry = cache.remove(i).expect("cached position exists");
            let result = entry.1.clone();
            cache.push_back(entry);
            return Ok(result);
        }
        ensure!(t.kind != Kind::Contract, "contracts have no circuit");
        let program = resolve_program(tree, &t.source)?;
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
            Some(setup.key()) == t.key,
            "local compiler disagrees with the registered key"
        );
        cache.push_back((t.id, setup.clone()));
        Ok(setup)
    }
    /// Prepare a complete, signed envelope from a consistent snapshot of the current head.
    /// A private call proves its transition from the cells it reads now.
    pub fn prove_transaction(
        &self,
        mut intent: Intent,
        keys: &[&SigningKey],
        witness: &[u64],
        policy_witness: &[u64],
    ) -> Result<SignedTx> {
        let db = self.db.unchecked_transaction()?;
        let tree = Trie::new(&db);
        ensure!(intent.chain == self.id, "transaction names another chain");
        intent.action.validate_shape()?;
        // The output is part of the signed intent, so evaluate it before deriving the transcript.
        let caller = intent.sender;
        let height = intent.expires;
        let prepared = if let Action::Call {
            template: id,
            slot: s,
            public,
            outputs,
        } = &mut intent.action
        {
            let t = template(&tree, *id)?;
            let p = self.prepared(&tree, &t)?;
            let old = read_cells(&tree, &t, caller, *s)?;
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
            ensure!(witness.is_empty(), "only private calls accept a witness");
            None
        };
        let action_proof = match &intent.action {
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
        let a = account(&tree, intent.sender)?;
        let policy_proof = if let Some(template_id) = a.policy.as_ref().and_then(|p| p.template) {
            let t = template(&tree, template_id)?;
            let p = self.prepared(&tree, &t)?;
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
            let approval = if registered_key(&tree, approval.key)?.is_some() {
                approval
            } else {
                approval.with_public_key(key)
            };
            tx.approvals.push(approval);
        }
        tx.approvals.sort_by_key(|a| a.key);
        tx.verify_approvals(&a, |id| registered_key(&tree, id))?;
        Ok(tx)
    }
    /// Execute an unsigned intent against the current head and discard the
    /// result. Wallets use it to preview contract outputs and estimate gas.
    pub fn simulate(&self, intent: Intent) -> Result<Receipt> {
        ensure!(
            !matches!(intent.action, Action::Call { .. }),
            "prove a private call instead of simulating it"
        );
        let db = self.db.unchecked_transaction()?;
        let tree = Trie::new(&db);
        let head: Header = metadata(&db, "head")?;
        let time = next_time(&self.genesis, &head)?;
        let ex = Execution::new(&tree, &self.genesis, self.id, &head, Id::default(), time)?;
        let sender = account(&tree, intent.sender)?;
        let tx = SignedTx {
            intent,
            approvals: Vec::new(),
            action_proof: ActionProof::None,
            policy_proof: None,
        };
        tx.intent.action.validate_shape()?;
        ex.execute(&tx, sender)
    }
    /// Sign a batch of contract calls. Validators compute every result, so
    /// the wallet only assigns consecutive nonces per signer.
    pub fn sign_contract_calls(
        &self,
        contract: Id,
        keys: &[SigningKey],
        calls: Vec<ContractCall>,
        gas_limit: u64,
        options: BatchOptions,
    ) -> Result<Vec<SignedTx>> {
        let actions = calls
            .into_iter()
            .map(|call| {
                let action = Action::Invoke {
                    contract,
                    args: call.args,
                    accounts: call.accounts,
                    deposits: call.deposits,
                };
                (call.signer, action, gas_limit)
            })
            .collect();
        self.sign_actions(keys, actions, options)
    }
    /// Sign actions from several local keys, each a signer index, an action
    /// and a gas limit. Nonces continue from each sender's account and
    /// pending transactions. A batch of at most one block must also fit one
    /// block's bytes. A larger limit is for exports that are submitted in
    /// parts.
    pub fn sign_actions(
        &self,
        keys: &[SigningKey],
        actions: Vec<(usize, Action, u64)>,
        options: BatchOptions,
    ) -> Result<Vec<SignedTx>> {
        let BatchOptions {
            lifetime,
            limit,
            fee_cap,
        } = options;
        ensure!((1..=limit).contains(&actions.len()), "invalid batch size");
        let db = self.db.unchecked_transaction()?;
        let head: Header = metadata(&db, "head")?;
        let tree = Trie::new(&db);
        let fee_cap = match fee_cap {
            Some(cap) => cap,
            None => Amount(
                head.child_fee()?
                    .checked_mul(2)
                    .context("fee cap overflow")?,
            ),
        };
        let expires = head
            .height
            .checked_add(lifetime.clamp(1, MAX_LIFETIME))
            .context("expiry overflow")?;
        // Read each sender once: its policy, next nonce and key registration.
        struct Signer {
            nonce: u64,
            include_key: bool,
        }
        let mut signers: HashMap<Id, Signer> = HashMap::new();
        let mut batch = Vec::with_capacity(actions.len());
        let mut signing = Vec::with_capacity(actions.len());
        for (index, action, gas_limit) in actions {
            let key = keys.get(index).context("unknown signer index")?;
            // The action's gas plus what this signer's signature costs.
            let gas_limit = gas_limit + scheme_gas(key.scheme());
            ensure!(
                gas_limit <= BLOCK_GAS_LIMIT,
                "gas limit exceeds the block limit"
            );
            let key_id = public(key);
            let sender = address(key_id);
            let signer = match signers.entry(sender) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let state = account(&tree, sender)?;
                    if let Some(policy) = &state.policy {
                        ensure!(
                            policy.threshold == 1
                                && policy.template.is_none()
                                && policy.keys.binary_search(&key_id).is_ok(),
                            "batch signer cannot satisfy wallet policy"
                        );
                    }
                    let pending: Option<i64> = db.query_row(
                        "SELECT MAX(nonce) FROM pending WHERE sender=?",
                        [sender],
                        |r| r.get(0),
                    )?;
                    let nonce = match pending {
                        Some(n) => state.nonce.max(u64::try_from(n)? + 1),
                        None => state.nonce,
                    };
                    let include_key = registered_key(&tree, key_id)?.is_none();
                    entry.insert(Signer { nonce, include_key })
                }
            };
            action.validate_shape()?;
            batch.push(SignedTx {
                intent: Intent {
                    chain: self.id,
                    sender,
                    nonce: signer.nonce,
                    expires,
                    gas_limit,
                    fee_cap,
                    tip: Amount(0),
                    action,
                },
                approvals: Vec::new(),
                action_proof: ActionProof::None,
                policy_proof: None,
            });
            signer.nonce += 1;
            signing.push((key, signer.include_key));
        }
        drop(tree);
        drop(db);
        let budget = if limit > MAX_BLOCK_TXS {
            usize::MAX
        } else {
            body_budget()
        };
        sign_ordered_batch(&mut batch, &signing, budget)?;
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
        let height = i64::try_from(parent.next_height()?)?;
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
        let (mut block, transition) = assemble(
            &db,
            &self.index,
            &self.genesis,
            self.id,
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
        finalize(db, &self.index, &block, &transition)?;
        self.transitions.finalized(block.header.height);
        Ok(Some((block, transition.receipts)))
    }
    pub fn locked(&self) -> Result<Option<LockedBlock>> {
        let height = i64::try_from(self.head()?.next_height()?)?;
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
        let height = parent.next_height()?;
        ensure!(
            public(key) == current.leader(height, round),
            "this validator is outside its round"
        );
        let h = i64::try_from(height)?;
        let cached: Option<RoundProposal> = db
            .query_row(
                "SELECT bytes FROM proposals WHERE height=? AND round=?",
                params![h, round],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?
            .map(|bytes| decode(&bytes))
            .transpose()?;
        if let Some(proposal) = cached {
            return Ok(proposal);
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
                &self.index,
                &self.genesis,
                self.id,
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
            executed = Some(transition);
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
            params![h, round, encode(&proposal)?],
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
                .check(&db, &self.index, &self.genesis, &parent, &current, block)?;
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
                self.transitions.check(
                    &db,
                    &self.index,
                    &self.genesis,
                    &parent,
                    &current,
                    block,
                )?;
            }
            let locked = LockedBlock {
                block: block.clone(),
                prevotes: prevotes.clone(),
            };
            db.execute("INSERT INTO locks(height,bytes) VALUES(?,?) ON CONFLICT(height) DO UPDATE SET bytes=excluded.bytes",
                params![height,encode(&locked)?])?;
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
            // A pruned header leaves nothing to compare. The block is final either way.
            if let Some(stored) = stored_header(&db, block.header.height)? {
                ensure!(
                    stored == block.header,
                    "block conflicts with finalized history"
                );
            }
            return Ok(());
        }
        let current: ValidatorSet = metadata(&db, "committee")?;
        block.verify_certified(&parent, &self.genesis, &current)?;
        let transition =
            self.transitions
                .check(&db, &self.index, &self.genesis, &parent, &current, block)?;
        finalize(db, &self.index, block, &transition)?;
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
        Ok(self.admit(txs, false)?.0)
    }
    /// Identifiers of every pending transaction, oldest first.
    pub fn pending_ids(&self) -> Result<Vec<Id>> {
        let mut statement = self
            .db
            .prepare_cached("SELECT id FROM pending ORDER BY seq")?;
        let ids = statement
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<Id>>>()?;
        Ok(ids)
    }
    /// Pending transactions by intent identifier, in the order asked.
    pub fn pending_by_ids(&self, ids: &[Id]) -> Result<Vec<Option<SignedTx>>> {
        let mut lookup = self
            .db
            .prepare_cached("SELECT bytes FROM pending WHERE id=?")?;
        let mut found = Vec::with_capacity(ids.len());
        for id in ids {
            let bytes: Option<Vec<u8>> = lookup.query_row([*id], |r| r.get(0)).optional()?;
            found.push(bytes.map(|b| decode(&b)).transpose()?);
        }
        Ok(found)
    }
    /// Admit transactions from a peer, skipping invalid ones. Returns the
    /// positions the full pool had no room for.
    pub(crate) fn import_pending(&mut self, txs: &[SignedTx]) -> Result<Vec<usize>> {
        Ok(self.admit(txs, true)?.1)
    }
    /// The identifiers admitted or already pending, and with `skip_invalid`
    /// the positions refused only because the pool was full.
    fn admit(&mut self, txs: &[SignedTx], skip_invalid: bool) -> Result<(Vec<Id>, Vec<usize>)> {
        ensure!(
            txs.len() <= PENDING_LIMIT as usize,
            "too many pending transactions"
        );
        if txs.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        let db = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut ids = Vec::with_capacity(txs.len());
        let mut refused = Vec::new();
        {
            let head: Header = metadata(&db, "head")?;
            let next = head.next_height()?;
            let fee = head.child_fee()?;
            let tree = Trie::new(&db);
            let ex = Execution::new(
                &tree,
                &self.genesis,
                self.id,
                &head,
                Id::default(),
                head.time,
            )?;
            let (mut count, mut len): (i64, i64) = db.query_row(
                "SELECT count(*), COALESCE(sum(length(bytes)),0) FROM pending",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let mut lookup = db.prepare_cached("SELECT bytes FROM pending WHERE id=?")?;
            let mut queued_above = db.prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM pending WHERE sender=? AND nonce>?)",
            )?;
            let mut insert = db.prepare_cached(
                "INSERT INTO pending(id,sender,nonce,expires,bytes) VALUES(?,?,?,?,?)",
            )?;
            ex.verify_batch_signatures(txs, !skip_invalid)?;
            for (index, tx) in txs.iter().enumerate() {
                let checked = (|| -> Result<_> {
                    let i = &tx.intent;
                    ensure!(i.chain == self.id, "transaction names another chain");
                    ensure!(
                        i.expires >= next && i.expires <= head.height.saturating_add(MAX_LIFETIME),
                        "transaction expiry outside the admission window"
                    );
                    let bytes = encode(tx)?;
                    ensure!(bytes.len() <= MAX_TX_BYTES, "transaction above byte limit");
                    let id = i.id()?;
                    let prior: Option<Vec<u8>> = lookup.query_row([id], |r| r.get(0)).optional()?;
                    if prior.as_deref() == Some(bytes.as_slice()) {
                        return Ok((id, None));
                    }
                    i.action.validate_shape()?;
                    let acct = account(&tree, i.sender)?;
                    tx.verify_approvals(&acct, |key| ex.parent_key(key))?;
                    ensure!(
                        i.nonce >= acct.nonce && i.nonce - acct.nonce <= MAX_BLOCK_TXS as u64,
                        "transaction nonce outside pending window"
                    );
                    ensure!(
                        i.fee_cap.0 >= fee && i.gas_limit <= BLOCK_GAS_LIMIT,
                        "invalid fee or gas limit"
                    );
                    if prior.is_some() {
                        return Ok((id, None));
                    }
                    // A full pool still takes a sender's next transaction, or one
                    // that fills a gap below its queued transactions. Without them
                    // the queued ones could never run and the pool would not drain.
                    let unblocks = i.nonce == acct.nonce
                        || queued_above
                            .query_row(params![i.sender, i64::try_from(i.nonce)?], |r| {
                                r.get::<_, bool>(0)
                            })?;
                    let (most, most_bytes) = if unblocks {
                        (
                            PENDING_LIMIT + PENDING_LIMIT / 4,
                            PENDING_BYTES + PENDING_BYTES / 4,
                        )
                    } else {
                        (PENDING_LIMIT, PENDING_BYTES)
                    };
                    if count >= most || len + bytes.len() as i64 > most_bytes {
                        return Err(PoolFull.into());
                    }
                    Ok((id, Some(bytes)))
                })();
                match checked {
                    Ok((id, bytes)) => {
                        if let Some(bytes) = bytes {
                            insert.execute(params![
                                id,
                                tx.intent.sender,
                                i64::try_from(tx.intent.nonce)?,
                                i64::try_from(tx.intent.expires)?,
                                &bytes
                            ])?;
                            count += 1;
                            len += bytes.len() as i64;
                        }
                        ids.push(id);
                    }
                    Err(e) if skip_invalid && !is_fatal(&e) => {
                        if e.is::<PoolFull>() {
                            refused.push(index);
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        db.commit()?;
        Ok((ids, refused))
    }
}
/// How far a joining node got.
#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
struct Progress {
    /// The next page, or `None` once both trees are complete.
    next: Option<(Space, u64)>,
    /// Every stored entry holds its value at this height or a later one.
    through: u64,
    /// No stored entry is newer than this height.
    latest: u64,
}
impl Progress {
    fn new(from: u64) -> Self {
        Self {
            next: Some((Space::State, 0)),
            through: from,
            latest: from,
        }
    }
}
/// A peer's state on its way into a new database. Every step is stored, so a
/// download that stopped can continue. Only `adopt` makes this a ledger.
pub struct Import {
    ledger: Ledger,
    nodes: Nodes,
    at: Progress,
}
impl Import {
    /// Start in a new database, or continue in an unfinished one. The peer
    /// has finalized height `from`, so what it returns is at least that recent.
    pub fn open(path: &Path, genesis: Genesis, from: u64) -> Result<Self> {
        let ledger = Ledger::create(path, genesis, Some(from))?;
        // A power cut can cost the last pages. It cannot damage the database.
        ledger.db.pragma_update(None, "synchronous", "NORMAL")?;
        let (at, nodes) = {
            let db = ledger.db.unchecked_transaction()?;
            (metadata::<Progress>(&db, "import")?, Nodes::scan(&db, 0)?)
        };
        ensure!(
            from >= at.latest,
            "the peer is at block {from} but this download already holds state of block {}",
            at.latest
        );
        Ok(Self { ledger, nodes, at })
    }
    /// The next page to ask for, or `None` once both trees are complete.
    pub fn wanted(&self) -> Option<(Space, u64)> {
        self.at.next
    }
    /// The height after which to ask for changes.
    pub fn through(&self) -> u64 {
        self.at.through
    }
    /// How much of the state is stored, in percent.
    pub fn percent(&self) -> u64 {
        match self.at.next {
            Some((Space::State, start)) => merkle::percent(start),
            _ => 100,
        }
    }
    /// Whether this holds the state that a header commits.
    pub fn matches(&self, header: &Header) -> bool {
        self.nodes.roots() == roots(header)
    }
    /// Store the wanted page after checking it against a certified header.
    pub fn page(&mut self, header: &Header, page: StatePage) -> Result<()> {
        let (space, start) = self.at.next.context("both trees are complete")?;
        ensure!(
            header.height >= self.at.latest,
            "peer returned the state of an earlier block"
        );
        let next = match (page.verify(start, roots(header)[space as usize])?, space) {
            (Some(start), _) => Some((space, start)),
            (None, Space::State) => Some((Space::Registry, 0)),
            (None, Space::Registry) => None,
        };
        let entries = page.entries.into_iter();
        self.store(
            entries.map(|(key, value)| (space, key, value)),
            Progress {
                next,
                latest: header.height,
                ..self.at
            },
        )
    }
    /// Store what blocks after `through` changed, up to a certified header.
    /// Only `adopt` can tell whether the peer returned all of it.
    pub fn changes(&mut self, header: &Header, changes: StateChanges) -> Result<()> {
        let through = changes.through;
        ensure!(
            header.height >= self.at.latest
                && through > self.at.through
                && through <= header.height,
            "peer returned the changes of other blocks"
        );
        let at = Progress {
            through,
            latest: header.height,
            ..self.at
        };
        self.store(changes.entries, at)
    }
    fn store(
        &mut self,
        entries: impl IntoIterator<Item = (Space, Id, Vec<u8>)>,
        at: Progress,
    ) -> Result<()> {
        let db = self
            .ledger
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(
            find_metadata(&db, "import")? == Some(self.at),
            "another process continues this download"
        );
        let tree = Trie::new(&db);
        for (space, key, value) in entries {
            tree.set(space, key, value);
        }
        let changes = tree.finish(&self.nodes)?;
        changes.apply(&db, None)?;
        set_metadata(&db, "import", &at)?;
        db.commit()?;
        self.nodes.patch(&changes);
        self.at = at;
        Ok(())
    }
    /// Start from a certified header whose state this now holds. The caller
    /// verified the header, for example with a light client from genesis.
    pub fn adopt(
        mut self,
        certified: &CertifiedHeader,
        committee: &ValidatorSet,
    ) -> Result<Ledger> {
        let target = &certified.header;
        ensure!(
            target.height > 0 && target.genesis == self.ledger.id,
            "a snapshot extends a new database of the same chain"
        );
        ensure!(
            committee.id()? == target.next_validators,
            "committee does not follow the snapshot header"
        );
        ensure!(
            self.matches(target),
            "the downloaded state is not the certified one"
        );
        self.ledger.db.pragma_update(None, "synchronous", "FULL")?;
        let db = self
            .ledger
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        // The token and template lists follow from the state.
        let tree = Trie::new(&db);
        let count: u64 = get_value(&tree, token_count_key())?.context("missing asset counter")?;
        for number in 0..count {
            let symbol: String = get_value(&tree, token_number_key(number))?
                .with_context(|| format!("unknown asset number {number}"))?;
            tree.record("token", symbol.clone(), &token(&tree, &symbol)?)?;
        }
        merkle::each_entry(&db, Space::Registry, |key, value| {
            // The registry also maps each name and version to a template.
            if let Ok(t) = decode::<Template>(&value)
                && t.id == key
            {
                tree.record("template", t.id.to_string(), &t)?;
            }
            Ok(())
        })?;
        tree.finish(&self.nodes)?.apply(&db, None)?;
        store_certificate(&db, certified, 0)?;
        set_metadata(&db, "head", target)?;
        set_metadata(&db, "committee", committee)?;
        db.execute("DELETE FROM metadata WHERE name='import'", [])?;
        db.commit()?;
        Ok(self.ledger)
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
            bytes += encoded_len(tx)? + 8;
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
    count >= 32 && std::thread::available_parallelism().is_ok_and(|n| n.get() > 1)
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
/// Pending transactions for a proposal. Each sender's transactions come in
/// nonce order, and senders take turns by queue depth, so one pass in block
/// order includes a run of nonces that gossip delivered out of order.
fn pending(db: &Connection) -> Result<Vec<SignedTx>> {
    let mut statement = db.prepare(
        "SELECT p.bytes FROM pending p ORDER BY \
         p.nonce - (SELECT MIN(q.nonce) FROM pending q WHERE q.sender = p.sender), p.seq",
    )?;
    let mut rows = statement.query([])?;
    let mut txs = Vec::new();
    let mut bytes = 0;
    while let Some(row) = rows.next()? {
        let raw = row.get_ref(0)?.as_blob()?;
        bytes += raw.len();
        if bytes > MAX_BLOCK_BYTES {
            break;
        }
        txs.push(decode(raw)?);
    }
    Ok(txs)
}
fn load_row<T: DeserializeOwned>(
    db: &Connection,
    sql: &str,
    id: impl rusqlite::ToSql,
) -> Result<Option<T>> {
    let bytes: Option<Vec<u8>> = db.query_row(sql, [id], |r| r.get(0)).optional()?;
    bytes.map(|v| decode(&v)).transpose()
}
/// Look for a transaction's receipt from the newest part of the index back.
fn read_receipt(db: &Connection, id: Id) -> Result<Option<Receipt>> {
    let (first, last): (Option<i64>, Option<i64>) = db
        .prepare_cached("SELECT (SELECT MIN(id) FROM receipts), (SELECT MAX(id) FROM receipts)")?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let (Some(first), Some(last)) = (first, last) else {
        return Ok(None);
    };
    let mut find = db.prepare_cached(
        "SELECT r.bytes FROM receipt_index i JOIN receipts r USING(id) WHERE i.part=? AND i.hash=?",
    )?;
    for part in (first >> PART..=last >> PART).rev() {
        let mut rows = find.query([part, short_hash(id)])?;
        while let Some(row) = rows.next()? {
            let receipt: Receipt = decode(row.get_ref(0)?.as_blob()?)?;
            if receipt.hash == id {
                return Ok(Some(receipt));
            }
        }
    }
    Ok(None)
}

fn store_block(db: &Connection, block: &Block) -> Result<()> {
    let height = i64::try_from(block.header.height)?;
    let bytes = if block.header.height == 0 {
        encode(block)?
    } else {
        storage::body(block)?
    };
    db.execute(
        "INSERT INTO blocks(height,bytes) VALUES(?,?)",
        params![height, bytes],
    )?;
    set_metadata(db, "head", &block.header)
}
/// Store a validated block and its state.
fn finalize(
    db: Transaction<'_>,
    index: &Index,
    block: &Block,
    transition: &Transition,
) -> Result<()> {
    let height = block.header.height;
    transition.changes.apply(&db, Some(height))?;
    commit_block(&db, block, &transition.receipts)?;
    let mut index = index.hold()?;
    db.commit()?;
    index.advance(height, &transition.changes);
    Ok(())
}
fn commit_block(db: &Connection, block: &Block, receipts: &[Receipt]) -> Result<()> {
    store_block(db, block)?;
    let last = store_receipts(db, block.header.height, receipts)?;
    store_certificate(db, &CertifiedHeader::try_from(block)?, last)?;
    if let Some(next) = &block.next_committee {
        set_metadata(db, "committee", next)?;
    }
    if let Some(window) = find_metadata(db, "body_window")? {
        expire(db, block.header.height, window)?;
    }
    let height = i64::try_from(block.header.height)?;
    // Pending transactions survive the block unless it included them, used
    // their nonce or passed their expiry.
    {
        let mut included = db.prepare_cached("DELETE FROM pending WHERE id=?")?;
        let mut used = db.prepare_cached("DELETE FROM pending WHERE sender=? AND nonce<=?")?;
        for tx in &block.transactions {
            included.execute([tx.intent.id()?])?;
            used.execute(params![tx.intent.sender, i64::try_from(tx.intent.nonce)?])?;
        }
    }
    db.execute("DELETE FROM pending WHERE expires<=?", [height])?;
    db.execute("DELETE FROM proposals WHERE height<=?", [height])?;
    db.execute("DELETE FROM locks WHERE height<=?", [height])?;
    db.execute("DELETE FROM votes WHERE height<=?", [height])?;
    Ok(())
}

/// Store a certified header with the row of the last receipt up to its block.
fn store_certificate(db: &Connection, certified: &CertifiedHeader, last: i64) -> Result<()> {
    db.execute(
        "INSERT INTO certificates(height,bytes,handoff,receipts) VALUES(?,?,?,?)",
        params![
            i64::try_from(certified.header.height)?,
            encode(certified)?,
            certified.next_committee.is_some(),
            last
        ],
    )?;
    Ok(())
}
/// The row of the last receipt up to a block, if its certificate is stored.
fn last_receipt(db: &Connection, height: u64) -> Result<Option<i64>> {
    Ok(db
        .prepare_cached("SELECT receipts FROM certificates WHERE height=?")?
        .query_row([i64::try_from(height)?], |r| r.get(0))
        .optional()?)
}
/// Append a block's receipts. Returns the row of the last one.
fn store_receipts(db: &Connection, height: u64, receipts: &[Receipt]) -> Result<i64> {
    let mut row = last_receipt(db, height - 1)?.unwrap_or(0);
    let mut put = db.prepare_cached("INSERT INTO receipts(id,bytes) VALUES(?,?)")?;
    let mut index = db.prepare_cached("INSERT INTO receipt_index(part,hash,id) VALUES(?,?,?)")?;
    for r in receipts {
        row += 1;
        put.execute(params![row, encode(r)?])?;
        index.execute([row >> PART, short_hash(r.hash), row])?;
    }
    Ok(row)
}
/// Leading bytes of a transaction hash, which find its receipt.
fn short_hash(hash: Id) -> i64 {
    i64::from_be_bytes(*hash.0.first_chunk().expect("hashes have 32 bytes"))
}
/// Drop the blocks that a node's window no longer covers. Genesis stays.
fn expire(db: &Connection, height: u64, window: u64) -> Result<()> {
    let Some(old) = height.checked_sub(window) else {
        return Ok(());
    };
    if let Some(last) = last_receipt(db, old)? {
        db.execute("DELETE FROM receipts WHERE id<=?", [last])?;
        db.execute(
            "DELETE FROM receipt_index WHERE part<?",
            [(last + 1) >> PART],
        )?;
    }
    let row = i64::try_from(old)?;
    db.execute("DELETE FROM blocks WHERE height BETWEEN 1 AND ?", [row])?;
    // Light clients skip to committee handoffs, so those certificates stay.
    db.execute(
        "DELETE FROM certificates WHERE handoff=0 AND height<=?",
        [row],
    )?;
    if let Some(old) = height.checked_sub(window.max(merkle::HISTORY)) {
        merkle::forget(db, old)?;
    }
    Ok(())
}
fn next_time(g: &Genesis, parent: &Header) -> Result<u64> {
    parent
        .time
        .checked_add(g.block_millis)
        .context("timestamp overflow")
}

struct CachedTemplate {
    template: Template,
}

/// Outcomes an action reports to the fee and receipt logic.
#[derive(Default)]
struct Effects {
    /// Metered contract gas beyond the action's intrinsic gas.
    gas: u64,
    events: Vec<Amount>,
    payouts: Vec<Payout>,
    /// The part of a registration fee that burns.
    burn: u128,
    registration: u128,
}

/// A callee's code and the deposits credited to it, as asset number and amount.
type PreparedCall = (Rc<Contract>, Vec<(u64, u128)>);

/// Contract storage and token access in a block's view of the state.
struct LedgerHost<'a> {
    ex: &'a Execution<'a>,
    tree: &'a Trie<'a>,
    contract: Id,
    holder: Id,
    accounts: &'a [Id],
    payouts: Vec<Payout>,
    /// Contracts on the active call path, outermost first.
    stack: Vec<Id>,
}
impl LedgerHost<'_> {
    /// Load a callee and move the caller's deposit into its account.
    fn prepare_call(&mut self, callee: Id, deposit: Option<(u128, u128)>) -> Result<PreparedCall> {
        ensure!(
            self.stack.len() < contract::MAX_CALL_DEPTH,
            "contract calls nest more than {} deep",
            contract::MAX_CALL_DEPTH
        );
        ensure!(
            !self.stack.contains(&callee),
            "a contract cannot call itself again while it runs"
        );
        let entry = self.ex.load_template(callee)?;
        ensure!(
            entry.template.kind == Kind::Contract,
            "call target is not a contract"
        );
        let code = self.ex.contract(&entry.template)?;
        let mut credited = Vec::new();
        if let Some((asset, amount)) = deposit {
            let number = u64::try_from(asset).context("unknown asset number")?;
            symbol(self.tree, number)?;
            sub_balance(self.tree, self.holder, number, amount)
                .context("contract balance is too low for the call deposit")?;
            add_balance(self.tree, contract_account(callee), number, amount)?;
            credited.push((number, amount));
        }
        Ok((code, credited))
    }
}
impl contract::Host for LedgerHost<'_> {
    fn load(&mut self, account: Option<usize>, key: u128) -> Result<u128> {
        let owner = account.map(|i| self.accounts[i]);
        let value: Option<Amount> = get_value(self.tree, contract_key(self.contract, owner, key))?;
        Ok(value.unwrap_or_default().0)
    }
    fn store(&mut self, account: Option<usize>, key: u128, value: u128) -> Result<()> {
        let owner = account.map(|i| self.accounts[i]);
        set_value(
            self.tree,
            contract_key(self.contract, owner, key),
            &Amount(value),
        )
    }
    fn pay(&mut self, asset: u128, amount: u128, account: usize) -> Result<()> {
        let number = u64::try_from(asset).context("unknown asset number")?;
        let symbol = symbol(self.tree, number)?;
        let to = self.accounts[account];
        sub_balance(self.tree, self.holder, number, amount)
            .context("contract balance is too low for the payout")?;
        add_balance(self.tree, to, number, amount)?;
        self.payouts.push(Payout {
            symbol,
            amount: Amount(amount),
            to,
        });
        Ok(())
    }
    fn cell(&mut self, template: Id, account: Option<usize>, slot: u64) -> Result<u64> {
        // Private calls store an account template's cells under the caller
        // and a shared template's under the zero address, which no signer
        // has. An account read never consults the zero address, so each
        // instruction finds only cells of its own template kind.
        let owner = match account {
            Some(i) if self.accounts[i] == Id::default() => return Ok(0),
            Some(i) => self.accounts[i],
            None => Id::default(),
        };
        Ok(get_value(self.tree, slot_key(template, owner, slot))?.unwrap_or_default())
    }
    fn call(
        &mut self,
        callee: Id,
        args: [u128; contract::CALL_WORDS],
        deposit: Option<(u128, u128)>,
        gas: u64,
    ) -> contract::Execution {
        let (code, credited) = match self.prepare_call(callee, deposit) {
            Ok(prepared) => prepared,
            Err(e) => {
                return contract::Execution {
                    gas_used: 0,
                    result: Err(e),
                };
            }
        };
        // The callee sees the calling contract as account 0 and the
        // caller's own accounts after it, so the original sender is account 1.
        let mut accounts = Vec::with_capacity(contract::MAX_ACCOUNTS);
        accounts.push(self.holder);
        accounts.extend(
            self.accounts
                .iter()
                .take(contract::MAX_ACCOUNTS - 1)
                .copied(),
        );
        let mut stack = self.stack.clone();
        stack.push(callee);
        let env = contract::Env {
            args: &args,
            deposits: &credited,
            accounts: &accounts,
            height: self.ex.height,
            time: self.ex.time,
        };
        let mut nested = LedgerHost {
            ex: self.ex,
            tree: self.tree,
            contract: callee,
            holder: contract_account(callee),
            accounts: &accounts,
            payouts: Vec::new(),
            stack,
        };
        let run = contract::run(&code, &env, &mut nested, gas);
        let payouts = nested.payouts;
        if run.result.is_ok() {
            self.payouts.extend(payouts);
        }
        run
    }
}

struct Execution<'a> {
    tree: &'a Trie<'a>,
    genesis: &'a Genesis,
    chain: Id,
    parent: &'a Header,
    producer: Id,
    height: u64,
    time: u64,
    base_fee: u128,
    key_cache: RefCell<HashMap<Id, PublicKey>>,
    // At most one registry entry per execution, bound to the parent registry.
    last_template: RefCell<Option<Rc<CachedTemplate>>>,
    contracts: RefCell<HashMap<Id, Rc<Contract>>>,
    circuits: RefCell<HashMap<Id, Rc<PreparedCircuit>>>,
}
impl Execution<'_> {
    fn new<'a>(
        tree: &'a Trie<'a>,
        genesis: &'a Genesis,
        chain: Id,
        parent: &'a Header,
        producer: Id,
        time: u64,
    ) -> Result<Execution<'a>> {
        Ok(Execution {
            tree,
            genesis,
            chain,
            parent,
            producer,
            height: parent.next_height()?,
            time,
            base_fee: parent.child_fee()?,
            key_cache: RefCell::default(),
            last_template: RefCell::default(),
            contracts: RefCell::default(),
            circuits: RefCell::default(),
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
            template: template(self.tree, id)?,
        });
        self.last_template.replace(Some(Rc::clone(&entry)));
        Ok(entry)
    }
    fn contract(&self, t: &Template) -> Result<Rc<Contract>> {
        if let Some(code) = self.contracts.borrow().get(&t.id) {
            return Ok(code.clone());
        }
        let code = Rc::new(contract::compile(&t.source)?);
        ensure!(
            code.len() == usize::from(t.steps),
            "registered contract metadata mismatch"
        );
        self.contracts.borrow_mut().insert(t.id, code.clone());
        Ok(code)
    }
    /// A private template's circuit, rebuilt from its registered source and
    /// checked against its registered key.
    fn circuit(&self, t: &Template) -> Result<Rc<PreparedCircuit>> {
        if let Some(circuit) = self.circuits.borrow().get(&t.id) {
            return Ok(circuit.clone());
        }
        ensure!(t.kind != Kind::Contract, "contracts have no circuit");
        let program = resolve_program(self.tree, &t.source)?;
        let circuit = Rc::new(PreparedCircuit::new(program)?);
        ensure!(
            Some(circuit.key()) == t.key,
            "local compiler disagrees with the registered key"
        );
        self.circuits.borrow_mut().insert(t.id, circuit.clone());
        Ok(circuit)
    }
    fn parent_key(&self, id: Id) -> Result<Option<PublicKey>> {
        if let Some(key) = self.key_cache.borrow().get(&id) {
            return Ok(Some(key.clone()));
        }
        let bytes = self.tree.parent(Space::State, signer_key(id))?;
        let key: Option<PublicKey> = bytes.map(|b| decode(&b)).transpose()?;
        if let Some(k) = &key
            && self.key_cache.borrow().len() < KEY_CACHE
        {
            self.key_cache.borrow_mut().insert(id, k.clone());
        }
        Ok(key)
    }
    // A batch's signatures can be checked on every core before ordered
    // execution. Only positive results are reused, through the wallet
    // verification cache. Admission and replay still check authorization
    // against the relevant account. With `strict`, a bad signature rejects
    // the batch here. Otherwise the ordered checks skip it later.
    fn verify_batch_signatures(&self, txs: &[SignedTx], strict: bool) -> Result<()> {
        let threads =
            std::thread::available_parallelism().map_or(1, |n| n.get().min(MAX_VERIFY_THREADS));
        if txs.len() < 32 || threads < 2 {
            return Ok(());
        }
        // Transactions outside the single-signature path are left to the ordered checks.
        let mut keys: HashMap<Id, Option<PublicKey>> = HashMap::new();
        let mut work = Vec::with_capacity(txs.len());
        for tx in txs {
            let [approval] = tx.approvals.as_slice() else {
                continue;
            };
            if tx.intent.chain != self.chain
                || tx.policy_proof.is_some()
                || tx.action_proof != ActionProof::None
            {
                continue;
            }
            let key = match &approval.public_key {
                Some(key) => (key.id() == approval.key).then(|| key.clone()),
                None => match keys.entry(approval.key) {
                    std::collections::hash_map::Entry::Occupied(entry) => entry.get().clone(),
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(self.parent_key(approval.key)?).clone()
                    }
                },
            };
            if let Some(key) = key {
                work.push((key, tx.authorization()?, &approval.signature));
            }
        }
        if work.len() < 32 {
            return Ok(());
        }
        let share = work.len().div_ceil(threads);
        std::thread::scope(|scope| -> Result<()> {
            let workers: Vec<_> = work
                .chunks(share)
                .map(|part| {
                    std::thread::Builder::new().spawn_scoped(scope, move || -> Result<()> {
                        for (key, message, signature) in part {
                            let checked = key.verify_wallet(*message, signature);
                            if strict {
                                checked?;
                            }
                        }
                        Ok(())
                    })
                })
                .collect();
            for worker in workers {
                // A worker that could not start leaves its share to the ordered checks.
                let Ok(worker) = worker else {
                    continue;
                };
                worker
                    .join()
                    .map_err(|_| anyhow::anyhow!("verification worker failed"))??;
            }
            Ok(())
        })
    }
    /// Consensus enters here. An error means the transaction is invalid at
    /// this position and cannot be included.
    fn apply(&self, tx: &SignedTx) -> Result<Receipt> {
        let i = &tx.intent;
        ensure!(i.chain == self.chain, "transaction names another chain");
        ensure!(self.height <= i.expires, "transaction expired");
        i.action.validate_shape()?;
        let account = account(self.tree, i.sender)?;
        ensure!(account.nonce == i.nonce, "invalid wallet nonce");
        tx.verify_approvals(&account, |id| self.parent_key(id))?;
        self.check_policy(tx, &account)?;
        self.execute(tx, account)
    }
    fn check_policy(&self, tx: &SignedTx, account: &Account) -> Result<()> {
        let i = &tx.intent;
        match (
            account.policy.as_ref().and_then(|p| p.template),
            &tx.policy_proof,
        ) {
            (Some(id), Some(stark)) => {
                let t = template(self.tree, id)?;
                let circuit = self.circuit(&t)?;
                let inputs = i.action.policy_inputs(i.id()?);
                let relevant = inputs
                    .get(..usize::from(t.public))
                    .context("wallet template has too many public inputs")?;
                let call = Call {
                    env: Environment {
                        caller: i.sender,
                        slot: 0,
                        height: i.expires,
                    },
                    context: i.policy_context()?,
                    public: relevant,
                    old: [0; STATE_CELLS],
                };
                circuit.verify(call, proof::one_cell(1), &stark.0)
            }
            (None, None) => Ok(()),
            _ => bail!("wrong wallet policy proof"),
        }
    }

    /// Charge and record an authorized transaction. Checks before the action
    /// make it invalid. A failed action is undone, charged and recorded.
    fn execute(&self, tx: &SignedTx, mut a: Account) -> Result<Receipt> {
        let tree = self.tree;
        let i = &tx.intent;
        let call_template = if let Action::Call { template: id, .. } = &i.action {
            Some(self.load_template(*id)?)
        } else {
            None
        };
        // ML-DSA-44 signatures pay for their extra bytes and checking.
        let intrinsic = i.action.gas(
            call_template.as_ref().map(|c| &c.template),
            tx.policy_proof.is_some(),
        )? + tx.signature_gas();
        ensure!(
            i.gas_limit >= intrinsic && i.gas_limit <= BLOCK_GAS_LIMIT,
            "gas limit below {intrinsic} or above block limit"
        );
        ensure!(i.fee_cap.0 >= self.base_fee, "fee cap below base fee");
        let registration = match &i.action {
            Action::Deploy { .. } | Action::CreateToken { .. } => REGISTER_FEE,
            _ => 0,
        };
        let reserve = i
            .fee_cap
            .0
            .checked_mul(u128::from(i.gas_limit))
            .and_then(|v| v.checked_add(registration))
            .and_then(|v| v.checked_add(i.action.native_value()))
            .context("fee reservation overflow")?;
        ensure!(
            balance(tree, i.sender, NATIVE_ASSET)? >= reserve,
            "insufficient SHERA for value and fee cap"
        );
        let savepoint = tree.savepoint();
        let original = a.clone();
        let mut effects = Effects::default();
        let outcome = self.run_action(
            tx,
            &mut a,
            call_template.as_deref(),
            i.gas_limit - intrinsic,
            &mut effects,
        );
        let (status, output) = match outcome {
            Ok(output) => (Status::Success, output),
            Err(e) if is_fatal(&e) => return Err(e),
            Err(e) => {
                tree.rollback(savepoint);
                a = original;
                let gas = effects.gas;
                effects = Effects {
                    gas,
                    ..Effects::default()
                };
                (Status::Failed(format!("{e:#}")), None)
            }
        };
        let gas = intrinsic + effects.gas;
        let tip = i.tip.0.min(i.fee_cap.0 - self.base_fee) * u128::from(gas);
        let base = self.base_fee * u128::from(gas);
        sub_balance(
            tree,
            i.sender,
            NATIVE_ASSET,
            base + tip + effects.registration,
        )?;
        if tip > 0 {
            add_balance(tree, address(self.producer), NATIVE_ASSET, tip)?;
        }
        let maintenance = effects.registration - effects.burn;
        if maintenance > 0 {
            add_balance(tree, self.genesis.maintenance, NATIVE_ASSET, maintenance)?;
        }
        let burned = base + effects.burn;
        a.nonce = a.nonce.checked_add(1).context("wallet nonce exhausted")?;
        for approval in &tx.approvals {
            if let Some(key) = &approval.public_key
                && registered_key(tree, approval.key)?.is_none()
            {
                set_value(tree, signer_key(approval.key), key)?;
            }
        }
        set_value(tree, account_key(i.sender), &a)?;
        Ok(Receipt {
            hash: i.id()?,
            height: self.height,
            sender: i.sender,
            status,
            gas_used: gas,
            fee: Amount(base + tip + effects.registration),
            burned: Amount(burned),
            output,
            events: effects.events,
            payouts: effects.payouts,
        })
    }

    fn run_action(
        &self,
        tx: &SignedTx,
        a: &mut Account,
        call_template: Option<&CachedTemplate>,
        budget: u64,
        fx: &mut Effects,
    ) -> Result<Option<Id>> {
        let Self { tree, genesis, .. } = *self;
        let i = &tx.intent;
        match (&i.action, &tx.action_proof) {
            (Action::Send { to, symbol, amount }, ActionProof::None) => {
                self.apply_send(i.sender, *to, symbol, amount.0)?;
                Ok(None)
            }
            (Action::Faucet { to, amount }, ActionProof::None) => {
                ensure!(
                    genesis.faucet == Some(i.sender) && amount.0 <= genesis.faucet_limit.0,
                    "invalid faucet request"
                );
                self.apply_send(i.sender, *to, NATIVE, amount.0)?;
                Ok(None)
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
                    get_value::<Token>(tree, token_key(symbol))?.is_none(),
                    "token symbol already registered"
                );
                let id = hash(
                    "Shera v1 custom token id",
                    &[&self.parent.genesis.0, symbol.as_bytes()],
                );
                let number: u64 =
                    get_value(tree, token_count_key())?.context("missing asset counter")?;
                set_value(
                    tree,
                    token_count_key(),
                    &number.checked_add(1).context("asset numbers exhausted")?,
                )?;
                write_token(
                    tree,
                    &Token {
                        id,
                        number,
                        name: name.clone(),
                        symbol: symbol.clone(),
                        decimals: *decimals,
                        supply: *supply,
                        issuer: Some(i.sender),
                    },
                )?;
                set_balance(tree, i.sender, number, supply.0)?;
                fx.registration = REGISTER_FEE;
                fx.burn = REGISTER_FEE;
                Ok(Some(id))
            }
            (
                Action::Deploy {
                    name,
                    version,
                    kind,
                    source,
                },
                ActionProof::None,
            ) => {
                let id = Template::address(*kind, source);
                ensure!(
                    tree.get(Space::Registry, id)?.is_none(),
                    "template already deployed"
                );
                let version_key = hash(
                    "Shera v1 template version",
                    &[&i.sender.0, name.as_bytes(), &version.to_le_bytes()],
                );
                ensure!(
                    tree.get(Space::Registry, version_key)?.is_none(),
                    "template name and version already exist"
                );
                let registration = Registration {
                    source,
                    kind: *kind,
                    name,
                    version: *version,
                    creator: Some(i.sender),
                    height: self.height,
                };
                let t = if *kind == Kind::Contract {
                    registration.contract(&contract::compile(source)?)
                } else {
                    registration.private(&resolve_program(tree, source)?)?
                };
                save_template(tree, &t)?;
                tree.set(Space::Registry, version_key, encode(&id)?);
                fx.registration = REGISTER_FEE;
                fx.burn = REGISTER_FEE * 4 / 5;
                Ok(Some(id))
            }
            (
                Action::Call {
                    template: id,
                    slot: s,
                    public,
                    outputs,
                },
                ActionProof::Circuit { stark },
            ) => {
                let t = &call_template.context("missing call template")?.template;
                ensure!(
                    t.kind != Kind::Contract,
                    "contracts take Invoke transactions"
                );
                let circuit = self.circuit(t)?;
                ensure!(
                    public.len() == usize::from(t.public),
                    "incorrect template public inputs"
                );
                ensure!(
                    outputs.len() == usize::from(t.cells),
                    "incorrect template output count"
                );
                let old = read_cells(tree, t, i.sender, *s)?;
                let call = Call {
                    env: Environment {
                        caller: i.sender,
                        slot: *s,
                        height: i.expires,
                    },
                    context: i.action_context()?,
                    public,
                    old,
                };
                circuit.verify(call, proof::state_cells(outputs)?, &stark.0)?;
                let owner = t.owner(i.sender);
                for (value, cell) in outputs.iter().zip(slot_span(*s, t.cells)?) {
                    set_value(tree, slot_key(*id, owner, cell), value)?;
                }
                Ok(Some(*id))
            }
            (
                Action::Invoke {
                    contract,
                    args,
                    accounts,
                    deposits,
                },
                ActionProof::None,
            ) => {
                self.invoke(
                    i.sender,
                    Invocation {
                        contract: *contract,
                        args,
                        accounts,
                        deposits,
                    },
                    budget,
                    fx,
                )?;
                Ok(Some(*contract))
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
                    staking::possession_message(self.parent.genesis, i.sender, id, *peer),
                    possession,
                )?;
                let existing = bond(tree, id)?.filter(|b| b.amount.0 > 0);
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
                    let slots = bond_index(tree)?.len();
                    ensure!(
                        slots < staking::MAX_STAKERS,
                        "validator candidate registry is full"
                    );
                    Bond {
                        owner: i.sender,
                        validator_key: validator_key.clone(),
                        amount: Amount(0),
                        activates: rules.next_committee_height(self.height)?,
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
                sub_balance(tree, i.sender, NATIVE_ASSET, amount.0)?;
                save_bond(tree, id, &record)?;
                Ok(Some(id))
            }
            (Action::Unbond { validator }, ActionProof::None) => {
                let rules = genesis
                    .staking
                    .as_ref()
                    .context("this network has a fixed validator set")?;
                let mut record = bond(tree, *validator)?.context("unknown validator bond")?;
                ensure!(
                    record.owner == i.sender && record.amount.0 > 0 && record.exit.is_none(),
                    "bond cannot exit"
                );
                let inactive_from = rules.next_committee_height(self.height)?;
                let entries = bonds_in_state(tree)?;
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
                save_bond(tree, *validator, &record)?;
                Ok(Some(*validator))
            }
            (Action::Withdraw { validator }, ActionProof::None) => {
                let mut record = bond(tree, *validator)?.context("unknown validator bond")?;
                let exit = record.exit.context("begin unbonding before withdrawal")?;
                ensure!(
                    record.owner == i.sender && record.amount.0 > 0,
                    "only the bond owner can withdraw the available stake"
                );
                ensure!(
                    self.height >= exit.inactive_from
                        && exit
                            .withdraw_after
                            .is_some_and(|unlock| self.time >= unlock),
                    "stake is still locked"
                );
                add_balance(tree, i.sender, NATIVE_ASSET, record.amount.0)?;
                record.amount = Amount(0);
                save_bond(tree, *validator, &record)?;
                Ok(Some(*validator))
            }
            (Action::SetPolicy { policy }, ActionProof::None) => {
                if let Some(id) = policy.as_ref().and_then(|p| p.template) {
                    let t = template(tree, id)?;
                    ensure!(
                        t.kind != Kind::Contract && t.public <= 13 && t.cells == 1,
                        "wallet policy needs a private template with at most 13 public inputs and one output cell"
                    );
                }
                a.policy = policy.clone();
                Ok(None)
            }
            _ => bail!("transaction proof does not match the action"),
        }
    }
    fn invoke(
        &self,
        sender: Id,
        call: Invocation<'_>,
        budget: u64,
        fx: &mut Effects,
    ) -> Result<()> {
        let tree = self.tree;
        let entry = self.load_template(call.contract)?;
        ensure!(
            entry.template.kind == Kind::Contract,
            "template is not a contract"
        );
        let code = self.contract(&entry.template)?;
        let holder = contract_account(call.contract);
        let mut credited = Vec::with_capacity(call.deposits.len());
        for d in call.deposits {
            let asset = token(tree, &d.symbol)?;
            sub_balance(tree, sender, asset.number, d.amount.0)?;
            add_balance(tree, holder, asset.number, d.amount.0)?;
            credited.push((asset.number, d.amount.0));
        }
        let mut members = Vec::with_capacity(1 + call.accounts.len());
        members.push(sender);
        members.extend_from_slice(call.accounts);
        let words: Vec<u128> = call.args.iter().map(|a| a.0).collect();
        let env = contract::Env {
            args: &words,
            deposits: &credited,
            accounts: &members,
            height: self.height,
            time: self.time,
        };
        let mut host = LedgerHost {
            ex: self,
            tree,
            contract: call.contract,
            holder,
            accounts: &members,
            payouts: Vec::new(),
            stack: vec![call.contract],
        };
        let run = contract::run(&code, &env, &mut host, budget);
        fx.gas = run.gas_used;
        let events = run.result?;
        fx.events = events.into_iter().map(Amount).collect();
        fx.payouts = host.payouts;
        Ok(())
    }
    fn apply_send(&self, from: Id, to: Id, symbol: &str, amount: u128) -> Result<()> {
        ensure!(to != from, "cannot transfer to the sender");
        let asset = token(self.tree, symbol)?.number;
        sub_balance(self.tree, from, asset, amount)?;
        add_balance(self.tree, to, asset, amount).context("recipient balance overflow")
    }
}
/// The parts of an `Invoke` action that execution reads.
struct Invocation<'a> {
    contract: Id,
    args: &'a [Amount],
    accounts: &'a [Id],
    deposits: &'a [Deposit],
}

fn record_burns(tree: &Trie<'_>, receipts: &[Receipt]) -> Result<()> {
    let burned = receipts
        .iter()
        .try_fold(0u128, |total, r| total.checked_add(r.burned.0))
        .context("block burn total overflow")?;
    if burned > 0 {
        let mut native = token(tree, NATIVE)?;
        native.supply.0 = native
            .supply
            .0
            .checked_sub(burned)
            .context("native supply below fee burn")?;
        write_token(tree, &native)?;
    }
    Ok(())
}
fn validate_transition(
    db: &Connection,
    index: &Index,
    g: &Genesis,
    parent: &Header,
    current: &ValidatorSet,
    block: &Block,
    header: Id,
) -> Result<Transition> {
    let tree = Trie::new(db);
    let ex = Execution::new(
        &tree,
        g,
        g.id()?,
        parent,
        block.header.producer,
        block.header.time,
    )?;
    ex.verify_batch_signatures(&block.transactions, true)?;
    let mut gas = 0;
    let mut receipts = Vec::new();
    for tx in &block.transactions {
        let r = ex.apply(tx)?;
        gas += r.gas_used;
        ensure!(gas <= BLOCK_GAS_LIMIT, "block gas exhaustion");
        receipts.push(r);
    }
    record_burns(&tree, &receipts)?;
    let next = settle_epoch(
        &tree,
        g.staking.as_ref(),
        block.header.height,
        block.header.time,
        current,
    )?;
    ensure!(
        next == block.next_committee,
        "committee announcement differs from bonded state"
    );
    let nodes = index.hold()?.at(db, parent.height, roots(parent))?;
    let changes = tree.finish(&nodes)?;
    ensure!(
        gas == block.header.gas_used
            && changes.roots == roots(&block.header)
            && receipt_root(&receipts)? == block.header.receipt_root,
        "computed transition does not match the block header"
    );
    Ok(Transition {
        height: block.header.height,
        header,
        changes,
        receipts,
    })
}

struct AssemblyOptions {
    now: u64,
    round: u32,
    skip_invalid: bool,
}
fn body_budget() -> usize {
    MAX_BLOCK_BYTES - MAX_CERT_BYTES - 32768
}

#[allow(clippy::too_many_arguments)]
fn assemble(
    db: &Connection,
    index: &Index,
    g: &Genesis,
    chain: Id,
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
    let tree = Trie::new(db);
    let ex = Execution::new(&tree, g, chain, parent, public(key), now)?;
    let mut chosen = Vec::new();
    let mut receipts = Vec::new();
    let mut gas = 0;
    let mut bytes = 0;
    for tx in candidates {
        if chosen.len() == MAX_BLOCK_TXS {
            break;
        }
        let size = encoded_len(&tx)? + 8;
        if bytes + size > body_budget() {
            ensure!(skip_invalid, "block body exceeds byte budget");
            continue;
        }
        let savepoint = tree.savepoint();
        let applied = ex.apply(&tx).and_then(|receipt| {
            ensure!(
                gas + receipt.gas_used <= BLOCK_GAS_LIMIT,
                "block gas exhaustion"
            );
            Ok(receipt)
        });
        match applied {
            Ok(receipt) => {
                gas += receipt.gas_used;
                bytes += size;
                chosen.push(tx);
                receipts.push(receipt);
            }
            Err(e) if skip_invalid && !is_fatal(&e) => {
                tree.rollback(savepoint);
            }
            Err(e) => return Err(e),
        }
    }
    record_burns(&tree, &receipts)?;
    let tx_root = tx_root(&chosen)?;
    let parent_id = parent.id()?;
    let height = parent.next_height()?;
    let next_committee = settle_epoch(&tree, g.staking.as_ref(), height, now, current)?;
    let nodes = index.hold()?.at(db, parent.height, roots(parent))?;
    let changes = tree.finish(&nodes)?;
    let [state_root, registry_root] = changes.roots;
    let validators = current.id()?;
    let next_validators = next_committee
        .as_ref()
        .map(ValidatorSet::id)
        .transpose()?
        .unwrap_or(validators);
    let header = Header {
        protocol: g.protocol,
        genesis: parent.genesis,
        height,
        parent: parent_id,
        time: now,
        round,
        producer: public(key),
        validators,
        next_validators,
        state_root,
        registry_root,
        tx_root,
        receipt_root: receipt_root(&receipts)?,
        tx_count: chosen.len() as u32,
        gas_used: gas,
        base_fee: Amount(parent.child_fee()?),
    };
    header.verify_child(parent, g, current)?;
    let proposal = Some(Approval::new(key, header.proposal_message()?));
    let block = Block {
        header,
        transactions: chosen,
        proposal,
        certificate: Vec::new(),
        final_round: None,
        next_committee,
    };
    block.check_body()?;
    let transition = Transition {
        height,
        header: block.header.id()?,
        changes,
        receipts,
    };
    Ok((block, transition))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipts_are_found_until_their_block_is_dropped() {
        const WINDOW: u64 = 5;
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(merkle::SCHEMA).unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let mut stored: Vec<Receipt> = Vec::new();
        for height in 1..=40 {
            // Long runs of empty blocks leave nothing but the certificates.
            let count = if height % 20 < 12 { height % 4 } else { 0 };
            let receipts: Vec<Receipt> = (0..count)
                .map(|n| Receipt {
                    hash: hash("Shera test receipt", &[&[height as u8, n as u8]]),
                    height,
                    sender: Id::default(),
                    status: Status::Success,
                    gas_used: 0,
                    fee: Amount(0),
                    burned: Amount(0),
                    output: None,
                    events: Vec::new(),
                    payouts: Vec::new(),
                })
                .collect();
            let last = store_receipts(&db, height, &receipts).unwrap();
            db.execute(
                "INSERT INTO certificates(height,bytes,handoff,receipts) VALUES(?,x'',0,?)",
                params![height as i64, last],
            )
            .unwrap();
            stored.extend(receipts);
            if height > 15 {
                expire(&db, height, WINDOW).unwrap();
            }
            for r in &stored {
                let kept = height <= 15 || r.height > height - WINDOW;
                let found = read_receipt(&db, r.hash).unwrap();
                assert_eq!(found.as_ref(), kept.then_some(r), "at height {height}");
            }
            assert!(read_receipt(&db, Id::default()).unwrap().is_none());
        }
        let count = |table: &str| -> i64 {
            db.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .unwrap()
        };
        assert!(count("receipt_index") < count("receipts") + (1 << PART));
        assert_eq!(count("certificates"), WINDOW as i64);
    }
}
