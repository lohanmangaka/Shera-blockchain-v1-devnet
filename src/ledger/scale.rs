//! Block replay on SQLite as the number of accounts grows. This is a
//! benchmark, not part of the node. See .github/workflows/large-state.yml.
//!
//! `prepare` seals swap blocks on a chain that also holds idle accounts.
//! `measure` replays them in a new process, so no signature check, page or
//! statement is still cached from building them.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
    process::Command,
    time::Instant,
};

use super::*;
use crate::{
    auth::Scheme,
    contract::hash_words,
    state_proof::{bit, branch, leaf},
    types::SUPPLY,
};

const SWAPS: usize = 936;
/// Three blocks for each pairing of warm or cold cache with full replay or
/// storage work alone.
const BLOCKS: usize = 12;
const TOKENS: [&str; 2] = ["AAA", "BBB"];
const AMM: &str = include_str!("../../examples/amm.shera");

fn setting(name: &str) -> Result<String> {
    std::env::var(name).with_context(|| format!("{name} is not set"))
}

/// One key per trader, then the issuer, who is also the only validator.
fn signers() -> Vec<SigningKey> {
    let make = |i: usize| {
        let seed = hash("Shera scale signer", &[&(i as u64).to_le_bytes()]);
        SigningKey::from_seed_with(Scheme::FnDsa512, &seed.0)
    };
    let all: Vec<usize> = (0..=SWAPS).collect();
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    std::thread::scope(|scope| {
        let workers: Vec<_> = all
            .chunks(all.len().div_ceil(cores))
            .map(|part| scope.spawn(move || part.iter().map(|&i| make(i)).collect::<Vec<_>>()))
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().expect("key generation"))
            .collect()
    })
}

fn invoke(contract: Id, args: &[u128], deposits: &[(&str, u128)]) -> Action {
    Action::Invoke {
        contract,
        args: args.iter().copied().map(Amount).collect(),
        accounts: Vec::new(),
        deposits: deposits
            .iter()
            .map(|&(symbol, amount)| Deposit {
                symbol: symbol.into(),
                amount: Amount(amount),
            })
            .collect(),
    }
}

/// One swap per trader. Neighbours trade in opposite directions.
fn swaps(contract: Id, round: usize) -> Vec<(usize, Action, u64)> {
    (0..SWAPS)
        .map(|i| {
            let side = (i + round) % 2;
            let output = 2 - side as u128;
            let amount = 10 + ((i * 37 + round * 11) % 181) as u128;
            let action = invoke(contract, &[1, output, 1], &[(TOKENS[side], amount)]);
            (i, action, 60_000)
        })
        .collect()
}

enum Row<'a> {
    Leaf(&'a (Id, Vec<u8>)),
    Branch {
        first: Id,
        depth: u8,
        left: Id,
        right: Id,
    },
}

/// The node's trie over sorted leaves, built from the bottom up.
fn build<'a>(leaves: &'a [(Id, Vec<u8>)], rows: &mut Vec<(Id, Row<'a>)>) -> Id {
    let first = leaves[0].0;
    let (id, row) = if let [only] = leaves {
        (leaf(only.0, &only.1), Row::Leaf(only))
    } else {
        let last = leaves[leaves.len() - 1].0;
        let depth = (0..=255)
            .find(|&d| bit(first, d) != bit(last, d))
            .expect("state keys are distinct");
        let split = leaves.partition_point(|entry| !bit(entry.0, depth));
        let left = build(&leaves[..split], rows);
        let right = build(&leaves[split..], rows);
        let row = Row::Branch {
            first,
            depth,
            left,
            right,
        };
        (branch(depth, left, right), row)
    };
    rows.push((id, row));
    id
}

/// Adds idle accounts to the head state. Each has sent before, so it has a
/// native balance, a nonce record and a registered key. Rows go in sorted by
/// identifier, which leaves the table as compact as SQLite makes it. The
/// extra balances are not part of the token's recorded supply, which no
/// block checks.
fn fill(path: &Path, idle: usize) -> Result<()> {
    let mut db = Connection::open(path)?;
    db.pragma_update(None, "journal_mode", "OFF")?;
    db.pragma_update(None, "synchronous", "OFF")?;
    let tx = db.transaction()?;
    let mut head: Header = metadata(&tx, "head")?;
    let mut leaves = Vec::new();
    let mut stack = vec![head.state_root];
    while let Some(id) = stack.pop() {
        match merkle::records(&tx, &[id])?.pop().flatten() {
            Some(NodeRecord::Leaf { key, value }) => leaves.push((key, value)),
            Some(NodeRecord::Branch { left, right, .. }) => stack.extend([left, right]),
            None => bail!("missing trie node {id}"),
        }
    }
    let registered = leaves
        .iter()
        .map(|(_, value)| value)
        .find(|value| value.len() > 800)
        .context("no registered key to copy")?
        .clone();
    for i in 0..idle as u64 {
        let number = i.to_le_bytes();
        let id = hash("Shera scale idle key", &[&number]);
        let wallet = address(id);
        let mut key = registered.clone();
        let end = key.len() - number.len();
        key[end..].copy_from_slice(&number);
        let record = Account {
            nonce: 1 + i % 100,
            policy: None,
        };
        let held = Amount(UNIT + u128::from(i));
        leaves.push((balance_key(wallet, NATIVE), encode(&held)?));
        leaves.push((account_key(wallet), encode(&record)?));
        leaves.push((signer_key(id), key));
    }
    leaves.sort_unstable_by_key(|entry| entry.0);
    let mut rows = Vec::with_capacity(2 * leaves.len());
    head.state_root = build(&leaves, &mut rows);
    rows.sort_unstable_by_key(|entry| entry.0);
    {
        let mut insert = tx.prepare(
            "INSERT OR IGNORE INTO trie(id,representative,depth,left_id,right_id,value)
             VALUES(?,?,?,?,?,?)",
        )?;
        for (id, row) in &rows {
            match row {
                Row::Leaf((key, value)) => {
                    insert.execute(params![id, key, None::<u8>, None::<Id>, None::<Id>, value])?
                }
                Row::Branch {
                    first,
                    depth,
                    left,
                    right,
                } => insert.execute(params![id, first, depth, left, right, None::<Vec<u8>>])?,
            };
        }
    }
    set_metadata(&tx, "head", &head)?;
    tx.commit()?;
    db.pragma_update(None, "journal_mode", "WAL")?;
    Ok(())
}

#[test]
#[ignore = "builds a chain with SHERA_ACCOUNTS accounts in SHERA_SCALE_DIR"]
fn prepare() -> Result<()> {
    let accounts: usize = setting("SHERA_ACCOUNTS")?.parse()?;
    let dir = PathBuf::from(setting("SHERA_SCALE_DIR")?);
    let path = dir.join("sequencer.db");
    let keys = signers();
    let issuer = &keys[SWAPS];
    let wallets: Vec<Id> = keys.iter().map(|key| address(public(key))).collect();
    let share = 1_000 * UNIT;
    let mut allocations: BTreeMap<Id, Amount> = wallets[..SWAPS]
        .iter()
        .map(|&wallet| (wallet, Amount(share)))
        .collect();
    allocations.insert(wallets[SWAPS], Amount(SUPPLY - share * SWAPS as u128));
    let genesis = Genesis {
        protocol: VERSION,
        chain_id: "scale-bench".into(),
        timestamp: 1_700_000_000,
        block_millis: 0,
        staking: None,
        validators: vec![Validator::new(issuer.verifying_key().clone(), 1)],
        allocations,
        maintenance: wallets[SWAPS],
        faucet: None,
        faucet_limit: Amount(0),
    };
    let mut chain = Ledger::initialize(&path, genesis)?;
    let seal = |chain: &mut Ledger, actions: Vec<(usize, Action, u64)>| -> Result<_> {
        let options = BatchOptions {
            lifetime: 8,
            limit: MAX_BLOCK_TXS,
            fee_cap: None,
        };
        let transactions = chain.sign_actions(&keys, actions, options)?;
        let (block, receipts) = chain.seal(issuer, transactions)?;
        for receipt in &receipts {
            ensure!(receipt.succeeded(), "{:?}", receipt.status);
        }
        Ok((block, receipts))
    };

    // Two tokens and the pool, its liquidity and every trader's tokens, then
    // one swap each, which registers the traders' keys.
    let mut setup = Vec::new();
    for symbol in TOKENS {
        let action = Action::CreateToken {
            name: symbol.into(),
            symbol: symbol.into(),
            decimals: 0,
            supply: Amount(1_000_000_000_000),
        };
        setup.push((SWAPS, action, 2_000_000));
    }
    let action = Action::Deploy {
        name: "amm".into(),
        version: 1,
        kind: Kind::Contract,
        source: AMM.into(),
    };
    setup.push((SWAPS, action, 2_000_000));
    let (_, receipts) = seal(&mut chain, setup)?;
    let contract = receipts[2].output.context("the pool was not deployed")?;
    let liquidity = [(TOKENS[0], 300_000_000), (TOKENS[1], 400_000_000)];
    let mut setup = vec![(SWAPS, invoke(contract, &[0, 0], &liquidity), 200_000)];
    for &to in &wallets[..SWAPS] {
        for symbol in TOKENS {
            let action = Action::Send {
                to,
                symbol: symbol.into(),
                amount: Amount(1_000_000),
            };
            setup.push((SWAPS, action, 21_000));
        }
    }
    seal(&mut chain, setup)?;
    seal(&mut chain, swaps(contract, 0))?;
    drop(chain);

    let start = Instant::now();
    fill(&path, accounts - keys.len())?;
    fs::copy(&path, dir.join("observer.db"))?;
    println!("filled in {:.1} s", start.elapsed().as_secs_f64());
    let mut chain = Ledger::open(&path)?;
    chain.db.pragma_update(None, "synchronous", "OFF")?;
    let blocks = (1..=BLOCKS)
        .map(|round| Ok(seal(&mut chain, swaps(contract, round))?.0))
        .collect::<Result<Vec<Block>>>()?;
    fs::write(dir.join("blocks.bin"), encode(&(contract, blocks))?)?;
    Ok(())
}

/// Every state entry a swap block reads, and each new value it leaves.
struct Touched {
    reads: Vec<Id>,
    writes: Vec<(Id, Vec<u8>)>,
}
fn touched(archive: &Ledger, parent: Id, block: &Block, contract: Id) -> Result<Touched> {
    let holder = contract_account(contract);
    let pool = hash_words(1, 2);
    let mut keys = BTreeSet::from([token_key(NATIVE)]);
    for (number, symbol) in (1..).zip(TOKENS) {
        keys.extend([
            token_key(symbol),
            token_number_key(number),
            balance_key(holder, symbol),
        ]);
    }
    keys.extend((1..=2).map(|field| contract_key(contract, None, hash_words(pool, field))));
    for tx in &block.transactions {
        let wallet = tx.intent.sender;
        keys.extend([
            account_key(wallet),
            signer_key(tx.approvals[0].key),
            balance_key(wallet, NATIVE),
        ]);
        keys.extend(TOKENS.map(|symbol| balance_key(wallet, symbol)));
    }
    let tree = Trie::new(&archive.db);
    let mut writes = Vec::new();
    for &key in &keys {
        let after = tree
            .lookup(block.header.state_root, key)?
            .context("missing state entry")?;
        if tree.lookup(parent, key)?.as_ref() != Some(&after) {
            writes.push((key, after));
        }
    }
    Ok(Touched {
        reads: Vec::from_iter(keys),
        writes,
    })
}

/// The storage work of a block and nothing else. Any way of checking the
/// block has to do this much with the node's present storage. Reaching the
/// header's state root shows that no entry is missing. Returns the trie
/// nodes read from SQLite and the new nodes written.
fn store(
    ledger: &mut Ledger,
    block: &Block,
    entries: &Touched,
    receipts: &[Receipt],
) -> Result<(usize, usize)> {
    let db = ledger
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    let parent: Header = metadata(&db, "head")?;
    let tree = Trie::new(&db);
    let mut root = parent.state_root;
    tree.stage_state(&mut root);
    for &key in &entries.reads {
        std::hint::black_box(tree.lookup(root, key)?);
    }
    for (key, value) in &entries.writes {
        tree.insert(&mut root, *key, value)?;
    }
    tree.finish_state(&mut root)?;
    ensure!(
        root == block.header.state_root,
        "the storage replay missed a state entry"
    );
    let loaded = tree.loaded();
    let changes = tree.changes([root, parent.registry_root]);
    changes.apply(&db)?;
    commit_block(&db, block, receipts)?;
    db.commit()?;
    Ok((loaded, changes.count()))
}

/// This process's read calls, bytes read from disk and bytes sent to it.
fn io() -> Result<[u64; 3]> {
    let text = fs::read_to_string("/proc/self/io")?;
    let field = |name: &str| -> Result<u64> {
        let value = text.lines().find_map(|line| line.strip_prefix(name));
        Ok(value.context("missing I/O counter")?.trim().parse()?)
    };
    Ok([
        field("syscr:")?,
        field("read_bytes:")?,
        field("write_bytes:")?,
    ])
}

/// Settles earlier writes, then either empties the system's page cache or
/// loads the whole database into it.
fn arrange(path: &Path, cold: bool) -> Result<()> {
    if cold {
        let script = "sync && echo 3 > /proc/sys/vm/drop_caches";
        let status = Command::new("sudo")
            .args(["-n", "sh", "-c", script])
            .status()?;
        ensure!(status.success(), "could not empty the page cache");
        return Ok(());
    }
    ensure!(Command::new("sync").status()?.success(), "sync failed");
    let mut log = path.as_os_str().to_owned();
    log.push("-wal");
    for name in [path.to_owned(), log.into()] {
        std::io::copy(&mut fs::File::open(name)?, &mut std::io::sink())?;
    }
    Ok(())
}

#[test]
#[ignore = "replays the blocks that `prepare` left in SHERA_SCALE_DIR"]
fn measure() -> Result<()> {
    let accounts: usize = setting("SHERA_ACCOUNTS")?.parse()?;
    let dir = PathBuf::from(setting("SHERA_SCALE_DIR")?);
    let path = dir.join("observer.db");
    let (contract, blocks): (Id, Vec<Block>) = decode(&fs::read(dir.join("blocks.bin"))?)?;
    ensure!(blocks.len() == BLOCKS, "unexpected block count");
    let archive = Ledger::open(&dir.join("sequencer.db"))?;
    let mut ledger = Ledger::open(&path)?;

    // Signatures alone, with keys decoded from state as replay does.
    let tree = Trie::new(&archive.db);
    let mut work = Vec::with_capacity(SWAPS);
    for tx in &blocks[0].transactions {
        let approval = &tx.approvals[0];
        let key = registered_key(&tree, blocks[0].header.state_root, approval.key)?
            .context("unregistered trader")?;
        work.push((key, tx.authorization()?, &approval.signature));
    }
    let start = Instant::now();
    for (key, message, signature) in &work {
        key.verify(*message, signature)?;
    }
    let signatures = start.elapsed().as_nanos() as u64;
    println!(
        "SCALE {}",
        serde_json::json!({
            "accounts": accounts, "kind": "signatures", "count": work.len(), "ns": signatures,
            "database_bytes": fs::metadata(&path)?.len(),
            "block_bytes": encode(&blocks[0])?.len(),
        })
    );

    for (i, block) in blocks.iter().enumerate() {
        let (replay, cold) = (i % 2 == 0, i / 2 % 2 == 1);
        let entries = touched(&archive, ledger.head()?.state_root, block, contract)?;
        let ids = block
            .transactions
            .iter()
            .map(|tx| tx.intent.id())
            .collect::<Result<Vec<_>>>()?;
        let receipts = archive
            .receipts(&ids)?
            .into_iter()
            .collect::<Option<Vec<_>>>()
            .context("missing receipt")?;
        arrange(&path, cold)?;
        let before = io()?;
        let start = Instant::now();
        let nodes = if replay {
            ledger.accept(block)?;
            None
        } else {
            Some(store(&mut ledger, block, &entries, &receipts)?)
        };
        let ns = start.elapsed().as_nanos() as u64;
        let after = io()?;
        ensure!(ledger.head()? == block.header, "the replayed head differs");
        println!(
            "SCALE {}",
            serde_json::json!({
                "accounts": accounts,
                "kind": if replay { "replay" } else { "storage" },
                "cold": cold,
                "swaps": block.transactions.len(),
                "ns": ns,
                "read_calls": after[0] - before[0],
                "disk_read_bytes": after[1] - before[1],
                "disk_write_bytes": after[2] - before[2],
                "entries_read": entries.reads.len(),
                "entries_written": entries.writes.len(),
                "nodes_read": nodes.map(|n| n.0),
                "nodes_written": nodes.map(|n| n.1),
            })
        );
    }
    let status = fs::read_to_string("/proc/self/status")?;
    let peak = status.lines().find(|line| line.starts_with("VmHWM"));
    println!("peak memory of this process: {peak:?}");
    Ok(())
}
