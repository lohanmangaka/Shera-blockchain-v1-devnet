//! Block replay on SQLite as the number of accounts grows. This is a
//! benchmark, not part of the node. See .github/workflows/edge-storage.yml,
//! which adds this file and an adapter to each version it compares.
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
use crate::{auth::Scheme, contract::hash_words, types::SUPPLY};

/// What differs between the versions: the keys of balances and receipts.
mod adapter;
use adapter::{held, old_id};

const SWAPS: usize = 936;
/// This is a test build, and tests use small limits. The workflow puts back
/// the ones of a release, or the results would describe another program.
const _: () = assert!(merkle::HISTORY == 1024);
/// Receipts of earlier blocks, about 1,070 blocks of swaps.
const OLD_RECEIPTS: u64 = 1_000_000;
/// Blocks until a trader's transaction expires. Most keep the default of the
/// command line and signed up to five blocks ago.
const LIFETIMES: [u64; 8] = [59, 60, 61, 62, 63, 64, 256, 1024];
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

/// Adds idle accounts to the head state. Each has sent before, so it has a
/// native balance, a nonce record and a registered key. Entries go in sorted
/// by key, which leaves the tables as compact as SQLite makes them. The extra
/// balances are not part of the token's recorded supply, which no block checks.
fn fill(path: &Path, idle: usize) -> Result<()> {
    let mut db = Connection::open(path)?;
    db.pragma_update(None, "journal_mode", "OFF")?;
    db.pragma_update(None, "synchronous", "OFF")?;
    let tx = db.transaction()?;
    let mut head: Header = metadata(&tx, "head")?;
    let mut registered = None;
    merkle::each_entry(&tx, Space::State, |_, value| {
        registered = registered.take().or((value.len() > 800).then_some(value));
        Ok(())
    })?;
    let registered = registered.context("no registered key to copy")?;
    let mut entries = Vec::with_capacity(3 * idle);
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
        let amount = Amount(UNIT + u128::from(i));
        entries.push((held(wallet, 0), encode(&amount)?));
        entries.push((account_key(wallet), encode(&record)?));
        entries.push((signer_key(id), key));
    }
    entries.sort_unstable_by_key(|entry| entry.0);
    let mut nodes = Nodes::scan(&tx, head.height)?;
    for part in entries.chunks(4096) {
        let tree = Trie::new(&tx);
        for (key, value) in part {
            tree.set(Space::State, *key, value.clone());
        }
        let changes = tree.finish(&nodes)?;
        changes.apply(&tx, None)?;
        nodes.patch(&changes);
    }
    head.state_root = nodes.roots()[0];
    set_metadata(&tx, "head", &head)?;
    fill_receipts(&tx)?;
    tx.commit()?;
    db.pragma_update(None, "journal_mode", "WAL")?;
    Ok(())
}

/// Adds receipts of old transactions, like the longest one so far.
fn fill_receipts(db: &Connection) -> Result<()> {
    let like: Vec<u8> = db.query_row(
        "SELECT bytes FROM receipts ORDER BY length(bytes) DESC LIMIT 1",
        [],
        |r| r.get(0),
    )?;
    let like: Receipt = decode(&like)?;
    let mut ids: Vec<Id> = (0..OLD_RECEIPTS).map(|i| old_id("old", i)).collect();
    ids.sort_unstable();
    let mut put = db.prepare("INSERT INTO receipts(id,bytes) VALUES(?,?)")?;
    for hash in ids {
        let receipt = Receipt {
            hash,
            ..like.clone()
        };
        put.execute(rusqlite::params![hash, encode(&receipt)?])?;
    }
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
    fs::write(dir.join("genesis.json"), serde_json::to_vec(&genesis)?)?;
    let mut chain = Ledger::initialize(&path, genesis)?;
    let seal = |chain: &mut Ledger, actions: Vec<(usize, Action, u64)>| -> Result<_> {
        let mut groups: BTreeMap<u64, Vec<_>> = BTreeMap::new();
        for action in actions {
            let lifetime = LIFETIMES[action.0 % LIFETIMES.len()];
            groups.entry(lifetime).or_default().push(action);
        }
        let mut transactions = Vec::new();
        for (lifetime, actions) in groups {
            let options = BatchOptions {
                lifetime,
                limit: MAX_BLOCK_TXS,
                fee_cap: None,
            };
            transactions.extend(chain.sign_actions(&keys, actions, options)?);
        }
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
    let mut blocks = Vec::with_capacity(BLOCKS);
    for round in 1..=BLOCKS {
        let (block, _) = seal(&mut chain, swaps(contract, round))?;
        let entries = touched(&chain, &block, contract)?;
        blocks.push((block, entries));
    }
    fs::write(dir.join("blocks.bin"), encode(&blocks)?)?;
    Ok(())
}

/// Every state entry a swap block reads, and each new value it leaves.
#[derive(Serialize, Deserialize)]
struct Touched {
    reads: Vec<Id>,
    writes: Vec<(Id, Vec<u8>)>,
}
fn touched(chain: &Ledger, block: &Block, contract: Id) -> Result<Touched> {
    let holder = contract_account(contract);
    let pool = hash_words(1, 2);
    let mut keys = BTreeSet::from([token_key(NATIVE)]);
    for (number, symbol) in (1..).zip(TOKENS) {
        keys.extend([
            token_key(symbol),
            token_number_key(number),
            held(holder, number),
        ]);
    }
    keys.extend((1..=2).map(|field| contract_key(contract, None, hash_words(pool, field))));
    for tx in &block.transactions {
        let wallet = tx.intent.sender;
        keys.extend([
            account_key(wallet),
            signer_key(tx.approvals[0].key),
            held(wallet, 0),
        ]);
        keys.extend([1, 2].map(|asset| held(wallet, asset)));
    }
    let (_, changes) = chain.changes(block.header.height - 1)?;
    let mut writes = Vec::with_capacity(changes.entries.len());
    for (space, key, value) in changes.entries {
        ensure!(
            space == Space::State && keys.contains(&key),
            "a swap block changed an unexpected entry"
        );
        writes.push((key, value));
    }
    Ok(Touched {
        reads: Vec::from_iter(keys),
        writes,
    })
}

/// The storage work of a block and nothing else. Any way of checking the
/// block has to do this much with the node's present storage. Reaching the
/// header's state root shows that no entry is missing.
fn store(
    ledger: &mut Ledger,
    block: &Block,
    entries: &Touched,
    receipts: Vec<Receipt>,
) -> Result<()> {
    let db = ledger
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    let parent: Header = metadata(&db, "head")?;
    let tree = Trie::new(&db);
    for &key in &entries.reads {
        std::hint::black_box(tree.get(Space::State, key)?);
    }
    for (key, value) in &entries.writes {
        tree.set(Space::State, *key, value.clone());
    }
    let nodes = ledger
        .index
        .hold()?
        .at(&db, parent.height, roots(&parent))?;
    let changes = tree.finish(&nodes)?;
    drop(nodes);
    ensure!(
        changes.roots == roots(&block.header),
        "the storage replay missed a state entry"
    );
    let transition = Transition {
        height: block.header.height,
        header: block.header.id()?,
        changes,
        receipts,
    };
    finalize(db, &ledger.index, block, &transition)
}

/// This process's resident memory.
fn resident() -> Result<u64> {
    let status = fs::read_to_string("/proc/self/status")?;
    let line = status.lines().find_map(|line| line.strip_prefix("VmRSS:"));
    let kilobytes = line.and_then(|line| line.split_whitespace().next());
    Ok(1024
        * kilobytes
            .context("missing memory counter")?
            .parse::<u64>()?)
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
    let variant = setting("SHERA_VARIANT")?;
    let dir = PathBuf::from(setting("SHERA_SCALE_DIR")?);
    let path = dir.join("observer.db");
    let blocks: Vec<(Block, Touched)> = decode(&fs::read(dir.join("blocks.bin"))?)?;
    ensure!(blocks.len() == BLOCKS, "unexpected block count");
    let archive = Ledger::open(&dir.join("sequencer.db"))?;
    let mut ledger = Ledger::open(&path)?;

    // What a node does once, when it starts.
    for cold in [true, false] {
        arrange(&path, cold)?;
        let node = Ledger::open(&path)?;
        let (before, memory) = (io()?, resident()?);
        let start = Instant::now();
        node.load_index()?;
        println!(
            "SCALE {}",
            serde_json::json!({
                "variant": variant, "accounts": accounts, "kind": "startup", "cold": cold,
                "ns": start.elapsed().as_nanos() as u64,
                "memory_bytes": resident()?.saturating_sub(memory),
                "disk_read_bytes": io()?[1] - before[1],
            })
        );
    }
    ledger.load_index()?;

    // Signatures alone, with keys decoded from state as replay does.
    let tree = Trie::new(&archive.db);
    let mut work = Vec::with_capacity(SWAPS);
    for tx in &blocks[0].0.transactions {
        let approval = &tx.approvals[0];
        let key = registered_key(&tree, approval.key)?.context("unregistered trader")?;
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
            "variant": variant, "accounts": accounts, "kind": "signatures", "count": work.len(), "ns": signatures,
            "database_bytes": fs::metadata(&path)?.len(),
            "block_bytes": encode(&blocks[0].0)?.len(),
        })
    );

    for (i, (block, entries)) in blocks.iter().enumerate() {
        let (replay, cold) = (i % 2 == 0, i / 2 % 2 == 1);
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
        if replay {
            ledger.accept(block)?;
        } else {
            store(&mut ledger, block, entries, receipts)?;
        }
        let ns = start.elapsed().as_nanos() as u64;
        let after = io()?;
        ensure!(ledger.head()? == block.header, "the replayed head differs");
        let undo: i64 = ledger.db.query_row(
            "SELECT length(bytes) FROM undo WHERE height=?1",
            [block.header.height as i64],
            |r| r.get(0),
        )?;
        println!(
            "SCALE {}",
            serde_json::json!({
                "variant": variant, "accounts": accounts,
                "kind": if replay { "replay" } else { "storage" },
                "cold": cold,
                "swaps": block.transactions.len(),
                "ns": ns,
                "read_calls": after[0] - before[0],
                "disk_read_bytes": after[1] - before[1],
                "disk_write_bytes": after[2] - before[2],
                "entries_read": entries.reads.len(),
                "entries_written": entries.writes.len(),
                "undo_bytes": undo,
            })
        );
    }
    let status = fs::read_to_string("/proc/self/status")?;
    let peak = status.lines().find(|line| line.starts_with("VmHWM"));
    println!("peak memory of this process: {peak:?}");
    Ok(())
}

/// Asks for a full block's worth of receipts, as `POST /v1/receipts` allows:
/// the latest ones, old ones and ones that do not exist.
#[test]
#[ignore = "looks up receipts in the database that `prepare` left in SHERA_SCALE_DIR"]
fn lookup() -> Result<()> {
    let variant = setting("SHERA_VARIANT")?;
    let dir = PathBuf::from(setting("SHERA_SCALE_DIR")?);
    let path = dir.join("sequencer.db");
    let blocks: Vec<(Block, Touched)> = decode(&fs::read(dir.join("blocks.bin"))?)?;
    let (latest, _) = blocks.last().context("no blocks")?;
    let latest = latest
        .transactions
        .iter()
        .map(|tx| tx.intent.id())
        .collect::<Result<Vec<_>>>()?;
    let made = |kind: &str| -> Vec<Id> { (0..SWAPS as u64).map(|i| old_id(kind, i)).collect() };
    let cases = [
        ("latest", latest, true),
        ("old", made("old"), true),
        ("unknown", made("unknown"), false),
    ];
    // SQLite deletes its log with the last connection, and `arrange` reads it.
    let _open = Ledger::open(&path)?;
    for cold in [false, true] {
        for (which, ids, exist) in &cases {
            for _ in 0..5 {
                arrange(&path, cold)?;
                let ledger = Ledger::open(&path)?;
                let before = io()?;
                let start = Instant::now();
                let receipts = ledger.receipts(ids)?;
                let ns = start.elapsed().as_nanos() as u64;
                ensure!(receipts.iter().all(|r| r.is_some() == *exist), "{which}");
                println!(
                    "LOOKUP {}",
                    serde_json::json!({
                        "variant": variant, "which": which, "cold": cold, "receipts": ids.len(),
                        "ns": ns, "disk_read_bytes": io()?[1] - before[1],
                    })
                );
            }
        }
    }
    Ok(())
}
