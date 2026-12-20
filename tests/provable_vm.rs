//! Public proof integration tests. All blocks use real signed ledger actions.
use std::collections::BTreeMap;

use anyhow::{Result, ensure};
use crt_zkvm::{
    auth::{Scheme, SigningKey},
    chain::{Action, Block, Deposit, Genesis, Header, Kind, Receipt, VERSION, Validator},
    contract::{hash_words, id_words},
    ledger::{BatchOptions, Ledger, vm},
    merkle::NodeRecord,
    state_proof::{contract_account, contract_key},
    types::{Amount, Id, NATIVE, SUPPLY, UNIT, address, encode, public},
};
use tempfile::{TempDir, tempdir};

const AMM: &str = include_str!("../examples/amm.shera");
const ROUTER: &str = include_str!("../examples/router.shera");
const TOKENS: [&str; 2] = ["AAA", "BBB"];

fn invoke(contract: Id, args: &[u128], funds: &[(&str, u128)]) -> Action {
    Action::Invoke {
        contract,
        args: args.iter().copied().map(Amount).collect(),
        accounts: vec![],
        deposits: funds
            .iter()
            .map(|&(symbol, n)| Deposit {
                symbol: symbol.into(),
                amount: Amount(n),
            })
            .collect(),
    }
}

struct Chain {
    db: Ledger,
    validator: SigningKey,
    keys: Vec<SigningKey>,
    _tmp: TempDir,
}
struct Batch {
    parent: Header,
    block: Block,
    receipts: Vec<Receipt>,
}

impl Chain {
    fn new() -> Result<Self> {
        let tmp = tempdir()?;
        let validator = SigningKey::generate_with(Scheme::FnDsa512)?;
        let keys = (0..4)
            .map(|_| SigningKey::generate_with(Scheme::FnDsa512))
            .collect::<Result<Vec<_>>>()?;
        let genesis = Genesis {
            protocol: VERSION,
            chain_id: "proof-test".into(),
            timestamp: 1_700_000_000,
            block_millis: 0,
            staking: None,
            validators: vec![Validator::new(validator.verifying_key().clone(), 1)],
            allocations: BTreeMap::from([(address(public(&keys[0])), Amount(SUPPLY))]),
            maintenance: address(public(&validator)),
            faucet: None,
            faucet_limit: Amount(0),
        };
        let db = Ledger::initialize(&tmp.path().join("ledger.db"), genesis)?;
        Ok(Self {
            db,
            validator,
            keys,
            _tmp: tmp,
        })
    }
    fn batch(&mut self, actions: Vec<(usize, Action, u64)>) -> Result<Batch> {
        let n = actions.len();
        let parent = self.db.head()?;
        let signed = self.db.sign_actions(
            &self.keys,
            actions,
            BatchOptions {
                lifetime: 8,
                limit: n,
                fee_cap: None,
            },
        )?;
        let (block, receipts) = self.db.seal(&self.validator, signed)?;
        ensure!(receipts.len() == n);
        Ok(Batch {
            parent,
            block,
            receipts,
        })
    }
    fn setup(&mut self, action: Action) -> Result<Receipt> {
        let r = self
            .batch(vec![(0, action, 2_000_000)])?
            .receipts
            .pop()
            .unwrap();
        ensure!(r.succeeded(), "{:?}", r.status);
        Ok(r)
    }
    fn deploy(&mut self, name: &str, source: &str) -> Result<Id> {
        Ok(self
            .setup(Action::Deploy {
                name: name.into(),
                version: 1,
                kind: Kind::Contract,
                source: source.into(),
            })?
            .output
            .unwrap())
    }
    fn pool(&mut self) -> Result<Id> {
        for token in TOKENS {
            self.setup(Action::CreateToken {
                name: token.into(),
                symbol: token.into(),
                decimals: 0,
                supply: Amount(3_000_000),
            })?;
        }
        let amm = self.deploy("amm", AMM)?;
        self.setup(invoke(amm, &[0, 0], &[("AAA", 300_000), ("BBB", 400_000)]))?;
        for i in 1..4 {
            let to = address(public(&self.keys[i]));
            for (symbol, n) in [(NATIVE, 1000 * UNIT), ("AAA", 300_000), ("BBB", 300_000)] {
                self.setup(Action::Send {
                    to,
                    symbol: symbol.into(),
                    amount: Amount(n),
                })?;
            }
        }
        Ok(amm)
    }
    fn check(&self, batch: &Batch) -> Result<vm::Proved> {
        let Batch {
            parent,
            block,
            receipts,
        } = batch;
        let set = self.db.committee()?;
        let native = self.db.replay_contract_block(parent, &set, block)?;
        assert_eq!(&native, receipts);
        let proof = self.db.prove_contract_block(parent, &set, block)?;
        assert_eq!(&proof.receipts, receipts);
        let check = vm::verify(self.db.genesis(), parent, &set, block, &proof.bytes)?;
        assert_eq!(&check.receipts, receipts);
        Ok(proof)
    }
    fn swaps(&mut self, amm: Id, n: usize) -> Result<Batch> {
        let mut pool = [300000u128, 400000];
        let mut expected = Vec::new();
        let mut actions = vec![];
        for i in 0..n {
            let amount = 100 + ((i * 37) % 261) as u128;
            let side = i % 2;
            let out = 997 * amount * pool[1 - side] / (1000 * pool[side] + 997 * amount);
            pool[side] += amount;
            pool[1 - side] -= out;
            actions.push((
                i % 4,
                invoke(
                    amm,
                    &[1, (2 - side) as u128, out],
                    &[(TOKENS[side], amount)],
                ),
                64000,
            ));
            expected.push(Amount(out));
        }
        let b = self.batch(actions)?;
        for (r, want) in b.receipts.iter().zip(expected) {
            ensure!(
                r.succeeded()
                    && r.events == [want]
                    && r.payouts.len() == 1
                    && r.payouts[0].amount == want,
                "wrong fill {r:?}"
            );
        }
        for (i, tok) in TOKENS.iter().enumerate() {
            let k = hash_words(hash_words(1, 2), 1 + i as u128);
            ensure!(self.db.contract_value(amm, None, k)? == pool[i]);
            let held = self.db.balance(contract_account(amm), tok)?;
            let mut supply = held;
            for key in &self.keys {
                supply += self.db.balance(address(public(key)), tok)?;
            }
            ensure!(held == pool[i] && supply == 3_000_000);
        }
        Ok(b)
    }
}

#[test]
fn prove_swaps_and_reject_wrong_state_or_transcript() -> Result<()> {
    let mut c = Chain::new()?;
    let amm = c.pool()?;
    let batch = c.swaps(amm, 3)?;
    let p = c.check(&batch)?;
    let set = c.db.committee()?;
    let reject = |buf: &[u8]| {
        assert!(vm::verify(c.db.genesis(), &batch.parent, &set, &batch.block, buf).is_err())
    };
    let (nodes, tail) = postcard::take_from_bytes::<Vec<NodeRecord>>(&p.bytes)?;
    let reserve = contract_key(amm, None, hash_words(hash_words(1, 2), 1));
    let balance = crt_zkvm::state_proof::balance_key(contract_account(amm), "AAA");
    for target in [reserve, balance] {
        let mut forged = nodes.clone();
        let mut found = false;
        for rec in &mut forged {
            if let NodeRecord::Leaf { key, value } = rec
                && *key == target
            {
                *value = encode(&Amount(1))?;
                found = true;
            }
        }
        assert!(found);
        forged.sort_by_key(NodeRecord::id);
        reject(&[encode(&forged)?, tail.to_vec()].concat());
        forged.retain(|r| !matches!(r,NodeRecord::Leaf{key,..} if *key==target));
        reject(&[encode(&forged)?, tail.to_vec()].concat());
    }
    for i in [
        0,
        p.stats.state_bytes,
        p.bytes.len() - p.stats.stark_bytes / 2,
        p.bytes.len() - 1,
    ] {
        let mut bytes = p.bytes.clone();
        bytes[i] ^= 1;
        reject(&bytes);
    }
    reject(&p.bytes[..p.bytes.len() - 1]);
    reject(&[p.bytes.clone(), vec![0]].concat());
    reject(&[]);
    let mut bad = batch.parent.clone();
    bad.state_root = Id::default();
    assert!(vm::verify(c.db.genesis(), &bad, &set, &batch.block, &p.bytes).is_err());
    let mut other = batch.block.clone();
    other.transactions.swap(0, 1);
    assert!(vm::verify(c.db.genesis(), &batch.parent, &set, &other, &p.bytes).is_err());
    other = batch.block.clone();
    other.header.state_root = Id::default();
    assert!(vm::verify(c.db.genesis(), &batch.parent, &set, &other, &p.bytes).is_err());
    Ok(())
}

fn mixed(c: &mut Chain) -> Result<Batch> {
    let amm = c.pool()?;
    let router = c.deploy("router", ROUTER)?;
    let [hi, lo] = id_words(amm);
    let wide = c.deploy(
        "wide",
        "MULDIV r0 arg0 arg1 arg2\nASTORE 0 9 r0\nALOAD r1 0 9\nEMIT r1\nHALT",
    )?;
    let failed = c.deploy(
        "failed",
        "SSTORE 1 123\nEMIT 10\nADD r0 arg0 1\nREQUIRE r0\nHALT",
    )?;
    let b = c.batch(vec![
        (1, invoke(amm, &[1, 2, 0], &[("AAA", 100)]), 64000),
        (2, invoke(router, &[hi, lo, 1, 1], &[("BBB", 120)]), 100000),
        (0, invoke(wide, &[u128::MAX, 10, 10], &[]), 64000),
        (0, invoke(amm, &[1, 2, u128::MAX], &[("AAA", 200)]), 64000),
        (0, invoke(failed, &[u128::MAX], &[]), 64000),
        (0, invoke(failed, &[1], &[]), 23501),
        (0, invoke(wide, &[10, 20, 0], &[]), 64000),
        (0, invoke(wide, &[10], &[]), 64000),
        (1, invoke(amm, &[1, 1, 0], &[("BBB", 200)]), 64000),
    ])?;
    for (i, r) in b.receipts.iter().enumerate() {
        assert_eq!(r.succeeded(), matches!(i, 0..=2 | 8), "{r:?}");
        assert!(r.fee.0 > 0);
    }
    assert_eq!(b.receipts[1].payouts.len(), 2);
    assert_eq!(b.receipts[2].events, [Amount(u128::MAX)]);
    assert_eq!(b.receipts[5].gas_used, 23501);
    assert_eq!(c.db.contract_value(failed, None, 1)?, 0);
    assert_eq!(
        c.db.balance(contract_account(amm), "AAA")?,
        c.db.contract_value(amm, None, hash_words(hash_words(1, 2), 1))?
    );
    Ok(b)
}

#[test]
fn one_proof_for_distinct_programs_nested_calls_fees_and_reverts() -> Result<()> {
    let mut c = Chain::new()?;
    let b = mixed(&mut c)?;
    c.check(&b)?;
    Ok(())
}

#[test]
fn zero_arithmetic_host_calls_and_non_contract_rejection() -> Result<()> {
    let mut c = Chain::new()?;
    let id = c.deploy("echo", "SSTORE 0 arg0\nSLOAD r0 0\nEMIT r0\nHALT")?;
    let b = c.batch(vec![(0, invoke(id, &[12], &[]), 64000)])?;
    let p = c.check(&b)?;
    assert_eq!(p.stats.active_rows, 0);
    let other = c.batch(vec![(
        0,
        Action::Send {
            symbol: NATIVE.into(),
            amount: Amount(1),
            to: address(public(&c.keys[1])),
        },
        64000,
    )])?;
    assert!(
        c.db.prove_contract_block(&other.parent, &c.db.committee()?, &other.block)
            .is_err()
    );
    Ok(())
}

// Invoked in fresh processes by scripts/provable_bench.py. No wallet cache
// entries survive from signing to the measured transition or verifier.
#[test]
#[ignore = "CI measurement worker"]
fn profile_contract_vm() -> Result<()> {
    use crt_zkvm::types::decode;
    use serde_json::json;
    use std::{env, fs, path::PathBuf, time::Instant};
    let path = PathBuf::from(env::var("VM_FIXTURE")?);
    let command = env::var("VM_PHASE")?;
    let sample = path.join("sample.bin");
    let dbfile = path.join("observer.db");
    let wire = path.join("wire.bin");
    if command == "setup" {
        let n = env::var("VM_CALLS")?.parse::<usize>()?;
        let mut c = Chain::new()?;
        let b = if n == 0 {
            mixed(&mut c)?
        } else {
            let amm = c.pool()?;
            c.swaps(amm, n)?
        };
        fs::write(
            sample,
            encode(&(c.db.genesis(), b.parent, b.block, b.receipts))?,
        )?;
        drop(c.db);
        fs::copy(c._tmp.path().join("ledger.db"), dbfile)?;
        return Ok(());
    }
    let (g, parent, block, expected): (Genesis, Header, Block, Vec<Receipt>) =
        decode(&fs::read(sample)?)?;
    let set = g.committee();
    let elapsed = |start: Instant| start.elapsed().as_nanos() as u64;
    let result = if command == "verify" {
        let buf = fs::read(wire)?;
        let start = Instant::now();
        let v = vm::verify(&g, &parent, &set, &block, &buf)?;
        let ns = elapsed(start);
        assert_eq!(expected, v.receipts);
        json!({"verify_ns":ns,"verify_stark_ns":v.stark_ns})
    } else {
        let db = Ledger::open(&dbfile)?;
        let start = Instant::now();
        if command == "native" {
            let native = db.replay_contract_block(&parent, &set, &block)?;
            let ns = elapsed(start);
            assert_eq!(expected, native);
            let hot = Instant::now();
            let second = db.replay_contract_block(&parent, &set, &block)?;
            let hot_ns = elapsed(hot);
            assert_eq!(second, native);
            json!({"native_ns":ns,"warm_ns":hot_ns})
        } else {
            ensure!(command == "prove");
            let prepared = db.prepare_contract_block(&parent, &set, &block)?;
            let staged_ns = elapsed(start);
            let p = prepared.prove()?;
            let ns = elapsed(start);
            assert_eq!(expected, p.receipts);
            let commitment = prepared.commitment_ns()?;
            fs::write(wire, &p.bytes)?;
            json!({"prepare_ns":staged_ns,"prove_ns":ns,"first_commit_ns":commitment,
                "proof_bytes":p.bytes.len(),"stats":p.stats,"tx_bytes":encode(&block.transactions)?.len(),
                "gas":block.header.gas_used,"calls":expected.len(),"successes":expected.iter().filter(|r|r.succeeded()).count()})
        }
    };
    println!("MEASURE {result}");
    Ok(())
}
