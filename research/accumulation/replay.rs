//! Built only in a temporary CI checkout by prepare.py.
use anyhow::{Result, ensure};
use crt_zkvm::{
    auth::Scheme,
    chain::{Action, Block},
    circuit,
    ledger::Ledger,
    probes,
    proof::{self, Call},
    types::Id,
};
use std::{fs, io::Write, path::Path, time::Instant};

const SWAPS: usize = 936;

// Input-oriented reserves. Quotient and minimum are equal for the existing
// benchmark calls. The host bounds the public values so no product wraps.
// This is a trace sizing fixture. It cannot authorize an AMM state change.
const ARITHMETIC: &str = "
LOAD r0 pub0
LOAD r1 pub1
LOAD r2 pub2
LOAD r3 pub3
MUL r4 997 r2
MUL r5 1000 r0
ADD r5 r5 r4
MUL r6 r4 r1
MUL r7 r5 r3
SUB r6 r6 r7
RANGE_CHECK r6 32
SUB r7 r5 r6
LOAD r4 1
SUB r7 r7 r4
RANGE_CHECK r7 32
ADD r0 r0 r2
SUB r1 r1 r3
WRITE 0 r0
WRITE 1 r1
HALT";

fn trace(block: &Block, path: &Path) -> Result<()> {
    let program = circuit::compile(ARITHMETIC, &|_| anyhow::bail!("unexpected call"))?;
    let mut reserves = [300000u64, 400000];
    let mut writer = std::io::BufWriter::new(fs::File::create(path)?);
    let mut cells = 0;
    let mut rows = 0;
    for (i, tx) in block.transactions.iter().take(58).enumerate() {
        let Action::Invoke { args, deposits, .. } = &tx.intent.action else {
            anyhow::bail!("not a swap")
        };
        ensure!(args.len() == 3 && deposits.len() == 1 && args[0].0 == 1);
        let a = i % 2;
        let b = 1 - a;
        let (x, y) = (reserves[a], reserves[b]);
        let amount = u64::try_from(deposits[0].amount.0)?;
        let q = u64::try_from(args[2].0)?;
        ensure!(args[1].0 == b as u128 + 1 && amount == 100 + (i as u64 * 37) % 261);
        ensure!((1..1 << 20).contains(&x) && (1..1 << 20).contains(&y) && q < y);
        ensure!(q == 997 * amount * y / (1000 * x + 997 * amount));
        let inputs = [x, y, amount, q];
        let call = Call::detached(Id::default(), &inputs, 0);
        let (values, n, output) = proof::research_trace(&program, call)?;
        ensure!(output[..2] == [x + amount, y - q]);
        ensure!(proof::evaluate(&program, call, &[])? == output);
        for wrong in [q - 1, q + 1] {
            let bad = [x, y, amount, wrong];
            ensure!(
                proof::evaluate(&program, Call::detached(Id::default(), &bad, 0), &[]).is_err()
            );
        }
        reserves[a] = x + amount;
        reserves[b] = y - q;
        if i == 0 {
            cells = values.len();
            rows = n;
        }
        ensure!(values.len() == cells && n == rows);
        for v in values {
            writer.write_all(&v.to_le_bytes())?;
        }
    }
    writer.flush()?;
    println!(
        "{}",
        serde_json::json!({"kind":"trace","steps":program.len(),"rows":rows,
       "width":cells/rows,"cells_per_swap":cells,"slice_cells":58*cells,"slice_bytes":58*cells*8})
    );
    Ok(())
}

fn main() -> Result<()> {
    let dir = std::env::args().nth(1).unwrap();
    let mode = std::env::args().nth(2).unwrap();
    let source = Ledger::open(&Path::new(&dir).join("net/node-0/shera.db"))?;
    let temp = tempfile::tempdir()?;
    let mut observer =
        Ledger::initialize(&temp.path().join("replay.db"), source.genesis().clone())?;
    let cores = std::thread::available_parallelism()?.get();
    if mode == "probes" {
        ensure!(cores == 1);
    }
    let mut measured = 0;
    for h in 1..=source.head()?.height {
        let block = source.block(h)?.unwrap();
        if block.transactions.len() != SWAPS {
            observer.accept(&block)?;
            continue;
        }
        if measured == 0 {
            trace(&block, Path::new("slice.bin"))?;
        }
        ensure!(
            block.transactions.iter().all(|tx| tx.approvals.len() == 1
                && tx.approvals[0].signature.scheme() == Scheme::FnDsa512)
        );
        probes::take();
        let start = Instant::now();
        observer.accept(&block)?;
        let elapsed = start.elapsed().as_nanos() as u64;
        let [sig, state, trie, nsig, nstate, ntrie] = probes::take();
        if mode == "probes" {
            ensure!(nsig >= SWAPS as u64 && nstate > 0 && ntrie > 0);
        }
        ensure!(observer.head()? == block.header);
        for tx in &block.transactions {
            ensure!(
                observer
                    .receipt(tx.intent.id()?)?
                    .is_some_and(|r| r.succeeded())
            );
        }
        println!(
            "{}",
            serde_json::json!({"kind":mode,"cores":cores,"height":h,
            "id":block.header.id()?,"gas":block.header.gas_used,"swaps":SWAPS,"ns":elapsed,
            "sig_ns":sig,"state_ns":state,"trie_ns":trie,"rest_ns":elapsed-sig-state-trie,
            "checks":nsig,"state_hashes":nstate,"trie_hashes":ntrie})
        );
        measured += 1;
    }
    ensure!(measured == 9);
    Ok(())
}
