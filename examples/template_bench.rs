//! Prove and verify a set of private templates and print what each costs.
//!
//! Only the public proof API is used, so the same file measures any circuit
//! version. Run with `cargo run --release --example template_bench`.
use std::time::Instant;

use anyhow::{Result, ensure};
use crt_zkvm::{
    circuit::{self, Environment},
    proof::{self, Call, PreparedCircuit},
    types::Id,
};

const REPEATS: usize = 5;
const OPEN_COMMITMENT: &str = "LOAD r0 priv0\nLOAD r1 priv1\nLOAD r2 priv2\nLOAD r3 priv3\nPOSEIDON\nASSERT r0 pub0\nASSERT r1 pub1\nASSERT r2 pub2\nASSERT r3 pub3\nLOAD r0 priv0\n";
const AGE: &str =
    "RANGE_CHECK r0 22\nLOAD r1 pub4\nSUB r2 r1 r0\nRANGE_CHECK r2 22\nWRITE 1\nHALT\n";
const DIGEST: &str = "LOAD r0 priv0\nLOAD r1 priv1\nLOAD r2 priv2\nLOAD r3 priv3\nPOSEIDON\nWRITE 0 r0\nWRITE 1 r1\nWRITE 2 r2\nWRITE 3 r3\nHALT\n";
/// Codex's swap sizing fixture from research/accumulation: it checks a
/// constant-product quote with two 32-bit range checks.
const QUOTE: &str = "LOAD r0 pub0\nLOAD r1 pub1\nLOAD r2 pub2\nLOAD r3 pub3\nMUL r4 997 r2\nMUL r5 1000 r0\nADD r5 r5 r4\nMUL r6 r4 r1\nMUL r7 r5 r3\nSUB r6 r6 r7\nRANGE_CHECK r6 32\nSUB r7 r5 r6\nLOAD r4 1\nSUB r7 r7 r4\nRANGE_CHECK r7 32\nADD r0 r0 r2\nSUB r1 r1 r3\nWRITE 0 r0\nWRITE 1 r1\nHALT\n";
const BRANCH: &str = "LOAD r1 priv0\nLOAD r2 priv1\nJUMP r2 done\nRANGE_CHECK r1 8\ndone:\nMUL r3 r1 r1\nWRITE r3\nHALT\n";

fn compile(source: &str) -> Result<circuit::Program> {
    circuit::compile(source, &|_| anyhow::bail!("no template calls here"))
}
fn call(public: &[u64], old: [u64; 4]) -> Call<'_> {
    Call {
        context: Id([7; 32]),
        env: Environment::default(),
        public,
        old,
    }
}
fn median(values: &mut [f64]) -> f64 {
    values.sort_by(f64::total_cmp);
    values[values.len() / 2]
}
fn measure(name: &str, source: &str, call: Call<'_>, private: &[u64]) -> Result<()> {
    let program = compile(source)?;
    let steps = program.len();
    let height = (steps + 1).next_power_of_two().max(128);
    let prepared = PreparedCircuit::new(program)?;
    let (mut prove_ms, mut verify_ms) = (Vec::new(), Vec::new());
    let mut size = 0;
    for _ in 0..REPEATS {
        let clock = Instant::now();
        let (out, bytes) = prepared.prove(call, private)?;
        prove_ms.push(clock.elapsed().as_secs_f64() * 1000.0);
        let clock = Instant::now();
        prepared.verify(call, out, &bytes)?;
        verify_ms.push(clock.elapsed().as_secs_f64() * 1000.0);
        size = bytes.len();
    }
    println!(
        "| {name} | {steps} | {height} | {} | {size} | {:.1} | {:.2} |",
        prepared.trace_width(),
        median(&mut prove_ms),
        median(&mut verify_ms)
    );
    Ok(())
}

fn main() -> Result<()> {
    println!(
        "Private template proofs on {}, median of {REPEATS} runs\n",
        std::env::consts::ARCH
    );
    println!("| Template | Steps | Rows | Columns | Proof bytes | Prove ms | Verify ms |");
    println!("| --- | ---: | ---: | ---: | ---: | ---: | ---: |");
    measure(
        "field_add",
        "LOAD r0 pub0\nLOAD r1 pub1\nADD r0 r0 r1\nWRITE r0\nHALT\n",
        call(&[2, 3], [0; 4]),
        &[],
    )?;
    measure(
        "private_range",
        "LOAD r0 priv0\nRANGE_CHECK r0 16\nWRITE 1\nHALT\n",
        call(&[], [0; 4]),
        &[1234],
    )?;
    let secret = [20_000, 11, 12, 13];
    let digest = proof::evaluate(&compile(DIGEST)?, call(&[], [0; 4]), &secret)?;
    let age_public = [digest[0], digest[1], digest[2], digest[3], 25_000];
    measure(
        "identity_age",
        &format!("{OPEN_COMMITMENT}{AGE}"),
        call(&age_public, [0; 4]),
        &secret,
    )?;
    let (x, y, amount) = (300_000u64, 400_000u64, 100u64);
    let quote = 997 * amount * y / (1000 * x + 997 * amount);
    let quote_public = [x, y, amount, quote];
    let out = proof::evaluate(&compile(QUOTE)?, call(&quote_public, [0; 4]), &[])?;
    ensure!(out[..2] == [x + amount, y - quote], "quote fixture changed");
    measure("swap_quote", QUOTE, call(&quote_public, [0; 4]), &[])?;
    let ranges = format!(
        "LOAD r0 priv0\n{}WRITE r0\nHALT\n",
        "RANGE_CHECK r0 32\n".repeat(8)
    );
    measure("eight_ranges", &ranges, call(&[], [0; 4]), &[123_456_789])?;
    measure("branch", BRANCH, call(&[], [0; 4]), &[3, 0])?;
    Ok(())
}
