use super::{model::*, verifier::Context, *};
use anyhow::{Result, anyhow};
use crt_zkvm::{
    auth::{Scheme, SigningKey},
    contract::{self, Contract},
    types::Id,
};
use std::{hint::black_box, time::Instant};

const AMM: &str = include_str!("../../examples/amm.shera");
fn pool(code: &[Contract]) -> Result<State> {
    let mut state = State::default();
    state.set_balance(0, 1, 1_000_000);
    state.set_balance(0, 2, 1_000_000);
    let add = Call {
        sender: 0,
        contract: 2,
        gas: 64000,
        args: vec![0, 0],
        deposits: vec![(1, 300000), (2, 400000)],
    };
    assert!(native::execute(code, &mut state, &[add], 1, 1)?[0].ok);
    Ok(state)
}
fn swap() -> Call {
    Call {
        sender: 0,
        contract: 2,
        gas: 64000,
        args: vec![1, 2, 132],
        deposits: vec![(1, 100)],
    }
}
fn median_ns(n: usize, mut run: impl FnMut() -> Result<()>) -> Result<u128> {
    let mut t = Vec::with_capacity(n);
    for _ in 0..n {
        let start = Instant::now();
        run()?;
        t.push(start.elapsed().as_nanos());
    }
    t.sort_unstable();
    Ok(t[n / 2])
}
#[test]
fn swap_edge() -> Result<()> {
    bench(1)
}
#[test]
fn swaps_two() -> Result<()> {
    bench(2)
}
#[test]
fn swaps_four() -> Result<()> {
    bench(4)
}
fn bench(n: usize) -> Result<()> {
    let code = [contract::compile(AMM)?];
    let state = pool(&code)?;
    let calls = vec![swap(); n];
    let start = Instant::now();
    let p = compile::build(&code)?;
    let compile_ms = start.elapsed().as_secs_f64() * 1000.;
    let ctx = Context {
        chain: Id([3; 32]),
        image: p.hash(),
        pre: state.root(),
        height: 2,
        time: 2,
    };
    let key = SigningKey::generate_with(Scheme::FnDsa512)?;
    let keys = std::array::from_fn(|_| key.verifying_key().clone());
    let sigs = ctx
        .messages(&calls)?
        .into_iter()
        .map(|m| key.sign(m))
        .collect::<Vec<_>>();
    let signatures_ns = median_ns(21, || ctx.signatures(&keys, &calls, &sigs))?;
    let mut post = state.clone();
    let receipts = native::execute(&code, &mut post, &calls, 2, 2)?;
    eprintln!("native {receipts:?}");
    assert_eq!(receipts[0].events, [132]);
    assert!(receipts.iter().all(|r| r.ok));
    let native_ns = median_ns(101, || {
        let mut s = state.clone();
        black_box(native::execute(&code, &mut s, &calls, 2, 2)?);
        black_box(s.root());
        Ok(())
    })?;
    let after = post.root();
    let start = Instant::now();
    let proof = prover::prove(&p, ctx, &state, &calls, after, &receipts)?;
    let prove_ms = start.elapsed().as_secs_f64() * 1000.;
    let peak = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let before = ENTERED.get();
    let verify_ns = median_ns(7, || {
        black_box(ctx.execution(&calls, after, &receipts, &proof)?);
        Ok(())
    })?;
    assert_eq!(before, ENTERED.get());
    let w = prover::witness(&p, ctx, &state, &calls)?;
    let trace = miden_vm::trace::build_trace(w.into_parts().0).map_err(|e| anyhow!("{e:?}"))?;
    let s = *trace.trace_len_summary();
    let (a, b, c) = trace.into_air_matrices();
    println!(
        "RESULT {}",
        serde_json::json!({"count":calls.len(),"gas":receipts[0].gas,"compile_ms":compile_ms,"cycles":s.core_trace_len(),"heights":s.padded_heights(),"main_cells":[a.values.len(),b.values.len(),c.values.len()],"prove_ms":prove_ms,"verify_ns":verify_ns,"proof_bytes":proof.len(),"native_ns":native_ns,"signatures_ns":signatures_ns,"peak":peak.lines().find(|s|s.starts_with("VmHWM"))})
    );
    Ok(())
}
