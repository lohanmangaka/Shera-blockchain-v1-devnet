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

fn invoke(id: u32, args: Vec<u128>) -> Call {
    Call {
        sender: 0,
        contract: id,
        args,
        gas: 64000,
        deposits: vec![],
    }
}
fn differential(src: &[&str], mut state: State, calls: &[Call]) -> Result<(State, Vec<Receipt>)> {
    let code = src
        .iter()
        .map(|s| contract::compile(s))
        .collect::<Result<Vec<_>>>()?;
    let p = compile::build(&code)?;
    let ctx = Context {
        chain: Id([3; 32]),
        image: p.hash(),
        pre: state.root(),
        height: 2,
        time: 3,
    };
    let w = prover::witness(&p, ctx, &state, calls)?;
    let receipts = native::execute(&code, &mut state, calls, 2, 3)?;
    let expected = verifier::outputs(ctx.pre, calls, state.root(), &receipts)?;
    assert_eq!(*w.claim().stack_outputs(), expected, "{receipts:?}");
    Ok((state, receipts))
}

#[test]
fn nested_and_rollback() -> Result<()> {
    let outer = "LOAD r0 arg0\nCALL 0 3 1 25\nEMIT r0\nEMIT r1\nREQUIRE arg1\nHALT";
    let inner = "SLOAD r0 7\nADD r0 r0 arg0\nSSTORE 7 r0\nPAY 1 5 1\nEMIT r0\nEMIT acct0_lo\nHALT";
    let mut state = State::default();
    state.set_balance(2, 1, 100);
    let calls = [
        invoke(2, vec![17, 1]),
        invoke(2, vec![2, 0]),
        invoke(2, vec![3, 1]),
    ];
    let (after, r) = differential(&[outer, inner], state, &calls)?;
    assert_eq!(after.balance(0, 1), 10);
    assert_eq!(after.balance(2, 1), 50);
    assert_eq!(after.balance(3, 1), 40);
    assert_eq!(after.lookup(3, None, 7), 20);
    assert_eq!(r[0].events, [17, 2]);
    assert!(!r[1].ok && r[1].payments.is_empty());
    assert_eq!(r[2].events, [20, 2]);
    let recursive = ["CALL 0 3 0 0\nHALT", "CALL 0 2 0 0\nHALT"];
    let (_, r) = differential(&recursive, State::default(), &[invoke(2, vec![])])?;
    assert!(!r[0].ok);
    assert_eq!(r[0].gas, 26000);
    Ok(())
}

#[test]
fn full_width_and_failure_gas() -> Result<()> {
    let wide = "MULDIV r0 arg0 arg1 arg2\nEMIT r0\nHALT";
    let max = u128::MAX;
    let mut oog = invoke(2, vec![1, 2, 3]);
    oog.gas = 21021;
    let calls = [
        invoke(2, vec![max, max, max]),
        invoke(2, vec![max, max, 1]),
        invoke(2, vec![max, 1, 0]),
        invoke(2, vec![]),
        oog,
    ];
    let (_, r) = differential(&[wide], State::default(), &calls)?;
    assert_eq!(r[0].events, [max]);
    assert!(r[1..].iter().all(|r| !r.ok));
    assert_eq!(
        r.iter().map(|r| r.gas).collect::<Vec<_>>(),
        [21120, 21020, 21020, 21020, 21021]
    );
    let logic = "SHL r0 arg0 arg1\nSHR r1 arg0 arg1\nAND r2 r0 r1\nOR r3 r0 r1\nXOR r4 r2 r3\nEMIT r4\nEMIT height\nEMIT time\nHALT";
    let calls = [
        invoke(2, vec![max, 53]),
        invoke(2, vec![max, 128]),
        invoke(2, vec![max, max]),
    ];
    let (_, r) = differential(&[logic], State::default(), &calls)?;
    assert_eq!(r[2].events, [0, 2, 3]);
    Ok(())
}
