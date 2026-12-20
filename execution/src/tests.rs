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
#[test]
fn swaps_five() -> Result<()> {
    bench(5)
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
    let mut receipts = vec![];
    for slice in calls.chunks(3) {
        let ctx = Context {
            chain: Id([3; 32]),
            image: p.hash(),
            pre: state.root(),
            height: 2,
            time: 3,
        };
        let w = prover::witness(&p, ctx, &state, slice)?;
        let out = native::execute(&code, &mut state, slice, 2, 3)?;
        let expected = verifier::outputs(ctx.pre, slice, state.root(), &out)?;
        assert_eq!(*w.claim().stack_outputs(), expected, "{out:?}");
        receipts.extend(out);
    }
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

#[test]
fn public_chain_and_adversarial_claims() -> Result<()> {
    let alice = SigningKey::generate_with(Scheme::FnDsa512)?;
    let bob = SigningKey::generate_with(Scheme::FnDsa512)?;
    let keys = [alice.verifying_key().clone(), bob.verifying_key().clone()];
    let genesis = || registry::Chain::new(Id([5; 32]), keys.clone(), [[1000000, 1000000], [0, 0]]);
    let mut chain = genesis();
    let mut replica = genesis();
    let d = chain.propose(0, AMM)?;
    let mut forged = d.clone();
    forged.source = AMM.replace("JUMP r14 swap\n", "JUMP 0 swap\n");
    assert_ne!(forged.source, d.source);
    assert!(chain.deploy(&forged).is_err());
    forged = d.clone();
    forged.image = word(2);
    assert!(chain.deploy(&forged).is_err());
    assert_eq!(chain.head(), replica.head());
    assert_eq!(chain.deploy(&d)?.0, 2);
    replica.deploy(&d)?;
    assert!(chain.deploy(&d).is_err());
    let outer = "LOAD r0 arg0\nCALL 0 4 0 0\nEMIT r0\nHALT";
    let inner = "SSTORE 1 arg0\nSLOAD r1 1\nEMIT r1\nHALT";
    let router = chain.propose(0, outer)?;
    chain.deploy(&router)?;
    replica.deploy(&router)?;
    let target = chain.propose(0, inner)?;
    let (id, p) = chain.deploy(&target)?;
    assert_eq!(id, 4);
    replica.deploy(&target)?;
    assert_eq!(replica.head(), chain.head());
    let ctx = chain.context(0, 2)?;
    let code = chain.code(0)?;
    let mut initial = State::default();
    initial.set_balance(0, 1, 1_000_000);
    initial.set_balance(0, 2, 1_000_000);
    let add = Call {
        sender: 0,
        contract: 2,
        gas: 64000,
        args: vec![0, 0],
        deposits: vec![(1, 300000), (2, 400000)],
    };
    let mut rejected = swap();
    rejected.args[2] = 133;
    let mut via = invoke(3, vec![u128::MAX]);
    via.sender = 1;
    let calls = vec![add, swap(), via, rejected];
    let sigs = ctx
        .messages(&calls)?
        .into_iter()
        .zip(&calls)
        .map(|(m, c)| {
            if c.sender == 0 {
                alice.sign(m)
            } else {
                bob.sign(m)
            }
        })
        .collect();
    let (post, b) = prover::batch(&p, code, ctx, &initial, calls, sigs, 3)?;
    assert_eq!(b.segments.len(), 2);
    assert_eq!(b.segments[0].end, 3);
    assert_eq!(b.receipts[1].events, [132]);
    assert_eq!(b.receipts[2].events, [u128::MAX]);
    assert!(!b.receipts[3].ok);
    assert_eq!(post.balance(0, 1), 699900);
    assert_eq!(post.balance(0, 2), 600132);
    assert_eq!(post.lookup(4, None, 1), u128::MAX);
    let proof = &b.segments[0].proof;
    let after = b.segments[0].post;
    let calls = &b.calls[..3];
    let receipts = &b.receipts[..3];
    let mut changed = calls.to_vec();
    changed[1].args[0] = 2;
    let before = ENTERED.get();
    assert!(ctx.execution(&changed, after, receipts, proof).is_err());
    let mut other = ctx;
    other.image = router.image;
    assert!(other.execution(calls, after, receipts, proof).is_err());
    other = ctx;
    other.pre = word(123);
    assert!(other.execution(calls, after, receipts, proof).is_err());
    other = ctx;
    other.time += 1;
    assert!(other.execution(calls, after, receipts, proof).is_err());
    let mut bad_storage = post.clone();
    bad_storage.store(4, None, 1, 0)?;
    assert!(
        ctx.execution(calls, bad_storage.root(), receipts, proof)
            .is_err()
    );
    let mut bad = receipts.to_vec();
    bad[1].gas += 1;
    assert!(ctx.execution(calls, after, &bad, proof).is_err());
    bad = receipts.to_vec();
    bad[1].payments[0].2 += 1;
    assert!(ctx.execution(calls, after, &bad, proof).is_err());
    bad = receipts.to_vec();
    bad[2].events[0] = 12;
    assert!(ctx.execution(calls, after, &bad, proof).is_err());
    let mut corrupt = proof.clone();
    corrupt[proof.len() / 2] ^= 1;
    assert!(ctx.execution(calls, after, receipts, &corrupt).is_err());
    assert!(ctx.execution(calls, after, receipts, &proof[..50]).is_err());
    let mut extra = proof.clone();
    extra.push(0);
    assert!(ctx.execution(calls, after, receipts, &extra).is_err());
    let mut invalid = b.clone();
    invalid.signatures.swap(0, 1);
    assert!(chain.accept(0, 2, &invalid).is_err());
    invalid = b.clone();
    invalid.segments.pop();
    assert!(chain.accept(0, 2, &invalid).is_err());
    invalid = b.clone();
    invalid.segments.swap(0, 1);
    assert!(chain.accept(0, 2, &invalid).is_err());
    invalid = b.clone();
    invalid.post = word(123);
    assert!(chain.accept(0, 2, &invalid).is_err());
    assert_eq!(replica.head(), chain.head());
    chain.accept(0, 2, &b)?;
    replica.accept(0, 2, &b)?;
    assert_eq!(chain.head(), replica.head());
    assert_eq!(chain.context(0, 3)?.pre, post.root());
    assert!(chain.accept(0, 2, &b).is_err());
    assert_eq!(before, ENTERED.get());
    let d = chain.propose(1, inner)?;
    chain.deploy(&d)?;
    assert_eq!(chain.context(1, 3)?.pre, State::default().root());
    assert_eq!(chain.context(0, 3)?.pre, post.root());
    Ok(())
}

#[test]
fn arithmetic_and_journal_boundaries() -> Result<()> {
    let code = "ADD r0 arg0 arg1\nSUB r1 arg0 arg1\nMUL r2 arg0 arg1\nDIV r3 r2 arg1\nMOD r4 arg0 arg1\nEMIT r0\nEMIT r1\nEMIT r2\nEMIT r3\nEMIT r4\nHALT";
    let pairs = [
        (17, 3),
        (u128::MAX, 1),
        (1, 2),
        (1, 0),
        (1 << 97, 1 << 32),
        (1 << 96, 13),
        (1 << 64, 1 << 60),
    ];
    let calls = pairs
        .into_iter()
        .map(|(a, b)| invoke(2, vec![a, b]))
        .collect::<Vec<_>>();
    let (_, out) = differential(&[code], State::default(), &calls)?;
    assert_eq!(out[0].events, [20, 14, 51, 17, 2]);
    assert!(out[1..5].iter().all(|r| !r.ok));
    assert!(out[5..].iter().all(|r| r.ok));
    let code = "ASTORE 0 arg0 arg1\nALOAD r0 0 arg0\nEMIT r0\nHALT";
    let calls = (0..=SLOTS)
        .map(|i| invoke(2, vec![i as u128, u128::MAX - i as u128]))
        .collect::<Vec<_>>();
    let (s, r) = differential(&[code], State::default(), &calls)?;
    assert!(!r[SLOTS].ok);
    assert_eq!(s.lookup(2, Some(0), 0), u128::MAX);
    let (_, r) = differential(&[code], s, &[invoke(2, vec![0, 100])])?;
    assert_eq!(r[0].events, [100]);
    Ok(())
}

#[test]
#[ignore = "one-core CI budget experiment"]
fn serial_slice() -> Result<()> {
    let code = [contract::compile(AMM)?];
    let p = compile::build(&code)?;
    let state = pool(&code)?;
    let ctx = Context {
        chain: Id([3; 32]),
        image: p.hash(),
        pre: state.root(),
        height: 2,
        time: 2,
    };
    let key = SigningKey::generate_with(Scheme::FnDsa512)?;
    let keys = std::array::from_fn(|_| key.verifying_key().clone());
    for n in [58, 936] {
        let mut c = swap();
        // A fixed high minimum would revert most of this one-way flow.
        c.args[2] = 1;
        let calls = vec![c; n];
        let sigs = ctx
            .messages(&calls)?
            .into_iter()
            .map(|m| key.sign(m))
            .collect::<Vec<_>>();
        let signatures_ns = median_ns(7, || ctx.signatures(&keys, &calls, &sigs))?;
        let mut post = state.clone();
        let receipts = native::execute(&code, &mut post, &calls, 2, 2)?;
        assert!(receipts.iter().all(|r| r.ok));
        let native_ns = median_ns(11, || {
            let mut s = state.clone();
            black_box(native::execute(&code, &mut s, &calls, 2, 2)?);
            black_box(s.root());
            Ok(())
        })?;
        println!(
            "REPLAY {}",
            serde_json::json!({"swaps":n,"native_ns":native_ns,"signatures_ns":signatures_ns,"last_output":receipts[n-1].events[0]})
        );
        if n == 936 {
            continue;
        }
        let start = Instant::now();
        let (after, batch) = prover::batch(&p, &code, ctx, &state, calls, sigs, verifier::GROUP)?;
        let prove_ms = start.elapsed().as_secs_f64() * 1000.;
        assert_eq!(post, after);
        assert_eq!(receipts, batch.receipts);
        let peak = std::fs::read_to_string("/proc/self/status")?;
        let before = ENTERED.get();
        let accept_ns = median_ns(7, || {
            black_box(ctx.verify(&keys, &batch)?);
            Ok(())
        })?;
        assert_eq!(before, ENTERED.get());
        let bytes: usize = batch.segments.iter().map(|s| s.proof.len()).sum();
        println!(
            "SLICE {}",
            serde_json::json!({"swaps":n,"groups":batch.segments.len(),"prove_ms":prove_ms,"accept_ns":accept_ns,"proof_bytes":bytes,"peak":peak.lines().find(|s|s.starts_with("VmHWM"))})
        );
    }
    Ok(())
}
