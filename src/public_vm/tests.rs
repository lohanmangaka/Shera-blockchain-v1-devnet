const USER: u32 = 0x80000007;
use super::*;
use std::time::Instant;
const AMM: &str = include_str!("../../examples/amm.shera");
fn sample(n: usize) -> Result<()> {
    let code = BTreeMap::from([(1, contract::compile(AMM)?)]);
    let registry = Registry::new(&code)?;
    let initial = Ledger::from([((0, USER, 1), 1_000_000), ((0, USER, 2), 1_000_000)]);
    let add = Call {
        sender: USER,
        accounts: vec![],
        contract: 1,
        gas: 64000,
        args: vec![0, 0],
        deposits: vec![(1, 300000), (2, 400000)],
    };
    let mut pre = initial.clone();
    let ctx = Context {
        parent: Id([3; 32]),
        height: 2,
        time: 2,
    };
    let setup = run(
        ctx,
        &mut Tables::default(),
        &registry.image,
        &mut pre,
        std::slice::from_ref(&add),
    )?;
    assert!(setup[0].ok);
    let mut reference = initial;
    assert_eq!(native::execute(&code, &mut reference, ctx, &[add])?, setup);
    assert_eq!(root(&pre), root(&reference));
    let calls = vec![
        Call {
            sender: USER,
            accounts: vec![],
            contract: 1,
            gas: 64000,
            args: vec![1, 2, if n <= 5 { 132 } else { 1 }],
            deposits: vec![(1, 100)]
        };
        n
    ];

    let before = root(&pre);
    let verifier = registry.verifier();
    use crate::auth::{Scheme, SigningKey};
    let key = SigningKey::generate_with(Scheme::FnDsa512)?;
    let keys = BTreeMap::from([(USER, key.verifying_key().clone())]);
    let sigs = verifier
        .messages(ctx, before, &calls)?
        .into_iter()
        .map(|m| key.sign(m))
        .collect::<Vec<_>>();
    let timed = |mut job: Box<dyn FnMut() -> Result<()> + '_>| -> Result<u128> {
        let mut ns = vec![];
        for _ in 0..7 {
            let clock = Instant::now();
            job()?;
            ns.push(clock.elapsed().as_nanos());
        }
        ns.sort_unstable();
        Ok(ns[3])
    };
    let sig_ns = timed(Box::new(|| {
        verifier.signatures(ctx, before, &calls, &keys, &sigs)
    }))?;
    assert!(
        verifier
            .signatures(ctx, Id([1; 32]), &calls, &keys, &sigs)
            .is_err()
    );
    let native_ns = timed(Box::new(|| {
        let mut state = pre.clone();
        std::hint::black_box(native::execute(&code, &mut state, ctx, &calls)?);
        std::hint::black_box(root(&state));
        Ok(())
    }))?;
    if std::env::var_os("SHERA_RECEIPT").is_some() {
        let expected = native::execute(&code, &mut reference, ctx, &calls)?;
        let (post, certificate) = registry.prove(ctx, &pre, &calls)?;
        assert!(matches!(certificate.proof, Proof::Receipts(_)));
        assert_eq!(expected, certificate.receipts);
        assert_eq!(root(&reference), root(&post));
        assert_eq!(root(&reference), certificate.post);
        let buffered_ns = timed(Box::new(|| {
            let mut s = pre.clone();
            std::hint::black_box(native::execute_buffered(&code, &mut s, ctx, &calls)?);
            assert_eq!(root(&s), certificate.post);
            Ok(())
        }))?;
        ENTERED.with(|n| n.set(0));
        let prove_ns = timed(Box::new(|| {
            std::hint::black_box(registry.prove(ctx, &pre, &calls)?);
            Ok(())
        }))?;
        let verify_ns = timed(Box::new(|| {
            verifier.verify(ctx, before, &calls, &certificate)
        }))?;
        let mut copy = pre.clone();
        verifier.accept(ctx, &mut copy, &calls, &certificate, &keys, &sigs)?;
        assert_eq!(root(&copy), root(&reference));
        assert_eq!(ENTERED.with(|v| v.get()), 0);
        let rss = std::fs::read_to_string("/proc/self/status")?;
        println!(
            "RECEIPT swaps={n} native_ns={native_ns} buffered_ns={buffered_ns} sig_ns={sig_ns} prove_ns={prove_ns} verify_ns={verify_ns} batch={} delta={} peak={:?}",
            crate::types::encode(&certificate)?.len(),
            crate::types::encode(&certificate.delta)?.len(),
            rss.lines().find(|x| x.starts_with("VmHWM"))
        );
        return Ok(());
    }
    if n == 936 {
        // One ordered, signed proposal. Proofs are checked in order and
        // chained by their state roots. No recursive aggregation.
        let expected = native::execute(&code, &mut reference, ctx, &calls)?;
        let mut state = pre.clone();
        let mut proofs = vec![];
        let clock = Instant::now();
        for chunk in calls.chunks(104) {
            let (next, batch) = registry.prove_stark(ctx, &state, chunk, DEFAULT_CELLS)?;
            proofs.push(batch);
            state = next;
        }
        let prove_us = clock.elapsed().as_micros();
        assert_eq!(proofs.len(), 9);
        assert!(expected.iter().all(|r| r.ok));
        assert_eq!(root(&reference), root(&state));
        for (chunk, batch) in expected.chunks(104).zip(&proofs) {
            assert_eq!(chunk, batch.receipts)
        }
        ENTERED.with(|v| v.set(0));
        let verify_ns = timed(Box::new(|| {
            let mut parent = before;
            for (chunk, batch) in calls.chunks(104).zip(&proofs) {
                verifier.verify(ctx, parent, chunk, batch)?;
                parent = batch.post;
            }
            ensure!(parent == root(&reference), "broken group chain");
            Ok(())
        }))?;
        assert_eq!(ENTERED.with(|v| v.get()), 0);
        let rss = std::fs::read_to_string("/proc/self/status")?;
        println!(
            "AIR swaps={n} proofs=9 FRI=4/39/16 native_ns={native_ns} sig_ns={sig_ns} prove_us={prove_us} verify_ns={verify_ns} stark={} delta={} peak={:?}",
            proofs.iter().map(|p| stark(p).len()).sum::<usize>(),
            proofs
                .iter()
                .map(|p| crate::types::encode(&p.delta).unwrap().len())
                .sum::<usize>(),
            rss.lines().find(|x| x.starts_with("VmHWM"))
        );
        return Ok(());
    }
    let clock = Instant::now();
    let (post, batch) = if n == 234 {
        registry.prove_stark(ctx, &pre, &calls, MAX_CELLS)?
    } else {
        registry.prove_stark(ctx, &pre, &calls, DEFAULT_CELLS)?
    };
    let prove_us = clock.elapsed().as_micros();
    assert!(batch.receipts.iter().all(|r| r.ok));
    assert_eq!(batch.receipts[0].events, [132]);
    assert_eq!(batch.receipts[0].gas, 32026);
    assert_eq!(post[&(0, USER, 1)], 700000 - 100 * n as u128);
    assert_eq!(
        native::execute(&code, &mut reference, ctx, &calls)?,
        batch.receipts
    );
    assert_eq!(root(&reference), batch.post);
    ENTERED.with(|v| v.set(0));
    let mut times = vec![];
    for _ in 0..5 {
        let clock = Instant::now();
        verifier.verify(ctx, before, &calls, &batch)?;
        times.push(clock.elapsed().as_micros());
    }
    assert_eq!(ENTERED.with(|v| v.get()), 0);
    times.sort_unstable();
    if std::env::var_os("SHERA_COMMIT").is_some() {
        return Ok(());
    }
    let rss = std::fs::read_to_string("/proc/self/status")?;
    println!(
        "AIR swaps={n} FRI=4/39/16 native_ns={native_ns} sig_ns={sig_ns} prove_us={prove_us} verify_us={} stark={} delta={} peak={:?}",
        times[2],
        stark(&batch).len(),
        crate::types::encode(&batch.delta)?.len(),
        rss.lines().find(|x| x.starts_with("VmHWM"))
    );
    Ok(())
}
fn stark(batch: &Batch) -> &[u8] {
    let Proof::Stark(proof) = &batch.proof else {
        panic!("expected STARK")
    };
    proof
}
#[test]
fn one_swap() -> Result<()> {
    sample(
        std::env::var("SHERA_CALLS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1),
    )
}

#[test]
fn logic_and_wide() -> Result<()> {
    let program = "AND r0 arg0 arg1\nOR r1 arg0 arg1\nXOR r2 arg0 arg1\nSHL r3 arg0 arg1\nSHR r4 arg0 arg1\nEMIT r0\nEMIT r1\nEMIT r2\nEMIT r3\nEMIT r4\nMULDIV r5 arg0 arg0 arg0\nEMIT r5\nHALT";
    let registry = Registry::new(&BTreeMap::from([(1, contract::compile(program)?)]))?;
    let x = u128::MAX - 1234;
    let calls = [0, 1, 32, 63, 127, 128, u128::MAX].map(|n| Call {
        sender: USER,
        accounts: vec![],
        contract: 1,
        gas: 50000,
        args: vec![x, n],
        deposits: vec![],
    });
    let pre = Ledger::new();
    let ctx = Context {
        parent: Id([4; 32]),
        height: 11,
        time: 32,
    };
    let (_, proof) = registry.prove(ctx, &pre, &calls)?;
    registry
        .verifier()
        .verify(ctx, root(&pre), &calls, &proof)?;
    for (c, r) in calls.iter().zip(proof.receipts) {
        let n = c.args[1];
        assert_eq!(
            r.events,
            vec![
                x & n,
                x | n,
                x ^ n,
                if n < 128 { x << n } else { 0 },
                if n < 128 { x >> n } else { 0 },
                x
            ]
        );
    }
    Ok(())
}

#[test]
fn frames_and_public_cells() -> Result<()> {
    let router = contract::compile(
        "LOAD r0 arg0\nCALL 0 arg1 1 25\nEMIT r0\nEMIT r1\nEMIT r2\nREQUIRE arg2\nHALT",
    )?;
    let worker = contract::compile(
        "SLOAD r0 7\nADD r0 r0 arg0\nSSTORE 7 r0\nPAY 1 5 1\nEMIT r0\nEMIT acct0_lo\nHALT",
    )?;
    let reader = contract::compile(
        "SCELL r0 1 2 3\nACELL r1 1 1 2 3\nEMIT r0\nEMIT r1\nEMIT height\nEMIT time\nHALT",
    )?;
    let code = BTreeMap::from([(1, router), (2, worker), (3, reader)]);
    let registry = Registry::new(&code)?;
    let k = hash_key(hash_key(1, 2), 3);
    let pre = Ledger::from([
        ((0, 1, 1), 200),
        ((u32::MAX, 0, k), 7),
        ((u32::MAX, USER, k), 8),
    ]);
    let calls = [
        [17, 2, 1],
        [2, 2, 0],
        [3, 2, 1],
        [0, 1, 1],
        [0, 4, 1],
        [0, 3, 1],
    ]
    .map(|v| Call {
        sender: USER,
        accounts: vec![],
        contract: 1,
        gas: 64000,
        args: v.to_vec(),
        deposits: vec![],
    });
    let ctx = Context {
        parent: Id([8; 32]),
        height: 1 << 55,
        time: u64::MAX,
    };
    let (post, proof) = registry.prove(ctx, &pre, &calls)?;
    registry
        .verifier()
        .verify(ctx, root(&pre), &calls, &proof)?;
    let mut reference = pre.clone();
    assert_eq!(
        native::execute(&code, &mut reference, ctx, &calls)?,
        proof.receipts
    );
    assert_eq!(root(&reference), proof.post);
    let mut buffered = pre.clone();
    assert_eq!(
        native::execute_buffered(&code, &mut buffered, ctx, &calls)?,
        proof.receipts
    );
    assert_eq!(root(&buffered), proof.post);
    let r = proof.receipts;
    assert_eq!(r[0].events, [17, 1, 0]);
    assert_eq!(r[0].payments, [(USER, 1, 5)]);
    assert!(!r[1].ok && r[1].payments.is_empty());
    assert_eq!(r[2].events, [20, 1, 0]);
    assert!(!r[3].ok && !r[4].ok);
    assert_eq!(r[5].events, [7, 8, 1 << 55]);
    assert_eq!(post[&(2, 0, 7)], 20);
    assert_eq!(post[&(0, USER, 1)], 10);
    Ok(())
}
#[test]
fn forged_execution_is_rejected() -> Result<()> {
    let code = BTreeMap::from([(
        1,
        contract::compile("SLOAD r0 7\nJUMP r0 ok\nREQUIRE 0\nok:\nSSTORE 7 arg0\nEMIT r0\nHALT")?,
    )]);
    let registry = Registry::new(&code)?;
    let ctx = Context {
        parent: Id([9; 32]),
        height: 23,
        time: 1,
    };
    let pre = Ledger::from([((1, 0, 7), 31)]);
    let calls = [Call {
        sender: USER,
        accounts: vec![],
        contract: 1,
        gas: 40000,
        args: vec![76],
        deposits: vec![],
    }];
    let (post, proof) = registry.prove(ctx, &pre, &calls)?;
    let verifier = registry.verifier();
    assert!(registry.prove_bounded(ctx, &pre, &calls, 1).is_err());
    let verify = |b: &Batch| verifier.verify(ctx, root(&pre), &calls, b);
    verify(&proof)?;
    assert_eq!(post[&(1, 0, 7)], 76);
    assert!(verifier.verify(ctx, root(&post), &calls, &proof).is_err());
    assert!(
        verifier
            .verify(Context { height: 22, ..ctx }, root(&pre), &calls, &proof)
            .is_err()
    );
    let mut changed = calls.clone();
    changed[0].args[0] += 1;
    assert!(verifier.verify(ctx, root(&pre), &changed, &proof).is_err());
    let other = Registry::new(&BTreeMap::from([(1, contract::compile("STOP\nHALT")?)]))?;
    assert!(
        other
            .verifier()
            .verify(ctx, root(&pre), &calls, &proof)
            .is_err()
    );
    for i in 0..7 {
        let mut p = proof.clone();
        match i {
            0 => p.post = root(&pre),
            1 => p.receipts[0].gas -= 1,
            2 => p.receipts[0].events[0] += 1,
            3 => p.delta.entries[0].1 += 1,
            4 => p.delta.entries[0].2 += 1,
            _ => {
                let Proof::Stark(bytes) = &mut p.proof else {
                    panic!("expected STARK")
                };
                if i == 5 {
                    bytes[80] ^= 1
                } else {
                    bytes.push(0)
                }
            }
        }
        assert!(verify(&p).is_err(), "accepted mutation {i}");
    }
    // Corrupt the witness *before* commitment, preserving all public inputs.
    for i in 0..5 {
        let result = registry.build(ctx, &pre, &calls, DEFAULT_CELLS, |t| match i {
            0 => t.cpu[3][12] -= F::ONE,      // take fall-through PC instead
            1 => t.cpu[1][7] += F::ONE,       // gas after SLOAD
            2 => t.cpu[2][13] += F::ONE,      // forged ROM jump target
            3 => t.memory[0][10] += F::ONE,   // old storage
            _ => t.cpu[2][20 + 32] += F::ONE, // r0
        });
        if let Ok((_, bad)) = result {
            assert!(verify(&bad).is_err(), "accepted corrupt trace {i}");
        }
    }
    Ok(())
}

#[test]
fn mixed_contract_failures_match_native() -> Result<()> {
    let programs = [
        AMM,
        "MUL r0 arg0 arg1\nDIV r1 r0 arg1\nMOD r2 r0 arg1\nEMIT r1\nEMIT r2\nHALT",
        "PAY arg0 arg1 0\nHALT",
        "ADD r0 arg0 1\nSUB r1 r0 2\nMAX r2 r0 r1\nLE r3 r1 r2\nEMIT r3\nHALT",
        "MULDIV r0 arg0 arg0 arg1\nEMIT r0\nHALT",
        "SSTORE 9 1\nEMIT acct1_lo\nHALT",
    ];
    let mut code = BTreeMap::new();
    for (i, src) in programs.into_iter().enumerate() {
        code.insert(1 + i as u32, contract::compile(src)?);
    }
    let registry = Registry::new(&code)?;
    let ctx = Context {
        parent: Id([9; 32]),
        height: 23,
        time: 1,
    };
    let pre = Ledger::from([
        ((0, USER, 1), 500_000),
        ((0, USER, 2), 500_000),
        ((0, 3, 1), 100),
    ]);
    let call = |contract, args: Vec<u128>, deposits: Vec<(u64, u128)>| Call {
        sender: USER,
        accounts: vec![],
        contract,
        gas: 64000,
        args,
        deposits,
    };
    let mut calls = vec![
        call(1, vec![0, 0], vec![(1, 300000), (2, 400000)]),
        call(1, vec![1, 2, u128::MAX], vec![(1, 100)]),
        call(1, vec![1, 2, 1], vec![(1, 100)]),
        call(1, vec![2, 1, 2, 1000, 1, 1], vec![]),
        call(1, vec![], vec![]),
        call(1, vec![1, 2, 1], vec![(1, u128::MAX)]),
        call(2, vec![u128::MAX, 2], vec![]),
        call(2, vec![42, 0], vec![]),
        call(2, vec![1 << 115, 8], vec![]),
        call(3, vec![1 << 100, 2], vec![]),
        call(3, vec![1, 1], vec![]),
        call(4, vec![0], vec![]),
        call(4, vec![u128::MAX], vec![]),
        call(4, vec![123], vec![]),
        call(5, vec![u128::MAX, 1], vec![]),
        call(5, vec![u128::MAX, u128::MAX], vec![]),
        call(6, vec![], vec![]),
    ];
    for gas in [0, 21000, 23000, 23500, 32025, 32026] {
        calls.push(Call {
            gas,
            ..calls[2].clone()
        });
    }
    let mut reference = pre.clone();
    let expected = native::execute(&code, &mut reference, ctx, &calls)?;
    let mut buffered = pre.clone();
    assert_eq!(
        native::execute_buffered(&code, &mut buffered, ctx, &calls)?,
        expected
    );
    assert_eq!(root(&buffered), root(&reference));
    let (_, batch) = registry.prove(ctx, &pre, &calls)?;
    assert_eq!(batch.receipts, expected);
    assert_eq!(batch.post, root(&reference));
    assert!(expected[0].ok && !expected[1].ok && expected[2].ok && expected[3].ok);
    registry.verifier().verify(ctx, root(&pre), &calls, &batch)
}

#[test]
fn append_code_then_accept_without_programs() -> Result<()> {
    use crate::auth::{Scheme, SigningKey};
    let genesis = Registry::new(&BTreeMap::from([(1, contract::compile("EMIT 17\nHALT")?)]))?;
    let source = "SSTORE 19 arg0\nEMIT arg0\nHALT";
    assert!(genesis.deploy(Id([0; 32]), 2, source).is_err());
    assert!(genesis.deploy(genesis.digest(), 1, source).is_err());
    let next = genesis.deploy(genesis.digest(), 2, source)?;
    let ctx = Context {
        parent: Id([42; 32]),
        height: 7,
        time: 64,
    };
    let key = SigningKey::generate_with(Scheme::FnDsa512)?;
    let who = u32::MAX - 9;
    let keys = BTreeMap::from([(who, key.verifying_key().clone())]);
    let calls = [1, 2].map(|contract| Call {
        sender: who,
        accounts: vec![],
        contract,
        gas: 64000,
        args: vec![u128::MAX],
        deposits: vec![(u64::MAX, 1)],
    });
    let mut s = Ledger::from([((0, who, u64::MAX.into()), u128::MAX)]);
    let before = root(&s);
    let (_, batch) = next.prove(ctx, &s, &calls)?;
    assert!(
        genesis
            .verifier()
            .verify(ctx, before, &calls, &batch)
            .is_err()
    );
    let verifier = next.into_verifier();
    let mut sigs = verifier
        .messages(ctx, before, &calls)?
        .into_iter()
        .map(|m| key.sign(m))
        .collect::<Vec<_>>();
    sigs.swap(0, 1);
    assert!(
        verifier
            .accept(ctx, &mut s, &calls, &batch, &keys, &sigs)
            .is_err()
    );
    assert_eq!(root(&s), before);
    sigs.swap(0, 1);
    ENTERED.with(|x| x.set(0));
    verifier.accept(ctx, &mut s, &calls, &batch, &keys, &sigs)?;
    assert_eq!(ENTERED.with(|v| v.get()), 0);
    assert_eq!(s[&(2, 0, 19)], u128::MAX);
    assert_eq!(s[&(0, who, u64::MAX.into())], u128::MAX - 2);
    assert_eq!(root(&s), batch.post);
    assert!(
        verifier
            .accept(ctx, &mut s, &calls, &batch, &keys, &sigs)
            .is_err()
    );
    Ok(())
}

#[test]
fn full_input_range_and_zero_fill() -> Result<()> {
    let code = BTreeMap::from([
        (
            1,
            contract::compile(
                "EMIT arg15\nEMIT dep_amount3\nEMIT dep_asset2\nCALL 0 2 arg15 0\nEMIT r0\nHALT",
            )?,
        ),
        (2, contract::compile("EMIT dep_asset3\nHALT")?),
    ]);
    let registry = Registry::new(&code)?;
    let ctx = Context {
        parent: Id([7; 32]),
        height: 11,
        time: 42,
    };
    let pre = Ledger::from([((0, USER, 5), 1000)]);
    let calls = [(16, 4), (16, 3), (15, 1), (0, 0)].map(|(n, d)| Call {
        sender: USER,
        accounts: vec![],
        contract: 1,
        args: vec![u128::MAX; n],
        gas: 64000,
        deposits: vec![(5, 1); d],
    });
    let mut reference = pre.clone();
    let expected = native::execute(&code, &mut reference, ctx, &calls)?;
    let mut buffered = pre.clone();
    assert_eq!(
        native::execute_buffered(&code, &mut buffered, ctx, &calls)?,
        expected
    );
    assert_eq!(root(&buffered), root(&reference));
    let (_, batch) = registry.prove(ctx, &pre, &calls)?;
    assert_eq!(batch.receipts, expected);
    assert_eq!(batch.post, root(&reference));
    assert_eq!(expected[0].events, [u128::MAX, 1, 5, 0]);
    assert_eq!(expected[1].events, [u128::MAX, 0, 5, 0]);
    assert!(!expected[2].ok && !expected[3].ok);
    registry.verifier().verify(ctx, root(&pre), &calls, &batch)
}

#[test]
fn additional_accounts_are_signed_inputs() -> Result<()> {
    let code = BTreeMap::from([(
        1,
        contract::compile("PAY 1 7 3\nASTORE 1 6 acct3_lo\nALOAD r0 1 6\nEMIT r0\nHALT")?,
    )]);
    let registry = Registry::new(&code)?;
    let pre = Ledger::from([((0, 1, 1), 100)]);
    let ctx = Context {
        parent: Id([7; 32]),
        height: 11,
        time: 42,
    };
    let mut calls = [vec![USER + 1, USER + 2, USER + 3], vec![USER + 1]].map(|accounts| Call {
        sender: USER,
        accounts,
        contract: 1,
        args: vec![],
        gas: 64000,
        deposits: vec![],
    });
    let mut reference = pre.clone();
    let expected = native::execute(&code, &mut reference, ctx, &calls)?;
    let (s, batch) = registry.prove(ctx, &pre, &calls)?;
    assert_eq!(batch.receipts, expected);
    assert_eq!(batch.post, root(&reference));
    assert!(expected[0].ok && !expected[1].ok);
    assert_eq!(s[&(0, USER + 3, 1)], 7);
    assert_eq!(s[&(1, USER + 1, 6)], u128::from(USER + 3));
    registry
        .verifier()
        .verify(ctx, root(&pre), &calls, &batch)?;
    calls[0].accounts.swap(0, 2);
    assert!(
        registry
            .verifier()
            .verify(ctx, root(&pre), &calls, &batch)
            .is_err()
    );
    Ok(())
}

// Measure just the first PCS round in its own process. Same padded matrices,
// same transform, same Merkle backend. Leave trace cloning outside the clock.
pub(super) fn measure_commitment(traces: &[RowMajorMatrix<F>], common: &Common) -> Result<()> {
    use p3_commit::Pcs as PcsTrait;
    use p3_uni_stark::StarkGenericConfig;
    type Backend = Pcs;
    let main: usize = traces.iter().map(|t| t.values.len()).sum();
    let aux = auxiliary(traces, common);
    let mut times = vec![];
    for _ in 0..3 {
        let cfg = config(&[]);
        let pcs = cfg.pcs();
        let input = traces
            .iter()
            .map(|t| {
                let domain = <Backend as PcsTrait<Ext, Challenger>>::natural_domain_for_degree(
                    pcs,
                    t.values.len() / t.width,
                );
                (domain, t.clone())
            })
            .collect::<Vec<_>>();
        let start = Instant::now();
        let commitment = <Backend as PcsTrait<Ext, Challenger>>::commit(pcs, input)
            .map_err(|e| anyhow!("{e:?}"))?;
        times.push(start.elapsed().as_micros());
        drop(std::hint::black_box(commitment));
    }
    times.sort_unstable();
    println!("FLOOR FRI=4/39/16 padded={main} aux={aux} commit_us={times:?}");
    Ok(())
}

pub(super) fn auxiliary(traces: &[RowMajorMatrix<F>], common: &Common) -> usize {
    traces
        .iter()
        .zip(&common.lookups)
        .map(|(t, l)| {
            if l.is_empty() {
                0
            } else {
                (l.len() + 1) * 3 * (t.values.len() / t.width)
            }
        })
        .sum()
}
