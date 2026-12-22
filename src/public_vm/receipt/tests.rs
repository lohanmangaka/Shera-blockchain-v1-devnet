use super::*;
use crate::auth::{Scheme, SigningKey};
const USER: u32 = 0x8000_0001;
const CTX: Context = Context {
    parent: Id([19; 32]),
    height: 17,
    time: 55,
};
const AMM: &str = include_str!("../../../examples/amm.shera");
const COUNT: &str = "SLOAD r0 77\nMUL r1 arg0 7\nADD r0 r0 r1\nSSTORE 77 r0\nEMIT r1\nHALT";

fn call(contract: u32, args: Vec<u128>, deposits: Vec<(u64, u128)>) -> Call {
    Call {
        sender: USER,
        accounts: vec![],
        contract,
        gas: 64000,
        args,
        deposits,
    }
}

fn pool(scale: u128, users: usize) -> Result<(Registry, Ledger)> {
    let registry = Registry::new(&BTreeMap::from([
        (1, contract::compile(AMM)?),
        (2, contract::compile(COUNT)?),
    ]))?;
    let mut state = Ledger::new();
    for who in USER..USER + users as u32 {
        state.insert((0, who, 1), 1_000_000 * scale);
        state.insert((0, who, 2), 1_000_000 * scale);
    }
    let add = call(
        1,
        vec![0, 0],
        vec![(1, 300000 * scale), (2, 400000 * scale)],
    );
    assert!(native::execute(&registry.programs, &mut state, CTX, &[add])?[0].ok);
    Ok((registry, state))
}

fn check(registry: &Registry, pre: &Ledger, calls: &[Call]) -> Result<Batch> {
    let mut reference = pre.clone();
    let expected = native::execute(&registry.programs, &mut reference, CTX, calls)?;
    let mut buffered = pre.clone();
    assert_eq!(
        native::execute_buffered(&registry.programs, &mut buffered, CTX, calls)?,
        expected
    );
    assert_eq!(root(&buffered), root(&reference));
    ENTERED.with(|x| x.set(0));
    let (post, batch) = registry.prove(CTX, pre, calls)?;
    assert!(matches!(batch.proof, Proof::Receipts(_)));
    assert_eq!(batch.receipts, expected);
    assert_eq!(batch.post, root(&reference));
    assert_eq!(root(&post), batch.post);
    let wire = crate::types::encode(&batch)?;
    let parsed: Batch = crate::types::decode(&wire)?;
    registry.verifier().verify(CTX, root(pre), calls, &parsed)?;
    assert_eq!(ENTERED.with(|x| x.get()), 0);
    Ok(parsed)
}

fn rebind(id: Id, pre: &Ledger, calls: &[Call], b: &mut Batch) -> Result<()> {
    let Proof::Receipts(proof) = &mut b.proof else {
        panic!("expected receipt certificate")
    };
    proof.statement = bind(
        id,
        CTX,
        root(pre),
        b.post,
        calls,
        (&b.receipts, &proof.rejected_quotients),
        &b.delta,
    )?;
    Ok(())
}

#[test]
fn varied_mixed_batches_cover_both_asset_orders_and_wide_products() -> Result<()> {
    for scale in [1, 1u128 << 96] {
        let (r, s) = pool(scale, 16)?;
        let mut calls = Vec::new();
        let mut random = 31u64;
        for i in 0..936 {
            if i % 101 == 0 {
                calls.push(call(2, vec![i + 1], vec![]))
            }
            random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
            let (a, b) = if i / 64 % 2 == 0 { (1, 2) } else { (2, 1) };
            let mut c = call(
                1,
                vec![1, b, i % 3],
                vec![(a, (20 + u128::from(random % 179)) * scale)],
            );
            c.sender += i as u32 % 16;
            calls.push(c);
        }
        check(&r, &s, &calls)?;
    }
    Ok(())
}

#[test]
fn forged_public_statement_even_with_a_new_digest() -> Result<()> {
    let (r, s) = pool(1, 1)?;
    let calls = vec![call(1, vec![1, 2, 1], vec![(1, 100)]); 58];
    let batch = check(&r, &s, &calls)?;
    let other = Registry::new(&BTreeMap::from([(
        1,
        contract::compile(&AMM.replace("997", "991"))?,
    )]))?;
    let verify = |cs: &[Call], b: &Batch| r.verifier().verify(CTX, root(&s), cs, b);
    for fault in 0..13 {
        let mut b = batch.clone();
        let mut cs = calls.clone();
        match fault {
            0 => {
                // same total and self-consistent public payment amounts
                for (i, q) in [(5, 131), (6, 133)] {
                    b.receipts[i].events[0] = q;
                    b.receipts[i].payments[0].2 = q;
                }
            }
            1 => b.receipts[4].gas -= 1,
            2 => b.receipts[4].payments[0].0 += 1,
            3 => b.receipts[7].ok = false,
            4 => cs[1].args[0] = 2,
            5 => cs[3].gas = 32025,
            6 => cs[5].args[2] = 133,
            7 => cs[5].args.truncate(2),
            8 => cs[4].deposits[0].1 += 1,
            9 => b.delta.entries[0].1 += 1,
            10 => b.post = root(&s),
            11 => b.receipts.remove(9).events.clear(),
            _ => {
                // A valid authenticated transition to the wrong state.
                let mut wrong = s.clone();
                for &(k, _, v) in &b.delta.entries {
                    wrong.insert(k, v)
                }
                let k = b.delta.entries[0].0;
                wrong.insert(k, wrong[&k] + 1);
                b.post = root(&wrong);
                b.delta = Delta::new(&s, &wrong, b.delta.entries.iter().map(|r| r.0).collect())?;
                b.delta.check(root(&s), b.post)?;
            }
        }
        rebind(r.digest(), &s, &cs, &mut b)?;
        assert!(verify(&cs, &b).is_err(), "fault {fault}");
    }
    let mut forged = batch.clone();
    rebind(other.digest(), &s, &calls, &mut forged)?;
    assert!(
        other
            .verifier()
            .verify(CTX, root(&s), &calls, &forged)
            .is_err()
    );
    forged.proof = Proof::Receipts(ReceiptProof {
        statement: Id([0; 32]),
        rejected_quotients: vec![],
    });
    assert!(verify(&calls, &forged).is_err());
    Ok(())
}

#[test]
fn fallback_keeps_reverts_aliases_and_checked_dead_arithmetic() -> Result<()> {
    let programs = [
        "SLOAD r0 7\nADD r0 r0 1\nSSTORE 7 r0\nHALT",
        "MUL r0 dep_amount0 2\nLOAD r0 1\nHALT",
        "SLOAD r0 arg0\nSLOAD r1 arg1\nADD r0 r0 1\nSSTORE arg0 r0\nHALT",
        "MULDIV r0 arg0 arg0 0\nEMIT r0\nHALT",
    ];
    let code = programs
        .iter()
        .enumerate()
        .map(|(i, c)| Ok((i as u32 + 1, contract::compile(c)?)))
        .collect::<Result<BTreeMap<_, _>>>()?;
    let registry = Registry::new(&code)?;
    let s = Ledger::from([((1, 0, 7), u128::MAX - 1), ((0, USER, 2), u128::MAX)]);
    let calls = [
        call(1, vec![], vec![]),
        call(1, vec![], vec![]),
        call(2, vec![], vec![(2, u128::MAX)]),
        call(3, vec![19, 19], vec![]),
        call(4, vec![1], vec![]),
    ];
    for slice in [&calls[..2], &calls[2..3], &calls[3..4], &calls[4..]] {
        assert!(
            registry
                .catalog
                .prove(registry.digest(), CTX, &s, slice)
                .is_none()
        );
    }
    let mut reference = s.clone();
    let expected = native::execute(&code, &mut reference, CTX, &calls)?;
    let (_, batch) = registry.prove(CTX, &s, &calls)?;
    assert!(matches!(batch.proof, Proof::Stark(_)));
    assert_eq!(batch.receipts, expected);
    assert_eq!(batch.post, root(&reference));
    registry.verifier().verify(CTX, root(&s), &calls, &batch)
}

#[test]
fn bundle_is_atomic_and_domain_separated() -> Result<()> {
    let (r, s) = pool(1, 2)?;
    let mut calls = vec![call(1, vec![1, 2, 1], vec![(1, 100)]); 5];
    calls[1].sender += 1;
    calls[3].deposits[0].1 += 5;
    let batch = check(&r, &s, &calls)?;
    let keys =
        [USER, USER + 1].map(|id| (id, SigningKey::generate_with(Scheme::FnDsa512).unwrap()));
    let dir = keys
        .iter()
        .map(|(id, k)| (*id, k.verifying_key().clone()))
        .collect::<BTreeMap<_, _>>();
    let v = r.into_verifier();
    let pre = root(&s);
    let messages = v.bundle_messages(CTX, pre, &calls)?;
    let sigs = keys
        .iter()
        .map(|(id, k)| (*id, k.sign(messages[id])))
        .collect::<BTreeMap<_, _>>();
    let mut state = s.clone();
    for fault in 0..6 {
        let mut cs = calls.clone();
        let mut auth = sigs.clone();
        let mut b = batch.clone();
        match fault {
            0 => {
                auth.remove(&USER);
            }
            1 => {
                auth.insert(USER + 2, sigs[&USER].clone());
            }
            2 => {
                cs.swap(1, 3);
            }
            3 => {
                auth.insert(USER, keys[0].1.sign(v.messages(CTX, pre, &calls)?[0]));
            }
            4 => {
                b.receipts[2].events[0] ^= 1;
            }
            _ => {
                cs.push(calls[0].clone());
            }
        }
        assert!(
            v.accept_bundled(CTX, &mut state, &cs, &b, &dir, &auth)
                .is_err()
        );
        assert_eq!(root(&state), pre);
    }
    assert!(
        v.bundles(Context { height: 18, ..CTX }, pre, &calls, &dir, &sigs)
            .is_err()
    );
    v.accept_bundled(CTX, &mut state, &calls, &batch, &dir, &sigs)?;
    assert_eq!(root(&state), batch.post);
    assert!(
        v.accept_bundled(CTX, &mut state, &calls, &batch, &dir, &sigs)
            .is_err()
    );
    Ok(())
}

#[test]
fn full_product_is_exact() {
    let inputs = [0, 1, 2, u64::MAX as u128, 1 << 96, u128::MAX - 1, u128::MAX];
    for a in inputs {
        for b in inputs {
            for d in inputs {
                let right = contract::mul_div(a, b, d);
                for q in inputs.into_iter().chain(right) {
                    assert_eq!(quotient([a, b, d], q), Some(q) == right);
                }
            }
        }
    }
}

#[test]
#[ignore = "fresh one-core runner per traffic profile"]
fn profile() -> Result<()> {
    use std::time::Instant;
    let users = std::env::var("SHERA_USERS")?.parse::<usize>()?;
    // Everyone trades, unless SHERA_ACCOUNTS adds idle accounts. Then the
    // traders are scattered among them, in no particular order.
    let accounts = std::env::var("SHERA_ACCOUNTS").map_or(Ok(users), |n| n.parse::<usize>())?;
    let mut traders = (0..users as u32).collect::<Vec<_>>();
    if accounts > users {
        let mut seen = std::collections::BTreeSet::new();
        let mut pick = 86420u64;
        traders.clear();
        while traders.len() < users {
            pick = pick.wrapping_mul(6364136223846793005).wrapping_add(1);
            let account = ((pick >> 32) % accounts as u64) as u32;
            if seen.insert(account) {
                traders.push(account);
            }
        }
    }
    let (r, pre) = pool(1, accounts)?;
    let mut random = 97531u64;
    let calls = (0..936)
        .map(|i| {
            random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
            let mut c = call(
                1,
                vec![1, 2, 1 + (i % 7) as u128],
                vec![(1, 10 + u128::from(random % 181))],
            );
            c.sender += traders[i % users];
            c
        })
        .collect::<Vec<_>>();
    let before = root(&pre);
    let v = r.verifier();
    let mut keys = BTreeMap::new();
    let mut signatures = BTreeMap::new();
    for (id, message) in v.bundle_messages(CTX, before, &calls)? {
        let k = SigningKey::generate_with(Scheme::FnDsa512)?;
        keys.insert(id, k.verifying_key().clone());
        signatures.insert(id, k.sign(message));
    }
    assert_eq!(keys.len(), users);
    let batch = check(&r, &pre, &calls)?;
    let measure = |mut f: Box<dyn FnMut() -> Result<()> + '_>| -> Result<(u128, u128)> {
        let mut times = Vec::new();
        for _ in 0..11 {
            let start = Instant::now();
            f()?;
            times.push(start.elapsed().as_nanos());
        }
        times.sort_unstable();
        Ok((times[5], times[10]))
    };
    let native = measure(Box::new(|| {
        let mut s = pre.clone();
        let expected = native::execute(&r.programs, &mut s, CTX, &calls)?;
        std::hint::black_box(expected);
        assert_eq!(root(&s), batch.post);
        Ok(())
    }))?;
    let replay = || -> Result<()> {
        let mut s = pre.clone();
        std::hint::black_box(native::execute_buffered(&r.programs, &mut s, CTX, &calls)?);
        assert_eq!(root(&s), batch.post);
        Ok(())
    };
    let buffered = measure(Box::new(replay))?;
    let signed_replay = measure(Box::new(|| {
        v.bundles(CTX, before, &calls, &keys, &signatures)?;
        replay()
    }))?;
    ENTERED.with(|v| v.set(0));
    let prove = measure(Box::new(|| {
        let (post, b) = r.prove(CTX, &pre, &calls)?;
        assert_eq!(root(&post), batch.post);
        assert!(matches!(b.proof, Proof::Receipts(_)));
        std::hint::black_box(b);
        Ok(())
    }))?;
    let verify = measure(Box::new(|| v.verify(CTX, before, &calls, &batch)))?;
    let auth = measure(Box::new(|| {
        v.bundles(CTX, before, &calls, &keys, &signatures)
    }))?;
    let accept = measure(Box::new(|| {
        let mut s = pre.clone();
        v.accept_bundled(CTX, &mut s, &calls, &batch, &keys, &signatures)?;
        assert_eq!(root(&s), batch.post);
        Ok(())
    }))?;
    assert_eq!(ENTERED.with(|v| v.get()), 0);
    let rss = std::fs::read_to_string("/proc/self/status")?;
    println!(
        "PROFILE accounts={accounts} users={users} n=936 ns_median_max native={native:?} buffered={buffered:?} signed_replay={signed_replay:?} prove={prove:?} verify={verify:?} auth={auth:?} accept={accept:?} state_keys={} calls={} batch={} delta={} signatures={} peak={:?}",
        batch.delta.entries.len(),
        crate::types::encode(&calls)?.len(),
        crate::types::encode(&batch)?.len(),
        crate::types::encode(&batch.delta)?.len(),
        crate::types::encode(&signatures)?.len(),
        rss.lines().find(|x| x.starts_with("VmHWM"))
    );
    Ok(())
}

#[test]
fn one_failure_does_not_expand_the_surrounding_block() -> Result<()> {
    let (r, pre) = pool(1, 1)?;
    let mut calls = vec![call(1, vec![1, 2, 1], vec![(1, 100)]); 936];
    // A two-asset liquidity call really does need the general backend.
    // It fails its minimum share requirement and must undo both deposits.
    calls[467] = call(1, vec![0, u128::MAX], vec![(1, 300), (2, 400)]);
    ENTERED.with(|x| x.set(0));
    assert!(r.certify(CTX, &pre, &calls).is_none());
    assert_eq!(ENTERED.with(|x| x.get()), 0);
    let mut reference = pre.clone();
    let expected = native::execute(&r.programs, &mut reference, CTX, &calls)?;
    assert_eq!(expected.iter().filter(|x| !x.ok).count(), 1);
    let start = std::time::Instant::now();
    let (post, proof) = r.prove_block(CTX, &pre, &calls)?;
    let prove = start.elapsed();
    assert_eq!(root(&post), root(&reference));
    assert_eq!(proof.segments.len(), 3);
    let seg = &proof.segments;
    assert!(matches!(seg[0].proof, Proof::Receipts(_)));
    assert!(matches!(seg[1].proof, Proof::Stark(_)));
    assert!(matches!(seg[2].proof, Proof::Receipts(_)));
    assert_eq!(seg[1].receipts.len(), 1);
    assert!(!seg[1].receipts[0].ok);
    assert_eq!(seg[0].post, seg[1].post);
    assert!(
        proof
            .segments
            .iter()
            .flat_map(|b| b.receipts.iter())
            .eq(&expected)
    );
    let encoded = crate::types::encode(&proof)?;
    let proof: BlockProof = crate::types::decode(&encoded)?;
    let v = r.into_verifier();
    let before = root(&pre);
    let key = SigningKey::generate_with(Scheme::FnDsa512)?;
    let keys = BTreeMap::from([(USER, key.verifying_key().clone())]);
    let signatures = BTreeMap::from([(
        USER,
        key.sign(v.bundle_messages(CTX, before, &calls)?[&USER]),
    )]);
    ENTERED.with(|n| n.set(0));
    let start = std::time::Instant::now();
    v.verify_block(CTX, before, &calls, &proof)?;
    let verify = start.elapsed();
    println!(
        "MIXED receipts=935 reverts=1 liquidity=1 prove_us={} verify_us={} block_bytes={}",
        prove.as_micros(),
        verify.as_micros(),
        encoded.len()
    );
    let mut s = pre.clone();
    for i in 0..5 {
        let mut bad = proof.clone();
        match i {
            0 => {
                bad.segments.remove(1);
            }
            1 => bad.segments.swap(0, 2),
            2 => bad.segments[2].receipts[0].events[0] ^= 1,
            3 => bad.post = before,
            _ => {
                bad.segments[1].receipts.clear();
            }
        }
        assert!(v.verify_block(CTX, before, &calls, &bad).is_err());
        assert!(
            v.accept_block(
                CTX,
                &mut s,
                &calls,
                &bad,
                &keys,
                Authorizations::Bundles(&signatures)
            )
            .is_err()
        );
        assert_eq!(root(&s), before);
    }
    v.accept_block(
        CTX,
        &mut s,
        &calls,
        &proof,
        &keys,
        Authorizations::Bundles(&signatures),
    )?;
    assert_eq!(root(&s), root(&reference));
    assert_eq!(ENTERED.with(|n| n.get()), 0);
    Ok(())
}

fn profile_revert(
    label: &str,
    r: &Registry,
    pre: &Ledger,
    calls: &[Call],
    original: &Batch,
) -> Result<()> {
    let v = r.verifier();
    let before = root(pre);
    let mut proves = vec![];
    let mut verifies = vec![];
    let mut bytes = 0;
    ENTERED.with(|n| n.set(0));
    for _ in 0..11 {
        let start = std::time::Instant::now();
        let (post, proof) = r.prove_block(CTX, pre, calls)?;
        proves.push(start.elapsed().as_nanos());
        assert_eq!(proof.segments.len(), 1);
        assert_eq!(root(&post), original.post);
        assert_eq!(proof.segments[0].receipts, original.receipts);
        let start = std::time::Instant::now();
        v.verify_block(CTX, before, calls, &proof)?;
        verifies.push(start.elapsed().as_nanos());
        bytes = crate::types::encode(&proof)?.len();
    }
    proves.sort_unstable();
    verifies.sort_unstable();
    assert_eq!(ENTERED.with(|n| n.get()), 0);
    println!(
        "RECEIPT {label}=1 n=936 prove_ns={} verify_ns={} block_bytes={bytes}",
        proves[5], verifies[5]
    );
    Ok(())
}

#[test]
fn guard_rejection_is_a_checked_noop_inside_a_successful_group() -> Result<()> {
    let (r, pre) = pool(1, 1)?;
    let mut calls = vec![call(1, vec![1, 2, 1], vec![(1, 100)]); 936];
    let pos = 467;
    calls[pos].args[2] = u128::MAX;
    let original = check(&r, &pre, &calls)?;
    let rejected = &original.receipts[pos];
    assert!(!rejected.ok && rejected.events.is_empty() && rejected.payments.is_empty());
    let before = root(&pre);
    let v = r.verifier();
    for fault in 0..8 {
        let mut batch = original.clone();
        let mut cs = calls.clone();
        let Proof::Receipts(p) = &mut batch.proof else {
            panic!("unexpected backend")
        };
        assert_eq!(p.rejected_quotients.len(), 1);
        match fault {
            0 => p.rejected_quotients[0] += 1,
            1 => p.rejected_quotients.clear(),
            2 => p.rejected_quotients.push(1),
            3 => batch.receipts[pos].gas -= 1,
            4 => batch.receipts[pos].events.push(1),
            5 => batch.receipts[pos].payments.push((USER, 2, 1)),
            6 => cs[pos].args[2] = 1,
            _ => cs[pos].gas = rejected.gas - 1,
        }
        rebind(r.digest(), &pre, &cs, &mut batch)?;
        assert!(
            v.verify(CTX, before, &cs, &batch).is_err(),
            "rejection fault {fault}"
        );
    }

    profile_revert("guards", &r, &pre, &calls, &original)?;
    // Require the exact charge, even when that leaves insufficient gas
    // for the successful continuation. No balance changes on a revert.
    let mut all = vec![calls[pos].clone(); 9];
    let first = check(&r, &pre, &all)?;
    let gas = first.receipts[0].gas;
    for c in &mut all {
        c.gas = gas;
    }
    assert_eq!(check(&r, &pre, &all)?.post, before);
    Ok(())
}

#[test]
fn reject_before_effects_needs_a_valid_deposit_and_the_first_failure() -> Result<()> {
    let source =
        "LOAD r0 dep_amount0\nLE r1 arg0 r0\nREQUIRE r1\nLT r2 arg1 r0\nREQUIRE r2\nEMIT r0\nHALT";
    let code = BTreeMap::from([(1, contract::compile(source)?)]);
    let registry = Registry::new(&code)?;
    let s = Ledger::from([((0, USER, 1), 20)]);
    let mut calls = vec![call(1, vec![1, 1], vec![(1, 10)]); 4];
    calls[1].args = vec![11, 12];
    calls[2].args = vec![1, 12];
    let batch = check(&registry, &s, &calls)?;
    assert!(batch.receipts[0].ok && batch.receipts[3].ok);
    assert!(!batch.receipts[1].ok && !batch.receipts[2].ok);
    assert!(batch.receipts[1].gas < batch.receipts[2].gas);
    let mut bad = batch.clone();
    bad.receipts.swap(1, 2);
    rebind(registry.digest(), &s, &calls, &mut bad)?;
    assert!(
        registry
            .verifier()
            .verify(CTX, root(&s), &calls, &bad)
            .is_err()
    );

    // Even a failed payment attempt needs a funded sender. Two successful
    // attempts exhaust the balance before the next failing requirement.
    let mut wrong_order = calls.clone();
    wrong_order.swap(1, 3);
    bad = batch.clone();
    bad.receipts.swap(1, 3);
    rebind(registry.digest(), &s, &wrong_order, &mut bad)?;
    assert!(
        registry
            .verifier()
            .verify(CTX, root(&s), &wrong_order, &bad)
            .is_err()
    );
    assert!(
        registry
            .catalog
            .prove(registry.digest(), CTX, &s, &wrong_order)
            .is_none()
    );
    let overflow = Ledger::from([((0, USER, 1), 20), ((0, 1, 1), u128::MAX - 9)]);
    assert!(
        registry
            .catalog
            .prove(registry.digest(), CTX, &overflow, &calls[1..2])
            .is_none()
    );
    let after_write = Registry::new(&BTreeMap::from([(
        1,
        contract::compile(
            "SLOAD r0 5\nADD r0 r0 1\nSSTORE 5 r0\nLOAD r1 dep_amount0\nLE r2 arg0 r1\nREQUIRE r2\nHALT",
        )?,
    )]))?;
    assert!(
        after_write
            .catalog
            .prove(after_write.digest(), CTX, &s, &calls[1..2])
            .is_none()
    );
    Ok(())
}

#[test]
fn buffered_storage_keeps_tombstones_and_rolls_back_every_write() -> Result<()> {
    let program =
        contract::compile("SLOAD r0 7\nEMIT r0\nSSTORE 7 88\nSSTORE 7 arg0\nREQUIRE arg1\nHALT")?;
    let code = BTreeMap::from([(1, program)]);
    let initial = Ledger::from([((1, 0, 7), 33)]);
    let mut slow = initial.clone();
    let mut fast = initial.clone();
    let calls = [(7, 0), (0, 1), (9, 0), (12, 1)].map(|(v, ok)| call(1, vec![v, ok], vec![]));
    let receipts = native::execute(&code, &mut slow, CTX, &calls)?;
    assert_eq!(receipts[1].events, [33]);
    assert_eq!(receipts[3].events, [0]);
    assert_eq!(
        native::execute_buffered(&code, &mut fast, CTX, &calls)?,
        receipts
    );
    assert_eq!(root(&fast), root(&slow));
    let before = root(&fast);
    let malformed = [calls[1].clone(), call(99, vec![], vec![])];
    assert!(native::execute_buffered(&code, &mut fast, CTX, &malformed).is_err());
    assert_eq!(root(&fast), before);
    assert!(native::execute(&code, &mut slow, CTX, &malformed).is_err());
    assert_eq!(root(&slow), before);
    Ok(())
}

#[test]
fn gas_exhaustion_rolls_back_even_after_a_successful_payment() -> Result<()> {
    let (r, pre) = pool(1, 1)?;
    let before = root(&pre);
    let v = r.verifier();
    let swap = call(1, vec![1, 2, 1], vec![(1, 100)]);
    let price = check(&r, &pre, std::slice::from_ref(&swap))?.receipts[0].gas;
    let mut failed_limit = swap.clone();
    failed_limit.args[2] = u128::MAX;
    let early = check(&r, &pre, std::slice::from_ref(&failed_limit))?.receipts[0].gas;
    assert!(early < price);
    for (c, cost) in [(swap.clone(), price), (failed_limit, early)] {
        let mut calls = vec![];
        for gas in [
            0,
            20_999,
            21_000,
            23_499,
            23_500,
            24_000,
            early - 1,
            early,
            early + 1,
            price - 1,
            price,
            price + 1,
        ] {
            calls.push(Call { gas, ..c.clone() });
        }
        let batch = check(&r, &pre, &calls)?;
        for (input, receipt) in calls.iter().zip(&batch.receipts) {
            assert_eq!(receipt.gas, cost.min(input.gas));
            assert_eq!(receipt.ok, cost == price && input.gas >= price);
            if !receipt.ok {
                assert!(receipt.events.is_empty() && receipt.payments.is_empty());
            }
        }
    }
    let mut calls = vec![swap; 936];
    calls[467].gas = 24_000;
    let original = check(&r, &pre, &calls)?;
    assert_eq!(original.receipts.iter().filter(|r| !r.ok).count(), 1);
    let mut forged = original.clone();
    forged.receipts[467].gas -= 1;
    rebind(r.digest(), &pre, &calls, &mut forged)?;
    assert!(v.verify(CTX, before, &calls, &forged).is_err());
    let mut forged = original.clone();
    let mut changed = calls.clone();
    changed[467].gas = price;
    forged.receipts[467].gas = price;
    rebind(r.digest(), &pre, &changed, &mut forged)?;
    assert!(v.verify(CTX, before, &changed, &forged).is_err());

    profile_revert("gas_reverts", &r, &pre, &calls, &original)?;
    // A caller cannot force CPU proving by attaching unused accounts.
    // Their order is still part of both the statement and authorization.
    let msg = v.bundle_messages(CTX, before, &calls)?;
    calls[467].accounts.push(USER + 1);
    assert_ne!(msg, v.bundle_messages(CTX, before, &calls)?);
    assert!(v.verify(CTX, before, &calls, &original).is_err());
    let (post, with_extra) = r.certify(CTX, &pre, &calls).expect("unused account");
    assert_eq!(root(&post), original.post);
    assert_eq!(with_extra.receipts, original.receipts);
    profile_revert("gas_with_unused_account", &r, &pre, &calls, &with_extra)?;
    calls[467].accounts[0] = 1;
    assert!(r.certify(CTX, &pre, &calls).is_none());
    Ok(())
}

#[test]
fn account_dependent_operations_cannot_use_the_public_relation() -> Result<()> {
    let code = [
        "PAY 1 5 1\nHALT",
        "EMIT acct1_lo\nHALT",
        "ALOAD r0 1 7\nEMIT r0\nHALT",
        "ASTORE 1 7 9\nHALT",
    ]
    .iter()
    .enumerate()
    .map(|(i, src)| Ok((i as u32 + 1, contract::compile(src)?)))
    .collect::<Result<BTreeMap<_, _>>>()?;
    let r = Registry::new(&code)?;
    let pre = Ledger::from([((0, 1, 1), 5)]);
    ENTERED.with(|n| n.set(0));
    for &id in code.keys() {
        let mut c = call(id, vec![], vec![]);
        c.accounts.push(USER + 1);
        assert!(r.certify(CTX, &pre, &[c]).is_none());
    }
    assert_eq!(ENTERED.with(|n| n.get()), 0);
    Ok(())
}

#[test]
fn earlier_fault_cannot_be_disguised_as_gas_exhaustion() -> Result<()> {
    let r = Registry::new(&BTreeMap::from([
        (
            1,
            contract::compile("SLOAD r0 7\nADD r0 r0 1\nSSTORE 7 r0\nSTOP\nHALT")?,
        ),
        (2, contract::compile("PAY 2 1 0\nSTOP\nHALT")?),
    ]))?;
    // The second call can afford every instruction except STOP. Its
    // tentative change overflows or has insufficient funds before STOP.
    // A net update containing only the first call would hide that error.
    for (id, pre) in [
        (1, Ledger::from([((1, 0, 7), u128::MAX - 1)])),
        (2, Ledger::from([((0, 2, 2), 1)])),
        (
            2,
            Ledger::from([((0, 2, 2), 2), ((0, USER, 2), u128::MAX - 1)]),
        ),
    ] {
        let mut calls = vec![call(id, vec![], vec![]); 2];
        let charge = check(&r, &pre, &calls[..1])?.receipts[0].gas;
        calls[1].gas = charge - 1;
        let mut reference = pre.clone();
        let expected = native::execute(&r.programs, &mut reference, CTX, &calls)?;
        assert!(!expected[1].ok && expected[1].gas < calls[1].gas);
        assert!(r.catalog.prove(r.digest(), CTX, &pre, &calls).is_none());
        let mut forged = check(&r, &pre, &calls[..1])?;
        forged.receipts.push(Receipt {
            gas: calls[1].gas,
            ..Receipt::default()
        });
        rebind(r.digest(), &pre, &calls, &mut forged)?;
        assert!(
            r.verifier()
                .verify(CTX, root(&pre), &calls, &forged)
                .is_err()
        );
    }
    Ok(())
}
