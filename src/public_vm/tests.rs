const USER: u32 = 0x80000007;
use super::*;
use std::time::Instant;
const AMM: &str = include_str!("../../examples/amm.shera");
fn sample(n: usize) -> Result<()> {
    let registry = Registry::new(&BTreeMap::from([(1, contract::compile(AMM)?)]))?;
    let initial = Ledger::from([((0, USER, 1), 1_000_000), ((0, USER, 2), 1_000_000)]);
    let add = Call {
        sender: USER,
        contract: 1,
        gas: 64000,
        args: vec![0, 0],
        deposits: vec![(1, 300000), (2, 400000)],
    };
    let mut pre = initial;
    let ctx = Context {
        parent: Id([3; 32]),
        height: 21,
        time: 65,
    };
    let setup = run(
        ctx,
        &mut Tables::default(),
        &registry.image,
        &mut pre,
        &[add],
    )?;
    assert!(setup[0].ok);
    let calls = vec![
        Call {
            sender: USER,
            contract: 1,
            gas: 64000,
            args: vec![1, 2, 1],
            deposits: vec![(1, 100)]
        };
        n
    ];

    let before = root(&pre);
    let clock = Instant::now();
    let (post, batch) = registry.prove(ctx, &pre, &calls)?;
    let prove_us = clock.elapsed().as_micros();
    assert!(batch.receipts.iter().all(|r| r.ok));
    assert_eq!(batch.receipts[0].events, [132]);
    assert_eq!(batch.receipts[0].gas, 32026);
    assert_eq!(post[&(0, USER, 1)], 700000 - 100 * n as u128);
    let verifier = registry.verifier();
    let mut times = vec![];
    for _ in 0..5 {
        let clock = Instant::now();
        verifier.verify(ctx, before, &calls, &batch)?;
        times.push(clock.elapsed().as_micros());
    }
    times.sort_unstable();
    let rss = std::fs::read_to_string("/proc/self/status")?;
    println!(
        "AIR swaps={n} FRI=4/39/16 prove_us={prove_us} verify_us={} stark={} delta={} peak={:?}",
        times[2],
        batch.stark.len(),
        crate::types::encode(&batch.delta)?.len(),
        rss.lines().find(|x| x.starts_with("VmHWM"))
    );
    Ok(())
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
    let registry = Registry::new(&BTreeMap::from([(1, router), (2, worker), (3, reader)]))?;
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
