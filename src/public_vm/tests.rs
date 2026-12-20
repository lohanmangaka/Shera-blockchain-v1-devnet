use super::*;
use std::time::Instant;
const AMM: &str = include_str!("../../examples/amm.shera");
fn sample(n: usize) -> Result<()> {
    let registry = Registry::new(&BTreeMap::from([(42, contract::compile(AMM)?)]))?;
    let initial = Ledger::from([((0, 7, 1), 1_000_000), ((0, 7, 2), 1_000_000)]);
    let add = Call {
        sender: 7,
        contract: 42,
        gas: 64000,
        args: vec![0, 0],
        deposits: vec![(1, 300000), (2, 400000)],
    };
    let mut pre = initial;
    let setup = run(&mut Tables::default(), &registry.image, &mut pre, &[add])?;
    assert!(setup[0].ok);
    let calls = vec![
        Call {
            sender: 7,
            contract: 42,
            gas: 64000,
            args: vec![1, 2, 1],
            deposits: vec![(1, 100)]
        };
        n
    ];
    let ctx = Id([3; 32]);
    let before = root(&pre);
    let clock = Instant::now();
    let (post, batch) = registry.prove(ctx, &pre, &calls)?;
    let prove_us = clock.elapsed().as_micros();
    assert!(batch.receipts.iter().all(|r| r.ok));
    assert_eq!(batch.receipts[0].events, [132]);
    assert_eq!(batch.receipts[0].gas, 32026);
    assert_eq!(post[&(0, 7, 1)], 700000 - 100 * n as u128);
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
    let registry = Registry::new(&BTreeMap::from([(42, contract::compile(program)?)]))?;
    let x = u128::MAX - 1234;
    let calls = [0, 1, 32, 63, 127, 128, u128::MAX].map(|n| Call {
        sender: 7,
        contract: 42,
        gas: 50000,
        args: vec![x, n],
        deposits: vec![],
    });
    let pre = Ledger::new();
    let ctx = Id([4; 32]);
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
