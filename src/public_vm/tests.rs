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
