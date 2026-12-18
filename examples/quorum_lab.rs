//! Reproducible protocol 4 certificate measurements. No wallet or live chain.
use anyhow::{Result, ensure};
use crt_zkvm::{
    auth::{Scheme, SigningKey},
    chain::{Approval, Header, Phase, VERSION, Validator, ValidatorSet},
    quorum,
    types::{Amount, Id, encode},
};
use std::time::Instant;

fn main() -> Result<()> {
    let samples: usize = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "21".into())
        .parse()?;
    ensure!((3..=1000).contains(&samples), "use 3..1000 samples");
    let keys: Vec<_> = (1..=32)
        .map(|i| SigningKey::from_seed_with(Scheme::FnDsa512, &[i; 32]))
        .collect();
    for n in [4, 8, 16, 32] {
        run(&keys[..n], samples, "equal-fn", |_| 1)?;
    }
    let mixed: Vec<_> = (1..=16)
        .map(|i| {
            SigningKey::from_seed_with(
                if i % 4 == 0 {
                    Scheme::MlDsa44
                } else {
                    Scheme::FnDsa512
                },
                &[i; 32],
            )
        })
        .collect();
    run(&mixed, samples, "mixed", |i| 1 + (i as u64 * 7) % 11)?;
    Ok(())
}

fn run(
    keys: &[SigningKey],
    samples: usize,
    name: &str,
    weight: impl Fn(usize) -> u64,
) -> Result<()> {
    let set = ValidatorSet {
        members: keys
            .iter()
            .enumerate()
            .map(|(i, k)| Validator::new(k.verifying_key().clone(), weight(i)))
            .collect(),
    };
    let mut sizes = Vec::new();
    let mut ordinary = Vec::new();
    let mut selected_verify = Vec::new();
    let mut full = Vec::new();
    let mut subset = Vec::new();
    let mut raw = Vec::new();
    let mut counts = Vec::new();
    let mut pack_us = Vec::new();
    let mut verify_us = Vec::new();
    for sample in 0..samples {
        let h = Header {
            protocol: VERSION,
            genesis: Id([7; 32]),
            height: sample as u64 + 1,
            round: 0,
            parent: Id([5; 32]),
            time: 2026000,
            producer: set.leader(sample as u64 + 1, 0),
            validators: set.id()?,
            next_validators: set.id()?,
            state_root: Id([2; 32]),
            registry_root: Id([3; 32]),
            tx_root: Id([4; 32]),
            receipt_root: Id([6; 32]),
            tx_count: 0,
            gas_used: 0,
            base_fee: Amount(1_000_000_000),
        };
        let phase = if sample % 2 == 0 {
            Phase::Prevote
        } else {
            Phase::Precommit
        };
        let message = h.vote_message(0, phase)?;
        let mut votes: Vec<_> = keys.iter().map(|k| Approval::new(k, message)).collect();
        votes.sort_unstable_by_key(|a| a.key);
        let start = Instant::now();
        set.verify_votes(&h, 0, phase, &votes)?;
        ordinary.push(start.elapsed().as_micros());
        let start = Instant::now();
        let packet = quorum::pack(&set, &h, 0, phase, &votes)?;
        pack_us.push(start.elapsed().as_micros());
        let start = Instant::now();
        let checked = quorum::verify(&set, &h, 0, phase, &packet)?;
        verify_us.push(start.elapsed().as_micros());
        let start = Instant::now();
        set.verify_votes(&h, 0, phase, &checked)?;
        selected_verify.push(start.elapsed().as_micros());
        ensure!(
            checked.iter().all(|v| votes.contains(v)),
            "changed signature"
        );
        ensure!(
            quorum::pack(&set, &h, 0, phase, &checked)? == packet,
            "unstable packet"
        );
        sizes.push(packet.len());
        counts.push(checked.len());
        full.push(encode(&votes)?.len());
        subset.push(encode(&checked)?.len());
        raw.push(
            checked
                .iter()
                .map(|v| v.signature.scheme().signature_bytes())
                .sum::<usize>(),
        );
    }
    ordinary.sort_unstable();
    selected_verify.sort_unstable();
    pack_us.sort_unstable();
    verify_us.sort_unstable();
    sizes.sort_unstable();
    let mid = samples / 2;
    let high = (samples * 95).div_ceil(100) - 1;
    println!(
        "{}",
        serde_json::json!({
            "case":name, "members":keys.len(), "samples":samples, "signers":counts[0],
            "full_bytes":full[0], "selected_bytes":subset[0], "raw_signature_bytes":raw[0],
            "packed_p50":sizes[mid], "packed_p95":sizes[high],
            "selected_verify_us_p50":selected_verify[mid],
            "ordinary_verify_us_p50":ordinary[mid], "verify_and_pack_us_p50":pack_us[mid],
            "unpack_and_verify_us_p50":verify_us[mid], "unpack_and_verify_us_p95":verify_us[high]
        })
    );
    Ok(())
}
