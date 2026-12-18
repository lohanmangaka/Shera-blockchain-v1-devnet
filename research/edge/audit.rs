//! Cost of independent replay with authenticated input nodes. Unreviewed math.
//! Offline fixtures only. The fixed equal-weight assignments are not a consensus protocol.
use anyhow::{Result, ensure};
use crt_zkvm::{
    auth::{Scheme, SigningKey},
    chain::{Approval, Genesis, Header, Validator, ValidatorSet},
    ledger::{Claim, Ledger, audit_packet, check_manifest, corrupt_packet},
    types::{Id, decode, digest, encode},
};
use serde_json::json;
use std::{fs, path::Path, time::Instant};

fn ns(t: Instant) -> u64 {
    t.elapsed().as_nanos() as u64
}
type File = (Genesis, Header, Header, Vec<Claim>, Vec<Vec<u8>>);
fn build(k: usize) -> Result<()> {
    let db = Ledger::open(Path::new("pool/net/node-0/shera.db"))?;
    let temp = tempfile::tempdir()?;
    let mut obs = Ledger::initialize(&temp.path().join("observer.db"), db.genesis().clone())?;
    let mut n = 0;
    for h in 1..=db.head()?.height {
        let b = db.block(h)?.unwrap();
        if b.transactions.len() == 936 {
            let start = Instant::now();
            let (claims, packets) = obs.produce_packet(&b, k)?;
            let produced = ns(start);
            let bytes = encode(&b.transactions)?.len();
            let delivered: usize = packets.iter().map(|v| v.len()).sum();
            println!(
                "{}",
                json!({"kind":format!("produce-{k}"),"produce_ns":produced,
                "block_tx_bytes":bytes,"packets_bytes":delivered,"manifest_bytes":encode(&claims)?.len()})
            );
            fs::write(
                format!("audit-{n}.bin"),
                encode(&(db.genesis(), obs.head()?, &b.header, claims, packets))?,
            )?;
            n += 1;
        }
        obs.accept(&b)?;
    }
    ensure!(n == 9);
    Ok(())
}

// Each participant signs once for all of its assigned slices. With k equal
// participants, assign each slice to f+1 consecutive participants cyclically.
fn receipt(id: Id, set: Id, i: usize, n: usize) -> Result<Id> {
    digest(
        "Shera research cyclic coverage v1",
        &(id, set, i, n, n / 3 + 1),
    )
}
fn check_coverage(members: &ValidatorSet, id: Id, votes: &[Approval]) -> Result<()> {
    let n = members.members.len();
    members.validate()?;
    let set = members.id()?;
    ensure!(votes.len() == n);
    let mut hits = vec![0usize; n];
    for (i, v) in votes.iter().enumerate() {
        let val = &members.members[i];
        ensure!(v.key == val.key && val.power == 1);
        v.verify_with_key(&val.public_key, receipt(id, set, i, n)?)?;
        for j in 0..=n / 3 {
            hits[(i + j) % n] += 1;
        }
    }
    ensure!(hits.iter().all(|&c| 3 * c > n));
    Ok(())
}

fn check(k: usize) -> Result<()> {
    let keys = (0..k)
        .map(|_| SigningKey::generate_with(Scheme::FnDsa512))
        .collect::<Result<Vec<_>>>()?;
    let members = ValidatorSet {
        members: keys
            .iter()
            .map(|key| Validator::new(key.verifying_key().clone(), 1))
            .collect(),
    };
    members.validate()?;
    let set = members.id()?;
    for n in 0..9 {
        let (genesis, parent, header, claims, packets): File =
            decode(&fs::read(format!("audit-{n}.bin"))?)?;
        ensure!(claims.len() == k && packets.len() == k);
        let id = check_manifest(&parent, &header, &claims)?;
        let mut times = vec![];
        for (claim, packet) in claims.iter().zip(&packets) {
            let start = Instant::now();
            let nodes = audit_packet(&genesis, &parent, &header, claim, packet)?;
            let cost = ns(start);
            times.push(cost);
            println!(
                "{}",
                json!({"kind":format!("audit-{k}"),"check_ns":cost,"nodes":nodes,"bytes":packet.len()})
            );
        }
        let mut votes = vec![];
        let mut signs = vec![];
        for (i, key) in keys.iter().enumerate() {
            let start = Instant::now();
            votes.push(Approval::new(key, receipt(id, set, i, k)?));
            signs.push(ns(start));
        }
        let wire = encode(&(&claims, &votes))?;
        let start = Instant::now();
        let (read, cov): (Vec<Claim>, Vec<Approval>) = decode(&wire)?;
        let hash = check_manifest(&parent, &header, &read)?;
        check_coverage(&members, hash, &cov)?;
        let common = ns(start);
        for i in 0..k {
            let work = (0..=k / 3).map(|j| times[(i + j) % k]).sum::<u64>();
            let bytes = (0..=k / 3)
                .map(|j| packets[(i + j) % k].len())
                .sum::<usize>()
                + wire.len();
            println!(
                "{}",
                json!({"kind":format!("assigned-{k}"),"work_ns":work,"sign_ns":signs[i],
                 "common_ns":common,"total_ns":work+signs[i]+common,"bytes":bytes,"common_bytes":wire.len()})
            );
        }
        // Negative controls. These run after the timed checks on each block.
        ensure!(
            audit_packet(
                &genesis,
                &parent,
                &header,
                &claims[0],
                &corrupt_packet(&packets[0])?
            )
            .is_err()
        );
        ensure!(audit_packet(&genesis, &parent, &header, &claims[0], &packets[1]).is_err());
        ensure!(check_manifest(&parent, &header, &claims[1..]).is_err());
        ensure!(check_coverage(&members, id, &votes[..k - 1]).is_err());
        votes.swap(0, 1);
        ensure!(check_coverage(&members, id, &votes).is_err());
    }
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let k: usize = args[2].parse()?;
    ensure!(matches!(k, 16 | 32));
    match args[1].as_str() {
        "build" => build(k),
        "check" => check(k),
        _ => anyhow::bail!("unknown operation"),
    }
}
