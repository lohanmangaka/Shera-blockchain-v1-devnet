//! Timing probes on CI data only. No signatures here can authorize a transaction.
use anyhow::{Result, ensure};
use crt_zkvm::{
    auth::{PublicKey, Scheme, SigningKey},
    chain::{Block, SignedTx},
    ledger::Ledger,
    types::{Id, digest, encode},
};
use fn_dsa_comm::{DomainContext, HASH_ID_RAW, compute_mu, hash_to_point, shake::SHAKE256};
use serde_json::json;
use std::{collections::BTreeMap, hint::black_box, path::Path, time::Instant};

fn elapsed(s: Instant) -> u64 {
    s.elapsed().as_nanos() as u64
}

fn group(txs: &[SignedTx], limit: usize) -> Result<Vec<(Id, Id)>> {
    let mut lists: BTreeMap<Id, Vec<Id>> = BTreeMap::new();
    for t in txs {
        lists
            .entry(t.intent.sender)
            .or_default()
            .push(t.authorization()?);
    }
    let mut out = vec![];
    for (sender, list) in lists {
        for part in list.chunks(limit) {
            // Bind order, length and full intent/proof authorizations.
            out.push((
                sender,
                digest("Shera research ordered authorization list", &(sender, part))?,
            ));
        }
    }
    Ok(out)
}

fn authorizations(
    b: &Block,
    keys: &BTreeMap<Id, PublicKey>,
    wallets: &BTreeMap<Id, SigningKey>,
) -> Result<()> {
    let txs = &b.transactions;
    let mut hashes = BTreeMap::new();
    for (id, pk) in keys {
        let mut sh = SHAKE256::new();
        let serialized = encode(pk)?;
        ensure!(serialized.len() == 899);
        sh.inject(&serialized[2..]);
        sh.flip();
        let mut hashed = [0; 64];
        sh.extract(&mut hashed);
        hashes.insert(*id, hashed);
    }
    let t = Instant::now();
    let msgs = txs
        .iter()
        .map(SignedTx::authorization)
        .collect::<Result<Vec<_>>>()?;
    let auth = elapsed(t);
    let mut points = vec![];
    for (tx, m) in txs.iter().zip(&msgs) {
        let a = &tx.approvals[0];
        let sig = encode(&a.signature)?;
        ensure!(sig.len() == 668 && a.signature.scheme() == Scheme::FnDsa512);
        let mut salt = [0; 40];
        salt.copy_from_slice(&sig[3..43]);
        points.push((hashes[&a.key], salt, *m));
    }
    let t = Instant::now();
    for (pk, salt, m) in &points {
        let mu = compute_mu(
            pk,
            &DomainContext(b"Shera protocol 4 FN-DSA-512"),
            &HASH_ID_RAW,
            &m.0,
        );
        let mut c = [0u16; 512];
        hash_to_point(salt, &mu, &mut c);
        black_box(c);
    }
    let htp = elapsed(t);
    let t = Instant::now();
    for (tx, &m) in txs.iter().zip(&msgs) {
        let a = &tx.approvals[0];
        a.verify_with_key(&keys[&a.key], m)?;
    }
    let verify = elapsed(t);
    println!(
        "{}",
        json!({"kind":"fn","auth_ns":auth,"htp_ns":htp,"verify_ns":verify,"checks":msgs.len()})
    );
    for limit in [8, 32, 234] {
        // Research keys sign list digests over genuine authorization data.
        let groups = group(txs, limit)?;
        let t = Instant::now();
        let sigs = groups
            .iter()
            .map(|(sender, m)| wallets[sender].sign(*m))
            .collect::<Vec<_>>();
        let sign = elapsed(t);
        let t = Instant::now();
        let reconstructed = group(txs, limit)?;
        ensure!(reconstructed.len() == sigs.len());
        let hashing = elapsed(t);
        for ((sender, m), sig) in reconstructed.iter().zip(&sigs) {
            wallets[sender].verifying_key().verify(*m, sig)?;
        }
        let total = elapsed(t);
        let mut changed = txs.clone();
        changed.swap(0, 4);
        let bad = group(&changed, limit)?;
        let index = bad.iter().zip(&groups).position(|(a, b)| a != b).unwrap();
        ensure!(
            wallets[&bad[index].0]
                .verifying_key()
                .verify(bad[index].1, &sigs[index])
                .is_err()
        );
        println!(
            "{}",
            json!({"kind":format!("list{limit}"),"groups":groups.len(),"hash_ns":hashing,
          "sign_ns":sign,"check_ns":total-hashing,"total_ns":total})
        );
    }
    Ok(())
}

fn main() -> Result<()> {
    let n: usize = std::env::args().nth(1).unwrap().parse()?;
    let db = Ledger::open(Path::new("pool/net/node-0/shera.db"))?;
    let temp = tempfile::tempdir()?;
    let mut obs = Ledger::initialize(&temp.path().join("observer.db"), db.genesis().clone())?;
    let mut keys = BTreeMap::new();
    let mut wallets = BTreeMap::new();
    let mut blocks = 0;
    for h in 1..=db.head()?.height {
        let b = db.block(h)?.unwrap();
        for tx in &b.transactions {
            for a in &tx.approvals {
                if let Some(key) = &a.public_key {
                    keys.insert(a.key, key.clone());
                }
            }
        }
        if b.transactions.len() == 936 {
            blocks += 1;
            if n == 0 {
                for tx in &b.transactions {
                    wallets.entry(tx.intent.sender).or_insert_with(|| {
                        SigningKey::generate_with(Scheme::FnDsa512).expect("research key")
                    });
                }
                ensure!(wallets.len() == 4);
                authorizations(&b, &keys, &wallets)?;
            } else {
                let rows = obs.timed_slices(&b, n)?;
                println!(
                    "{}",
                    json!({"kind":format!("slices{n}"),"height":h,"slices":rows})
                );
            }
        }
        // Advance through the real chain outside the timers.
        obs.accept(&b)?;
        ensure!(obs.head()? == b.header);
    }
    ensure!(blocks == 9);
    Ok(())
}
