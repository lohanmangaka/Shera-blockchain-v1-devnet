//! Compact witnesses for Shera protocol 4 weighted vote certificates.
//!
//! A witness is verified relative to a trusted committee, header, round
//! and phase. This transport never changes what is signed or hashed.
mod ans;

use crate::{
    auth::{SIGNATURE_BYTES, Scheme, Signature},
    chain::{
        Approval, Header, MAX_CERT_BYTES, MAX_VALIDATORS, Phase, ValidatorSet, checked_approvals,
    },
};
use anyhow::{Context, Result, ensure};

const RAW: u8 = 0x10;
const ANS: u8 = 0x11;
const PREFIX: usize = 5;
const _: () = assert!(MAX_VALIDATORS <= u32::BITS as usize);

fn member_bit(i: usize) -> u32 {
    1u32 << i
}

fn total(set: &ValidatorSet) -> u128 {
    set.members.iter().map(|v| u128::from(v.power)).sum()
}

/// Given authenticated votes, minimize *uncompressed* signature bytes.
/// For either scheme, among k votes the k largest weights maximize power.
/// Enumerating pairs of prefix lengths therefore finds an exact optimum
/// without a table indexed by stake. Resolve ties by committee position.
pub(crate) fn select(set: &ValidatorSet, votes: &[Approval]) -> Result<Vec<Approval>> {
    set.validate()?;
    checked_approvals(votes, MAX_VALIDATORS)?;
    let mut groups = [Vec::new(), Vec::new()];
    for vote in votes {
        let (index, member) = set
            .members
            .iter()
            .enumerate()
            .find(|(_, v)| v.key == vote.key)
            .context("vote outside committee")?;
        ensure!(
            vote.public_key.is_none() && member.public_key.scheme() == vote.signature.scheme(),
            "wrong vote key or scheme"
        );
        let group = usize::from(vote.signature.scheme() == Scheme::MlDsa44);
        groups[group].push((std::cmp::Reverse(member.power), index));
    }
    let prefixes = groups.map(|mut group| {
        group.sort_unstable();
        let mut entries = vec![(0u128, 0usize, 0u32)];
        for (std::cmp::Reverse(power), i) in group {
            let (sum, bytes, mask) = entries[entries.len() - 1];
            entries.push((
                sum + u128::from(power),
                bytes + set.members[i].public_key.scheme().signature_bytes(),
                mask | member_bit(i),
            ));
        }
        entries
    });
    let target = total(set) * 2;
    let mut best = None;
    for &(p, b, m) in &prefixes[0] {
        for &(q, c, n) in &prefixes[1] {
            if (p + q) * 3 > target {
                let candidate = (b + c, m | n);
                if best.is_none_or(|old| candidate < old) {
                    best = Some(candidate);
                }
                break;
            }
        }
    }
    let (_, mask) = best.context("insufficient voting power")?;
    let mut result = Vec::new();
    for (i, v) in set.members.iter().enumerate() {
        if mask & member_bit(i) != 0 {
            let pos = votes
                .binary_search_by_key(&v.key, |a| a.key)
                .map_err(|_| anyhow::anyhow!("missing vote"))?;
            result.push(votes[pos].clone());
        }
    }
    result.sort_unstable_by_key(|a| a.key);
    Ok(result)
}

/// Preserve each supplied signature exactly. Input is already checked by
/// the caller. Defer all trust decisions to the normal consensus verifier.
pub(crate) fn encode_votes(set: &ValidatorSet, votes: &[Approval]) -> Result<Vec<u8>> {
    set.validate()?;
    checked_approvals(votes, MAX_VALIDATORS)?;
    let mut mask = 0u32;
    let mut falcons = Vec::new();
    let mut raw = Vec::new();
    for (i, v) in set.members.iter().enumerate() {
        if let Ok(pos) = votes.binary_search_by_key(&v.key, |a| a.key) {
            let a = &votes[pos];
            ensure!(
                a.public_key.is_none() && a.signature.scheme() == v.public_key.scheme(),
                "bad vote"
            );
            mask |= member_bit(i);
            match a.signature.scheme() {
                Scheme::FnDsa512 => falcons.push(&a.signature),
                Scheme::MlDsa44 => raw.extend_from_slice(a.signature.raw()),
            }
        }
    }
    ensure!(
        mask != 0 && mask.count_ones() as usize == votes.len(),
        "bad signer list"
    );
    let mut encoder = ans::Encoder::new();
    for sig in falcons.iter().rev() {
        encoder.push(sig)?;
    }
    let packed = encoder.finish();
    let compress = packed.len() < falcons.len() * Scheme::FnDsa512.signature_bytes();
    let mut bytes = vec![if compress { ANS } else { RAW }];
    bytes.extend_from_slice(&mask.to_le_bytes());
    bytes.extend_from_slice(&raw);
    if compress {
        bytes.extend_from_slice(&packed);
    } else {
        for sig in falcons {
            bytes.extend_from_slice(sig.raw());
        }
    }
    Ok(bytes)
}

pub(crate) fn decode_votes(set: &ValidatorSet, bytes: &[u8]) -> Result<Vec<Approval>> {
    decode_with_local(set, bytes, None)
}

// A locally persisted vote may complete a peer-specific partial witness.
// Never allow it to count twice. As with decode_votes, callers must verify
// the complete result against the exact header, phase and round.
pub(crate) fn decode_with_local(
    set: &ValidatorSet,
    bytes: &[u8],
    local: Option<Approval>,
) -> Result<Vec<Approval>> {
    set.validate()?;
    ensure!(
        (PREFIX..=MAX_CERT_BYTES).contains(&bytes.len()),
        "invalid quorum size"
    );
    let mode = bytes[0];
    ensure!(matches!(mode, RAW | ANS), "unknown quorum codec");
    let mask = u32::from_le_bytes(bytes[1..PREFIX].try_into()?);
    ensure!(
        (u64::from(mask) >> set.members.len()) == 0,
        "unknown signer bit"
    );
    let mut power = 0u128;
    if let Some(vote) = &local {
        let (i, v) = set
            .members
            .iter()
            .enumerate()
            .find(|(_, v)| v.key == vote.key)
            .context("unknown local signer")?;
        ensure!(
            mask & member_bit(i) == 0
                && vote.signature.scheme() == v.public_key.scheme()
                && vote.public_key.is_none(),
            "invalid or duplicate local signer"
        );
        power = u128::from(v.power);
    }
    let mut ml = 0;
    for (i, v) in set.members.iter().enumerate() {
        if mask & member_bit(i) != 0 {
            power += u128::from(v.power);
            ml += usize::from(v.public_key.scheme() == Scheme::MlDsa44);
        }
    }
    ensure!(power * 3 > total(set) * 2, "insufficient signer weight");
    let (mut plain, mut fn_bytes) = bytes[PREFIX..]
        .split_at_checked(ml * SIGNATURE_BYTES)
        .context("missing ML-DSA bytes")?;
    let fn_size = (mask.count_ones() as usize - ml) * Scheme::FnDsa512.signature_bytes();
    let mut entropy = if mode == ANS {
        ensure!(fn_bytes.len() < fn_size, "oversized encoded signatures");
        Some(ans::Decoder::new(fn_bytes)?)
    } else {
        ensure!(fn_bytes.len() == fn_size, "invalid raw signature length");
        None
    };
    let mut votes = Vec::with_capacity(mask.count_ones() as usize + usize::from(local.is_some()));
    votes.extend(local);
    for (i, v) in set.members.iter().enumerate() {
        if mask & member_bit(i) == 0 {
            continue;
        }
        let scheme = v.public_key.scheme();
        let signature = match scheme {
            Scheme::MlDsa44 => Signature::from_raw(
                scheme,
                plain
                    .split_off(..scheme.signature_bytes())
                    .context("short ML-DSA vote")?,
            )?,
            Scheme::FnDsa512 => match &mut entropy {
                Some(d) => d.pop()?,
                None => Signature::from_raw(
                    scheme,
                    fn_bytes
                        .split_off(..scheme.signature_bytes())
                        .context("short FN-DSA vote")?,
                )?,
            },
        };
        votes.push(Approval {
            key: v.key,
            signature,
            public_key: None,
        });
    }
    if let Some(d) = entropy {
        d.finish()?;
    }
    votes.sort_unstable_by_key(|a| a.key);
    Ok(votes)
}

fn bound(set: &ValidatorSet, header: &Header) -> Result<()> {
    set.validate()?;
    ensure!(set.id()? == header.validators, "wrong committee commitment");
    Ok(())
}

/// Verify a complete vote bag and compress a sufficient subset. Keep the
/// complete bag separately when individual participation matters.
pub fn pack(
    set: &ValidatorSet,
    header: &Header,
    round: u32,
    phase: Phase,
    votes: &[Approval],
) -> Result<Vec<u8>> {
    bound(set, header)?;
    set.verify_votes(header, round, phase, votes)?;
    encode_votes(set, &select(set, votes)?)
}

/// Return authenticated votes, never just a count or a trust flag. As with
/// verify_votes, the caller separately verifies header ancestry and the body.
pub fn verify(
    set: &ValidatorSet,
    header: &Header,
    round: u32,
    phase: Phase,
    bytes: &[u8],
) -> Result<Vec<Approval>> {
    bound(set, header)?;
    let votes = decode_votes(set, bytes)?;
    set.verify_votes(header, round, phase, &votes)?;
    Ok(votes)
}

#[cfg(test)]
mod tests;
