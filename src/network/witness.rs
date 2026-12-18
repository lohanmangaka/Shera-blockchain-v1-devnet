//! Opt-in certificate transport. Only the ledger verifier authorizes a
//! precommit or a block. A cache miss costs a larger retry.
use super::*;
use crate::{
    auth::{FN_DSA_SIGNATURE_BYTES, Scheme},
    quorum,
};

const LOCAL: u8 = 0x21;
const XOR: u8 = 0x20;
const SLOTS: usize = 4;
#[derive(PartialEq, Eq, Clone, Copy)]
enum Mode {
    Legacy,
    Packed,
    Local,
    Repair,
}

fn mode() -> Mode {
    static MODE: OnceLock<Mode> = OnceLock::new();
    *MODE.get_or_init(|| match std::env::var("SHERA_QUORUM").as_deref() {
        Ok("local") => Mode::Local,
        Ok("packed") => Mode::Packed,
        Ok("repair") => Mode::Repair,
        _ => Mode::Legacy,
    })
}

pub(super) fn stats(kind: &str, count: usize, bytes: usize, ok: usize) {
    static STATS: OnceLock<bool> = OnceLock::new();
    if *STATS.get_or_init(|| std::env::var_os("SHERA_QUORUM_STATS").is_some()) {
        eprintln!("qc-stats {kind} {count} {bytes} {ok}");
    }
}

// Only the q preferred publishers multicast. They rotate with the leader.
// If one is offline the leader can substitute any other available vote.
fn eligible(set: &ValidatorSet) -> bool {
    set.members.len() >= 4
        && set.members.iter().all(|v| {
            v.peer.is_some()
                && v.public_key.scheme() == Scheme::FnDsa512
                && v.power == set.members[0].power
        })
}
fn threshold(set: &ValidatorSet) -> usize {
    2 * set.members.len() / 3 + 1
}
fn order(set: &ValidatorSet, r: ProposalRef) -> impl Iterator<Item = Id> + '_ {
    let leader = set.leader(r.height, r.round);
    let start = set.members.iter().position(|v| v.key == leader).unwrap();
    set.members
        .iter()
        .cycle()
        .skip(start + 1)
        .take(set.members.len())
        .map(|v| v.key)
}

fn select(set: &ValidatorSet, r: ProposalRef, votes: Vec<Approval>) -> Result<Vec<Approval>> {
    match mode() {
        Mode::Legacy => Ok(votes),
        Mode::Repair if eligible(set) => {
            let mut chosen: Vec<_> = order(set, r)
                .filter_map(|id| votes.binary_search_by_key(&id, |v| v.key).ok())
                .take(threshold(set))
                .map(|i| votes[i].clone())
                .collect();
            ensure!(chosen.len() == threshold(set), "missing quorum");
            chosen.sort_unstable_by_key(|v| v.key);
            Ok(chosen)
        }
        _ => quorum::select(set, &votes),
    }
}

fn xor_into(dst: &mut [u8], signature: &Signature) {
    for (byte, x) in dst.iter_mut().zip(signature.raw()) {
        *byte ^= x;
    }
}

fn parity(set: &ValidatorSet, votes: &[Approval]) -> Result<Vec<u8>> {
    let mut packet = vec![0; 5 + FN_DSA_SIGNATURE_BYTES];
    packet[0] = XOR;
    let mut mask = 0u32;
    for v in votes {
        let i = set
            .members
            .iter()
            .position(|m| m.key == v.key)
            .context("unknown signer")?;
        mask |= 1 << i;
        xor_into(&mut packet[5..], &v.signature);
    }
    packet[1..5].copy_from_slice(&mask.to_le_bytes());
    Ok(packet)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Packet {
    pub proposal: ProposalRef,
    data: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Share {
    proposal: ProposalRef,
    precommit: bool,
    vote: Approval,
}

struct Bucket {
    proposal: ProposalRef,
    phase: Phase,
    votes: BTreeMap<Id, Approval>,
}
type Job = (Vec<Peer>, Vec<u8>);

#[derive(Default)]
pub(super) struct Relay {
    cache: Mutex<VecDeque<Bucket>>,
    sent: Mutex<[Option<(u64, u32)>; 2]>,
    worker: OnceLock<mpsc::SyncSender<Job>>,
}
impl Relay {
    // Only local or individually verified votes enter this cache. Evictions
    // never affect the durable vote lock.
    fn insert(&self, proposal: ProposalRef, phase: Phase, vote: Approval) -> Result<()> {
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| anyhow!("vote cache poisoned"))?;
        if let Some(b) = cache
            .iter_mut()
            .find(|b| b.proposal == proposal && b.phase == phase)
        {
            b.votes.entry(vote.key).or_insert(vote);
        } else {
            if cache.len() == SLOTS {
                cache.pop_front();
            }
            cache.push_back(Bucket {
                proposal,
                phase,
                votes: BTreeMap::from([(vote.key, vote)]),
            });
        }
        Ok(())
    }
    pub(super) fn receive(&self, ledger: &Ledger, share: Share) -> Result<()> {
        ensure!(mode() == Mode::Repair, "vote sharing disabled");
        let r = share.proposal;
        let head = ledger.head()?;
        ensure!(
            r.height == head.next_height()?
                && active_round(&head, ledger.genesis(), now()?) == Some(r.round),
            "stale vote"
        );
        let set = ledger.committee()?;
        ensure!(
            eligible(&set)
                && order(&set, r)
                    .take(threshold(&set))
                    .any(|k| k == share.vote.key),
            "unexpected publisher"
        );
        let phase = if share.precommit {
            Phase::Precommit
        } else {
            Phase::Prevote
        };
        set.verify_validator(&share.vote, phase.message(r.digest, r.round))?;
        self.insert(r, phase, share.vote)
    }

    // Only after the ledger persists a local vote. No retransmission on
    // duplicate RPCs. If the worker is busy, let the leader handle repair.
    pub(super) fn publish(&self, ledger: &Ledger, r: ProposalRef, phase: Phase, vote: &Approval) {
        if mode() == Mode::Local {
            let _ = self.insert(r, phase, vote.clone());
            return;
        }
        if mode() != Mode::Repair {
            return;
        }
        let Ok(set) = ledger.committee() else { return };
        if !eligible(&set) || !order(&set, r).take(threshold(&set)).any(|k| k == vote.key) {
            return;
        }
        let _ = self.insert(r, phase, vote.clone());
        {
            let Ok(mut sent) = self.sent.lock() else {
                return;
            };
            let mark = &mut sent[phase.number() as usize];
            if mark.is_some_and(|p| p >= (r.height, r.round)) {
                return;
            }
            *mark = Some((r.height, r.round));
        }
        let leader = set.leader(r.height, r.round);
        let mut peers = active_peers(&[], &set, Some(vote.key));
        peers.retain(|p| p.validator != Some(leader));
        let Ok(body) = encode(&Share {
            proposal: r,
            precommit: phase == Phase::Precommit,
            vote: vote.clone(),
        }) else {
            return;
        };
        let sender = self.worker.get_or_init(|| {
            let (tx, rx) = mpsc::sync_channel::<Job>(2);
            let _ = thread::Builder::new()
                .name("vote-publisher".into())
                .spawn(move || {
                    let client = agent();
                    for (peers, body) in rx {
                        let sent = ask_peers(&peers, |peer| {
                            peer.send::<bool>(&client, "vote-share", &body)
                        });
                        stats("share", peers.len(), peers.len() * body.len(), sent.len());
                    }
                });
            tx
        });
        if sender.try_send((peers, body)).is_err() {
            stats("skipped", 1, 0, 0);
        }
    }

    /// Returns *untrusted* votes to the same ledger paths as legacy messages.
    pub(super) fn unpack(
        &self,
        set: &ValidatorSet,
        m: Packet,
        phase: Phase,
    ) -> Result<Vec<Approval>> {
        ensure!(mode() != Mode::Legacy, "compact certificates disabled");
        if m.data.first() == Some(&LOCAL) {
            ensure!(mode() == Mode::Local, "local votes disabled");
            // This mode accepts no inbound shares. The only possible entry
            // for this proposal and phase is our own durable vote.
            let local = self
                .cache
                .lock()
                .map_err(|_| anyhow!("vote cache poisoned"))?
                .iter()
                .find(|b| b.proposal == m.proposal && b.phase == phase)
                .and_then(|b| b.votes.values().next())
                .cloned()
                .context("missing local vote")?;
            return quorum::decode_with_local(set, &m.data[1..], Some(local));
        }
        if m.data.first() != Some(&XOR) {
            return quorum::decode_votes(set, &m.data);
        }
        ensure!(mode() == Mode::Repair, "repair disabled");
        self.recover(set, m, phase)
    }

    fn recover(&self, set: &ValidatorSet, mut m: Packet, phase: Phase) -> Result<Vec<Approval>> {
        ensure!(
            eligible(set) && m.data.len() == 5 + FN_DSA_SIGNATURE_BYTES && m.data[0] == XOR,
            "invalid repair"
        );
        let mask = u32::from_le_bytes(m.data[1..5].try_into()?);
        ensure!(
            u64::from(mask) >> set.members.len() == 0
                && mask.count_ones() as usize == threshold(set),
            "invalid repair signers"
        );
        let cache = self
            .cache
            .lock()
            .map_err(|_| anyhow!("vote cache poisoned"))?;
        let b = cache
            .iter()
            .find(|b| b.proposal == m.proposal && b.phase == phase)
            .context("no side votes")?;
        let mut votes = Vec::with_capacity(threshold(set));
        let mut missing = None;
        let residual = &mut m.data[5..];
        for (i, v) in set.members.iter().enumerate() {
            if mask & (1 << i) == 0 {
                continue;
            }
            if let Some(vote) = b.votes.get(&v.key) {
                xor_into(residual, &vote.signature);
                votes.push(vote.clone());
            } else {
                ensure!(missing.replace(v.key).is_none(), "need more than one vote");
            }
        }
        if let Some(key) = missing {
            votes.push(Approval {
                key,
                public_key: None,
                signature: Signature::from_raw(Scheme::FnDsa512, residual)?,
            });
        } else {
            ensure!(residual.iter().all(|&x| x == 0), "inconsistent repair");
        }
        votes.sort_unstable_by_key(|v| v.key);
        Ok(votes)
    }
}

/// All peers in a group can reuse the same partial witness. Its signers
/// exclude that whole group. Each recipient adds the vote it already cast.
/// For 16 available votes, groups of 6, 6, 4 need only three encodings.
fn local_packets(
    set: &ValidatorSet,
    proposal: ProposalRef,
    all: &[Approval],
) -> Result<BTreeMap<Id, Arc<[u8]>>> {
    let mut packets = BTreeMap::new();
    if !eligible(set) {
        return Ok(packets);
    }
    let need = threshold(set) - 1;
    // With few responders, cap the number of encodings and send the
    // independent witness to everyone else.
    ensure!(all.len() > need, "insufficient local votes");
    for group in all.chunks(all.len() - need).take(3) {
        let rest: Vec<_> = all
            .iter()
            .filter(|a| !group.iter().any(|b| a.key == b.key))
            .take(need)
            .cloned()
            .collect();
        let mut data = vec![LOCAL];
        data.extend(quorum::encode_votes(set, &rest)?);
        let packet: Arc<[u8]> = encode(&Packet { proposal, data })?.into();
        for a in group {
            packets.insert(a.key, packet.clone());
        }
    }
    Ok(packets)
}

#[derive(Serialize, Deserialize)]
pub(super) enum Answer<T> {
    Accepted(T),
    NeedVotes,
    NeedBlock,
    Stale,
}

pub(super) fn enabled() -> bool {
    mode() != Mode::Legacy
}

pub(super) struct Delivery {
    local: BTreeMap<Id, Arc<[u8]>>,
    legacy: Vec<u8>,
    packed: Option<Vec<u8>>,
    repair: Option<Vec<u8>>,
}
impl Delivery {
    pub(super) fn prepare(
        set: &ValidatorSet,
        proposal: ProposalRef,
        all: Vec<Approval>,
    ) -> Result<(Vec<Approval>, Self)> {
        let local = if mode() == Mode::Local {
            local_packets(set, proposal, &all)?
        } else {
            BTreeMap::new()
        };
        let votes = select(set, proposal, all)?;
        let legacy = encode(&CertificateMessage {
            proposal,
            votes: votes.clone(),
        })?;
        let wrap = |data| encode(&Packet { proposal, data });
        let packed = if mode() != Mode::Legacy {
            Some(wrap(quorum::encode_votes(set, &votes)?)?)
        } else {
            None
        };
        let repair = if mode() == Mode::Repair && eligible(set) {
            Some(wrap(parity(set, &votes)?)?)
        } else {
            None
        };
        Ok((
            votes,
            Self {
                legacy,
                packed,
                repair,
                local,
            },
        ))
    }
    pub(super) fn send<T: DeserializeOwned>(
        &self,
        peer: &Peer,
        client: &Agent,
        phase: Phase,
    ) -> Result<Option<T>> {
        let (compact, legacy) = match phase {
            Phase::Prevote => ("precommit-q", "precommit-ref"),
            Phase::Precommit => ("commit-q", "commit-ref"),
        };
        let local = peer
            .validator
            .and_then(|id| self.local.get(&id))
            .map(AsRef::as_ref);
        for (kind, body) in [
            ("local", local),
            ("repair", self.repair.as_deref()),
            ("packed", self.packed.as_deref()),
        ] {
            if let Some(data) = body {
                let result = peer.send::<Answer<T>>(client, compact, data);
                stats(
                    kind,
                    1,
                    data.len(),
                    usize::from(matches!(result, Ok(Answer::Accepted(_)))),
                );
                match result {
                    Ok(Answer::Accepted(value)) => return Ok(Some(value)),
                    Ok(Answer::Stale) => {
                        stats("stale", 1, 0, 0);
                        bail!("peer left voting round");
                    }
                    Ok(Answer::NeedBlock) => return Ok(None),
                    Ok(Answer::NeedVotes) => continue,
                    // Older nodes only know the standard reference request.
                    Err(_) => break,
                }
            }
        }
        let result = peer.send(client, legacy, &self.legacy);
        stats("legacy", 1, self.legacy.len(), usize::from(result.is_ok()));
        Ok(result.ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::Validator;
    fn fixture(n: u8) -> (Vec<SigningKey>, ValidatorSet, ProposalRef) {
        let keys: Vec<_> = (0..n)
            .map(|i| SigningKey::from_seed_with(Scheme::FnDsa512, &[i; 32]))
            .collect();
        let set = ValidatorSet {
            members: keys
                .iter()
                .enumerate()
                .map(|(i, k)| {
                    Validator::new(k.verifying_key().clone(), 1)
                        .with_peer(Some(([127, 0, 0, 1], 9000 + i as u16).into()))
                })
                .collect(),
        };
        let proposal = ProposalRef {
            height: 9,
            round: 1,
            digest: Id([6; 32]),
        };
        (keys, set, proposal)
    }

    #[test]
    fn quorum_local_groups_exclude_every_recipient() -> Result<()> {
        let (keys, set, proposal) = fixture(16);
        let msg = Phase::Precommit.message(proposal.digest, proposal.round);
        let mut all: Vec<_> = keys.iter().map(|k| Approval::new(k, msg)).collect();
        all.sort_unstable_by_key(|v| v.key);
        let packets = local_packets(&set, proposal, &all)?;
        assert_eq!(packets.len(), 16);
        assert_eq!(packets.values().collect::<BTreeSet<_>>().len(), 3);
        for local in &all {
            let m: Packet = decode(&packets[&local.key])?;
            assert_eq!(m.data[0], LOCAL);
            let partial = &m.data[1..];
            assert!(quorum::decode_votes(&set, partial).is_err());
            let votes = quorum::decode_with_local(&set, partial, Some(local.clone()))?;
            assert_eq!(votes.len(), threshold(&set));
            for v in &votes {
                set.verify_validator(v, msg)?;
                if v.key != local.key {
                    assert!(quorum::decode_with_local(&set, partial, Some(v.clone())).is_err());
                }
            }
        }
        // Sparse participation must leave an independent fallback path.
        assert_eq!(local_packets(&set, proposal, &all[..11])?.len(), 3);
        assert!(local_packets(&set, proposal, &all[..10]).is_err());
        for (reply, expected) in [
            (Answer::<()>::Stale, 0),
            (Answer::NeedVotes, 1),
            (Answer::NeedBlock, 2),
        ] {
            let decoded: Answer<Approval> = decode(&encode(&reply)?)?;
            let status = match decoded {
                Answer::Stale => 0,
                Answer::NeedVotes => 1,
                Answer::NeedBlock => 2,
                Answer::Accepted(_) => 3,
            };
            assert_eq!(status, expected);
        }
        Ok(())
    }

    #[test]
    fn quorum_recovery_needs_all_but_one_matching_vote() -> Result<()> {
        let (keys, set, proposal) = fixture(7);
        let phase = Phase::Prevote;
        let msg = phase.message(proposal.digest, proposal.round);
        let mut votes: Vec<_> = keys
            .iter()
            .take(threshold(&set))
            .map(|k| Approval::new(k, msg))
            .collect();
        votes.sort_unstable_by_key(|v| v.key);
        let data = parity(&set, &votes)?;
        assert_eq!(data.len(), 671);
        let packet = || Packet {
            proposal,
            data: data.clone(),
        };
        for skip in 0..=votes.len() {
            let relay = Relay::default();
            for (i, v) in votes.iter().enumerate() {
                if i != skip {
                    relay.insert(proposal, phase, v.clone())?;
                }
            }
            assert_eq!(relay.recover(&set, packet(), phase)?, votes);
            assert!(relay.recover(&set, packet(), Phase::Precommit).is_err());
            let mut wrong = packet();
            wrong.proposal.round += 1;
            assert!(relay.recover(&set, wrong, phase).is_err());
            let mut wrong = packet();
            wrong.proposal.digest.0[0] ^= 1;
            assert!(relay.recover(&set, wrong, phase).is_err());
            let mut bad = packet();
            bad.data[4] ^= 128;
            assert!(relay.recover(&set, bad, phase).is_err());
            let mut bad = packet();
            bad.data[7] ^= 128;
            let recovered = relay.recover(&set, bad, phase);
            if skip == votes.len() {
                assert!(recovered.is_err());
            } else {
                assert!(set.verify_validator(&recovered?[skip], msg).is_err());
            }
        }
        let relay = Relay::default();
        for v in &votes[2..] {
            relay.insert(proposal, phase, v.clone())?;
        }
        assert!(relay.recover(&set, packet(), phase).is_err());
        for i in 0..SLOTS {
            relay.insert(
                ProposalRef {
                    round: i as u32 + 2,
                    ..proposal
                },
                phase,
                votes[0].clone(),
            )?;
        }
        assert_eq!(relay.cache.lock().unwrap().len(), SLOTS);
        assert!(relay.recover(&set, packet(), phase).is_err());
        Ok(())
    }
}
