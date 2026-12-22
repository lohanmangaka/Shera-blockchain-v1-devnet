//! Peer synchronization, certificate collection, relaying and versioned
//! RPC. Nodes exchange canonical postcard bodies, and every route also
//! speaks JSON.
//!
//! Transactions travel through relay trees. A node sends each batch of
//! transactions its clients submitted to a few validators, and each of
//! those passes it on to a few more, along a tree that the batch itself
//! determines. No validator sends a batch more than a fixed number of
//! times, however large the committee or however many clients use it. A
//! proposer names its transactions by identifier, and each validator
//! rebuilds the block from its own pending pool. A validator that lacks
//! some of them receives just those.
//!
//! A validator behind carrier NAT cannot accept connections. It announces a
//! relay hub's address and keeps an outbound long poll open to the hub.
//! Requests for a committee member name it in a header, and the hub passes
//! them through that poll. Consensus messages carry their own signatures,
//! so a hub can delay them but cannot forge them.
pub use crate::light::LightClient;
use crate::transport::{
    CANONICAL, MAX_ROUND_BYTES, accepted, agent_within, fetch, json_limit, patiently,
    read_canonical, url,
};
pub use crate::transport::{agent, download_agent, get, post, send};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    io::Read,
    net::SocketAddr,
    path::Path,
    sync::{Arc, Condvar, Mutex, OnceLock, mpsc},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tiny_http::{Method, Request, Response, Server};
use ureq::Agent;

use crate::{
    auth::{PublicKey, Signature, SigningKey},
    chain::{
        Approval, Block, Genesis, Header, LockedBlock, MAX_BLOCK_BYTES, MAX_BLOCK_TXS,
        MAX_CERT_BYTES, MAX_TX_BYTES, Phase, PrecommitRequest, PrevoteCertificate, RoundProposal,
        SignedTx, ValidatorSet, encoded_len, vote_message,
    },
    ledger::{Import, Ledger},
    merkle::{HISTORY, StateChanges, StatePage},
    types::{Id, decode, encode, hash, public},
};

const MAX_PEERS: usize = 32;
/// A proposer with nothing to include waits this long before finalizing an empty block.
pub const DEFAULT_IDLE_MILLIS: u64 = 60_000;
const CLOCK_SKEW: u64 = 3_000;
const HEAD_BYTES: usize = 4096;
/// Changes a node undoes to prove the state of an older block for a peer,
/// about seven full blocks of swaps. The last two heights always work.
const PROOF_BYTES: usize = 1024 * 1024;
/// Committee changes a joining node follows between two replies.
const MAX_HANDOFFS: u64 = 4096;
/// Names the committee member a request is for, so one hub can serve several.
const VALIDATOR_HEADER: &str = "x-shera-validator";
const MAX_RELAY_SESSIONS: usize = 16;
const RELAY_POLL: Duration = Duration::from_secs(10);
/// Shorter than a requester's five second timeout, so the hub answers first.
const RELAY_ANSWER: Duration = Duration::from_secs(4);
/// Largest body of forwarded transactions in one request.
const GOSSIP_BYTES: usize = 1024 * 1024;
/// Members each node sends a batch of transactions to. A committee of up to
/// five is one hop from the origin.
pub const DEFAULT_RELAY_FANOUT: usize = 4;
/// Relayed batches waiting to be passed on before the oldest is dropped.
const MAX_RELAY_QUEUE: usize = 256;
/// Votes held here from one validator. An honest validator casts two a round.
const MAX_KEY_VOTES: usize = 8;
/// A validator sends its open votes again this often until their height is
/// final, so a lost vote is replaced.
const VOTE_RESEND: Duration = Duration::from_millis(1500);
/// Votes in one message.
const MAX_VOTE_BATCH: usize = 16;
/// Forwarded identifiers kept before pruning those no longer pending.
const GOSSIP_MEMORY: usize = 32_768;
/// Wait before offering a peer what its full pending pool refused.
const GOSSIP_REFUSED_PAUSE: Duration = Duration::from_secs(1);
/// Longest wait before forwarding to a peer that keeps failing again.
const GOSSIP_BACKOFF: Duration = Duration::from_secs(30);

/// Round zero lasts eight block intervals, between 2 and 12 seconds. Each
/// later round doubles until it is sixteen times as long. An offline leader
/// on a fast network therefore costs about two seconds, while slow links and
/// large proposals still get longer rounds.
fn round_base(g: &Genesis) -> u64 {
    g.block_millis.saturating_mul(8).clamp(2_000, 12_000)
}
fn active_round(parent: &Header, g: &Genesis, time: u64) -> Option<u32> {
    let first = parent.time.checked_add(g.block_millis.max(50))?;
    let elapsed = time.checked_sub(first)?;
    let base = round_base(g);
    // Rounds 0 through 4 end at 1, 3, 7, 15 and 31 multiples of the base.
    for round in 0..5u32 {
        if elapsed < base * ((2u64 << round) - 1) {
            return Some(round);
        }
    }
    let later = (elapsed - 31 * base) / (16 * base);
    u32::try_from(later).ok()?.checked_add(5)
}
fn check_clock(ledger: &Ledger, proposal: &RoundProposal) -> Result<()> {
    let time = now()?;
    let head = ledger.head()?;
    ensure!(
        active_round(&head, ledger.genesis(), time) == Some(proposal.round),
        "round is outside the local voting window"
    );
    ensure!(
        proposal.block.header.time <= time.saturating_add(CLOCK_SKEW),
        "proposal is ahead of the local clock"
    );
    Ok(())
}

pub fn now() -> Result<u64> {
    Ok(u64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),
    )?)
}

/// A peer address and, when a hub serves several validators, the one it reaches.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Peer {
    address: String,
    validator: Option<Id>,
}
impl Peer {
    fn plain(address: &str) -> Self {
        Self {
            address: address.to_owned(),
            validator: None,
        }
    }
    fn fetch<T: DeserializeOwned>(&self, client: &Agent, path: &str, max: usize) -> Result<T> {
        let mut request = client
            .get(url(&self.address, path)?)
            .header("accept", CANONICAL);
        if let Some(v) = self.validator {
            request = request.header(VALIDATOR_HEADER, v.to_string());
        }
        read_canonical(accepted(request.call()?)?, max)
    }
    fn send<T: DeserializeOwned>(&self, client: &Agent, path: &str, data: &[u8]) -> Result<T> {
        let mut request = client
            .post(url(&self.address, path)?)
            .header("content-type", CANONICAL)
            .header("accept", CANONICAL);
        if let Some(v) = self.validator {
            request = request.header(VALIDATOR_HEADER, v.to_string());
        }
        let limit = match path {
            "prevote" | "prevote-ids" | "prevote-fill" | "precommit" | "precommit-ref" => 8192,
            "commit" | "commit-ref" => 128,
            _ => MAX_ROUND_BYTES,
        };
        read_canonical(accepted(request.send(data)?)?, limit)
    }
}

/// Follow a peer to its head block by block, through dropped connections.
pub fn synchronize(ledger: &mut Ledger, client: &Agent, peer: &str) -> Result<Header> {
    let peer = Peer::plain(peer);
    let target: Header = patiently(|| peer.fetch(client, "head", HEAD_BYTES))?;
    replay(ledger, target, |path| {
        patiently(|| peer.fetch(client, path, MAX_ROUND_BYTES))
    })
}
/// Join a chain at a peer's latest certified header instead of replaying
/// every block. A light client verifies the headers from genesis, or from a
/// checkpoint, through the committee handoffs. The peer finalizes more blocks
/// during the download, so the new node also asks what those changed, until
/// its state is the one a certified header commits. It then follows later
/// blocks as usual.
///
/// This waits out dropped connections. If it still fails, another call with
/// the same database continues where it stopped, with this peer or another.
pub fn snapshot(path: &Path, mut light: LightClient, client: &Agent, peer: &str) -> Result<Header> {
    light.handoffs = Some(Vec::new());
    patiently(|| light.update_bounded(client, peer, MAX_HANDOFFS))?;
    ensure!(
        light.last.is_some(),
        "the peer has no block after the one this starts from"
    );
    let mut import = Import::open(path, light.genesis.clone(), light.header.height)?;
    let mut told = Instant::now();
    loop {
        let behind = light.header.height - import.through();
        match import.wanted() {
            // Catch up well before the peer forgets the oldest changes.
            Some((space, start)) if behind < HISTORY / 4 => {
                let path = format!("pages/{space}/{start}");
                let page: StatePage = certified(client, peer, &path, &mut light)?;
                import.page(&light.header, page)?;
            }
            None if behind == 0 => break,
            _ => {
                let path = format!("changes/{}", import.through());
                let changes: StateChanges = certified(client, peer, &path, &mut light)?;
                import.changes(&light.header, changes)?;
            }
        }
        if told.elapsed() > Duration::from_secs(5) {
            eprintln!("{}% of the state downloaded", import.percent());
            told = Instant::now();
        }
    }
    if !import.matches(&light.header) {
        // Every page was checked, but nothing tells which change was wrong.
        drop(import);
        std::fs::remove_file(path)?;
        bail!(
            "the peer's changes do not lead to the certified state, so the download was deleted. \
             Start again with another peer"
        );
    }
    let last = light.last.as_ref().context("missing certificate")?;
    let handoffs = light.handoffs.as_deref().unwrap_or_default();
    import.adopt(last, &light.committee, handoffs)?;
    Ok(light.header)
}
/// Fetch a reply that comes with the peer's head, and follow the peer to
/// that head.
fn certified<T: DeserializeOwned>(
    client: &Agent,
    peer: &str,
    path: &str,
    light: &mut LightClient,
) -> Result<T> {
    patiently(|| {
        let (head, reply): (Header, T) = fetch(client, peer, path, MAX_ROUND_BYTES)?;
        light.reach(client, peer, &head, MAX_HANDOFFS)?;
        ensure!(light.header == head, "peer went back to an earlier block");
        Ok(reply)
    })
}
fn synchronize_to(
    ledger: &mut Ledger,
    client: &Agent,
    peer: &Peer,
    target: Header,
) -> Result<Header> {
    replay(ledger, target, |path| {
        peer.fetch(client, path, MAX_ROUND_BYTES)
    })
}
/// Fetch and apply every block up to a peer's head.
fn replay(
    ledger: &mut Ledger,
    target: Header,
    fetch: impl Fn(&str) -> Result<Block>,
) -> Result<Header> {
    ensure!(
        target.genesis == ledger.id(),
        "peer has a different genesis"
    );
    let mut local = ledger.head()?;
    while local.height < target.height {
        let next = local.next_height()?;
        let block = fetch(&format!("block/{next}"))?;
        ensure!(
            block.header.height == next,
            "peer returned a different block height"
        );
        ledger.accept(&block)?;
        local = block.header;
    }
    if local.height == target.height {
        ensure!(local == target, "peer reported a conflicting tip");
    }
    Ok(local)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProposalRef {
    height: u64,
    round: u32,
    digest: Id,
}
impl ProposalRef {
    fn new(p: &RoundProposal) -> Result<Self> {
        Ok(Self {
            height: p.block.header.height,
            round: p.round,
            digest: p.block.header.id()?,
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CertificateMessage {
    proposal: ProposalRef,
    votes: Vec<Approval>,
}
/// A proposal that names its transactions by intent identifier.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompactProposal {
    round: u32,
    /// The proposed block with an empty transaction list.
    block: Block,
    ids: Vec<Id>,
    justification: Option<PrevoteCertificate>,
    approval: Approval,
}
impl CompactProposal {
    fn new(p: &RoundProposal) -> Result<Self> {
        let b = &p.block;
        Ok(Self {
            round: p.round,
            block: Block {
                header: b.header.clone(),
                transactions: Vec::new(),
                proposal: b.proposal.clone(),
                certificate: b.certificate.clone(),
                final_round: b.final_round,
                next_committee: b.next_committee.clone(),
            },
            ids: b
                .transactions
                .iter()
                .map(|tx| tx.intent.id())
                .collect::<Result<_>>()?,
            justification: p.justification.clone(),
            approval: p.approval.clone(),
        })
    }
}
/// A compact proposal with the transactions one validator lacked.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FilledProposal {
    compact: CompactProposal,
    /// Position in the block and body of each missing transaction.
    fill: Vec<(u32, SignedTx)>,
}
/// The leader's encoding of a [`FilledProposal`], without copies.
#[derive(Serialize)]
struct FillRef<'a> {
    compact: &'a CompactProposal,
    fill: Vec<(u32, &'a SignedTx)>,
}
/// Rebuild a compact proposal from the pending pool and the transactions
/// sent with it, or name the positions still missing.
fn rebuild(
    ledger: &Ledger,
    compact: CompactProposal,
    fill: Vec<(u32, SignedTx)>,
) -> Result<std::result::Result<RoundProposal, Vec<u32>>> {
    let mut found = ledger.pending_by_ids(&compact.ids)?;
    for (position, tx) in fill {
        if let Some(slot) = found.get_mut(position as usize) {
            *slot = Some(tx);
        }
    }
    // Gossip sent just before the proposal may still be arriving.
    for _ in 0..4 {
        if found.iter().all(Option::is_some) {
            break;
        }
        thread::sleep(Duration::from_millis(50));
        let again = ledger.pending_by_ids(&compact.ids)?;
        for (slot, tx) in found.iter_mut().zip(again) {
            if slot.is_none() {
                *slot = tx;
            }
        }
    }
    let missing: Vec<u32> = found
        .iter()
        .enumerate()
        .filter(|(_, tx)| tx.is_none())
        .map(|(i, _)| i as u32)
        .collect();
    if !missing.is_empty() {
        return Ok(Err(missing));
    }
    let mut block = compact.block;
    block.transactions = found.into_iter().flatten().collect();
    // A different copy of a transaction changes the commitment.
    if block.check_body().is_err() {
        return Ok(Err((0..block.transactions.len() as u32).collect()));
    }
    Ok(Ok(RoundProposal {
        round: compact.round,
        block,
        justification: compact.justification,
        approval: compact.approval,
    }))
}
/// A validator's answer to a compact proposal.
#[derive(Serialize, Deserialize)]
enum CompactReply {
    Prevote(Approval),
    /// Positions of proposed transactions missing from the pending pool.
    Missing(Vec<u32>),
}
/// Transactions on their way through a relay tree.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayBatch {
    /// The node whose clients sent them. With the batch it fixes the tree.
    origin: Id,
    /// False for a direct retry, which the receiver keeps but does not forward.
    relay: bool,
    txs: Vec<SignedTx>,
}
/// The sender's encoding of a [`RelayBatch`], without copies.
#[derive(Serialize)]
struct RelayRef<'a> {
    origin: Id,
    relay: bool,
    txs: &'a [&'a SignedTx],
}
/// The identifier of a batch, from its transactions in order.
fn batch_id<'a>(txs: impl Iterator<Item = &'a SignedTx>) -> Result<Id> {
    let ids = txs.map(|tx| tx.intent.id()).collect::<Result<Vec<_>>>()?;
    let parts: Vec<&[u8]> = ids.iter().map(|id| id.0.as_slice()).collect();
    Ok(hash("Shera v4 relay batch", &parts))
}
/// Split transactions into batches of at most [`GOSSIP_BYTES`].
fn batches<'a, 'b>(txs: &'b [&'a SignedTx]) -> Result<Vec<&'b [&'a SignedTx]>> {
    let mut out = Vec::new();
    let mut start = 0;
    while start < txs.len() {
        let mut end = start;
        let mut bytes = 0;
        while end < txs.len() {
            let size = encoded_len(txs[end])?;
            if end > start && bytes + size > GOSSIP_BYTES {
                break;
            }
            bytes += size;
            end += 1;
        }
        out.push(&txs[start..end]);
        start = end;
    }
    Ok(out)
}
/// The members that `node` forwards a batch from `origin` to. The origin is
/// node 0 and the other members follow in the order of a hash of the batch
/// and their key, so every batch takes its own tree. Node i forwards to
/// nodes f·i+1 to f·i+f. No node sends a batch more than f times, wherever
/// clients submit, and a batch reaches n members in about log_f(n) hops.
fn relay_children(batch: Id, origin: Id, members: &[Id], node: Id, fanout: usize) -> Vec<Id> {
    let mut order: Vec<Id> = members.iter().copied().filter(|m| *m != origin).collect();
    order.sort_by_key(|m| hash("Shera v4 relay order", &[&batch.0, &m.0]));
    order.insert(0, origin);
    let Some(index) = order.iter().position(|m| *m == node) else {
        return Vec::new();
    };
    order
        .into_iter()
        .skip(fanout * index + 1)
        .take(fanout)
        .collect()
}
/// The committee in key order, and the address of every other member.
struct Routes {
    me: Id,
    members: Vec<Id>,
    peers: BTreeMap<Id, Peer>,
}
impl Routes {
    /// A node without a validator key relays nothing and starts its trees
    /// as an origin outside the committee.
    fn new(set: &ValidatorSet, me: Option<Id>) -> Self {
        let mut members: Vec<Id> = set.members.iter().map(|v| v.key).collect();
        members.sort();
        let peers = set
            .members
            .iter()
            .filter(|v| Some(v.key) != me)
            .filter_map(|v| {
                v.peer.map(|address| {
                    let peer = Peer {
                        address: address.to_string(),
                        validator: Some(v.key),
                    };
                    (v.key, peer)
                })
            })
            .collect();
        Self {
            me: me.unwrap_or_default(),
            members,
            peers,
        }
    }
}
/// One request of a flush: a batch for one member.
struct Delivery<'a> {
    to: Id,
    origin: Id,
    relay: bool,
    batch: Id,
    txs: Vec<&'a SignedTx>,
    /// This node is the origin, so a member that misses the batch is owed it.
    own: bool,
}
/// Send every delivery. Members run in parallel and each member's batches
/// in order. After one failure the member's remaining batches fail too.
fn deliver(
    client: &Agent,
    routes: &Routes,
    blocked: &HashSet<Id>,
    sends: &[Delivery<'_>],
) -> Vec<Result<Vec<u32>>> {
    let targets: BTreeSet<Id> = sends.iter().map(|d| d.to).collect();
    let mut results: Vec<Option<Result<Vec<u32>>>> = sends.iter().map(|_| None).collect();
    thread::scope(|scope| {
        let jobs: Vec<_> = targets
            .iter()
            .map(|to| {
                let peer = routes.peers.get(to).filter(|_| !blocked.contains(to));
                let mine: Vec<usize> = (0..sends.len()).filter(|&i| sends[i].to == *to).collect();
                scope.spawn(move || {
                    let mut failed = false;
                    let mut done = Vec::with_capacity(mine.len());
                    for i in mine {
                        let d = &sends[i];
                        let outcome = match peer {
                            Some(peer) if !failed => encode(&RelayRef {
                                origin: d.origin,
                                relay: d.relay,
                                txs: &d.txs,
                            })
                            .and_then(|body| peer.send::<Vec<u32>>(client, "gossip", &body)),
                            Some(_) => Err(anyhow!("an earlier batch to this member failed")),
                            None => Err(anyhow!("member is unreachable or backing off")),
                        };
                        failed |= outcome.is_err();
                        done.push((i, outcome));
                    }
                    done
                })
            })
            .collect();
        for job in jobs {
            if let Ok(done) = job.join() {
                for (i, outcome) in done {
                    results[i] = Some(outcome);
                }
            }
        }
    });
    results
        .into_iter()
        .map(|r| r.unwrap_or_else(|| Err(anyhow!("relay worker failed"))))
        .collect()
}
/// What this node has forwarded and still owes.
#[derive(Default)]
struct GossipState {
    /// Pending transactions received from a peer. Only relay trees carry them.
    received: HashSet<Id>,
    /// This node's own transactions already sent into a relay tree.
    forwarded: HashSet<Id>,
    /// Own transactions a member missed, to send it directly later.
    owed: BTreeMap<Id, HashSet<Id>>,
    /// When to try a member again after a failed send, and the current delay.
    retry: BTreeMap<Id, (Instant, Duration)>,
    /// Batches from peers waiting for this node's children, with their origin.
    relays: VecDeque<(Id, Vec<SignedTx>)>,
    /// Batches already queued for relaying, so a duplicate goes no further.
    seen: HashSet<Id>,
}
/// Moves transactions between validators through relay trees. A node sends
/// the transactions that entered its pending pool from clients or a local
/// wallet into a tree of its own for each batch, and forwards the batches
/// it receives to its children in their trees. With f children per node a
/// validator sends any batch at most f times, so a validator that most
/// clients use does not have to upload every transaction to every peer.
struct Gossip {
    state: Mutex<GossipState>,
    wake: Condvar,
    fanout: usize,
}
impl Gossip {
    fn new(fanout: usize) -> Self {
        Self {
            state: Mutex::default(),
            wake: Condvar::new(),
            fanout: fanout.max(1),
        }
    }
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, GossipState>> {
        self.state
            .lock()
            .map_err(|_| anyhow!("gossip state poisoned"))
    }
    /// Remember transactions from a peer before admitting them, so they
    /// are never sent into a tree of this node's own.
    fn received(&self, txs: &[SignedTx]) -> Result<()> {
        let ids = txs
            .iter()
            .map(|tx| tx.intent.id())
            .collect::<Result<Vec<_>>>()?;
        self.lock()?.received.extend(ids);
        Ok(())
    }
    /// Queue a batch from a peer for this node's children in its tree.
    fn relay(&self, origin: Id, txs: Vec<SignedTx>) -> Result<()> {
        let id = batch_id(txs.iter())?;
        let mut state = self.lock()?;
        if state.seen.len() > GOSSIP_MEMORY {
            state.seen.clear();
        }
        if !state.seen.insert(id) {
            return Ok(());
        }
        if state.relays.len() >= MAX_RELAY_QUEUE {
            state.relays.pop_front();
        }
        state.relays.push_back((origin, txs));
        drop(state);
        self.notify();
        Ok(())
    }
    fn notify(&self) {
        self.wake.notify_one();
    }
    fn wait(&self, limit: Duration) {
        if let Ok(state) = self.state.lock() {
            let _ = self.wake.wait_timeout(state, limit);
        }
    }
    /// Send this node's new transactions into relay trees, pass on the
    /// batches peers relayed here, and retry members that missed this
    /// node's own batches. A proposer calls this before it proposes.
    fn flush(&self, ledger: &Ledger, client: &Agent, routes: &Routes) -> Result<()> {
        let now = Instant::now();
        let (fresh, owed, relays, blocked) = {
            let mut guard = self.lock()?;
            let state = &mut *guard;
            let pending = ledger.pending_ids()?;
            if state.received.len() + state.forwarded.len() > GOSSIP_MEMORY {
                let live: HashSet<Id> = pending.iter().copied().collect();
                state.received.retain(|id| live.contains(id));
                state.forwarded.retain(|id| live.contains(id));
                for ids in state.owed.values_mut() {
                    ids.retain(|id| live.contains(id));
                }
            }
            let fresh: Vec<Id> = pending
                .into_iter()
                .filter(|id| !state.received.contains(id) && !state.forwarded.contains(id))
                .collect();
            state.forwarded.extend(fresh.iter().copied());
            state
                .owed
                .retain(|m, ids| !ids.is_empty() && routes.peers.contains_key(m));
            state.retry.retain(|m, _| routes.members.contains(m));
            let blocked: HashSet<Id> = state
                .retry
                .iter()
                .filter(|(_, (at, _))| now < *at)
                .map(|(m, _)| *m)
                .collect();
            let due: Vec<Id> = state
                .owed
                .keys()
                .copied()
                .filter(|m| !blocked.contains(m))
                .collect();
            let owed: Vec<(Id, Vec<Id>)> = due
                .into_iter()
                .filter_map(|m| {
                    state
                        .owed
                        .remove(&m)
                        .map(|ids| (m, ids.into_iter().collect()))
                })
                .collect();
            let relays: Vec<(Id, Vec<SignedTx>)> = state.relays.drain(..).collect();
            (fresh, owed, relays, blocked)
        };
        if fresh.is_empty() && owed.is_empty() && relays.is_empty() {
            return Ok(());
        }
        let wanted: Vec<Id> = fresh
            .iter()
            .chain(owed.iter().flat_map(|(_, ids)| ids.iter()))
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let bodies: HashMap<Id, SignedTx> = wanted
            .iter()
            .copied()
            .zip(ledger.pending_by_ids(&wanted)?)
            .filter_map(|(id, tx)| tx.map(|tx| (id, tx)))
            .collect();
        let mut sends = Vec::new();
        let own: Vec<&SignedTx> = fresh.iter().filter_map(|id| bodies.get(id)).collect();
        for part in batches(&own)? {
            let batch = batch_id(part.iter().copied())?;
            for to in relay_children(batch, routes.me, &routes.members, routes.me, self.fanout) {
                sends.push(Delivery {
                    to,
                    origin: routes.me,
                    relay: true,
                    batch,
                    txs: part.to_vec(),
                    own: true,
                });
            }
        }
        for (origin, txs) in &relays {
            let refs: Vec<&SignedTx> = txs.iter().collect();
            let batch = batch_id(refs.iter().copied())?;
            for to in relay_children(batch, *origin, &routes.members, routes.me, self.fanout) {
                sends.push(Delivery {
                    to,
                    origin: *origin,
                    relay: true,
                    batch,
                    txs: refs.clone(),
                    own: false,
                });
            }
        }
        for (to, ids) in &owed {
            let txs: Vec<&SignedTx> = ids.iter().filter_map(|id| bodies.get(id)).collect();
            for part in batches(&txs)? {
                sends.push(Delivery {
                    to: *to,
                    origin: routes.me,
                    relay: false,
                    batch: batch_id(part.iter().copied())?,
                    txs: part.to_vec(),
                    own: true,
                });
            }
        }
        let first = deliver(client, routes, &blocked, &sends);
        // A member that missed a relayed batch is skipped: its children get it directly.
        let mut detours = Vec::new();
        for (d, outcome) in sends.iter().zip(&first) {
            if outcome.is_err() && d.relay {
                for to in relay_children(d.batch, d.origin, &routes.members, d.to, self.fanout) {
                    detours.push(Delivery {
                        to,
                        origin: d.origin,
                        relay: true,
                        batch: d.batch,
                        txs: d.txs.clone(),
                        own: d.own,
                    });
                }
            }
        }
        let second = deliver(client, routes, &blocked, &detours);
        let mut guard = self.lock()?;
        let state = &mut *guard;
        let mut failed = BTreeSet::new();
        let mut paused = BTreeSet::new();
        let mut reached = BTreeSet::new();
        for (d, outcome) in sends.iter().zip(&first).chain(detours.iter().zip(&second)) {
            match outcome {
                Ok(refused) if refused.is_empty() => {
                    reached.insert(d.to);
                }
                // The member's pool was full. Offer its share again after a pause.
                Ok(refused) => {
                    if d.own {
                        let owed = state.owed.entry(d.to).or_default();
                        for p in refused {
                            if let Some(tx) = d.txs.get(*p as usize) {
                                owed.insert(tx.intent.id()?);
                            }
                        }
                        paused.insert(d.to);
                    }
                }
                Err(e) => {
                    if d.own {
                        let owed = state.owed.entry(d.to).or_default();
                        for tx in &d.txs {
                            owed.insert(tx.intent.id()?);
                        }
                    }
                    let reachable = routes.peers.contains_key(&d.to) && !blocked.contains(&d.to);
                    if failed.insert(d.to) && reachable {
                        let delay = state
                            .retry
                            .get(&d.to)
                            .map_or(Duration::from_secs(1), |(_, delay)| {
                                (*delay * 2).min(GOSSIP_BACKOFF)
                            });
                        eprintln!(
                            "gossip to {}: {e:#}; retrying in {} ms",
                            d.to,
                            delay.as_millis()
                        );
                        state.retry.insert(d.to, (now + delay, delay));
                    }
                }
            }
        }
        for member in paused.difference(&failed) {
            state
                .retry
                .insert(*member, (now + GOSSIP_REFUSED_PAUSE, GOSSIP_REFUSED_PAUSE));
        }
        for member in reached.difference(&failed) {
            if !paused.contains(member) {
                state.retry.remove(member);
            }
        }
        Ok(())
    }
}
/// Send new pending transactions into relay trees and pass on relayed
/// batches. A submission or a relayed batch wakes this thread at once.
/// Transactions a local wallet wrote to the database leave within a quarter
/// second.
fn gossip(ledger: Ledger, shared: Arc<Shared>, me: Option<Id>) {
    let client = agent();
    let state = &shared.gossip;
    loop {
        state.wait(Duration::from_millis(250));
        let sent = ledger
            .committee()
            .and_then(|set| state.flush(&ledger, &client, &Routes::new(&set, me)));
        if let Err(e) = sent {
            eprintln!("gossip: {e:#}");
        }
    }
}
/// Verified proposals are sent once. Later phases name the exact cached header and round.
#[derive(Default)]
struct ProposalCache(Mutex<Option<(ProposalRef, Arc<RoundProposal>)>>);
impl ProposalCache {
    fn remember(&self, proposal: RoundProposal) -> Result<()> {
        let r = ProposalRef::new(&proposal)?;
        let mut cache = self
            .0
            .lock()
            .map_err(|_| anyhow!("proposal cache poisoned"))?;
        if cache
            .as_ref()
            .is_none_or(|(old, _)| (r.height, r.round) >= (old.height, old.round))
        {
            *cache = Some((r, Arc::new(proposal)));
        }
        Ok(())
    }
    fn find(&self, r: ProposalRef) -> Result<Arc<RoundProposal>> {
        let cache = self
            .0
            .lock()
            .map_err(|_| anyhow!("proposal cache poisoned"))?;
        cache
            .as_ref()
            .filter(|(key, _)| *key == r)
            .map(|(_, p)| p.clone())
            .context("proposal unavailable")
    }
}

/// A vote that a validator sends straight to every other validator.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VoteMessage {
    proposal: ProposalRef,
    precommit: bool,
    vote: Approval,
}
impl VoteMessage {
    fn phase(&self) -> Phase {
        if self.precommit {
            Phase::Precommit
        } else {
            Phase::Prevote
        }
    }
}
/// Delivery of this node's votes to one other validator.
#[derive(Default)]
struct Outbox {
    /// When each own vote was last sent there, by sequence number.
    sent: BTreeMap<u64, Instant>,
    /// A send is in flight, so a slow validator holds up only its own votes.
    busy: bool,
    /// After a failed send, when to try again and the current delay.
    retry: Option<(Instant, Duration)>,
}
/// Own votes for one validator, with their sequence numbers.
struct VoteJob {
    key: Id,
    sequences: Vec<u64>,
    votes: Vec<VoteMessage>,
}
#[derive(Default)]
struct VoteState {
    /// Votes by proposal and phase, one per validator key, sorted by key as
    /// certificates require.
    votes: BTreeMap<(ProposalRef, bool), BTreeMap<Id, Approval>>,
    /// This node's latest votes, oldest first, by sequence number.
    own: VecDeque<(u64, VoteMessage)>,
    sequence: u64,
    /// Heights at or below this are final here.
    final_height: u64,
    peers: BTreeMap<Id, Outbox>,
    last_error: Option<String>,
}
impl VoteState {
    /// Keep a vote. Each validator has at most MAX_KEY_VOTES held, and its
    /// votes from the latest rounds win, so a validator that floods votes
    /// crowds out only its own.
    fn insert(&mut self, m: VoteMessage) -> bool {
        if m.proposal.height <= self.final_height {
            return false;
        }
        let key = m.vote.key;
        let slot = (m.proposal, m.precommit);
        if self.votes.get(&slot).is_some_and(|v| v.contains_key(&key)) {
            return false;
        }
        let held: Vec<(ProposalRef, bool)> = self
            .votes
            .iter()
            .filter(|(_, v)| v.contains_key(&key))
            .map(|(s, _)| *s)
            .collect();
        if held.len() >= MAX_KEY_VOTES {
            let Some(oldest) = held.into_iter().min_by_key(|(p, _)| (p.height, p.round)) else {
                return false;
            };
            if (m.proposal.height, m.proposal.round) <= (oldest.0.height, oldest.0.round) {
                return false;
            }
            let emptied = self.votes.get_mut(&oldest).is_some_and(|v| {
                v.remove(&key);
                v.is_empty()
            });
            if emptied {
                self.votes.remove(&oldest);
            }
        }
        self.votes.entry(slot).or_default().insert(key, m.vote);
        true
    }
    /// Own votes each validator has not received within VOTE_RESEND. A
    /// validator with a send in flight, or one in its retry delay, waits.
    fn jobs(&mut self, targets: &[Id], now: Instant) -> Vec<VoteJob> {
        let live: BTreeSet<u64> = self.own.iter().map(|(s, _)| *s).collect();
        self.peers.retain(|key, _| targets.contains(key));
        let mut jobs = Vec::new();
        for key in targets {
            let outbox = self.peers.entry(*key).or_default();
            outbox.sent.retain(|s, _| live.contains(s));
            if outbox.busy || outbox.retry.is_some_and(|(at, _)| now < at) {
                continue;
            }
            let mut job = VoteJob {
                key: *key,
                sequences: Vec::new(),
                votes: Vec::new(),
            };
            for (sequence, m) in &self.own {
                if outbox
                    .sent
                    .get(sequence)
                    .is_none_or(|t| now.duration_since(*t) >= VOTE_RESEND)
                {
                    job.sequences.push(*sequence);
                    job.votes.push(m.clone());
                }
            }
            if job.votes.is_empty() {
                continue;
            }
            for sequence in &job.sequences {
                outbox.sent.insert(*sequence, now);
            }
            outbox.busy = true;
            jobs.push(job);
        }
        jobs
    }
}
/// Votes that validators send each other directly. Every validator builds
/// the certificates itself, so no leader uploads them to the whole committee.
#[derive(Default)]
struct VoteBook {
    state: Mutex<VoteState>,
    wake: Condvar,
    /// One thread at a time acts on held votes, so two workers that reach a
    /// quorum together do not both precommit and finalize.
    turn: Mutex<()>,
}
impl VoteBook {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, VoteState>> {
        self.state
            .lock()
            .map_err(|_| anyhow!("vote state poisoned"))
    }
    fn has(&self, proposal: ProposalRef, precommit: bool, key: Id) -> Result<bool> {
        Ok(self
            .lock()?
            .votes
            .get(&(proposal, precommit))
            .is_some_and(|votes| votes.contains_key(&key)))
    }
    /// Keep a committee member's vote once its signature checks. Votes for
    /// the next height count, and those for the one after wait, since the
    /// sender may have finalized a block a moment before this node.
    fn add(&self, current: &ValidatorSet, next: u64, m: VoteMessage) -> Result<bool> {
        if !(next..=next.saturating_add(1)).contains(&m.proposal.height)
            || self.has(m.proposal, m.precommit, m.vote.key)?
        {
            return Ok(false);
        }
        let message = vote_message(m.proposal.digest, m.proposal.round, m.phase());
        if current.verify_validator(&m.vote, message).is_err() {
            return Ok(false);
        }
        Ok(self.lock()?.insert(m))
    }
    /// Keep this node's own vote and send it to every other validator.
    fn own(&self, m: VoteMessage) -> Result<()> {
        let mut state = self.lock()?;
        if !state.insert(m.clone()) {
            return Ok(());
        }
        state.sequence += 1;
        let sequence = state.sequence;
        state.own.push_back((sequence, m));
        while state.own.len() > MAX_KEY_VOTES {
            state.own.pop_front();
        }
        drop(state);
        self.wake.notify_all();
        Ok(())
    }
    /// The votes of more than two thirds of the committee's power for this
    /// phase, once held. The ledger checks the certificate again.
    fn certificate(
        &self,
        current: &ValidatorSet,
        proposal: ProposalRef,
        precommit: bool,
    ) -> Result<Option<Vec<Approval>>> {
        let state = self.lock()?;
        let Some(stored) = state.votes.get(&(proposal, precommit)) else {
            return Ok(None);
        };
        let total: u128 = current.members.iter().map(|v| u128::from(v.power)).sum();
        let mut signed = 0u128;
        let mut votes = Vec::new();
        for (key, vote) in stored {
            if let Some(member) = current.members.iter().find(|v| v.key == *key) {
                signed += u128::from(member.power);
                votes.push(vote.clone());
            }
        }
        Ok((signed * 3 > total * 2).then_some(votes))
    }
    /// Forget votes for heights that are final.
    fn prune(&self, height: u64) -> Result<()> {
        let mut state = self.lock()?;
        if height > state.final_height {
            state.final_height = height;
            state.votes.retain(|(p, _), _| p.height > height);
            state.own.retain(|(_, m)| m.proposal.height > height);
        }
        Ok(())
    }
    /// Own votes due to each target, waiting up to `wait` for any.
    fn jobs(&self, targets: &[Id], wait: Duration) -> Result<Vec<VoteJob>> {
        let mut state = self.lock()?;
        let jobs = state.jobs(targets, Instant::now());
        if !jobs.is_empty() {
            return Ok(jobs);
        }
        state = self
            .wake
            .wait_timeout(state, wait)
            .map_err(|_| anyhow!("vote state poisoned"))?
            .0;
        Ok(state.jobs(targets, Instant::now()))
    }
    /// Record a send. Votes a validator missed go again after a delay that
    /// doubles up to 30 seconds.
    fn finish(&self, job: &VoteJob, delivered: bool) -> Result<()> {
        let mut state = self.lock()?;
        if let Some(outbox) = state.peers.get_mut(&job.key) {
            outbox.busy = false;
            if delivered {
                outbox.retry = None;
            } else {
                for sequence in &job.sequences {
                    outbox.sent.remove(sequence);
                }
                let delay = outbox.retry.map_or(Duration::from_millis(250), |(_, d)| {
                    (d * 2).min(GOSSIP_BACKOFF)
                });
                outbox.retry = Some((Instant::now() + delay, delay));
            }
        }
        drop(state);
        self.wake.notify_all();
        Ok(())
    }
    /// Log an error once, so a repeated failure does not flood the log.
    fn note(&self, e: &anyhow::Error) {
        let text = format!("votes: {e:#}");
        if let Ok(mut state) = self.lock()
            && state.last_error.as_ref() != Some(&text)
        {
            eprintln!("{text}");
            state.last_error = Some(text);
        }
    }
}
/// What workers, the relay client and the main loop share.
struct Shared {
    cache: ProposalCache,
    gossip: Gossip,
    votes: VoteBook,
}
/// Precommit once more than two thirds of the committee prevoted for a
/// cached proposal, and finalize once more than two thirds precommitted.
/// Every validator does this from the votes it holds, in whatever order
/// they arrive. The ledger's vote and lock rules still guard each step.
fn advance(
    ledger: &mut Ledger,
    key: Option<&SigningKey>,
    cache: &ProposalCache,
    votes: &VoteBook,
    proposal: ProposalRef,
) -> Result<()> {
    let _turn = votes
        .turn
        .lock()
        .map_err(|_| anyhow!("vote turn poisoned"))?;
    let result = advance_held(ledger, key, cache, votes, proposal);
    // A block that became final meanwhile, by sync or another round, leaves nothing to do.
    if result.is_err() && ledger.head()?.height >= proposal.height {
        return Ok(());
    }
    result
}
fn advance_held(
    ledger: &mut Ledger,
    key: Option<&SigningKey>,
    cache: &ProposalCache,
    votes: &VoteBook,
    proposal: ProposalRef,
) -> Result<()> {
    let head = ledger.head()?;
    if proposal.height <= head.height {
        return votes.prune(head.height);
    }
    if proposal.height != head.next_height()? {
        return Ok(());
    }
    let Ok(cached) = cache.find(proposal) else {
        return Ok(());
    };
    let current = ledger.committee()?;
    if let Some(key) = key
        && !votes.has(proposal, true, public(key))?
        && check_clock(ledger, &cached).is_ok()
        && let Some(prevotes) = votes.certificate(&current, proposal, false)?
    {
        let certificate = PrevoteCertificate {
            round: proposal.round,
            votes: prevotes,
        };
        let vote = ledger.precommit_proposal(key, &cached, &certificate)?;
        votes.own(VoteMessage {
            proposal,
            precommit: true,
            vote,
        })?;
    }
    if let Some(certificate) = votes.certificate(&current, proposal, true)? {
        let mut block = cached.block.clone();
        block.final_round = Some(proposal.round);
        block.certificate = certificate;
        ledger.accept(&block)?;
        votes.prune(proposal.height)?;
    }
    Ok(())
}
/// Send this node's votes to every other validator, and again every
/// VOTE_RESEND until their height is final. Each validator gets its own
/// short-lived sender, so an unreachable one delays nobody else's votes.
fn broadcast_votes(ledger: Ledger, shared: Arc<Shared>, me: Id) {
    let client = agent();
    loop {
        if let Ok(head) = ledger.head()
            && let Err(e) = shared.votes.prune(head.height)
        {
            shared.votes.note(&e);
        }
        let Ok(set) = ledger.committee() else {
            thread::sleep(Duration::from_millis(250));
            continue;
        };
        let targets = Routes::new(&set, Some(me)).peers;
        let keys: Vec<Id> = targets.keys().copied().collect();
        let jobs = match shared.votes.jobs(&keys, Duration::from_millis(250)) {
            Ok(jobs) => jobs,
            Err(e) => {
                shared.votes.note(&e);
                thread::sleep(Duration::from_millis(250));
                continue;
            }
        };
        for job in jobs {
            let peer = targets.get(&job.key).cloned();
            let (client, shared) = (client.clone(), shared.clone());
            thread::spawn(move || {
                let delivered = peer.is_some_and(|peer| {
                    encode(&job.votes)
                        .and_then(|body| peer.send::<u64>(&client, "vote", &body))
                        .is_ok()
                });
                if let Err(e) = shared.votes.finish(&job, delivered) {
                    shared.votes.note(&e);
                }
            });
        }
    }
}

fn header_value(r: &Request, name: &'static str) -> Option<String> {
    r.headers()
        .iter()
        .find(|h| h.field.equiv(name))
        .map(|h| h.value.as_str().to_owned())
}
/// The reply encoding the client asked for.
#[derive(Clone, Copy)]
struct Reply {
    canonical: bool,
}
impl Reply {
    fn body(self, value: impl Serialize) -> Result<Vec<u8>> {
        if self.canonical {
            encode(&value)
        } else {
            Ok(serde_json::to_vec(&value)?)
        }
    }
}
/// A request read from a socket or passed through a relay hub.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Incoming {
    post: bool,
    url: String,
    /// The body uses the canonical encoding rather than JSON.
    canonical: bool,
    /// The client accepts a canonical reply.
    accept: bool,
    body: Vec<u8>,
}
/// Canonical body limit of each route, decided before any byte is read.
fn body_limit(url: &str) -> usize {
    match url.split('/').nth(2).unwrap_or("") {
        "submit" => MAX_TX_BYTES,
        "submit-batch" | "gossip" => MAX_BLOCK_BYTES,
        "prevote" | "prevote-ids" | "prevote-fill" | "precommit" | "commit" | "relay" => {
            MAX_ROUND_BYTES
        }
        "vote" => MAX_CERT_BYTES,
        "precommit-ref" | "commit-ref" => MAX_CERT_BYTES,
        "receipts" => 40 * MAX_BLOCK_TXS,
        _ => 0,
    }
}
impl Incoming {
    fn read(r: &mut Request) -> Result<Self> {
        let url = r.url().to_owned();
        let canonical = header_value(r, "content-type").is_some_and(|v| v.contains(CANONICAL));
        let accept = header_value(r, "accept").is_some_and(|v| v.contains(CANONICAL));
        let post = *r.method() == Method::Post;
        let mut body = Vec::new();
        if post {
            let limit = body_limit(&url);
            let limit = if canonical { limit } else { json_limit(limit) };
            r.as_reader()
                .take(limit as u64 + 1)
                .read_to_end(&mut body)?;
            ensure!(body.len() <= limit, "request body exceeds byte limit");
        }
        Ok(Self {
            post,
            url,
            canonical,
            accept,
            body,
        })
    }
    fn parse<T: DeserializeOwned>(&self) -> Result<T> {
        if self.canonical {
            decode(&self.body)
        } else {
            Ok(serde_json::from_slice(&self.body)?)
        }
    }
}
/// What a worker can reach while it answers a request.
struct Serving<'a> {
    key: Option<&'a SigningKey>,
    cache: &'a ProposalCache,
    wake: Option<&'a thread::Thread>,
    hub: Option<&'a Hub>,
    gossip: &'a Gossip,
    votes: &'a VoteBook,
}
fn route(ledger: &mut Ledger, cx: &Serving<'_>, r: &Incoming) -> Result<Vec<u8>> {
    let out = Reply {
        canonical: r.accept,
    };
    let path = r.url.split('/').collect::<Vec<_>>();
    match (r.post, path.as_slice()) {
        (false, ["", "v1", "head"]) => out.body(ledger.head()?),
        (false, ["", "v1", "genesis"]) => out.body(ledger.genesis()),
        (false, ["", "v1", "compact-tip", from]) => {
            out.body(crate::light::CompactTip::read(ledger, from.parse()?)?)
        }
        (false, ["", "v1", "block", h]) => {
            out.body(ledger.block(h.parse()?)?.context("unknown block")?)
        }
        (false, ["", "v1", "header", h]) => {
            let header = ledger
                .certified_headers(h.parse()?, 1)?
                .pop()
                .context("unknown block")?;
            out.body(header)
        }
        (false, ["", "v1", "headers", start, count]) => {
            out.body(ledger.certified_headers(start.parse()?, count.parse()?)?)
        }
        (false, ["", "v1", "handoffs", after, count]) => {
            out.body(ledger.handoffs(after.parse()?, count.parse()?)?)
        }
        (false, ["", "v1", "pages", space, start]) => {
            out.body(ledger.page(space.parse()?, start.parse()?)?)
        }
        (false, ["", "v1", "changes", after]) => out.body(ledger.changes(after.parse()?)?),
        (false, ["", "v1", "tokens"]) => out.body(ledger.tokens()?),
        (false, ["", "v1", "templates"]) => out.body(ledger.templates()?),
        (true, ["", "v1", "receipts"]) => {
            let ids: Vec<Id> = r.parse()?;
            out.body(ledger.receipts(&ids)?)
        }
        (false, ["", "v1", "receipt", hash]) => out.body(ledger.receipt(hash.parse()?)?),
        (false, ["", "v1", kind @ ("state" | "registry"), h, key]) => {
            let registry = *kind == "registry";
            out.body(ledger.path_within(h.parse()?, key.parse()?, registry, PROOF_BYTES)?)
        }
        (false, ["", "v1", "pending"]) => out.body(ledger.pending()?),
        (true, ["", "v1", "submit"]) => {
            let t: SignedTx = r.parse()?;
            let id = ledger.enqueue(&t)?;
            cx.gossip.notify();
            if let Some(leader) = cx.wake {
                leader.unpark();
            }
            out.body(id)
        }
        (true, ["", "v1", "submit-batch"]) => {
            let txs: Vec<SignedTx> = r.parse()?;
            let ids = ledger.enqueue_batch(&txs)?;
            cx.gossip.notify();
            if !ids.is_empty()
                && let Some(leader) = cx.wake
            {
                leader.unpark();
            }
            out.body(ids)
        }
        // Transactions another node received from clients. They are not forwarded again.
        (true, ["", "v1", "gossip"]) => {
            let batch: RelayBatch = r.parse()?;
            cx.gossip.received(&batch.txs)?;
            // The origin offers what a full pool refused again later.
            let refused: Vec<u32> = ledger
                .import_pending(&batch.txs)?
                .into_iter()
                .map(|i| i as u32)
                .collect();
            if batch.relay {
                cx.gossip.relay(batch.origin, batch.txs)?;
            }
            out.body(refused)
        }
        (true, ["", "v1", "prevote-ids"]) => {
            let k = cx.key.context("node has no validator key")?;
            prevote_compact(ledger, cx, k, r.parse()?, Vec::new(), out)
        }
        (true, ["", "v1", "prevote-fill"]) => {
            let k = cx.key.context("node has no validator key")?;
            let filled: FilledProposal = r.parse()?;
            prevote_compact(ledger, cx, k, filled.compact, filled.fill, out)
        }
        (false, ["", "v1", "lock"]) => out.body(ledger.locked()?),
        (true, ["", "v1", "prevote"]) => {
            let k = cx.key.context("node has no validator key")?;
            let proposal: RoundProposal = r.parse()?;
            check_clock(ledger, &proposal)?;
            let vote = ledger.prevote(k, &proposal)?;
            share_prevote(ledger, cx, k, proposal, &vote)?;
            out.body(vote)
        }
        // Votes other validators sent directly. Errors here are this node's
        // own, so the sender is not told to back off.
        (true, ["", "v1", "vote"]) => {
            let batch: Vec<VoteMessage> = r.parse()?;
            ensure!(
                batch.len() <= MAX_VOTE_BATCH,
                "too many votes in one message"
            );
            let next = ledger.head()?.next_height()?;
            let current = ledger.committee()?;
            let mut fresh = BTreeSet::new();
            for m in batch {
                let proposal = m.proposal;
                if cx.votes.add(&current, next, m)? {
                    fresh.insert(proposal);
                }
            }
            for proposal in fresh {
                if let Err(e) = advance(ledger, cx.key, cx.cache, cx.votes, proposal) {
                    cx.votes.note(&e);
                }
            }
            out.body(1u64)
        }
        (true, ["", "v1", "precommit-ref"]) => {
            let k = cx.key.context("node has no validator key")?;
            let m: CertificateMessage = r.parse()?;
            let proposal = cx.cache.find(m.proposal)?;
            check_clock(ledger, &proposal)?;
            let prevotes = PrevoteCertificate {
                round: m.proposal.round,
                votes: m.votes,
            };
            out.body(ledger.precommit_proposal(k, &proposal, &prevotes)?)
        }
        (true, ["", "v1", "precommit"]) => {
            let k = cx.key.context("node has no validator key")?;
            let vote: PrecommitRequest = r.parse()?;
            check_clock(ledger, &vote.proposal)?;
            let approval = ledger.precommit(k, &vote)?;
            cx.cache.remember(vote.proposal)?;
            out.body(approval)
        }
        (true, ["", "v1", "commit-ref"]) => {
            let m: CertificateMessage = r.parse()?;
            let proposal = cx.cache.find(m.proposal)?;
            let mut b = proposal.block.clone();
            b.final_round = Some(m.proposal.round);
            b.certificate = m.votes;
            ledger.accept(&b)?;
            out.body(b.header.id()?)
        }
        (true, ["", "v1", "commit"]) => {
            let b: Block = r.parse()?;
            ledger.accept(&b)?;
            out.body(b.header.id()?)
        }
        (true, ["", "v1", "relay", action]) => {
            let hub = cx.hub.context("this node is not a relay hub")?;
            match *action {
                "login" => out.body(hub.login(ledger, r.parse()?)?),
                "poll" => out.body(hub.poll(r.parse()?)?),
                "reply" => out.body(hub.reply(r.parse()?)?),
                _ => bail!("unknown relay action"),
            }
        }
        _ => bail!("unknown RPC route"),
    }
}

/// Prevote on a compact proposal, or name the transactions this validator lacks.
fn prevote_compact(
    ledger: &mut Ledger,
    cx: &Serving<'_>,
    key: &SigningKey,
    compact: CompactProposal,
    fill: Vec<(u32, SignedTx)>,
    out: Reply,
) -> Result<Vec<u8>> {
    let proposal = match rebuild(ledger, compact, fill)? {
        Ok(proposal) => proposal,
        Err(missing) => return out.body(CompactReply::Missing(missing)),
    };
    check_clock(ledger, &proposal)?;
    let vote = ledger.prevote(key, &proposal)?;
    share_prevote(ledger, cx, key, proposal, &vote)?;
    out.body(CompactReply::Prevote(vote))
}
/// Cache a proposal this node prevoted for, send the prevote to every other
/// validator, and use votes that arrived before the proposal.
fn share_prevote(
    ledger: &mut Ledger,
    cx: &Serving<'_>,
    key: &SigningKey,
    proposal: RoundProposal,
    vote: &Approval,
) -> Result<()> {
    let reference = ProposalRef::new(&proposal)?;
    cx.cache.remember(proposal)?;
    cx.votes.own(VoteMessage {
        proposal: reference,
        precommit: false,
        vote: vote.clone(),
    })?;
    if let Err(e) = advance(ledger, Some(key), cx.cache, cx.votes, reference) {
        cx.votes.note(&e);
    }
    Ok(())
}

/// A signed request to receive another validator's traffic at a hub.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayLogin {
    validator: Id,
    time: u64,
    signature: Signature,
}
fn login_message(chain: Id, validator: Id, time: u64) -> Id {
    hash(
        "Shera v4 relay login",
        &[&chain.0, &validator.0, &time.to_le_bytes()],
    )
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    id: u64,
    request: Incoming,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayReply {
    token: Id,
    id: u64,
    ok: bool,
    canonical: bool,
    body: Vec<u8>,
}
struct Session {
    token: Id,
    queue: VecDeque<Envelope>,
    waiting: HashMap<u64, mpsc::SyncSender<RelayReply>>,
}
#[derive(Default)]
struct HubState {
    next: u64,
    sessions: HashMap<Id, Session>,
    tokens: HashMap<Id, Id>,
}
/// Mailboxes for validators that can only make outbound connections.
#[derive(Default)]
struct Hub {
    state: Mutex<HubState>,
    ready: Condvar,
}
impl Hub {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, HubState>> {
        self.state
            .lock()
            .map_err(|_| anyhow!("relay state poisoned"))
    }
    fn login(&self, ledger: &Ledger, login: RelayLogin) -> Result<Id> {
        ensure!(
            now()?.abs_diff(login.time) <= 60_000,
            "relay login is stale or ahead of the hub clock"
        );
        // Members of the committee and bonded candidates may connect.
        let key: PublicKey = match ledger
            .committee()?
            .members
            .into_iter()
            .find(|v| v.key == login.validator)
        {
            Some(v) => v.public_key,
            None => {
                ledger
                    .bond(login.validator)?
                    .filter(|b| b.amount.0 > 0)
                    .context("relay login from an unknown validator")?
                    .validator_key
            }
        };
        key.verify(
            login_message(ledger.id(), login.validator, login.time),
            &login.signature,
        )?;
        let mut raw = [0u8; 32];
        OsRng
            .try_fill_bytes(&mut raw)
            .map_err(|e| anyhow!("OS entropy unavailable: {e}"))?;
        let token = Id(raw);
        let mut state = self.lock()?;
        if let Some(old) = state.sessions.remove(&login.validator) {
            state.tokens.remove(&old.token);
        }
        ensure!(
            state.sessions.len() < MAX_RELAY_SESSIONS,
            "relay hub is full"
        );
        state.tokens.insert(token, login.validator);
        state.sessions.insert(
            login.validator,
            Session {
                token,
                queue: VecDeque::new(),
                waiting: HashMap::new(),
            },
        );
        drop(state);
        self.ready.notify_all();
        Ok(token)
    }
    fn connected(&self, validator: Id) -> bool {
        self.lock()
            .is_ok_and(|state| state.sessions.contains_key(&validator))
    }
    /// Pass a request to a connected validator and wait for its answer.
    fn forward(&self, validator: Id, request: Incoming) -> Result<RelayReply> {
        let (sender, receiver) = mpsc::sync_channel(1);
        let id = {
            let mut state = self.lock()?;
            let id = state.next;
            state.next += 1;
            let session = state
                .sessions
                .get_mut(&validator)
                .context("validator is not connected to this relay")?;
            session.queue.push_back(Envelope { id, request });
            session.waiting.insert(id, sender);
            id
        };
        self.ready.notify_all();
        let answer = receiver.recv_timeout(RELAY_ANSWER);
        if answer.is_err()
            && let Ok(mut state) = self.lock()
            && let Some(session) = state.sessions.get_mut(&validator)
        {
            session.waiting.remove(&id);
        }
        answer.map_err(|_| anyhow!("relayed validator did not answer"))
    }
    /// Hold a validator's poll until requests arrive or the poll expires.
    fn poll(&self, token: Id) -> Result<Vec<Envelope>> {
        let deadline = Instant::now() + RELAY_POLL;
        let mut state = self.lock()?;
        loop {
            let validator = *state.tokens.get(&token).context("unknown relay session")?;
            let session = state
                .sessions
                .get_mut(&validator)
                .context("relay session ended")?;
            if !session.queue.is_empty() {
                // One envelope per poll keeps each reply within the block-sized limit.
                return Ok(session.queue.pop_front().into_iter().collect());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(Vec::new());
            }
            state = self
                .ready
                .wait_timeout(state, left)
                .map_err(|_| anyhow!("relay state poisoned"))?
                .0;
        }
    }
    fn reply(&self, reply: RelayReply) -> Result<()> {
        let mut state = self.lock()?;
        let validator = *state
            .tokens
            .get(&reply.token)
            .context("unknown relay session")?;
        if let Some(session) = state.sessions.get_mut(&validator)
            && let Some(sender) = session.waiting.remove(&reply.id)
        {
            let _ = sender.try_send(reply);
        }
        Ok(())
    }
}

fn respond(request: Request, status: u16, canonical: bool, data: Vec<u8>) {
    let kind = if canonical {
        CANONICAL
    } else {
        "application/json"
    };
    let header = tiny_http::Header::from_bytes("content-type", kind).expect("static header");
    let _ = request.respond(
        Response::from_data(data)
            .with_status_code(status)
            .with_header(header),
    );
}
fn error_body(e: &anyhow::Error) -> Vec<u8> {
    serde_json::json!({"error":format!("{e:#}")})
        .to_string()
        .into_bytes()
}
fn worker(
    server: Arc<Server>,
    mut ledger: Ledger,
    key: Option<Arc<SigningKey>>,
    shared: Arc<Shared>,
    wake: Option<thread::Thread>,
    hub: Option<Arc<Hub>>,
) {
    let me = key.as_deref().map(public);
    for mut request in server.incoming_requests() {
        let incoming = match Incoming::read(&mut request) {
            Ok(incoming) => incoming,
            Err(e) => {
                respond(request, 400, false, error_body(&e));
                continue;
            }
        };
        // A request for another committee member goes to its relay session.
        let target = header_value(&request, VALIDATOR_HEADER).and_then(|v| v.parse::<Id>().ok());
        if let Some(target) = target.filter(|t| Some(*t) != me) {
            let relayed = hub
                .as_deref()
                .filter(|h| h.connected(target))
                .context("that validator is not served here")
                .and_then(|h| h.forward(target, incoming));
            match relayed {
                Ok(reply) => respond(
                    request,
                    if reply.ok { 200 } else { 400 },
                    reply.canonical,
                    reply.body,
                ),
                Err(e) => respond(request, 503, false, error_body(&e)),
            }
            continue;
        }
        let cx = Serving {
            key: key.as_deref(),
            cache: &shared.cache,
            wake: wake.as_ref(),
            hub: hub.as_deref(),
            gossip: &shared.gossip,
            votes: &shared.votes,
        };
        match route(&mut ledger, &cx, &incoming) {
            Ok(value) => respond(request, 200, incoming.accept, value),
            Err(e) => respond(request, 400, false, error_body(&e)),
        }
    }
}
/// Keep a long poll open to a hub and answer the requests it passes on.
fn relay_client(hub: String, mut ledger: Ledger, key: Arc<SigningKey>, shared: Arc<Shared>) {
    let client = agent_within(RELAY_POLL + Duration::from_secs(10));
    let me = public(&key);
    loop {
        let login = now().map(|time| RelayLogin {
            validator: me,
            time,
            signature: key.sign(login_message(ledger.id(), me, time)),
        });
        let token: Result<Id> = login.and_then(|l| send(&client, &hub, "relay/login", &l));
        let token = match token {
            Ok(token) => token,
            Err(e) => {
                eprintln!("relay login at {hub}: {e:#}");
                thread::sleep(Duration::from_secs(2));
                continue;
            }
        };
        while let Ok(envelopes) = send::<Vec<Envelope>>(&client, &hub, "relay/poll", &token) {
            for envelope in envelopes {
                let cx = Serving {
                    key: Some(&key),
                    cache: &shared.cache,
                    wake: None,
                    hub: None,
                    gossip: &shared.gossip,
                    votes: &shared.votes,
                };
                let reply = match route(&mut ledger, &cx, &envelope.request) {
                    Ok(body) => RelayReply {
                        token,
                        id: envelope.id,
                        ok: true,
                        canonical: envelope.request.accept,
                        body,
                    },
                    Err(e) => RelayReply {
                        token,
                        id: envelope.id,
                        ok: false,
                        canonical: false,
                        body: error_body(&e),
                    },
                };
                let _ = send::<()>(&client, &hub, "relay/reply", &reply);
            }
        }
    }
}

/// How a node takes part in relaying.
#[derive(Clone, Debug, Default)]
pub struct Relay {
    /// Serve mailboxes for validators that can only connect outward.
    pub hub: bool,
    /// Receive this validator's traffic through the hub at this address.
    pub upstream: Option<String>,
}
pub fn serve(
    db: &Path,
    bind: SocketAddr,
    peers: Vec<String>,
    key: Option<SigningKey>,
    idle_millis: u64,
    relay: Relay,
    fanout: usize,
) -> Result<()> {
    ensure!(peers.len() <= MAX_PEERS, "too many peers");
    for peer in &peers {
        url(peer, "head")?;
    }
    if let Some(upstream) = &relay.upstream {
        url(upstream, "relay/poll")?;
        ensure!(key.is_some(), "only a validator receives relayed traffic");
    }
    let mut ledger = Ledger::open(db)?;
    // Peers wait five seconds for a reply, and reading a large state can take longer.
    ledger.load_index()?;
    // Each relayed request and each held poll occupies a worker.
    let threads = if relay.hub { 24 } else { 4 };
    let workers = (0..threads)
        .map(|_| ledger.open_worker(db))
        .collect::<Result<Vec<_>>>()?;
    let server = Arc::new(Server::http(bind).map_err(|e| anyhow!("binding {bind}: {e}"))?);
    println!(
        "Shera {} listening at http://{}",
        ledger.genesis().chain_id,
        server.server_addr()
    );
    let key = key.map(Arc::new);
    let hub = relay.hub.then(Arc::<Hub>::default);
    let shared = Arc::new(Shared {
        cache: ProposalCache::default(),
        gossip: Gossip::new(fanout),
        votes: VoteBook::default(),
    });
    let isolated = key.is_some()
        && peers.is_empty()
        && ledger.genesis().staking.is_none()
        && ledger.genesis().validators.len() == 1;
    for worker_db in workers {
        let wake = isolated.then(thread::current);
        let (server, key, shared, hub) = (server.clone(), key.clone(), shared.clone(), hub.clone());
        thread::spawn(move || worker(server, worker_db, key, shared, wake, hub));
    }
    if let (Some(upstream), Some(key)) = (relay.upstream, key.clone()) {
        let (relay_db, shared) = (ledger.open_worker(db)?, shared.clone());
        thread::spawn(move || relay_client(upstream, relay_db, key, shared));
    }
    if !isolated {
        let (gossip_db, state) = (ledger.open_worker(db)?, shared.clone());
        let me = key.as_deref().map(public);
        thread::spawn(move || gossip(gossip_db, state, me));
        if let Some(me) = me {
            let (votes_db, state) = (ledger.open_worker(db)?, shared.clone());
            thread::spawn(move || broadcast_votes(votes_db, state, me));
        }
    }
    let client = agent();
    let mut last_error = None;
    loop {
        if let Err(e) = tick(
            &mut ledger,
            &client,
            &peers,
            key.as_deref(),
            idle_millis,
            &shared,
        ) {
            let current = format!("{e:#}");
            if last_error.as_ref() != Some(&current) {
                eprintln!("{current}");
                last_error = Some(current);
            }
        } else {
            last_error = None;
        }
        let poll = Duration::from_millis((ledger.genesis().block_millis / 4).clamp(25, 250));
        if isolated {
            thread::park_timeout(poll);
        } else {
            thread::sleep(poll);
        }
    }
}
fn tick(
    ledger: &mut Ledger,
    client: &Agent,
    configured: &[String],
    key: Option<&SigningKey>,
    idle_millis: u64,
    shared: &Shared,
) -> Result<()> {
    let me = key.map(public);
    let initial_peers = active_peers(configured, &ledger.committee()?, me);
    let mut offers = ask_peers(&initial_peers, |peer| {
        Ok((
            peer.clone(),
            peer.fetch::<Header>(client, "head", HEAD_BYTES)?,
        ))
    });
    offers.sort_by_key(|(_, h)| std::cmp::Reverse(h.height));
    for (peer, head) in &offers {
        if head.height > ledger.head()?.height {
            let _ = synchronize_to(ledger, client, peer, head.clone());
        }
    }
    let Some(key) = key else { return Ok(()) };
    let head = ledger.head()?;
    let current = ledger.committee()?;
    let all_peers = active_peers(configured, &current, me);
    let peers = &all_peers;
    let time = now()?;
    let Some(round) = active_round(&head, ledger.genesis(), time) else {
        return Ok(());
    };
    if current.leader(head.next_height()?, round) != public(key) {
        return Ok(());
    }
    // A lock response can be an entire block. Bound simultaneous large
    // responses independently of committee size. Only a peer on our
    // parent can have a usable lock for this round. Pending transactions
    // arrive by gossip, so the proposer does not collect them.
    let ready: Vec<Peer> = offers
        .into_iter()
        .filter_map(|(peer, tip)| (tip == head && peers.contains(&peer)).then_some(peer))
        .collect();
    if current.members.len() == 1 && ledger.genesis().staking.is_none() {
        if !ledger.has_pending()? {
            return Ok(());
        }
        if peers.is_empty() && ledger.seal_pending(key, &head, round, time)? {
            return Ok(());
        }
    }
    // A later proposer carries the highest justified lock it can obtain from the quorum.
    let mut carry = None;
    let mut consider = |locked: LockedBlock| {
        if locked.prevotes.round < round
            && carry
                .as_ref()
                .is_none_or(|best: &LockedBlock| best.prevotes.round < locked.prevotes.round)
            && locked.verify(&head, ledger.genesis(), &current).is_ok()
        {
            carry = Some(locked);
        }
    };
    if let Some(local) = ledger.locked()? {
        consider(local);
    }
    if round > 0 {
        for pair in ready.chunks(2) {
            for locked in ask_peers(pair, |peer| {
                peer.fetch::<Option<LockedBlock>>(client, "lock", MAX_ROUND_BYTES)
            })
            .into_iter()
            .flatten()
            {
                consider(locked);
            }
        }
    }
    // An idle chain finalizes only an occasional heartbeat, so headers and
    // certificates stop accumulating while staking epochs still advance.
    let heartbeat = head
        .time
        .saturating_add(idle_millis.max(ledger.genesis().block_millis));
    if carry.is_none() && !ledger.has_pending()? && time < heartbeat {
        return Ok(());
    }
    if ledger.head()? != head || active_round(&head, ledger.genesis(), now()?) != Some(round) {
        return Ok(());
    }
    // Send queued client transactions into their trees before naming them.
    shared
        .gossip
        .flush(ledger, client, &Routes::new(&current, Some(public(key))))?;
    let proposal = ledger.propose(key, round, time, carry)?;
    let reference = ProposalRef::new(&proposal)?;
    let compact_proposal = CompactProposal::new(&proposal)?;
    let compact = if peers.is_empty() {
        Vec::new()
    } else {
        encode(&compact_proposal)?
    };
    let full = OnceLock::new();
    let whole = |peer: &Peer| -> Result<Approval> {
        let bytes = full.get_or_init(|| encode(&proposal).expect("encoding a bounded proposal"));
        peer.send(client, "prevote", bytes)
    };
    let mine = ledger.prevote(key, &proposal)?;
    shared.cache.remember(proposal.clone())?;
    shared.votes.own(VoteMessage {
        proposal: reference,
        precommit: false,
        vote: mine,
    })?;
    // Each validator answers with its prevote and also sends it to every other validator.
    let replies = ask_peers(peers, |peer| {
        let positions = match peer.send::<CompactReply>(client, "prevote-ids", &compact)? {
            CompactReply::Prevote(vote) => return Ok(vote),
            CompactReply::Missing(positions) => positions,
        };
        // Send only what this validator lacks, or everything when it lacks most.
        let txs = &proposal.block.transactions;
        if positions.len() * 2 > txs.len() {
            return whole(peer);
        }
        let fill = positions
            .iter()
            .filter_map(|&p| txs.get(p as usize).map(|tx| (p, tx)))
            .collect();
        let filled = encode(&FillRef {
            compact: &compact_proposal,
            fill,
        })?;
        match peer.send::<CompactReply>(client, "prevote-fill", &filled)? {
            CompactReply::Prevote(vote) => Ok(vote),
            CompactReply::Missing(_) => whole(peer),
        }
    });
    for vote in replies {
        let m = VoteMessage {
            proposal: reference,
            precommit: false,
            vote,
        };
        shared.votes.add(&current, reference.height, m)?;
    }
    advance(ledger, Some(key), &shared.cache, &shared.votes, reference)?;
    // Precommits reach the workers, which finalize the block. Wait for that
    // within the round, so the next tick does not propose again.
    while ledger.head()?.height < reference.height
        && active_round(&head, ledger.genesis(), now()?) == Some(round)
    {
        thread::sleep(Duration::from_millis(20));
    }
    // Nodes that receive no votes get the block: configured peers outside
    // the committee, and members joining at a handover.
    let mut outside: BTreeSet<Peer> = peers
        .iter()
        .filter(|peer| peer.validator.is_none())
        .cloned()
        .collect();
    if let Some(next) = &proposal.block.next_committee {
        outside.extend(
            active_peers(&[], next, me)
                .into_iter()
                .filter(|peer| !peers.contains(peer)),
        );
    }
    if !outside.is_empty()
        && let Some(block) = ledger.block(reference.height)?
    {
        let bytes = encode(&block)?;
        let outside: Vec<Peer> = outside.into_iter().collect();
        ask_peers(&outside, |peer| peer.send::<Id>(client, "commit", &bytes));
    }
    Ok(())
}
/// Committee members by announced address, then configured peers that are
/// not already a member's address.
fn active_peers(configured: &[String], set: &ValidatorSet, me: Option<Id>) -> Vec<Peer> {
    let mut peers = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    for v in &set.members {
        if let Some(address) = v.peer {
            addresses.insert(address.to_string());
            if Some(v.key) != me {
                peers.insert(Peer {
                    address: address.to_string(),
                    validator: Some(v.key),
                });
            }
        }
    }
    for address in configured {
        if !addresses.contains(address) {
            peers.insert(Peer::plain(address));
        }
    }
    peers.into_iter().collect()
}
fn ask_peers<T: Send>(peers: &[Peer], ask: impl Fn(&Peer) -> Result<T> + Sync) -> Vec<T> {
    thread::scope(|scope| {
        let requests: Vec<_> = peers.iter().map(|peer| scope.spawn(|| ask(peer))).collect();
        requests
            .into_iter()
            .filter_map(|job| job.join().ok()?.ok())
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounds_double_from_a_short_base_and_then_stay_level() {
        let zero = format!("0x{}", "00".repeat(32));
        let mut g: Genesis = serde_json::from_value(serde_json::json!({
            "protocol": crate::chain::VERSION, "chain_id": "rounds", "timestamp": 0, "block_millis": 250,
            "validators": [], "allocations": {}, "maintenance": zero,
            "faucet": null, "faucet_limit": "0"
        }))
        .unwrap();
        let parent: Header = serde_json::from_value(serde_json::json!({
            "protocol": crate::chain::VERSION, "genesis": zero, "height": 1, "round": 0, "parent": zero,
            "time": 1_000, "producer": zero, "validators": zero, "next_validators": zero,
            "state_root": zero, "registry_root": zero, "tx_root": zero, "receipt_root": zero,
            "tx_count": 0, "gas_used": 0, "base_fee": "1"
        }))
        .unwrap();
        let start = 1_250;
        assert_eq!(active_round(&parent, &g, start - 1), None);
        assert_eq!(active_round(&parent, &g, start), Some(0));
        assert_eq!(active_round(&parent, &g, start + 1_999), Some(0));
        assert_eq!(active_round(&parent, &g, start + 2_000), Some(1));
        assert_eq!(active_round(&parent, &g, start + 6_000), Some(2));
        assert_eq!(active_round(&parent, &g, start + 61_999), Some(4));
        assert_eq!(active_round(&parent, &g, start + 62_000), Some(5));
        assert_eq!(active_round(&parent, &g, start + 62_000 + 32_000), Some(6));
        g.block_millis = 2_000;
        assert_eq!(round_base(&g), 12_000);
    }

    #[test]
    fn votes_need_their_signature_and_each_validator_holds_a_few() {
        use crate::{auth::Scheme, chain::Validator};
        let keys: Vec<SigningKey> = (1..=4u8)
            .map(|n| SigningKey::from_seed_with(Scheme::FnDsa512, &[n; 32]))
            .collect();
        let set = ValidatorSet {
            members: keys
                .iter()
                .map(|k| Validator::new(k.verifying_key().clone(), 1))
                .collect(),
        };
        let at = |round: u32, digest: u8| ProposalRef {
            height: 5,
            round,
            digest: Id([digest; 32]),
        };
        let vote = |key: &SigningKey, proposal: ProposalRef, precommit: bool| {
            let phase = if precommit {
                Phase::Precommit
            } else {
                Phase::Prevote
            };
            let message = vote_message(proposal.digest, proposal.round, phase);
            VoteMessage {
                proposal,
                precommit,
                vote: Approval::new(key, message),
            }
        };
        let book = VoteBook::default();
        let proposal = at(0, 7);
        // A vote signed for another block cannot take its signer's place.
        let mut forged = vote(&keys[0], at(0, 8), false);
        forged.proposal = proposal;
        assert!(!book.add(&set, 5, forged).unwrap());
        assert!(book.add(&set, 5, vote(&keys[0], proposal, false)).unwrap());
        assert!(!book.add(&set, 5, vote(&keys[0], proposal, false)).unwrap());
        // Outsiders and heights that are final or too far ahead are ignored.
        let outsider = SigningKey::from_seed_with(Scheme::FnDsa512, &[9; 32]);
        assert!(!book.add(&set, 5, vote(&outsider, proposal, false)).unwrap());
        assert!(!book.add(&set, 3, vote(&keys[1], proposal, false)).unwrap());
        assert!(!book.add(&set, 6, vote(&keys[1], proposal, false)).unwrap());
        // A vote one height ahead waits for this node to catch up.
        assert!(book.add(&set, 4, vote(&keys[1], proposal, false)).unwrap());
        assert!(book.certificate(&set, proposal, false).unwrap().is_none());
        assert!(book.add(&set, 5, vote(&keys[2], proposal, false)).unwrap());
        let certificate = book.certificate(&set, proposal, false).unwrap().unwrap();
        assert_eq!(certificate.len(), 3);
        let sorted = certificate.windows(2).all(|w| w[0].key < w[1].key);
        assert!(sorted, "certificates list votes by key");
        assert!(book.certificate(&set, proposal, true).unwrap().is_none());
        // One validator's later rounds push out its own oldest votes only.
        let flooder = &keys[3];
        for round in 1..=MAX_KEY_VOTES as u32 {
            assert!(
                book.add(&set, 5, vote(flooder, at(round, 1), false))
                    .unwrap()
            );
        }
        assert!(!book.add(&set, 5, vote(flooder, proposal, false)).unwrap());
        let late = at(MAX_KEY_VOTES as u32 + 1, 1);
        assert!(book.add(&set, 5, vote(flooder, late, false)).unwrap());
        assert!(
            !book
                .has(at(1, 1), false, flooder.verifying_key().id())
                .unwrap()
        );
        assert!(book.has(late, false, flooder.verifying_key().id()).unwrap());
        assert_eq!(
            book.certificate(&set, proposal, false)
                .unwrap()
                .unwrap()
                .len(),
            3
        );
        // Finalizing the height forgets its votes and refuses new ones.
        book.prune(5).unwrap();
        assert!(book.certificate(&set, proposal, false).unwrap().is_none());
        assert!(!book.add(&set, 5, vote(&keys[3], proposal, false)).unwrap());
    }

    #[test]
    fn relay_trees_reach_every_member_once_and_bound_each_sender() {
        let members: Vec<Id> = (1..=16u8).map(|n| Id([n; 32])).collect();
        for b in 0..20u8 {
            let batch = Id([b; 32]);
            // A validator's own batch, and one from a node outside the committee.
            for origin in [members[3], Id::default()] {
                let mut reached = BTreeSet::new();
                let mut frontier = vec![origin];
                let mut levels = 0;
                while !frontier.is_empty() {
                    let mut next = Vec::new();
                    for node in frontier {
                        let children = relay_children(batch, origin, &members, node, 4);
                        assert!(children.len() <= 4);
                        for child in children {
                            assert!(reached.insert(child), "a member got a batch twice");
                            next.push(child);
                        }
                    }
                    frontier = next;
                    levels += 1;
                }
                let others: BTreeSet<Id> =
                    members.iter().copied().filter(|m| *m != origin).collect();
                assert_eq!(reached, others);
                // Two hops reach 4 + 16 members.
                assert_eq!(levels, 3);
            }
        }
        // Different batches take different trees.
        let first = relay_children(Id([1; 32]), members[0], &members, members[0], 4);
        assert!((2..40u8).any(|b| relay_children(
            Id([b; 32]),
            members[0],
            &members,
            members[0],
            4
        ) != first));
        // A committee of five is one hop from the origin.
        let small = &members[..5];
        assert_eq!(
            relay_children(Id([9; 32]), small[0], small, small[0], 4).len(),
            4
        );
    }

    #[test]
    fn hub_passes_requests_to_a_connected_validator_and_back() {
        let hub = Arc::new(Hub::default());
        let validator = Id([5; 32]);
        let token = Id([6; 32]);
        {
            let mut state = hub.lock().unwrap();
            state.tokens.insert(token, validator);
            state.sessions.insert(
                validator,
                Session {
                    token,
                    queue: VecDeque::new(),
                    waiting: HashMap::new(),
                },
            );
        }
        let request = Incoming {
            post: false,
            url: "/v1/head".into(),
            canonical: false,
            accept: true,
            body: Vec::new(),
        };
        let poller = {
            let hub = hub.clone();
            thread::spawn(move || {
                let envelopes = hub.poll(token).unwrap();
                assert_eq!(envelopes.len(), 1);
                hub.reply(RelayReply {
                    token,
                    id: envelopes[0].id,
                    ok: true,
                    canonical: true,
                    body: vec![1, 2, 3],
                })
                .unwrap();
            })
        };
        let reply = hub.forward(validator, request.clone()).unwrap();
        poller.join().unwrap();
        assert!(reply.ok && reply.canonical);
        assert_eq!(reply.body, vec![1, 2, 3]);
        assert!(hub.forward(Id([7; 32]), request).is_err());
        assert!(hub.poll(Id([8; 32])).is_err());
    }

    #[test]
    fn a_node_joins_a_moving_chain_over_a_bad_connection() {
        use crate::{
            chain::{Action, Kind, Receipt, VERSION, Validator},
            ledger::BatchOptions,
            merkle::Space,
            staking::{StakeRules, possession_message},
            types::{Amount, NATIVE, SUPPLY, UNIT, address},
        };
        use std::sync::atomic::{AtomicBool, Ordering};
        const CELLS: u64 = 640;
        // Writes its second argument to 32 cells, starting at the first.
        let fill = format!(
            "LOAD r0 arg0\n{}HALT\n",
            "SSTORE r0 arg1\nADD r0 r0 1\n".repeat(32)
        );
        let deploy = |name: &str, source: String| Action::Deploy {
            name: name.into(),
            version: 1,
            kind: Kind::Contract,
            source,
        };
        let write = |contract: Id, cell: u64, value: u64| Action::Invoke {
            contract,
            args: vec![Amount(cell.into()), Amount(value.into())],
            accounts: Vec::new(),
            deposits: Vec::new(),
        };
        let key = SigningKey::from_seed(&[1; 32]);
        let seal = |ledger: &mut Ledger, actions: Vec<Action>| {
            let actions = actions.into_iter().map(|a| (0, a, 2_000_000)).collect();
            let options = BatchOptions {
                lifetime: 8,
                limit: MAX_BLOCK_TXS,
                fee_cap: None,
            };
            let signers = std::slice::from_ref(&key);
            let transactions = ledger.sign_actions(signers, actions, options).unwrap();
            let (block, receipts) = ledger.seal(&key, transactions).unwrap();
            assert!(receipts.iter().all(Receipt::succeeded));
            (block, receipts)
        };
        let genesis = Genesis {
            protocol: VERSION,
            chain_id: "join".into(),
            timestamp: 1_700_000_000,
            block_millis: 0,
            staking: Some(StakeRules {
                epoch_blocks: 2,
                minimum_bond: Amount(UNIT),
                withdrawal_delay_ms: u64::MAX,
            }),
            validators: vec![Validator::new(key.verifying_key().clone(), 1)],
            allocations: BTreeMap::from([(address(public(&key)), Amount(SUPPLY))]),
            maintenance: Id::default(),
            faucet: None,
            faucet_limit: Amount(0),
        };
        let tmp = tempfile::tempdir().unwrap();
        let mut source =
            Ledger::initialize(&tmp.path().join("source.db"), genesis.clone()).unwrap();
        source.retain_blocks(2).unwrap();
        let (_, receipts) = seal(&mut source, vec![deploy("fill", fill)]);
        let contract = receipts[0].output.unwrap();
        let cells = (0..CELLS).step_by(32);
        seal(
            &mut source,
            cells.map(|cell| write(contract, cell, 1)).collect(),
        );
        let checkpoint = source.light_checkpoint().unwrap();
        let start = checkpoint.header.height;
        // Raises the validator's power, which the next epoch hands off.
        let owner = address(public(&key));
        let possession = possession_message(source.id(), owner, public(&key), None);
        let bond = || Action::Bond {
            validator_key: key.verifying_key().clone(),
            amount: Amount(UNIT),
            possession: key.sign(possession),
            peer: None,
        };

        // The source finalizes a block before it returns a page. It starts out
        // lying about what those blocks changed. Later it cuts three replies
        // short and refuses a page.
        const REFUSED: usize = 5;
        let lying = AtomicBool::new(true);
        let server = Server::http("127.0.0.1:0").unwrap();
        let peer = server.server_addr().to_string();
        let path = tmp.path().join("joined.db");
        let client = agent_within(Duration::from_secs(1));
        let (head, pages, changes) = thread::scope(|scope| {
            let serving = scope.spawn(|| {
                let shared = Shared {
                    cache: ProposalCache::default(),
                    gossip: Gossip::new(DEFAULT_RELAY_FANOUT),
                    votes: VoteBook::default(),
                };
                let cx = Serving {
                    key: None,
                    cache: &shared.cache,
                    wake: None,
                    hub: None,
                    gossip: &shared.gossip,
                    votes: &shared.votes,
                };
                let (mut pages, mut changes) = (Vec::new(), 0u64);
                let (mut blocks, mut honest) = (0u64, 0u64);
                for mut request in server.incoming_requests() {
                    let incoming = Incoming::read(&mut request).unwrap();
                    let lying = lying.load(Ordering::Relaxed);
                    honest += u64::from(!lying);
                    if [4, 9, 14].contains(&honest) {
                        let cut = Response::new(200.into(), vec![], &b"cut"[..], Some(100), None);
                        let _ = request.respond(cut);
                        continue;
                    }
                    let page = incoming.url.strip_prefix("/v1/pages/");
                    if page.is_some() && (blocks == 0 || !lying) {
                        blocks += 1;
                        let send = Action::Send {
                            to: hash("Shera test recipient", &[&blocks.to_le_bytes()]),
                            symbol: NATIVE.into(),
                            amount: Amount(blocks.into()),
                        };
                        let token = Action::CreateToken {
                            name: "Token".into(),
                            symbol: format!("T{blocks}"),
                            decimals: 0,
                            supply: Amount(1),
                        };
                        let name = format!("one{blocks}");
                        let code = format!("SSTORE 0 {blocks}\nHALT\n");
                        let cell = blocks * 224 % CELLS;
                        let update = write(contract, cell, blocks + 1);
                        let actions = vec![send, token, deploy(&name, code), update, bond()];
                        seal(&mut source, actions);
                    }
                    let mut reply = route(&mut source, &cx, &incoming);
                    if let Some(page) = page.filter(|_| !lying) {
                        if pages.len() == REFUSED {
                            reply = Err(anyhow!("down for repairs"));
                        }
                        pages.push(page.to_owned());
                    }
                    if incoming.url.starts_with("/v1/changes/") {
                        changes += u64::from(!lying);
                        if lying {
                            let mut lie: (Header, StateChanges) = decode(&reply.unwrap()).unwrap();
                            let key = hash("Shera test lie", &[]);
                            lie.1.entries.push((Space::State, key, vec![1]));
                            reply = encode(&lie);
                        }
                    }
                    match reply {
                        Ok(body) => respond(request, 200, incoming.accept, body),
                        Err(e) => respond(request, 400, false, error_body(&e)),
                    }
                }
                (pages, changes)
            });
            // What the lying peer returned is of no use.
            let light = LightClient::new(genesis.clone()).unwrap();
            let lied = snapshot(&path, light.clone(), &client, &peer);
            let kept = path.exists();
            lying.store(false, Ordering::Relaxed);
            // A refusal ends the attempt. The database is not a ledger yet.
            let refused = snapshot(&path, light, &client, &peer);
            let opened = [
                Ledger::open(&path).err(),
                Ledger::initialize(&path, genesis).err(),
            ];
            // Another attempt continues it, here from a trusted checkpoint.
            let head = snapshot(&path, checkpoint, &client, &peer);
            server.unblock();
            let (pages, changes) = serving.join().unwrap();
            let lied = format!("{:#}", lied.unwrap_err());
            assert!(lied.contains("certified state") && !kept, "{lied}");
            let refused = format!("{:#}", refused.unwrap_err());
            assert_eq!(refused, "the peer refused: down for repairs");
            for error in opened {
                let error = format!("{:#}", error.unwrap());
                assert!(error.contains("node snapshot"), "{error}");
            }
            (head.unwrap(), pages, changes)
        });
        assert!(
            pages.len() > 8 && changes > 3,
            "{pages:?}, {changes} changes"
        );
        assert_eq!(pages[REFUSED], pages[REFUSED + 1]);
        assert_ne!(pages[REFUSED], "state/0");
        assert_eq!(head, source.head().unwrap());

        let mut joined = Ledger::open(&path).unwrap();
        assert_eq!(joined.head().unwrap(), head);
        assert_eq!(joined.tokens().unwrap(), source.tokens().unwrap());
        assert_eq!(joined.templates().unwrap(), source.templates().unwrap());
        // It can serve light clients from the checkpoint it started at.
        let handoffs = |ledger: &Ledger| ledger.handoffs(start, 16).unwrap();
        assert!(handoffs(&source).len() > 3);
        assert_eq!(
            encode(&handoffs(&joined)).unwrap(),
            encode(&handoffs(&source)).unwrap()
        );
        for cell in 0..CELLS {
            let value = joined.contract_value(contract, None, cell.into()).unwrap();
            assert_eq!(
                value,
                source.contract_value(contract, None, cell.into()).unwrap()
            );
        }
        let (block, _) = seal(&mut source, vec![write(contract, 0, 7)]);
        joined.accept(&block).unwrap();
        assert_eq!(joined.contract_value(contract, None, 0).unwrap(), 7);

        // A node with a body window forgets changes that no reader needs.
        assert!(source.changes(block.header.height - HISTORY).is_ok());
        assert!(source.changes(block.header.height - HISTORY - 1).is_err());
    }
}
