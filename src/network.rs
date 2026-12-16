//! Peer synchronization, certificate collection, relaying and versioned
//! RPC. Nodes exchange canonical postcard bodies, and every route also
//! speaks JSON.
//!
//! A node forwards each transaction a client submits to it to every peer
//! once. A proposer therefore names its transactions by identifier, and
//! each validator rebuilds the block from its own pending pool. Only a
//! validator that lacks some of them receives the whole proposal.
//!
//! A validator behind carrier NAT cannot accept connections. It announces a
//! relay hub's address and keeps an outbound long poll open to the hub.
//! Requests for a committee member name it in a header, and the hub passes
//! them through that poll. Consensus messages carry their own signatures,
//! so a hub can delay them but cannot forge them.
pub use crate::light::LightClient;
use crate::transport::{
    CANONICAL, MAX_HEADER_BYTES, MAX_ROUND_BYTES, fetch, json_limit, read_canonical, url,
};
pub use crate::transport::{agent, get, post, send};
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
        Approval, Block, CertifiedHeader, Genesis, Header, LockedBlock, MAX_BLOCK_BYTES,
        MAX_BLOCK_TXS, MAX_CERT_BYTES, MAX_TX_BYTES, Phase, PrecommitRequest, PrevoteCertificate,
        RoundProposal, SignedTx, Template, Token, ValidatorSet, encoded_len,
    },
    ledger::Ledger,
    merkle::{IMPORT_BATCH, NodeRecord},
    types::{Id, decode, encode, hash, public},
};

const MAX_PEERS: usize = 32;
/// A proposer with nothing to include waits this long before finalizing an empty block.
pub const DEFAULT_IDLE_MILLIS: u64 = 60_000;
const CLOCK_SKEW: u64 = 3_000;
const HEAD_BYTES: usize = 4096;
/// Names the committee member a request is for, so one hub can serve several.
const VALIDATOR_HEADER: &str = "x-shera-validator";
const MAX_RELAY_SESSIONS: usize = 16;
const RELAY_POLL: Duration = Duration::from_secs(10);
/// Shorter than a requester's five second timeout, so the hub answers first.
const RELAY_ANSWER: Duration = Duration::from_secs(4);
/// Largest body of forwarded transactions in one request.
const GOSSIP_BYTES: usize = 1024 * 1024;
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
        read_canonical(request.call()?.into_body().into_reader(), max)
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
        read_canonical(request.send(data)?.into_body().into_reader(), limit)
    }
}

pub fn synchronize(ledger: &mut Ledger, client: &Agent, peer: &str) -> Result<Header> {
    let peer = Peer::plain(peer);
    let target: Header = peer.fetch(client, "head", HEAD_BYTES)?;
    synchronize_to(ledger, client, &peer, target)
}
/// Join a chain at a peer's latest certified header instead of replaying
/// every block. A light client verifies the header from genesis through the
/// committee handoffs. Every downloaded trie node is checked against the
/// header's roots. The new node then follows later blocks as usual.
pub fn snapshot(path: &Path, genesis: Genesis, client: &Agent, peer: &str) -> Result<Header> {
    let mut light = LightClient::new(genesis.clone())?;
    light.update(client, peer)?;
    let target = light.header.clone();
    ensure!(target.height > 0, "the peer has no blocks to start from");
    let certified: CertifiedHeader = fetch(
        client,
        peer,
        &format!("header/{}", target.height),
        MAX_HEADER_BYTES,
    )?;
    ensure!(
        certified.header == target,
        "peer changed its certified head"
    );
    let mut ledger = Ledger::initialize(path, genesis)?;
    ledger.import_state(&target, |ids| send(client, peer, "nodes", &ids))?;
    let tokens: Vec<Token> = fetch(client, peer, "tokens", MAX_ROUND_BYTES)?;
    let templates: Vec<Template> = fetch(client, peer, "templates", MAX_ROUND_BYTES)?;
    ledger.adopt(&certified, &light.committee, &tokens, &templates)?;
    Ok(target)
}
fn synchronize_to(
    ledger: &mut Ledger,
    client: &Agent,
    peer: &Peer,
    target: Header,
) -> Result<Header> {
    ensure!(
        target.genesis == ledger.id(),
        "peer has a different genesis"
    );
    let mut local = ledger.head()?;
    while local.height < target.height {
        let next = local.next_height()?;
        let block: Block = peer.fetch(client, &format!("block/{next}"), MAX_ROUND_BYTES)?;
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

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
/// What this node has forwarded, and to whom.
#[derive(Default)]
struct GossipState {
    /// Pending transactions received from a peer. They are not forwarded.
    received: HashSet<Id>,
    /// Transactions sent to each peer, including sends in flight.
    sent: BTreeMap<Peer, HashSet<Id>>,
    /// When to try a peer again after a failed send, and the current delay.
    retry: BTreeMap<Peer, (Instant, Duration)>,
}
/// Forwards transactions that entered this node's pending pool from
/// anywhere but a peer: client submissions and local wallets. Each
/// transaction crosses one hop to every peer. A peer that misses a send
/// gets it on a later flush, after a delay that doubles while it fails.
#[derive(Default)]
struct Gossip {
    state: Mutex<GossipState>,
    wake: Condvar,
}
impl Gossip {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, GossipState>> {
        self.state
            .lock()
            .map_err(|_| anyhow!("gossip state poisoned"))
    }
    /// Remember transactions from a peer before admitting them, so they
    /// are not forwarded again.
    fn received(&self, txs: &[SignedTx]) -> Result<()> {
        let ids = txs
            .iter()
            .map(|tx| tx.intent.id())
            .collect::<Result<Vec<_>>>()?;
        self.lock()?.received.extend(ids);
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
    /// Send each peer the pending transactions it lacks from this node. A
    /// proposer calls this before it proposes, so its peers hold what it
    /// names.
    fn flush(&self, ledger: &Ledger, client: &Agent, peers: &[Peer]) -> Result<()> {
        let now = Instant::now();
        let plan: Vec<(Peer, Vec<Id>)> = {
            let mut state = self.lock()?;
            let pending = ledger.pending_ids()?;
            let state = &mut *state;
            if state.received.len() > GOSSIP_MEMORY
                || state.sent.values().any(|ids| ids.len() > GOSSIP_MEMORY)
            {
                let live: HashSet<Id> = pending.iter().copied().collect();
                state.received.retain(|id| live.contains(id));
                for ids in state.sent.values_mut() {
                    ids.retain(|id| live.contains(id));
                }
            }
            state.sent.retain(|peer, _| peers.contains(peer));
            state.retry.retain(|peer, _| peers.contains(peer));
            let own: Vec<Id> = pending
                .into_iter()
                .filter(|id| !state.received.contains(id))
                .collect();
            let mut plan = Vec::new();
            for peer in peers {
                if state.retry.get(peer).is_some_and(|(at, _)| now < *at) {
                    continue;
                }
                let sent = state.sent.entry(peer.clone()).or_default();
                let fresh: Vec<Id> = own
                    .iter()
                    .copied()
                    .filter(|id| !sent.contains(id))
                    .collect();
                if !fresh.is_empty() {
                    // Marked before sending, so a concurrent flush skips them.
                    sent.extend(fresh.iter().copied());
                    plan.push((peer.clone(), fresh));
                }
            }
            plan
        };
        if plan.is_empty() {
            return Ok(());
        }
        let wanted: Vec<Id> = plan
            .iter()
            .flat_map(|(_, ids)| ids.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let bodies: HashMap<Id, SignedTx> = wanted
            .iter()
            .copied()
            .zip(ledger.pending_by_ids(&wanted)?)
            .filter_map(|(id, tx)| tx.map(|tx| (id, tx)))
            .collect();
        let targets: Vec<Peer> = plan.iter().map(|(peer, _)| peer.clone()).collect();
        // Each outcome lists the transactions the peer's full pool refused.
        let deliver = |peer: &Peer| -> Result<Vec<Id>> {
            let ids = &plan
                .iter()
                .find(|(p, _)| p == peer)
                .context("unplanned gossip peer")?
                .1;
            let txs: Vec<&SignedTx> = ids.iter().filter_map(|id| bodies.get(id)).collect();
            let mut refused = Vec::new();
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
                let positions: Vec<u32> =
                    peer.send(client, "gossip", &encode(&txs[start..end])?)?;
                for p in positions {
                    if let Some(tx) = txs.get(start + p as usize) {
                        refused.push(tx.intent.id()?);
                    }
                }
                start = end;
            }
            Ok(refused)
        };
        let outcomes: BTreeMap<Peer, Result<Vec<Id>>> =
            ask_peers(&targets, |peer| Ok((peer.clone(), deliver(peer))))
                .into_iter()
                .collect();
        let mut state = self.lock()?;
        for (peer, ids) in plan {
            let (forget, delay) = match outcomes.get(&peer) {
                Some(Ok(refused)) if refused.is_empty() => {
                    state.retry.remove(&peer);
                    continue;
                }
                // The peer's pool was full. Offer these again after a pause.
                Some(Ok(refused)) => (refused.clone(), GOSSIP_REFUSED_PAUSE),
                failed => {
                    let delay = state
                        .retry
                        .get(&peer)
                        .map_or(Duration::from_secs(1), |(_, d)| {
                            (*d * 2).min(GOSSIP_BACKOFF)
                        });
                    if let Some(Err(e)) = failed {
                        eprintln!(
                            "gossip to {}: {e:#}; retrying in {} ms",
                            peer.address,
                            delay.as_millis()
                        );
                    }
                    (ids, delay)
                }
            };
            if let Some(sent) = state.sent.get_mut(&peer) {
                for id in &forget {
                    sent.remove(id);
                }
            }
            state.retry.insert(peer, (now + delay, delay));
        }
        Ok(())
    }
}
/// Forward new pending transactions to the current peers. A submission
/// wakes this thread at once. Transactions a local wallet wrote to the
/// database leave within a quarter second.
fn gossip(ledger: Ledger, state: Arc<Gossip>, configured: Vec<String>, me: Option<Id>) {
    let client = agent();
    loop {
        state.wait(Duration::from_millis(250));
        let sent = ledger
            .committee()
            .and_then(|set| state.flush(&ledger, &client, &active_peers(&configured, &set, me)));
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
        "precommit-ref" | "commit-ref" => MAX_CERT_BYTES,
        "receipts" => 40 * MAX_BLOCK_TXS,
        "nodes" => 40 * IMPORT_BATCH,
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
}
fn route(ledger: &mut Ledger, cx: &Serving<'_>, r: &Incoming) -> Result<Vec<u8>> {
    let out = Reply {
        canonical: r.accept,
    };
    let path = r.url.split('/').collect::<Vec<_>>();
    match (r.post, path.as_slice()) {
        (false, ["", "v1", "head"]) => out.body(ledger.head()?),
        (false, ["", "v1", "genesis"]) => out.body(ledger.genesis()),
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
        (true, ["", "v1", "nodes"]) => {
            let ids: Vec<Id> = r.parse()?;
            let records: Vec<Option<NodeRecord>> = ledger.trie_records(&ids)?;
            out.body(records)
        }
        (false, ["", "v1", "tokens"]) => out.body(ledger.tokens()?),
        (false, ["", "v1", "templates"]) => out.body(ledger.templates()?),
        (true, ["", "v1", "receipts"]) => {
            let ids: Vec<Id> = r.parse()?;
            out.body(ledger.receipts(&ids)?)
        }
        (false, ["", "v1", "receipt", hash]) => out.body(ledger.receipt(hash.parse()?)?),
        (false, ["", "v1", kind @ ("state" | "registry"), h, key]) => {
            out.body(ledger.path(h.parse()?, key.parse()?, *kind == "registry")?)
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
            let txs: Vec<SignedTx> = r.parse()?;
            cx.gossip.received(&txs)?;
            // The sender offers what a full pool refused again later.
            let refused: Vec<u32> = ledger
                .import_pending(&txs)?
                .into_iter()
                .map(|i| i as u32)
                .collect();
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
            cx.cache.remember(proposal)?;
            out.body(vote)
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
    cx.cache.remember(proposal)?;
    out.body(CompactReply::Prevote(vote))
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
    cache: Arc<ProposalCache>,
    wake: Option<thread::Thread>,
    hub: Option<Arc<Hub>>,
    gossip: Arc<Gossip>,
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
            cache: &cache,
            wake: wake.as_ref(),
            hub: hub.as_deref(),
            gossip: &gossip,
        };
        match route(&mut ledger, &cx, &incoming) {
            Ok(value) => respond(request, 200, incoming.accept, value),
            Err(e) => respond(request, 400, false, error_body(&e)),
        }
    }
}
/// Keep a long poll open to a hub and answer the requests it passes on.
fn relay_client(
    hub: String,
    mut ledger: Ledger,
    key: Arc<SigningKey>,
    cache: Arc<ProposalCache>,
    gossip: Arc<Gossip>,
) {
    let client: Agent = Agent::config_builder()
        .timeout_global(Some(RELAY_POLL + Duration::from_secs(10)))
        .max_redirects(0)
        .proxy(None)
        .build()
        .into();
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
                    cache: &cache,
                    wake: None,
                    hub: None,
                    gossip: &gossip,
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
    let cache = Arc::new(ProposalCache::default());
    let hub = relay.hub.then(Arc::<Hub>::default);
    let gossip_state = Arc::new(Gossip::default());
    let isolated = key.is_some()
        && peers.is_empty()
        && ledger.genesis().staking.is_none()
        && ledger.genesis().validators.len() == 1;
    for worker_db in workers {
        let wake = isolated.then(thread::current);
        let (server, key, cache, hub) = (server.clone(), key.clone(), cache.clone(), hub.clone());
        let gossip_state = gossip_state.clone();
        thread::spawn(move || worker(server, worker_db, key, cache, wake, hub, gossip_state));
    }
    if let (Some(upstream), Some(key)) = (relay.upstream, key.clone()) {
        let (relay_db, cache, state) =
            (ledger.open_worker(db)?, cache.clone(), gossip_state.clone());
        thread::spawn(move || relay_client(upstream, relay_db, key, cache, state));
    }
    if !isolated {
        let (gossip_db, state, configured) =
            (ledger.open_worker(db)?, gossip_state.clone(), peers.clone());
        let me = key.as_deref().map(public);
        thread::spawn(move || gossip(gossip_db, state, configured, me));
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
            &gossip_state,
        ) {
            let current = format!("{e:#}");
            if last_error.as_ref() != Some(&current) {
                eprintln!("{current}");
                last_error = Some(current);
            }
        } else {
            last_error = None;
        }
        if let Err(e) = ledger.maintain() {
            eprintln!("state pruning: {e:#}");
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
    gossip: &Gossip,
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
    // Peers must hold every client transaction this node will name.
    gossip.flush(ledger, client, peers)?;
    let proposal = ledger.propose(key, round, time, carry)?;
    let header = &proposal.block.header;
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
    let prevotes = collect_votes(
        &current,
        header,
        round,
        Phase::Prevote,
        mine,
        ask_peers(peers, |peer| {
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
        }),
    )?;
    let compact = CertificateMessage {
        proposal: reference,
        votes: prevotes.clone(),
    };
    let payload = encode(&compact)?;
    let request = PrecommitRequest {
        proposal,
        prevotes: PrevoteCertificate {
            round,
            votes: prevotes,
        },
    };
    let mine = ledger.precommit(key, &request)?;
    let fallback = OnceLock::new();
    let votes = ask_peers(peers, |peer| {
        match peer.send(client, "precommit-ref", &payload) {
            Ok(vote) => Ok(vote),
            Err(_) => {
                let bytes =
                    fallback.get_or_init(|| encode(&request).expect("encoding a bounded proposal"));
                peer.send(client, "precommit", bytes)
            }
        }
    });
    let mut block = request.proposal.block;
    block.certificate = collect_votes(
        &current,
        &block.header,
        round,
        Phase::Precommit,
        mine,
        votes,
    )?;
    block.final_round = Some(round);
    ledger.accept(&block)?;
    let mut recipients = all_peers.into_iter().collect::<BTreeSet<_>>();
    if let Some(next) = &block.next_committee {
        recipients.extend(active_peers(&[], next, me));
    }
    let seal = CertificateMessage {
        proposal: reference,
        votes: block.certificate.clone(),
    };
    let payload = encode(&seal)?;
    let fallback = OnceLock::new();
    ask_peers(
        &recipients.into_iter().collect::<Vec<_>>(),
        |peer| match peer.send::<Id>(client, "commit-ref", &payload) {
            Ok(id) => Ok(id),
            Err(_) => {
                let bytes =
                    fallback.get_or_init(|| encode(&block).expect("encoding a bounded block"));
                peer.send::<Id>(client, "commit", bytes)
            }
        },
    );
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
fn collect_votes(
    g: &ValidatorSet,
    h: &Header,
    round: u32,
    phase: Phase,
    mine: Approval,
    received: Vec<Approval>,
) -> Result<Vec<Approval>> {
    let mut votes = BTreeMap::from([(mine.key, mine)]);
    let message = h.vote_message(round, phase)?;
    for vote in received {
        if g.verify_validator(&vote, message).is_ok() {
            votes.insert(vote.key, vote);
        }
    }
    let votes: Vec<_> = votes.into_values().collect();
    g.verify_votes(h, round, phase, &votes)?;
    Ok(votes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounds_double_from_a_short_base_and_then_stay_level() {
        let zero = format!("0x{}", "00".repeat(32));
        let mut g: Genesis = serde_json::from_value(serde_json::json!({
            "protocol": 4, "chain_id": "rounds", "timestamp": 0, "block_millis": 250,
            "validators": [], "allocations": {}, "maintenance": zero,
            "faucet": null, "faucet_limit": "0"
        }))
        .unwrap();
        let parent: Header = serde_json::from_value(serde_json::json!({
            "protocol": 4, "genesis": zero, "height": 1, "round": 0, "parent": zero,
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
}
