//! Peer synchronization, certificate collection and versioned RPC. Nodes
//! exchange canonical postcard bodies, and every route also speaks JSON.
pub use crate::light::LightClient;
use crate::transport::{
    CANONICAL, MAX_HEADER_BYTES, MAX_ROUND_BYTES, fetch, json_limit, read_body, read_canonical,
    send_bytes, url,
};
pub use crate::transport::{agent, get, post, send};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex, OnceLock},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tiny_http::{Method, Request, Response, Server};
use ureq::Agent;

use crate::{
    auth::SigningKey,
    chain::{
        Approval, Block, CertifiedHeader, Genesis, Header, LockedBlock, MAX_BLOCK_BYTES,
        MAX_BLOCK_TXS, MAX_CERT_BYTES, MAX_TX_BYTES, Phase, PrecommitRequest, PrevoteCertificate,
        RoundProposal, SignedTx, Template, Token, ValidatorSet,
    },
    ledger::Ledger,
    merkle::{IMPORT_BATCH, NodeRecord},
    types::{Id, encode, public},
};

const MAX_PEERS: usize = 32;
/// A proposer with nothing to include waits this long before finalizing an empty block.
pub const DEFAULT_IDLE_MILLIS: u64 = 60_000;
const CLOCK_SKEW: u64 = 3_000;
const HEAD_BYTES: usize = 4096;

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
pub fn synchronize(ledger: &mut Ledger, client: &Agent, peer: &str) -> Result<Header> {
    let target: Header = fetch(client, peer, "head", HEAD_BYTES)?;
    synchronize_to(ledger, client, peer, target)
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
    peer: &str,
    target: Header,
) -> Result<Header> {
    ensure!(
        target.genesis == ledger.id(),
        "peer has a different genesis"
    );
    let mut local = ledger.head()?;
    while local.height < target.height {
        let next = local.next_height()?;
        let block: Block = fetch(client, peer, &format!("block/{next}"), MAX_ROUND_BYTES)?;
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

fn header_has(r: &Request, name: &str, value: &str) -> bool {
    r.headers()
        .iter()
        .any(|h| h.field.equiv(name) && h.value.as_str().contains(value))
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
/// Read a request body in the encoding it declares, bounded in canonical bytes.
fn read_request<T: DeserializeOwned>(r: &mut Request, canonical_limit: usize) -> Result<T> {
    if header_has(r, "content-type", CANONICAL) {
        read_canonical(r.as_reader(), canonical_limit)
    } else {
        read_body(r.as_reader(), json_limit(canonical_limit))
    }
}
fn route(
    ledger: &mut Ledger,
    key: Option<&SigningKey>,
    cache: &ProposalCache,
    wake: Option<&thread::Thread>,
    r: &mut Request,
    out: Reply,
) -> Result<Vec<u8>> {
    let raw = r.url().to_owned();
    let path = raw.split('/').collect::<Vec<_>>();
    match (r.method(), path.as_slice()) {
        (&Method::Get, ["", "v1", "head"]) => out.body(ledger.head()?),
        (&Method::Get, ["", "v1", "genesis"]) => out.body(ledger.genesis()),
        (&Method::Get, ["", "v1", "block", h]) => {
            out.body(ledger.block(h.parse()?)?.context("unknown block")?)
        }
        (&Method::Get, ["", "v1", "header", h]) => {
            let header = ledger
                .certified_headers(h.parse()?, 1)?
                .pop()
                .context("unknown block")?;
            out.body(header)
        }
        (&Method::Get, ["", "v1", "headers", start, count]) => {
            out.body(ledger.certified_headers(start.parse()?, count.parse()?)?)
        }
        (&Method::Get, ["", "v1", "handoffs", after, count]) => {
            out.body(ledger.handoffs(after.parse()?, count.parse()?)?)
        }
        (&Method::Post, ["", "v1", "nodes"]) => {
            let ids: Vec<Id> = read_request(r, 40 * IMPORT_BATCH)?;
            let records: Vec<Option<NodeRecord>> = ledger.trie_records(&ids)?;
            out.body(records)
        }
        (&Method::Get, ["", "v1", "tokens"]) => out.body(ledger.tokens()?),
        (&Method::Get, ["", "v1", "templates"]) => out.body(ledger.templates()?),
        (&Method::Post, ["", "v1", "receipts"]) => {
            let ids: Vec<Id> = read_request(r, 40 * MAX_BLOCK_TXS)?;
            out.body(ledger.receipts(&ids)?)
        }
        (&Method::Get, ["", "v1", "receipt", hash]) => out.body(ledger.receipt(hash.parse()?)?),
        (&Method::Get, ["", "v1", kind @ ("state" | "registry"), h, key]) => {
            out.body(ledger.path(h.parse()?, key.parse()?, *kind == "registry")?)
        }
        (&Method::Get, ["", "v1", "pending"]) => out.body(ledger.pending()?),
        (&Method::Post, ["", "v1", "submit"]) => {
            let t: SignedTx = read_request(r, MAX_TX_BYTES)?;
            let id = ledger.enqueue(&t)?;
            if let Some(leader) = wake {
                leader.unpark();
            }
            out.body(id)
        }
        (&Method::Post, ["", "v1", "submit-batch"]) => {
            let txs: Vec<SignedTx> = read_request(r, MAX_BLOCK_BYTES)?;
            let ids = ledger.enqueue_batch(&txs)?;
            if !ids.is_empty()
                && let Some(leader) = wake
            {
                leader.unpark();
            }
            out.body(ids)
        }
        (&Method::Get, ["", "v1", "lock"]) => out.body(ledger.locked()?),
        (&Method::Post, ["", "v1", "prevote"]) => {
            let k = key.context("node has no validator key")?;
            let proposal: RoundProposal = read_request(r, MAX_ROUND_BYTES)?;
            check_clock(ledger, &proposal)?;
            let vote = ledger.prevote(k, &proposal)?;
            cache.remember(proposal)?;
            out.body(vote)
        }
        (&Method::Post, ["", "v1", "precommit-ref"]) => {
            let k = key.context("node has no validator key")?;
            let m: CertificateMessage = read_request(r, MAX_CERT_BYTES)?;
            let proposal = cache.find(m.proposal)?;
            check_clock(ledger, &proposal)?;
            let prevotes = PrevoteCertificate {
                round: m.proposal.round,
                votes: m.votes,
            };
            out.body(ledger.precommit_proposal(k, &proposal, &prevotes)?)
        }
        (&Method::Post, ["", "v1", "precommit"]) => {
            let k = key.context("node has no validator key")?;
            let vote: PrecommitRequest = read_request(r, MAX_ROUND_BYTES)?;
            check_clock(ledger, &vote.proposal)?;
            let approval = ledger.precommit(k, &vote)?;
            cache.remember(vote.proposal)?;
            out.body(approval)
        }
        (&Method::Post, ["", "v1", "commit-ref"]) => {
            let m: CertificateMessage = read_request(r, MAX_CERT_BYTES)?;
            let proposal = cache.find(m.proposal)?;
            let mut b = proposal.block.clone();
            b.final_round = Some(m.proposal.round);
            b.certificate = m.votes;
            ledger.accept(&b)?;
            out.body(b.header.id()?)
        }
        (&Method::Post, ["", "v1", "commit"]) => {
            let b: Block = read_request(r, MAX_ROUND_BYTES)?;
            ledger.accept(&b)?;
            out.body(b.header.id()?)
        }
        _ => bail!("unknown RPC route"),
    }
}
fn worker(
    server: Arc<Server>,
    mut ledger: Ledger,
    key: Option<Arc<SigningKey>>,
    cache: Arc<ProposalCache>,
    wake: Option<thread::Thread>,
) {
    for mut request in server.incoming_requests() {
        let out = Reply {
            canonical: header_has(&request, "accept", CANONICAL),
        };
        let (status, data, kind) = match route(
            &mut ledger,
            key.as_deref(),
            &cache,
            wake.as_ref(),
            &mut request,
            out,
        ) {
            Ok(value) if out.canonical => (200, value, CANONICAL),
            Ok(value) => (200, value, "application/json"),
            Err(e) => (
                400,
                serde_json::json!({"error":format!("{e:#}")})
                    .to_string()
                    .into_bytes(),
                "application/json",
            ),
        };
        let header = tiny_http::Header::from_bytes("content-type", kind).expect("static header");
        let response = Response::from_data(data)
            .with_status_code(status)
            .with_header(header);
        let _ = request.respond(response);
    }
}
pub fn serve(
    db: &Path,
    bind: SocketAddr,
    peers: Vec<String>,
    key: Option<SigningKey>,
    idle_millis: u64,
) -> Result<()> {
    ensure!(peers.len() <= MAX_PEERS, "too many peers");
    for peer in &peers {
        url(peer, "head")?;
    }
    let mut ledger = Ledger::open(db)?;
    let workers = (0..4)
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
    let isolated = key.is_some()
        && peers.is_empty()
        && ledger.genesis().staking.is_none()
        && ledger.genesis().validators.len() == 1;
    for worker_db in workers {
        let wake = isolated.then(thread::current);
        let (server, key, cache) = (server.clone(), key.clone(), cache.clone());
        thread::spawn(move || worker(server, worker_db, key, cache, wake));
    }
    let client = agent();
    let mut last_error = None;
    loop {
        if let Err(e) = tick(&mut ledger, &client, &peers, key.as_deref(), idle_millis) {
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
    peers: &[String],
    key: Option<&SigningKey>,
    idle_millis: u64,
) -> Result<()> {
    let me = key.map(public);
    let initial_peers = active_peers(peers, &ledger.committee()?, me);
    let mut offers = ask_peers(&initial_peers, |peer| {
        Ok((
            peer.to_owned(),
            fetch::<Header>(client, peer, "head", HEAD_BYTES)?,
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
    let all_peers = active_peers(peers, &current, me);
    let peers = &all_peers;
    let time = now()?;
    let Some(round) = active_round(&head, ledger.genesis(), time) else {
        return Ok(());
    };
    if current.leader(head.next_height()?, round) != public(key) {
        return Ok(());
    }
    // A response can be an entire block. Bound simultaneous large
    // responses independently of committee size. Only a peer on our
    // parent can have a usable pending transaction or lock for this round.
    let ready: Vec<_> = offers
        .into_iter()
        .filter_map(|(peer, tip)| (tip == head && peers.contains(&peer)).then_some(peer))
        .collect();
    for pair in ready.chunks(2) {
        for txs in ask_peers(pair, |peer| {
            fetch::<Vec<SignedTx>>(client, peer, "pending", MAX_ROUND_BYTES)
        }) {
            ledger.import_pending(&txs)?;
        }
    }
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
                fetch::<Option<LockedBlock>>(client, peer, "lock", MAX_ROUND_BYTES)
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
    let proposal = ledger.propose(key, round, time, carry)?;
    let header = &proposal.block.header;
    let reference = ProposalRef::new(&proposal)?;
    let payload = if peers.is_empty() {
        Vec::new()
    } else {
        encode(&proposal)?
    };
    let mine = ledger.prevote(key, &proposal)?;
    let prevotes = collect_votes(
        &current,
        header,
        round,
        Phase::Prevote,
        mine,
        ask_peers(peers, |peer| send_bytes(client, peer, "prevote", &payload)),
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
        match send_bytes(client, peer, "precommit-ref", &payload) {
            Ok(vote) => Ok(vote),
            Err(_) => {
                let bytes =
                    fallback.get_or_init(|| encode(&request).expect("encoding a bounded proposal"));
                send_bytes(client, peer, "precommit", bytes)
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
        |peer| match send_bytes::<Id>(client, peer, "commit-ref", &payload) {
            Ok(id) => Ok(id),
            Err(_) => {
                let bytes =
                    fallback.get_or_init(|| encode(&block).expect("encoding a bounded block"));
                send_bytes::<Id>(client, peer, "commit", bytes)
            }
        },
    );
    Ok(())
}
fn active_peers(configured: &[String], set: &ValidatorSet, me: Option<Id>) -> Vec<String> {
    let mut peers: BTreeSet<_> = configured.iter().cloned().collect();
    for v in &set.members {
        if Some(v.key) != me
            && let Some(peer) = v.peer
        {
            peers.insert(peer.to_string());
        }
    }
    peers.into_iter().collect()
}
fn ask_peers<T: Send>(peers: &[String], ask: impl Fn(&str) -> Result<T> + Sync) -> Vec<T> {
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
        let mut g: Genesis = serde_json::from_value(serde_json::json!({
            "protocol": 4, "chain_id": "rounds", "timestamp": 0, "block_millis": 250,
            "validators": [], "allocations": {}, "maintenance": format!("0x{}", "00".repeat(32)),
            "faucet": null, "faucet_limit": "0"
        }))
        .unwrap();
        let parent: Header = serde_json::from_value(serde_json::json!({
            "protocol": 4, "genesis": format!("0x{}", "00".repeat(32)), "height": 1, "round": 0,
            "parent": format!("0x{}", "00".repeat(32)), "time": 1_000,
            "producer": format!("0x{}", "00".repeat(32)), "validators": format!("0x{}", "00".repeat(32)),
            "next_validators": format!("0x{}", "00".repeat(32)), "state_root": format!("0x{}", "00".repeat(32)),
            "registry_root": format!("0x{}", "00".repeat(32)), "tx_root": format!("0x{}", "00".repeat(32)),
            "receipt_root": format!("0x{}", "00".repeat(32)), "tx_count": 0, "gas_used": 0, "base_fee": "1"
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
}
