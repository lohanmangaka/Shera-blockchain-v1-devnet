//! Peer synchronization, certificate collection and versioned JSON RPC.
pub use crate::light::LightClient;
use crate::transport::{MAX_ROUND_BYTES, get_bounded, json_limit, post_bytes, read_body, url};
pub use crate::transport::{agent, get, post};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex, OnceLock},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use tiny_http::{Method, Request, Response, Server};
use ureq::Agent;

use crate::{
    auth::SigningKey,
    chain::{
        Approval, Block, Genesis, Header, LockedBlock, MAX_BLOCK_BYTES, MAX_CERT_BYTES,
        MAX_TX_BYTES, Phase, PrecommitRequest, PrevoteCertificate, RoundProposal, SignedTx,
        ValidatorSet,
    },
    ledger::Ledger,
    types::{Id, public},
};

const MAX_PEERS: usize = 32;
/// A proposer with nothing to include waits this long before finalizing an empty block.
pub const DEFAULT_IDLE_MILLIS: u64 = 60_000;
const CLOCK_SKEW: u64 = 3_000;
const ROUND_MILLIS: u64 = 12_000;
const HEAD_BYTES: usize = 4096;

fn active_round(parent: &Header, g: &Genesis, time: u64) -> Option<u32> {
    let first = parent.time.checked_add(g.block_millis.max(50))?;
    let elapsed = time.checked_sub(first)?;
    u32::try_from(elapsed / ROUND_MILLIS).ok()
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
    let target: Header = get_bounded(client, peer, "head", HEAD_BYTES)?;
    synchronize_to(ledger, client, peer, target)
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
        let block: Block = get(client, peer, &format!("block/{next}"))?;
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
fn to_json(value: impl Serialize) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&value)?)
}
fn route(
    ledger: &mut Ledger,
    key: Option<&SigningKey>,
    cache: &ProposalCache,
    wake: Option<&thread::Thread>,
    r: &mut Request,
) -> Result<Vec<u8>> {
    let raw = r.url().to_owned();
    let path = raw.split('/').collect::<Vec<_>>();
    match (r.method(), path.as_slice()) {
        (&Method::Get, ["", "v1", "head"]) => to_json(ledger.head()?),
        (&Method::Get, ["", "v1", "genesis"]) => to_json(ledger.genesis()),
        (&Method::Get, ["", "v1", "block", h]) => {
            to_json(ledger.block(h.parse()?)?.context("unknown block")?)
        }
        (&Method::Get, ["", "v1", "header", h]) => {
            let header = ledger
                .certified_headers(h.parse()?, 1)?
                .pop()
                .context("unknown block")?;
            to_json(header)
        }
        (&Method::Get, ["", "v1", "headers", start, count]) => {
            to_json(ledger.certified_headers(start.parse()?, count.parse()?)?)
        }
        (&Method::Post, ["", "v1", "receipts"]) => {
            let ids: Vec<Id> = read_body(r.as_reader(), 80 * crate::chain::MAX_BLOCK_TXS)?;
            to_json(ledger.receipts(&ids)?)
        }
        (&Method::Get, ["", "v1", "receipt", hash]) => to_json(ledger.receipt(hash.parse()?)?),
        (&Method::Get, ["", "v1", kind @ ("state" | "registry"), h, key]) => {
            to_json(ledger.path(h.parse()?, key.parse()?, *kind == "registry")?)
        }
        (&Method::Get, ["", "v1", "pending"]) => to_json(ledger.pending()?),
        (&Method::Post, ["", "v1", "submit"]) => {
            let t: SignedTx = read_body(r.as_reader(), json_limit(MAX_TX_BYTES))?;
            let id = ledger.enqueue(&t)?;
            if let Some(leader) = wake {
                leader.unpark();
            }
            to_json(id)
        }
        (&Method::Post, ["", "v1", "submit-batch"]) => {
            let txs: Vec<SignedTx> = read_body(r.as_reader(), json_limit(MAX_BLOCK_BYTES))?;
            let ids = ledger.enqueue_batch(&txs)?;
            if !ids.is_empty()
                && let Some(leader) = wake
            {
                leader.unpark();
            }
            to_json(ids)
        }
        (&Method::Get, ["", "v1", "lock"]) => to_json(ledger.locked()?),
        (&Method::Post, ["", "v1", "prevote"]) => {
            let k = key.context("node has no validator key")?;
            let proposal: RoundProposal = read_body(r.as_reader(), MAX_ROUND_BYTES)?;
            check_clock(ledger, &proposal)?;
            let vote = ledger.prevote(k, &proposal)?;
            cache.remember(proposal)?;
            to_json(vote)
        }
        (&Method::Post, ["", "v1", "precommit-ref"]) => {
            let k = key.context("node has no validator key")?;
            let m: CertificateMessage = read_body(r.as_reader(), json_limit(MAX_CERT_BYTES))?;
            let proposal = cache.find(m.proposal)?;
            check_clock(ledger, &proposal)?;
            let prevotes = PrevoteCertificate {
                round: m.proposal.round,
                votes: m.votes,
            };
            to_json(ledger.precommit_proposal(k, &proposal, &prevotes)?)
        }
        (&Method::Post, ["", "v1", "precommit"]) => {
            let k = key.context("node has no validator key")?;
            let vote: PrecommitRequest = read_body(r.as_reader(), MAX_ROUND_BYTES)?;
            check_clock(ledger, &vote.proposal)?;
            let approval = ledger.precommit(k, &vote)?;
            cache.remember(vote.proposal)?;
            to_json(approval)
        }
        (&Method::Post, ["", "v1", "commit-ref"]) => {
            let m: CertificateMessage = read_body(r.as_reader(), json_limit(MAX_CERT_BYTES))?;
            let proposal = cache.find(m.proposal)?;
            let mut b = proposal.block.clone();
            b.final_round = Some(m.proposal.round);
            b.certificate = m.votes;
            ledger.accept(&b)?;
            to_json(b.header.id()?)
        }
        (&Method::Post, ["", "v1", "commit"]) => {
            let b: Block = read_body(r.as_reader(), MAX_ROUND_BYTES)?;
            ledger.accept(&b)?;
            to_json(b.header.id()?)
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
        let (status, data) = match route(
            &mut ledger,
            key.as_deref(),
            &cache,
            wake.as_ref(),
            &mut request,
        ) {
            Ok(value) => (200, value),
            Err(e) => (
                400,
                serde_json::json!({"error":format!("{e:#}")})
                    .to_string()
                    .into_bytes(),
            ),
        };
        let header = tiny_http::Header::from_bytes("content-type", "application/json")
            .expect("static header");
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
            get_bounded::<Header>(client, peer, "head", HEAD_BYTES)?,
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
        for txs in ask_peers(pair, |peer| get::<Vec<SignedTx>>(client, peer, "pending")) {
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
                get::<Option<LockedBlock>>(client, peer, "lock")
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
        serde_json::to_vec(&proposal)?
    };
    let mine = ledger.prevote(key, &proposal)?;
    let prevotes = collect_votes(
        &current,
        header,
        round,
        Phase::Prevote,
        mine,
        ask_peers(peers, |peer| post_bytes(client, peer, "prevote", &payload)),
    )?;
    let compact = CertificateMessage {
        proposal: reference,
        votes: prevotes.clone(),
    };
    let payload = serde_json::to_vec(&compact)?;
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
        match post_bytes(client, peer, "precommit-ref", &payload) {
            Ok(vote) => Ok(vote),
            Err(_) => {
                let bytes = fallback.get_or_init(|| {
                    serde_json::to_vec(&request).expect("serializing a bounded proposal")
                });
                post_bytes(client, peer, "precommit", bytes)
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
    let payload = serde_json::to_vec(&seal)?;
    let fallback = OnceLock::new();
    ask_peers(
        &recipients.into_iter().collect::<Vec<_>>(),
        |peer| match post_bytes::<Id>(client, peer, "commit-ref", &payload) {
            Ok(id) => Ok(id),
            Err(_) => {
                let bytes = fallback.get_or_init(|| {
                    serde_json::to_vec(&block).expect("serializing a bounded block")
                });
                post_bytes::<Id>(client, peer, "commit", bytes)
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
