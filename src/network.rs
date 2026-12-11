//! Peer synchronization, certificate collection and versioned JSON RPC.
use std::{
    collections::BTreeMap,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use ed25519_dalek::SigningKey;
use serde::{Serialize, de::DeserializeOwned};
use tiny_http::{Method, Request, Response, Server};
use ureq::Agent;

use crate::{
    chain::{
        Approval, Block, CertifiedHeader, Genesis, Header, LockedBlock, MAX_BLOCK_BYTES,
        MAX_TX_BYTES, Phase, PrecommitRequest, PrevoteCertificate, RoundProposal, SignedTx,
    },
    ledger::Ledger,
    types::{Id, public},
};

const TIMEOUT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(500);
const MAX_PEERS: usize = 32;
const CLOCK_SKEW: u64 = 3;
const ROUND_SECONDS: u64 = 12;
const MAX_ROUND_BYTES: usize = MAX_BLOCK_BYTES + 65536;

fn active_round(parent: &Header, g: &Genesis, time: u64) -> Option<u32> {
    let first = parent.time.checked_add(g.block_seconds.max(1))?;
    let elapsed = time.checked_sub(first)?;
    u32::try_from(elapsed / ROUND_SECONDS).ok()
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
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
pub fn agent() -> Agent {
    Agent::config_builder()
        .timeout_global(Some(TIMEOUT))
        .max_redirects(0)
        .proxy(None)
        .build()
        .into()
}
fn url(peer: &str, path: &str) -> Result<String> {
    let authority = peer
        .strip_prefix("http://")
        .unwrap_or(peer)
        .trim_end_matches('/');
    ensure!(
        authority.parse::<SocketAddr>().is_ok(),
        "peer must be a numeric IP and port"
    );
    Ok(format!("http://{authority}/v1/{path}"))
}
fn read_body<T: DeserializeOwned>(r: impl Read, max: usize) -> Result<T> {
    let mut data = Vec::new();
    r.take(max as u64 + 1).read_to_end(&mut data)?;
    ensure!(data.len() <= max, "RPC body exceeds byte limit");
    Ok(serde_json::from_slice(&data)?)
}
pub fn get<T: DeserializeOwned>(client: &Agent, peer: &str, path: &str) -> Result<T> {
    let response = client.get(url(peer, path)?).call()?;
    read_body(response.into_body().into_reader(), MAX_ROUND_BYTES)
}
pub fn post<T: DeserializeOwned>(
    client: &Agent,
    peer: &str,
    path: &str,
    value: &impl Serialize,
) -> Result<T> {
    let data = serde_json::to_vec(value)?;
    let request = client
        .post(url(peer, path)?)
        .header("content-type", "application/json");
    match request.send(&data) {
        Ok(r) => read_body(r.into_body().into_reader(), MAX_ROUND_BYTES),
        Err(e) => Err(e.into()),
    }
}
pub fn synchronize(ledger: &mut Ledger, client: &Agent, peer: &str) -> Result<Header> {
    let target: Header = get(client, peer, "head")?;
    ensure!(
        target.genesis == ledger.id(),
        "peer has a different genesis"
    );
    let mut local = ledger.head()?;
    while local.height < target.height {
        let next = local.anchor()?.height;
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

fn to_json(value: impl Serialize) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&value)?)
}
fn route(db: &Path, key: Option<&SigningKey>, r: &mut Request) -> Result<Vec<u8>> {
    let raw = r.url().to_owned();
    let path = raw.split('/').collect::<Vec<_>>();
    let mut ledger = Ledger::open(db)?;
    match (r.method(), path.as_slice()) {
        (&Method::Get, ["", "v1", "head"]) => to_json(ledger.head()?),
        (&Method::Get, ["", "v1", "genesis"]) => to_json(ledger.genesis()),
        (&Method::Get, ["", "v1", "block", h]) => {
            to_json(ledger.block(h.parse()?)?.context("unknown block")?)
        }
        (&Method::Get, ["", "v1", "header", h]) => {
            let b = ledger.block(h.parse()?)?.context("unknown block")?;
            to_json(CertifiedHeader::try_from(&b)?)
        }
        (&Method::Get, ["", "v1", "receipt", hash]) => to_json(ledger.receipt(hash.parse()?)?),
        (&Method::Get, ["", "v1", kind @ ("state" | "registry"), h, key]) => {
            to_json(ledger.path(h.parse()?, key.parse()?, *kind == "registry")?)
        }
        (&Method::Get, ["", "v1", "pending"]) => to_json(ledger.pending()?),
        (&Method::Post, ["", "v1", "submit"]) => {
            let t: SignedTx = read_body(r.as_reader(), MAX_TX_BYTES)?;
            to_json(ledger.enqueue(&t)?)
        }
        (&Method::Get, ["", "v1", "lock"]) => to_json(ledger.locked()?),
        (&Method::Post, ["", "v1", "prevote"]) => {
            let k = key.context("node has no validator key")?;
            let proposal: RoundProposal = read_body(r.as_reader(), MAX_ROUND_BYTES)?;
            check_clock(&ledger, &proposal)?;
            to_json(ledger.prevote(k, &proposal)?)
        }
        (&Method::Post, ["", "v1", "precommit"]) => {
            let k = key.context("node has no validator key")?;
            let vote: PrecommitRequest = read_body(r.as_reader(), MAX_ROUND_BYTES)?;
            check_clock(&ledger, &vote.proposal)?;
            to_json(ledger.precommit(k, &vote)?)
        }
        (&Method::Post, ["", "v1", "commit"]) => {
            let b: Block = read_body(r.as_reader(), MAX_BLOCK_BYTES)?;
            ledger.accept(&b)?;
            to_json(b.header.id()?)
        }
        _ => bail!("unknown RPC route"),
    }
}
fn worker(server: Arc<Server>, db: PathBuf, key: Option<Arc<SigningKey>>) {
    for mut request in server.incoming_requests() {
        let (status, data) = match route(&db, key.as_deref(), &mut request) {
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
) -> Result<()> {
    ensure!(peers.len() <= MAX_PEERS, "too many peers");
    for peer in &peers {
        url(peer, "head")?;
    }
    let mut ledger = Ledger::open(db)?;
    if let Some(k) = &key {
        ledger.genesis().check_validator(public(k))?;
    }
    let server = Arc::new(Server::http(bind).map_err(|e| anyhow!("binding {bind}: {e}"))?);
    println!(
        "Shera {} listening at http://{}",
        ledger.genesis().chain_id,
        server.server_addr()
    );
    let key = key.map(Arc::new);
    for _ in 0..4 {
        let (server, db, key) = (server.clone(), db.to_owned(), key.clone());
        thread::spawn(move || worker(server, db, key));
    }
    let client = agent();
    let mut last_error = None;
    loop {
        if let Err(e) = tick(&mut ledger, &client, &peers, key.as_deref()) {
            let current = format!("{e:#}");
            if last_error.as_ref() != Some(&current) {
                eprintln!("{current}");
                last_error = Some(current);
            }
        } else {
            last_error = None;
        }
        thread::sleep(POLL);
    }
}
fn tick(
    ledger: &mut Ledger,
    client: &Agent,
    peers: &[String],
    key: Option<&SigningKey>,
) -> Result<()> {
    for peer in peers {
        let _ = synchronize(ledger, client, peer);
    }
    let Some(key) = key else { return Ok(()) };
    let head = ledger.head()?;
    let time = now()?;
    let Some(round) = active_round(&head, ledger.genesis(), time) else {
        return Ok(());
    };
    if ledger.genesis().leader(head.anchor()?.height, round) != public(key) {
        return Ok(());
    }
    for txs in ask_peers(peers, |peer| get::<Vec<SignedTx>>(client, peer, "pending")) {
        for tx in txs {
            let _ = ledger.enqueue(&tx);
        }
    }
    if ledger.genesis().validators.len() == 1 && ledger.pending()?.is_empty() {
        return Ok(());
    }
    // A later proposer carries the highest justified lock it can obtain from the quorum.
    let mut locks = ask_peers(peers, |peer| {
        get::<Option<LockedBlock>>(client, peer, "lock")
    });
    locks.push(ledger.locked()?);
    let carry = locks
        .into_iter()
        .flatten()
        .filter(|locked| {
            locked.prevotes.round < round && locked.verify(&head, ledger.genesis()).is_ok()
        })
        .max_by_key(|locked| locked.prevotes.round);
    if ledger.head()? != head || active_round(&head, ledger.genesis(), now()?) != Some(round) {
        return Ok(());
    }
    let proposal = ledger.propose(key, round, time, carry)?;
    let header = &proposal.block.header;
    let mine = ledger.prevote(key, &proposal)?;
    let prevotes = collect_votes(
        ledger.genesis(),
        header,
        round,
        Phase::Prevote,
        mine,
        ask_peers(peers, |peer| post(client, peer, "prevote", &proposal)),
    )?;
    let request = PrecommitRequest {
        proposal,
        prevotes: PrevoteCertificate {
            round,
            votes: prevotes,
        },
    };
    let mine = ledger.precommit(key, &request)?;
    let votes = ask_peers(peers, |peer| post(client, peer, "precommit", &request));
    let mut block = request.proposal.block;
    block.certificate = collect_votes(
        ledger.genesis(),
        &block.header,
        round,
        Phase::Precommit,
        mine,
        votes,
    )?;
    block.final_round = Some(round);
    ledger.accept(&block)?;
    ask_peers(peers, |peer| post::<Id>(client, peer, "commit", &block));
    Ok(())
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
    g: &Genesis,
    h: &Header,
    round: u32,
    phase: Phase,
    mine: Approval,
    received: Vec<Approval>,
) -> Result<Vec<Approval>> {
    let mut votes = BTreeMap::from([(mine.key, mine)]);
    let message = h.vote_message(round, phase)?;
    for vote in received {
        if g.check_validator(vote.key).is_ok() && vote.verify(message).is_ok() {
            votes.insert(vote.key, vote);
        }
    }
    let votes: Vec<_> = votes.into_values().collect();
    g.verify_votes(h, round, phase, &votes)?;
    Ok(votes)
}
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightClient {
    pub genesis: Genesis,
    pub genesis_hash: Id,
    pub header: Header,
}
impl LightClient {
    pub fn new(genesis: Genesis) -> Result<Self> {
        let db = Ledger::initialize(Path::new(":memory:"), genesis.clone())?;
        let header = db.head()?;
        Ok(Self {
            genesis,
            genesis_hash: header.id()?,
            header,
        })
    }
    pub fn update(&mut self, client: &Agent, peer: &str) -> Result<()> {
        let remote: Header = get(client, peer, "head")?;
        ensure!(
            remote.genesis == self.genesis.id()?,
            "peer has a different genesis"
        );
        while self.header.height < remote.height {
            let height = self.header.anchor()?.height;
            let next: CertifiedHeader = get(client, peer, &format!("header/{height}"))?;
            next.verify(&self.header, &self.genesis)?;
            self.header = next.header;
        }
        if self.header.height == remote.height {
            ensure!(self.header == remote, "peer reported a conflicting tip");
        }
        Ok(())
    }
    pub fn value(
        &self,
        client: &Agent,
        peer: &str,
        key: Id,
        registry: bool,
    ) -> Result<Option<Vec<u8>>> {
        let k = if registry { "registry" } else { "state" };
        let path: crate::merkle::Path =
            get(client, peer, &format!("{k}/{}/{key}", self.header.height))?;
        ensure!(path.key == key, "peer proved a different key");
        let root = if registry {
            self.header.registry_root
        } else {
            self.header.state_root
        };
        Ok(path.verify(root)?.map(<[u8]>::to_vec))
    }
}
