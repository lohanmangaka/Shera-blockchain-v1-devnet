//! Bounded HTTP transport for full nodes and header-only clients.
//! Nodes exchange canonical postcard bodies, about half the size of JSON.
//! People and scripts can still use JSON. Limits are set in canonical
//! bytes. JSON spends at most three bytes per canonical byte.
use crate::chain::{MAX_BLOCK_BYTES, MAX_CERT_BYTES};
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{io::Read, net::SocketAddr, thread, time::Duration};
use ureq::{Agent, Body, http::Response};

const TIMEOUT: Duration = Duration::from_secs(5);
/// Time for one large reply over a slow link.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);
/// Pauses between attempts while a connection fails, four minutes in all.
const PAUSES: [u32; 12] = [1, 2, 4, 8, 15, 30, 30, 30, 30, 30, 30, 30];
const PAUSE: Duration = Duration::from_millis(if cfg!(test) { 1 } else { 1000 });
/// Media type of canonical postcard bodies.
pub const CANONICAL: &str = "application/x-shera";
pub(crate) const fn json_limit(canonical: usize) -> usize {
    canonical * 3 + 65536
}
pub(crate) const MAX_ROUND_BYTES: usize = MAX_BLOCK_BYTES + 2 * MAX_CERT_BYTES + 65536;
pub(crate) const MAX_HEADER_BYTES: usize = MAX_CERT_BYTES + 65536;
pub(crate) const HEADERS_PER_PAGE: u64 = 4;
pub(crate) const HANDOFFS_PER_PAGE: u64 = 16;

pub fn agent() -> Agent {
    agent_within(TIMEOUT)
}
/// An agent for large replies over slow links.
pub fn download_agent() -> Agent {
    agent_within(DOWNLOAD_TIMEOUT)
}
pub(crate) fn agent_within(timeout: Duration) -> Agent {
    Agent::config_builder()
        .timeout_connect(Some(TIMEOUT))
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .max_redirects(0)
        .proxy(None)
        .build()
        .into()
}
/// Make a request again while the connection fails. A refusal or a reply that
/// does not check out is final.
pub fn patiently<T>(mut request: impl FnMut() -> Result<T>) -> Result<T> {
    for pause in PAUSES {
        match request() {
            Err(e) if dropped(&e) => {
                eprintln!("{e:#}. Trying again in {pause} s.");
                thread::sleep(PAUSE * pause);
            }
            result => return result,
        }
    }
    request()
}
fn dropped(e: &anyhow::Error) -> bool {
    e.chain()
        .any(|cause| cause.is::<ureq::Error>() || cause.is::<std::io::Error>())
}
/// The body of a successful reply. A refusal is an error with the peer's reason.
pub(crate) fn accepted(response: Response<Body>) -> Result<impl Read> {
    #[derive(Deserialize)]
    struct Refusal {
        error: String,
    }
    let status = response.status();
    let body = response.into_body().into_reader();
    if status.is_success() {
        return Ok(body);
    }
    let reason = match read_body::<Refusal>(body, 4096) {
        Ok(refusal) => refusal.error,
        Err(_) => status.to_string(),
    };
    let reason: String = reason.chars().filter(|c| !c.is_control()).collect();
    bail!("the peer refused: {reason}")
}
pub(crate) fn url(peer: &str, path: &str) -> Result<String> {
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
fn read_limited(r: impl Read, max: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    r.take(max as u64 + 1).read_to_end(&mut data)?;
    ensure!(data.len() <= max, "RPC body exceeds byte limit");
    Ok(data)
}
/// Read a JSON body of at most `max` bytes.
pub(crate) fn read_body<T: DeserializeOwned>(r: impl Read, max: usize) -> Result<T> {
    Ok(serde_json::from_slice(&read_limited(r, max)?)?)
}
/// Read a canonical body of at most `max` bytes.
pub(crate) fn read_canonical<T: DeserializeOwned>(r: impl Read, max: usize) -> Result<T> {
    crate::types::decode(&read_limited(r, max)?)
}
/// Response limits for requests whose reply is one vote or one identifier.
fn reply_limit(path: &str) -> usize {
    match path {
        "prevote" | "precommit" | "precommit-ref" => 8192,
        "commit" | "commit-ref" => 128,
        _ => MAX_ROUND_BYTES,
    }
}

pub fn get<T: DeserializeOwned>(client: &Agent, peer: &str, path: &str) -> Result<T> {
    get_bounded(client, peer, path, json_limit(MAX_ROUND_BYTES))
}
/// GET a JSON reply of at most `max` bytes.
pub fn get_bounded<T: DeserializeOwned>(
    client: &Agent,
    peer: &str,
    path: &str,
    max: usize,
) -> Result<T> {
    let response = client.get(url(peer, path)?).call()?;
    read_body(accepted(response)?, max)
}
/// GET a canonical reply of at most `max` bytes.
pub fn fetch<T: DeserializeOwned>(client: &Agent, peer: &str, path: &str, max: usize) -> Result<T> {
    let response = client
        .get(url(peer, path)?)
        .header("accept", CANONICAL)
        .call()?;
    read_canonical(accepted(response)?, max)
}
/// POST JSON and read a JSON reply.
pub fn post<T: DeserializeOwned>(
    client: &Agent,
    peer: &str,
    path: &str,
    value: &impl Serialize,
) -> Result<T> {
    let response = client
        .post(url(peer, path)?)
        .header("content-type", "application/json")
        .send(&serde_json::to_vec(value)?[..])?;
    read_body(accepted(response)?, json_limit(reply_limit(path)))
}
/// POST a canonical value and read a canonical reply.
pub fn send<T: DeserializeOwned>(
    client: &Agent,
    peer: &str,
    path: &str,
    value: &impl Serialize,
) -> Result<T> {
    send_bytes(client, peer, path, &crate::types::encode(value)?)
}
/// POST canonical bytes that the caller encoded once for several peers.
pub fn send_bytes<T: DeserializeOwned>(
    client: &Agent,
    peer: &str,
    path: &str,
    data: &[u8],
) -> Result<T> {
    let response = client
        .post(url(peer, path)?)
        .header("content-type", CANONICAL)
        .header("accept", CANONICAL)
        .send(data)?;
    read_canonical(accepted(response)?, reply_limit(path))
}
