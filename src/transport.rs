//! Bounded JSON transport for full nodes and header-only clients.
//! Limits are set from canonical sizes. JSON spends at most three bytes per
//! canonical byte, mostly on hex identifiers and proofs.
use crate::chain::{MAX_BLOCK_BYTES, MAX_CERT_BYTES};
use anyhow::{Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use std::{io::Read, net::SocketAddr, time::Duration};
use ureq::Agent;
const TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const fn json_limit(canonical: usize) -> usize {
    canonical * 3 + 65536
}
pub(crate) const MAX_ROUND_BYTES: usize = json_limit(MAX_BLOCK_BYTES + 2 * MAX_CERT_BYTES);
pub(crate) const MAX_HEADER_BYTES: usize = json_limit(MAX_CERT_BYTES);
pub(crate) const HEADERS_PER_PAGE: u64 = 4;

pub fn agent() -> Agent {
    Agent::config_builder()
        .timeout_global(Some(TIMEOUT))
        .max_redirects(0)
        .proxy(None)
        .build()
        .into()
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
pub(crate) fn read_body<T: DeserializeOwned>(r: impl Read, max: usize) -> Result<T> {
    let mut data = Vec::new();
    r.take(max as u64 + 1).read_to_end(&mut data)?;
    ensure!(data.len() <= max, "RPC body exceeds byte limit");
    Ok(serde_json::from_slice(&data)?)
}
pub fn get<T: DeserializeOwned>(client: &Agent, peer: &str, path: &str) -> Result<T> {
    get_bounded(client, peer, path, MAX_ROUND_BYTES)
}
pub fn get_bounded<T: DeserializeOwned>(
    client: &Agent,
    peer: &str,
    path: &str,
    max: usize,
) -> Result<T> {
    let response = client.get(url(peer, path)?).call()?;
    read_body(response.into_body().into_reader(), max)
}
pub fn post<T: DeserializeOwned>(
    client: &Agent,
    peer: &str,
    path: &str,
    value: &impl Serialize,
) -> Result<T> {
    post_bytes(client, peer, path, &serde_json::to_vec(value)?)
}
pub fn post_bytes<T: DeserializeOwned>(
    client: &Agent,
    peer: &str,
    path: &str,
    data: &[u8],
) -> Result<T> {
    // These responses contain one registered vote or one identifier. Do
    // not allocate a block-sized buffer per peer during quorum collection.
    let response_limit = match path {
        "prevote" | "precommit" | "precommit-ref" => 8192,
        "commit" | "commit-ref" => 128,
        _ => MAX_ROUND_BYTES,
    };
    let request = client
        .post(url(peer, path)?)
        .header("content-type", "application/json");
    match request.send(data) {
        Ok(r) => read_body(r.into_body().into_reader(), response_limit),
        Err(e) => Err(e.into()),
    }
}
