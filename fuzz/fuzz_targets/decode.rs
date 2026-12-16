//! Peers send canonical bytes. Decoding them must never panic, and every
//! value a node accepts must encode, decode again and keep its encoding,
//! in both the canonical form and JSON.
#![no_main]
use crt_zkvm::{
    chain::{Block, Header, RoundProposal, SignedTx},
    types::{decode, encode},
};
use libfuzzer_sys::fuzz_target;
use serde::{Serialize, de::DeserializeOwned};

fn round_trip<T: Serialize + DeserializeOwned>(data: &[u8]) {
    let Ok(value) = decode::<T>(data) else {
        return;
    };
    let canonical = encode(&value).expect("a decoded value encodes");
    let again: T = decode(&canonical).expect("an encoded value decodes");
    assert_eq!(
        encode(&again).unwrap(),
        canonical,
        "canonical encoding drifts"
    );
    let json = serde_json::to_vec(&value).expect("a decoded value has JSON");
    let back: T = serde_json::from_slice(&json).expect("JSON from a decoded value parses");
    assert_eq!(encode(&back).unwrap(), canonical, "JSON loses information");
}

fuzz_target!(|data: &[u8]| {
    let Some((&kind, rest)) = data.split_first() else {
        return;
    };
    match kind % 4 {
        0 => round_trip::<SignedTx>(rest),
        1 => round_trip::<Block>(rest),
        2 => round_trip::<RoundProposal>(rest),
        _ => round_trip::<Header>(rest),
    }
});
