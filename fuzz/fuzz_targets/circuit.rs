//! Private template source reaches every validator in a deploy
//! transaction. Compiling it must never panic.
#![no_main]
use crt_zkvm::circuit;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(source) = std::str::from_utf8(data) {
        let _ = circuit::compile(source, &|_| anyhow::bail!("no other templates"));
    }
});
