//! Reversible entropy coding of public FN-DSA-512 signatures only.
//! Reuse the scheme's codec for the polynomial. Never touch the signer,
//! random coins, salt, nor any verification arithmetic.
use anyhow::{Context, Result, ensure};
use fn_dsa_comm::codec::{comp_decode, comp_encode};

use crate::auth::{FN_DSA_SIGNATURE_BYTES, Scheme, Signature};

const PREFIX: usize = 41; // header and nonce
const N: usize = 512;
// CDF of floor(abs(coefficient) / 32) in 14 bits. Quantized half-normal
// with sigma 165 and at least one slot per bucket, through magnitude 840.
// The remaining six bits (sign and low five) have uniform frequencies.
const CDF: [u32; 28] = [
    0, 2474, 4903, 7158, 9174, 10910, 12350, 13501, 14387, 15044, 15513, 15835, 16049, 16185,
    16269, 16319, 16347, 16363, 16371, 16375, 16377, 16378, 16379, 16380, 16381, 16382, 16383,
    16384,
];
const SCALE: u32 = 20;
const LOWER: u32 = 1 << 23;

// One byte-renormalized rANS stream for the whole set. Add in reverse
// committee order. The last four bytes are the decoder's initial state.
pub(super) struct Encoder {
    state: u32,
    stack: Vec<u8>,
}
impl Encoder {
    pub fn new() -> Self {
        Self {
            state: LOWER,
            stack: Vec::new(),
        }
    }
    pub fn push(&mut self, signature: &Signature) -> Result<()> {
        ensure!(
            signature.scheme() == Scheme::FnDsa512,
            "wrong polynomial scheme"
        );
        let (prefix, poly) = signature.raw().split_at(PREFIX);
        let mut coeffs = [0i16; N];
        ensure!(comp_decode(poly, &mut coeffs), "invalid FN-DSA polynomial");
        for c in coeffs.into_iter().rev() {
            let m = u32::from(c.unsigned_abs());
            let high = (m >> 5) as usize;
            let low = (m & 31) * 2 + u32::from(c < 0);
            let freq = CDF[high + 1] - CDF[high];
            let start = 64 * CDF[high] + low * freq;
            while self.state >= ((LOWER >> SCALE) * 256) * freq {
                self.stack.push(self.state as u8);
                self.state >>= 8;
            }
            self.state = ((self.state / freq) << SCALE) + self.state % freq + start;
        }
        self.stack.extend_from_slice(prefix);
        Ok(())
    }
    pub fn finish(mut self) -> Vec<u8> {
        self.stack.extend_from_slice(&self.state.to_le_bytes());
        self.stack
    }
}

pub(super) struct Decoder<'a> {
    state: u32,
    stack: &'a [u8],
}
impl<'a> Decoder<'a> {
    pub fn new(bytes: &'a [u8]) -> Result<Self> {
        let (stack, state) = bytes
            .split_last_chunk::<4>()
            .map(|(s, b)| (b, s))
            .context("missing rANS state")?;
        let state = u32::from_le_bytes(*state);
        ensure!((LOWER..LOWER * 256).contains(&state), "invalid rANS state");
        Ok(Self { state, stack })
    }
    pub fn pop(&mut self) -> Result<Signature> {
        let (prefix, rest) = self
            .stack
            .split_last_chunk::<PREFIX>()
            .context("short FN-DSA header")?;
        self.stack = rest;
        let mut coeffs = [0i16; N];
        for c in &mut coeffs {
            let slot = self.state & ((1 << SCALE) - 1);
            let high = CDF.partition_point(|&base| base <= (slot >> 6)) - 1;
            let freq = CDF[high + 1] - CDF[high];
            let relative = slot - CDF[high] * 64;
            let low = relative / freq;
            let m = (high as i16) * 32 + (low >> 1) as i16;
            ensure!(low & 1 == 0 || m != 0, "negative zero");
            *c = if low & 1 == 0 { m } else { -m };
            self.state = freq * (self.state >> SCALE) + relative % freq;
            while self.state < LOWER {
                let (&byte, rest) = self.stack.split_last().context("truncated rANS stream")?;
                self.stack = rest;
                self.state = (self.state << 8) | u32::from(byte);
            }
        }
        let mut raw = [0u8; FN_DSA_SIGNATURE_BYTES];
        raw[..PREFIX].copy_from_slice(prefix);
        ensure!(
            comp_encode(&coeffs, &mut raw[PREFIX..]),
            "invalid recovered polynomial"
        );
        Signature::from_raw(Scheme::FnDsa512, &raw)
    }
    pub fn finish(self) -> Result<()> {
        ensure!(
            self.state == LOWER && self.stack.is_empty(),
            "unused rANS data"
        );
        Ok(())
    }
}
