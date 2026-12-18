//! Post-quantum signatures and canonical key fingerprints for the Shera wire
//! protocol. A key signs with ML-DSA-44 (FIPS 204) or FN-DSA-512 (Falcon,
//! pending FIPS 206). The byte length of a key or signature identifies its
//! scheme, so ML-DSA-44 encodings are unchanged. An FN-DSA-512 signature is
//! 666 bytes instead of 2,420.
use std::{
    fmt,
    sync::{Arc, Mutex, OnceLock, PoisonError},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use fn_dsa::{
    DomainContext, FN_DSA_LOGN_512, HASH_ID_RAW, KeyPairGenerator, KeyPairGenerator512,
    SigningKey as _, SigningKey512, VerifyingKey as _, VerifyingKey512, sign_key_size,
    signature_size, vrfy_key_size,
};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa44, Seed, VerifyingKey};
use rand_core::{CryptoRng, OsRng, RngCore};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::types::{Id, hash};

/// The largest public key, an ML-DSA-44 key.
pub const PUBLIC_KEY_BYTES: usize = 1312;
/// The largest signature, an ML-DSA-44 signature.
pub const SIGNATURE_BYTES: usize = 2420;
pub const FN_DSA_PUBLIC_KEY_BYTES: usize = vrfy_key_size(FN_DSA_LOGN_512);
pub const FN_DSA_SIGNATURE_BYTES: usize = signature_size(FN_DSA_LOGN_512);
pub const MAX_APPROVAL_BYTES: usize = (PUBLIC_KEY_BYTES + SIGNATURE_BYTES).div_ceil(3) * 4 + 160;
pub const MAX_VOTE_BYTES: usize = SIGNATURE_BYTES.div_ceil(3) * 4 + 128;
const CONTEXT: &[u8] = b"Shera protocol 2";
const FN_DSA_CONTEXT: DomainContext<'static> = DomainContext(b"Shera protocol 4 FN-DSA-512");
const KEY_LENGTHS: &[usize] = &[PUBLIC_KEY_BYTES, FN_DSA_PUBLIC_KEY_BYTES];
const SIGNATURE_LENGTHS: &[usize] = &[SIGNATURE_BYTES, FN_DSA_SIGNATURE_BYTES];

/// A post-quantum signature scheme. Every key belongs to exactly one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Scheme {
    /// FIPS 204 ML-DSA-44: 1,312-byte keys and 2,420-byte signatures.
    MlDsa44,
    /// FN-DSA-512 (Falcon): 897-byte keys and 666-byte signatures. New
    /// wallets and validators use it to keep transactions small.
    #[default]
    FnDsa512,
}
impl Scheme {
    pub fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ml-dsa-44",
            Self::FnDsa512 => "fn-dsa-512",
        }
    }
    pub fn parse(name: &str) -> Result<Self> {
        match name {
            "ml-dsa-44" => Ok(Self::MlDsa44),
            "fn-dsa-512" => Ok(Self::FnDsa512),
            _ => bail!("unknown signature scheme {name}; use ml-dsa-44 or fn-dsa-512"),
        }
    }
    pub fn signature_bytes(self) -> usize {
        match self {
            Self::MlDsa44 => SIGNATURE_BYTES,
            Self::FnDsa512 => FN_DSA_SIGNATURE_BYTES,
        }
    }
    fn of_key(len: usize) -> Option<Self> {
        match len {
            PUBLIC_KEY_BYTES => Some(Self::MlDsa44),
            FN_DSA_PUBLIC_KEY_BYTES => Some(Self::FnDsa512),
            _ => None,
        }
    }
}

/// A deterministic stream for FN-DSA key generation and signing, keyed by
/// secret material.
struct Stream(blake3::OutputReader);
impl Stream {
    fn new(domain: &str, parts: &[&[u8]]) -> Self {
        let mut h = blake3::Hasher::new_derive_key(domain);
        for p in parts {
            h.update(&(p.len() as u64).to_le_bytes());
            h.update(p);
        }
        Self(h.finalize_xof())
    }
}
impl RngCore for Stream {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0; 4];
        self.0.fill(&mut bytes);
        u32::from_le_bytes(bytes)
    }
    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.0.fill(&mut bytes);
        u64::from_le_bytes(bytes)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill(dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.0.fill(dest);
        Ok(())
    }
}
impl CryptoRng for Stream {}

enum Secret {
    MlDsa44(Box<ml_dsa::SigningKey<MlDsa44>>),
    FnDsa512 {
        seed: Zeroizing<[u8; 32]>,
        /// Decoded once. Signing needs exclusive access to its buffers.
        key: Mutex<Box<SigningKey512>>,
    },
}

/// The expanded signing key stays local. Only its versioned seed is exported.
pub struct SigningKey {
    secret: Secret,
    public: PublicKey,
}
impl SigningKey {
    /// An ML-DSA-44 key, as in every wallet file before FN-DSA-512.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self::from_seed_with(Scheme::MlDsa44, seed)
    }
    pub fn from_seed_with(scheme: Scheme, seed: &[u8; 32]) -> Self {
        match scheme {
            Scheme::MlDsa44 => {
                let seed = Zeroizing::new(Seed::from(*seed));
                let inner = ml_dsa::SigningKey::<MlDsa44>::from_seed(&seed);
                let verifier = inner.verifying_key();
                let bytes: [u8; PUBLIC_KEY_BYTES] = verifier.encode().into();
                let public = PublicKey::with_decoded(
                    Scheme::MlDsa44,
                    Box::new(bytes),
                    Decoded::MlDsa44(Box::new(verifier)),
                );
                Self {
                    secret: Secret::MlDsa44(Box::new(inner)),
                    public,
                }
            }
            Scheme::FnDsa512 => {
                let mut sign_key = Zeroizing::new([0u8; sign_key_size(FN_DSA_LOGN_512)]);
                let mut vrfy_key = [0u8; FN_DSA_PUBLIC_KEY_BYTES];
                let mut stream = Stream::new("Shera v4 FN-DSA-512 key generation", &[seed]);
                KeyPairGenerator512::default().keygen(
                    FN_DSA_LOGN_512,
                    &mut stream,
                    sign_key.as_mut(),
                    &mut vrfy_key,
                );
                let key = SigningKey512::decode(sign_key.as_ref())
                    .expect("a freshly generated FN-DSA-512 key decodes");
                let verifier = VerifyingKey512::decode(&vrfy_key).map(Box::new);
                let public = PublicKey::with_decoded(
                    Scheme::FnDsa512,
                    Box::new(vrfy_key),
                    Decoded::FnDsa512(verifier),
                );
                Self {
                    secret: Secret::FnDsa512 {
                        seed: Zeroizing::new(*seed),
                        key: Mutex::new(Box::new(key)),
                    },
                    public,
                }
            }
        }
    }
    /// A new ML-DSA-44 key.
    pub fn generate() -> Result<Self> {
        Self::generate_with(Scheme::MlDsa44)
    }
    pub fn generate_with(scheme: Scheme) -> Result<Self> {
        let mut seed = Zeroizing::new([0; 32]);
        OsRng
            .try_fill_bytes(seed.as_mut())
            .map_err(|e| anyhow!("OS entropy unavailable: {e}"))?;
        Ok(Self::from_seed_with(scheme, &seed))
    }
    pub fn scheme(&self) -> Scheme {
        self.public.scheme()
    }
    pub fn export_seed(&self) -> Zeroizing<[u8; 32]> {
        match &self.secret {
            Secret::MlDsa44(inner) => Zeroizing::new(inner.to_seed().into()),
            Secret::FnDsa512 { seed, .. } => seed.clone(),
        }
    }
    pub fn verifying_key(&self) -> &PublicKey {
        &self.public
    }
    pub fn sign(&self, msg: Id) -> Signature {
        match &self.secret {
            Secret::MlDsa44(inner) => {
                // The FIPS 204 deterministic signing variant preserves repeatable approvals after restart.
                let signature = inner
                    .expanded_key()
                    .sign_deterministic(&msg.0, CONTEXT)
                    .expect("the protocol context fits the FIPS 204 limit");
                let bytes: [u8; SIGNATURE_BYTES] = signature.encode().into();
                Signature(Arc::new(bytes))
            }
            Secret::FnDsa512 { seed, key } => {
                // Randomness derived from the secret seed and the message keeps
                // approvals repeatable, as with ML-DSA, and never repeats for
                // two different messages.
                let mut stream =
                    Stream::new("Shera v4 FN-DSA-512 signing", &[seed.as_ref(), &msg.0]);
                let mut signature = vec![0u8; FN_DSA_SIGNATURE_BYTES];
                key.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .sign(
                        &mut stream,
                        &FN_DSA_CONTEXT,
                        &HASH_ID_RAW,
                        &msg.0,
                        &mut signature,
                    )
                    .expect("a decoded FN-DSA-512 key signs");
                Signature(signature.into())
            }
        }
    }
}

enum Decoded {
    MlDsa44(Box<VerifyingKey<MlDsa44>>),
    /// None when the bytes are not a valid FN-DSA-512 key.
    FnDsa512(Option<Box<VerifyingKey512>>),
}
struct VerificationData {
    scheme: Scheme,
    bytes: Box<[u8]>,
    id: Id,
    decoded: OnceLock<Decoded>,
}

#[derive(Clone)]
pub struct PublicKey(Arc<VerificationData>);
impl PublicKey {
    fn new(scheme: Scheme, bytes: Box<[u8]>) -> Self {
        let domain = match scheme {
            Scheme::MlDsa44 => "Shera v2 ML-DSA-44 public key",
            Scheme::FnDsa512 => "Shera v4 FN-DSA-512 public key",
        };
        let id = hash(domain, &[&bytes]);
        Self(Arc::new(VerificationData {
            scheme,
            bytes,
            id,
            decoded: OnceLock::new(),
        }))
    }
    fn with_decoded(scheme: Scheme, bytes: Box<[u8]>, decoded: Decoded) -> Self {
        let key = Self::new(scheme, bytes);
        let _ = key.0.decoded.set(decoded);
        key
    }
    fn from_bytes(bytes: Box<[u8]>) -> Result<Self> {
        let scheme =
            Scheme::of_key(bytes.len()).context("public key matches no signature scheme")?;
        Ok(Self::new(scheme, bytes))
    }
    pub fn id(&self) -> Id {
        self.0.id
    }
    pub fn scheme(&self) -> Scheme {
        self.0.scheme
    }
    fn decoded(&self) -> &Decoded {
        self.0.decoded.get_or_init(|| match self.0.scheme {
            Scheme::MlDsa44 => {
                let bytes: [u8; PUBLIC_KEY_BYTES] = self.0.bytes[..]
                    .try_into()
                    .expect("the scheme fixes the key length");
                Decoded::MlDsa44(Box::new(VerifyingKey::decode(&EncodedVerifyingKey::<
                    MlDsa44,
                >::from(
                    bytes
                ))))
            }
            Scheme::FnDsa512 => {
                Decoded::FnDsa512(VerifyingKey512::decode(&self.0.bytes).map(Box::new))
            }
        })
    }
    // Admission and block execution often see the same wallet signature.
    // Memoize only the cryptographic predicate, never wallet authority,
    // membership, a nonce, or a state transition. Consensus votes stay separate.
    #[cfg(feature = "node")]
    pub(crate) fn verify_wallet(&self, msg: Id, signature: &Signature) -> Result<()> {
        use std::collections::HashSet;
        static VERIFIED: OnceLock<Mutex<HashSet<Id>>> = OnceLock::new();
        let cache = VERIFIED.get_or_init(Mutex::default);
        let entry = hash(
            "Shera local wallet signature verification",
            &[CONTEXT, &self.0.bytes, &msg.0, &signature.0],
        );
        if cache.lock().is_ok_and(|set| set.contains(&entry)) {
            return Ok(());
        }
        self.verify(msg, signature)?;
        if let Ok(mut set) = cache.lock() {
            // About two full pending pools, so admission results survive until replay.
            if set.len() >= 16_384 {
                set.clear();
            }
            set.insert(entry);
        }
        Ok(())
    }
    pub fn verify(&self, msg: Id, signature: &Signature) -> Result<()> {
        ensure!(
            signature.0.len() == self.0.scheme.signature_bytes(),
            "signature belongs to another scheme than its key"
        );
        match self.decoded() {
            Decoded::MlDsa44(key) => {
                let bytes: [u8; SIGNATURE_BYTES] = signature.0[..]
                    .try_into()
                    .context("invalid ML-DSA-44 signature length")?;
                let encoded = EncodedSignature::<MlDsa44>::from(bytes);
                let signature = ml_dsa::Signature::<MlDsa44>::decode(&encoded)
                    .context("invalid ML-DSA-44 signature encoding")?;
                ensure!(
                    key.verify_with_context(&msg.0, CONTEXT, &signature),
                    "invalid ML-DSA-44 signature"
                );
            }
            Decoded::FnDsa512(key) => {
                let key = key.as_ref().context("invalid FN-DSA-512 public key")?;
                ensure!(
                    key.verify(&signature.0, &FN_DSA_CONTEXT, &HASH_ID_RAW, &msg.0),
                    "invalid FN-DSA-512 signature"
                );
            }
        }
        Ok(())
    }
}
impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.bytes == other.0.bytes
    }
}
impl Eq for PublicKey {}
impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PublicKey").field(&self.id()).finish()
    }
}
impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&STANDARD_NO_PAD.encode(&self.0.bytes))
    }
}
impl Serialize for PublicKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.collect_str(self)
        } else {
            s.serialize_bytes(&self.0.bytes)
        }
    }
}
impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::from_bytes(read_bytes(d, KEY_LENGTHS)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Signature(Arc<[u8]>);
impl Signature {
    pub(crate) fn raw(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn from_raw(scheme: Scheme, bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() == scheme.signature_bytes(),
            "incorrect signature length"
        );
        Ok(Self(bytes.into()))
    }

    pub fn scheme(&self) -> Scheme {
        if self.0.len() == FN_DSA_SIGNATURE_BYTES {
            Scheme::FnDsa512
        } else {
            Scheme::MlDsa44
        }
    }
}
impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({})", self.scheme().name())
    }
}
impl Serialize for Signature {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.serialize_str(&STANDARD_NO_PAD.encode(&self.0))
        } else {
            s.serialize_bytes(&self.0)
        }
    }
}
impl<'de> Deserialize<'de> for Signature {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        read_bytes(d, SIGNATURE_LENGTHS).map(|bytes| Self(bytes.into()))
    }
}
/// JSON carries unpadded base64. The canonical encoding carries the raw
/// bytes. Only the listed lengths, one per scheme, are accepted.
fn read_bytes<'de, D: Deserializer<'de>>(
    d: D,
    lengths: &'static [usize],
) -> Result<Box<[u8]>, D::Error> {
    struct Raw(&'static [usize]);
    impl<'de> serde::de::Visitor<'de> for Raw {
        type Value = Box<[u8]>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "post-quantum key material of {:?} bytes", self.0)
        }
        fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Box<[u8]>, E> {
            if self.0.contains(&v.len()) {
                Ok(v.into())
            } else {
                Err(E::custom("incorrect key or signature byte count"))
            }
        }
    }
    if !d.is_human_readable() {
        return d.deserialize_bytes(Raw(lengths));
    }
    let input = String::deserialize(d)?;
    let Some(&len) = lengths
        .iter()
        .find(|&&n| input.len() == (n * 8).div_ceil(6))
    else {
        return Err(serde::de::Error::custom(
            "incorrect key or signature encoding length",
        ));
    };
    let mut bytes = vec![0; len];
    let decoded = STANDARD_NO_PAD
        .decode_slice(input, &mut bytes)
        .map_err(serde::de::Error::custom)?;
    if decoded != len {
        return Err(serde::de::Error::custom(
            "incorrect key or signature byte count",
        ));
    }
    Ok(bytes.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "node")]
    #[test]
    fn cached_wallet_verification_requires_all_three_inputs() {
        let key = SigningKey::from_seed(&[1; 32]);
        let other = SigningKey::from_seed(&[2; 32]);
        let msg = Id([7; 32]);
        let signature = key.sign(msg);
        let pk = key.verifying_key();
        pk.verify_wallet(msg, &signature).unwrap();
        pk.verify_wallet(msg, &signature).unwrap();
        assert!(pk.verify_wallet(Id::default(), &signature).is_err());
        assert!(
            other
                .verifying_key()
                .verify_wallet(msg, &signature)
                .is_err()
        );
        assert!(pk.verify_wallet(msg, &other.sign(msg)).is_err());
    }
    #[test]
    fn fn_dsa_signatures_are_small_repeatable_and_bound_to_the_message_and_key() {
        let key = SigningKey::from_seed_with(Scheme::FnDsa512, &[9; 32]);
        let same = SigningKey::from_seed_with(Scheme::FnDsa512, &[9; 32]);
        let other = SigningKey::from_seed_with(Scheme::FnDsa512, &[10; 32]);
        let ml = SigningKey::from_seed(&[9; 32]);
        assert_eq!(key.scheme(), Scheme::FnDsa512);
        assert_eq!(key.verifying_key(), same.verifying_key());
        assert_ne!(key.verifying_key().id(), ml.verifying_key().id());
        assert_eq!(*key.export_seed(), [9; 32]);
        let message = Id([17; 32]);
        let signature = key.sign(message);
        assert_eq!(signature.0.len(), FN_DSA_SIGNATURE_BYTES);
        assert_eq!(signature, same.sign(message));
        assert_ne!(signature, key.sign(Id([18; 32])));
        // JSON and canonical encodings round trip and keep the scheme.
        let encoded = serde_json::to_string(&signature).unwrap();
        let signature = serde_json::from_str::<Signature>(&encoded).unwrap();
        let canonical = crate::types::encode(key.verifying_key()).unwrap();
        let public: PublicKey = crate::types::decode(&canonical).unwrap();
        assert_eq!(public.scheme(), Scheme::FnDsa512);
        assert_eq!(public.id(), key.verifying_key().id());
        public.verify(message, &signature).unwrap();
        assert!(public.verify(Id([18; 32]), &signature).is_err());
        assert!(other.verifying_key().verify(message, &signature).is_err());
        // A signature from one scheme never passes for a key of the other.
        assert!(ml.verifying_key().verify(message, &signature).is_err());
        assert!(public.verify(message, &ml.sign(message)).is_err());
    }
    #[test]
    fn ml_dsa_signatures_are_bound_to_the_message_and_key() {
        let key = SigningKey::from_seed(&[9; 32]);
        let other = SigningKey::from_seed(&[10; 32]);
        let message = Id([17; 32]);
        let signature = key.sign(message);
        let encoded = serde_json::to_string(&signature).unwrap();
        let signature = serde_json::from_str::<Signature>(&encoded).unwrap();
        let public =
            serde_json::from_str::<PublicKey>(&serde_json::to_string(key.verifying_key()).unwrap())
                .unwrap();
        assert_eq!(public.id(), key.verifying_key().id());
        public.verify(message, &signature).unwrap();
        assert!(public.verify(Id([18; 32]), &signature).is_err());
        assert!(other.verifying_key().verify(message, &signature).is_err());
        assert!(serde_json::from_str::<Signature>("\"valid_but_far_too_short\"").is_err());
    }
}
