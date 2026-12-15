//! FIPS 204 signatures and canonical key fingerprints for the Shera wire protocol.
use std::{
    fmt,
    sync::{Arc, OnceLock},
};

use anyhow::{Context, Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa44, Seed, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::types::{Id, hash};

pub const PUBLIC_KEY_BYTES: usize = 1312;
pub const SIGNATURE_BYTES: usize = 2420;
pub const MAX_APPROVAL_BYTES: usize = (PUBLIC_KEY_BYTES + SIGNATURE_BYTES).div_ceil(3) * 4 + 160;
pub const MAX_VOTE_BYTES: usize = SIGNATURE_BYTES.div_ceil(3) * 4 + 128;
const CONTEXT: &[u8] = b"Shera protocol 2";

/// The expanded signing key stays local. Only its versioned seed is exported.
pub struct SigningKey {
    inner: ml_dsa::SigningKey<MlDsa44>,
    public: PublicKey,
}
impl SigningKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let seed = Zeroizing::new(Seed::from(*seed));
        let inner = ml_dsa::SigningKey::<MlDsa44>::from_seed(&seed);
        let verifier = inner.verifying_key();
        let public = PublicKey::from_parts(verifier.encode().into(), Some(verifier));
        Self { inner, public }
    }
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0; 32]);
        OsRng
            .try_fill_bytes(seed.as_mut())
            .map_err(|e| anyhow!("OS entropy unavailable: {e}"))?;
        Ok(Self::from_seed(&seed))
    }
    pub fn export_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.inner.to_seed().into())
    }
    pub fn verifying_key(&self) -> &PublicKey {
        &self.public
    }
    pub fn sign(&self, msg: Id) -> Signature {
        // The FIPS 204 deterministic signing variant preserves repeatable approvals after restart.
        let signature = self
            .inner
            .expanded_key()
            .sign_deterministic(&msg.0, CONTEXT)
            .expect("the protocol context fits the FIPS 204 limit");
        Signature(Arc::new(signature.encode().into()))
    }
}
struct VerificationData {
    bytes: [u8; PUBLIC_KEY_BYTES],
    id: Id,
    decoded: OnceLock<VerifyingKey<MlDsa44>>,
}

#[derive(Clone)]
pub struct PublicKey(Arc<VerificationData>);
impl PublicKey {
    #[cfg(feature = "node")]
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0.bytes
    }
    #[cfg(feature = "node")]
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(Self::from_parts(bytes.try_into()?, None))
    }
    fn from_parts(bytes: [u8; PUBLIC_KEY_BYTES], decoded: Option<VerifyingKey<MlDsa44>>) -> Self {
        let id = hash("Shera v2 ML-DSA-44 public key", &[&bytes]);
        let decoded = decoded.map_or_else(OnceLock::new, OnceLock::from);
        Self(Arc::new(VerificationData { bytes, id, decoded }))
    }
    pub fn id(&self) -> Id {
        self.0.id
    }
    // Admission and block execution often see the same wallet signature.
    // Memoize only the cryptographic predicate, never wallet authority,
    // membership, a nonce, or a state transition. Consensus votes stay separate.
    #[cfg(feature = "node")]
    pub(crate) fn verify_wallet(&self, msg: Id, signature: &Signature) -> Result<()> {
        use std::{collections::HashSet, sync::Mutex};
        static VERIFIED: OnceLock<Mutex<HashSet<Id>>> = OnceLock::new();
        let cache = VERIFIED.get_or_init(Mutex::default);
        let entry = hash(
            "Shera local ML-DSA-44 wallet verification",
            &[CONTEXT, &self.0.bytes, &msg.0, signature.0.as_slice()],
        );
        if cache.lock().is_ok_and(|set| set.contains(&entry)) {
            return Ok(());
        }
        self.verify(msg, signature)?;
        if let Ok(mut set) = cache.lock() {
            if set.len() >= 4096 {
                set.clear();
            }
            set.insert(entry);
        }
        Ok(())
    }
    pub fn verify(&self, msg: Id, signature: &Signature) -> Result<()> {
        let encoded = EncodedSignature::<MlDsa44>::from(*signature.0);
        let signature = ml_dsa::Signature::<MlDsa44>::decode(&encoded)
            .context("invalid ML-DSA-44 signature encoding")?;
        let key = self.0.decoded.get_or_init(|| {
            VerifyingKey::decode(&EncodedVerifyingKey::<MlDsa44>::from(self.0.bytes))
        });
        ensure!(
            key.verify_with_context(&msg.0, CONTEXT, &signature),
            "invalid ML-DSA-44 signature"
        );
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
        f.write_str(&STANDARD_NO_PAD.encode(self.0.bytes))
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
        Ok(Self::from_parts(read_bytes(d)?, None))
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Signature(Arc<[u8; SIGNATURE_BYTES]>);
#[cfg(feature = "node")]
impl Signature {
    pub(crate) fn bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(Self(Arc::new(bytes.try_into()?)))
    }
}
impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Signature(ML-DSA-44)")
    }
}
impl Serialize for Signature {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.serialize_str(&STANDARD_NO_PAD.encode(self.0.as_ref()))
        } else {
            s.serialize_bytes(self.0.as_ref())
        }
    }
}
impl<'de> Deserialize<'de> for Signature {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        read_bytes(d).map(|bytes| Self(Arc::new(bytes)))
    }
}
/// JSON carries unpadded base64. The canonical encoding carries the raw bytes.
fn read_bytes<'de, D: Deserializer<'de>, const N: usize>(d: D) -> Result<[u8; N], D::Error> {
    struct Raw<const N: usize>;
    impl<'de, const N: usize> serde::de::Visitor<'de> for Raw<N> {
        type Value = [u8; N];
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{N} bytes of ML-DSA material")
        }
        fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<[u8; N], E> {
            v.try_into()
                .map_err(|_| E::custom("incorrect ML-DSA byte count"))
        }
    }
    if !d.is_human_readable() {
        return d.deserialize_bytes(Raw::<N>);
    }
    let input = String::deserialize(d)?;
    if input.len() != (N * 8).div_ceil(6) {
        return Err(serde::de::Error::custom("incorrect ML-DSA encoding length"));
    }
    let mut bytes = [0; N];
    let len = STANDARD_NO_PAD
        .decode_slice(input, &mut bytes)
        .map_err(serde::de::Error::custom)?;
    if len != N {
        return Err(serde::de::Error::custom("incorrect ML-DSA byte count"));
    }
    Ok(bytes)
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
