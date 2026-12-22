use crate::auth::SigningKey;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{fmt, str::FromStr};

/// A canonical 32-byte identifier. JSON uses lowercase 0x-prefixed hex and the
/// canonical encoding uses the 32 raw bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id(pub [u8; 32]);
impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{}", hex::encode(self.0))
    }
}
impl FromStr for Id {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let mut bytes = [0; 32];
        hex::decode_to_slice(s.strip_prefix("0x").unwrap_or(s), &mut bytes)
            .context("expected a 32-byte hexadecimal identifier")?;
        Ok(Self(bytes))
    }
}
impl Serialize for Id {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if !s.is_human_readable() {
            return self.0.serialize(s);
        }
        let mut buf = [0u8; 66];
        buf[..2].copy_from_slice(b"0x");
        hex::encode_to_slice(self.0, &mut buf[2..]).expect("fixed identifier length");
        s.serialize_str(std::str::from_utf8(&buf).expect("hexadecimal ASCII"))
    }
}
impl<'de> Deserialize<'de> for Id {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if !d.is_human_readable() {
            return Ok(Self(<[u8; 32]>::deserialize(d)?));
        }
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
#[cfg(feature = "node")]
impl rusqlite::ToSql for Id {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        Ok(self.0.as_slice().into())
    }
}
#[cfg(feature = "node")]
impl rusqlite::types::FromSql for Id {
    fn column_result(v: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        Ok(Self(v.as_blob()?.try_into().map_err(|_| {
            rusqlite::types::FromSqlError::InvalidBlobSize {
                expected_size: 32,
                blob_size: v.as_blob().map_or(0, <[u8]>::len),
            }
        })?))
    }
}
pub fn hash(domain: &str, parts: &[&[u8]]) -> Id {
    let mut h = blake3::Hasher::new_derive_key(domain);
    for p in parts {
        h.update(&(p.len() as u64).to_le_bytes());
        h.update(p);
    }
    Id(*h.finalize().as_bytes())
}
/// The canonical postcard encoding of a consensus value.
pub fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    Ok(postcard::to_allocvec(value)?)
}
/// Decode a complete canonical value and reject trailing bytes.
pub fn decode<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T> {
    let (value, rest) = postcard::take_from_bytes(bytes)?;
    ensure!(rest.is_empty(), "trailing bytes after a canonical value");
    Ok(value)
}
pub fn digest<T: Serialize>(domain: &str, value: &T) -> Result<Id> {
    Ok(hash(domain, &[&encode(value)?]))
}
pub fn address(key_id: Id) -> Id {
    hash("Shera v2 wallet address", &[&key_id.0])
}
pub fn public(key: &SigningKey) -> Id {
    key.verifying_key().id()
}

pub const UNIT: u128 = 1_000_000_000_000_000_000;
pub const SUPPLY: u128 = 100_000_000 * UNIT;
pub const GWEI: u128 = 1_000_000_000;
pub const NATIVE: &str = "SHERA";
/// The asset number of SHERA.
pub const NATIVE_ASSET: u64 = 0;

/// An unsigned 128-bit value, such as an amount in an asset's smallest unit.
/// JSON uses a canonical decimal string and the canonical encoding a varint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Amount(pub u128);
impl Serialize for Amount {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.collect_str(&self.0)
        } else {
            s.serialize_u128(self.0)
        }
    }
}
impl<'de> Deserialize<'de> for Amount {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if !d.is_human_readable() {
            return Ok(Self(u128::deserialize(d)?));
        }
        Self::try_from(String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}
impl From<Amount> for String {
    fn from(a: Amount) -> Self {
        a.0.to_string()
    }
}
impl TryFrom<String> for Amount {
    type Error = anyhow::Error;
    fn try_from(s: String) -> Result<Self> {
        let a: u128 = s.parse()?;
        ensure!(a.to_string() == s, "noncanonical amount");
        Ok(Self(a))
    }
}
pub fn parse_units(s: &str, decimals: u8) -> Result<u128> {
    ensure!(decimals <= 18, "at most 18 decimals");
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    ensure!(
        !whole.is_empty()
            && whole
                .bytes()
                .chain(frac.bytes())
                .all(|c| c.is_ascii_digit())
            && frac.len() <= usize::from(decimals)
            && !s.ends_with('.'),
        "invalid amount or precision"
    );
    let atoms = format!("{whole}{frac:0<width$}", width = usize::from(decimals));
    atoms.parse().context("amount exceeds u128")
}
pub fn format_units(n: u128, decimals: u8) -> String {
    let scale = 10u128.pow(decimals.into());
    if decimals == 0 || n.is_multiple_of(scale) {
        return (n / scale).to_string();
    }
    format!(
        "{}.{:0width$}",
        n / scale,
        n % scale,
        width = decimals as usize
    )
    .trim_end_matches('0')
    .to_owned()
}
pub fn valid_name(name: &str) -> Result<()> {
    ensure!(
        (1..=48).contains(&name.len())
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c)),
        "names use 1–48 letters, digits, underscores or hyphens"
    );
    Ok(())
}
pub fn read_limited(path: &std::path::Path, max: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let file = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut buf = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut buf)?;
    if buf.len() > max {
        bail!("{} exceeds the size limit", path.display());
    }
    Ok(buf)
}
pub fn read_json<T: DeserializeOwned>(path: &std::path::Path, max: usize) -> Result<T> {
    Ok(serde_json::from_slice(&read_limited(path, max)?)?)
}
