//! Portable Merkle inclusion and absence proofs.
use crate::types::{Id, address, hash};
use anyhow::{Result, ensure};
use blake3::{
    Hasher,
    hazmat::{ContextKey, HasherExt, hash_derive_key_context},
};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

pub const EMPTY: Id = Id([0; 32]);
pub(crate) fn bit(key: Id, depth: u8) -> bool {
    key.0[usize::from(depth) / 8] & (0x80_u8 >> (depth % 8)) != 0
}
/// The BLAKE3 contexts of the tree's hashes, derived once. Branches have one
/// for each depth, so a branch fits a single 64-byte block.
struct Contexts {
    leaf: ContextKey,
    branch: [ContextKey; 256],
}
static CONTEXTS: LazyLock<Contexts> = LazyLock::new(|| Contexts {
    leaf: hash_derive_key_context("Shera v5 trie leaf"),
    branch: std::array::from_fn(|depth| {
        hash_derive_key_context(&format!("Shera v5 trie branch {depth}"))
    }),
});
/// A key has 32 bytes, so the two parts of a leaf need no separator.
pub(crate) fn leaf(key: Id, value: &[u8]) -> Id {
    let mut h = Hasher::new_from_context_key(&CONTEXTS.leaf);
    Id(*h.update(&key.0).update(value).finalize().as_bytes())
}
pub(crate) fn branch(depth: u8, left: Id, right: Id) -> Id {
    let mut h = Hasher::new_from_context_key(&CONTEXTS.branch[usize::from(depth)]);
    Id(*h.update(&left.0).update(&right.0).finalize().as_bytes())
}

/// Leading bytes that the keys of one account share. Buckets hold neighbouring
/// keys, so a node reads and writes an account's entries together.
const GROUP: usize = 3;
/// Move a key next to an account. The shared bytes are a hash too. Whoever
/// picks addresses therefore cannot fill one bucket with their entries.
fn beside(a: Id, mut key: Id) -> Id {
    key.0[..GROUP].copy_from_slice(&account_key(a).0[..GROUP]);
    key
}
pub fn account_key(a: Id) -> Id {
    hash("Shera v5 account key", &[&a.0])
}
/// A balance, by the number the chain gave the asset. Its issuer chose the
/// symbol, so a key made from that could be aimed at one bucket.
pub fn balance_key(a: Id, asset: u64) -> Id {
    let key = hash("Shera v5 balance key", &[&a.0, &asset.to_le_bytes()]);
    beside(a, key)
}
pub fn signer_key(key_id: Id) -> Id {
    let key = hash("Shera v5 registered signing key", &[&key_id.0]);
    beside(address(key_id), key)
}
pub fn token_key(symbol: &str) -> Id {
    hash("Shera v1 asset key", &[symbol.as_bytes()])
}
/// Maps an asset number to its symbol.
pub fn token_number_key(number: u64) -> Id {
    hash("Shera v4 asset number", &[&number.to_le_bytes()])
}
/// Holds the next unassigned asset number.
pub fn token_count_key() -> Id {
    hash("Shera v4 asset count", &[])
}
/// The ledger account that holds a contract's tokens. No signing key controls it.
pub fn contract_account(contract: Id) -> Id {
    hash("Shera v4 contract account", &[&contract.0])
}
/// A contract storage entry, global when `owner` is None or scoped to one
/// account. Callers choose `key`, so these entries stay apart from the account.
pub fn contract_key(contract: Id, owner: Option<Id>, key: u128) -> Id {
    match owner {
        None => hash(
            "Shera v4 contract storage",
            &[&contract.0, &[0], &key.to_le_bytes()],
        ),
        Some(owner) => hash(
            "Shera v4 contract storage",
            &[&contract.0, &[1], &owner.0, &key.to_le_bytes()],
        ),
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Path {
    pub key: Id,
    pub terminal: Option<(Id, Vec<u8>)>,
    pub siblings: Vec<(u8, Id)>,
}
impl Path {
    pub fn verify(&self, root: Id) -> Result<Option<&[u8]>> {
        let Some((terminal, value)) = &self.terminal else {
            ensure!(
                root == EMPTY && self.siblings.is_empty(),
                "invalid empty trie proof"
            );
            return Ok(None);
        };
        ensure!(self.siblings.len() <= 256, "invalid trie depth");
        let mut current = leaf(*terminal, value);
        let mut upper = 256;
        for &(depth, sibling) in self.siblings.iter().rev() {
            ensure!(
                u16::from(depth) < upper && sibling != EMPTY,
                "invalid trie branch"
            );
            let right = bit(self.key, depth);
            ensure!(right == bit(*terminal, depth), "leaf outside proved branch");
            current = if right {
                branch(depth, sibling, current)
            } else {
                branch(depth, current, sibling)
            };
            upper = u16::from(depth);
        }
        ensure!(current == root, "Merkle root mismatch");
        Ok((*terminal == self.key).then_some(value.as_slice()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_are_plain_derived_keys() {
        let [a, b] = [1, 2].map(|byte| Id([byte; 32]));
        let expected = blake3::derive_key("Shera v5 trie leaf", &[&a.0[..], b"value"].concat());
        assert_eq!(leaf(a, b"value"), Id(expected));
        for depth in [0, 9, 255] {
            let context = format!("Shera v5 trie branch {depth}");
            let expected = blake3::derive_key(&context, &[a.0, b.0].concat());
            assert_eq!(branch(depth, a, b), Id(expected));
        }
    }
    #[test]
    fn only_entries_that_nobody_can_aim_sit_beside_their_account() {
        let group = |key: Id| key.0[..GROUP].to_vec();
        let id = Id([7; 32]);
        let a = address(id);
        let mut keys = vec![account_key(a), signer_key(id)];
        keys.extend((0..20).map(|asset| balance_key(a, asset)));
        assert!(keys.iter().all(|&key| group(key) == group(keys[0])));
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), 22);
        let near = Id([6; 32]);
        assert_ne!(group(balance_key(near, 0)), group(balance_key(id, 0)));
        let cells = [1, 2, 3].map(|key| group(contract_key(id, Some(a), key)));
        assert!(cells.iter().all(|cell| *cell != group(account_key(a))));
    }
}
