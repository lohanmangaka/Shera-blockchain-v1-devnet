//! Portable Merkle inclusion and absence proofs.
use crate::types::{Id, hash};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

pub const EMPTY: Id = Id([0; 32]);
pub(crate) fn bit(key: Id, depth: u8) -> bool {
    key.0[usize::from(depth) / 8] & (0x80_u8 >> (depth % 8)) != 0
}
pub(crate) fn leaf(key: Id, value: &[u8]) -> Id {
    hash("Shera v1 trie leaf", &[&key.0, value])
}
pub(crate) fn branch(depth: u8, left: Id, right: Id) -> Id {
    hash("Shera v1 trie branch", &[&[depth], &left.0, &right.0])
}

pub fn balance_key(a: Id, symbol: &str) -> Id {
    hash("Shera v1 balance key", &[&a.0, symbol.as_bytes()])
}
pub fn signer_key(key_id: Id) -> Id {
    hash("Shera v2 registered signing key", &[&key_id.0])
}
pub fn token_key(symbol: &str) -> Id {
    hash("Shera v1 asset key", &[symbol.as_bytes()])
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
