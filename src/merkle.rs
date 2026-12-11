//! Immutable, path-compressed binary Merkle trie backed by SQLite.
use anyhow::{Result, ensure};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

use crate::types::{Id, hash};
pub const EMPTY: Id = Id([0; 32]);

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS trie (
    id BLOB PRIMARY KEY,
    representative BLOB NOT NULL,
    depth INTEGER,
    left_id BLOB,
    right_id BLOB,
    value BLOB
) WITHOUT ROWID;";

#[derive(Debug)]
enum Node {
    Leaf {
        key: Id,
        value: Vec<u8>,
    },
    Branch {
        first: Id,
        depth: u8,
        left: Id,
        right: Id,
    },
}
impl Node {
    fn first(&self) -> Id {
        match self {
            Self::Leaf { key, .. } => *key,
            Self::Branch { first, .. } => *first,
        }
    }
    fn depth(&self) -> u16 {
        match self {
            Self::Leaf { .. } => 256,
            Self::Branch { depth, .. } => u16::from(*depth),
        }
    }
}
fn bit(key: Id, depth: u8) -> bool {
    key.0[usize::from(depth) / 8] & (0x80_u8 >> (depth % 8)) != 0
}
fn first_difference(a: Id, b: Id) -> u16 {
    for (i, (&a, b)) in a.0.iter().zip(b.0).enumerate() {
        if a != b {
            return (i as u16) * 8 + (a ^ b).leading_zeros() as u16;
        }
    }
    256
}
fn leaf(key: Id, value: &[u8]) -> Id {
    hash("Shera v1 trie leaf", &[&key.0, value])
}
fn branch(depth: u8, left: Id, right: Id) -> Id {
    hash("Shera v1 trie branch", &[&[depth], &left.0, &right.0])
}

fn get(db: &Connection, id: Id) -> Result<Node> {
    let mut stmt = db.prepare_cached(
        "SELECT representative, depth, left_id, right_id, value FROM trie WHERE id=?",
    )?;
    Ok(stmt.query_row([id], |r| {
        let first = r.get::<_, Id>(0)?;
        Ok(if let Some(depth) = r.get::<_, Option<u8>>(1)? {
            Node::Branch {
                first,
                depth,
                left: r.get(2)?,
                right: r.get(3)?,
            }
        } else {
            Node::Leaf {
                key: first,
                value: r.get(4)?,
            }
        })
    })?)
}
fn store_leaf(db: &Connection, key: Id, value: &[u8]) -> Result<Id> {
    let id = leaf(key, value);
    db.execute(
        "INSERT OR IGNORE INTO trie(id,representative,value) VALUES(?,?,?)",
        params![id, key, value],
    )?;
    Ok(id)
}
fn store_branch(db: &Connection, depth: u8, left: Id, right: Id, first: Id) -> Result<(Id, Id)> {
    let id = branch(depth, left, right);
    db.execute(
        "INSERT OR IGNORE INTO trie(id,representative,depth,left_id,right_id) VALUES(?,?,?,?,?)",
        params![id, first, depth, left, right],
    )?;
    Ok((id, first))
}
fn put(db: &Connection, root: Id, key: Id, value: &[u8]) -> Result<(Id, Id)> {
    if root == EMPTY {
        return Ok((store_leaf(db, key, value)?, key));
    }
    let node = get(db, root)?;
    let first = node.first();
    let diff = first_difference(first, key);
    if diff == 256 && node.depth() == 256 {
        return Ok((store_leaf(db, key, value)?, key));
    }
    if diff < node.depth() {
        let depth = diff as u8;
        let leaf = store_leaf(db, key, value)?;
        return if bit(key, depth) {
            store_branch(db, depth, root, leaf, first)
        } else {
            store_branch(db, depth, leaf, root, key)
        };
    }
    let Node::Branch {
        depth, left, right, ..
    } = node
    else {
        unreachable!("leaf handled above")
    };
    if bit(key, depth) {
        let (right, _) = put(db, right, key, value)?;
        store_branch(db, depth, left, right, first)
    } else {
        let (left, first) = put(db, left, key, value)?;
        store_branch(db, depth, left, right, first)
    }
}
pub(crate) fn insert(db: &Connection, root: &mut Id, key: Id, value: &[u8]) -> Result<()> {
    *root = put(db, *root, key, value)?.0;
    Ok(())
}
pub(crate) fn lookup(db: &Connection, mut root: Id, key: Id) -> Result<Option<Vec<u8>>> {
    while root != EMPTY {
        match get(db, root)? {
            Node::Leaf { key: found, value } => return Ok((found == key).then_some(value)),
            Node::Branch {
                depth, left, right, ..
            } => root = if bit(key, depth) { right } else { left },
        }
    }
    Ok(None)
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
pub(crate) fn prove(db: &Connection, mut root: Id, key: Id) -> Result<Path> {
    let mut siblings = Vec::new();
    while root != EMPTY {
        match get(db, root)? {
            Node::Leaf { key: found, value } => {
                return Ok(Path {
                    key,
                    terminal: Some((found, value)),
                    siblings,
                });
            }
            Node::Branch {
                depth, left, right, ..
            } => {
                if bit(key, depth) {
                    siblings.push((depth, left));
                    root = right;
                } else {
                    siblings.push((depth, right));
                    root = left;
                }
            }
        }
    }
    Ok(Path {
        key,
        terminal: None,
        siblings,
    })
}

pub(crate) fn list<T: serde::de::DeserializeOwned>(db: &Connection, kind: &str) -> Result<Vec<T>> {
    let mut stmt = db.prepare("SELECT bytes FROM listing WHERE kind=? ORDER BY id")?;
    let mut rows = stmt.query([kind])?;
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        result.push(serde_json::from_slice(&row.get::<_, Vec<u8>>(0)?)?);
    }
    Ok(result)
}

pub(crate) fn record<T: serde::Serialize>(
    db: &Connection,
    kind: &str,
    id: &str,
    value: &T,
) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    db.execute("INSERT INTO listing(kind,id,bytes) VALUES(?,?,?) ON CONFLICT(kind,id) DO UPDATE SET bytes=excluded.bytes",
        params![kind,id,bytes])?;
    Ok(())
}
