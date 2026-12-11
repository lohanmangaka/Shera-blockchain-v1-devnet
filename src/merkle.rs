//! Immutable, path-compressed binary Merkle trie backed by SQLite.
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet, hash_map::Entry},
    rc::Rc,
};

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
/// Block-local view. Only nodes reachable from the final roots need SQLite writes.
pub(crate) struct Trie<'a> {
    pub db: &'a Connection,
    cache: RefCell<NodeCache>,
}
#[derive(Default)]
struct NodeCache {
    nodes: HashMap<Id, CachedNode>,
    new_ids: Vec<Id>,
}
struct CachedNode {
    node: Rc<Node>,
    persisted: bool,
}
impl<'a> Trie<'a> {
    pub fn new(db: &'a Connection) -> Self {
        Self {
            db,
            cache: RefCell::default(),
        }
    }
    fn node(&self, id: Id) -> Result<Rc<Node>> {
        if let Some(cached) = self.cache.borrow().nodes.get(&id) {
            return Ok(cached.node.clone());
        }
        let node = Rc::new(get(self.db, id)?);
        self.cache.borrow_mut().nodes.insert(
            id,
            CachedNode {
                node: node.clone(),
                persisted: true,
            },
        );
        Ok(node)
    }
    fn intern(&self, id: Id, node: Node) -> Id {
        let mut cache = self.cache.borrow_mut();
        if let Entry::Vacant(slot) = cache.nodes.entry(id) {
            slot.insert(CachedNode {
                node: Rc::new(node),
                persisted: false,
            });
            cache.new_ids.push(id);
        }
        id
    }
    pub fn checkpoint(&self) -> usize {
        self.cache.borrow().new_ids.len()
    }
    pub fn rollback(&self, to: usize) {
        let mut cache = self.cache.borrow_mut();
        let tail = cache.new_ids.split_off(to);
        for id in tail {
            cache.nodes.remove(&id);
        }
    }
    fn make_leaf(&self, key: Id, value: &[u8]) -> Id {
        self.intern(
            leaf(key, value),
            Node::Leaf {
                key,
                value: value.to_vec(),
            },
        )
    }
    fn make_branch(&self, depth: u8, left: Id, right: Id, first: Id) -> (Id, Id) {
        let id = self.intern(
            branch(depth, left, right),
            Node::Branch {
                first,
                depth,
                left,
                right,
            },
        );
        (id, first)
    }
    fn put(&self, root: Id, key: Id, value: &[u8]) -> Result<(Id, Id)> {
        if root == EMPTY {
            return Ok((self.make_leaf(key, value), key));
        }
        let node = self.node(root)?;
        let first = node.first();
        let diff = first_difference(first, key);
        if diff == 256 && node.depth() == 256 {
            return Ok((self.make_leaf(key, value), key));
        }
        if diff < node.depth() {
            let depth = diff as u8;
            let leaf = self.make_leaf(key, value);
            return Ok(if bit(key, depth) {
                self.make_branch(depth, root, leaf, first)
            } else {
                self.make_branch(depth, leaf, root, key)
            });
        }
        let Node::Branch {
            depth, left, right, ..
        } = *node
        else {
            unreachable!("leaf handled above")
        };
        Ok(if bit(key, depth) {
            let (right, _) = self.put(right, key, value)?;
            self.make_branch(depth, left, right, first)
        } else {
            let (left, first) = self.put(left, key, value)?;
            self.make_branch(depth, left, right, first)
        })
    }
    pub fn insert(&self, root: &mut Id, key: Id, value: &[u8]) -> Result<()> {
        *root = self.put(*root, key, value)?.0;
        Ok(())
    }
    pub fn lookup(&self, mut root: Id, key: Id) -> Result<Option<Vec<u8>>> {
        while root != EMPTY {
            match &*self.node(root)? {
                Node::Leaf { key: found, value } => {
                    return Ok((*found == key).then(|| value.clone()));
                }
                Node::Branch {
                    depth, left, right, ..
                } => root = if bit(key, *depth) { *right } else { *left },
            }
        }
        Ok(None)
    }
    pub fn flush(&self, roots: [Id; 2]) -> Result<()> {
        let cache = self.cache.borrow();
        let mut pending = Vec::from(roots);
        let mut visited = HashSet::new();
        let mut leaf = self
            .db
            .prepare_cached("INSERT OR IGNORE INTO trie(id,representative,value) VALUES(?,?,?)")?;
        let mut branch = self.db.prepare_cached(
            "
            INSERT OR IGNORE INTO trie(id,representative,depth,left_id,right_id) VALUES(?,?,?,?,?)
        ",
        )?;
        while let Some(id) = pending.pop() {
            // An absent node is an unchanged child of a disk-backed branch.
            if let Some(cached) = cache.nodes.get(&id)
                && !cached.persisted
                && visited.insert(id)
            {
                match &*cached.node {
                    Node::Leaf { key, value } => {
                        leaf.execute(params![id, key, value])?;
                    }
                    Node::Branch {
                        first,
                        depth,
                        left,
                        right,
                    } => {
                        branch.execute(params![id, first, depth, left, right])?;
                        pending.extend([*left, *right]);
                    }
                }
            }
        }
        Ok(())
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
    db.prepare_cached(
        "INSERT INTO listing(kind,id,bytes) VALUES(?,?,?)
        ON CONFLICT(kind,id) DO UPDATE SET bytes=excluded.bytes",
    )?
    .execute(params![kind, id, bytes])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flushing_keeps_certified_roots_and_discards_uncommitted_paths() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let tree = Trie::new(&db);
        let key = Id([1; 32]);
        let mut root = EMPTY;
        tree.insert(&mut root, key, b"transient").unwrap();
        tree.insert(&mut root, key, b"certified").unwrap();
        let first = root;
        let checkpoint = tree.checkpoint();
        tree.insert(&mut root, Id([2; 32]), b"discarded").unwrap();
        tree.rollback(checkpoint);
        tree.flush([first, EMPTY]).unwrap();
        let node_count = || {
            db.query_row("SELECT count(*) FROM trie", [], |r| r.get::<_, i64>(0))
                .unwrap()
        };
        assert_eq!(node_count(), 1);
        let mut second = first;
        let next = Trie::new(&db);
        next.insert(&mut second, key, b"updated").unwrap();
        next.flush([second, EMPTY]).unwrap();
        assert_eq!(node_count(), 2);
        assert_eq!(
            prove(&db, first, key).unwrap().verify(first).unwrap(),
            Some(b"certified".as_slice())
        );
        assert_eq!(
            prove(&db, second, key).unwrap().verify(second).unwrap(),
            Some(b"updated".as_slice())
        );
    }
}
