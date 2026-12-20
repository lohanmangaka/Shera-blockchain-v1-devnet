//! Immutable, path-compressed binary Merkle trie backed by SQLite.
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, HashMap, HashSet, hash_map::Entry},
    rc::Rc,
};

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};

pub use crate::state_proof::Path;
use crate::{
    state_proof::{EMPTY, bit, branch, leaf},
    types::Id,
};

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS trie (
    id BLOB PRIMARY KEY,
    representative BLOB NOT NULL,
    depth INTEGER,
    left_id BLOB,
    right_id BLOB,
    value BLOB
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS listing (
    kind TEXT, id TEXT, bytes BLOB NOT NULL, PRIMARY KEY(kind,id)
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
fn first_difference(a: Id, b: Id) -> u16 {
    for (i, (&a, b)) in a.0.iter().zip(b.0).enumerate() {
        if a != b {
            return (i as u16) * 8 + (a ^ b).leading_zeros() as u16;
        }
    }
    256
}
fn get(db: &Connection, id: Id) -> Result<Node> {
    get_optional(db, id)?.with_context(|| format!("missing trie node {id}"))
}
fn get_optional(db: &Connection, id: Id) -> Result<Option<Node>> {
    let mut stmt = db.prepare_cached(
        "SELECT representative, depth, left_id, right_id, value FROM trie WHERE id=?",
    )?;
    Ok(stmt
        .query_row([id], |r| {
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
        })
        .optional()?)
}
/// Block-local view. Only nodes reachable from the final roots need SQLite writes.
pub(crate) struct Trie<'a> {
    db: &'a Connection,
    cache: RefCell<NodeCache>,
    listings: RefCell<Vec<Listing>>,
    state: RefCell<Option<PendingState>>,
    // In stateless mode even a reverted call cannot swallow a missing read.
    missing: Cell<Option<bool>>,
}
// One mutable view per execution. Parent-key lookups and the circuit registry
// still use their real roots. No intermediate state root is ever certified.
type UndoLog = Vec<(Id, Option<Vec<u8>>)>;
struct PendingState {
    parent: Id,
    view: Id,
    values: BTreeMap<Id, Vec<u8>>,
    // Every staged write records the value it replaced, so savepoints nest.
    undo: UndoLog,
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
struct Listing {
    kind: &'static str,
    id: String,
    bytes: Option<Vec<u8>>,
}
#[derive(Clone, Copy)]
pub(crate) struct Checkpoint {
    nodes: usize,
    listings: usize,
    undo: usize,
}
pub(crate) struct Changes {
    nodes: Vec<(Id, Node)>,
    listings: Vec<Listing>,
}
impl<'a> Trie<'a> {
    pub fn new(db: &'a Connection) -> Self {
        Self {
            db,
            cache: RefCell::default(),
            listings: RefCell::default(),
            state: RefCell::default(),
            missing: Cell::new(None),
        }
    }
    pub fn stage_state(&self, root: &mut Id) {
        let view = crate::types::hash("Shera local pending state", &[&root.0]);
        self.state.replace(Some(PendingState {
            parent: *root,
            view,
            values: BTreeMap::new(),
            undo: Vec::new(),
        }));
        *root = view;
    }
    pub fn finish_state(&self, root: &mut Id) -> Result<()> {
        let state = self.state.take().expect("state was staged");
        anyhow::ensure!(*root == state.view, "unexpected state view");
        *root = state.parent;
        for (key, bytes) in state.values {
            *root = self.put(*root, key, &bytes)?.0;
        }
        Ok(())
    }
    fn node(&self, id: Id) -> Result<Rc<Node>> {
        if let Some(cached) = self.cache.borrow().nodes.get(&id) {
            return Ok(cached.node.clone());
        }
        if self.missing.get().is_some() {
            self.missing.set(Some(true));
            anyhow::bail!("incomplete state witness");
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
    /// Savepoints nest. Rolling back to one discards every later write,
    /// including those of savepoints taken after it.
    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            nodes: self.cache.borrow().new_ids.len(),
            listings: self.listings.borrow().len(),
            undo: self.state.borrow().as_ref().map_or(0, |s| s.undo.len()),
        }
    }
    pub fn rollback(&self, to: Checkpoint) {
        if let Some(state) = self.state.borrow_mut().as_mut() {
            while state.undo.len() > to.undo {
                let (key, old) = state.undo.pop().expect("undo entry exists");
                if let Some(bytes) = old {
                    state.values.insert(key, bytes);
                } else {
                    state.values.remove(&key);
                }
            }
        }
        let mut cache = self.cache.borrow_mut();
        let tail = cache.new_ids.split_off(to.nodes);
        for id in tail {
            cache.nodes.remove(&id);
        }
        self.listings.borrow_mut().truncate(to.listings);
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
        if let Some(state) = self.state.borrow_mut().as_mut().filter(|s| s.view == *root) {
            let old = state.values.insert(key, value.to_vec());
            state.undo.push((key, old));
            return Ok(());
        }
        *root = self.put(*root, key, value)?.0;
        Ok(())
    }
    pub fn lookup(&self, mut root: Id, key: Id) -> Result<Option<Vec<u8>>> {
        if let Some(state) = self.state.borrow().as_ref().filter(|s| s.view == root) {
            if let Some(bytes) = state.values.get(&key) {
                return Ok(Some(bytes.clone()));
            }
            root = state.parent;
        }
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
    pub fn record<T: serde::Serialize>(
        &self,
        kind: &'static str,
        id: String,
        value: &T,
    ) -> Result<()> {
        self.listings.borrow_mut().push(Listing {
            kind,
            id,
            bytes: Some(serde_json::to_vec(value)?),
        });
        Ok(())
    }
    #[cfg(test)]
    pub fn remove(&self, kind: &'static str, id: String) {
        self.listings.borrow_mut().push(Listing {
            kind,
            id,
            bytes: None,
        });
    }
    #[cfg(test)]
    pub fn list<T: serde::de::DeserializeOwned>(&self, kind: &str) -> Result<Vec<T>> {
        let mut statement = self
            .db
            .prepare_cached("SELECT id,bytes FROM listing WHERE kind=?")?;
        let mut records = statement
            .query_map([kind], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
        for edit in self
            .listings
            .borrow()
            .iter()
            .filter(|edit| edit.kind == kind)
        {
            if let Some(bytes) = &edit.bytes {
                records.insert(edit.id.clone(), bytes.clone());
            } else {
                records.remove(&edit.id);
            }
        }
        records
            .into_values()
            .map(|bytes| Ok(serde_json::from_slice(&bytes)?))
            .collect()
    }
    pub fn changes(self, roots: [Id; 2]) -> Changes {
        let mut cache = self.cache.into_inner();
        let mut pending = Vec::from(roots);
        let mut nodes = Vec::new();
        while let Some(id) = pending.pop() {
            // An absent node is an unchanged child or has already been visited.
            if let Some(cached) = cache.nodes.remove(&id)
                && !cached.persisted
            {
                let node = Rc::try_unwrap(cached.node).expect("trie holds the only node reference");
                if let Node::Branch { left, right, .. } = &node {
                    pending.extend([*left, *right]);
                }
                nodes.push((id, node));
            }
        }
        Changes {
            nodes,
            listings: self.listings.into_inner(),
        }
    }
    pub fn flush(self, roots: [Id; 2]) -> Result<()> {
        let db = self.db;
        self.changes(roots).apply(db)
    }
}
impl Changes {
    pub fn apply(&self, db: &Connection) -> Result<()> {
        let mut leaf =
            db.prepare_cached("INSERT OR IGNORE INTO trie(id,representative,value) VALUES(?,?,?)")?;
        let mut branch = db.prepare_cached(
            "
            INSERT OR IGNORE INTO trie(id,representative,depth,left_id,right_id) VALUES(?,?,?,?,?)
        ",
        )?;
        for (id, node) in &self.nodes {
            match node {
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
                }
            }
        }
        if !self.listings.is_empty() {
            let mut upsert = db.prepare_cached(
                "INSERT INTO listing(kind,id,bytes) VALUES(?,?,?)
                 ON CONFLICT(kind,id) DO UPDATE SET bytes=excluded.bytes",
            )?;
            let mut delete = db.prepare_cached("DELETE FROM listing WHERE kind=? AND id=?")?;
            for edit in &self.listings {
                if let Some(bytes) = &edit.bytes {
                    upsert.execute(params![edit.kind, edit.id, bytes])?;
                } else {
                    delete.execute(params![edit.kind, edit.id])?;
                }
            }
        }
        Ok(())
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

/// A trie node as peers exchange it. Its identifier is recomputed from the content.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum NodeRecord {
    Leaf { key: Id, value: Vec<u8> },
    Branch { depth: u8, left: Id, right: Id },
}
impl NodeRecord {
    pub fn id(&self) -> Id {
        match self {
            Self::Leaf { key, value } => leaf(*key, value),
            Self::Branch { depth, left, right } => branch(*depth, *left, *right),
        }
    }
}
// The cache of a fresh execution holds all persisted nodes that were
// touched, including failed calls. Newly interned nodes are reproducible.
// The branch hash excludes its representative, so authenticate the leftmost
// path as well. Never take an unauthenticated routing key from the prover.
impl Trie<'_> {
    pub(crate) fn witness(&self) -> Result<Vec<NodeRecord>> {
        let mut reads: HashSet<_> = self
            .cache
            .borrow()
            .nodes
            .iter()
            .filter(|(_, n)| n.persisted)
            .map(|(&id, _)| id)
            .collect();
        let mut todo: Vec<_> = reads.iter().copied().collect();
        let mut nodes = Vec::new();
        while let Some(id) = todo.pop() {
            let record = match &*self.node(id)? {
                Node::Leaf { key, value } => NodeRecord::Leaf {
                    key: *key,
                    value: value.clone(),
                },
                Node::Branch {
                    depth, left, right, ..
                } => {
                    if reads.insert(*left) {
                        todo.push(*left);
                    }
                    NodeRecord::Branch {
                        depth: *depth,
                        left: *left,
                        right: *right,
                    }
                }
            };
            nodes.push((id, record));
        }
        nodes.sort_unstable_by_key(|x| x.0);
        Ok(nodes.into_iter().map(|x| x.1).collect())
    }
    pub(crate) fn install_reads(&self, records: Vec<NodeRecord>) -> Result<()> {
        let mut map = HashMap::new();
        ensure!(
            self.cache.borrow().nodes.is_empty(),
            "stateless verifier requires a clean trie"
        );
        self.missing.set(Some(false));
        let mut prev = None;
        for rec in records {
            let digest = rec.id();
            ensure!(
                digest != EMPTY && prev.is_none_or(|id| id < digest),
                "unordered or duplicate witness"
            );
            prev = Some(digest);
            map.insert(digest, rec);
        }
        let mut cache = self.cache.borrow_mut();
        for (&id, rec) in &map {
            let node = match rec {
                NodeRecord::Leaf { key, value } => Node::Leaf {
                    key: *key,
                    value: value.clone(),
                },
                NodeRecord::Branch { depth, left, right } => {
                    ensure!(*left != EMPTY && *right != EMPTY, "empty trie child");
                    let mut d = *depth;
                    let mut cursor = left;
                    let first = loop {
                        match map.get(cursor).context("missing representative path")? {
                            NodeRecord::Leaf { key, .. } => break *key,
                            NodeRecord::Branch { depth, left, .. } => {
                                ensure!(*depth > d);
                                d = *depth;
                                cursor = left;
                            }
                        }
                    };
                    Node::Branch {
                        depth: *depth,
                        left: *left,
                        right: *right,
                        first,
                    }
                }
            };
            cache.nodes.insert(
                id,
                CachedNode {
                    node: Rc::new(node),
                    persisted: true,
                },
            );
        }
        Ok(())
    }
}

impl Trie<'_> {
    pub(crate) fn complete(&self) -> bool {
        self.missing.get() != Some(true)
    }
}

pub(crate) fn records(db: &Connection, ids: &[Id]) -> Result<Vec<Option<NodeRecord>>> {
    ids.iter()
        .map(|&id| {
            Ok(get_optional(db, id)?.map(|node| match node {
                Node::Leaf { key, value } => NodeRecord::Leaf { key, value },
                Node::Branch {
                    depth, left, right, ..
                } => NodeRecord::Branch { depth, left, right },
            }))
        })
        .collect()
}
/// Nodes requested per round trip during snapshot import.
pub const IMPORT_BATCH: usize = 128;
/// Download every node under the given roots from a peer, check each against
/// its identifier and store them. Returns the number of nodes written.
pub(crate) fn import(
    db: &Connection,
    roots: &[Id],
    mut fetch: impl FnMut(&[Id]) -> Result<Vec<Option<NodeRecord>>>,
) -> Result<usize> {
    let mut nodes: HashMap<Id, NodeRecord> = HashMap::new();
    let mut queued: HashSet<Id> = HashSet::new();
    let mut wanted = Vec::new();
    for &root in roots {
        if root != EMPTY && queued.insert(root) {
            wanted.push(root);
        }
    }
    while !wanted.is_empty() {
        let batch: Vec<Id> = wanted.split_off(wanted.len().saturating_sub(IMPORT_BATCH));
        let records = fetch(&batch)?;
        ensure!(
            records.len() == batch.len(),
            "peer returned a different number of trie nodes"
        );
        for (id, record) in batch.into_iter().zip(records) {
            let record = record.with_context(|| format!("peer lacks trie node {id}"))?;
            ensure!(
                record.id() == id,
                "peer returned a trie node with another digest"
            );
            if let NodeRecord::Branch { left, right, .. } = &record {
                for child in [*left, *right] {
                    ensure!(child != EMPTY, "trie branch has an empty child");
                    if queued.insert(child) {
                        wanted.push(child);
                    }
                }
            }
            nodes.insert(id, record);
        }
    }
    // A branch stores the first key of its subtree, its leftmost leaf.
    let leftmost = |mut id: Id| -> Result<Id> {
        loop {
            match nodes.get(&id).context("trie node missing after import")? {
                NodeRecord::Leaf { key, .. } => return Ok(*key),
                NodeRecord::Branch { left, .. } => id = *left,
            }
        }
    };
    let mut leaf_row =
        db.prepare_cached("INSERT OR IGNORE INTO trie(id,representative,value) VALUES(?,?,?)")?;
    let mut branch_row = db.prepare_cached(
        "INSERT OR IGNORE INTO trie(id,representative,depth,left_id,right_id) VALUES(?,?,?,?,?)",
    )?;
    for (id, record) in &nodes {
        match record {
            NodeRecord::Leaf { key, value } => {
                leaf_row.execute(params![id, key, value])?;
            }
            NodeRecord::Branch { depth, left, right } => {
                branch_row.execute(params![id, leftmost(*left)?, depth, left, right])?;
            }
        }
    }
    Ok(nodes.len())
}

/// Every node reachable from the given roots. Shared subtrees are walked once.
pub(crate) fn reachable(db: &Connection, roots: &[Id]) -> Result<HashSet<Id>> {
    let mut seen = HashSet::new();
    let mut stack: Vec<Id> = roots.iter().copied().filter(|r| *r != EMPTY).collect();
    let mut children = db.prepare_cached("SELECT left_id, right_id FROM trie WHERE id=?")?;
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        let (left, right): (Option<Id>, Option<Id>) =
            children.query_row([id], |r| Ok((r.get(0)?, r.get(1)?)))?;
        if let (Some(left), Some(right)) = (left, right) {
            stack.push(left);
            stack.push(right);
        }
    }
    Ok(seen)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staged_state_matches_eager_trie_and_preserves_parent_and_rollback() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let tree = Trie::new(&db);
        let key = Id([0; 32]);
        let mut parent = EMPTY;
        tree.insert(&mut parent, key, b"original").unwrap();
        let mut view = parent;
        tree.stage_state(&mut view);
        for n in 0u16..500 {
            tree.insert(&mut view, Id([(n % 17) as u8; 32]), &n.to_le_bytes())
                .unwrap();
        }
        assert_eq!(tree.cache.borrow().new_ids.len(), 1);
        assert_eq!(tree.lookup(parent, key).unwrap().unwrap(), b"original");
        let checkpoint = tree.checkpoint();
        tree.insert(&mut view, key, b"first").unwrap();
        tree.insert(&mut view, key, b"second").unwrap();
        tree.insert(&mut view, Id([99; 32]), b"extra").unwrap();
        tree.rollback(checkpoint);
        assert_eq!(
            tree.lookup(view, key).unwrap().unwrap(),
            493u16.to_le_bytes()
        );
        assert!(tree.lookup(view, Id([99; 32])).unwrap().is_none());
        tree.finish_state(&mut view).unwrap();
        let mut eager = parent;
        for n in 0u16..500 {
            tree.insert(&mut eager, Id([(n % 17) as u8; 32]), &n.to_le_bytes())
                .unwrap();
        }
        assert_eq!(view, eager);
    }

    #[test]
    fn nested_savepoints_restore_only_later_writes() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let tree = Trie::new(&db);
        let mut view = EMPTY;
        tree.stage_state(&mut view);
        let (a, b) = (Id([1; 32]), Id([2; 32]));
        tree.insert(&mut view, a, b"one").unwrap();
        let outer = tree.checkpoint();
        tree.insert(&mut view, a, b"two").unwrap();
        let inner = tree.checkpoint();
        tree.insert(&mut view, b, b"three").unwrap();
        tree.insert(&mut view, a, b"four").unwrap();
        tree.rollback(inner);
        assert_eq!(tree.lookup(view, a).unwrap().unwrap(), b"two");
        assert!(tree.lookup(view, b).unwrap().is_none());
        tree.rollback(outer);
        assert_eq!(tree.lookup(view, a).unwrap().unwrap(), b"one");
    }

    #[test]
    fn flushing_keeps_certified_roots_and_discards_uncommitted_paths() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let tree = Trie::new(&db);
        let key = Id([1; 32]);
        let mut root = EMPTY;
        tree.insert(&mut root, key, b"transient").unwrap();
        tree.insert(&mut root, key, b"certified").unwrap();
        tree.record("test", "kept".into(), &"certified").unwrap();
        let first = root;
        let checkpoint = tree.checkpoint();
        tree.insert(&mut root, Id([2; 32]), b"discarded").unwrap();
        tree.remove("test", "kept".into());
        tree.record("test", "dropped".into(), &"discarded").unwrap();
        tree.rollback(checkpoint);
        assert!(list::<String>(&db, "test").unwrap().is_empty());
        assert_eq!(tree.list::<String>("test").unwrap(), ["certified"]);
        tree.flush([first, EMPTY]).unwrap();
        assert_eq!(list::<String>(&db, "test").unwrap(), ["certified"]);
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
