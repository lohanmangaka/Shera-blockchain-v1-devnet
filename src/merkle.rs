//! The state and registry trees that every header commits, kept in SQLite.
//!
//! Each tree is a path-compressed binary Merkle trie over 32-byte keys. Its
//! entries sit in buckets: one row holds up to 16 entries that share a key
//! prefix. A lookup reads one row and a changed entry rewrites one row. The
//! nodes above the buckets stay in memory, shared by every connection of a
//! process, so a block hashes only the paths it changes.
//!
//! The tables hold the entries at the head. Each block also records the
//! values it replaced. They rebuild the trees of older heights and tell a
//! joining node what changed while it downloaded the state.
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap},
    fmt,
    str::FromStr,
    sync::{Arc, Mutex, MutexGuard},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub use crate::state_proof::Path;
use crate::{
    state_proof::{EMPTY, bit, branch, leaf},
    types::{Id, decode, encode},
};

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS buckets (id INTEGER PRIMARY KEY, bytes BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS long_values (id INTEGER PRIMARY KEY, bytes BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS undo (height INTEGER PRIMARY KEY, bytes BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS listing (
    kind TEXT, id TEXT, bytes BLOB NOT NULL, PRIMARY KEY(kind,id)
) WITHOUT ROWID;";

/// Every node keeps the values that at least this many blocks replaced.
pub(crate) const HISTORY: u64 = if cfg!(test) { 8 } else { 1024 };
/// Entries a bucket holds before it splits in two.
const BUCKET: usize = 16;
/// Longer values get a row of their own. Public keys and contract code would
/// otherwise be rewritten with every change to a neighbour.
const INLINE: usize = 64;
/// The length byte that marks a value with its own row.
const LONG: u8 = u8::MAX;
/// Leading key bits that place an entry. With one more bit for the tree they
/// make a positive row identifier.
const DEPTH: u8 = 62;
/// A page for a joining node stops growing at this size.
const PAGE_BYTES: usize = if cfg!(test) { 4 * 1024 } else { 256 * 1024 };

/// Stored state that contradicts itself. Like a SQLite failure it stops the
/// node. It never counts as the failure of a transaction.
#[derive(Debug)]
pub(crate) struct Damaged(&'static str);
impl fmt::Display for Damaged {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "damaged state database: {}", self.0)
    }
}
impl std::error::Error for Damaged {}

/// One of the two trees. A header commits the root of each.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Space {
    State,
    Registry,
}
impl Space {
    const ALL: [Self; 2] = [Self::State, Self::Registry];
}
impl fmt::Display for Space {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::State => "state",
            Self::Registry => "registry",
        })
    }
}
impl FromStr for Space {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        Ok(match s {
            "state" => Self::State,
            "registry" => Self::Registry,
            _ => bail!("expected state or registry"),
        })
    }
}
type Key = (Space, Id);
/// A key and the value it held before, if any.
type Replaced = (Key, Option<Vec<u8>>);

/// Where a key falls in its tree, from its leading bits.
fn position(key: Id) -> u64 {
    let head: &[u8; 8] = key.0.first_chunk().expect("keys have 32 bytes");
    u64::from_be_bytes(*head) >> (64 - DEPTH)
}
/// How many positions share a prefix of `depth` bits.
fn span(depth: u8) -> u64 {
    1 << (DEPTH - depth)
}
/// How much of a tree lies before a position. Keys are spread evenly.
pub(crate) fn percent(position: u64) -> u64 {
    position / (span(0) / 100)
}
/// Whether a position lies in the right half of its prefix of `depth` bits.
fn on_right(position: u64, depth: u8) -> bool {
    position & span(depth + 1) != 0
}
/// A bucket's row is the first position it covers.
fn row_id(space: Space, position: u64) -> i64 {
    ((space as i64) << DEPTH) | position as i64
}

/// The digest of a prefix from those of its halves. The trie has no node
/// where one half is empty.
fn join(depth: u8, left: Id, right: Id) -> Id {
    if left == EMPTY {
        right
    } else if right == EMPTY {
        left
    } else {
        branch(depth, left, right)
    }
}
/// A key and the digest of its leaf.
type Leaf = (Id, Id);
/// The bit where leaves part, and both sides.
type Fork<'a> = (u8, &'a [Leaf], &'a [Leaf]);
/// Where two or more leaves in key order part.
fn fork(leaves: &[Leaf]) -> Option<Fork<'_>> {
    let [(first, _), .., (last, _)] = leaves else {
        return None;
    };
    let byte = (0..32).find(|&i| first.0[i] != last.0[i])?;
    let depth = 8 * byte as u8 + (first.0[byte] ^ last.0[byte]).leading_zeros() as u8;
    let (left, right) = leaves.split_at(leaves.partition_point(|leaf| !bit(leaf.0, depth)));
    Some((depth, left, right))
}
/// The root of a trie with these leaves, which are in key order.
fn digest(leaves: &[Leaf]) -> Id {
    match fork(leaves) {
        Some((depth, left, right)) => branch(depth, digest(left), digest(right)),
        None => leaves.first().map_or(EMPTY, |leaf| leaf.1),
    }
}

#[derive(Clone, Copy)]
enum Value<'a> {
    Short(&'a [u8]),
    Long { digest: Id, row: i64 },
}
type Entry<'a> = (Id, Value<'a>);
fn leaf_of(&(key, value): &Entry<'_>) -> Leaf {
    let digest = match value {
        Value::Short(bytes) => leaf(key, bytes),
        Value::Long { digest, .. } => digest,
    };
    (key, digest)
}
fn load_value(db: &Connection, value: Value<'_>) -> Result<Vec<u8>> {
    match value {
        Value::Short(bytes) => Ok(bytes.to_vec()),
        Value::Long { row, .. } => db
            .prepare_cached("SELECT bytes FROM long_values WHERE id=?")?
            .query_row([row], |r| r.get(0))
            .optional()?
            .ok_or_else(|| Damaged("a long value is missing").into()),
    }
}
/// A bucket's prefix length and its entries in key order.
fn read_bucket(bytes: &[u8]) -> Result<(u8, Vec<Entry<'_>>)> {
    fn parse(bytes: &[u8]) -> Option<(u8, Vec<Entry<'_>>)> {
        let (&depth, mut rest) = bytes.split_first()?;
        let mut entries: Vec<Entry<'_>> = Vec::with_capacity(BUCKET + 1);
        while !rest.is_empty() {
            let (key, tail) = rest.split_first_chunk::<32>()?;
            let (&size, tail) = tail.split_first()?;
            let (value, tail) = if size == LONG {
                let (digest, tail) = tail.split_first_chunk::<32>()?;
                let (row, tail) = tail.split_first_chunk::<8>()?;
                let (digest, row) = (Id(*digest), i64::from_le_bytes(*row));
                (Value::Long { digest, row }, tail)
            } else {
                let (bytes, tail) = tail.split_at_checked(usize::from(size))?;
                (Value::Short(bytes), tail)
            };
            let key = Id(*key);
            if entries.last().is_some_and(|last| last.0 >= key) {
                return None;
            }
            entries.push((key, value));
            rest = tail;
        }
        (depth <= DEPTH).then_some((depth, entries))
    }
    parse(bytes).ok_or_else(|| Damaged("a bucket is malformed").into())
}
fn write_bucket(depth: u8, entries: &[Entry<'_>]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(1 + 64 * entries.len());
    bytes.push(depth);
    for (key, value) in entries {
        bytes.extend(key.0);
        match value {
            Value::Short(value) => {
                bytes.push(value.len() as u8);
                bytes.extend_from_slice(value);
            }
            Value::Long { digest, row } => {
                bytes.push(LONG);
                bytes.extend(digest.0);
                bytes.extend(row.to_le_bytes());
            }
        }
    }
    bytes
}
/// Whether the bucket in row `id` covers the position of row `at`, which is
/// the same or later.
fn covers(id: i64, bytes: &[u8], at: i64) -> bool {
    bytes
        .first()
        .is_some_and(|&depth| depth <= DEPTH && at - id < span(depth) as i64)
}
/// The bucket that covers a position. A tree without entries has none.
fn find_bucket(db: &Connection, at: i64) -> Result<Option<(i64, Vec<u8>)>> {
    let found: Option<(i64, Vec<u8>)> = db
        .prepare_cached("SELECT id,bytes FROM buckets WHERE id<=? ORDER BY id DESC LIMIT 1")?
        .query_row([at], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let found = found.filter(|(id, _)| id >> DEPTH == at >> DEPTH);
    if let Some((id, bytes)) = &found {
        ensure!(covers(*id, bytes, at), Damaged("a bucket is missing"));
    }
    Ok(found)
}
/// The bucket of a node with this prefix length and digest.
fn load_bucket(db: &Connection, id: i64, depth: u8, hash: Id) -> Result<Vec<u8>> {
    let stored: Option<Vec<u8>> = db
        .prepare_cached("SELECT bytes FROM buckets WHERE id=?")?
        .query_row([id], |r| r.get(0))
        .optional()?;
    match stored {
        Some(bytes) if bytes.first() == Some(&depth) => Ok(bytes),
        None if hash == EMPTY => Ok(vec![depth]),
        _ => Err(Damaged("a bucket does not match its node").into()),
    }
}
/// Visit a tree's buckets in key order.
fn each_bucket(
    db: &Connection,
    space: Space,
    mut visit: impl FnMut(u8, Vec<Entry<'_>>) -> Result<()>,
) -> Result<()> {
    let mut statement =
        db.prepare_cached("SELECT bytes FROM buckets WHERE id BETWEEN ? AND ? ORDER BY id")?;
    let mut rows = statement.query([row_id(space, 0), row_id(space, span(0) - 1)])?;
    while let Some(row) = rows.next()? {
        let (depth, entries) = read_bucket(row.get_ref(0)?.as_blob()?)?;
        visit(depth, entries)?;
    }
    Ok(())
}
/// Visit a tree's entries in key order.
pub(crate) fn each_entry(
    db: &Connection,
    space: Space,
    mut visit: impl FnMut(Id, Vec<u8>) -> Result<()>,
) -> Result<()> {
    each_bucket(db, space, |_, entries| {
        for (key, value) in entries {
            visit(key, load_value(db, value)?)?;
        }
        Ok(())
    })
}

struct Listing {
    kind: &'static str,
    id: String,
    bytes: Vec<u8>,
}
#[derive(Clone, Copy)]
pub(crate) struct Savepoint {
    undo: usize,
    listings: usize,
}
/// A block's view of both trees: the entries its parent left, with the
/// block's own writes on top. Nothing reaches SQLite before `Changes::apply`.
/// Read through a transaction, because one value can take two queries.
pub(crate) struct Trie<'a> {
    db: &'a Connection,
    /// Rows read so far. The block's changes start from them.
    buckets: RefCell<BTreeMap<i64, Vec<u8>>>,
    read: RefCell<HashMap<Key, Option<Vec<u8>>>>,
    staged: RefCell<BTreeMap<Key, Vec<u8>>>,
    // Every staged write records the value it replaced, so savepoints nest.
    undo: RefCell<Vec<Replaced>>,
    listings: RefCell<Vec<Listing>>,
}
impl<'a> Trie<'a> {
    pub fn new(db: &'a Connection) -> Self {
        Self {
            db,
            buckets: RefCell::default(),
            read: RefCell::default(),
            staged: RefCell::default(),
            undo: RefCell::default(),
            listings: RefCell::default(),
        }
    }
    pub fn get(&self, space: Space, key: Id) -> Result<Option<Vec<u8>>> {
        if let Some(value) = self.staged.borrow().get(&(space, key)) {
            return Ok(Some(value.clone()));
        }
        self.parent(space, key)
    }
    /// The value before this block, whatever the block has written since.
    pub fn parent(&self, space: Space, key: Id) -> Result<Option<Vec<u8>>> {
        if let Some(known) = self.read.borrow().get(&(space, key)) {
            return Ok(known.clone());
        }
        let at = row_id(space, position(key));
        let mut buckets = self.buckets.borrow_mut();
        let mut id = buckets
            .range(..=at)
            .next_back()
            .filter(|(id, bytes)| covers(**id, bytes, at))
            .map(|(id, _)| *id);
        if id.is_none()
            && let Some((found, bytes)) = find_bucket(self.db, at)?
        {
            buckets.insert(found, bytes);
            id = Some(found);
        }
        let mut value = None;
        if let Some(bytes) = id.and_then(|id| buckets.get(&id)) {
            let (_, entries) = read_bucket(bytes)?;
            if let Ok(i) = entries.binary_search_by_key(&key, |entry| entry.0) {
                value = Some(load_value(self.db, entries[i].1)?);
            }
        }
        self.read.borrow_mut().insert((space, key), value.clone());
        Ok(value)
    }
    pub fn set(&self, space: Space, key: Id, value: Vec<u8>) {
        let old = self.staged.borrow_mut().insert((space, key), value);
        self.undo.borrow_mut().push(((space, key), old));
    }
    /// Savepoints nest. Rolling back to one discards every later write,
    /// including those of savepoints taken after it.
    pub fn savepoint(&self) -> Savepoint {
        Savepoint {
            undo: self.undo.borrow().len(),
            listings: self.listings.borrow().len(),
        }
    }
    pub fn rollback(&self, to: Savepoint) {
        let mut staged = self.staged.borrow_mut();
        for (key, old) in self.undo.borrow_mut().drain(to.undo..).rev() {
            match old {
                Some(value) => staged.insert(key, value),
                None => staged.remove(&key),
            };
        }
        self.listings.borrow_mut().truncate(to.listings);
    }
    pub fn record<T: Serialize>(&self, kind: &'static str, id: String, value: &T) -> Result<()> {
        self.listings.borrow_mut().push(Listing {
            kind,
            id,
            bytes: serde_json::to_vec(value)?,
        });
        Ok(())
    }
    /// Work out the new roots and everything this view changes. `nodes` hold
    /// the parent's trees.
    pub fn finish(self, nodes: &Nodes) -> Result<Changes> {
        let staged = self.staged.into_inner();
        let edits: Vec<Edit<'_>> = staged
            .iter()
            .map(|(&(space, key), value)| (space, key, Some(value.as_slice())))
            .collect();
        let mut changes = nodes.update(self.db, &self.buckets.into_inner(), &edits)?;
        changes.listings = self.listings.into_inner();
        Ok(changes)
    }
}

/// The new roots with the rows and nodes that lead to them.
#[derive(Default)]
pub(crate) struct Changes {
    pub roots: [Id; 2],
    patches: [Patch; 2],
    buckets: Vec<(i64, Vec<u8>)>,
    /// Rows of long values to write, or to delete with `None`.
    long: Vec<(i64, Option<Vec<u8>>)>,
    undo: Vec<Replaced>,
    listings: Vec<Listing>,
}
#[derive(Default)]
struct Patch {
    changed: Vec<(u32, Node)>,
    added: Vec<Node>,
}
impl Changes {
    /// Store the changes. A block at `height` also stores what it replaced.
    pub fn apply(&self, db: &Connection, height: Option<u64>) -> Result<()> {
        // Buckets are in row order, so SQLite visits each page once.
        let mut put = db.prepare_cached("REPLACE INTO buckets(id,bytes) VALUES(?,?)")?;
        for (id, bytes) in &self.buckets {
            put.execute(params![id, bytes])?;
        }
        let mut put = db.prepare_cached("REPLACE INTO long_values(id,bytes) VALUES(?,?)")?;
        let mut delete = db.prepare_cached("DELETE FROM long_values WHERE id=?")?;
        for (id, bytes) in &self.long {
            match bytes {
                Some(bytes) => put.execute(params![id, bytes])?,
                None => delete.execute([id])?,
            };
        }
        if let Some(height) = height {
            db.prepare_cached("INSERT INTO undo(height,bytes) VALUES(?,?)")?
                .execute(params![i64::try_from(height)?, encode(&self.undo)?])?;
        }
        let mut put = db.prepare_cached(
            "INSERT INTO listing(kind,id,bytes) VALUES(?,?,?)
             ON CONFLICT(kind,id) DO UPDATE SET bytes=excluded.bytes",
        )?;
        for listing in &self.listings {
            put.execute(params![listing.kind, listing.id, listing.bytes])?;
        }
        Ok(())
    }
}
/// What a block replaced, and the size of that record.
fn read_undo(db: &Connection, height: u64) -> Result<(Vec<Replaced>, usize)> {
    let bytes: Option<Vec<u8>> = db
        .prepare_cached("SELECT bytes FROM undo WHERE height=?")?
        .query_row([i64::try_from(height)?], |r| r.get(0))
        .optional()?;
    let bytes =
        bytes.with_context(|| format!("the changes at height {height} are no longer stored"))?;
    Ok((decode(&bytes)?, bytes.len()))
}
/// Drop what blocks up to a height replaced. Earlier trees are then gone.
pub(crate) fn forget(db: &Connection, height: u64) -> Result<()> {
    db.prepare_cached("DELETE FROM undo WHERE height<=?")?
        .execute([i64::try_from(height)?])?;
    Ok(())
}

/// A node over one key prefix.
#[derive(Clone, Copy, Default)]
struct Node {
    /// The root of the trie with only this prefix's entries.
    hash: Id,
    /// The index of the left half. The right half follows it. A bucket has 0.
    kids: u32,
}
/// Fill in the node `at` a prefix of `depth` bits and those below it. Takes
/// the prefix lengths and digests of its buckets off the front of `rest`.
fn build(nodes: &mut Vec<Node>, at: usize, depth: u8, rest: &mut &[(u8, Id)]) -> Option<()> {
    let (&(level, hash), tail) = rest.split_first()?;
    if level < depth {
        return None;
    }
    nodes[at] = if level == depth {
        *rest = tail;
        Node { hash, kids: 0 }
    } else {
        let kids = nodes.len();
        nodes.extend([Node::default(); 2]);
        build(nodes, kids, depth + 1, rest)?;
        build(nodes, kids + 1, depth + 1, rest)?;
        Node {
            hash: join(depth, nodes[kids].hash, nodes[kids + 1].hash),
            kids: kids as u32,
        }
    };
    Some(())
}

/// The nodes above the buckets of both trees at one height, root first.
#[derive(Clone)]
pub(crate) struct Nodes {
    height: u64,
    trees: [Vec<Node>; 2],
}
impl Default for Nodes {
    fn default() -> Self {
        Self {
            height: 0,
            trees: [vec![Node::default()], vec![Node::default()]],
        }
    }
}
impl Nodes {
    /// Read every bucket.
    pub fn scan(db: &Connection, height: u64) -> Result<Self> {
        let mut scanned = Self {
            height,
            ..Self::default()
        };
        for (space, nodes) in Space::ALL.into_iter().zip(&mut scanned.trees) {
            let mut buckets = Vec::new();
            each_bucket(db, space, |depth, entries| {
                let leaves: Vec<Leaf> = entries.iter().map(leaf_of).collect();
                buckets.push((depth, digest(&leaves)));
                Ok(())
            })?;
            if buckets.is_empty() {
                continue;
            }
            nodes.reserve_exact(2 * buckets.len());
            let mut rest = buckets.as_slice();
            let built = build(nodes, 0, 0, &mut rest);
            ensure!(
                built.is_some() && rest.is_empty(),
                Damaged("the buckets do not cover their tree")
            );
        }
        Ok(scanned)
    }
    pub fn roots(&self) -> [Id; 2] {
        [self.trees[0][0].hash, self.trees[1][0].hash]
    }
    /// Take in changes that are now stored.
    pub fn patch(&mut self, changes: &Changes) {
        for (nodes, patch) in self.trees.iter_mut().zip(&changes.patches) {
            // Grow by an eighth. Doubling would waste memory on a large tree.
            if nodes.capacity() - nodes.len() < patch.added.len() {
                nodes.reserve_exact(patch.added.len() + nodes.len() / 8);
            }
            nodes.extend_from_slice(&patch.added);
            for &(at, node) in &patch.changed {
                nodes[at as usize] = node;
            }
        }
    }
    /// What sorted edits lead to, without storing anything. `loaded` holds
    /// rows that were already read.
    fn update(
        &self,
        db: &Connection,
        loaded: &BTreeMap<i64, Vec<u8>>,
        edits: &[Edit<'_>],
    ) -> Result<Changes> {
        let mut update = Update {
            db,
            loaded,
            space: Space::State,
            nodes: &[],
            last: db
                .prepare_cached("SELECT COALESCE(MAX(id),0) FROM long_values")?
                .query_row([], |r| r.get(0))?,
            patch: Patch::default(),
            changes: Changes::default(),
        };
        for space in Space::ALL {
            let first = edits.partition_point(|edit| edit.0 < space);
            let end = edits.partition_point(|edit| edit.0 <= space);
            update.space = space;
            update.nodes = &self.trees[space as usize];
            update.changes.roots[space as usize] = update.descend(0, 0, 0, &edits[first..end])?;
            update.changes.patches[space as usize] = std::mem::take(&mut update.patch);
        }
        Ok(update.changes)
    }
    /// Undo every block after this height. A peer may ask for this, so it
    /// stops once it has read more than `budget` bytes of records.
    pub fn rebuild(&self, db: &Connection, height: u64, budget: usize) -> Result<Past> {
        ensure!(height <= self.height, "height {height} is not final yet");
        let (mut values, mut size) = (BTreeMap::new(), 0);
        for later in (height + 1..=self.height).rev() {
            ensure!(size <= budget, "height {height} is too old to prove here");
            let (undo, bytes) = read_undo(db, later)?;
            values.extend(undo);
            size += bytes;
        }
        let edits: Vec<Edit<'_>> = values
            .iter()
            .map(|(&(space, key), old)| (space, key, old.as_deref()))
            .collect();
        let changes = self.update(db, &BTreeMap::new(), &edits)?;
        let mut nodes = [HashMap::new(), HashMap::new()];
        for ((nodes, patch), tree) in nodes.iter_mut().zip(changes.patches).zip(&self.trees) {
            nodes.extend(patch.changed);
            nodes.extend((tree.len() as u32..).zip(patch.added));
        }
        Ok(Past {
            roots: changes.roots,
            nodes,
            buckets: changes.buckets.into_iter().collect(),
            values,
        })
    }
    /// A Merkle path in one of the trees that `rebuild` returned.
    pub fn prove(&self, db: &Connection, past: &Past, space: Space, key: Id) -> Result<Path> {
        let node = |at: u32| match past.nodes[space as usize].get(&at) {
            Some(node) => *node,
            None => self.trees[space as usize][at as usize],
        };
        let mut siblings = Vec::new();
        let (mut at, mut depth, mut start) = (node(0), 0, 0);
        while at.kids != 0 {
            let (left, right) = (node(at.kids), node(at.kids + 1));
            // The trie has no fork where one half is empty.
            let go_right = if left.hash == EMPTY || right.hash == EMPTY {
                left.hash == EMPTY
            } else {
                let go_right = bit(key, depth);
                let other = if go_right { left } else { right };
                siblings.push((depth, other.hash));
                go_right
            };
            depth += 1;
            if go_right {
                start += span(depth);
            }
            at = if go_right { right } else { left };
        }
        let id = row_id(space, start);
        let bytes = match past.buckets.get(&id) {
            Some(bytes) => bytes.clone(),
            None => load_bucket(db, id, depth, at.hash)?,
        };
        let (_, entries) = read_bucket(&bytes)?;
        let leaves: Vec<Leaf> = entries.iter().map(leaf_of).collect();
        let mut rest = leaves.as_slice();
        while let Some((depth, left, right)) = fork(rest) {
            let (next, other) = if bit(key, depth) {
                (right, left)
            } else {
                (left, right)
            };
            siblings.push((depth, digest(other)));
            rest = next;
        }
        let mut terminal = None;
        if let Some(&(found, _)) = rest.first() {
            let value = match past.values.get(&(space, found)) {
                Some(old) => old.clone(),
                None => entries
                    .iter()
                    .find(|entry| entry.0 == found)
                    .map(|entry| load_value(db, entry.1))
                    .transpose()?,
            };
            terminal = Some((found, value.context("a leaf has no value")?));
        }
        Ok(Path {
            key,
            terminal,
            siblings,
        })
    }
    /// The largest aligned part of a tree that begins at `start` and fits a
    /// page. A page holds at least one bucket.
    pub fn page(&self, db: &Connection, space: Space, start: u64) -> Result<StatePage> {
        const MISPLACED: &str = "no bucket begins at this position";
        ensure!(start < span(0), MISPLACED);
        let mut statement =
            db.prepare_cached("SELECT id,bytes FROM buckets WHERE id BETWEEN ? AND ? ORDER BY id")?;
        let mut rows = statement.query([row_id(space, start), row_id(space, span(0) - 1)])?;
        let (mut entries, mut size, mut end) = (Vec::new(), 0, start);
        while size < PAGE_BYTES
            && let Some(row) = rows.next()?
        {
            ensure!(row.get::<_, i64>(0)? == row_id(space, end), MISPLACED);
            let (depth, bucket) = read_bucket(row.get_ref(1)?.as_blob()?)?;
            for (key, value) in bucket {
                let value = load_value(db, value)?;
                size += 40 + value.len();
                entries.push((key, value));
            }
            end += span(depth);
        }
        // Only a tree without entries has no buckets.
        ensure!(end > start || start == 0, MISPLACED);
        let fits = |&depth: &u8| start.is_multiple_of(span(depth)) && start + span(depth) <= end;
        let depth = (0..=DEPTH).find(fits).unwrap_or(0);
        let end = start + span(depth);
        entries.truncate(entries.partition_point(|(key, _)| position(*key) < end));
        let nodes = &self.trees[space as usize];
        let (mut at, mut siblings) = (nodes[0], Vec::new());
        for level in 0..depth {
            ensure!(at.kids != 0, Damaged("a bucket does not match its node"));
            let kids = at.kids as usize;
            let (left, right) = (nodes[kids], nodes[kids + 1]);
            let (next, other) = if on_right(start, level) {
                (right, left)
            } else {
                (left, right)
            };
            if other.hash != EMPTY {
                siblings.push((level, other.hash));
            }
            at = next;
        }
        Ok(StatePage {
            depth,
            siblings,
            entries,
        })
    }
}

/// An entry to store, or to leave out with `None`.
type Edit<'a> = (Space, Id, Option<&'a [u8]>);
struct Update<'a> {
    db: &'a Connection,
    loaded: &'a BTreeMap<i64, Vec<u8>>,
    space: Space,
    nodes: &'a [Node],
    /// The last row given to a long value.
    last: i64,
    patch: Patch,
    changes: Changes,
}
impl Update<'_> {
    /// Apply sorted edits to the node `at`, whose prefix has `depth` bits and
    /// begins at `start`. Returns its new digest.
    fn descend(&mut self, at: u32, depth: u8, start: u64, edits: &[Edit<'_>]) -> Result<Id> {
        let node = self.nodes[at as usize];
        if edits.is_empty() {
            return Ok(node.hash);
        }
        let node = if node.kids == 0 {
            self.rewrite(node, depth, start, edits)?
        } else {
            let (left, right) = edits.split_at(edits.partition_point(|edit| !bit(edit.1, depth)));
            let middle = start + span(depth + 1);
            let left = self.descend(node.kids, depth + 1, start, left)?;
            let right = self.descend(node.kids + 1, depth + 1, middle, right)?;
            Node {
                hash: join(depth, left, right),
                ..node
            }
        };
        self.patch.changed.push((at, node));
        Ok(node.hash)
    }
    /// Apply edits to a bucket.
    fn rewrite(&mut self, node: Node, depth: u8, start: u64, edits: &[Edit<'_>]) -> Result<Node> {
        let id = row_id(self.space, start);
        let loaded = self.loaded;
        let stored;
        let bytes = match loaded.get(&id) {
            Some(bytes) => bytes,
            None => {
                stored = load_bucket(self.db, id, depth, node.hash)?;
                &stored
            }
        };
        let (_, mut entries) = read_bucket(bytes)?;
        let before = self.changes.undo.len();
        for &(space, key, value) in edits {
            let found = entries.binary_search_by_key(&key, |entry| entry.0);
            let held = found.ok().map(|i| entries[i].1);
            let old = held.map(|held| load_value(self.db, held)).transpose()?;
            if old.as_deref() == value {
                continue;
            }
            let old_row = match held {
                Some(Value::Long { row, .. }) => Some(row),
                _ => None,
            };
            match (found, self.place(key, value, old_row)) {
                (Ok(i), Some(value)) => entries[i].1 = value,
                (Ok(i), None) => {
                    entries.remove(i);
                }
                (Err(i), Some(value)) => entries.insert(i, (key, value)),
                (Err(_), None) => {}
            }
            self.changes.undo.push(((space, key), old));
        }
        if self.changes.undo.len() == before {
            return Ok(node);
        }
        Ok(self.store(depth, start, &entries))
    }
    /// Keep a short value in its bucket. A long one takes over the row of the
    /// long value it replaces, or gets a new one.
    fn place<'v>(
        &mut self,
        key: Id,
        value: Option<&'v [u8]>,
        old_row: Option<i64>,
    ) -> Option<Value<'v>> {
        let Some(bytes) = value.filter(|bytes| bytes.len() > INLINE) else {
            self.changes.long.extend(old_row.map(|row| (row, None)));
            return value.map(Value::Short);
        };
        let row = old_row.unwrap_or_else(|| {
            self.last += 1;
            self.last
        });
        self.changes.long.push((row, Some(bytes.to_vec())));
        let digest = leaf(key, bytes);
        Some(Value::Long { digest, row })
    }
    /// Write the entries of one prefix, split until every bucket is small.
    fn store(&mut self, depth: u8, start: u64, entries: &[Entry<'_>]) -> Node {
        if entries.len() <= BUCKET || depth == DEPTH {
            let row = (row_id(self.space, start), write_bucket(depth, entries));
            self.changes.buckets.push(row);
            let leaves: Vec<Leaf> = entries.iter().map(leaf_of).collect();
            return Node {
                hash: digest(&leaves),
                kids: 0,
            };
        }
        let slot = self.patch.added.len();
        self.patch.added.extend([Node::default(); 2]);
        let (left, right) = entries.split_at(entries.partition_point(|entry| !bit(entry.0, depth)));
        let left = self.store(depth + 1, start, left);
        let right = self.store(depth + 1, start + span(depth + 1), right);
        self.patch.added[slot] = left;
        self.patch.added[slot + 1] = right;
        Node {
            hash: join(depth, left.hash, right.hash),
            kids: (self.nodes.len() + slot) as u32,
        }
    }
}
/// Both trees at one height, where they differ from the head's.
pub(crate) struct Past {
    pub roots: [Id; 2],
    nodes: [HashMap<u32, Node>; 2],
    buckets: HashMap<i64, Vec<u8>>,
    /// Entries that changed later, with their values at this height.
    values: BTreeMap<Key, Option<Vec<u8>>>,
}

/// The nodes at the head, shared by a process's SQLite connections.
#[derive(Default)]
pub(crate) struct Index(Mutex<Option<Arc<Nodes>>>);
pub(crate) struct Held<'a>(MutexGuard<'a, Option<Arc<Nodes>>>);
impl Index {
    /// A reader takes the nodes before its snapshot begins. A writer keeps
    /// them through its commit. No snapshot is then behind them.
    pub fn hold(&self) -> Result<Held<'_>> {
        let nodes = self.0.lock().map_err(|_| anyhow!("state index poisoned"))?;
        Ok(Held(nodes))
    }
}
impl Held<'_> {
    /// The nodes at the head that `db` reads. They come from the buckets the
    /// first time, or after another process added a block.
    pub fn at(&mut self, db: &Connection, height: u64, roots: [Id; 2]) -> Result<Arc<Nodes>> {
        if let Some(nodes) = &*self.0
            && nodes.height == height
            && nodes.roots() == roots
        {
            return Ok(nodes.clone());
        }
        *self.0 = None;
        let nodes = Arc::new(Nodes::scan(db, height)?);
        ensure!(
            nodes.roots() == roots,
            Damaged("the entries do not lead to the head's roots")
        );
        *self.0 = Some(nodes.clone());
        Ok(nodes)
    }
    /// Move to a block that was just committed. This copies the nodes only
    /// while a reader still holds them.
    pub fn advance(&mut self, height: u64, changes: &Changes) {
        if let Some(nodes) = &mut *self.0
            && nodes.height + 1 == height
        {
            let nodes = Arc::make_mut(nodes);
            nodes.patch(changes);
            nodes.height = height;
        }
    }
}

/// Every entry under one key prefix, with the digests that tie them to a root.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatePage {
    /// Bits in the prefix.
    pub depth: u8,
    /// The other side of each fork above the prefix, from the root down.
    pub siblings: Vec<(u8, Id)>,
    pub entries: Vec<(Id, Vec<u8>)>,
}
impl StatePage {
    /// Check that these are all entries of the tree with this root from
    /// `start` up to the returned position, or to the end with `None`. A page
    /// without entries proves nothing, so a joining node also checks the root
    /// of everything it stored.
    pub(crate) fn verify(&self, start: u64, root: Id) -> Result<Option<u64>> {
        ensure!(
            self.depth <= DEPTH && start < span(0) && start.is_multiple_of(span(self.depth)),
            "misplaced state page"
        );
        let end = start + span(self.depth);
        let inside = |key: Id| (start..end).contains(&position(key));
        ensure!(
            self.entries.iter().all(|(key, _)| inside(*key))
                && self.entries.is_sorted_by(|a, b| a.0 < b.0),
            "misplaced entries in a state page"
        );
        let leaves: Vec<Leaf> = self
            .entries
            .iter()
            .map(|(key, value)| (*key, leaf(*key, value)))
            .collect();
        let mut hash = digest(&leaves);
        let mut below = self.depth;
        for &(depth, sibling) in self.siblings.iter().rev() {
            ensure!(depth < below && sibling != EMPTY, "malformed state page");
            hash = if on_right(start, depth) {
                join(depth, sibling, hash)
            } else {
                join(depth, hash, sibling)
            };
            below = depth;
        }
        ensure!(hash == root, "state page does not match the certified root");
        Ok((end < span(0)).then_some(end))
    }
}
/// The entries that a run of blocks changed, with their values at the head.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateChanges {
    /// The last block of the run.
    pub through: u64,
    pub entries: Vec<(Space, Id, Vec<u8>)>,
}
/// Collect the changes after a height, up to the head or about a page of them.
pub(crate) fn changes_after(db: &Connection, after: u64, head: u64) -> Result<StateChanges> {
    ensure!(after <= head, "height {after} is not final yet");
    let tree = Trie::new(db);
    let mut entries = BTreeMap::new();
    let (mut through, mut size) = (after, 0);
    while through < head && size < PAGE_BYTES {
        through += 1;
        for ((space, key), _) in read_undo(db, through)?.0 {
            let value = tree
                .get(space, key)?
                .ok_or(Damaged("a changed entry is missing"))?;
            size += 40 + value.len();
            entries.insert((space, key), value);
        }
    }
    Ok(StateChanges {
        through,
        entries: entries
            .into_iter()
            .map(|((space, key), value)| (space, key, value))
            .collect(),
    })
}

pub(crate) fn list<T: DeserializeOwned>(db: &Connection, kind: &str) -> Result<Vec<T>> {
    let mut statement = db.prepare_cached("SELECT bytes FROM listing WHERE kind=? ORDER BY id")?;
    let mut rows = statement.query([kind])?;
    let mut values = Vec::new();
    while let Some(row) = rows.next()? {
        values.push(serde_json::from_slice(row.get_ref(0)?.as_blob()?)?);
    }
    Ok(values)
}

#[cfg(test)]
mod tests;
