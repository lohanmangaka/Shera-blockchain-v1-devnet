//! One canonical radix frontier per batch. Validators hash public changes,
//! not individual accesses. Opaque subtrees include authenticated endpoints.
use super::*;
use crate::types::{Id, hash};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Balance: (0, holder, asset). Storage: (contract, owner or 0, slot).
/// Nonzero IDs are global handles in one address space.
pub type Key = (u32, u32, u128);
// Immutable path-compressed radix tree. A snapshot is a single Arc. A
// point update allocates at most 192 forks and keeps sibling hashes intact.
use std::sync::Arc;

#[derive(Clone, Default)]
pub struct Ledger(Option<Arc<Tree>>);

struct Tree {
    node: Node,
    digest: Id,
    body: Body,
}
enum Body {
    Value(u128),
    Fork(usize, Arc<Tree>, Arc<Tree>),
}
fn common(a: Key, b: Key) -> usize {
    if a.0 != b.0 {
        (a.0 ^ b.0).leading_zeros() as usize
    } else if a.1 != b.1 {
        32 + (a.1 ^ b.1).leading_zeros() as usize
    } else {
        64 + (a.2 ^ b.2).leading_zeros() as usize
    }
}
fn right(k: Key, depth: usize) -> bool {
    path(k)[depth / 8] & (128 >> (depth % 8)) != 0
}
impl Tree {
    fn new(node: Node, body: Body) -> Arc<Self> {
        Arc::new(Tree {
            digest: node.root(),
            node,
            body,
        })
    }
    fn leaf(k: Key, v: u128) -> Arc<Self> {
        Self::new(Node::leaf(k, v), Body::Value(v))
    }
    fn fork(depth: usize, l: Arc<Self>, r: Arc<Self>) -> Arc<Self> {
        let node = Node {
            lo: l.node.lo,
            hi: r.node.hi,
            inner: hash("Shera fork 1", &[&l.digest.0, &r.digest.0]),
        };
        Self::new(node, Body::Fork(depth, l, r))
    }
    fn update(self: &Arc<Self>, k: Key, v: u128) -> Option<Arc<Self>> {
        let depth = common(self.node.lo, self.node.hi);
        let meet = common(k, self.node.lo);
        if meet < depth {
            if v == 0 {
                return Some(self.clone());
            }
            let leaf = Self::leaf(k, v);
            return Some(if k < self.node.lo {
                Self::fork(meet, leaf, self.clone())
            } else {
                Self::fork(meet, self.clone(), leaf)
            });
        }
        match &self.body {
            Body::Value(_) => (v != 0).then(|| Self::leaf(k, v)),
            Body::Fork(d, l, r) => Some(if right(k, *d) {
                r.update(k, v)
                    .map_or_else(|| l.clone(), |new| Self::fork(*d, l.clone(), new))
            } else {
                l.update(k, v)
                    .map_or_else(|| r.clone(), |new| Self::fork(*d, new, r.clone()))
            }),
        }
    }
    // Walk the union of a trusted Patricia tree and a sorted change set.
    // Every visited branch is rebuilt at most once. A subtree with no
    // intersecting prefix is shared with the parent and emitted unchanged.
    fn patch(
        old: Option<&Arc<Self>>,
        entries: &[(Key, u128, u128)],
        frontier: &mut Vec<Node>,
    ) -> Result<Option<Arc<Self>>> {
        let Some(&(first, prior, value)) = entries.first() else {
            if let Some(node) = old {
                frontier.push(node.node.clone())
            }
            return Ok(old.cloned());
        };
        let last = entries[entries.len() - 1].0;
        let lo = old.map_or(first, |t| t.node.lo.min(first));
        let hi = old.map_or(last, |t| t.node.hi.max(last));
        if lo == hi {
            let stored = match old {
                Some(t) => match t.body {
                    Body::Value(x) => x,
                    Body::Fork(..) => return Err(anyhow!("invalid leaf")),
                },
                None => 0,
            };
            ensure!(stored == prior, "incorrect previous value");
            return Ok(if prior == value {
                old.cloned()
            } else if value == 0 {
                None
            } else {
                Some(Self::leaf(lo, value))
            });
        }
        let depth = common(lo, hi);
        let mid = entries.partition_point(|e| !right(e.0, depth));
        let (left, right_tree) = match old {
            Some(t) => match &t.body {
                Body::Fork(d, l, r) if *d == depth => (Some(l), Some(r)),
                _ if right(t.node.lo, depth) => (None, Some(t)),
                _ => (Some(t), None),
            },
            None => (None, None),
        };
        let lhs = Self::patch(left, &entries[..mid], frontier)?;
        let rhs = Self::patch(right_tree, &entries[mid..], frontier)?;
        Ok(match (lhs, rhs) {
            (Some(l), Some(r)) => Some(Self::fork(depth, l, r)),
            (l, r) => l.or(r),
        })
    }
    fn collect(&self, keys: &BTreeSet<Key>, out: &mut Vec<Node>) {
        // Also open a branch for insertion *outside* its old endpoints
        // when the new key shares that branch's prefix.
        let lo = self.node.lo;
        let d = common(lo, self.node.hi);
        let overlap = keys.range(lo..).next().is_some_and(|&k| common(lo, k) >= d)
            || keys
                .range(..lo)
                .next_back()
                .is_some_and(|&k| common(lo, k) >= d);
        if !overlap {
            out.push(self.node.clone())
        } else if let Body::Fork(_, l, r) = &self.body {
            l.collect(keys, out);
            r.collect(keys, out)
        }
    }
}
impl Ledger {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn get(&self, k: &Key) -> Option<&u128> {
        let mut cur = self.0.as_deref()?;
        loop {
            match &cur.body {
                Body::Value(v) => return (cur.node.lo == *k).then_some(v),
                Body::Fork(d, l, r) => cur = if right(*k, *d) { r } else { l },
            }
        }
    }
    pub fn insert(&mut self, k: Key, v: u128) {
        self.0 = match &self.0 {
            None => (v != 0).then(|| Tree::leaf(k, v)),
            Some(t) => t.update(k, v),
        }
    }
    pub fn remove(&mut self, k: &Key) {
        self.insert(*k, 0)
    }
}
impl std::ops::Index<&Key> for Ledger {
    type Output = u128;
    fn index(&self, k: &Key) -> &u128 {
        self.get(k).expect("missing ledger entry")
    }
}
impl<const N: usize> From<[(Key, u128); N]> for Ledger {
    fn from(entries: [(Key, u128); N]) -> Self {
        let mut s = Self::new();
        for (k, v) in entries {
            s.insert(k, v);
        }
        s
    }
}
pub fn root(s: &Ledger) -> Id {
    s.0.as_ref()
        .map_or_else(|| hash("Shera empty 1", &[]), |t| t.digest)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Call {
    pub sender: u32,
    /// Additional account handles follow the sender in the signed call.
    pub accounts: Vec<u32>,
    pub contract: u32,
    pub gas: u32,
    pub args: Vec<u128>,
    pub deposits: Vec<(u64, u128)>,
}
#[derive(Default, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub ok: bool,
    pub gas: u32,
    pub events: Vec<u128>,
    pub payments: Vec<(u32, u128, u128)>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Node {
    lo: Key,
    hi: Key,
    inner: Id,
}
impl Node {
    fn leaf(k: Key, v: u128) -> Self {
        Self {
            lo: k,
            hi: k,
            inner: hash("Shera leaf 1", &[&v.to_le_bytes()]),
        }
    }
    fn root(&self) -> Id {
        hash(
            "Shera interval 1",
            &[&path(self.lo), &path(self.hi), &self.inner.0],
        )
    }
}
fn path((a, b, c): Key) -> [u8; 24] {
    let mut p = [0; 24];
    p[..4].copy_from_slice(&a.to_be_bytes());
    p[4..8].copy_from_slice(&b.to_be_bytes());
    p[8..].copy_from_slice(&c.to_be_bytes());
    p
}
fn tree(nodes: &[Node]) -> Result<Node> {
    let lo = nodes[0].lo;
    let hi = nodes.last().unwrap().hi;
    let node = if nodes.len() == 1 {
        nodes[0].clone()
    } else {
        let (l, h) = (path(lo), path(hi));
        let i = (0..24)
            .find(|&i| l[i] != h[i])
            .ok_or_else(|| anyhow!("duplicate interval"))?;
        let mask = 128u8 >> (l[i] ^ h[i]).leading_zeros();
        let mid = nodes.partition_point(|v| path(v.lo)[i] & mask == 0);
        ensure!(
            mid > 0 && mid < nodes.len() && path(nodes[mid - 1].hi)[i] & mask == 0,
            "non-canonical branch"
        );
        let a = tree(&nodes[..mid])?;
        let b = tree(&nodes[mid..])?;
        Node {
            lo,
            hi,
            inner: hash("Shera fork 1", &[&a.root().0, &b.root().0]),
        }
    };
    Ok(node)
}
fn combine(mut nodes: Vec<Node>) -> Result<Id> {
    if nodes.is_empty() {
        return Ok(hash("Shera empty 1", &[]));
    }
    nodes.sort_unstable_by_key(|n| n.lo);
    ensure!(
        nodes.iter().all(|v| v.lo <= v.hi) && nodes.windows(2).all(|w| w[0].hi < w[1].lo),
        "overlapping intervals"
    );
    Ok(tree(&nodes)?.root())
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Delta {
    pub entries: Vec<(Key, u128, u128)>,
    frontier: Vec<Node>,
}
impl Delta {
    pub(super) fn from_values(pre: &Ledger, values: BTreeMap<Key, u128>) -> Result<(Ledger, Self)> {
        let mut frontier = vec![];
        let entries = values
            .into_iter()
            .map(|(k, v)| (k, *pre.get(&k).unwrap_or(&0), v))
            .collect::<Vec<_>>();
        let post = Ledger(Tree::patch(pre.0.as_ref(), &entries, &mut frontier)?);
        ensure!(
            frontier.len() <= 65536 && entries.len() <= MAX_CPU * 2,
            "state proof too large"
        );
        Ok((post, Self { entries, frontier }))
    }

    /// Full-state validators authenticate each old value and every omitted
    /// subtree against their local snapshot. Root-only peers use check().
    pub(super) fn apply(&self, pre: &Ledger) -> Result<Ledger> {
        self.validate_entries()?;
        let mut canonical = Vec::new();
        let post = Ledger(Tree::patch(pre.0.as_ref(), &self.entries, &mut canonical)?);
        // A root-only peer also accepts a valid, less compact opening of
        // the same subtrees. Retain identical acceptance for that encoding.
        if self.frontier != canonical {
            self.check(root(pre), root(&post))?;
        }
        Ok(post)
    }

    pub(super) fn new(pre: &Ledger, post: &Ledger, keys: BTreeSet<Key>) -> Result<Self> {
        let mut frontier = vec![];
        if let Some(t) = &pre.0 {
            t.collect(&keys, &mut frontier)
        }
        let entries = keys
            .into_iter()
            .map(|k| (k, *pre.get(&k).unwrap_or(&0), *post.get(&k).unwrap_or(&0)))
            .collect();
        Ok(Self { entries, frontier })
    }
    fn validate_entries(&self) -> Result<()> {
        ensure!(self.frontier.len() <= 65536, "frontier too large");
        ensure!(
            self.entries.windows(2).all(|w| w[0].0 < w[1].0),
            "state rows out of order"
        );
        for &(k, old, new) in &self.entries {
            ensure!(
                k.0 != u32::MAX || (old == new && old <= u64::MAX as u128),
                "invalid read-only cell"
            );
        }
        Ok(())
    }
    pub(super) fn check(&self, pre: Id, post: Id) -> Result<()> {
        self.validate_entries()?;
        for n in &self.frontier {
            ensure!(
                n.lo <= n.hi
                    && self
                        .entries
                        .get(self.entries.partition_point(|entry| entry.0 < n.lo))
                        .is_none_or(|entry| entry.0 > n.hi),
                "hidden key"
            )
        }
        for (before, claimed) in [(true, pre), (false, post)] {
            let mut nodes = self.frontier.clone();
            for &(k, x, y) in &self.entries {
                let v = if before { x } else { y };
                if v != 0 {
                    nodes.push(Node::leaf(k, v))
                }
            }
            ensure!(combine(nodes)? == claimed, "incorrect ledger root");
        }
        Ok(())
    }
    pub(super) fn rows(&self) -> Vec<Row> {
        self.entries
            .iter()
            .map(|&((c, o, k), a, z)| {
                let mut r = vec![F::ONE, F::from_u32(c), F::from_u32(o)];
                put(&mut r, k);
                put(&mut r, a);
                put(&mut r, z);
                r
            })
            .collect()
    }
}

// Rows per key in increasing processor time. Carry both the settled and
// tentative value. A reverted call can observe its own earlier writes.
pub(super) const MEM: usize = 51;
pub(super) fn finish(t: &mut Tables, pre: &Ledger, post: &Ledger) -> Result<Delta> {
    t.memory
        .sort_by_key(|r| std::array::from_fn::<_, 7, _>(|i| r[i + 1].as_canonical_u64()));
    let mut keys = BTreeSet::new();
    for i in 0..t.memory.len() {
        let rows = &mut t.memory;
        let first = i == 0 || rows[i - 1][1..7] != rows[i][1..7];
        let last = i + 1 == rows.len() || rows[i + 1][1..7] != rows[i][1..7];
        let (head, rest) = rows.split_at_mut(i);
        let r = &mut rest[0];
        let key = (
            r[1].as_canonical_u64() as u32,
            r[2].as_canonical_u64() as u32,
            (0..4).fold(0u128, |a, j| {
                a | ((r[3 + j].as_canonical_u64() as u128) << (32 * j))
            }),
        );
        keys.insert(key);
        r[18] = F::from_bool(first);
        r[19] = F::from_bool(last);
        store(r, 20, *pre.get(&key).unwrap_or(&0));
        store(r, 24, *post.get(&key).unwrap_or(&0));
        let before = if first {
            word(*pre.get(&key).unwrap_or(&0))
        } else {
            let prev = &head[i - 1];
            let same = prev[8] == r[8];
            r[28] = F::from_bool(same);
            r[29] = inv(r[8] - prev[8]);
            let gap = r[7].as_canonical_u64() - prev[7].as_canonical_u64() - 1;
            bits(&mut r[30..47], gap);
            let j = if same || prev[9] == F::ZERO { 47 } else { 14 };
            prev[j..j + 4].try_into().unwrap()
        };
        r[47..51].copy_from_slice(&before);
    }
    Delta::new(pre, post, keys)
}
pub(super) fn memory<AB: InteractionBuilder<F = F>>(b: &mut AB, r: &[AB::Var], n: &[AB::Var]) {
    for i in [0, 18, 19, 28] {
        b.assert_bool(r[i])
    }
    let on = r[0];
    let start = r[18];
    let last = r[19];
    b.assert_zero(start * (AB::Expr::ONE - on));
    b.assert_zero(last * (AB::Expr::ONE - on));
    b.when_first_row().assert_eq(on, start);
    b.when_last_row().assert_eq(on, last);
    b.when_transition().assert_eq(on - last, n[0] - n[18]);
    bus(
        b,
        "memory",
        ext::<AB>(&r[1..18]),
        -Into::<AB::Expr>::into(on),
    );
    let mut m = ext::<AB>(&r[1..7]);
    m.extend(ext::<AB>(&r[20..28]));
    bus(b, "state", m, start.into());
    let gap = small::<AB>(b, &n[30..47]);
    let mut link = b.when_transition();
    let mut link = link.when(on - last);
    for i in (1..7).chain(20..28) {
        link.assert_eq(r[i], n[i])
    }
    link.assert_eq(n[7], r[7] + gap + F::ONE);
    let diff = n[8] - r[8];
    link.assert_eq(diff.clone() * n[29], AB::Expr::ONE - n[28]);
    link.assert_zero(diff * n[28]);
    for j in 0..4 {
        let old = r[47 + j];
        let z = r[14 + j];
        let settled = old + r[9] * (z - old);
        link.assert_eq(n[47 + j], settled.clone() + n[28] * (old - settled.clone()));
        link.assert_eq(n[10 + j], settled.clone() + n[28] * (z - settled));
    }
    for j in 0..4 {
        b.when(start).assert_eq(r[20 + j], r[10 + j]);
        b.when(start).assert_eq(r[20 + j], r[47 + j]);
        b.when(last)
            .assert_eq(r[24 + j], r[47 + j] + r[9] * (r[14 + j] - r[47 + j]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shared_patch_matches_sequential_insertion_and_frontier() -> Result<()> {
        let mut s = Ledger::new();
        let mut seed = 19u128;
        for epoch in 0..40 {
            let mut updates = BTreeMap::new();
            for j in 0..(epoch * 3) {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                let key = match j % 3 {
                    0 => (1, 0, seed % 63),
                    1 => (0, (seed % 23) as u32, seed % 5),
                    _ => (1, 0, seed),
                };
                updates.insert(key, if seed & 3 == 0 { 0 } else { seed });
            }
            let mut next = s.clone();
            for (&k, &v) in &updates {
                next.insert(k, v)
            }
            let expected = Delta::new(&s, &next, updates.keys().copied().collect())?;
            let (actual, mut delta) = Delta::from_values(&s, updates)?;
            assert_eq!(delta.frontier, expected.frontier);
            assert_eq!(delta.entries, expected.entries);
            assert_eq!(root(&actual), root(&next));
            delta.check(root(&s), root(&next))?;
            assert_eq!(root(&delta.apply(&s)?), root(&next));
            if let Some(first) = delta.entries.first_mut() {
                first.1 ^= 1;
                assert!(delta.apply(&s).is_err());
            }
            s = next;
        }
        let changes = BTreeMap::from([((1, 0, 0), 1), ((1, 0, 1), 2)]);
        let (s, _) = Delta::from_values(&Ledger::new(), changes)?;
        let (s, d) = Delta::from_values(&s, BTreeMap::from([((1, 0, 0), 0), ((1, 0, 1), 0)]))?;
        assert_eq!(root(&s), root(&Ledger::new()));
        assert!(d.frontier.is_empty());
        Ok(())
    }
    #[test]
    fn sparse_changes_reuse_old_subtrees() -> Result<()> {
        let mut s = Ledger::new();
        for i in 0..1024 {
            s.insert((i + 1, i * 7, u128::MAX), i as u128 + 1);
        }
        let old = s.clone();
        let mut keys = BTreeSet::new();
        for (k, v) in [
            ((1024, 1023 * 7, u128::MAX), 0),
            ((77, 0, 91), 1000),
            ((1, 0, 0), 4),
            ((59, 58 * 7, u128::MAX), 202),
            ((5000, 0, 0), 99),
            ((75, 3, 4), 0),
        ] {
            s.insert(k, v);
            keys.insert(k);
        }
        let mut delta = Delta::new(&old, &s, keys)?;
        assert!(delta.frontier.len() < 55);
        delta.check(root(&old), root(&s))?;
        delta.frontier[0].inner = Id([0; 32]);
        assert!(delta.check(root(&old), root(&s)).is_err());
        // 8 is outside [10,13] but belongs under the same compressed fork.
        let x = Ledger::from([((1, 0, 10), 1), ((1, 0, 13), 2)]);
        let mut y = x.clone();
        y.insert((1, 0, 8), 3);
        let d = Delta::new(&x, &y, BTreeSet::from([(1, 0, 8)]))?;
        d.check(root(&x), root(&y))?;
        assert_eq!(
            root(&y),
            root(&Ledger::from([
                ((1, 0, 8), 3),
                ((1, 0, 13), 2),
                ((1, 0, 10), 1)
            ]))
        );
        Ok(())
    }
}
