//! One canonical radix frontier per batch. Validators hash public changes,
//! not individual accesses. Opaque subtrees include authenticated endpoints.
use super::*;
use crate::types::{Id, hash};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Balance: (0, holder, asset). Storage: (contract, owner or 0, slot).
/// Nonzero IDs are global handles in one address space.
pub type Key = (u32, u32, u128);
pub type Ledger = BTreeMap<Key, u128>;
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Call {
    pub sender: u32,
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
#[derive(Clone, Debug, Serialize, Deserialize)]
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
fn tree(nodes: &[Node], keys: &BTreeSet<Key>, frontier: &mut Vec<Node>) -> Result<Node> {
    let lo = nodes[0].lo;
    let hi = nodes.last().unwrap().hi;
    let hide = keys.range(lo..=hi).next().is_none();
    let mut unused = vec![];
    let dest = if hide { &mut unused } else { &mut *frontier };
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
        let a = tree(&nodes[..mid], keys, dest)?;
        let b = tree(&nodes[mid..], keys, dest)?;
        Node {
            lo,
            hi,
            inner: hash("Shera fork 1", &[&a.root().0, &b.root().0]),
        }
    };
    if hide {
        frontier.push(node.clone())
    }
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
    Ok(tree(&nodes, &BTreeSet::new(), &mut vec![])?.root())
}
fn leaves(s: &Ledger) -> Vec<Node> {
    s.iter()
        .filter_map(|(&k, &v)| (v != 0).then(|| Node::leaf(k, v)))
        .collect()
}
pub fn root(s: &Ledger) -> Id {
    combine(leaves(s)).expect("canonical BTreeMap")
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Delta {
    pub entries: Vec<(Key, u128, u128)>,
    frontier: Vec<Node>,
}
impl Delta {
    pub(super) fn new(pre: &Ledger, post: &Ledger, keys: BTreeSet<Key>) -> Result<Self> {
        let mut frontier = vec![];
        let nodes = leaves(pre);
        if !nodes.is_empty() {
            tree(&nodes, &keys, &mut frontier)?;
        }
        let entries = keys
            .into_iter()
            .map(|k| (k, *pre.get(&k).unwrap_or(&0), *post.get(&k).unwrap_or(&0)))
            .collect();
        Ok(Self { entries, frontier })
    }
    pub(super) fn check(&self, pre: Id, post: Id) -> Result<()> {
        ensure!(self.frontier.len() <= 65536, "frontier too large");
        let mut keys = BTreeSet::new();
        for &(k, old, new) in &self.entries {
            ensure!(
                k.0 != u32::MAX || (old == new && old <= u64::MAX as u128),
                "invalid read-only cell"
            );
            ensure!(keys.insert(k), "duplicate key")
        }
        for n in &self.frontier {
            ensure!(
                n.lo <= n.hi && keys.range(n.lo..=n.hi).next().is_none(),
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
