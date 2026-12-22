use super::*;
use crate::types::hash;

/// The trie as headers define it, changed one entry at a time with every node
/// in memory. Buckets have to lead to the same roots and paths.
#[derive(Default)]
struct Reference(HashMap<Id, Part>);
enum Part {
    Leaf(Id, Vec<u8>),
    Branch {
        first: Id,
        depth: u8,
        left: Id,
        right: Id,
    },
}
impl Reference {
    fn leaf(&mut self, key: Id, value: &[u8]) -> Id {
        let id = leaf(key, value);
        self.0.insert(id, Part::Leaf(key, value.to_vec()));
        id
    }
    fn branch(&mut self, first: Id, depth: u8, left: Id, right: Id) -> Id {
        let id = branch(depth, left, right);
        let part = Part::Branch {
            first,
            depth,
            left,
            right,
        };
        self.0.insert(id, part);
        id
    }
    fn put(&mut self, root: Id, key: Id, value: &[u8]) -> Id {
        if root == EMPTY {
            return self.leaf(key, value);
        }
        let (first, below) = match self.0[&root] {
            Part::Leaf(first, _) => (first, None),
            Part::Branch {
                first,
                depth,
                left,
                right,
            } => (first, Some((depth, left, right))),
        };
        let differs = (0..=u8::MAX).find(|&depth| bit(first, depth) != bit(key, depth));
        match (differs, below) {
            (None, None) => self.leaf(key, value),
            (Some(at), _) if below.is_none_or(|(depth, ..)| at < depth) => {
                let new = self.leaf(key, value);
                if bit(key, at) {
                    self.branch(first, at, root, new)
                } else {
                    self.branch(key, at, new, root)
                }
            }
            (_, Some((depth, left, right))) if bit(key, depth) => {
                let right = self.put(right, key, value);
                self.branch(first, depth, left, right)
            }
            (_, Some((depth, left, right))) => {
                let left = self.put(left, key, value);
                self.branch(first.min(key), depth, left, right)
            }
            (Some(_), None) => unreachable!("handled by the guard above"),
        }
    }
    fn prove(&self, mut root: Id, key: Id) -> Path {
        let mut siblings = Vec::new();
        while root != EMPTY {
            match &self.0[&root] {
                Part::Leaf(found, value) => {
                    return Path {
                        key,
                        terminal: Some((*found, value.clone())),
                        siblings,
                    };
                }
                Part::Branch {
                    depth, left, right, ..
                } => {
                    let (next, other) = if bit(key, *depth) {
                        (right, left)
                    } else {
                        (left, right)
                    };
                    siblings.push((*depth, *other));
                    root = *next;
                }
            }
        }
        Path {
            key,
            terminal: None,
            siblings,
        }
    }
}

/// Repeatable pseudorandom choices.
struct Dice(u64);
impl Dice {
    fn roll(&mut self, sides: u64) -> u64 {
        self.0 += 1;
        position(hash("Shera test dice", &[&self.0.to_le_bytes()])) % sides
    }
    /// Most keys are uniform, as hashed keys are. Some share their first
    /// five bytes and some every bit that places an entry.
    fn key(&mut self) -> Id {
        let mut key = hash("Shera test key", &[&self.roll(1500).to_le_bytes()]);
        let shared = match self.roll(10) {
            0 => 5,
            1 => 8,
            _ => 0,
        };
        key.0[..shared].fill(0x5a);
        key
    }
    fn value(&mut self) -> Vec<u8> {
        let size = match self.roll(8) {
            0 => 65 + self.roll(400),
            1 => 60 + self.roll(8),
            _ => self.roll(24),
        };
        (0..size).map(|_| self.roll(256) as u8).collect()
    }
    fn writes(&mut self, count: u64) -> Vec<(Space, Id, Vec<u8>)> {
        (0..count)
            .map(|_| {
                let space = Space::ALL[usize::from(self.roll(4) == 0)];
                (space, self.key(), self.value())
            })
            .collect()
    }
}

struct Chain {
    db: Connection,
    nodes: Nodes,
    reference: Reference,
    /// The reference roots of every height.
    roots: Vec<[Id; 2]>,
    entries: BTreeMap<Key, Vec<u8>>,
}
impl Chain {
    fn new() -> Self {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        Self {
            db,
            nodes: Nodes::default(),
            reference: Reference::default(),
            roots: vec![[EMPTY; 2]],
            entries: BTreeMap::new(),
        }
    }
    fn height(&self) -> u64 {
        self.roots.len() as u64 - 1
    }
    fn block(&mut self, writes: Vec<(Space, Id, Vec<u8>)>) {
        let mut roots = self.roots[self.roots.len() - 1];
        let tree = Trie::new(&self.db);
        for (space, key, value) in writes {
            let root = &mut roots[space as usize];
            *root = self.reference.put(*root, key, &value);
            self.entries.insert((space, key), value.clone());
            tree.set(space, key, value);
        }
        let changes = tree.finish(&self.nodes).unwrap();
        assert_eq!(changes.roots, roots);
        let height = self.height() + 1;
        changes.apply(&self.db, Some(height)).unwrap();
        self.nodes.patch(&changes);
        self.nodes.height = height;
        self.roots.push(roots);
    }
    fn check_paths(&self, nodes: &Nodes, height: u64, dice: &mut Dice) {
        let past = nodes.rebuild(&self.db, height, usize::MAX).unwrap();
        let roots = self.roots[height as usize];
        assert_eq!(past.roots, roots);
        for _ in 0..40 {
            let space = Space::ALL[dice.roll(2) as usize];
            let mut key = dice.key();
            if dice.roll(3) == 0 {
                // A key that no block writes.
                key.0[31] ^= 1;
            }
            let path = nodes.prove(&self.db, &past, space, key).unwrap();
            let root = roots[space as usize];
            let expected = self.reference.prove(root, key);
            assert_eq!(encode(&path).unwrap(), encode(&expected).unwrap());
            path.verify(root).unwrap();
        }
    }
}

#[test]
fn buckets_lead_to_the_same_roots_and_paths_as_the_plain_trie() {
    let mut dice = Dice(0);
    let mut chain = Chain::new();
    for block in 0..80 {
        // The sizes vary from one entry to several splits of every bucket.
        let count = [1, 7, 60, 300][block % 4];
        chain.block(dice.writes(count));
    }
    // A block that writes only what is already there changes nothing.
    let same = chain.entries.iter().take(50);
    let same: Vec<_> = same.map(|(&(s, k), v)| (s, k, v.clone())).collect();
    chain.block(same);
    let head = chain.height();
    assert_eq!(chain.roots[head as usize], chain.roots[head as usize - 1]);
    assert!(read_undo(&chain.db, head).unwrap().0.is_empty());

    let tree = Trie::new(&chain.db);
    for (&(space, key), value) in &chain.entries {
        assert_eq!(tree.get(space, key).unwrap().as_ref(), Some(value));
        let mut absent = key;
        absent.0[31] ^= 1;
        assert_eq!(tree.get(space, absent).unwrap(), None);
    }
    for space in Space::ALL {
        let mut stored = Vec::new();
        each_entry(&chain.db, space, |key, value| {
            stored.push(((space, key), value));
            Ok(())
        })
        .unwrap();
        let expected = chain.entries.iter().filter(|entry| entry.0.0 == space);
        assert!(stored.iter().map(|(k, v)| (k, v)).eq(expected));
    }
    // Replaced long values leave no rows behind.
    let rows: i64 = chain
        .db
        .query_row("SELECT count(*) FROM long_values", [], |r| r.get(0))
        .unwrap();
    let long = chain.entries.values().filter(|value| value.len() > INLINE);
    assert_eq!(rows, long.count() as i64);

    // Nodes read back from the buckets are as good as the ones kept.
    let scanned = Nodes::scan(&chain.db, head).unwrap();
    assert_eq!(scanned.roots(), chain.nodes.roots());
    for height in [0, 1, 2, head / 2, head - 1, head] {
        chain.check_paths(&chain.nodes, height, &mut dice);
        chain.check_paths(&scanned, height, &mut dice);
    }
    assert!(chain.nodes.rebuild(&chain.db, head + 1, 0).is_err());
    // A small budget reaches the parent and no older block.
    assert!(chain.nodes.rebuild(&chain.db, head - 1, 0).is_ok());
    assert!(chain.nodes.rebuild(&chain.db, head - 3, 0).is_err());
    forget(&chain.db, head - 2).unwrap();
    assert!(chain.nodes.rebuild(&chain.db, head - 2, usize::MAX).is_ok());
    assert!(
        chain
            .nodes
            .rebuild(&chain.db, head - 3, usize::MAX)
            .is_err()
    );
}

#[test]
fn savepoints_nest_and_never_change_the_parent() {
    let mut chain = Chain::new();
    let (a, b) = (Id([1; 32]), Id([2; 32]));
    let state = Space::State;
    chain.block(vec![(state, a, b"parent".to_vec())]);
    let tree = Trie::new(&chain.db);
    assert_eq!(tree.get(state, a).unwrap().unwrap(), b"parent");
    tree.set(state, a, b"one".to_vec());
    tree.record("test", "kept".into(), &"kept").unwrap();
    let outer = tree.savepoint();
    tree.set(state, a, b"two".to_vec());
    let inner = tree.savepoint();
    tree.set(state, b, b"three".to_vec());
    tree.set(state, a, b"four".to_vec());
    tree.record("test", "dropped".into(), &"dropped").unwrap();
    tree.rollback(inner);
    assert_eq!(tree.get(state, a).unwrap().unwrap(), b"two");
    assert_eq!(tree.get(state, b).unwrap(), None);
    tree.rollback(outer);
    assert_eq!(tree.get(state, a).unwrap().unwrap(), b"one");
    assert_eq!(tree.parent(state, a).unwrap().unwrap(), b"parent");
    // The same key in the other tree is another entry.
    assert_eq!(tree.get(Space::Registry, a).unwrap(), None);
    let changes = tree.finish(&chain.nodes).unwrap();
    assert_eq!(changes.roots, [leaf(a, b"one"), EMPTY]);
    assert!(list::<String>(&chain.db, "test").unwrap().is_empty());
    changes.apply(&chain.db, Some(2)).unwrap();
    assert_eq!(list::<String>(&chain.db, "test").unwrap(), ["kept"]);
}

#[test]
fn pages_and_changes_copy_trees_that_keep_changing() {
    let mut dice = Dice(1_000_000);
    let mut source = Chain::new();
    source.block(dice.writes(1200));
    // The first bucket covers more than one position.
    assert!(source.nodes.page(&source.db, Space::State, 1).is_err());
    let mut copy = Chain::new();
    let store = |copy: &mut Chain, entries: Vec<(Space, Id, Vec<u8>)>| {
        let tree = Trie::new(&copy.db);
        for (space, key, value) in entries {
            tree.set(space, key, value);
        }
        let changes = tree.finish(&copy.nodes).unwrap();
        changes.apply(&copy.db, None).unwrap();
        copy.nodes.patch(&changes);
    };
    let (mut after, mut pages) = (source.height(), 0);
    for space in Space::ALL {
        let mut next = Some(0);
        while let Some(start) = next {
            let page = source.nodes.page(&source.db, space, start).unwrap();
            let root = source.nodes.roots()[space as usize];
            next = page.verify(start, root).unwrap();
            if !page.entries.is_empty() {
                let mut forged = page.clone();
                forged.entries[0].1.push(1);
                assert!(forged.verify(start, root).is_err());
                let mut forged = page.clone();
                forged.entries.pop();
                assert!(forged.verify(start, root).is_err());
                assert!(page.verify(start + span(page.depth), root).is_err());
            }
            if let Some(sibling) = page.siblings.first() {
                let mut forged = page.clone();
                forged.siblings[0].1.0[0] ^= 1;
                assert!(forged.verify(start, root).is_err());
                assert!(sibling.0 < page.depth);
            }
            let entries = page.entries.into_iter().map(|(k, v)| (space, k, v));
            store(&mut copy, entries.collect());
            pages += 1;
            source.block(dice.writes(40));
            if pages % 7 == 0 {
                let changes = changes_after(&source.db, after, source.height()).unwrap();
                assert!(changes.through > after);
                after = changes.through;
                store(&mut copy, changes.entries);
            }
        }
    }
    assert!(pages > 20, "{pages} pages");
    while after < source.height() {
        let changes = changes_after(&source.db, after, source.height()).unwrap();
        after = changes.through;
        store(&mut copy, changes.entries);
    }
    assert_eq!(copy.nodes.roots(), source.nodes.roots());
    let scanned = Nodes::scan(&copy.db, after).unwrap();
    assert_eq!(scanned.roots(), source.nodes.roots());
    assert!(changes_after(&source.db, after + 1, after).is_err());

    // A tree without entries is one empty page.
    let empty = Chain::new();
    let page = empty.nodes.page(&empty.db, Space::State, 0).unwrap();
    assert!(page.entries.is_empty());
    assert_eq!(page.verify(0, EMPTY).unwrap(), None);
    assert!(empty.nodes.page(&empty.db, Space::State, 1).is_err());
}

#[test]
fn readers_keep_their_height_and_damage_is_reported() {
    let mut dice = Dice(2_000_000);
    let mut chain = Chain::new();
    chain.block(dice.writes(400));
    let index = Index::default();
    let first = chain.nodes.roots();
    let reader = index.hold().unwrap().at(&chain.db, 1, first).unwrap();
    let tree = Trie::new(&chain.db);
    tree.set(Space::State, dice.key(), b"later".to_vec());
    let changes = tree.finish(&reader).unwrap();
    changes.apply(&chain.db, Some(2)).unwrap();
    index.hold().unwrap().advance(2, &changes);
    assert_eq!(reader.roots(), first);
    let latest = index
        .hold()
        .unwrap()
        .at(&chain.db, 2, changes.roots)
        .unwrap();
    assert_eq!(latest.roots(), changes.roots);
    assert_ne!(latest.roots(), first);
    // Another process added blocks. The buckets show the head it left.
    let again = index
        .hold()
        .unwrap()
        .at(&chain.db, 7, changes.roots)
        .unwrap();
    assert_eq!((again.height, again.roots()), (7, changes.roots));

    let damaged = |e: anyhow::Error| assert!(e.is::<Damaged>(), "{e:#}");
    damaged(index.hold().unwrap().at(&chain.db, 7, first).err().unwrap());
    let (key, _) = chain
        .entries
        .keys()
        .filter(|key| key.0 == Space::State)
        .map(|key| (key.1, position(key.1)))
        .find(|&(_, at)| find_bucket(&chain.db, at as i64).unwrap().unwrap().0 != 0)
        .unwrap();
    let (id, _) = find_bucket(&chain.db, position(key) as i64)
        .unwrap()
        .unwrap();
    chain
        .db
        .execute("DELETE FROM buckets WHERE id=?", [id])
        .unwrap();
    damaged(Trie::new(&chain.db).get(Space::State, key).unwrap_err());
    damaged(Nodes::scan(&chain.db, 7).err().unwrap());
    assert!(read_bucket(&[DEPTH + 1]).is_err());
    assert!(read_bucket(&[0, 1, 2, 3]).is_err());
}
