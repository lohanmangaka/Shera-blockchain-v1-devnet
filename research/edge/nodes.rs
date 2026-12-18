// Only in the CI scratch crate. Record reads of pre-existing trie nodes.
// A branch's representative key isn't committed separately. Include its
// leftmost path so the auditor can derive the key from authenticated data.
impl Trie<'_> {
    pub(crate) fn start_reads(&self) -> usize {
        self.observed.replace(Some(HashSet::new()));
        self.cache.borrow().new_ids.len()
    }
    pub(crate) fn end_reads(&self, mark: usize) -> Result<Vec<NodeRecord>> {
        let mut reads = self.observed.take().unwrap();
        for id in &self.cache.borrow().new_ids[mark..] {
            reads.remove(id);
        }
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
        for rec in records {
            ensure!(map.insert(rec.id(), rec).is_none());
        }
        let mut cache = self.cache.borrow_mut();
        for (&id, rec) in &map {
            let node = match rec {
                NodeRecord::Leaf { key, value } => Node::Leaf {
                    key: *key,
                    value: value.clone(),
                },
                NodeRecord::Branch { depth, left, right } => {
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
