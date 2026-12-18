// Included in ledger.rs only in the disposable CI crate. All calls use the
// ordinary executor, parent environment and wallet signature verification.
// This is an optimistic cost probe for auditing slices, not a fraud proof.
impl Ledger {
    pub fn timed_slices(&self, b: &Block, count: usize) -> Result<Vec<(usize, u64, u64, u64)>> {
        use std::time::Instant;
        let parent = self.head()?;
        let current = self.committee()?;
        b.verify_certified(&parent, self.genesis(), &current)?;
        let tree = Trie::new(&self.db);
        let mut roots = Roots::from(&parent);
        let mut gas = 0;
        let mut results = Vec::new();
        let mut receipts = Vec::new();
        for i in 0..count {
            let lo = b.transactions.len() * i / count;
            let hi = b.transactions.len() * (i + 1) / count;
            let txs = &b.transactions[lo..hi];
            let start = Instant::now();
            let before = roots.state;
            tree.stage_state(&mut roots.state);
            let ex = Execution::new(
                &tree,
                self.genesis(),
                self.id(),
                &parent,
                b.header.producer,
                b.header.time,
            )?;
            for tx in txs {
                let r = ex.apply(&mut roots, tx)?;
                gas += r.gas_used;
                ensure!(gas <= BLOCK_GAS_LIMIT && r.succeeded());
                receipts.push(r);
            }
            let apply = start.elapsed().as_nanos() as u64;
            if hi == b.transactions.len() {
                record_burns(&tree, &mut roots, &receipts)?;
                let next = settle_epoch(
                    &tree,
                    &mut roots.state,
                    self.genesis().staking.as_ref(),
                    b.header.height,
                    b.header.time,
                    &current,
                )?;
                ensure!(next == b.next_committee);
            }
            tree.finish_state(&mut roots.state)?;
            let boundary = start.elapsed().as_nanos() as u64;
            let statement = crate::types::digest(
                "Shera research slice only",
                &(
                    b.header.id()?,
                    lo as u64,
                    hi as u64,
                    before,
                    roots.state,
                    roots.registry,
                    tx_root(txs)?,
                    receipt_root(&receipts[lo..hi])?,
                    gas,
                ),
            )?;
            std::hint::black_box(statement);
            let total = start.elapsed().as_nanos() as u64;
            results.push((hi - lo, apply, boundary - apply, total));
        }
        ensure!(
            gas == b.header.gas_used
                && roots.state == b.header.state_root
                && roots.registry == b.header.registry_root
                && receipt_root(&receipts)? == b.header.receipt_root
        );
        Ok(results)
    }
}
