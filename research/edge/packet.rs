// Honest-workload experiment. Input consists only of local CI fixtures.
// The current chain does not bind a slice manifest. No consensus interface.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Boundary {
    pos: usize,
    state: Id,
    registry: Id,
    gas: u64,
    burn: u128,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    before: Boundary,
    after: Boundary,
    txs: Id,
    receipts: Id,
}

fn begin(parent: &Header) -> Boundary {
    Boundary {
        pos: 0,
        state: parent.state_root,
        registry: parent.registry_root,
        gas: 0,
        burn: 0,
    }
}

pub fn check_manifest(parent: &Header, header: &Header, parts: &[Claim]) -> Result<Id> {
    ensure!(parent.id()? == header.parent && parent.height + 1 == header.height);
    let mut at = begin(parent);
    for claim in parts {
        ensure!(
            claim.before == at
                && claim.after.pos > at.pos
                && claim.after.pos <= header.tx_count as usize
        );
        ensure!(claim.after.gas >= at.gas && claim.after.burn >= at.burn);
        at = claim.after;
    }
    ensure!(
        at.state == header.state_root
            && at.registry == header.registry_root
            && at.gas == header.gas_used
            && at.pos == header.tx_count as usize
    );
    crate::types::digest("Shera research segment manifest v1", &(header.id()?, parts))
}

fn replay_part(
    tree: &Trie<'_>,
    g: &Genesis,
    parent: &Header,
    h: &Header,
    start: Boundary,
    txs: &[SignedTx],
) -> Result<(Claim, Vec<Receipt>)> {
    ensure!(g.staking.is_none() && !txs.is_empty());
    let mut roots = Roots {
        state: start.state,
        registry: start.registry,
    };
    tree.stage_state(&mut roots.state);
    let ex = Execution::new(tree, g, g.id()?, parent, h.producer, h.time)?;
    let mut receipts = Vec::with_capacity(txs.len());
    let (mut gas, mut burn) = (start.gas, start.burn);
    for tx in txs {
        let r = ex.apply(&mut roots, tx)?;
        gas = gas.checked_add(r.gas_used).context("gas overflow")?;
        ensure!(gas <= BLOCK_GAS_LIMIT);
        burn = burn.checked_add(r.burned.0).context("burn overflow")?;
        receipts.push(r);
    }
    let pos = start.pos + txs.len();
    if pos == h.tx_count as usize {
        // record_burns reads only the total. Include earlier segments exactly once.
        let mut aggregate = receipts[0].clone();
        aggregate.burned = Amount(burn);
        record_burns(tree, &mut roots, &[aggregate])?;
    }
    tree.finish_state(&mut roots.state)?;
    let after = Boundary {
        pos,
        state: roots.state,
        registry: roots.registry,
        gas,
        burn,
    };
    Ok((
        Claim {
            before: start,
            after,
            txs: tx_root(txs)?,
            receipts: receipt_root(&receipts)?,
        },
        receipts,
    ))
}

impl Ledger {
    pub fn produce_packet(&self, b: &Block, k: usize) -> Result<(Vec<Claim>, Vec<Vec<u8>>)> {
        let parent = self.head()?;
        b.verify_certified(&parent, self.genesis(), &self.committee()?)?;
        ensure!(b.next_committee.is_none());
        let tree = Trie::new(&self.db);
        let mut at = begin(&parent);
        let mut all = Vec::new();
        let mut manifest = Vec::new();
        let mut packets = Vec::new();
        for i in 0..k {
            let part = &b.transactions[at.pos..b.transactions.len() * (i + 1) / k];
            let mark = tree.start_reads();
            let (claim, receipts) =
                replay_part(&tree, self.genesis(), &parent, &b.header, at, part)?;
            let nodes = tree.end_reads(mark)?;
            packets.push(encode(&(part, nodes))?);
            at = claim.after;
            manifest.push(claim);
            all.extend(receipts);
        }
        ensure!(receipt_root(&all)? == b.header.receipt_root);
        check_manifest(&parent, &b.header, &manifest)?;
        Ok((manifest, packets))
    }
}

// An empty database makes every missing trie read fail. Rebuild only the
// supplied nodes from hashes, using no earlier segment's mutable state.
pub fn audit_packet(
    g: &Genesis,
    parent: &Header,
    h: &Header,
    claim: &Claim,
    bytes: &[u8],
) -> Result<usize> {
    let (txs, nodes): (Vec<SignedTx>, Vec<NodeRecord>) = decode(bytes)?;
    ensure!(txs.len() == claim.after.pos - claim.before.pos);
    let num = nodes.len();
    let empty = Connection::open_in_memory()?;
    let tree = Trie::new(&empty);
    tree.install_reads(nodes)?;
    let (computed, _) = replay_part(&tree, g, parent, h, claim.before, &txs)?;
    ensure!(claim == &computed);
    Ok(num)
}
pub fn corrupt_packet(bytes: &[u8]) -> Result<Vec<u8>> {
    let (txs, mut nodes): (Vec<SignedTx>, Vec<NodeRecord>) = decode(bytes)?;
    nodes.retain(|n| !matches!(n, NodeRecord::Leaf { .. }));
    encode(&(txs, nodes))
}
