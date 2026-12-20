//! Opt-in research proofs for signed public Invoke blocks.
//!
//! The stateless verifier authenticates the original registry, state reads,
//! public effects and transition, and rebuilds a periodic arithmetic tape.
//! One non-hiding STARK constrains its register dependencies across all
//! contracts. No proof is consulted by block admission or consensus.
mod air;
mod tape;

use super::{
    Block, Connection, Genesis, Header, Id, Ledger, NodeRecord, Receipt, Trie, ValidatorSet,
    execute_block,
};
use crate::{
    chain::Action,
    types::{encode, hash},
};
use anyhow::{Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use std::time::Instant;

pub(super) use tape::Engine;
use tape::{Hint, Tape};

const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_NODES: usize = 32768;
const MAX_HINTS: usize = air::MAX_ROWS * 3 + 4096;

#[derive(Debug, Clone, Serialize)]
pub struct Stats {
    pub active_rows: usize,
    pub padded_rows: usize,
    pub width: usize,
    pub state_nodes: usize,
    pub state_bytes: usize,
    pub advice_bytes: usize,
    pub stark_bytes: usize,
    pub stark_ns: u64,
}

pub struct Proved {
    pub bytes: Vec<u8>,
    pub receipts: Vec<Receipt>,
    pub stats: Stats,
}

pub struct Checked {
    pub receipts: Vec<Receipt>,
    pub stark_ns: u64,
}

// The caller supplies a trusted parent and its active committee. The proposal
// signature, transaction list and header are checked here. Votes/finality
// remain independent. All actions in the batch must be public invocations.
fn statement(g: &Genesis, parent: &Header, set: &ValidatorSet, b: &Block) -> Result<Id> {
    ensure!(g.id()? == parent.genesis, "genesis mismatch");
    set.validate()?;
    b.check_proposal(parent, g, set)?;
    ensure!(
        !b.transactions.is_empty()
            && b.transactions
                .iter()
                .all(|t| matches!(t.intent.action, Action::Invoke { .. })),
        "expected a nonempty Invoke batch"
    );
    b.header.id()
}

fn machine(t: &Tape, id: Id, public: &[u8]) -> Result<air::Machine> {
    t.check()?;
    let context = hash("Shera public contract proof v1", &[&id.0, public]);
    air::Machine::new(&t.rows, context)
}

impl Ledger {
    /// Same proposal, state transition and receipt checks as the proof path.
    /// Discards writes. The parent must still be present in this ledger.
    pub fn replay_contract_block(
        &self,
        parent: &Header,
        set: &ValidatorSet,
        b: &Block,
    ) -> Result<Vec<Receipt>> {
        statement(self.genesis(), parent, set, b)?;
        let tree = Trie::new(&self.db);
        let (_, receipts, _) = execute_block(&tree, self.genesis(), parent, set, b, None)?;
        Ok(receipts)
    }

    /// Prove a proposed block without modifying the database. The proof
    /// carries a shared multiproof, arithmetic advice and one STARK.
    pub fn prove_contract_block(
        &self,
        parent: &Header,
        set: &ValidatorSet,
        b: &Block,
    ) -> Result<Proved> {
        self.prepare_contract_block(parent, set, b)?.prove()
    }

    /// Separate execution and tape construction for profiling. Reusing
    /// a prepared batch never changes the committed statement.
    pub fn prepare_contract_block(
        &self,
        parent: &Header,
        set: &ValidatorSet,
        b: &Block,
    ) -> Result<PreparedBatch> {
        let id = statement(self.genesis(), parent, set, b)?;
        let tree = Trie::new(&self.db);
        let (_, receipts, engine) = execute_block(
            &tree,
            self.genesis(),
            parent,
            set,
            b,
            Some(Engine::default()),
        )?;
        let tape = engine.expect("prover engine").into_inner().finish()?;
        let nodes = tree.witness()?;
        ensure!(
            nodes.len() <= MAX_NODES && tape.hints.len() <= MAX_HINTS,
            "oversize VM witness"
        );
        let mut bytes = encode(&nodes)?;
        let state_bytes = bytes.len();
        bytes.extend(encode(&tape.hints)?);
        let advice_bytes = bytes.len() - state_bytes;
        let air = machine(&tape, id, &bytes)?;
        let stats = Stats {
            active_rows: tape.rows.len(),
            padded_rows: air.height,
            width: air::WIDTH,
            state_nodes: nodes.len(),
            state_bytes,
            advice_bytes,
            stark_bytes: 0,
            stark_ns: 0,
        };
        Ok(PreparedBatch {
            bytes,
            stats,
            receipts,
            air,
            rows: tape.rows,
        })
    }
}

pub struct PreparedBatch {
    bytes: Vec<u8>,
    stats: Stats,
    receipts: Vec<Receipt>,
    air: air::Machine,
    rows: Vec<air::Row>,
}

impl PreparedBatch {
    pub fn commitment_ns(&self) -> Result<u64> {
        self.air.commitment_ns(&self.rows)
    }
    pub fn prove(&self) -> Result<Proved> {
        let mut bytes = self.bytes.clone();
        let mut stats = self.stats.clone();
        let receipts = self.receipts.clone();
        let start = Instant::now();
        let proof = self.air.prove(&self.rows)?;
        let stark_ns = start.elapsed().as_nanos() as u64;
        ensure!(bytes.len() + proof.len() <= MAX_BYTES, "oversize VM proof");
        stats.stark_bytes = proof.len();
        stats.stark_ns = stark_ns;
        bytes.extend(proof);
        Ok(Proved {
            bytes,
            receipts,
            stats,
        })
    }
}

fn section<T: DeserializeOwned + Serialize>(data: &[u8], limit: usize) -> Result<(Vec<T>, &[u8])> {
    let (count, _) = postcard::take_from_bytes::<usize>(data)?;
    ensure!(count <= limit, "oversize VM section");
    let (values, rest) = postcard::take_from_bytes::<Vec<T>>(data)?;
    ensure!(
        encode(&values)? == data[..data.len() - rest.len()],
        "noncanonical VM section"
    );
    Ok((values, rest))
}

/// Verify against a trusted parent and the signed proposal, with no local
/// state or program cache. Returns receipts only after *both* checks pass.
pub fn verify(
    g: &Genesis,
    parent: &Header,
    set: &ValidatorSet,
    b: &Block,
    bytes: &[u8],
) -> Result<Checked> {
    ensure!(bytes.len() <= MAX_BYTES, "oversize VM proof");
    let id = statement(g, parent, set, b)?;
    let (nodes, tail) = section::<NodeRecord>(bytes, MAX_NODES)?;
    let (hints, proof) = section::<Hint>(tail, MAX_HINTS)?;
    let public = &bytes[..bytes.len() - proof.len()];
    let db = Connection::open_in_memory()?;
    let tree = Trie::new(&db);
    tree.install_reads(nodes)?;
    let engine = Engine::new(Tape::verifier(hints));
    let (_, receipts, engine) = execute_block(&tree, g, parent, set, b, Some(engine))?;
    ensure!(tree.complete(), "missing state witness");
    let tape = engine.expect("verification engine").into_inner().finish()?;
    let air = machine(&tape, id, public)?;
    let start = Instant::now();
    air.verify(proof)?;
    Ok(Checked {
        receipts,
        stark_ns: start.elapsed().as_nanos() as u64,
    })
}
