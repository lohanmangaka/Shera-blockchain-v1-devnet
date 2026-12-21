//! Experimental public Shera execution with a shared CPU and lookup tables.
//! Standalone new-genesis profile. Authorization is separate from execution.
//! A validator must pin the parent registry and key directory, never accept
//! either from the prover. See VM_PROGRESS.md for limits and review status.
use p3_blake3::Blake3;
use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel as Radix2Dit;
use p3_field::{PrimeCharacteristicRing, PrimeField64, extension::CubicTrinomialExtensionField};
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_goldilocks::Goldilocks as F;
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::StarkConfig;
type H = SerializingHasher<Blake3>;
type C = CompressionFunctionFromHasher<Blake3, 2, 32>;
type M = MerkleTreeMmcs<F, u8, H, C, 2, 32>;
type Ext = CubicTrinomialExtensionField<F>;
type Pcs = TwoAdicFriPcs<F, Radix2Dit<F>, M, ExtensionMmcs<F, Ext, M>>;
type Challenger = SerializingChallenger64<F, HashChallenger<u8, Blake3, 32>>;
type Config = StarkConfig<Pcs, Ext, Challenger>;
fn config(domain: &[u8]) -> Config {
    let m = M::new(H::new(Blake3), C::new(Blake3), 0);
    let fri = FriParameters {
        log_blowup: 4,
        log_final_poly_len: 2,
        max_log_arity: 3,
        num_queries: 39,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 16,
        mmcs: ExtensionMmcs::new(m.clone()),
    };
    Config::new(
        Pcs::new(Radix2Dit::default(), m, fri),
        Challenger::from_hasher(domain.to_vec(), Blake3),
    )
}

use crate::contract::{self, Contract, Instruction as I, Op, Operand as V};
use anyhow::{Result, anyhow, ensure};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_batch_stark::{BatchProof, ProverData, StarkInstance, prove_batch, verify_batch};
use p3_field::Field;
use p3_lookup::{Count, InteractionBuilder};
use std::borrow::Cow;
mod alu;
mod block;
pub use block::{Authorizations, BlockProof};
mod ledger;
mod machine;
pub mod native;
mod receipt;
#[cfg(test)]
thread_local! { static ENTERED: std::cell::Cell<usize> = const {std::cell::Cell::new(0)}; }
use alu::*;
pub use ledger::{Call, Delta, Ledger, Receipt};
use machine::*;

type Row = Vec<F>;
type W = [F; 4];
fn f(x: usize) -> F {
    F::from_usize(x)
}
fn word(n: u128) -> W {
    std::array::from_fn(|i| F::from_u32((n >> (32 * i)) as u32))
}
fn store(r: &mut [F], i: usize, n: u128) {
    r[i..i + 4].copy_from_slice(&word(n))
}
fn put(a: &mut Row, n: u128) {
    a.extend(word(n))
}
fn ext<AB: AirBuilder>(r: &[AB::Var]) -> Vec<AB::Expr> {
    r.iter().copied().map(Into::into).collect()
}
fn bus<AB: InteractionBuilder>(b: &mut AB, name: &str, data: Vec<AB::Expr>, flag: AB::Expr) {
    b.push_interaction(name, data, Count::bounded(flag, 1));
}
fn pack<AB: AirBuilder<F = F>>(r: &[AB::Var]) -> AB::Expr {
    r.iter().rev().fold(AB::Expr::ZERO, |x, &v| x * F::TWO + v)
}
fn small<AB: AirBuilder<F = F>>(b: &mut AB, r: &[AB::Var]) -> AB::Expr {
    for &x in r {
        b.assert_bool(x)
    }
    pack::<AB>(r)
}
fn bits(r: &mut [F], x: u64) {
    assert!(r.len() == 64 || x < (1u64 << r.len()));
    for (i, v) in r.iter_mut().enumerate() {
        *v = F::from_bool((x >> i) & 1 != 0)
    }
}
fn matrix(rows: &[Row], width: usize) -> RowMajorMatrix<F> {
    let mut v = vec![];
    for r in rows {
        assert_eq!(r.len(), width);
        v.extend(r)
    }
    v.resize(width * rows.len().next_power_of_two().max(8), F::ZERO);
    RowMajorMatrix::new(v, width)
}

#[derive(Default)]
struct Tables {
    reads: Vec<F>,
    children: Vec<Row>,
    logic: Vec<Row>,
    cpu: Vec<Row>,
    add: Vec<Row>,
    wide: Vec<Row>,
    hash: Vec<Row>,
    memory: Vec<Row>,
    freq: Vec<Row>,
}
#[derive(Clone, Copy)]
enum Kind {
    Arguments,
    Children,
    Logic,
    Cpu,
    Add,
    Wide,
    Hash,
    Memory,
    Bytes,
    Rom,
    Public(&'static str),
}
#[derive(Clone)]
struct Table {
    kind: Kind,
    width: usize,
    pre: Option<RowMajorMatrix<F>>,
    columns: usize,
    fixed: Vec<Row>,
}
impl Table {
    fn plain(kind: Kind, width: usize) -> Self {
        Self {
            kind,
            width,
            pre: None,
            columns: 0,
            fixed: vec![],
        }
    }
    fn public(name: &'static str, rows: &[Row], width: usize) -> Self {
        let m = matrix(rows, width);
        let fixed = (0..width)
            .map(|i| m.values.iter().skip(i).step_by(width).copied().collect())
            .collect();
        Self {
            kind: Kind::Public(name),
            width,
            pre: None,
            columns: 0,
            fixed,
        }
    }
}
impl BaseAir<F> for Table {
    fn width(&self) -> usize {
        self.width
    }
    // Only the CPU and the memory argument have transition constraints.
    fn main_next_row_columns(&self) -> Vec<usize> {
        match self.kind {
            Kind::Cpu | Kind::Memory => (0..self.width).collect(),
            _ => vec![],
        }
    }
    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        self.pre.clone()
    }
    fn preprocessed_width(&self) -> usize {
        self.columns
    }
    fn num_periodic_columns(&self) -> usize {
        self.fixed.len()
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.fixed)
    }
}
impl<AB: AirBuilder<F = F> + InteractionBuilder> Air<AB> for Table {
    fn eval(&self, b: &mut AB) {
        let main = b.main();
        let r = main.current_slice();

        match self.kind {
            Kind::Arguments => {
                // Fixed public values and one prover-supplied read count.
                for (i, &v) in r[..7].iter().enumerate() {
                    let x: AB::Expr = b.periodic_values()[i].into();
                    b.assert_eq(v, x);
                }
                let mut m = vec![r[1].into(), AB::Expr::ZERO, r[2].into()];
                m.extend(ext::<AB>(&r[3..7]));
                b.push_interaction("argument", m, Count::provided(-(r[0] * r[7])));
            }
            Kind::Children => {
                b.assert_bool(r[0]);
                bus(
                    b,
                    "child-input",
                    ext::<AB>(&r[1..43]),
                    -Into::<AB::Expr>::into(r[0]),
                );
                for i in 0..WORDS {
                    let mut m = vec![r[1].into(), r[2].into(), AB::Expr::from_usize(i)];
                    let pos = match i {
                        0..=7 => Some(i),
                        16 | 17 => Some(i - 8),
                        _ => None,
                    };
                    if let Some(j) = pos {
                        m.extend(ext::<AB>(&r[3 + j * 4..7 + j * 4]))
                    } else {
                        m.extend(std::iter::repeat_n(AB::Expr::ZERO, 4))
                    }
                    b.push_interaction("argument", m, Count::provided(-(r[0] * r[43 + i])));
                }
            }
            Kind::Logic => eval_logic(b, r),
            Kind::Cpu => cpu(b, r, main.next_slice()),
            Kind::Add => eval_add(b, r),
            Kind::Wide => eval_wide(b, r),
            Kind::Hash => eval_hash(b, r),
            Kind::Memory => ledger::memory(b, r, main.next_slice()),
            Kind::Bytes => {
                let x: AB::Expr = b.preprocessed().current_slice()[0].into();
                b.push_interaction("byte", [x], Count::provided(-Into::<AB::Expr>::into(r[0])));
            }
            Kind::Rom => {
                let msg = ext::<AB>(b.preprocessed().current_slice());
                b.push_interaction("rom", msg, Count::provided(-Into::<AB::Expr>::into(r[0])));
            }
            Kind::Public(name) => {
                for (i, &v) in r.iter().enumerate() {
                    let x: AB::Expr = b.periodic_values()[i].into();
                    b.assert_eq(v, x);
                }
                bus(b, name, ext::<AB>(&r[1..]), -Into::<AB::Expr>::into(r[0]));
            }
        }
    }
}

use crate::types::{Id, hash};
pub use alu::hash_key;
pub use ledger::root;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub struct Context {
    pub parent: Id,
    pub height: u64,
    pub time: u64,
}
impl Context {
    fn fields(self) -> W {
        [
            self.height as u32,
            (self.height >> 32) as u32,
            self.time as u32,
            (self.time >> 32) as u32,
        ]
        .map(F::from_u32)
    }
}
/// All values are public. A rejected call has no events, so provide its
/// checked quotient here when a bound depends on it.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct ReceiptProof {
    pub statement: Id,
    pub rejected_quotients: Vec<u128>,
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub enum Proof {
    /// Deterministic public constraints. The digest binds the statement.
    Receipts(ReceiptProof),
    /// General CPU proof, including faults and nested calls.
    Stark(Vec<u8>),
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Batch {
    pub post: Id,
    pub delta: Delta,
    pub receipts: Vec<Receipt>,
    pub proof: Proof,
}
pub struct Registry {
    catalog: receipt::Catalog,
    programs: BTreeMap<u32, Contract>,
    image: Image,
    data: ProverData<Config>,
    digest: Id,
}
type Common = p3_batch_stark::CommonData<Config>;
pub struct Verifier<D = Common> {
    common: D,
    catalog: receipt::Catalog,
    rom_bits: usize,
    digest: Id,
}
struct Public {
    arguments: Vec<Row>,
    headers: Vec<Row>,
    effects: Vec<Row>,
    state: Vec<Row>,
}
impl Public {
    fn new(ctx: Context, calls: &[Call], receipts: &[Receipt], delta: &Delta) -> Result<Self> {
        let (headers, effects) = public(ctx, calls, receipts)?;
        let mut arguments = Vec::with_capacity(calls.len() * WORDS);
        for (i, c) in calls.iter().enumerate() {
            for (j, v) in env(c)?.into_iter().enumerate() {
                let mut row = vec![F::ONE, f(i), f(j)];
                put(&mut row, v);
                arguments.push(row)
            }
        }
        Ok(Self {
            arguments,
            headers,
            effects,
            state: delta.rows(),
        })
    }
    fn tables(&self) -> Vec<Table> {
        let mut args = Table::public("argument", &self.arguments, 7);
        args.kind = Kind::Arguments;
        args.width = 8;
        let mut rom = Table::plain(Kind::Rom, 1);
        rom.columns = ROM;
        let mut byte = Table::plain(Kind::Bytes, 1);
        byte.columns = 1;
        vec![
            Table::plain(Kind::Cpu, CPU),
            Table::plain(Kind::Add, ADD),
            Table::plain(Kind::Wide, WIDE),
            Table::plain(Kind::Hash, HASH),
            Table::plain(Kind::Memory, ledger::MEM),
            byte,
            rom,
            Table::public("header", &self.headers, 16),
            Table::public("effects", &self.effects, 13),
            Table::public("state", &self.state, 15),
            Table::plain(Kind::Logic, LOGIC),
            args,
            Table::plain(Kind::Children, CHILD),
        ]
    }
}
fn scope(id: Id, ctx: Context, pre: Id, b: &Batch, calls: &[Call]) -> Result<Config> {
    let data = crate::types::encode(&(calls, &b.receipts, &b.delta))?;
    Ok(config(
        &hash(
            "Shera CPU v3 FRI4-39-16 Goldilocks cubic BLAKE3",
            &[
                &id.0,
                &ctx.parent.0,
                &ctx.height.to_le_bytes(),
                &ctx.time.to_le_bytes(),
                &pre.0,
                &b.post.0,
                &data,
            ],
        )
        .0,
    ))
}
// Limits count padded main cells. This is admission control, not an RSS promise.
const MAX_CPU: usize = 8192;
const MAX_ROM: usize = 16384;
/// Padded main-cell admission limits, independent of the number of calls.
/// The default fits a 4,096-row AMM trace. The larger cap requires opt-in.
pub const DEFAULT_CELLS: usize = 1_600_000;
pub const MAX_CELLS: usize = 3_200_000;
fn bounds(airs: &[Table], bits: &[usize], limit: usize) -> Result<()> {
    ensure!(
        bits.len() == airs.len() && bits.iter().all(|n| (3..=16).contains(n)),
        "trace shape"
    );
    let cells: usize = airs.iter().zip(bits).map(|(a, &n)| a.width << n).sum();
    ensure!(
        cells <= MAX_CELLS.min(limit) && 1usize << bits[0] <= MAX_CPU,
        "execution exceeds batch budget"
    );
    Ok(())
}
fn height(n: usize) -> usize {
    n.next_power_of_two().max(8).ilog2() as usize
}
impl Registry {
    /// Run on a deployment, never as part of verifying a call.
    pub fn new(contracts: &BTreeMap<u32, Contract>) -> Result<Self> {
        let image = Image::new(contracts)?;
        ensure!(
            (1..=MAX_ROM).contains(&image.rows.len()),
            "code segment limit"
        );
        let mut airs = Public {
            arguments: vec![],
            headers: vec![],
            effects: vec![],
            state: vec![],
        }
        .tables();
        airs[5].pre = Some(RowMajorMatrix::new((0..256).map(f).collect(), 1));
        airs[6].pre = Some(matrix(&image.rows, ROM));
        let mut sizes = vec![3; airs.len()];
        sizes[5] = 8;
        sizes[6] = height(image.rows.len());
        let mut budget = vec![0; airs.len()];
        budget[2] = 9;
        budget[1] = 5;
        let data = ProverData::from_airs_and_degrees_with_lookup_budgets(
            &config(&[]),
            &airs,
            &sizes,
            &budget,
            4,
        )
        .map_err(|e| anyhow!("{e:?}"))?;
        let digest = crate::types::digest(
            "Shera CPU ROM v1",
            &data.common.preprocessed.as_ref().unwrap().commitment,
        )?;
        Ok(Self {
            programs: contracts.clone(),
            catalog: receipt::Catalog::new(contracts),
            image,
            data,
            digest,
        })
    }
    /// Append the next contract after the previous deployment was finalized.
    /// Every validator computes this transition from the ordered source.
    /// The returned digest is the one to commit in the next header.
    pub fn deploy(&self, parent: Id, handle: u32, source: &str) -> Result<Self> {
        ensure!(self.digest == parent, "stale registry");
        ensure!(
            handle as usize == self.programs.len() + 1,
            "invalid deployment slot"
        );
        let mut programs = self.programs.clone();
        programs.insert(handle, contract::compile(source)?);
        Self::new(&programs)
    }
    /// Release the program image, sources and all prover-only PCS allocations.
    pub fn into_verifier(self) -> Verifier {
        Verifier {
            common: self.data.common,
            catalog: self.catalog,
            rom_bits: height(self.image.rows.len()),
            digest: self.digest,
        }
    }
    pub fn verifier(&self) -> Verifier<&Common> {
        Verifier {
            common: &self.data.common,
            catalog: self.catalog.clone(),
            rom_bits: height(self.image.rows.len()),
            digest: self.digest,
        }
    }
    pub fn digest(&self) -> Id {
        self.digest
    }
    /// Try just the bounded public relation. Never construct a CPU trace.
    /// None means this whole order cannot be certified here. It confers
    /// no validity and must never be treated as an empty or skipped block.
    pub fn certify(&self, ctx: Context, pre: &Ledger, calls: &[Call]) -> Option<(Ledger, Batch)> {
        self.catalog.prove(self.digest, ctx, pre, calls)
    }

    pub fn prove(&self, ctx: Context, pre: &Ledger, calls: &[Call]) -> Result<(Ledger, Batch)> {
        self.prove_bounded(ctx, pre, calls, DEFAULT_CELLS)
    }
    /// Refuse an oversized batch before allocating the low-degree extensions.
    /// The budget is in main trace cells, not bytes of resident memory.
    pub fn prove_bounded(
        &self,
        ctx: Context,
        pre: &Ledger,
        calls: &[Call],
        limit: usize,
    ) -> Result<(Ledger, Batch)> {
        if let Some(result) = self.certify(ctx, pre, calls) {
            return Ok(result);
        }
        self.prove_stark(ctx, pre, calls, limit)
    }

    /// Force the general execution proof for comparison or for a peer
    /// requiring the original STARK profile. Uses the same state and calls.
    pub fn prove_stark(
        &self,
        ctx: Context,
        pre: &Ledger,
        calls: &[Call],
        limit: usize,
    ) -> Result<(Ledger, Batch)> {
        self.build(ctx, pre, calls, limit, |_| {})
    }
    fn build(
        &self,
        ctx: Context,
        pre: &Ledger,
        calls: &[Call],
        limit: usize,
        alter: impl FnOnce(&mut Tables),
    ) -> Result<(Ledger, Batch)> {
        ensure!((1..=1024).contains(&calls.len()), "batch size");
        let mut post = pre.clone();
        let mut t = Tables::default();
        let receipts = run(ctx, &mut t, &self.image, &mut post, calls)?;
        let delta = ledger::finish(&mut t, pre, &post)?;
        delta.check(root(pre), root(&post))?;
        alter(&mut t);
        let mut batch = Batch {
            post: root(&post),
            delta,
            receipts,
            proof: Proof::Stark(vec![]),
        };
        let mut public = Public::new(ctx, calls, &batch.receipts, &batch.delta)?;
        let mut airs = public.tables();
        // Lookup generation reads the unextended base matrices. Verification
        // uses just their authenticated PCS commitment and dimensions.
        airs[5].pre = Some(RowMajorMatrix::new((0..256).map(f).collect(), 1));
        airs[6].pre = Some(matrix(&self.image.rows, ROM));
        for (r, &n) in public.arguments.iter_mut().zip(&t.reads) {
            r.push(n)
        }
        let input = [
            &t.cpu,
            &t.add,
            &t.wide,
            &t.hash,
            &t.memory,
            &byte_counts(&t),
            &t.freq,
            &public.headers,
            &public.effects,
            &public.state,
            &t.logic,
            &public.arguments,
            &t.children,
        ];
        bounds(&airs, &input.map(|x| height(x.len())), limit)?;
        let traces = input
            .iter()
            .zip(&airs)
            .map(|(rows, air)| matrix(rows, air.width))
            .collect::<Vec<_>>();
        #[cfg(test)]
        eprintln!(
            "SHAPE main={} aux={} {:?}",
            traces.iter().map(|t| t.values.len()).sum::<usize>(),
            tests::auxiliary(&traces, &self.data.common),
            input
                .iter()
                .zip(&traces)
                .map(|(r, m)| (r.len(), m.width, m.values.len()))
                .collect::<Vec<_>>()
        );
        drop(t);
        #[cfg(test)]
        if std::env::var_os("SHERA_COMMIT").is_some() {
            tests::measure_commitment(&traces, &self.data.common)?;
        }
        let instances = airs
            .iter()
            .zip(&traces)
            .map(|(air, trace)| StarkInstance {
                air,
                trace,
                public_values: vec![],
            })
            .collect::<Vec<_>>();
        let proof = prove_batch(
            &scope(self.digest, ctx, root(pre), &batch, calls)?,
            &instances,
            &self.data,
        )
        .map_err(|e| anyhow!("{e:?}"))?;
        batch.proof = Proof::Stark(crate::types::encode(&proof)?);
        Ok((post, batch))
    }
}
impl<D: std::borrow::Borrow<Common>> Verifier<D> {
    /// Check execution alone. This deliberately requires neither state nor code.
    /// Call signatures separately unless authorization was already checked.
    pub fn verify(&self, ctx: Context, pre: Id, calls: &[Call], batch: &Batch) -> Result<()> {
        self.check_size(calls, batch)?;
        batch.delta.check(pre, batch.post)?;
        self.verify_relation(ctx, pre, calls, batch)
    }

    fn check_size(&self, calls: &[Call], batch: &Batch) -> Result<()> {
        ensure!(
            (1..=1024).contains(&calls.len())
                && calls.len() == batch.receipts.len()
                && batch.delta.entries.len() <= MAX_CPU * 2,
            "proof budget"
        );
        Ok(())
    }

    fn verify_relation(&self, ctx: Context, pre: Id, calls: &[Call], batch: &Batch) -> Result<()> {
        let stark = match &batch.proof {
            Proof::Receipts(tag) => {
                return self
                    .catalog
                    .verify(self.digest, ctx, pre, calls, batch, tag);
            }
            Proof::Stark(s) => s,
        };
        ensure!(stark.len() <= 4 << 20, "proof budget");
        let public = Public::new(ctx, calls, &batch.receipts, &batch.delta)?;
        let airs = public.tables();
        let cfg = scope(self.digest, ctx, pre, batch, calls)?;
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let (proof, tail) = postcard::take_from_bytes::<BatchProof<Config>>(stark)?;
            let d = &proof.degree_bits;
            ensure!(tail.is_empty(), "trailing proof bytes");
            bounds(&airs, d, MAX_CELLS)?;
            ensure!(
                d[11] == height(public.arguments.len())
                    && d[5..10]
                        == [
                            8,
                            self.rom_bits,
                            height(public.headers.len()),
                            height(public.effects.len()),
                            height(public.state.len())
                        ],
                "statement shape"
            );
            verify_batch(
                &cfg,
                &airs,
                &proof,
                &vec![vec![]; airs.len()],
                self.common.borrow(),
            )
            .map_err(|e| anyhow!("{e:?}"))
        }))
        .map_err(|_| anyhow!("malformed batch"))?
    }
}

impl<D: std::borrow::Borrow<Common>> Verifier<D> {
    /// Signed batch acceptance for a validator carrying the state.
    /// Apply each final key once, atomically, after both checks pass.
    pub fn accept(
        &self,
        ctx: Context,
        state: &mut Ledger,
        calls: &[Call],
        batch: &Batch,
        keys: &BTreeMap<u32, crate::auth::PublicKey>,
        signatures: &[crate::auth::Signature],
    ) -> Result<()> {
        let pre = root(state);
        self.signatures(ctx, pre, calls, keys, signatures)?;
        self.commit_verified(ctx, state, calls, batch)
    }

    fn commit_verified(
        &self,
        ctx: Context,
        state: &mut Ledger,
        calls: &[Call],
        batch: &Batch,
    ) -> Result<()> {
        self.check_size(calls, batch)?;
        let post = batch.delta.apply(state)?;
        ensure!(root(&post) == batch.post, "inconsistent update");
        self.verify_relation(ctx, root(state), calls, batch)?;
        *state = post;
        Ok(())
    }
    /// Optional authorization for wallets that consent to ALL their calls
    /// in this exact proposal. This requires a fresh signature in a separate
    /// domain. Never infer consent from a per-position signature.
    pub fn bundle_messages(
        &self,
        ctx: Context,
        pre: Id,
        calls: &[Call],
    ) -> Result<BTreeMap<u32, Id>> {
        ensure!((1..=1024).contains(&calls.len()), "batch size");
        let mut senders = BTreeMap::new();
        for c in calls {
            env(c)?;
            senders.insert(c.sender, Id([0; 32]));
        }
        let proposal = crate::types::digest(
            "Shera public CPU ordered bundles v1",
            &(self.digest, ctx, pre, calls),
        )?;
        for (&sender, m) in &mut senders {
            *m = hash(
                "Shera CPU all positions for sender v1",
                &[&proposal.0, &sender.to_le_bytes()],
            );
        }
        Ok(senders)
    }

    /// Check exactly one authorization per distinct sender. Neither signer
    /// keys nor the set of signers come from an untrusted bundle.
    pub fn bundles(
        &self,
        ctx: Context,
        pre: Id,
        calls: &[Call],
        keys: &BTreeMap<u32, crate::auth::PublicKey>,
        signatures: &BTreeMap<u32, crate::auth::Signature>,
    ) -> Result<()> {
        let messages = self.bundle_messages(ctx, pre, calls)?;
        ensure!(messages.len() == signatures.len(), "bundle count");
        for (sender, message) in messages {
            let sig = signatures
                .get(&sender)
                .ok_or_else(|| anyhow!("missing bundle"))?;
            verify_sender(keys, sender, message, sig)?;
        }
        Ok(())
    }

    pub fn accept_bundled(
        &self,
        ctx: Context,
        state: &mut Ledger,
        calls: &[Call],
        batch: &Batch,
        keys: &BTreeMap<u32, crate::auth::PublicKey>,
        signatures: &BTreeMap<u32, crate::auth::Signature>,
    ) -> Result<()> {
        self.bundles(ctx, root(state), calls, keys, signatures)?;
        self.commit_verified(ctx, state, calls, batch)
    }

    /// The caller supplies the finalized parent and authenticated account keys.
    /// Each sender signs one position in this exact ordered proposal.
    pub fn messages(&self, ctx: Context, pre: Id, calls: &[Call]) -> Result<Vec<Id>> {
        ensure!((1..=1024).contains(&calls.len()), "batch size");
        let proposal = crate::types::digest(
            "Shera public CPU proposal v1",
            &(self.digest, ctx, pre, calls),
        )?;
        Ok((0..calls.len() as u32)
            .map(|i| hash("Shera CPU slot v1", &[&proposal.0, &i.to_le_bytes()]))
            .collect())
    }
    pub fn signatures(
        &self,
        ctx: Context,
        pre: Id,
        calls: &[Call],
        keys: &BTreeMap<u32, crate::auth::PublicKey>,
        signatures: &[crate::auth::Signature],
    ) -> Result<()> {
        ensure!(signatures.len() == calls.len(), "signature count");
        for ((c, m), s) in calls
            .iter()
            .zip(self.messages(ctx, pre, calls)?)
            .zip(signatures)
        {
            verify_sender(keys, c.sender, m, s)?;
        }
        Ok(())
    }
}

fn verify_sender(
    keys: &BTreeMap<u32, crate::auth::PublicKey>,
    sender: u32,
    message: Id,
    sig: &crate::auth::Signature,
) -> Result<()> {
    let key = keys.get(&sender).ok_or_else(|| anyhow!("unknown sender"))?;
    ensure!(
        key.scheme() == crate::auth::Scheme::FnDsa512,
        "expected FN-DSA-512"
    );
    key.verify(message, sig)
}

#[cfg(test)]
mod tests;
