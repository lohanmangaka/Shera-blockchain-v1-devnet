//! Goldilocks STARK proofs for registered private templates.
//!
//! One set of constraints describes the register machine for every template.
//! A template's program enters as public periodic columns. The verifier
//! rebuilds them from the registered source, so a proof carries no program
//! data, and the transcript binds a digest of the program before its first
//! challenge.
#[cfg(feature = "recursion")]
pub mod recursive;

use anyhow::{Context, Result, anyhow, ensure};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_blake3::Blake3;
use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2Dit;
use p3_field::{
    Field, PrimeCharacteristicRing, PrimeField64, extension::CubicTrinomialExtensionField,
};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_goldilocks::Goldilocks as F;
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::{Proof, StarkConfig, prove, verify};
#[cfg(feature = "recursion")]
use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed};
use rand::{
    SeedableRng,
    rngs::{StdRng, SysRng},
};
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, collections::HashMap, iter::Sum};

use crate::circuit::{
    self, ENV_FIELDS, Effect, Environment, MAX_PRIVATE, MAX_PUBLIC, Machine, Math, Operand,
    Program, REGS, Round, STATE, STATE_CELLS, Step,
};
use crate::types::Id;

pub const MAX_PROOF: usize = 512 * 1024;
const LOG_BLOWUP: usize = 4;
/// Queries of the standalone recursion experiment, which keeps its own configuration.
#[cfg(feature = "recursion")]
const QUERIES: usize = 43;
/// Protocol proofs trade four queries for 16 bits of query grinding. That
/// keeps about 172 bits of conjectured security (39 × 4 + 16), raises the
/// proven bound from about 86 to 94 bits and shortens every proof.
const PROTOCOL_QUERIES: usize = 39;
const QUERY_GRINDING_BITS: usize = 16;
const LOG_MIN_HEIGHT: usize = 7;
const LOG_MAX_HEIGHT: usize = 11;
const CONTEXT: usize = 8; // 32-byte digest encoded as eight injective field limbs

type Ext = CubicTrinomialExtensionField<F>;
type Merkle = MerkleTreeHidingMmcs<
    F,
    u8,
    SerializingHasher<Blake3>,
    CompressionFunctionFromHasher<Blake3, 2, 32>,
    StdRng,
    2,
    32,
    4,
>;
type Pcs = HidingFriPcs<F, Radix2Dit<F>, Merkle, ExtensionMmcs<F, Ext, Merkle>, StdRng>;
type Challenger = SerializingChallenger64<F, HashChallenger<u8, Blake3, 32>>;
type Config = StarkConfig<Pcs, Ext, Challenger>;

fn config(rng: &mut StdRng, domain: &[u8]) -> Config {
    let merkle = Merkle::new(
        SerializingHasher::new(Blake3),
        CompressionFunctionFromHasher::new(Blake3),
        0,
        StdRng::from_rng(rng),
    );
    // Folding by eight and stopping at a four-coefficient polynomial
    // removes FRI rounds, and with them Merkle paths from every query.
    let fri = FriParameters {
        log_blowup: LOG_BLOWUP,
        log_final_poly_len: 2,
        max_log_arity: 3,
        num_queries: PROTOCOL_QUERIES,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: QUERY_GRINDING_BITS,
        mmcs: ExtensionMmcs::new(merkle.clone()),
    };
    Config::new(
        Pcs::new(Radix2Dit::default(), merkle, fri, 3, StdRng::from_rng(rng)),
        Challenger::from_hasher(domain.to_vec(), Blake3),
    )
}
/// The transcript of a template call starts from the program's digest, so a
/// proof can only verify against the program its challenges were drawn for.
fn call_config(rng: &mut StdRng, program: Id) -> Config {
    let mut domain = CALL_DOMAIN.to_vec();
    domain.extend_from_slice(&program.0);
    config(rng, &domain)
}
fn private_rng() -> Result<StdRng> {
    StdRng::try_from_rng(&mut SysRng).map_err(|e| anyhow!("OS entropy unavailable: {e}"))
}
fn context_fields(id: Id) -> impl Iterator<Item = F> {
    (0..CONTEXT).map(move |i| {
        F::from_u32(u32::from_le_bytes(
            id.0[i * 4..i * 4 + 4].try_into().unwrap(),
        ))
    })
}
fn encode(p: &Proof<Config>) -> Result<Vec<u8>> {
    let buf = postcard::to_allocvec(p)?;
    ensure!(buf.len() <= MAX_PROOF, "proof exceeds protocol size limit");
    Ok(buf)
}
fn check(
    bytes: &[u8],
    log_height: usize,
    verify_proof: impl FnOnce(&Proof<Config>) -> Result<()>,
) -> Result<()> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_PROOF,
        "invalid proof length"
    );
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (proof, rest) =
            postcard::take_from_bytes::<Proof<Config>>(bytes).context("invalid STARK encoding")?;
        ensure!(
            rest.is_empty() && proof.degree_bits == log_height + 1,
            "unexpected STARK shape"
        );
        verify_proof(&proof)
    }))
    .map_err(|_| anyhow!("invalid STARK proof"))?
}

/// Program columns: opcode selectors, operand selectors, an immediate, the
/// jump span, Poseidon2 round constants and the limb widths of range checks.
const LOAD: usize = 0;
const ADD: usize = 1;
const SUB: usize = 2;
const MUL: usize = 3;
const FOLD: usize = 4;
const ACC: usize = 5;
const SPLIT: usize = 6;
const ASSERT: usize = 7;
const JUMP: usize = 8;
const INIT: usize = 9;
const FULL: usize = 10;
const PART: usize = 11;
const A_REG: usize = 12;
const A_PUB: usize = A_REG + REGS;
const A_PRIV: usize = A_PUB + MAX_PUBLIC;
const A_ENV: usize = A_PRIV + MAX_PRIVATE;
const A_IMM: usize = A_ENV + ENV_FIELDS;
const B_REG: usize = A_IMM + 1;
const DEST: usize = B_REG + REGS;
const SPAN: usize = DEST + REGS;
const RC: usize = SPAN + 1;
/// One on a range check row that passes the rest of its value on.
const MORE: usize = RC + 8;
/// Per limb: one where the limb may be 1, and one where it may be 2 or 3.
const ONE_BIT: usize = MORE + 1;
const TWO_BITS: usize = ONE_BIT + LIMBS;
const PRE_WIDTH: usize = TWO_BITS + LIMBS;
/// Two-bit limbs per range check row, so a row takes eight bits.
const LIMBS: usize = 4;
const OUT_START: usize = CONTEXT + STATE_CELLS;
const PUB_START: usize = OUT_START + STATE_CELLS;
const ENV_START: usize = PUB_START + MAX_PUBLIC;
const CALL_PIS: usize = ENV_START + ENV_FIELDS;
const CALL_DOMAIN: &[u8] = b"Shera Goldilocks CRT v3";

/// The trace columns one program needs. A register, private input or helper
/// column exists only if some step uses it, so a small program has a narrow
/// trace.
#[derive(Clone, Debug)]
struct Layout {
    regs: [Option<usize>; REGS],
    private: [Option<usize>; MAX_PRIVATE],
    /// The skip counter, a flag that it is nonzero, and its inverse.
    skip: Option<usize>,
    /// The value a step writes to its destination.
    val: Option<usize>,
    /// The operand and second register as committed columns. Programs that
    /// multiply or jump use them, so that no constraint passes degree four.
    operand: Option<usize>,
    rhs: Option<usize>,
    limbs: Option<usize>,
    /// The full and partial round selectors times the active flag, for
    /// programs that both hash and jump.
    rounds: Option<usize>,
    poseidon: bool,
    width: usize,
}
#[derive(Default)]
struct Needs {
    regs: [bool; REGS],
    private: [bool; MAX_PRIVATE],
    val: bool,
    products: bool,
    jumps: bool,
    range: bool,
    poseidon: bool,
}
impl Layout {
    fn of(program: &Program) -> Self {
        let mut needs = Needs::default();
        for step in &program.steps {
            match step.operand() {
                Some(Operand::Reg(i)) => needs.regs[i] = true,
                Some(Operand::Private(i)) => needs.private[i] = true,
                _ => {}
            }
            if let Some(b) = step.rhs() {
                needs.regs[b] = true;
            }
            if let Some(d) = step.dest() {
                needs.regs[d] = true;
                needs.val = true;
            }
            match step {
                Step::Math(Math::Mul | Math::Fold, ..) => needs.products = true,
                Step::Jump(..) => needs.jumps = true,
                Step::Range(..) => needs.range = true,
                Step::Poseidon(_) => {
                    needs.poseidon = true;
                    needs.regs[..8].fill(true);
                }
                _ => {}
            }
        }
        Self::new(&needs)
    }
    /// Every column, for the recursion experiment's program-independent AIR.
    #[cfg(feature = "recursion")]
    fn full() -> Self {
        Self::new(&Needs {
            regs: [true; REGS],
            private: [true; MAX_PRIVATE],
            val: true,
            products: true,
            jumps: true,
            range: true,
            poseidon: true,
        })
    }
    fn new(needs: &Needs) -> Self {
        let mut width = 0;
        let mut take = |used: bool, count: usize| {
            used.then(|| {
                let at = width;
                width += count;
                at
            })
        };
        let regs = needs.regs.map(|used| take(used, 1));
        let private = needs.private.map(|used| take(used, 1));
        let skip = take(needs.jumps, 3);
        let val = take(needs.val, 1);
        let operand = take(needs.products || needs.jumps, 1);
        let rhs = take(needs.products && needs.jumps, 1);
        let limbs = take(needs.range, LIMBS);
        let rounds = take(needs.poseidon && needs.jumps, 2);
        Self {
            regs,
            private,
            skip,
            val,
            operand,
            rhs,
            limbs,
            rounds,
            poseidon: needs.poseidon,
            width,
        }
    }
    /// Whether a nonzero program column refers only to columns this trace has.
    fn allows(&self, column: usize) -> bool {
        match column {
            c if (A_REG..A_REG + REGS).contains(&c) => self.regs[c - A_REG].is_some(),
            c if (B_REG..B_REG + REGS).contains(&c) => self.regs[c - B_REG].is_some(),
            c if (DEST..DEST + REGS).contains(&c) => {
                self.regs[c - DEST].is_some() && self.val.is_some()
            }
            c if (A_PRIV..A_PRIV + MAX_PRIVATE).contains(&c) => self.private[c - A_PRIV].is_some(),
            MUL | FOLD => self.operand.is_some(),
            JUMP | SPAN => self.skip.is_some() && self.operand.is_some(),
            SPLIT | MORE => self.limbs.is_some(),
            c if (ONE_BIT..PRE_WIDTH).contains(&c) => self.limbs.is_some(),
            c if c == INIT || c == FULL || c == PART || (RC..RC + 8).contains(&c) => self.poseidon,
            _ => true,
        }
    }
    /// Write one trace row: the registers and skip counter before `step`,
    /// and what the step read and produced.
    fn fill(
        &self,
        row: &mut [F],
        step: Option<&Step>,
        regs: &[F; REGS],
        skip: usize,
        inputs: &Inputs,
        effect: Effect,
    ) {
        for (i, column) in self.regs.iter().enumerate() {
            if let Some(c) = *column {
                row[c] = regs[i];
            }
        }
        for (i, column) in self.private.iter().enumerate() {
            if let Some(c) = *column {
                row[c] = inputs.private[i];
            }
        }
        if let Some(s) = self.skip {
            row[s] = F::from_usize(skip);
            if skip > 0 {
                row[s + 1] = F::ONE;
                row[s + 2] = row[s].inverse();
            }
        }
        if let Some(c) = self.val {
            row[c] = effect.val;
        }
        if let Some(c) = self.operand {
            row[c] = step
                .and_then(Step::operand)
                .map_or(F::ZERO, |a| inputs.read(a, regs));
        }
        if let Some(c) = self.rhs {
            row[c] = step.and_then(Step::rhs).map_or(F::ZERO, |r| regs[r]);
        }
        if let Some(l) = self.limbs {
            row[l..l + LIMBS].copy_from_slice(&effect.limbs);
        }
        if let Some(r) = self.rounds {
            let active = skip == 0;
            row[r] = F::from_bool(active && matches!(step, Some(Step::Poseidon(Round::Full(_)))));
            row[r + 1] =
                F::from_bool(active && matches!(step, Some(Step::Poseidon(Round::Partial(_)))));
        }
    }
}

/// Every value an operand can name, besides the registers.
struct Inputs {
    public: [F; MAX_PUBLIC],
    private: [F; MAX_PRIVATE],
    env: [F; ENV_FIELDS],
}
impl Inputs {
    fn read(&self, a: Operand, regs: &[F; REGS]) -> F {
        match a {
            Operand::Reg(i) => regs[i],
            Operand::Public(i) => self.public[i],
            Operand::Private(i) => self.private[i],
            Operand::Environment(i) => self.env[i],
            Operand::Imm(x) => x,
        }
    }
}

/// Program rows: opcode selectors, operand selectors, an immediate, the jump
/// span, Poseidon2 round constants and limb widths, one row per expanded step.
fn program_table(program: &Program) -> RowMajorMatrix<F> {
    let mut values = F::zero_vec(program.height() * PRE_WIDTH);
    for (row, step) in values
        .as_chunks_mut::<PRE_WIDTH>()
        .0
        .iter_mut()
        .zip(&program.steps)
    {
        match step.operand() {
            Some(Operand::Reg(i)) => row[A_REG + i] = F::ONE,
            Some(Operand::Public(i)) => row[A_PUB + i] = F::ONE,
            Some(Operand::Private(i)) => row[A_PRIV + i] = F::ONE,
            Some(Operand::Environment(i)) => row[A_ENV + i] = F::ONE,
            Some(Operand::Imm(x)) => row[A_IMM] = x,
            None => {}
        }
        if let Some(b) = step.rhs() {
            row[B_REG + b] = F::ONE;
        }
        if let Some(d) = step.dest() {
            row[DEST + d] = F::ONE;
        }
        match *step {
            Step::Math(op, ..) => {
                row[match op {
                    Math::Load => LOAD,
                    Math::Add => ADD,
                    Math::Sub => SUB,
                    Math::Mul => MUL,
                    Math::Fold => FOLD,
                    Math::Accumulate => ACC,
                }] = F::ONE;
            }
            Step::Assert(..) => row[ASSERT] = F::ONE,
            Step::Jump(_, n) => {
                row[JUMP] = F::ONE;
                row[SPAN] = F::from_usize(n);
            }
            Step::Range(_, bits, more) => {
                row[SPLIT] = F::ONE;
                row[MORE] = F::from_bool(more);
                for j in 0..LIMBS {
                    let width = usize::from(bits).saturating_sub(2 * j).min(2);
                    row[ONE_BIT + j] = F::from_bool(width >= 1);
                    row[TWO_BITS + j] = F::from_bool(width >= 2);
                }
            }
            Step::Poseidon(round) => match round {
                Round::Initial => row[INIT] = F::ONE,
                Round::Full(c) => {
                    row[FULL] = F::ONE;
                    row[RC..RC + 8].copy_from_slice(&c);
                }
                Round::Partial(c) => {
                    row[PART] = F::ONE;
                    row[RC] = c;
                }
            },
        }
    }
    RowMajorMatrix::new(values, PRE_WIDTH)
}

/// The register machine's constraints over one row of program values `p`.
/// Only the columns in `layout` exist, and a feature the program lacks adds
/// no constraint. No constraint passes degree four except the Poseidon2
/// rounds at eight, so proofs carry few quotient chunks.
fn constrain<B: AirBuilder<F = F>>(b: &mut B, p: &[B::Expr], layout: &Layout)
where
    B::Expr: p3_field::Algebra<F>,
{
    type E<B> = <B as AirBuilder>::Expr;
    let main = b.main();
    let cur = main.current_slice();
    let next = main.next_slice();
    let pis: Vec<E<B>> = b.public_values().iter().map(|&v| v.into()).collect();
    let q = |i: usize| p[i].clone();
    let constant = |x: u64| E::<B>::from(F::from_u64(x));
    let reg = |i: usize| -> E<B> { layout.regs[i].map_or(E::<B>::ZERO, |c| cur[c].into()) };
    // Every public value, including the context digest, is absorbed by the STARK transcript.
    for (i, column) in layout.regs.iter().enumerate() {
        let Some(c) = *column else { continue };
        if (STATE..STATE + STATE_CELLS).contains(&i) {
            let cell = i - STATE;
            b.when_first_row()
                .assert_eq(cur[c], pis[CONTEXT + cell].clone());
            b.when_last_row()
                .assert_eq(cur[c], pis[OUT_START + cell].clone());
        } else {
            b.when_first_row().assert_zero(cur[c]);
        }
    }
    for c in layout.private.iter().flatten() {
        b.when_transition().assert_eq(cur[*c], next[*c]);
    }
    // A forward jump skips the steps it spans. Their rows change nothing.
    let active = match layout.skip {
        Some(s) => {
            let (skip, off, inverse) = (cur[s], cur[s + 1], cur[s + 2]);
            b.when_first_row().assert_zero(skip);
            b.when_last_row().assert_zero(skip);
            b.assert_bool(off);
            b.assert_eq(skip * inverse, off);
            let active = E::<B>::ONE - off;
            b.assert_zero(skip * active.clone());
            Some(active)
        }
        None => None,
    };
    let gated = |e: E<B>| match &active {
        Some(a) => a.clone() * e,
        None => e,
    };
    let operand = (0..REGS)
        .map(|i| q(A_REG + i) * reg(i))
        .chain((0..MAX_PUBLIC).map(|i| q(A_PUB + i) * pis[PUB_START + i].clone()))
        .chain(
            (0..MAX_PRIVATE)
                .map(|i| q(A_PRIV + i) * layout.private[i].map_or(E::<B>::ZERO, |c| cur[c].into())),
        )
        .chain((0..ENV_FIELDS).map(|i| q(A_ENV + i) * pis[ENV_START + i].clone()))
        .fold(q(A_IMM), |sum, x| sum + x);
    let a: E<B> = match layout.operand {
        Some(c) => {
            b.assert_eq(cur[c], operand);
            cur[c].into()
        }
        None => operand,
    };
    let rhs_sum = E::<B>::sum((0..REGS).map(|i| q(B_REG + i) * reg(i)));
    let rhs: E<B> = match layout.rhs {
        Some(c) => {
            b.assert_eq(cur[c], rhs_sum);
            cur[c].into()
        }
        None => rhs_sum,
    };
    let dest = E::<B>::sum((0..REGS).map(|i| q(DEST + i) * reg(i)));
    let val: E<B> = layout.val.map_or(E::<B>::ZERO, |c| cur[c].into());
    // Each limb lies in {0}, {0, 1} or {0, 1, 2, 3}, as the row's widths
    // allow. Rows without a range check therefore hold zero limbs.
    let mut limbs = E::<B>::ZERO;
    if let Some(l) = layout.limbs {
        for j in 0..LIMBS {
            let x: E<B> = cur[l + j].into();
            let (one, two) = (q(ONE_BIT + j), q(TWO_BITS + j));
            b.assert_zero(
                x.clone()
                    * (x.clone() - one)
                    * (x.clone() - two.clone().double())
                    * (x.clone() - two * constant(3)),
            );
            limbs += x * constant(1 << (2 * j));
        }
    }
    // A range check row splits its operand into the limbs and, when more rows
    // follow, 256 times the rest, which it writes to the scratch register.
    // The last row passes nothing on, so the operand is below 2^bits.
    let ops = q(LOAD) * (val.clone() - a.clone())
        + q(ADD) * (val.clone() - a.clone() - rhs.clone())
        + q(SUB) * (val.clone() - a.clone() + rhs.clone())
        + q(MUL) * (val.clone() - a.clone() * rhs.clone())
        + q(FOLD) * (val.clone() - dest.clone() - a.clone() * rhs.clone())
        + q(ACC) * (val.clone() - dest - a.clone())
        + q(SPLIT) * (a.clone() - limbs - constant(256) * q(MORE) * val.clone())
        + q(ASSERT) * (a.clone() - rhs)
        + q(JUMP) * a.clone() * (a.clone() - E::<B>::ONE);
    b.assert_zero(gated(ops));
    if let (Some(s), Some(active)) = (layout.skip, &active) {
        b.when_transition().assert_eq(
            next[s],
            cur[s] - cur[s + 1] + active.clone() * q(JUMP) * q(SPAN) * a.clone(),
        );
    }
    let mut rounds: Vec<E<B>> = Vec::new();
    if layout.poseidon {
        let x: [E<B>; 8] =
            std::array::from_fn(|i| layout.regs[i].map_or(E::<B>::ZERO, |c| cur[c].into()));
        let init = circuit::external(x.clone());
        let full = circuit::external(std::array::from_fn(|i| {
            (x[i].clone() + q(RC + i)).exp_const_u64::<7>()
        }));
        let mut partial = x.clone();
        partial[0] = (partial[0].clone() + q(RC)).exp_const_u64::<7>();
        let partial = circuit::internal(partial);
        // Without jumps every row runs, so the selectors alone gate the
        // rounds. With jumps, committed products of selector and active flag
        // keep the rounds at degree eight.
        let (full_on, part_on): (E<B>, E<B>) = match (layout.rounds, &active) {
            (Some(r), Some(active)) => {
                b.assert_eq(cur[r], q(FULL) * active.clone());
                b.assert_eq(cur[r + 1], q(PART) * active.clone());
                (cur[r].into(), cur[r + 1].into())
            }
            _ => (q(FULL), q(PART)),
        };
        rounds = (0..8)
            .map(|i| {
                gated(q(INIT) * (init[i].clone() - x[i].clone()))
                    + full_on.clone() * (full[i].clone() - x[i].clone())
                    + part_on.clone() * (partial[i].clone() - x[i].clone())
            })
            .collect();
    }
    for (i, column) in layout.regs.iter().enumerate() {
        let Some(c) = *column else { continue };
        let mut change = gated(q(DEST + i) * (val.clone() - cur[c]));
        if let Some(round) = rounds.get(i) {
            change += round.clone();
        }
        b.when_transition().assert_eq(next[c], cur[c] + change);
    }
}

/// The execution AIR with the program as public periodic columns. Nothing
/// about the program is committed or opened in a proof. A program column
/// that is zero on every row, such as the selector of an unused input, is a
/// constant in the constraints and costs neither prover nor verifier work.
struct ProgramAir {
    columns: Vec<Vec<F>>,
    /// Position of each program column among the periodic columns.
    slots: [Option<usize>; PRE_WIDTH],
    layout: Layout,
}
impl ProgramAir {
    /// The columns and the digest that binds the full program into the transcript.
    fn new(program: &Program) -> Result<(Self, Id)> {
        let table = program_table(program);
        let height = program.height();
        let layout = Layout::of(program);
        let mut digest = blake3::Hasher::new_derive_key("Shera private program v3");
        digest.update(&(height as u64).to_le_bytes());
        for value in &table.values {
            digest.update(&value.as_canonical_u64().to_le_bytes());
        }
        let mut slots = [None; PRE_WIDTH];
        let mut columns = Vec::new();
        let mut seen = HashMap::new();
        for (index, slot) in slots.iter_mut().enumerate() {
            let column: Vec<F> = (0..height)
                .map(|row| table.values[row * PRE_WIDTH + index])
                .collect();
            if column.iter().all(|value| *value == F::ZERO) {
                continue;
            }
            ensure!(
                layout.allows(index),
                "program column {index} selects a column the trace lacks"
            );
            // Identical program columns share one periodic polynomial.
            let key: Vec<u64> = column.iter().map(|v| v.as_canonical_u64()).collect();
            *slot = Some(*seen.entry(key).or_insert_with(|| {
                columns.push(column);
                columns.len() - 1
            }));
        }
        Ok((
            Self {
                columns,
                slots,
                layout,
            },
            Id(*digest.finalize().as_bytes()),
        ))
    }
}
impl BaseAir<F> for ProgramAir {
    fn width(&self) -> usize {
        self.layout.width
    }
    fn num_public_values(&self) -> usize {
        CALL_PIS
    }
    fn num_periodic_columns(&self) -> usize {
        self.columns.len()
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.columns)
    }
}
impl<B: AirBuilder<F = F>> Air<B> for ProgramAir
where
    B::Expr: p3_field::Algebra<F>,
{
    fn eval(&self, b: &mut B) {
        let values = b.periodic_values();
        let p: Vec<B::Expr> = self
            .slots
            .iter()
            .map(|slot| match slot {
                Some(index) => values[*index].into(),
                None => B::Expr::ZERO,
            })
            .collect();
        constrain(b, &p, &self.layout);
    }
}

/// Every column, shared by every program in the recursion experiment.
#[cfg(feature = "recursion")]
static FULL_LAYOUT: std::sync::LazyLock<Layout> = std::sync::LazyLock::new(Layout::full);
/// The same machine with the program committed as preprocessed columns, kept
/// for the standalone recursion experiment.
#[cfg(feature = "recursion")]
struct CircuitAir<'a>(Option<&'a Program>);
#[cfg(feature = "recursion")]
impl BaseAir<F> for CircuitAir<'_> {
    fn width(&self) -> usize {
        FULL_LAYOUT.width
    }
    fn num_public_values(&self) -> usize {
        CALL_PIS
    }
    fn preprocessed_width(&self) -> usize {
        PRE_WIDTH
    }
    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        Vec::new()
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        Some(program_table(self.0?))
    }
}
#[cfg(feature = "recursion")]
impl<B: AirBuilder<F = F>> Air<B> for CircuitAir<'_>
where
    B::Expr: p3_field::Algebra<F>,
{
    fn eval(&self, b: &mut B) {
        let pre = b.preprocessed().clone();
        let p: Vec<B::Expr> = pre.current_slice().iter().map(|&v| v.into()).collect();
        constrain(b, &p, &FULL_LAYOUT);
    }
}

/// Identifies a private template's program. `commitment` is the program
/// digest that seeds each call's transcript.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationKey {
    pub commitment: Id,
    pub log_height: u8,
}
/// A program ready to prove and verify calls. Building it is cheap: it lays
/// out the program columns and hashes them.
pub struct PreparedCircuit {
    program: Program,
    air: ProgramAir,
    key: VerificationKey,
}
impl PreparedCircuit {
    pub fn new(program: Program) -> Result<Self> {
        let height = program.height();
        ensure!(
            (LOG_MIN_HEIGHT..=LOG_MAX_HEIGHT).contains(&(height.ilog2() as usize)),
            "program height outside the protocol bounds"
        );
        let (air, commitment) = ProgramAir::new(&program)?;
        Ok(Self {
            key: VerificationKey {
                commitment,
                log_height: height.ilog2() as u8,
            },
            program,
            air,
        })
    }
    pub fn key(&self) -> VerificationKey {
        self.key
    }
    pub fn program(&self) -> &Program {
        &self.program
    }
    /// Columns in this program's execution trace.
    pub fn trace_width(&self) -> usize {
        self.air.layout.width
    }
    pub fn prove(&self, call: Call<'_>, private: &[u64]) -> Result<([u64; STATE_CELLS], Vec<u8>)> {
        let layout = &self.air.layout;
        let mut trace = F::zero_vec(self.program.height() * layout.width);
        let new = execute(&self.program, call, private, Some((layout, &mut trace[..])))?;
        let config = call_config(&mut private_rng()?, self.key.commitment);
        let proof = prove(
            &config,
            &self.air,
            RowMajorMatrix::new(trace, layout.width),
            &call_values(call, new)?,
        )
        .map_err(|e| anyhow!("STARK proving failed: {e:?}"))?;
        Ok((new, encode(&proof)?))
    }
    /// Check a proof that a call moved the cells from `call.old` to `new`.
    pub fn verify(&self, call: Call<'_>, new: [u64; STATE_CELLS], proof: &[u8]) -> Result<()> {
        // The trace has no column for a cell the program never names, so
        // such a cell must keep its value.
        for (cell, (after, before)) in new.iter().zip(call.old).enumerate() {
            ensure!(
                self.air.layout.regs[STATE + cell].is_some() || *after == before,
                "the template cannot change state cell {cell}"
            );
        }
        let values = call_values(call, new)?;
        // The seed only feeds prover-side salts, which a verifier never draws.
        let config = call_config(&mut StdRng::seed_from_u64(0), self.key.commitment);
        check(proof, usize::from(self.key.log_height), |p| {
            verify(&config, &self.air, p, &values)
                .map_err(|e| anyhow!("circuit STARK rejected: {e:?}"))
        })
    }
}
pub fn verification_key(program: &Program) -> Result<VerificationKey> {
    Ok(PreparedCircuit::new(program.clone())?.key())
}

#[derive(Clone, Copy, Debug)]
pub struct Call<'a> {
    pub context: Id,
    pub env: Environment,
    pub public: &'a [u64],
    pub old: [u64; STATE_CELLS],
}
impl<'a> Call<'a> {
    pub fn detached(context: Id, public: &'a [u64], old: u64) -> Self {
        Self {
            context,
            env: Environment::default(),
            public,
            old: one_cell(old),
        }
    }
}
pub const fn one_cell(value: u64) -> [u64; STATE_CELLS] {
    let mut cells = [0; STATE_CELLS];
    cells[0] = value;
    cells
}
pub fn state_cells(values: &[u64]) -> Result<[u64; STATE_CELLS]> {
    ensure!(values.len() <= STATE_CELLS, "too many state cells");
    let mut padded = [0; STATE_CELLS];
    padded[..values.len()].copy_from_slice(values);
    Ok(padded)
}
fn call_values(call: Call<'_>, new: [u64; STATE_CELLS]) -> Result<Vec<F>> {
    ensure!(call.public.len() <= MAX_PUBLIC, "too many public inputs");
    let mut inputs: Vec<F> = context_fields(call.context).collect();
    for value in call.old.into_iter().chain(new) {
        inputs.push(circuit::field(value)?);
    }
    inputs.extend(
        call.public
            .iter()
            .map(|&x| circuit::field(x))
            .collect::<Result<Vec<_>>>()?,
    );
    inputs.resize(ENV_START, F::ZERO);
    inputs.extend(call.env.values());
    Ok(inputs)
}

pub fn evaluate(program: &Program, call: Call<'_>, private: &[u64]) -> Result<[u64; STATE_CELLS]> {
    execute(program, call, private, None)
}
fn execute(
    program: &Program,
    call: Call<'_>,
    private: &[u64],
    mut trace: Option<(&Layout, &mut [F])>,
) -> Result<[u64; STATE_CELLS]> {
    ensure!(
        call.public.len() == program.public && private.len() == program.private,
        "incorrect circuit input count"
    );
    let mut inputs = Inputs {
        public: [F::ZERO; MAX_PUBLIC],
        private: [F::ZERO; MAX_PRIVATE],
        env: call.env.values(),
    };
    for (dst, &x) in inputs.public.iter_mut().zip(call.public) {
        *dst = circuit::field(x)?;
    }
    for (dst, &x) in inputs.private.iter_mut().zip(private) {
        *dst = circuit::field(x)?;
    }
    let public = &inputs.public[..call.public.len()];
    let private = &inputs.private[..private.len()];
    let mut machine = Machine::default();
    for (dst, src) in machine.regs[STATE..STATE + STATE_CELLS]
        .iter_mut()
        .zip(call.old)
    {
        *dst = circuit::field(src)?;
    }
    let rows = if trace.is_some() {
        program.height()
    } else {
        program.len()
    };
    for i in 0..rows {
        let regs = machine.regs;
        let skip = machine.skip;
        let step = program.steps.get(i);
        let effect = match step {
            Some(step) => machine
                .step(step, public, private, &inputs.env)
                .with_context(|| format!("execution step {i}"))?,
            None => Effect::default(),
        };
        if let Some((layout, cells)) = trace.as_mut() {
            let width = layout.width;
            layout.fill(
                &mut cells[i * width..(i + 1) * width],
                step,
                &regs,
                skip,
                &inputs,
                effect,
            );
        }
    }
    ensure!(machine.skip == 0, "circuit terminated in a branch");
    Ok(std::array::from_fn(|i| {
        machine.regs[STATE + i].as_canonical_u64()
    }))
}

pub fn prove_call(
    program: &Program,
    context: Id,
    public: &[u64],
    private: &[u64],
    old: u64,
) -> Result<(u64, Vec<u8>)> {
    ensure!(
        program.cells == 1,
        "use a multi-cell call statement for this circuit"
    );
    let (out, proof) = PreparedCircuit::new(program.clone())?
        .prove(Call::detached(context, public, old), private)?;
    Ok((out[0], proof))
}

pub fn verify_call(
    program: &Program,
    context: Id,
    public: &[u64],
    old: u64,
    new: u64,
    proof: &[u8],
) -> Result<()> {
    PreparedCircuit::new(program.clone())?.verify(
        Call::detached(context, public, old),
        one_cell(new),
        proof,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_air::AirLayout;
    use p3_uni_stark::get_log_num_quotient_chunks;

    const OPEN_COMMITMENT: &str = "LOAD r0 priv0\nLOAD r1 priv1\nLOAD r2 priv2\nLOAD r3 priv3\nPOSEIDON\nASSERT r0 pub0\nASSERT r1 pub1\nASSERT r2 pub2\nASSERT r3 pub3\nLOAD r0 priv0\n";
    const QUOTE: &str = "LOAD r0 pub0\nLOAD r1 pub1\nLOAD r2 pub2\nLOAD r3 pub3\nMUL r4 997 r2\nMUL r5 1000 r0\nADD r5 r5 r4\nMUL r6 r4 r1\nMUL r7 r5 r3\nSUB r6 r6 r7\nRANGE_CHECK r6 32\nSUB r7 r5 r6\nLOAD r4 1\nSUB r7 r7 r4\nRANGE_CHECK r7 32\nADD r0 r0 r2\nSUB r1 r1 r3\nWRITE 0 r0\nWRITE 1 r1\nHALT\n";

    fn program(source: &str) -> Program {
        circuit::compile(source, &|_| anyhow::bail!("no template calls"))
            .unwrap_or_else(|e| panic!("{source}: {e:#}"))
    }
    fn call(public: &[u64]) -> Call<'_> {
        Call::detached(Id([3; 32]), public, 0)
    }
    fn ranged(bits: u32) -> Program {
        program(&format!(
            "LOAD r1 priv0\nRANGE_CHECK r1 {bits}\nWRITE r1\nHALT\n"
        ))
    }
    /// The program's AIR, an execution trace and the call's public values.
    fn traced(
        program: &Program,
        call: Call<'_>,
        private: &[u64],
    ) -> Result<(ProgramAir, RowMajorMatrix<F>, Vec<F>)> {
        let (air, _) = ProgramAir::new(program)?;
        let width = air.layout.width;
        let mut trace = F::zero_vec(program.height() * width);
        let new = execute(program, call, private, Some((&air.layout, &mut trace[..])))?;
        Ok((
            air,
            RowMajorMatrix::new(trace, width),
            call_values(call, new)?,
        ))
    }
    fn satisfied(air: &ProgramAir, trace: &RowMajorMatrix<F>, public: &[F]) -> bool {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            p3_air::check_constraints(air, trace, public)
        }))
        .is_ok()
    }
    /// A trace whose last range check row keeps an out-of-range value's
    /// excess in its top limb, with every other cell consistent.
    fn forged(program: &Program, value: u64) -> (ProgramAir, RowMajorMatrix<F>, Vec<F>) {
        circuit::FORGE_RANGES.set(true);
        let result = traced(program, call(&[]), &[value]);
        circuit::FORGE_RANGES.set(false);
        result.unwrap()
    }

    #[test]
    fn range_checks_accept_every_value_below_the_bound_and_nothing_above() {
        for bits in [
            1u32, 2, 3, 7, 8, 9, 15, 16, 17, 22, 24, 31, 32, 33, 48, 62, 63,
        ] {
            let p = ranged(bits);
            assert_eq!(p.len(), 2 + bits.div_ceil(8) as usize, "{bits} bits");
            let top = (1u64 << bits) - 1;
            for value in [0, top / 3, top] {
                assert_eq!(evaluate(&p, call(&[]), &[value]).unwrap()[0], value);
                let (air, trace, public) = traced(&p, call(&[]), &[value]).unwrap();
                assert!(satisfied(&air, &trace, &public), "{value} in {bits} bits");
            }
            for value in [top + 1, circuit::MODULUS - 1] {
                assert!(
                    evaluate(&p, call(&[]), &[value]).is_err(),
                    "{value} passed {bits} bits"
                );
            }
        }
        for bits in [8, 9, 22, 63] {
            let prepared = PreparedCircuit::new(ranged(bits)).unwrap();
            let top = (1u64 << bits) - 1;
            let (out, proof) = prepared.prove(call(&[]), &[top]).unwrap();
            assert_eq!(out[0], top);
            prepared.verify(call(&[]), out, &proof).unwrap();
        }
    }

    #[test]
    fn traces_claiming_an_out_of_range_value_break_a_constraint() {
        for (bits, good, bad) in [
            (8, 255, 256),
            (8, 0, 1 << 40),
            (9, 511, 512),
            (1, 1, 2),
            (1, 0, 4),
            (16, 65_535, 65_536),
            (22, (1 << 22) - 1, 1 << 22),
            (63, (1 << 63) - 1, 1 << 63),
        ] {
            let p = ranged(bits);
            // The forging hook changes nothing for a value in range.
            let (air, trace, public) = forged(&p, good);
            assert!(satisfied(&air, &trace, &public), "{good} in {bits} bits");
            let (air, trace, public) = forged(&p, bad);
            assert!(
                !satisfied(&air, &trace, &public),
                "{bad} passed {bits} bits"
            );
        }
    }

    #[test]
    fn a_forged_range_check_does_not_verify() {
        let p = ranged(8);
        let prepared = PreparedCircuit::new(p.clone()).unwrap();
        let (air, trace, public) = forged(&p, 256);
        let config = call_config(&mut private_rng().unwrap(), prepared.key.commitment);
        let made = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            prove(&config, &air, trace, &public)
        }));
        match made {
            Ok(Ok(proof)) => {
                let bytes = encode(&proof).unwrap();
                assert!(prepared.verify(call(&[]), [256, 0, 0, 0], &bytes).is_err());
            }
            // Debug builds stop at the prover's own constraint check.
            #[cfg(debug_assertions)]
            _ => {}
            #[cfg(not(debug_assertions))]
            _ => panic!("release proving should not fail"),
        }
    }

    #[test]
    fn a_cell_the_program_never_names_keeps_its_value() {
        let p = program("WRITE 1 7\nHALT\n");
        assert_eq!(p.state_cells(), 2);
        let prepared = PreparedCircuit::new(p).unwrap();
        assert_eq!(prepared.trace_width(), 2);
        let call = Call {
            context: Id([3; 32]),
            env: Environment::default(),
            public: &[],
            old: [5, 6, 0, 0],
        };
        let (out, proof) = prepared.prove(call, &[]).unwrap();
        assert_eq!(out, [5, 7, 0, 0]);
        prepared.verify(call, out, &proof).unwrap();
        assert!(prepared.verify(call, [9, 7, 0, 0], &proof).is_err());
        assert!(prepared.verify(call, [5, 7, 1, 0], &proof).is_err());
        assert!(prepared.verify(call, [5, 8, 0, 0], &proof).is_err());
    }

    #[test]
    fn programs_get_narrow_traces_and_few_quotient_chunks() {
        let age = format!(
            "{OPEN_COMMITMENT}RANGE_CHECK r0 22\nLOAD r1 pub4\nSUB r2 r1 r0\nRANGE_CHECK r2 22\nWRITE 1\nHALT\n"
        );
        let ranges = format!(
            "LOAD r0 priv0\n{}WRITE r0\nHALT\n",
            "RANGE_CHECK r0 32\n".repeat(8)
        );
        // Columns, then log2 of the quotient chunks before zero knowledge
        // doubles them. The old circuit used 26 columns everywhere and up to
        // four for the chunks.
        let cases: [(&str, usize, usize); 7] = [
            (
                "LOAD r0 pub0\nLOAD r1 pub1\nADD r0 r0 r1\nWRITE r0\nHALT\n",
                4,
                2,
            ),
            ("LOAD r0 priv0\nRANGE_CHECK r0 16\nWRITE 1\nHALT\n", 9, 2),
            (QUOTE, 17, 2),
            (
                "LOAD r1 priv0\nLOAD r2 priv1\nJUMP r2 done\nRANGE_CHECK r1 8\ndone:\nMUL r3 r1 r1\nWRITE r3\nHALT\n",
                16,
                2,
            ),
            (ranges.as_str(), 9, 2),
            (age.as_str(), 19, 3),
            (
                "LOAD r1 priv0\nLOAD r2 priv1\nJUMP r2 done\nPOSEIDON\ndone:\nWRITE r1\nHALT\n",
                18,
                3,
            ),
        ];
        for (source, width, log_chunks) in cases {
            let p = program(source);
            let (air, _) = ProgramAir::new(&p).unwrap();
            let layout = AirLayout {
                main_width: air.layout.width,
                num_public_values: CALL_PIS,
                num_periodic_columns: air.columns.len(),
                ..Default::default()
            };
            let chunks = get_log_num_quotient_chunks::<F, _>(&air, layout, p.height(), 1);
            assert_eq!((air.layout.width, chunks), (width, log_chunks), "{source}");
        }
    }

    #[test]
    fn skipped_steps_neither_check_ranges_nor_hash() {
        let source = "LOAD r1 priv0\nLOAD r2 priv1\nJUMP r2 done\nRANGE_CHECK r1 8\nPOSEIDON\ndone:\nWRITE r1\nHALT\n";
        let prepared = PreparedCircuit::new(program(source)).unwrap();
        // Taken: the out-of-range value and the hash are both skipped.
        let (out, proof) = prepared.prove(call(&[]), &[1000, 1]).unwrap();
        assert_eq!(out[0], 1000);
        prepared.verify(call(&[]), out, &proof).unwrap();
        // Not taken: the range check runs and fails.
        assert!(prepared.prove(call(&[]), &[1000, 0]).is_err());
        // Not taken with a small value: the hash runs and changes r1.
        let (out, proof) = prepared.prove(call(&[]), &[5, 0]).unwrap();
        assert_ne!(out[0], 5);
        prepared.verify(call(&[]), out, &proof).unwrap();
    }

    /// Small random programs over every instruction, for completeness checks.
    struct Rng(u64);
    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }
        fn reg(&mut self) -> String {
            format!("r{}", self.below(8))
        }
        fn operand(&mut self) -> String {
            match self.below(6) {
                0 | 1 => self.reg(),
                2 => format!("pub{}", self.below(3)),
                3 => format!("priv{}", self.below(3)),
                4 => ["caller0", "slot_lo", "height_hi"][self.below(3) as usize].to_owned(),
                _ => self.below(1000).to_string(),
            }
        }
        fn source(&mut self, tag: usize) -> String {
            let mut lines = Vec::new();
            let mut open: Vec<String> = Vec::new();
            for _ in 0..1 + self.below(14) {
                if self.below(3) == 0
                    && let Some(label) = open.pop()
                {
                    lines.push(format!("{label}:"));
                }
                let line = match self.below(12) {
                    0 => format!("LOAD {} {}", self.reg(), self.operand()),
                    1 => format!("ADD {} {} {}", self.reg(), self.operand(), self.reg()),
                    2 => format!("SUB {} {} {}", self.reg(), self.operand(), self.reg()),
                    3 => format!("MUL {} {} {}", self.reg(), self.operand(), self.reg()),
                    4 => format!("FOLD {} {} {}", self.reg(), self.operand(), self.reg()),
                    5 => format!("ACCUMULATE {} {}", self.reg(), self.operand()),
                    6 => format!("RANGE_CHECK {} {}", self.reg(), 1 + self.below(63)),
                    7 => {
                        let r = self.reg();
                        format!("ASSERT {r} {r}")
                    }
                    8 => format!("WRITE {} {}", self.below(4), self.operand()),
                    9 => format!("READ {} {}", self.reg(), self.below(4)),
                    10 => "POSEIDON".to_owned(),
                    _ => {
                        let label = format!("skip{tag}x{}", lines.len());
                        let flag = self.reg();
                        lines.push(format!("LOAD {flag} {}", self.below(2)));
                        open.push(label.clone());
                        format!("JUMP {flag} {label}")
                    }
                };
                lines.push(line);
            }
            lines.extend(open.into_iter().rev().map(|label| format!("{label}:")));
            lines.push("HALT".to_owned());
            lines.join("\n")
        }
    }

    #[test]
    fn honest_traces_of_random_programs_satisfy_every_constraint() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let (mut checked, mut proved) = (0, 0);
        for tag in 0..400 {
            let source = rng.source(tag);
            let Ok(p) = circuit::compile(&source, &|_| anyhow::bail!("no template calls")) else {
                continue;
            };
            // Every compiled program must lay out consistently, whatever its inputs.
            ProgramAir::new(&p).unwrap_or_else(|e| panic!("{source}: {e:#}"));
            let public: Vec<u64> = (0..p.public_inputs()).map(|_| rng.below(1 << 20)).collect();
            let private: Vec<u64> = (0..p.private_inputs())
                .map(|_| rng.below(1 << 20))
                .collect();
            let call = Call {
                context: Id([9; 32]),
                env: Environment {
                    caller: Id([rng.below(256) as u8; 32]),
                    slot: rng.below(1 << 40),
                    height: rng.below(1 << 40),
                },
                public: &public,
                old: std::array::from_fn(|_| rng.below(1 << 20)),
            };
            // Programs whose assertions or range checks fail are skipped.
            let Ok((air, trace, values)) = traced(&p, call, &private) else {
                continue;
            };
            assert!(
                satisfied(&air, &trace, &values),
                "constraints fail for\n{source}"
            );
            checked += 1;
            if proved < 6 {
                let prepared = PreparedCircuit::new(p).unwrap();
                let (out, proof) = prepared.prove(call, &private).unwrap();
                prepared.verify(call, out, &proof).unwrap();
                proved += 1;
            }
        }
        assert!(checked >= 100, "only {checked} random programs ran");
    }
}
