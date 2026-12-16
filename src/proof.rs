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
use std::{borrow::Cow, iter::Sum};

use crate::circuit::{
    self, ENV_FIELDS, Environment, MAX_PRIVATE, MAX_PUBLIC, Machine, Math, Operand, Program, REGS,
    Round, STATE, STATE_CELLS, Step,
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

const PRIVATE: usize = REGS;
const SKIP: usize = PRIVATE + MAX_PRIVATE;
const OFF: usize = SKIP + 1;
const INV: usize = OFF + 1;
const BIT: usize = INV + 1;
const VAL: usize = BIT + 1;
const WIDTH: usize = VAL + 1;

const LOAD: usize = 0;
const ADD: usize = 1;
const SUB: usize = 2;
const MUL: usize = 3;
const FOLD: usize = 4;
const ACC: usize = 5;
const HALF: usize = 6;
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
const PRE_WIDTH: usize = RC + 8;
const OUT_START: usize = CONTEXT + STATE_CELLS;
const PUB_START: usize = OUT_START + STATE_CELLS;
const ENV_START: usize = PUB_START + MAX_PUBLIC;
const CALL_PIS: usize = ENV_START + ENV_FIELDS;
const CALL_DOMAIN: &[u8] = b"Shera Goldilocks CRT v2";

/// Program rows: opcode selectors, operand selectors, an immediate, the
/// jump span and Poseidon2 round constants, one row per expanded step.
fn program_table(program: &Program) -> RowMajorMatrix<F> {
    let mut values = F::zero_vec(program.height() * PRE_WIDTH);
    for (row, step) in values
        .as_chunks_mut::<PRE_WIDTH>()
        .0
        .iter_mut()
        .zip(&program.steps)
    {
        let set_operand = |row: &mut [F], a: Operand| match a {
            Operand::Reg(i) => row[A_REG + i] = F::ONE,
            Operand::Public(i) => row[A_PUB + i] = F::ONE,
            Operand::Private(i) => row[A_PRIV + i] = F::ONE,
            Operand::Environment(i) => row[A_ENV + i] = F::ONE,
            Operand::Imm(x) => row[A_IMM] = x,
        };
        match *step {
            Step::Math(op, d, a, b) => {
                row[match op {
                    Math::Load => LOAD,
                    Math::Add => ADD,
                    Math::Sub => SUB,
                    Math::Mul => MUL,
                    Math::Fold => FOLD,
                    Math::Accumulate => ACC,
                    Math::Half => HALF,
                }] = F::ONE;
                set_operand(row, a);
                row[B_REG + b] = F::ONE;
                row[DEST + d] = F::ONE;
            }
            Step::Assert(b, a) => {
                row[ASSERT] = F::ONE;
                row[B_REG + b] = F::ONE;
                set_operand(row, a);
            }
            Step::Jump(flag, n) => {
                row[JUMP] = F::ONE;
                row[SPAN] = F::from_usize(n);
                row[A_REG + flag] = F::ONE;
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
fn constrain<B: AirBuilder<F = F>>(b: &mut B, p: &[B::Expr])
where
    B::Expr: p3_field::Algebra<F>,
{
    type E<B> = <B as AirBuilder>::Expr;
    let main = b.main();
    let cur = main.current_slice();
    let next = main.next_slice();
    let pis: Vec<E<B>> = b.public_values().iter().map(|&v| v.into()).collect();
    let q = |i: usize| p[i].clone();
    // Every public value, including the context digest, is absorbed by the STARK transcript.
    for (i, &value) in cur[..REGS].iter().enumerate() {
        if (STATE..STATE + STATE_CELLS).contains(&i) {
            let cell = i - STATE;
            b.when_first_row()
                .assert_eq(value, pis[CONTEXT + cell].clone());
            b.when_last_row()
                .assert_eq(value, pis[OUT_START + cell].clone());
        } else {
            b.when_first_row().assert_zero(value);
        }
    }
    b.when_first_row().assert_zero(cur[SKIP]);
    b.when_last_row().assert_zero(cur[SKIP]);
    b.assert_bool(cur[OFF]);
    b.assert_eq(cur[SKIP] * cur[INV], cur[OFF]);
    let active = E::<B>::ONE - cur[OFF];
    b.assert_zero(cur[SKIP] * active.clone());
    for i in PRIVATE..SKIP {
        b.when_transition().assert_eq(cur[i], next[i]);
    }
    let a = (0..REGS)
        .map(|i| q(A_REG + i) * cur[i])
        .chain((0..MAX_PUBLIC).map(|i| q(A_PUB + i) * pis[PUB_START + i].clone()))
        .chain((0..MAX_PRIVATE).map(|i| q(A_PRIV + i) * cur[PRIVATE + i]))
        .chain((0..ENV_FIELDS).map(|i| q(A_ENV + i) * pis[ENV_START + i].clone()))
        .fold(q(A_IMM), |sum, x| sum + x);
    let rhs = E::<B>::sum((0..REGS).map(|i| q(B_REG + i) * cur[i]));
    let dest = E::<B>::sum((0..REGS).map(|i| q(DEST + i) * cur[i]));
    let val: E<B> = cur[VAL].into();
    let bit: E<B> = cur[BIT].into();
    b.assert_zero(active.clone() * q(HALF) * bit.clone() * (bit.clone() - E::<B>::ONE));
    let math = q(LOAD) * (val.clone() - a.clone())
        + q(ADD) * (val.clone() - a.clone() - rhs.clone())
        + q(SUB) * (val.clone() - a.clone() + rhs.clone())
        + q(MUL) * (val.clone() - a.clone() * rhs.clone())
        + q(FOLD) * (val.clone() - dest.clone() - a.clone() * rhs.clone())
        + q(ACC) * (val.clone() - dest - a.clone())
        + q(HALF) * (val.clone().double() + bit - a.clone())
        + q(ASSERT) * (a.clone() - rhs)
        + q(JUMP) * a.clone() * (a.clone() - E::<B>::ONE);
    b.assert_zero(active.clone() * math);
    b.when_transition().assert_eq(
        next[SKIP],
        cur[SKIP] - cur[OFF] + active.clone() * q(JUMP) * q(SPAN) * a,
    );
    let x: [E<B>; 8] = std::array::from_fn(|i| cur[i].into());
    let init = circuit::external(x.clone());
    let full = circuit::external(std::array::from_fn(|i| {
        (x[i].clone() + q(RC + i)).exp_const_u64::<7>()
    }));
    let mut partial = x.clone();
    partial[0] = (partial[0].clone() + q(RC)).exp_const_u64::<7>();
    let partial = circuit::internal(partial);
    for i in 0..REGS {
        let poseidon = if i < 8 {
            q(INIT) * (init[i].clone() - x[i].clone())
                + q(FULL) * (full[i].clone() - x[i].clone())
                + q(PART) * (partial[i].clone() - x[i].clone())
        } else {
            E::<B>::ZERO
        };
        let change = active.clone() * (q(DEST + i) * (val.clone() - cur[i]) + poseidon);
        b.when_transition().assert_eq(next[i], cur[i] + change);
    }
}

/// The execution AIR with the program as public periodic columns. Nothing
/// about the program is committed or opened in a proof. A program column
/// that is zero on every row, such as the selector of an unused input, is a
/// constant in the constraints and costs neither prover nor verifier work.
struct ProgramAir {
    columns: Vec<Vec<F>>,
    /// Position of each program column among the periodic columns.
    layout: [Option<usize>; PRE_WIDTH],
}
impl ProgramAir {
    /// The columns and the digest that binds the full program into the transcript.
    fn new(program: &Program) -> (Self, Id) {
        let table = program_table(program);
        let height = program.height();
        let mut digest = blake3::Hasher::new_derive_key("Shera v4 private program");
        digest.update(&(height as u64).to_le_bytes());
        for value in &table.values {
            digest.update(&value.as_canonical_u64().to_le_bytes());
        }
        let mut layout = [None; PRE_WIDTH];
        let mut columns = Vec::new();
        for (index, slot) in layout.iter_mut().enumerate() {
            let column: Vec<F> = (0..height)
                .map(|row| table.values[row * PRE_WIDTH + index])
                .collect();
            if column.iter().any(|value| *value != F::ZERO) {
                *slot = Some(columns.len());
                columns.push(column);
            }
        }
        (Self { columns, layout }, Id(*digest.finalize().as_bytes()))
    }
}
impl BaseAir<F> for ProgramAir {
    fn width(&self) -> usize {
        WIDTH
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
            .layout
            .iter()
            .map(|slot| match slot {
                Some(index) => values[*index].into(),
                None => B::Expr::ZERO,
            })
            .collect();
        constrain(b, &p);
    }
}

/// The same machine with the program committed as preprocessed columns, kept
/// for the standalone recursion experiment.
#[cfg(feature = "recursion")]
struct CircuitAir<'a>(Option<&'a Program>);
#[cfg(feature = "recursion")]
impl BaseAir<F> for CircuitAir<'_> {
    fn width(&self) -> usize {
        WIDTH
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
        constrain(b, &p);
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
        let (air, commitment) = ProgramAir::new(&program);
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
    pub fn prove(&self, call: Call<'_>, private: &[u64]) -> Result<([u64; STATE_CELLS], Vec<u8>)> {
        let mut trace = F::zero_vec(self.program.height() * WIDTH);
        let new = execute(&self.program, call, private, Some(&mut trace))?;
        let config = call_config(&mut private_rng()?, self.key.commitment);
        let proof = prove(
            &config,
            &self.air,
            RowMajorMatrix::new(trace, WIDTH),
            &call_values(call, new)?,
        )
        .map_err(|e| anyhow!("STARK proving failed: {e:?}"))?;
        Ok((new, encode(&proof)?))
    }
    /// Check a proof that a call moved the cells from `call.old` to `new`.
    pub fn verify(&self, call: Call<'_>, new: [u64; STATE_CELLS], proof: &[u8]) -> Result<()> {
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
    mut trace: Option<&mut [F]>,
) -> Result<[u64; STATE_CELLS]> {
    ensure!(
        call.public.len() == program.public && private.len() == program.private,
        "incorrect circuit input count"
    );
    let mut public_fields = [F::ZERO; MAX_PUBLIC];
    let mut private_fields = [F::ZERO; MAX_PRIVATE];
    for (dst, &x) in public_fields.iter_mut().zip(call.public) {
        *dst = circuit::field(x)?;
    }
    for (dst, &x) in private_fields.iter_mut().zip(private) {
        *dst = circuit::field(x)?;
    }
    let public = &public_fields[..call.public.len()];
    let private = &private_fields[..private.len()];
    let mut machine = Machine::default();
    for (dst, src) in machine.regs[STATE..STATE + STATE_CELLS]
        .iter_mut()
        .zip(call.old)
    {
        *dst = circuit::field(src)?;
    }
    let env = call.env.values();
    let rows = if trace.is_some() {
        program.height()
    } else {
        program.len()
    };
    for i in 0..rows {
        let regs = machine.regs;
        let skip = machine.skip;
        let step = program.steps.get(i);
        let bit = match step {
            Some(step) => machine
                .step(step, public, private, &env)
                .with_context(|| format!("execution step {i}"))?,
            None => F::ZERO,
        };
        if let Some(rows) = trace.as_deref_mut() {
            let row = &mut rows[i * WIDTH..(i + 1) * WIDTH];
            row[..REGS].copy_from_slice(&regs);
            row[PRIVATE..PRIVATE + private.len()].copy_from_slice(private);
            row[SKIP] = F::from_usize(skip);
            if skip > 0 {
                row[OFF] = F::ONE;
                row[INV] = row[SKIP].inverse();
            }
            row[BIT] = bit;
            if let Some(Step::Math(_, d, _, _)) = step {
                row[VAL] = machine.regs[*d];
            }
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
