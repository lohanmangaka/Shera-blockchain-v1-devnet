//! Goldilocks STARK proofs for registered circuits and integer transfers.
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
use p3_merkle_tree::{MerkleCap, MerkleTreeHidingMmcs};
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::{
    PreprocessedProverData, PreprocessedVerifierKey, Proof, StarkConfig, prove,
    prove_with_preprocessed, setup_preprocessed, verify, verify_with_preprocessed,
};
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
const QUERIES: usize = 43;
const LOG_MIN_HEIGHT: usize = 7;
const CONTEXT: usize = 8; // 32-byte digest encoded as eight injective field limbs

type Ext = CubicTrinomialExtensionField<F>;
type Digest = [u8; 32];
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
    let fri = FriParameters {
        log_blowup: LOG_BLOWUP,
        log_final_poly_len: 0,
        max_log_arity: 2,
        num_queries: QUERIES,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 0,
        mmcs: ExtensionMmcs::new(merkle.clone()),
    };
    Config::new(
        Pcs::new(Radix2Dit::default(), merkle, fri, 3, StdRng::from_rng(rng)),
        Challenger::from_hasher(domain.to_vec(), Blake3),
    )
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
const CALL_DOMAIN: &[u8] = b"Shera Goldilocks CRT v1";

struct CircuitAir<'a>(Option<&'a Program>);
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
        let program = self.0?;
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
        Some(RowMajorMatrix::new(values, PRE_WIDTH))
    }
}

impl<B: AirBuilder<F = F>> Air<B> for CircuitAir<'_>
where
    B::Expr: p3_field::Algebra<F>,
{
    fn eval(&self, b: &mut B) {
        type E<B> = <B as AirBuilder>::Expr;
        let main = b.main();
        let cur = main.current_slice();
        let next = main.next_slice();
        let pre = b.preprocessed().clone();
        let p = pre.current_slice();
        let pis: Vec<E<B>> = b.public_values().iter().map(|&v| v.into()).collect();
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
            .map(|i| p[A_REG + i] * cur[i])
            .chain((0..MAX_PUBLIC).map(|i| p[A_PUB + i] * pis[PUB_START + i].clone()))
            .chain((0..MAX_PRIVATE).map(|i| p[A_PRIV + i] * cur[PRIVATE + i]))
            .chain((0..ENV_FIELDS).map(|i| p[A_ENV + i] * pis[ENV_START + i].clone()))
            .fold(p[A_IMM].into(), |sum, x| sum + x);
        let rhs = E::<B>::sum((0..REGS).map(|i| p[B_REG + i] * cur[i]));
        let dest = E::<B>::sum((0..REGS).map(|i| p[DEST + i] * cur[i]));
        let val: E<B> = cur[VAL].into();
        let bit: E<B> = cur[BIT].into();
        b.assert_zero(active.clone() * p[HALF] * bit.clone() * (bit.clone() - E::<B>::ONE));
        let math = p[LOAD] * (val.clone() - a.clone())
            + p[ADD] * (val.clone() - a.clone() - rhs.clone())
            + p[SUB] * (val.clone() - a.clone() + rhs.clone())
            + p[MUL] * (val.clone() - a.clone() * rhs.clone())
            + p[FOLD] * (val.clone() - dest.clone() - a.clone() * rhs.clone())
            + p[ACC] * (val.clone() - dest - a.clone())
            + p[HALF] * (val.clone().double() + bit - a.clone())
            + p[ASSERT] * (a.clone() - rhs)
            + p[JUMP] * a.clone() * (a.clone() - E::<B>::ONE);
        b.assert_zero(active.clone() * math);
        b.when_transition().assert_eq(
            next[SKIP],
            cur[SKIP] - cur[OFF] + active.clone() * p[JUMP] * p[SPAN] * a,
        );
        let x: [E<B>; 8] = std::array::from_fn(|i| cur[i].into());
        let init = circuit::external(x.clone());
        let full = circuit::external(std::array::from_fn(|i| {
            (x[i].clone() + p[RC + i]).exp_const_u64::<7>()
        }));
        let mut partial = x.clone();
        partial[0] = (partial[0].clone() + p[RC]).exp_const_u64::<7>();
        let partial = circuit::internal(partial);
        for i in 0..REGS {
            let poseidon = if i < 8 {
                p[INIT] * (init[i].clone() - x[i].clone())
                    + p[FULL] * (full[i].clone() - x[i].clone())
                    + p[PART] * (partial[i].clone() - x[i].clone())
            } else {
                E::<B>::ZERO
            };
            let change = active.clone() * (p[DEST + i] * (val.clone() - cur[i]) + poseidon);
            b.when_transition().assert_eq(next[i], cur[i] + change);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationKey {
    pub commitment: Id,
    pub log_height: u8,
}
/// Public circuit preprocessing retained across proofs by a prover.
pub struct PreparedCircuit {
    program: Program,
    key: VerificationKey,
    data: PreprocessedProverData<Config>,
}
impl PreparedCircuit {
    pub fn new(program: Program) -> Result<Self> {
        // Preprocessing is public. Only this seed is fixed. Witness commitments use OS entropy.
        let setup = config(&mut StdRng::seed_from_u64(0), CALL_DOMAIN);
        let log_height = program.height().ilog2() as u8;
        let (data, vk) = setup_preprocessed(&setup, &CircuitAir(Some(&program)), log_height.into())
            .map_err(|e| anyhow!("STARK setup failed: {e:?}"))?
            .context("missing circuit preprocessing")?;
        let root: Digest = vk.commitment.roots()[0];
        Ok(Self {
            program,
            key: VerificationKey {
                commitment: Id(root),
                log_height,
            },
            data,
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
        let config = config(&mut private_rng()?, CALL_DOMAIN);
        let proof = prove_with_preprocessed(
            &config,
            &CircuitAir(Some(&self.program)),
            RowMajorMatrix::new(trace, WIDTH),
            &call_values(call, new)?,
            Some(&self.data),
        )
        .map_err(|e| anyhow!("STARK proving failed: {e:?}"))?;
        Ok((new, encode(&proof)?))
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
    key: VerificationKey,
    context: Id,
    public: &[u64],
    old: u64,
    new: u64,
    proof: &[u8],
) -> Result<()> {
    verify_call_in(
        key,
        Call::detached(context, public, old),
        one_cell(new),
        proof,
    )
}
pub fn verify_call_in(
    key: VerificationKey,
    call: Call<'_>,
    new: [u64; STATE_CELLS],
    proof: &[u8],
) -> Result<()> {
    let log_height = usize::from(key.log_height);
    ensure!(
        (LOG_MIN_HEIGHT..=11).contains(&log_height),
        "invalid verification key height"
    );
    let values = call_values(call, new)?;
    let key = PreprocessedVerifierKey {
        width: PRE_WIDTH,
        degree_bits: log_height + 1,
        commitment: MerkleCap::from(vec![key.commitment.0]),
    };
    let config = config(&mut StdRng::seed_from_u64(0), CALL_DOMAIN);
    check(proof, log_height, |p| {
        verify_with_preprocessed(&config, &CircuitAir(None), p, &values, Some(&key))
            .map_err(|e| anyhow!("circuit STARK rejected: {e:?}"))
    })
}

const TRANSFER_DOMAIN: &[u8] = b"Shera Goldilocks transfer v1";
const BATCH_DOMAIN: &[u8] = b"Shera Goldilocks block transfer batch v1";
pub const MAX_BATCH_TRANSFERS: usize = 1024;

/// One transfer per trace row. The public limbs are verifier-supplied periodic columns.
/// Plonky3 evaluates those public polynomials independently of the carry witness commitments.
struct TransferAir {
    public: Vec<Vec<F>>,
    height: usize,
}
impl TransferAir {
    fn new(transfers: &[Transfer]) -> Result<Self> {
        ensure!(
            (1..=MAX_BATCH_TRANSFERS).contains(&transfers.len()),
            "invalid transfer batch size"
        );
        let period = transfers.len().next_power_of_two();
        let mut public = vec![F::zero_vec(period); 20];
        for (i, t) in transfers.iter().enumerate() {
            for (col, limb) in public.iter_mut().zip(t.limbs()) {
                col[i] = F::from_u32(limb);
            }
        }
        Ok(Self {
            public,
            height: period.max(1 << LOG_MIN_HEIGHT),
        })
    }
}
impl BaseAir<F> for TransferAir {
    fn width(&self) -> usize {
        8
    }
    fn num_public_values(&self) -> usize {
        CONTEXT
    }
    fn num_periodic_columns(&self) -> usize {
        20
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.public)
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        Vec::new()
    }
}
impl<B: AirBuilder<F = F>> Air<B> for TransferAir {
    fn eval(&self, b: &mut B) {
        let window = b.main();
        let row = window.current_slice();
        let p: [B::Expr; 20] = std::array::from_fn(|i| b.periodic_values()[i].into());
        let base = F::from_u64(1 << 32);
        let mut borrow = B::Expr::ZERO;
        let mut carry = B::Expr::ZERO;
        for i in 0..4 {
            b.assert_bool(row[i]);
            b.assert_bool(row[4 + i]);
            b.assert_zero(
                p[i].clone() - p[4 + i].clone() - borrow + row[i] * base - p[8 + i].clone(),
            );
            b.assert_zero(
                p[12 + i].clone() + p[4 + i].clone() + carry
                    - row[4 + i] * base
                    - p[16 + i].clone(),
            );
            borrow = row[i].into();
            carry = row[4 + i].into();
        }
        b.assert_zero(borrow);
        b.assert_zero(carry);
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Transfer {
    pub debit_before: u128,
    pub amount: u128,
    pub debit_after: u128,
    pub credit_before: u128,
    pub credit_after: u128,
}
impl Transfer {
    fn limbs(&self) -> [u32; 20] {
        let amounts = [
            self.debit_before,
            self.amount,
            self.debit_after,
            self.credit_before,
            self.credit_after,
        ];
        std::array::from_fn(|i| (amounts[i / 4] >> ((i % 4) * 32)) as u32)
    }
    fn fill(&self, row: &mut [F]) -> Result<()> {
        ensure!(
            self.debit_before.checked_sub(self.amount) == Some(self.debit_after)
                && self.credit_before.checked_add(self.amount) == Some(self.credit_after),
            "transfer exceeds balance or integer range"
        );
        let p = self.limbs();
        let mut borrow = 0;
        let mut carry = 0;
        for i in 0..4 {
            borrow = u64::from(u64::from(p[i]) < u64::from(p[4 + i]) + borrow);
            carry = (u64::from(p[12 + i]) + u64::from(p[4 + i]) + carry) >> 32;
            row[i] = F::from_u64(borrow);
            row[4 + i] = F::from_u64(carry);
        }
        Ok(())
    }
}

fn transfer_values(context: Id, transfers: &[Transfer]) -> Vec<F> {
    let mut public = Vec::with_capacity(transfers.len() * 20 * 4);
    for t in transfers {
        for limb in t.limbs() {
            public.extend(limb.to_le_bytes());
        }
    }
    context_fields(crate::types::hash(
        "Shera v1 transfer public values",
        &[&context.0, &public],
    ))
    .collect()
}
fn prove_many(domain: &[u8], context: Id, transfers: &[Transfer]) -> Result<Vec<u8>> {
    let air = TransferAir::new(transfers)?;
    let mut trace = F::zero_vec(8 * air.height);
    let period = transfers.len().next_power_of_two();
    for (index, row) in trace.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        if let Some(transfer) = transfers.get(index % period) {
            transfer.fill(row)?;
        }
    }
    let proof = prove(
        &config(&mut private_rng()?, domain),
        &air,
        RowMajorMatrix::new(trace, 8),
        &transfer_values(context, transfers),
    )
    .map_err(|e| anyhow!("transfer STARK proving failed: {e:?}"))?;
    encode(&proof)
}
fn verify_many(domain: &[u8], context: Id, transfers: &[Transfer], proof: &[u8]) -> Result<()> {
    let air = TransferAir::new(transfers)?;
    check(proof, air.height.ilog2() as usize, |p| {
        verify(
            &config(&mut StdRng::seed_from_u64(0), domain),
            &air,
            p,
            &transfer_values(context, transfers),
        )
        .map_err(|e| anyhow!("transfer STARK rejected: {e:?}"))
    })
}
pub fn prove_transfer(context: Id, t: Transfer) -> Result<Vec<u8>> {
    prove_many(TRANSFER_DOMAIN, context, &[t])
}
pub fn verify_transfer(context: Id, t: Transfer, proof: &[u8]) -> Result<()> {
    verify_many(TRANSFER_DOMAIN, context, &[t], proof)
}
pub fn prove_batch(context: Id, transfers: &[Transfer]) -> Result<Vec<u8>> {
    prove_many(BATCH_DOMAIN, context, transfers)
}
pub fn verify_batch(context: Id, transfers: &[Transfer], proof: &[u8]) -> Result<()> {
    verify_many(BATCH_DOMAIN, context, transfers, proof)
}
