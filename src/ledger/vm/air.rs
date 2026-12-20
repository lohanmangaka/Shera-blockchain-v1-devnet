//! One public, non-hiding Plonky3 AIR. Only the verifier's periodic tape
//! selects operands, destinations and openings. No row chooses its own opcode.
use std::borrow::Cow;

use anyhow::{Result, anyhow, ensure};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_blake3::Blake3;
use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2Dit;
use p3_field::{PrimeCharacteristicRing, PrimeField64, extension::CubicTrinomialExtensionField};
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_goldilocks::Goldilocks as F;
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::{Proof, StarkConfig, prove, verify};

use crate::types::Id;

pub(super) const SLOTS: usize = 4;
pub(super) const TEMP: usize = SLOTS;
const LANES: usize = SLOTS + 1;
pub(super) const WIDTH: usize = LANES + 16;
pub(super) const MAX_ROWS: usize = 16384;
const STRIDE: usize = LANES + 2; // literal, current 32-bit output, registers
const WRITE: usize = 6 * STRIDE;
const SHOW: usize = WRITE + LANES;
const FIXED: usize = SHOW + 2;
const WIDE: usize = FIXED + 2;
const COLS: usize = WIDE + 33;

#[derive(Copy, Clone, Debug)]
pub(super) enum Wire {
    Lit(u32),
    Lane(usize),
    Out,
}
pub(super) const ONE: Wire = Wire::Lit(1);
pub(super) const ZERO: Wire = Wire::Lit(0);

#[derive(Default)]
pub(super) struct Products {
    pub terms: [[u16; 4]; 8],
    pub constant: i64,
}

/// A publicly bound pair with an asserted equality or strict ordering.
/// A strict comparison must still prove a 32-bit unsigned difference.
#[derive(Clone, Copy)]
pub(super) struct Comparison {
    pub lo: u32,
    pub hi: u32,
    pub strict: bool,
}

pub(super) struct Row {
    /// a*b + c = d*e + f, with optional public wide products on the left.
    pub operands: [Wire; 6],
    pub products: Option<Box<Products>>,
    pub write: Option<usize>,
    pub expose: Option<u32>,
    pub side: Option<Comparison>,
    /// Only the prover fills this. Never consumed by the verifier or config.
    pub witness: u32,
}

impl Row {
    pub fn new(operands: [Wire; 6], witness: u32) -> Self {
        Self {
            operands,
            products: None,
            write: None,
            expose: None,
            side: None,
            witness,
        }
    }
}

pub(super) struct Machine {
    tape: Vec<Vec<F>>,
    columns: [usize; COLS],
    domain: Vec<u8>,
    pub height: usize,
}

impl Machine {
    pub fn new(rows: &[Row], context: Id) -> Result<Self> {
        ensure!(rows.len() <= MAX_ROWS, "proof trace too long");
        let height = rows.len().next_power_of_two().max(8);
        let mut tape = vec![vec![F::ZERO; height]; COLS];
        for (i, row) in rows.iter().enumerate() {
            // With a bound output there is no need to prove its width twice.
            // Substitute the u32 in both the equation and the register update.
            // This frees all 16 range digits for an independent comparison.
            let fixed = row
                .side
                .map(|_| row.expose.expect("only pack an exposed word"));
            for (j, src) in row.operands.iter().enumerate() {
                let at = STRIDE * j;
                match src {
                    Wire::Lit(x) => tape[at][i] = F::from_u32(*x),
                    Wire::Out => {
                        if let Some(value) = fixed {
                            tape[at][i] = F::from_u32(value);
                        } else {
                            tape[at + 1][i] = F::ONE;
                        }
                    }
                    Wire::Lane(r) => tape[at + 2 + r][i] = F::ONE,
                }
            }
            if let Some(r) = row.write {
                tape[WRITE + r][i] = F::ONE;
            }
            if let (Some(value), Some(cmp)) = (fixed, row.side) {
                tape[FIXED][i] = F::ONE;
                tape[FIXED + 1][i] = F::from_u32(value);
                tape[SHOW][i] = F::from_bool(cmp.strict);
                tape[SHOW + 1][i] =
                    F::from_u32(cmp.hi) - F::from_u32(cmp.lo) - F::from_bool(cmp.strict);
            } else if let Some(x) = row.expose {
                tape[SHOW][i] = F::ONE;
                tape[SHOW + 1][i] = F::from_u32(x);
            }
            if let Some(products) = &row.products {
                tape[WIDE][i] = F::from_i64(products.constant);
                for (j, &v) in products.terms.iter().flatten().enumerate() {
                    tape[WIDE + 1 + j][i] = F::from_u16(v);
                }
            }
        }
        let mut h = blake3::Hasher::new_derive_key(
            "Shera public integer VM v2 / Goldilocks cubic / BLAKE3 / FRI log4 final2 arity3 queries43 grind0",
        );
        h.update(&context.0);
        for n in [WIDTH, COLS, rows.len(), height] {
            h.update(&(n as u64).to_le_bytes());
        }
        // One canonical zero column covers every unused public selector.
        // Logical column order, witness width, and AIR are program independent.
        let mut columns = [0; COLS];
        let mut packed = vec![vec![F::ZERO; height]];
        for (slot, col) in columns.iter_mut().zip(tape) {
            let used = col.iter().any(|&x| x != F::ZERO);
            h.update(&[u8::from(used)]);
            if used {
                for x in &col {
                    h.update(&x.as_canonical_u64().to_le_bytes());
                }
                *slot = packed.len();
                packed.push(col);
            }
        }
        Ok(Self {
            tape: packed,
            columns,
            height,
            domain: h.finalize().as_bytes().to_vec(),
        })
    }

    fn trace(&self, rows: &[Row]) -> RowMajorMatrix<F> {
        let mut data = vec![F::ZERO; self.height * WIDTH];
        let mut lanes = [F::ZERO; LANES];
        for (i, dst) in data.as_chunks_mut::<WIDTH>().0.iter_mut().enumerate() {
            dst[..LANES].copy_from_slice(&lanes);
            if let Some(row) = rows.get(i) {
                let digits = row.side.map_or(row.witness, |c| {
                    c.hi.saturating_sub(c.lo)
                        .saturating_sub(u32::from(c.strict))
                });
                for (j, d) in dst[LANES..].iter_mut().enumerate() {
                    *d = F::from_u32((digits >> (2 * j)) & 3);
                }
                if let Some(r) = row.write {
                    lanes[r] = F::from_u32(row.witness);
                }
            }
        }
        RowMajorMatrix::new(data, WIDTH)
    }

    #[cfg(test)]
    pub(super) fn valid_rows(rows: &[Row]) -> bool {
        let machine = Self::new(rows, Id::default()).unwrap();
        p3_air::check_all_constraints(&machine, &machine.trace(rows), &[], Some(1)).is_ok()
    }

    /// Repeat only the first PCS commitment on the real padded matrix.
    /// Trace building and allocator teardown are outside this timer.
    pub fn commitment_ns(&self, rows: &[Row]) -> Result<u64> {
        use p3_commit::Pcs as Commitment;
        use p3_uni_stark::StarkGenericConfig;
        let cfg = config(&self.domain);
        let pcs = cfg.pcs();
        let domain =
            <Pcs as Commitment<Ext, Challenger>>::natural_domain_for_degree(pcs, self.height);
        let trace = self.trace(rows);
        let start = std::time::Instant::now();
        let result = <Pcs as Commitment<Ext, Challenger>>::commit(pcs, [(domain, trace)])
            .map_err(|e| anyhow!("trace commitment: {e:?}"))?;
        std::hint::black_box(&result);
        Ok(start.elapsed().as_nanos() as u64)
    }

    pub fn prove(&self, rows: &[Row]) -> Result<Vec<u8>> {
        let proof = prove(&config(&self.domain), self, self.trace(rows), &[])
            .map_err(|e| anyhow!("VM prover: {e:?}"))?;
        Ok(postcard::to_allocvec(&proof)?)
    }

    pub fn verify(&self, bytes: &[u8]) -> Result<()> {
        ensure!(
            !bytes.is_empty() && bytes.len() <= 512 * 1024,
            "invalid STARK length"
        );
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let (p, tail) = postcard::take_from_bytes::<Proof<Config>>(bytes)?;
            ensure!(
                tail.is_empty()
                    && p.degree_bits == self.height.ilog2() as usize
                    && postcard::to_allocvec(&p)? == bytes,
                "invalid STARK shape or encoding"
            );
            verify(&config(&self.domain), self, &p, &[]).map_err(|e| anyhow!("VM verifier: {e:?}"))
        }))
        .map_err(|_| anyhow!("malformed VM proof"))?
    }
}

impl BaseAir<F> for Machine {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_periodic_columns(&self) -> usize {
        self.tape.len()
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.tape)
    }
}

impl<B: AirBuilder<F = F>> Air<B> for Machine
where
    B::Expr: p3_field::Algebra<F>,
{
    fn eval(&self, b: &mut B) {
        type E<B> = <B as AirBuilder>::Expr;
        let main = b.main();
        let cur = main.current_slice();
        let next = main.next_slice();
        let values = b.periodic_values();
        let p: [E<B>; COLS] = self.columns.map(|i| values[i].into());
        let mut out = E::<B>::ZERO;
        for &digit in cur[LANES..].iter().rev() {
            let x: E<B> = digit.into();
            let v = x.clone() * (x.clone() - E::<B>::ONE);
            let w = (x.clone() - E::<B>::TWO) * (x.clone() - E::<B>::from_u8(3));
            b.assert_zero(v * w);
            out = out * E::<B>::from_u8(4) + x;
        }
        let write_value = p[FIXED + 1].clone() + (E::<B>::ONE - p[FIXED].clone()) * out.clone();
        for r in 0..LANES {
            let old: E<B> = cur[r].into();
            b.when_first_row().assert_zero(old.clone());
            b.when_transition().assert_eq(
                next[r],
                old.clone() + p[WRITE + r].clone() * (write_value.clone() - old),
            );
        }
        b.assert_eq(p[SHOW].clone() * out.clone(), p[SHOW + 1].clone());
        let src = |j: usize| {
            let at = STRIDE * j;
            let mut v = p[at].clone() + p[at + 1].clone() * out.clone();
            for r in 0..LANES {
                let lane: E<B> = cur[r].into();
                v += p[at + r + 2].clone() * lane;
            }
            v
        };
        let mut diff = src(0) * src(1) + src(2) - src(3) * src(4) - src(5) + p[WIDE].clone();
        for term in p[WIDE + 1..].as_chunks::<4>().0 {
            diff += term[0].clone() * term[1].clone() - term[2].clone() * term[3].clone();
        }
        b.assert_zero(diff);
    }
}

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
        num_queries: 43,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 0,
        mmcs: ExtensionMmcs::new(m.clone()),
    };
    Config::new(
        Pcs::new(Radix2Dit::default(), m, fri),
        Challenger::from_hasher(domain.to_vec(), Blake3),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use Wire::*;
    #[test]
    fn register_dependency_and_forged_traces() -> Result<()> {
        let mut x = Row::new([Lit(6), Lit(7), ZERO, Out, ONE, ZERO], 42);
        x.write = Some(0);
        let mut y = Row::new([Lane(0), ONE, Lit(8), Out, ONE, ZERO], 50);
        y.expose = Some(50);
        let rows = [x, y];
        let air = Machine::new(&rows, Id::default())?;
        let p = air.prove(&rows)?;
        air.verify(&p)?;
        assert!(Machine::new(&rows, Id([1; 32]))?.verify(&p).is_err());
        for i in [LANES, WIDTH, WIDTH + LANES, 2 * WIDTH + 3] {
            let mut trace = air.trace(&rows);
            trace.values[i] += F::ONE;
            let report = p3_air::check_all_constraints(&air, &trace, &[], Some(1));
            assert!(!report.is_ok());
        }
        Ok(())
    }
}
