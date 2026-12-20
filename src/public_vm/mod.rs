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
mod ledger;
mod machine;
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
    cpu: Vec<Row>,
    add: Vec<Row>,
    wide: Vec<Row>,
    hash: Vec<Row>,
    memory: Vec<Row>,
    freq: Vec<Row>,
}
#[derive(Clone, Copy)]
enum Kind {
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
    fixed: Vec<Row>,
}
impl Table {
    fn plain(kind: Kind, width: usize) -> Self {
        Self {
            kind,
            width,
            pre: None,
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
            fixed,
        }
    }
}
impl BaseAir<F> for Table {
    fn width(&self) -> usize {
        self.width
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        self.pre.clone()
    }
    fn preprocessed_width(&self) -> usize {
        self.pre.as_ref().map_or(0, |m| m.width)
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
        let n = main.next_slice();
        match self.kind {
            Kind::Cpu => cpu(b, r, n),
            Kind::Add => eval_add(b, r),
            Kind::Wide => eval_wide(b, r),
            Kind::Hash => eval_hash(b, r),
            Kind::Memory => ledger::memory(b, r, n),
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
