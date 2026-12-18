//! Initial commitments only. No accumulator or proof format. CI embeds the
//! public, deterministic output of the Phase 0 trace observation.
use anyhow::{Result, ensure};
use p3_dft::{Radix2Dit, TwoAdicSubgroupDft};
use p3_field::{PrimeCharacteristicRing, PrimeField64, TwoAdicField};
use p3_goldilocks::{Goldilocks as F, default_goldilocks_poseidon2_12};
use p3_matrix::dense::RowMajorMatrix;
use p3_symmetric::Permutation;
use serde_json::json;
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

const CELLS: usize = 58 * 128 * 26;
const FIXTURE: &[u8; CELLS * 8] = include_bytes!("slice.bin");
const MODULUS: u64 = 0xffff_ffff_0000_0001;
const D: usize = 54;
const KAPPA: usize = 16;
const M: usize = 1 << 24;
const SEED: &[u8] = b"Shera public Neo floor fixture 1";

fn witness() -> Result<Vec<u64>> {
    let words: Vec<_> = FIXTURE
        .as_chunks::<8>()
        .0
        .iter()
        .map(|x| u64::from_le_bytes(*x))
        .collect();
    // Def. 11 requires that a cell fit in d base-two digits. Never truncate.
    ensure!(words.len() <= M && words.iter().all(|&v| v < (1u64 << D)));
    Ok(words)
}

// Arc §3.2 and Construction 7.2. Witness entries are coefficients.
// Include zero-extension and, on the first trial, planning in the time.
fn encode(dft: &Radix2Dit<F>, v: &[u64], rate_den: usize) -> Vec<F> {
    let n = v.len().next_power_of_two() * rate_den;
    let mut coeffs = Vec::with_capacity(n);
    coeffs.extend(v.iter().copied().map(F::from_u64));
    coeffs.resize(n, F::ZERO);
    dft.dft(coeffs)
}

// Keep only the frontier. No opening paths or salts.
// These hash layouts are benchmark choices, not a proposed protocol.
fn tree<H: Copy + Default>(values: &[F], leaf: impl Fn(F) -> H, node: impl Fn(H, H) -> H) -> H {
    grouped(values, 1, |v| leaf(v[0]), node)
}

fn grouped<H: Copy + Default>(
    values: &[F],
    width: usize,
    leaf: impl Fn(&[F]) -> H,
    node: impl Fn(H, H) -> H,
) -> H {
    let chunks = values.chunks_exact(width);
    assert!(chunks.remainder().is_empty() && chunks.len().is_power_of_two());
    let depth = chunks.len().ilog2() as usize;
    let mut pending = [H::default(); 32];
    for (i, x) in chunks.enumerate() {
        let mut h = leaf(x);
        let height = i.trailing_ones() as usize;
        for &left in &pending[..height] {
            h = node(left, h);
        }
        pending[height] = h;
    }
    pending[depth]
}

fn b3_leaf(v: F) -> [u8; 32] {
    *blake3::hash(&v.as_canonical_u64().to_le_bytes()).as_bytes()
}
fn b3_node(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let mut data = [0; 64];
    data[..32].copy_from_slice(&left);
    data[32..].copy_from_slice(&right);
    *blake3::hash(&data).as_bytes()
}
type Digest = [F; 4];
fn poseidon_leaf(p: &impl Permutation<[F; 12]>, v: F) -> Digest {
    let mut state = [F::ZERO; 12];
    state[0] = v;
    state[8] = F::ONE;
    p.permute_mut(&mut state);
    state[..4].try_into().unwrap()
}
fn poseidon_node(p: &impl Permutation<[F; 12]>, left: Digest, right: Digest) -> Digest {
    let mut state = [F::ZERO; 12];
    state[..4].copy_from_slice(&left);
    state[4..8].copy_from_slice(&right);
    state[8] = F::TWO;
    p.permute_mut(&mut state);
    state[..4].try_into().unwrap()
}
// A length byte distinguishes even an eight-symbol leaf from a 64-byte node.
fn b3_group(row: &[F]) -> [u8; 32] {
    let mut bytes = [0u8; 1 + 128 * 8];
    bytes[0] = row.len() as u8;
    let data = &mut bytes[..1 + row.len() * 8];
    for (dst, x) in data[1..].chunks_exact_mut(8).zip(row) {
        dst.copy_from_slice(&x.as_canonical_u64().to_le_bytes());
    }
    *blake3::hash(data).as_bytes()
}

// Fixed-length overwrite sponge. Retain four capacity lanes between blocks.
fn poseidon_group(p: &impl Permutation<[F; 12]>, row: &[F]) -> Digest {
    let mut state = [F::ZERO; 12];
    state[8] = F::from_u64(row.len() as u64 + 2);
    for block in row.chunks(8) {
        state[..block.len()].copy_from_slice(block);
        state[block.len()..8].fill(F::ZERO);
        p.permute_mut(&mut state);
    }
    state[..4].try_into().unwrap()
}

const CALLS: usize = 58;
const STRIDE: usize = CELLS / CALLS;

// WARP Construction 10.4, step 2(c): independent witnesses under one
// index, same evaluation point in each column. Include the transpose.
fn stacked(dft: &Radix2Dit<F>, w: &[u64], per_call: usize, rate_den: usize) -> Vec<F> {
    let n = per_call.next_power_of_two() * rate_den;
    let mut data = F::zero_vec(n * CALLS);
    for (col, call) in w.chunks_exact(STRIDE).enumerate() {
        for (row, &x) in call[..per_call].iter().enumerate() {
            data[row * CALLS + col] = F::from_u64(x);
        }
    }
    dft.dft_batch(RowMajorMatrix::new(data, CALLS)).values
}

// Only STRIDE represents an actual trace. Shorter prefixes are sizing
// probes and make no claim to implement a smaller relation or circuit.
fn packed(w: &[u64], rate_den: usize, per_call: usize, width: usize, reps: usize) -> Result<()> {
    ensure!((1..=STRIDE).contains(&per_call) && matches!(width, 8 | 64 | 128 | CALLS));
    let dft = Radix2Dit::<F>::default();
    let p = default_goldilocks_poseidon2_12();
    let mut prior = None;
    let cells = per_call * CALLS;
    for trial in 0..reps {
        let start = Instant::now();
        let evals = black_box(if width == CALLS {
            stacked(&dft, w, per_call, rate_den)
        } else {
            encode(&dft, &w[..cells], rate_den)
        });
        let rs = ns(start);
        let start = Instant::now();
        let b = black_box(grouped(&evals, width, b3_group, b3_node));
        let b3 = ns(start);
        let start = Instant::now();
        let h = black_box(grouped(
            &evals,
            width,
            |v| poseidon_group(&p, v),
            |l, r| poseidon_node(&p, l, r),
        ));
        let poseidon = ns(start);
        ensure!(prior.replace((b, h)).is_none_or(|old| old == (b, h)));
        // WARP 10.4 step 3(f) commits to a single word of the same
        // length as one column. Time only an ordinary scalar BLAKE3
        // tree on that many symbols. No folding or merge is performed.
        let column_root = if width == CALLS {
            let column: Vec<_> = evals.iter().step_by(CALLS).copied().collect();
            let start = Instant::now();
            black_box(tree(&column, b3_leaf, b3_node));
            Some(ns(start))
        } else {
            None
        };
        println!(
            "{}",
            json!({
                "kind":if width == CALLS { "stacked" } else { "adjacent" },
                "width":width,"rate_den":rate_den,"trial":trial,"cells":cells,
                "column_root_ns":column_root,
                "symbols":evals.len(),"rs_ns":rs,"blake3_ns":b3,"poseidon2_ns":poseidon,
                "rs_blake3_ns":rs+b3,"rs_poseidon2_ns":rs+poseidon,
                "blake3":hex::encode(b),"poseidon2":h.map(|x|x.as_canonical_u64()),"hwm_kib":peak_kib()
            })
        );
    }
    Ok(())
}

fn peak_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find(|s| s.starts_with("VmHWM:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}
fn ns(start: Instant) -> u64 {
    start.elapsed().as_nanos() as u64
}

fn arc(w: &[u64], rate_den: usize, reps: usize) -> Result<()> {
    let dft = Radix2Dit::<F>::default();
    let p = default_goldilocks_poseidon2_12();
    let mut prior = None;
    for trial in 0..reps {
        let start = Instant::now();
        let evals = black_box(encode(&dft, black_box(w), rate_den));
        let rs = ns(start);
        let start = Instant::now();
        let b = black_box(tree(&evals, b3_leaf, b3_node));
        let b3 = ns(start);
        let start = Instant::now();
        let h = black_box(tree(
            &evals,
            |x| poseidon_leaf(&p, x),
            |l, r| poseidon_node(&p, l, r),
        ));
        let poseidon = ns(start);
        ensure!(prior.replace((b, h)).is_none_or(|old| old == (b, h)));
        println!(
            "{}",
            json!({"kind":"arc","rate_den":rate_den,"trial":trial,"cells":w.len(),
            "symbols":evals.len(),"rs_ns":rs,"blake3_ns":b3,"poseidon2_ns":poseidon,
            "rs_blake3_ns":rs+b3,"rs_poseidon2_ns":rs+poseidon,
            "blake3":hex::encode(b),"poseidon2":h.map(|x|x.as_canonical_u64()),"hwm_kib":peak_kib()})
        );
    }
    Ok(())
}

// Neo (2025/294) Definitions 9 and 11, §6.2. One ring element per
// witness cell, remaining columns up to 2^24 multiply zero. Stream only
// the columns that contribute. Public test data only, variable time.
type Column = [[F; D]; KAPPA];
type Wide = [[F; 2 * D]; KAPPA];

fn sample(index: usize, out: &mut Column) {
    // Reproducible benchmark fixture for random public parameters. This
    // expansion convention is not part of the paper or a trusted setup.
    let mut reader = blake3::Hasher::new()
        .update(SEED)
        .update(&(index as u64).to_le_bytes())
        .finalize_xof();
    let mut bytes = [0u8; KAPPA * D * 8];
    reader.fill(&mut bytes);
    for (dst, word) in out.iter_mut().flatten().zip(bytes.as_chunks::<8>().0) {
        let mut x = u64::from_le_bytes(*word);
        while x >= MODULUS {
            let mut next = [0u8; 8];
            reader.fill(&mut next);
            x = u64::from_le_bytes(next);
        }
        *dst = F::from_u64(x);
    }
}
fn add_product(acc: &mut Wide, col: &Column, mut digit: u64) {
    // Binary decomposition turns multiplication into sums of shifts.
    // Reduce modulo Phi_81 once, after all columns have been added.
    while digit != 0 {
        let shift = digit.trailing_zeros() as usize;
        digit &= digit - 1;
        for (dst, src) in acc.iter_mut().zip(col) {
            for (x, &y) in dst[shift..shift + D].iter_mut().zip(src) {
                *x += y;
            }
        }
    }
}
fn reduce(mut acc: Wide) -> Column {
    for row in &mut acc {
        for i in (D..2 * D).rev() {
            let top = row[i];
            row[i - D] -= top;
            row[i - D / 2] -= top;
        }
    }
    acc.map(|row| row[..D].try_into().unwrap())
}
fn ajtai(w: &[u64]) -> (Column, Duration, usize) {
    let mut setup = Duration::ZERO;
    let mut col = [[F::ZERO; D]; KAPPA];
    let mut acc = [[F::ZERO; 2 * D]; KAPPA];
    let mut used = 0;
    for (i, &v) in w.iter().enumerate() {
        if v == 0 {
            continue;
        }
        let start = Instant::now();
        sample(i, &mut col);
        setup += start.elapsed();
        add_product(&mut acc, &col, v);
        used += 1;
    }
    (reduce(acc), setup, used)
}
fn neo(w: &[u64], reps: usize) -> Result<()> {
    let mut prior = None;
    for trial in 0..reps {
        let start = Instant::now();
        let (out, setup, used) = black_box(ajtai(black_box(w)));
        let total = ns(start);
        let expansion = setup.as_nanos() as u64;
        ensure!(prior.replace(out).is_none_or(|old| old == out));
        let mut digest = blake3::Hasher::new();
        for v in out.iter().flatten() {
            digest.update(&v.as_canonical_u64().to_le_bytes());
        }
        println!(
            "{}",
            json!({"kind":"neo","trial":trial,"cells":w.len(),"nonzero":used,
            "expanded_bytes":used*KAPPA*D*8,"commit_bytes":KAPPA*D*8,
            "expansion_ns":expansion,"online_ns":total-expansion,"streamed_ns":total,
            "digest_of_commitment":digest.finalize().to_hex().as_str(),"hwm_kib":peak_kib()})
        );
    }
    Ok(())
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mode = args.next().unwrap_or_default();
    let reps = args.next().unwrap_or_else(|| "1".into()).parse::<usize>()?;
    ensure!((1..=9).contains(&reps));
    let w = witness()?;
    if mode == "packed" {
        let [r, per_call, width] =
            [(); 3].map(|_| args.next().and_then(|x| x.parse::<usize>().ok()));
        let (Some(r @ (2 | 16)), Some(per_call), Some(width)) = (r, per_call, width) else {
            anyhow::bail!("packed REPS RATE_DEN CELLS_PER_CALL WIDTH")
        };
        ensure!(args.next().is_none());
        return packed(&w, r, per_call, width, reps);
    }
    ensure!(args.next().is_none());
    match mode.as_str() {
        "arc2" => arc(&w, 2, reps),
        "arc16" => arc(&w, 16, reps),
        "neo" => neo(&w, reps),
        _ => anyhow::bail!("choose packed, arc2, arc16, or neo followed by a repetition count"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rs_equals_horner_and_root_equals_naive_tree() {
        fn naive<H: Copy>(v: &[F], leaf: &impl Fn(F) -> H, node: &impl Fn(H, H) -> H) -> H {
            if v.len() == 1 {
                return leaf(v[0]);
            }
            let (l, r) = v.split_at(v.len() / 2);
            node(naive(l, leaf, node), naive(r, leaf, node))
        }
        let values = [1, 23, 51, 0, 568, 111, 9];
        let dft = Radix2Dit::<F>::default();
        let p = default_goldilocks_poseidon2_12();
        for r in [2, 16] {
            let mut evals = encode(&dft, &values, r);
            let g = F::two_adic_generator(evals.len().ilog2() as usize);
            let mut x = F::ONE;
            for &y in &evals {
                let expected = values
                    .iter()
                    .rev()
                    .fold(F::ZERO, |a, &b| a * x + F::from_u64(b));
                assert_eq!(y, expected);
                x *= g;
            }
            let root = tree(&evals, b3_leaf, b3_node);
            assert_eq!(root, naive(&evals, &b3_leaf, &b3_node));
            let leaf = |x| poseidon_leaf(&p, x);
            let node = |l, r| poseidon_node(&p, l, r);
            let other = tree(&evals, leaf, node);
            assert_eq!(other, naive(&evals, &leaf, &node));
            evals[4] += F::ONE;
            assert_ne!(root, tree(&evals, b3_leaf, b3_node));
            assert_ne!(other, tree(&evals, leaf, node));
        }
    }

    #[test]
    fn stacked_matches_independent_encodings() {
        let w = witness().unwrap();
        let dft = Radix2Dit::<F>::default();
        for r in [2, 16] {
            let rows = stacked(&dft, &w, 111, r);
            for (i, call) in w.chunks_exact(STRIDE).enumerate() {
                let word = encode(&dft, &call[..111], r);
                assert!(rows[i..].iter().step_by(CALLS).copied().eq(word));
            }
        }
    }

    #[test]
    fn grouped_roots_match_explicit_levels_and_bind_boundary_symbols() {
        let p = default_goldilocks_poseidon2_12();
        for width in [8, CALLS, 64, 128] {
            let mut v: Vec<_> = (0..4 * width).map(|x| F::from_u64(x as u64)).collect();
            let leaf = |row: &[F]| poseidon_group(&p, row);
            let node = |a, b| poseidon_node(&p, a, b);
            let b: Vec<_> = v.chunks_exact(width).map(b3_group).collect();
            let h: Vec<_> = v.chunks_exact(width).map(leaf).collect();
            let root = b3_node(b3_node(b[0], b[1]), b3_node(b[2], b[3]));
            let other = node(node(h[0], h[1]), node(h[2], h[3]));
            assert_eq!(grouped(&v, width, b3_group, b3_node), root);
            assert_eq!(grouped(&v, width, leaf, node), other);
            for i in [0, width - 1, width, v.len() - 1] {
                v[i] += F::ONE;
                assert_ne!(grouped(&v, width, b3_group, b3_node), root);
                assert_ne!(grouped(&v, width, leaf, node), other);
                v[i] -= F::ONE;
            }
        }
    }

    // Independent reference uses successive multiplications by X in the
    // quotient rather than the shifted convolution of the timed path.
    fn direct(v: &[u64]) -> Column {
        let mut out = [[F::ZERO; D]; KAPPA];
        for (i, &value) in v.iter().enumerate() {
            let mut col = [[F::ZERO; D]; KAPPA];
            sample(i, &mut col);
            for (dst, mut row) in out.iter_mut().zip(col) {
                for bit in 0..D {
                    if value >> bit & 1 == 1 {
                        for (a, b) in dst.iter_mut().zip(row) {
                            *a += b;
                        }
                    }
                    let high = row[D - 1];
                    row.rotate_right(1);
                    row[0] = -high;
                    row[D / 2] -= high;
                }
            }
        }
        out
    }

    #[test]
    fn neo_matches_direct_for_sparse_and_high_bits() {
        let mut v = [0, 1, 1 << 53, (1 << 54) - 1, 1 << 27, 101, 0, 0x10000];
        let (commit, _, used) = ajtai(&v);
        assert_eq!(used, 6);
        assert_eq!(commit, direct(&v));
        v[7] += 1;
        assert_ne!(commit, ajtai(&v).0);
    }
    #[test]
    fn trace_is_the_phase_zero_fixture() {
        let v = witness().unwrap();
        assert_eq!(v.len(), 193024);
        assert_eq!(v.iter().filter(|&&x| x != 0).count(), 71214);
        assert_eq!(v.iter().max(), Some(&142293295620));
    }
}
