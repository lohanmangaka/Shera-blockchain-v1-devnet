//! Unreviewed math. Public data-parallel sumcheck on one regular gate.
//! Nothing in this example authorizes state transitions. No witness commitment.
//! Thaler (CRYPTO 2013) motivates using the regularity of a layered circuit.
use anyhow::{Result, ensure};
use p3_field::{
    BasedVectorSpace, PrimeCharacteristicRing, PrimeField64,
    extension::CubicTrinomialExtensionField,
};
use p3_goldilocks::Goldilocks as F;
use std::{hint::black_box, time::Instant};
type E = CubicTrinomialExtensionField<F>;
const P: u64 = 0xffff_ffff_0000_0001;
const DEPTH: usize = 24;
const DOMAIN: &str = "Shera unreviewed public layer cost v1: Goldilocks X^3-X-1, BLAKE3 XOF, x*x+x, 17 lanes, zero pad, low bit first, 3 coefficients";
fn statement(input: &[F], output: &[F], cross: bool) -> blake3::Hasher {
    let mut tr = blake3::Hasher::new_derive_key(DOMAIN);
    tr.update(if cross {
        b"coupled: x[i]^2+x[i xor 2^(layer mod log2(width))]"
    } else {
        b"independent"
    });
    for n in [
        DEPTH,
        input.len(),
        input.len().next_power_of_two(),
        output.len(),
    ] {
        tr.update(&(n as u64).to_le_bytes());
    }
    for v in input.iter().chain(output) {
        tr.update(&v.as_canonical_u64().to_le_bytes());
    }
    tr
}
fn challenges(tr: &mut blake3::Hasher, n: usize) -> Vec<E> {
    tr.update(&[0x43, n as u8]);
    let mut xof = tr.finalize_xof();
    let mut buf = [0; 64];
    let mut pos = 64;
    let mut sample = || loop {
        if pos == 64 {
            xof.fill(&mut buf);
            pos = 0;
        }
        let x = u64::from_le_bytes(buf[pos..pos + 8].try_into().unwrap());
        pos += 8;
        if x < P {
            break F::from_u64(x);
        }
    };
    (0..n)
        .map(|_| E::new([sample(), sample(), sample()]))
        .collect()
}
// Fixed-length canonical encodings. No variable size or untrusted allocation.
fn pack(x: E) -> [u8; 24] {
    let mut bytes = [0; 24];
    for (dst, f) in bytes
        .chunks_exact_mut(8)
        .zip(<E as BasedVectorSpace<F>>::as_basis_coefficients_slice(&x))
    {
        dst.copy_from_slice(&f.as_canonical_u64().to_le_bytes());
    }
    bytes
}
fn unpack(b: &[u8]) -> Result<E> {
    let mut a = [F::ZERO; 3];
    for (dst, bytes) in a.iter_mut().zip(b.chunks_exact(8)) {
        let x = u64::from_le_bytes(bytes.try_into()?);
        ensure!(x < P);
        *dst = F::from_u64(x);
    }
    Ok(E::new(a))
}
fn fold(v: &mut Vec<E>, t: E) {
    for j in 0..v.len() / 2 {
        let a = v[2 * j];
        v[j] = a + t * (v[2 * j + 1] - a);
    }
    v.truncate(v.len() / 2);
}
fn mle(input: &[F], r: &[E]) -> E {
    let mut a: Vec<_> = input.iter().copied().map(E::from).collect();
    a.resize(1 << r.len(), E::ZERO);
    for &t in r {
        fold(&mut a, t);
    }
    a[0]
}
// Evaluate the same multilinear extension as a row/column dot product.
// Inner products multiply extension weights by base-field scalars. Only
// the two short weight tables and the outer product need E-by-E work.
fn equality_table(point: &[E]) -> Vec<E> {
    let mut values = Vec::with_capacity(1 << point.len());
    values.push(E::ONE);
    for &t in point {
        for i in 0..values.len() {
            let v = values[i] * t;
            values[i] -= v;
            values.push(v);
        }
    }
    values
}
fn tensor_mle(input: &[F], r: &[E]) -> E {
    let (a, b) = r.split_at(r.len().div_ceil(2));
    let inner = equality_table(a);
    let outer = equality_table(b);
    let mut result = E::ZERO;
    for (row, weight) in input.chunks(inner.len()).zip(outer) {
        let mut sum = E::ZERO;
        for (&k, &v) in inner.iter().zip(row) {
            sum += k * v;
        }
        result += sum * weight;
    }
    result
}
// Table of eq(r[j+1..], z) over all remaining Boolean indices z.
fn suffixes(r: &[E]) -> Vec<Vec<E>> {
    let mut all = vec![vec![E::ONE]];
    for &t in r[1..].iter().rev() {
        let mut v = Vec::with_capacity(2 * all.last().unwrap().len());
        for &x in all.last().unwrap() {
            let b = x * t;
            v.extend([x - b, b]);
        }
        all.push(v);
    }
    all.reverse();
    all
}
fn evaluate(input: &[F], cross: bool) -> Vec<Vec<F>> {
    let mut v = input.to_vec();
    v.resize(input.len().next_power_of_two(), F::ZERO);
    let mut trace = vec![v];
    for i in 0..DEPTH {
        let offset = if cross {
            1 << (i % trace[0].len().ilog2() as usize)
        } else {
            0
        };
        let next = trace[i]
            .iter()
            .enumerate()
            .map(|(j, &x)| x * x + trace[i][j ^ offset])
            .collect();
        trace.push(next);
    }
    trace
}
fn prove(trace: &[Vec<F>], n: usize, cross: bool) -> Vec<u8> {
    let m = trace[0].len().ilog2() as usize;
    let mut tr = statement(&trace[0][..n], &trace[DEPTH][..n], cross);
    let mut r = challenges(&mut tr, m);
    let mut proof = Vec::with_capacity(DEPTH * (3 * m + 1 + usize::from(cross)) * 24);
    for (layer, row) in trace[..DEPTH].iter().enumerate().rev() {
        let offset = if cross { 1 << (layer % m) } else { 0 };
        let mut u: Vec<E> = Vec::with_capacity(if cross { row.len() / 2 } else { 0 });
        let mut v: Vec<E> = Vec::with_capacity(row.len() / 2);
        let weights = suffixes(&r);
        for j in 0..m {
            let mut p = [E::ZERO; 3];
            // Coefficients of a(t)^2 + b(t). Round zero still has base inputs.
            macro_rules! add {
                ($w:expr,$a:expr,$b:expr,$c:expr,$e:expr) => {
                    let a = $a;
                    let d = $b - a;
                    p[0] += $w * (a * a + $c);
                    p[1] += $w * ((a + a) * d + ($e - $c));
                    p[2] += $w * (d * d);
                };
            }
            for (i, &w) in weights[j].iter().enumerate() {
                if j == 0 {
                    add!(
                        w,
                        row[2 * i],
                        row[2 * i + 1],
                        row[(2 * i) ^ offset],
                        row[(2 * i + 1) ^ offset]
                    );
                } else {
                    let other = if cross { &u } else { &v };
                    add!(w, v[2 * i], v[2 * i + 1], other[2 * i], other[2 * i + 1]);
                }
            }
            for c in p {
                let bytes = pack(c);
                tr.update(&bytes);
                proof.extend(bytes);
            }
            let t = challenges(&mut tr, 1)[0];
            r[j] = t;
            if j == 0 {
                if cross {
                    for i in (0..row.len()).step_by(2) {
                        let a = row[i ^ offset];
                        u.push(E::from(a) + t * (row[(i + 1) ^ offset] - a));
                    }
                }
                v.extend(
                    row.chunks_exact(2)
                        .map(|x| E::from(x[0]) + t * (x[1] - x[0])),
                );
            } else {
                fold(&mut v, t);
                if cross {
                    fold(&mut u, t);
                }
            }
        }
        let bytes = pack(v[0]);
        tr.update(&bytes);
        proof.extend(bytes);
        if cross {
            let bytes = pack(u[0]);
            tr.update(&bytes);
            proof.extend(bytes);
            // The two child points differ in one coordinate, so interpolation
            // along the line is affine and the two values determine it.
            let gamma = challenges(&mut tr, 1)[0];
            let bit = &mut r[layer % m];
            *bit += gamma * (E::ONE - *bit - *bit);
        }
    }
    proof
}
fn verify(input: &[F], output: &[F], proof: &[u8], cross: bool) -> Result<()> {
    verify_with(input, output, proof, cross, mle)
}
fn verify_with(
    input: &[F],
    output: &[F],
    proof: &[u8],
    cross: bool,
    eval: impl Fn(&[F], &[E]) -> E,
) -> Result<()> {
    ensure!((2..=16384).contains(&input.len()) && output.len() == input.len());
    ensure!(!cross || input.len().is_power_of_two());
    let m = input.len().next_power_of_two().ilog2() as usize;
    ensure!(proof.len() == DEPTH * (3 * m + 1 + usize::from(cross)) * 24);
    let mut chunks = proof.chunks_exact(24);
    let mut tr = statement(input, output, cross);
    let mut r = challenges(&mut tr, m);
    let mut claim = eval(output, &r);
    for layer in (0..DEPTH).rev() {
        for coord in &mut r {
            let mut p = [E::ZERO; 3];
            for dst in &mut p {
                let b = chunks.next().unwrap();
                tr.update(b);
                *dst = unpack(b)?;
            }
            // h(t) is already summed over the unopened suffix. Restore the
            // weight of this coordinate and check the previous claim.
            ensure!(claim == p[0] + *coord * (p[1] + p[2]));
            *coord = challenges(&mut tr, 1)[0];
            claim = p[0] + *coord * (p[1] + *coord * p[2]);
        }
        let bytes = chunks.next().unwrap();
        tr.update(bytes);
        let x = unpack(bytes)?;
        if cross {
            let bytes = chunks.next().unwrap();
            tr.update(bytes);
            let y = unpack(bytes)?;
            ensure!(claim == x * x + y);
            let gamma = challenges(&mut tr, 1)[0];
            let bit = &mut r[layer % m];
            *bit += gamma * (E::ONE - *bit - *bit);
            claim = x + gamma * (y - x);
        } else {
            ensure!(claim == x * x + x);
            claim = x;
        }
    }
    ensure!(claim == eval(input, &r));
    Ok(())
}
fn elapsed(start: Instant) -> u64 {
    start.elapsed().as_nanos() as u64
}
fn main() -> Result<()> {
    for trial in 0..9 {
        for calls in [1, 8, 15, 30, 58, 59, 117, 936] {
            let n = 17 * calls;
            let inputs: Vec<_> = (0..n).map(|j| F::from_usize(2 + j + trial * n)).collect();
            let start = Instant::now();
            let trace = black_box(evaluate(&inputs, false));
            let trace_ns = elapsed(start);
            let proof = black_box(prove(&trace, n, false));
            let total = elapsed(start);
            let start = Instant::now();
            verify(&inputs, &trace[DEPTH][..n], &proof, false)?;
            let verify_ns = elapsed(start);
            println!(
                "{}",
                serde_json::json!({"kind":format!("sum-{calls}"),"trial":trial,
            "trace_ns":trace_ns,"prove_ns":total,"verify_ns":verify_ns,"bytes":proof.len(),"io_bytes":n*16})
            );
        }
    }
    for cross in [false, true] {
        for k in [8usize, 16, 32, 64] {
            for trial in 0..9 {
                let mut work = vec![];
                let mut largest = 0;
                let mut bytes = 0;
                let mut io = 0;
                let mut direct = 0;
                for i in 0..k {
                    let lo = i * 936 / k;
                    let active = ((i + 1) * 936 / k - lo) * 17;
                    let mut inputs: Vec<_> = (0..active)
                        .map(|j| F::from_usize(2 + j + 17 * (lo + 936 * trial)))
                        .collect();
                    if cross {
                        inputs.resize(active.next_power_of_two(), F::ZERO);
                    }
                    let n = inputs.len();
                    let start = Instant::now();
                    let trace = black_box(evaluate(&inputs, cross));
                    direct += elapsed(start);
                    let proof = black_box(prove(&trace, n, cross));
                    largest = largest.max(elapsed(start));
                    bytes += proof.len();
                    io += n * 16;
                    work.push((inputs, trace[DEPTH][..n].to_vec(), proof));
                }
                let mut timings = [0u64; 2];
                for j in 0..2 {
                    let mode = (j + trial) % 2;
                    let start = Instant::now();
                    for (a, b, p) in &work {
                        if mode == 0 {
                            verify(a, b, p, cross)?;
                        } else {
                            verify_with(a, b, p, cross, tensor_mle)?;
                        }
                    }
                    timings[mode] = elapsed(start);
                }
                let [verify_ns, tensor_ns] = timings;
                println!(
                    "{}",
                    serde_json::json!({"kind":format!("bundle-{cross}-{k}"),
                    "trial":trial,"direct_ns":direct,"slowest_ns":largest,"verify_ns":verify_ns,
                    "tensor_ns":tensor_ns,"tensor_total_ns":largest+tensor_ns,"total_ns":largest+verify_ns,"bytes":bytes,"io_bytes":io})
                );
            }
        }
    }
    Ok(())
}
#[test]
fn compare_to_direct_and_reject_changes() {
    for n in [2, 3, 4, 13, 17, 64, 255, 1003] {
        let mut inputs: Vec<_> = (0..n).map(|j| F::from_usize(7 + j)).collect();
        let mut trace = evaluate(&inputs, false);
        let mut outputs: Vec<_> = inputs
            .iter()
            .map(|&x| (0..DEPTH).fold(x, |y, _| y * (y + F::ONE)))
            .collect();
        let proof = prove(&trace, n, false);
        assert!(verify(&inputs, &outputs, &proof, false).is_ok());
        trace[9][0] += F::ONE;
        assert!(verify(&inputs, &outputs, &prove(&trace, n, false), false).is_err());
        for idx in [0, 24, proof.len() / 2, proof.len() - 1] {
            let mut bad = proof.clone();
            bad[idx] ^= 1;
            assert!(verify(&inputs, &outputs, &bad, false).is_err());
        }
        assert!(verify(&inputs, &outputs, &proof[1..], false).is_err());
        assert!(verify(&inputs, &outputs, &vec![255; proof.len()], false).is_err());
        inputs[0] += F::ONE;
        assert!(verify(&inputs, &outputs, &proof, false).is_err());
        inputs[0] -= F::ONE;
        outputs[0] += F::ONE;
        assert!(verify(&inputs, &outputs, &proof, false).is_err());
    }
}

#[test]
fn coupled_matches_pair_updates() {
    for m in 1..=10 {
        let inputs: Vec<_> = (0..1 << m).map(|i| F::from_usize(3 + i)).collect();
        let trace = evaluate(&inputs, true);
        let p = prove(&trace, inputs.len(), true);
        let mut v = inputs.clone();
        for layer in 0..DEPTH {
            let stride = 1 << (layer % m);
            for chunk in v.chunks_exact_mut(2 * stride) {
                let (a, b) = chunk.split_at_mut(stride);
                for (x, y) in a.iter_mut().zip(b) {
                    (*x, *y) = (*x * *x + *y, *y * *y + *x);
                }
            }
        }
        assert!(verify(&inputs, &v, &p, true).is_ok());
        assert!(verify(&inputs, &v, &p, false).is_err());
        v[1] += F::ONE;
        assert!(verify(&inputs, &v, &p, true).is_err());
    }
}

#[test]
fn factored_mle_matches_folding_at_extension_points() {
    for n in [2usize, 3, 17, 64, 255, 986, 1003, 1024, 15912] {
        let input: Vec<_> = (0..n).map(|j| F::from_usize(2 + 23 * j)).collect();
        let mut tr = statement(&input, &input, true);
        for _ in 0..5 {
            let r = challenges(&mut tr, n.next_power_of_two().ilog2() as usize);
            assert_eq!(mle(&input, &r), tensor_mle(&input, &r));
        }
    }
}
