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
fn statement(input: &[F], output: &[F]) -> blake3::Hasher {
    let mut tr = blake3::Hasher::new_derive_key(DOMAIN);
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
fn evaluate(input: &[F]) -> Vec<Vec<F>> {
    let mut v = input.to_vec();
    v.resize(input.len().next_power_of_two(), F::ZERO);
    let mut trace = vec![v];
    for i in 0..DEPTH {
        let next = trace[i].iter().map(|&x| x * x + x).collect();
        trace.push(next);
    }
    trace
}
fn prove(trace: &[Vec<F>], n: usize) -> Vec<u8> {
    let m = trace[0].len().ilog2() as usize;
    let mut tr = statement(&trace[0][..n], &trace[DEPTH][..n]);
    let mut r = challenges(&mut tr, m);
    let mut proof = Vec::with_capacity(DEPTH * (3 * m + 1) * 24);
    for row in trace[..DEPTH].iter().rev() {
        let mut v = Vec::with_capacity(row.len() / 2);
        let weights = suffixes(&r);
        for j in 0..m {
            let mut p = [E::ZERO; 3];
            // Coefficients of f(a+t*d), f(x)=x*x+x. Round zero still has base inputs.
            macro_rules! add {
                ($w:expr,$a:expr,$b:expr) => {
                    let a = $a;
                    let d = $b - a;
                    p[0] += $w * (a * a + a);
                    p[1] += $w * ((a + a) * d + d);
                    p[2] += $w * (d * d);
                };
            }
            for (i, &w) in weights[j].iter().enumerate() {
                if j == 0 {
                    add!(w, row[2 * i], row[2 * i + 1]);
                } else {
                    add!(w, v[2 * i], v[2 * i + 1]);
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
                v.extend(
                    row.chunks_exact(2)
                        .map(|x| E::from(x[0]) + t * (x[1] - x[0])),
                );
            } else {
                fold(&mut v, t);
            }
        }
        let bytes = pack(v[0]);
        tr.update(&bytes);
        proof.extend(bytes);
    }
    proof
}
fn verify(input: &[F], output: &[F], proof: &[u8]) -> Result<()> {
    ensure!((2..=16384).contains(&input.len()) && output.len() == input.len());
    let m = input.len().next_power_of_two().ilog2() as usize;
    ensure!(proof.len() == DEPTH * (3 * m + 1) * 24);
    let mut chunks = proof.chunks_exact(24);
    let mut tr = statement(input, output);
    let mut r = challenges(&mut tr, m);
    let mut claim = mle(output, &r);
    for _ in 0..DEPTH {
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
        ensure!(claim == x * x + x);
        claim = x;
    }
    ensure!(claim == mle(input, &r));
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
            let trace = black_box(evaluate(&inputs));
            let trace_ns = elapsed(start);
            let proof = black_box(prove(&trace, n));
            let total = elapsed(start);
            let start = Instant::now();
            verify(&inputs, &trace[DEPTH][..n], &proof)?;
            let verify_ns = elapsed(start);
            println!(
                "{}",
                serde_json::json!({"kind":format!("sum-{calls}"),"trial":trial,
            "trace_ns":trace_ns,"prove_ns":total,"verify_ns":verify_ns,"bytes":proof.len(),"io_bytes":n*16})
            );
        }
    }
    Ok(())
}
#[test]
fn compare_to_direct_and_reject_changes() {
    for n in [2, 3, 4, 13, 17, 64, 255, 1003] {
        let mut inputs: Vec<_> = (0..n).map(|j| F::from_usize(7 + j)).collect();
        let mut trace = evaluate(&inputs);
        let mut outputs: Vec<_> = inputs
            .iter()
            .map(|&x| (0..DEPTH).fold(x, |y, _| y * (y + F::ONE)))
            .collect();
        let proof = prove(&trace, n);
        assert!(verify(&inputs, &outputs, &proof).is_ok());
        trace[9][0] += F::ONE;
        assert!(verify(&inputs, &outputs, &prove(&trace, n)).is_err());
        for idx in [0, 24, proof.len() / 2, proof.len() - 1] {
            let mut bad = proof.clone();
            bad[idx] ^= 1;
            assert!(verify(&inputs, &outputs, &bad).is_err());
        }
        assert!(verify(&inputs, &outputs, &proof[1..]).is_err());
        assert!(verify(&inputs, &outputs, &vec![255; proof.len()]).is_err());
        inputs[0] += F::ONE;
        assert!(verify(&inputs, &outputs, &proof).is_err());
        inputs[0] -= F::ONE;
        outputs[0] += F::ONE;
        assert!(verify(&inputs, &outputs, &proof).is_err());
    }
}
