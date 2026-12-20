//! Separate integer and permutation tables. All external words are 4 x u32.
//! Byte lookups check decompositions once. Every arithmetic column sum
//! in the wide multiplication is far below the Goldilocks modulus.
use super::*;
use crate::circuit::{external, internal};
use num_bigint::BigUint;
use p3_goldilocks::{
    GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_FINAL as FINAL,
    GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_INITIAL as INITIAL,
    GOLDILOCKS_POSEIDON2_RC_8_INTERNAL as INTERNAL,
};

pub(super) fn inv(x: F) -> F {
    x.try_inverse().unwrap_or(F::ZERO)
}
pub(super) fn radix<AB: AirBuilder<F = F>>(v: &[AB::Var]) -> AB::Expr {
    v.iter()
        .rev()
        .fold(AB::Expr::ZERO, |a, &x| a * F::from_u32(256) + x)
}
pub(super) fn bytes<AB: InteractionBuilder<F = F>>(b: &mut AB, v: &[AB::Var], on: AB::Var) {
    for &x in v {
        bus(b, "byte", vec![x.into()], on.into());
    }
}
pub(super) fn split(r: &mut [F], x: u128) {
    for (i, v) in r.iter_mut().enumerate() {
        *v = F::from_u8((x >> (8 * i)) as u8);
    }
}
pub(super) const ADD: usize = 31;
pub(super) fn add(t: &mut Tables, a: u128, b: u128, sub: bool) -> (u128, bool) {
    let mut r = vec![F::ZERO; ADD];
    r[0] = F::ONE;
    r[1] = F::from_bool(sub);
    store(&mut r, 2, a);
    store(&mut r, 6, b);
    let (z, carry) = if sub {
        a.overflowing_sub(b)
    } else {
        a.overflowing_add(b)
    };
    split(&mut r[10..26], z);
    let mut prev = false;
    for i in 0..4 {
        let x = (a >> (32 * i)) as u32 as u64;
        let y = (b >> (32 * i)) as u32 as u64;
        prev = if sub {
            x < y + prev as u64
        } else {
            x + y + prev as u64 > u32::MAX as u64
        };
        r[26 + i] = F::from_bool(prev);
    }
    t.add.push(r);
    (z, carry)
}
pub(super) fn eval_add<AB: InteractionBuilder<F = F>>(b: &mut AB, r: &[AB::Var]) {
    b.assert_bool(r[0]);
    b.assert_bool(r[1]);
    let sign = AB::Expr::ONE - r[1] * F::TWO;
    bytes(b, &r[10..26], r[0]);
    let mut msg = ext::<AB>(&r[1..10]);
    let mut c = AB::Expr::ZERO;
    for i in 0..4 {
        let z = radix::<AB>(&r[10 + i * 4..14 + i * 4]);
        let out = r[26 + i];
        b.assert_bool(out);
        b.assert_eq(
            r[2 + i] + sign.clone() * (r[6 + i] + c - out * F::from_u64(1 << 32)),
            z.clone(),
        );
        msg.push(z);
        c = out.into();
    }
    msg.push(c);
    bus(b, "add", msg, -Into::<AB::Expr>::into(r[0]));
}

// A*B = Q*C + R with 0 <= R < C. For C=0 use a canonical
// substitute denominator 1 and force failure in the CPU. The 16 high
// quotient bytes expose overflow even for products near 2^256.
const DIG: usize = 112; // 16 each A,B,C, 32 Q, 16 R, 16 (C-R-1)
const CARRY: usize = 1 + DIG;
const OFFSET: i64 = 1 << 21;
const BORROW: usize = CARRY + 24 * 3;
pub(super) const WIDE: usize = BORROW + 8 + 2;
fn limbs(r: &[F], i: usize) -> i64 {
    (r[1 + 2 * i].as_canonical_u64() + 256 * r[2 + 2 * i].as_canonical_u64()) as i64
}
pub(super) fn wide(t: &mut Tables, a: u128, b: u128, c: u128) -> (u128, u128, bool) {
    let c = c.max(1);
    let mut r = vec![F::ZERO; WIDE];
    r[0] = F::ONE;
    let n = BigUint::from(a) * BigUint::from(b);
    let q = (&n / BigUint::from(c)).to_bytes_le();
    let rem = u128::try_from(n % BigUint::from(c)).unwrap();
    split(&mut r[1..17], a);
    split(&mut r[17..33], b);
    split(&mut r[33..49], c);
    for (i, x) in q.iter().enumerate() {
        r[49 + i] = F::from_u8(*x)
    }
    split(&mut r[81..97], rem);
    split(&mut r[97..113], c - rem - 1);
    let mut carry = 0;
    for k in 0..24 {
        for i in 0..8.min(k + 1) {
            let j = k - i;
            if j < 8 {
                carry += limbs(&r, i) * limbs(&r, 8 + j)
            }
            if j < 16 {
                carry -= limbs(&r, 16 + i) * limbs(&r, 24 + j)
            }
        }
        if k < 8 {
            carry -= limbs(&r, 40 + k)
        }
        assert_eq!(carry % 65536, 0);
        carry /= 65536;
        let at = CARRY + 3 * k;
        split(&mut r[at..at + 3], (carry + OFFSET) as u128);
    }
    assert_eq!(carry, 0);
    let mut c_in = 1;
    for k in 0..8 {
        c_in = (limbs(&r, 40 + k) + limbs(&r, 48 + k) + c_in) >> 16;
        r[BORROW + k] = f(c_in as usize);
    }
    let high: F = r[65..81].iter().copied().sum();
    r[BORROW + 8] = inv(high);
    r[BORROW + 9] = F::from_bool(high != F::ZERO);
    t.wide.push(r);
    let mut low = [0; 16];
    let len = q.len().min(16);
    low[..len].copy_from_slice(&q[..len]);
    (u128::from_le_bytes(low), rem, q.len() > 16)
}

pub(super) fn eval_wide<AB: InteractionBuilder<F = F>>(b: &mut AB, r: &[AB::Var]) {
    b.assert_bool(r[0]);
    bytes(b, &r[1..BORROW], r[0]);
    let v = |i| radix::<AB>(&r[1 + 2 * i..3 + 2 * i]);
    let mut acc = AB::Expr::ZERO;
    let mut inc = AB::Expr::ONE;
    for k in 0..24 {
        for i in 0..8.min(k + 1) {
            let j = k - i;
            if j < 8 {
                acc += v(i) * v(8 + j)
            }
            if j < 16 {
                acc -= v(16 + i) * v(24 + j)
            }
        }
        if k < 8 {
            acc -= v(40 + k);
            b.assert_bool(r[BORROW + k]);
            b.when(r[0]).assert_eq(
                v(40 + k) + v(48 + k) + inc,
                v(16 + k) + r[BORROW + k] * F::from_u32(65536),
            );
            inc = r[BORROW + k].into();
        }
        let at = CARRY + 3 * k;
        let out = radix::<AB>(&r[at..at + 3]) - r[0] * F::from_u64(OFFSET as u64);
        b.assert_eq(acc, out.clone() * F::from_u32(65536));
        acc = out;
    }
    b.assert_zero(acc);
    b.assert_zero(inc);
    let high: AB::Expr = ext::<AB>(&r[65..81]).into_iter().sum();
    let overflow = r[BORROW + 9];
    b.assert_eq(high.clone() * r[BORROW + 8], overflow);
    b.assert_zero(high * (AB::Expr::ONE - overflow));
    let mut msg = vec![];
    for at in [1, 17, 33, 49, 81] {
        for j in 0..4 {
            msg.push(radix::<AB>(&r[at + 4 * j..at + 4 * j + 4]))
        }
    }
    msg.push(overflow.into());
    bus(b, "wide", msg, -Into::<AB::Expr>::into(r[0]));
}

const OUT: usize = 1 + 8 + 64 + 22;
pub(super) const HASH: usize = OUT + 36;
fn hash_row(a: u128, b: u128) -> (Row, u128) {
    let mut row = vec![F::ONE];
    put(&mut row, a);
    put(&mut row, b);
    let mut x = external(std::array::from_fn(|i| row[1 + i]));
    for rc in INITIAL {
        x = external(std::array::from_fn(|i| (x[i] + rc[i]).exp_const_u64::<7>()));
        row.extend(x);
    }
    for rc in INTERNAL {
        x[0] = (x[0] + rc).exp_const_u64::<7>();
        row.push(x[0]);
        x = internal(x);
    }
    for rc in FINAL {
        x = external(std::array::from_fn(|i| (x[i] + rc[i]).exp_const_u64::<7>()));
        row.extend(x);
    }
    let mut out = 0;
    for (i, y) in x[..4].iter().enumerate() {
        let n = y.as_canonical_u64();
        out |= (n as u32 as u128) << (32 * i);
        row.extend(n.to_le_bytes().map(F::from_u8));
    }
    for y in &x[..4] {
        row.push(inv(
            F::from_u32(u32::MAX) - F::from_u64(y.as_canonical_u64() >> 32)
        ))
    }
    (row, out)
}
pub fn hash_key(a: u128, b: u128) -> u128 {
    hash_row(a, b).1
}
pub(super) fn hash_op(t: &mut Tables, a: u128, b: u128) -> u128 {
    let (row, out) = hash_row(a, b);
    t.hash.push(row);
    out
}
pub(super) fn eval_hash<AB: InteractionBuilder<F = F>>(b: &mut AB, r: &[AB::Var]) {
    b.assert_bool(r[0]);
    let mut x = external(std::array::from_fn::<AB::Expr, 8, _>(|i| r[1 + i].into()));
    let mut at = 9;
    for (k, rc) in INITIAL.into_iter().chain(FINAL).enumerate() {
        if k == 4 {
            for c in INTERNAL {
                b.when(r[0])
                    .assert_eq((x[0].clone() + c).exp_const_u64::<7>(), r[at]);
                x[0] = r[at].into();
                at += 1;
                x = internal(x);
            }
        }
        x = external(std::array::from_fn(|i| {
            (x[i].clone() + rc[i]).exp_const_u64::<7>()
        }));
        for e in &mut x {
            b.when(r[0]).assert_eq(e.clone(), r[at]);
            *e = r[at].into();
            at += 1;
        }
    }
    bytes(b, &r[OUT..OUT + 32], r[0]);
    let mut msg = ext::<AB>(&r[1..9]);
    for i in 0..4 {
        let j = OUT + i * 8;
        let lo = radix::<AB>(&r[j..j + 4]);
        let hi = radix::<AB>(&r[j + 4..j + 8]);
        b.assert_eq(x[i].clone(), lo.clone() + hi.clone() * F::from_u64(1 << 32));
        b.assert_zero(
            lo.clone() * (AB::Expr::ONE - (AB::Expr::from_u32(u32::MAX) - hi) * r[OUT + 32 + i]),
        );
        msg.push(lo);
    }
    bus(b, "hash", msg, -Into::<AB::Expr>::into(r[0]));
}
pub(super) fn byte_counts(t: &Tables) -> Vec<Row> {
    let mut counts = vec![vec![F::ZERO]; 256];
    let mut count = |xs: &[F]| {
        for x in xs {
            counts[x.as_canonical_u64() as usize][0] += F::ONE
        }
    };
    for r in &t.cpu {
        count(&r[GASBITS..GASBITS + 4]);
    }
    for r in &t.add {
        count(&r[10..26])
    }
    for r in &t.wide {
        count(&r[1..BORROW])
    }
    for r in &t.hash {
        count(&r[OUT..OUT + 32])
    }
    counts
}
