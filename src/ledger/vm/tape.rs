//! Compile the public control path and opaque arithmetic words together.
//! A verifier word is a reference to an AIR definition, never a claimed
//! register file. Resolve it only at a public port or after a register spill.
use super::air::{
    Comparison, MAX_ROWS, ONE, Products, Row, SLOTS, TEMP,
    Wire::{self, Lane, Lit, Out},
    ZERO,
};
use crate::contract::{Arithmetic, Op};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{cell::RefCell, cmp::Ordering};

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub(super) enum Hint {
    Small,
    Wide(u128, u128),
    Trap,
    Order(i8),
    Open(u32),
}

#[derive(Clone, Copy)]
pub(in crate::ledger) struct Word {
    value: u128,
    def: Option<usize>,
}

impl From<u128> for Word {
    fn from(value: u128) -> Self {
        Self { value, def: None }
    }
}

#[derive(Default)]
pub(in crate::ledger) struct Tape {
    pub(super) rows: Vec<Row>,
    pub(super) hints: Vec<Hint>,
    cursor: Option<usize>,
    // Malformed advice is never a chargeable contract revert.
    poisoned: bool,
    owners: [Option<usize>; SLOTS],
    slot: usize,
    pending: Vec<Comparison>,
    previous: Option<(u32, u32, Ordering)>,
}

pub(in crate::ledger) type Engine = RefCell<Tape>;
impl Arithmetic for Engine {
    type Word = Word;
    fn open(&self, word: Word) -> Result<u128> {
        let mut t = self.borrow_mut();
        let result = t.resolve(word);
        t.poisoned |= result.is_err();
        result
    }
    fn apply(&self, op: Op, a: Word, b: Word, c: Word) -> Result<Option<Word>> {
        let mut t = self.borrow_mut();
        let result = t.compile(op, a, b, c);
        t.poisoned |= result.is_err();
        result
    }
}

impl Tape {
    pub(super) fn verifier(hints: Vec<Hint>) -> Self {
        Self {
            cursor: Some(0),
            hints,
            ..Self::default()
        }
    }
    pub(super) fn check(&self) -> Result<()> {
        ensure!(!self.poisoned, "invalid arithmetic advice");
        ensure!(
            self.cursor.is_none_or(|i| i == self.hints.len()),
            "unused arithmetic advice"
        );
        ensure!(self.rows.len() <= MAX_ROWS, "too many arithmetic rows");
        Ok(())
    }
    pub(super) fn finish(mut self) -> Result<Self> {
        self.check()?;
        // These comparisons depend only on constants or words already
        // opened at public ports. Moving their checks cannot affect liveness.
        for row in &mut self.rows {
            if self.pending.is_empty() {
                break;
            }
            if row.expose.is_some() {
                row.side = self.pending.pop();
            }
        }
        for cmp in self.pending.drain(..) {
            let mut row = Row::new([ZERO; 6], 0);
            row.expose = Some(0);
            row.side = Some(cmp);
            self.rows.push(row);
        }
        self.check()?;
        Ok(self)
    }
    fn hint(&mut self, produce: impl FnOnce() -> Hint) -> Result<Hint> {
        if let Some(i) = self.cursor.as_mut() {
            let v = *self.hints.get(*i).context("missing arithmetic advice")?;
            *i += 1;
            Ok(v)
        } else {
            let v = produce();
            self.hints.push(v);
            Ok(v)
        }
    }
    fn resolve(&mut self, w: Word) -> Result<u128> {
        let Some(i) = w.def else { return Ok(w.value) };
        if let Some(x) = self.rows[i].expose {
            return Ok(x.into());
        }
        let Hint::Open(x) = self.hint(|| Hint::Open(w.value as u32))? else {
            bail!("expected an opening")
        };
        self.rows[i].expose = Some(x);
        Ok(x.into())
    }
    fn src(&mut self, w: Word) -> Result<Wire> {
        if let Some(i) = w.def {
            let r = self.rows[i].write.expect("word defined in a scalar slot");
            if self.owners[r] == Some(i) {
                return Ok(Lane(r));
            }
        }
        Ok(Lit(
            u32::try_from(self.resolve(w)?).context("oversize scalar")?
        ))
    }
    // All sources read the old slots. Allocation only happens after compiling
    // the sources, so overwriting one of them in place is safe.
    fn result(&mut self, equation: [Wire; 6], value: u32) -> Word {
        let i = self.rows.len();
        let mut row = Row::new(equation, value);
        row.write = Some(self.slot);
        self.owners[self.slot] = Some(i);
        self.slot = (self.slot + 1) % SLOTS;
        self.rows.push(row);
        Word {
            value: value.into(),
            def: Some(i),
        }
    }

    fn known(&self, w: Word) -> Option<u32> {
        match w.def {
            Some(i) => self.rows[i].expose,
            None => u32::try_from(w.value).ok(),
        }
    }
    fn comparison_hint(&mut self, a: u128, b: u128) -> Result<Ordering> {
        match self.hint(|| Hint::Order(a.cmp(&b) as i8))? {
            Hint::Order(-1) => Ok(Ordering::Less),
            Hint::Order(0) => Ok(Ordering::Equal),
            Hint::Order(1) => Ok(Ordering::Greater),
            _ => bail!("bad ordering"),
        }
    }
    fn compare(&mut self, op: Op, a: Word, b: Word) -> Result<Word> {
        let order = if a.value.max(b.value) > u32::MAX.into() {
            // Only literals can be wider than one scalar.
            self.resolve(a)?.cmp(&self.resolve(b)?)
        } else if let (Some(x), Some(y)) = (self.known(a), self.known(b)) {
            if let Some((l, r, ord)) = self.previous
                && (l, r) == (x, y)
            {
                ord
            } else {
                let ord = self.comparison_hint(x.into(), y.into())?;
                let (lo, hi) = if ord.is_gt() { (y, x) } else { (x, y) };
                self.pending.push(Comparison {
                    lo,
                    hi,
                    strict: !ord.is_eq(),
                });
                self.previous = Some((x, y, ord));
                ord
            }
        } else {
            let ord = self.comparison_hint(a.value, b.value)?;
            let (x, y) = (self.src(a)?, self.src(b)?);
            let diff = (a.value.abs_diff(b.value) as u32).saturating_sub(1);
            let eq = match ord {
                Ordering::Less => [x, ONE, Out, y, ONE, ZERO],
                Ordering::Equal => [x, ONE, ZERO, y, ONE, ZERO],
                Ordering::Greater => [y, ONE, Out, x, ONE, ZERO],
            };
            let mut row = Row::new(eq, diff);
            if !ord.is_eq() {
                // smaller + 1 + nonnegative slack = larger
                row.products = Some(Box::new(Products {
                    constant: 1,
                    ..Products::default()
                }));
            }
            self.rows.push(row);
            ord
        };
        Ok(match op {
            Op::Eq => Word::from(u128::from(order.is_eq())),
            Op::Lt => Word::from(u128::from(order.is_lt())),
            Op::Le => Word::from(u128::from(!order.is_gt())),
            Op::Min => {
                if order.is_gt() {
                    b
                } else {
                    a
                }
            }
            Op::Max => {
                if order.is_lt() {
                    b
                } else {
                    a
                }
            }
            _ => unreachable!(),
        })
    }

    fn compile(&mut self, op: Op, a: Word, b: Word, c: Word) -> Result<Option<Word>> {
        ensure!(
            self.rows.len() < MAX_ROWS && self.pending.len() < MAX_ROWS,
            "trace bound"
        );
        match op {
            Op::Eq | Op::Lt | Op::Le | Op::Min | Op::Max => {
                return self.compare(op, a, b).map(Some);
            }
            Op::And | Op::Or | Op::Xor | Op::Shl | Op::Shr | Op::Hash => {
                // Public bit operations and BLAKE3. Every opaque input is opened.
                return Ok(op
                    .native(self.resolve(a)?, self.resolve(b)?, 0)
                    .map(Word::from));
            }
            _ => {}
        }
        let mut qr = (0, 0);
        let mode = self.hint(|| {
            let Some((q, r)) = answer(op, a.value, b.value, c.value) else {
                return Hint::Trap;
            };
            qr = (q, r);
            if a.value.max(b.value).max(c.value).max(q) <= u32::MAX.into() {
                Hint::Small
            } else {
                Hint::Wide(q, r)
            }
        })?;
        match mode {
            Hint::Trap => {
                // This is the only arithmetic operation re-evaluated on a trap.
                ensure!(
                    op.native(self.resolve(a)?, self.resolve(b)?, self.resolve(c)?)
                        .is_none(),
                    "false arithmetic trap"
                );
                Ok(None)
            }
            Hint::Small => {
                let (x, y, z) = (self.src(a)?, self.src(b)?, self.src(c)?);
                let (q, r) = (qr.0 as u32, qr.1 as u32);
                let word = match op {
                    Op::Add => self.result([x, ONE, y, Out, ONE, ZERO], q),
                    Op::Sub => self.result([x, ONE, ZERO, Out, ONE, y], q),
                    Op::Mul => self.result([x, y, ZERO, Out, ONE, ZERO], q),
                    Op::Div | Op::Mod | Op::MulDiv => {
                        let (factor, den, d) = if op == Op::MulDiv {
                            (y, z, c.value)
                        } else {
                            (ONE, y, b.value)
                        };
                        // R is range checked, saved, then bounded strictly by D.
                        let mut rem = Row::new([ZERO; 6], r);
                        rem.write = Some(TEMP);
                        self.rows.push(rem);
                        let slack = (d as u32).wrapping_sub(r).wrapping_sub(1);
                        // R + 1 + slack = D
                        let mut check = Row::new([Lane(TEMP), ONE, Out, den, ONE, ZERO], slack);
                        check.products = Some(Box::new(Products {
                            constant: 1,
                            ..Products::default()
                        }));
                        self.rows.push(check);
                        let equation = [x, factor, ZERO, den, Out, Lane(TEMP)];
                        if op == Op::Mod {
                            self.rows.push(Row::new(equation, q));
                            self.result([Lane(TEMP), ONE, ZERO, Out, ONE, ZERO], r)
                        } else {
                            self.result(equation, q)
                        }
                    }
                    _ => unreachable!(),
                };
                Ok(Some(word))
            }
            Hint::Wide(q, r) => {
                let (a, b, c) = (self.resolve(a)?, self.resolve(b)?, self.resolve(c)?);
                let terms = match op {
                    Op::Add => [a, 1, b, q, 1, 0],
                    Op::Sub => [a, 1, 0, q, 1, b],
                    Op::Mul => [a, b, 0, q, 1, 0],
                    Op::Div | Op::Mod | Op::MulDiv => {
                        let (factor, d) = if op == Op::MulDiv { (b, c) } else { (1, b) };
                        ensure!(r < d, "invalid wide remainder");
                        [a, factor, 0, q, d, r]
                    }
                    _ => unreachable!(),
                };
                ensure!(
                    r == 0 || matches!(op, Op::Div | Op::Mod | Op::MulDiv),
                    "unexpected remainder"
                );
                self.wide(terms);
                Ok(Some(Word::from(if op == Op::Mod { r } else { q })))
            }
            _ => bail!("bad arithmetic mode"),
        }
    }

    // A*B+Z = Q*D+R. Full 256-bit schoolbook columns. Inputs, outputs
    // and digit selection are public. Only the prover computes the carries.
    fn wide(&mut self, [a, b, z, q, d, r]: [u128; 6]) {
        const B: u32 = 1 << 16;
        const BIAS: u32 = 1 << 20;
        let limb = |n: u128, i: usize| if i < 8 { (n >> (16 * i)) as u16 } else { 0 };
        let mut carry = 0i64;
        for k in 0..16 {
            let mut p = Products::default();
            let offset = i64::from(limb(z, k)) - i64::from(limb(r, k));
            p.constant = offset + i64::from(BIAS) * (i64::from(B) - 1);
            for (i, term) in p.terms.iter_mut().enumerate().take(k + 1) {
                *term = [limb(a, i), limb(b, k - i), limb(q, i), limb(d, k - i)];
            }
            if self.cursor.is_none() {
                let total = carry
                    + offset
                    + p.terms
                        .iter()
                        .map(|&[x, y, u, v]| {
                            i64::from(x) * i64::from(y) - i64::from(u) * i64::from(v)
                        })
                        .sum::<i64>();
                debug_assert_eq!(total % i64::from(B), 0);
                carry = total / i64::from(B);
            }
            let old = if k == 0 { Lit(BIAS) } else { Lane(TEMP) };
            let mut row = Row::new(
                [old, ONE, ZERO, Lit(B), Out, ZERO],
                (carry + i64::from(BIAS)) as u32,
            );
            row.products = Some(Box::new(p));
            row.write = Some(TEMP);
            if k == 15 {
                row.expose = Some(BIAS);
            }
            self.rows.push(row);
        }
    }
}

fn answer(op: Op, a: u128, b: u128, c: u128) -> Option<(u128, u128)> {
    Some(match op {
        Op::Mod | Op::Div => (a.checked_div(b)?, a % b),
        Op::MulDiv => {
            let q = op.native(a, b, c)?;
            // The true remainder is < c, so its low 128 bits suffice.
            (q, a.wrapping_mul(b).wrapping_sub(q.wrapping_mul(c)))
        }
        _ => (op.native(a, b, c)?, 0),
    })
}

#[cfg(test)]
mod tests {
    use super::super::air::Machine;
    use super::*;
    use crate::types::Id;

    fn program(t: &Engine) -> Result<Vec<u128>> {
        let mut results = vec![];
        let mut saved = None;
        let mut last = Word::from(1);
        for n in 1..=9 {
            last = t
                .apply(Op::Add, last, Word::from(n), Word::from(0))?
                .unwrap();
            if n == 1 {
                saved = Some(last)
            }
        }
        results.push(
            t.open(
                t.apply(Op::Mul, saved.unwrap(), last, Word::from(0))?
                    .unwrap(),
            )?,
        );
        for (x, y, z) in [
            (0, 1, 0),
            (2, 3, 4),
            (9, 2, 7),
            (u32::MAX.into(), u32::MAX.into(), u32::MAX.into()),
            (1 << 63, 1 << 66, 1 << 72),
            (u128::MAX, u128::MAX, u128::MAX),
            (u128::MAX, 2, 1),
            (1 << 127, 0, 10),
        ] {
            for op in [
                Op::Add,
                Op::Sub,
                Op::Mul,
                Op::Div,
                Op::Mod,
                Op::MulDiv,
                Op::Lt,
                Op::Le,
                Op::Eq,
                Op::Min,
                Op::Max,
                Op::Shl,
                Op::Shr,
                Op::And,
                Op::Or,
                Op::Xor,
                Op::Hash,
            ] {
                let v = t
                    .apply(op, Word::from(x), Word::from(y), Word::from(z))?
                    .map(|v| t.open(v))
                    .transpose()?;
                assert_eq!(v, op.native(x, y, z), "{op:?} {x} {y} {z}");
                results.extend(v);
            }
        }
        t.borrow().check()?;
        Ok(results)
    }

    #[test]
    fn opaque_and_wide_words_match_native() -> Result<()> {
        let writer = Engine::default();
        let expected = program(&writer)?;
        let t = writer.into_inner().finish()?;
        let air = Machine::new(&t.rows, Id::default())?;
        let proof = air.prove(&t.rows)?;
        let reader = Engine::new(Tape::verifier(t.hints));
        assert_eq!(expected, program(&reader)?);
        Machine::new(&reader.into_inner().finish()?.rows, Id::default())?.verify(&proof)
    }

    #[test]
    fn forged_order_carry_remainder_and_packed_output_fail() -> Result<()> {
        let w = Engine::default();
        let lit = Word::from;
        let q = w.apply(Op::MulDiv, lit(17), lit(7), lit(4))?.unwrap();
        assert_eq!(w.open(q)?, 29);
        for op in [Op::Eq, Op::Lt, Op::Min, Op::Max] {
            w.apply(op, q, lit(30), lit(0))?;
        }
        w.apply(Op::Add, q, lit(10), lit(0))?;
        w.apply(Op::MulDiv, lit(u128::MAX), lit(7), lit(8))?;
        let mut rows = w.into_inner().finish()?.rows;
        assert_eq!(rows.len(), 20);
        assert!(Machine::valid_rows(&rows));
        for i in [0, 1, 3, 4, 10, 18] {
            rows[i].witness ^= 1;
            assert!(!Machine::valid_rows(&rows), "bad digit row {i}");
            rows[i].witness ^= 1;
        }
        let original = rows[2].side.expect("comparison packed into quotient");
        for bad in [
            Comparison {
                lo: 30,
                hi: 29,
                strict: true,
            },
            Comparison {
                strict: false,
                ..original
            },
        ] {
            rows[2].side = Some(bad);
            assert!(!Machine::valid_rows(&rows));
        }
        rows[2].side = Some(original);
        rows[2].expose = Some(28);
        assert!(!Machine::valid_rows(&rows));
        Ok(())
    }

    #[test]
    fn forged_modes_cannot_become_reverts() -> Result<()> {
        for h in [Hint::Trap, Hint::Order(1), Hint::Open(4), Hint::Wide(0, 9)] {
            let t = Engine::new(Tape::verifier(vec![h]));
            assert!(
                t.apply(Op::Div, Word::from(9), Word::from(3), Word::from(0))
                    .is_err()
            );
            assert!(t.borrow().check().is_err());
        }
        let t = Engine::new(Tape::verifier(vec![Hint::Small]));
        assert!(
            t.apply(Op::Add, Word::from(1 << 63), Word::from(1), Word::from(0))
                .is_err()
        );
        Ok(())
    }
}
