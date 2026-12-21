//! Public, deterministic receipt certificates. Unreviewed math.
//!
//! Once public effects are supplied, an eligible path translates each key
//! monotonically. Check every guard on an enclosing box of values, except
//! for the quotient, which has a separate exact integer check. Unsupported
//! paths require the full STARK. No witness can choose a compiler or a plan.
use super::*;
use ledger::Key;
use std::sync::Arc;
mod compile;
use compile::Fixed;

const MAX_SLOTS: usize = 8;
const MAX_GROUPS: usize = 64;

#[derive(Clone, Copy)]
enum Source {
    Fixed(usize),
    Slot(usize),
    Amount,
    Quote,
}

#[derive(Clone, Copy)]
struct Term(Source, u128);
#[derive(Clone, Copy)]
struct Linear(Term, Option<Term>);
#[derive(Clone, Copy)]
enum Guard {
    Fits(Linear),
    Positive(Linear),
    Compare(Op, Linear, Linear),
}
#[derive(Clone, Copy)]
struct Change {
    step: Term,
    subtract: bool,
}
#[derive(Clone, Copy)]
enum Requirement {
    Nonzero(Term),
    Compare(u8, Op, Term),
}

impl Requirement {
    fn holds(self, c: &Call, one: Point, fixed: &[u128]) -> Option<bool> {
        Some(match self {
            Self::Nonzero(t) => one.total(fixed, t)? != 0,
            Self::Compare(j, op, t) => {
                let arg = *c.args.get(j as usize)?;
                let value = one.total(fixed, t)?;
                match op {
                    Op::Le => arg <= value,
                    Op::Lt => arg < value,
                    Op::Eq => arg == value,
                    _ => return None,
                }
            }
        })
    }
}

#[derive(Default, Clone)]
struct Plan {
    gas: u64,
    fixed: Vec<Fixed>,
    branch: Vec<(usize, bool)>,
    guards: Vec<Guard>,
    required_args: usize,
    // First failing check determines the gas charge. None requires a STARK
    // on failure because an update or payout may already have trapped.
    limits: Vec<(Requirement, Option<u64>)>,
    slots: Vec<(usize, Option<Change>)>,
    division: Option<[Linear; 3]>,
    event: Option<Term>,
    payment: Option<(usize, Term)>,
}

#[derive(Clone)]
pub(super) struct Catalog(Arc<BTreeMap<u32, Vec<Plan>>>);

impl Catalog {
    pub(super) fn new(contracts: &BTreeMap<u32, Contract>) -> Self {
        Self(Arc::new(
            contracts
                .iter()
                .filter_map(|(&id, c)| {
                    let plans = compile::paths(c);
                    (!plans.is_empty()).then_some((id, plans))
                })
                .collect(),
        ))
    }
}

#[derive(Default, Clone, Copy)]
struct Point {
    count: u128,
    amount: u128,
    quote: u128,
}

/// Cumulative effect of the preceding public inputs and events. Zero at
/// the beginning of a group. A multiplication overflow is never truncated.
impl Point {
    fn add(&mut self, amount: u128, quote: u128) -> Option<()> {
        self.count += 1;
        self.amount = self.amount.checked_add(amount)?;
        self.quote = self.quote.checked_add(quote)?;
        Some(())
    }
    fn total(self, fixed: &[u128], t: Term) -> Option<u128> {
        let n = match t.0 {
            Source::Fixed(i) => fixed[i].checked_mul(self.count)?,
            Source::Amount => self.amount,
            Source::Quote => self.quote,
            Source::Slot(_) => return None,
        };
        n.checked_mul(t.1)
    }
}

struct Group<'a> {
    plan: &'a Plan,
    fixed: Vec<u128>,
    gas: u32,
    initial: [u128; MAX_SLOTS],
}

impl Plan {
    fn bind(&self, c: &Call, asset: u64) -> Option<Group<'_>> {
        if c.args.len() < self.required_args {
            return None;
        }
        let mut v: Vec<u128> = Vec::with_capacity(self.fixed.len());
        for x in &self.fixed {
            v.push(match *x {
                Fixed::Literal(n) => n,
                Fixed::Argument(i) => *c.args.get(i as usize)?,
                Fixed::Asset => asset.into(),
                Fixed::Apply(op, i, j) => {
                    let (a, b) = (v[i], v[j]);
                    match op {
                        Op::Min => a.min(b),
                        Op::Max => a.max(b),
                        Op::Lt => (a < b) as u128,
                        Op::Le => (a <= b) as u128,
                        Op::Eq => (a == b) as u128,
                        Op::Add => a.checked_add(b)?,
                        Op::Sub => a.checked_sub(b)?,
                        Op::Mul => a.checked_mul(b)?,
                        Op::Hash => hash_key(a, b),
                        _ => return None,
                    }
                }
            });
        }
        if self.branch.iter().any(|&(i, taken)| (v[i] != 0) != taken) {
            return None;
        }
        let gas = self.gas + contract::DEPOSIT_GAS * c.deposits.len() as u64;
        Some(Group {
            plan: self,
            fixed: v,
            gas: gas.try_into().ok()?,
            initial: [0; MAX_SLOTS],
        })
    }
}

impl Term {
    fn state(self) -> bool {
        matches!(self.0, Source::Slot(_))
    }
}
impl Linear {
    fn state(self) -> bool {
        self.0.state() || self.1.is_some_and(Term::state)
    }

    fn at(self, g: &Group<'_>, prefix: Point, amount: u128) -> Option<u128> {
        let eval = |Term(src, k): Term| {
            match src {
                Source::Slot(i) => g.slot(i, prefix)?,
                Source::Fixed(i) => g.fixed[i],
                Source::Amount => amount,
                // A quote must not depend on itself.
                Source::Quote => return None,
            }
            .checked_mul(k)
        };
        let first = eval(self.0)?;
        match self.1 {
            Some(t) => first.checked_add(eval(t)?),
            None => Some(first),
        }
    }
}

impl Group<'_> {
    fn slot(&self, i: usize, prefix: Point) -> Option<u128> {
        let value = self.initial[i];
        let Some(change) = self.plan.slots[i].1 else {
            return Some(value);
        };
        let shift = prefix.total(&self.fixed, change.step)?;
        if change.subtract {
            value.checked_sub(shift)
        } else {
            value.checked_add(shift)
        }
    }

    fn operands(&self, div: [Linear; 3], p: Point, a: u128) -> Option<[u128; 3]> {
        Some([
            div[0].at(self, p, a)?,
            div[1].at(self, p, a)?,
            div[2].at(self, p, a)?,
        ])
    }

    // Monotonicity bounds all stored words at every intermediate call.
    // Include both endpoints conservatively. A loose box can only reject.
    fn guards(&self, totals: Point, lo: Point, hi: Point) -> Option<()> {
        let bound = |Term(src, k): Term, upper: bool| {
            let input = if upper { hi } else { lo };
            let x = match src {
                Source::Slot(i) => {
                    let end = self.slot(i, totals)?;
                    if upper {
                        self.initial[i].max(end)
                    } else {
                        self.initial[i].min(end)
                    }
                }
                Source::Fixed(i) => self.fixed[i],
                Source::Amount => input.amount,
                Source::Quote => input.quote,
            };
            x.checked_mul(k)
        };
        let eval = |Linear(a, b): Linear, upper: bool| {
            let x = bound(a, upper)?;
            if let Some(t) = b {
                x.checked_add(bound(t, upper)?)
            } else {
                Some(x)
            }
        };
        for &guard in &self.plan.guards {
            let valid = match guard {
                Guard::Fits(x) => eval(x, true).is_some(),
                Guard::Positive(x) => eval(x, false)? > 0,
                Guard::Compare(op, x, y) => match op {
                    Op::Lt => eval(x, true)? < eval(y, false)?,
                    Op::Le => eval(x, true)? <= eval(y, false)?,
                    Op::Eq => {
                        eval(x, true)? == eval(y, false)? && eval(x, false)? == eval(y, true)?
                    }
                    _ => false,
                },
            };
            if !valid {
                return None;
            }
        }
        Some(())
    }
}

/// The two inequalities are exact even for a 256-bit product. Only uncommon
/// wide inputs need heap arithmetic. The verifier never divides.
fn quotient([a, b, d]: [u128; 3], q: u128) -> bool {
    if d == 0 {
        return false;
    }
    if let Some(n) = a.checked_mul(b) {
        return d
            .checked_mul(q)
            .and_then(|t| n.checked_sub(t))
            .is_some_and(|r| r < d);
    }
    use num_bigint::BigUint;
    let n = BigUint::from(a) * BigUint::from(b);
    let base = BigUint::from(d) * BigUint::from(q);
    n >= base && n - base < BigUint::from(d)
}

#[derive(Default)]
struct Window<'a> {
    ledger: Option<&'a Ledger>,
    boundary: &'a [(Key, u128, u128)],
    rejected: &'a [u128],
    generated: Vec<u128>,
    values: BTreeMap<Key, u128>,
}
impl Window<'_> {
    fn open(&mut self, key: Key) -> Option<&mut u128> {
        use std::collections::btree_map::Entry;
        match self.values.entry(key) {
            Entry::Occupied(o) => Some(o.into_mut()),
            Entry::Vacant(v) => {
                let initial = if let Some(pre) = self.ledger {
                    *pre.get(&key).unwrap_or(&0)
                } else {
                    let pos = self
                        .boundary
                        .binary_search_by_key(&key, |entry| entry.0)
                        .ok()?;
                    self.boundary[pos].1
                };
                Some(v.insert(initial))
            }
        }
    }

    // A reverted call must have been able to make its deposit at this
    // position. Later successful transfers cannot cover an earlier deficit.
    fn check_deposit(&mut self, c: &Call, debits: u128, credits: u128) -> Option<()> {
        if let Some(&(asset, n)) = c.deposits.first() {
            let key = u128::from(asset);
            let payer = *self.open((0, c.sender, key))?;
            let receiver = *self.open((0, c.contract, key))?;
            payer.checked_sub(debits)?.checked_sub(n)?;
            receiver.checked_add(credits)?.checked_add(n)?;
        }
        Some(())
    }

    fn transfer(&mut self, from: u32, to: u32, asset: u64, n: u128) -> Option<()> {
        let debit = self.open((0, from, asset.into()))?;
        *debit = debit.checked_sub(n)?;
        let credit = self.open((0, to, asset.into()))?;
        *credit = credit.checked_add(n)?;
        Some(())
    }
}

fn asset(c: &Call) -> u64 {
    c.deposits.first().map_or(0, |x| x.0)
}

impl Group<'_> {
    fn apply(
        &mut self,
        state: &mut Window<'_>,
        calls: &[Call],
        receipts: &[Receipt],
        generated: &mut Vec<Receipt>,
    ) -> Option<()> {
        let prove = receipts.is_empty();
        let contract = calls[0].contract;
        let input = asset(&calls[0]);
        let output = if let Some((i, t)) = self.plan.payment {
            let id = u64::try_from(self.fixed[i]).ok()?;
            // Disjoint balance directions make net solvency sufficient.
            if id == 0 || id == input {
                return None;
            }
            Some((id, t))
        } else {
            None
        };
        let mut slots = [0; MAX_SLOTS];
        for (i, &(idx, _)) in self.plan.slots.iter().enumerate() {
            let key = self.fixed[idx];
            if slots[..i].contains(&key) {
                return None;
            }
            slots[i] = key;
            self.initial[i] = *state.open((contract, 0, key))?;
        }

        let mut totals = Point::default();
        let mut lo = Point {
            amount: u128::MAX,
            quote: u128::MAX,
            count: 0,
        };
        let mut hi = Point::default();
        let mut users = BTreeMap::<u32, (u128, u128)>::new();
        let mut previous = None;
        for (i, c) in calls.iter().enumerate() {
            let r = receipts.get(i);
            let a = c.deposits.first().map_or(0, |x| x.1);
            let q = if let Some(div) = self.plan.division {
                if prove {
                    let [x, y, d] = self.operands(div, totals, a)?;
                    contract::mul_div(x, y, d)?
                } else {
                    let receipt = r?;
                    let q = if receipt.ok {
                        *receipt.events.first()?
                    } else {
                        let (&q, rest) = state.rejected.split_first()?;
                        state.rejected = rest;
                        q
                    };
                    // Within a run of equal successful (input,quote) pairs
                    // every slot evolves affinely. At most one numerator
                    // factor depends on it, so both inequalities do too.
                    // Failed attempts always end runs and are checked alone.
                    let pair = (a, q);
                    let interior = receipt.ok
                        && previous == Some(pair)
                        && receipts
                            .get(i + 1)
                            .is_some_and(|next| next.ok && next.events.first() == Some(&q))
                        && calls[i + 1].deposits == c.deposits;
                    if !interior && !quotient(self.operands(div, totals, a)?, q) {
                        return None;
                    }
                    previous = receipt.ok.then_some(pair);
                    q
                }
            } else {
                0
            };
            let one = Point {
                count: 1,
                amount: a,
                quote: q,
            };
            // Bound intermediate words even for a reverted attempt.
            lo.amount = lo.amount.min(a);
            lo.quote = lo.quote.min(q);
            hi.amount = hi.amount.max(a);
            hi.quote = hi.quote.max(q);
            let mut rejected = None;
            for &(requirement, gas) in &self.plan.limits {
                if !requirement.holds(c, one, &self.fixed)? {
                    rejected = Some(gas? + contract::DEPOSIT_GAS * c.deposits.len() as u64);
                    break;
                }
            }
            // Prove the counterfactual successful path at this position,
            // including *tentative* writes and payouts. Then a short budget
            // can only truncate it at exactly the gas limit. A final-state
            // bound alone says nothing about a rolled-back increment.
            if rejected.is_none() && self.gas > c.gas {
                let mut tentative = totals;
                tentative.add(a, q)?;
                for i in 0..self.plan.slots.len() {
                    self.slot(i, tentative)?;
                }
                if let Some(t) = self.plan.event {
                    one.total(&self.fixed, t)?;
                }
                if let Some((id, t)) = output {
                    let n = one.total(&self.fixed, t)?;
                    if n == 0 {
                        return None;
                    }
                    let prior = users.get(&c.sender).map_or(0, |x| x.1);
                    let asset = u128::from(id);
                    let payer = *state.open((0, contract, asset))?;
                    let receiver = *state.open((0, c.sender, asset))?;
                    payer.checked_sub(tentative.total(&self.fixed, t)?)?;
                    receiver.checked_add(prior)?.checked_add(n)?;
                }
                rejected = Some(u64::from(c.gas));
            }
            if let Some(gas) = rejected {
                // A failing REQUIRE can itself be preceded by exhaustion.
                let gas = u32::try_from(gas).ok()?.min(c.gas);
                let debits = users.get(&c.sender).map_or(0, |x| x.0);
                state.check_deposit(c, debits, totals.amount)?;
                let expected = Receipt {
                    gas,
                    ..Receipt::default()
                };
                if prove {
                    if self.plan.division.is_some() {
                        state.generated.push(q)
                    }
                    generated.push(expected);
                } else if r != Some(&expected) {
                    return None;
                }
                continue;
            }
            let mut event = None;
            if let Some(t) = self.plan.event {
                event = Some(one.total(&self.fixed, t)?);
            }
            let mut payment = None;
            let user = users.entry(c.sender).or_default();
            user.0 = user.0.checked_add(a)?;
            if let Some((id, t)) = output {
                let n = one.total(&self.fixed, t)?;
                if n == 0 {
                    return None;
                }
                user.1 = user.1.checked_add(n)?;
                payment = Some((c.sender, id.into(), n));
            }
            if prove {
                generated.push(Receipt {
                    ok: true,
                    gas: self.gas,
                    events: event.into_iter().collect(),
                    payments: payment.into_iter().collect(),
                });
            } else if !r.is_some_and(|r| {
                r.ok && r.gas == self.gas
                    && r.events == event.as_slice()
                    && r.payments == payment.as_slice()
            }) {
                return None;
            }
            totals.add(a, q)?;
        }
        self.guards(totals, lo, hi)?;
        for (i, &key) in slots[..self.plan.slots.len()].iter().enumerate() {
            *state.open((contract, 0, key))? = self.slot(i, totals)?;
        }
        for (who, (a, q)) in users {
            if input != 0 {
                state.transfer(who, contract, input, a)?
            }
            if let Some((id, _)) = output {
                state.transfer(contract, who, id, q)?
            }
        }
        Some(())
    }
}

impl Catalog {
    pub(super) fn candidate(&self, c: &Call) -> bool {
        c.deposits.len() <= 1
            && self
                .0
                .get(&c.contract)
                .is_some_and(|plans| plans.iter().any(|p| p.bind(c, asset(c)).is_some()))
    }

    fn apply(
        &self,
        calls: &[Call],
        given: Option<&[Receipt]>,
        state: &mut Window<'_>,
    ) -> Option<Vec<Receipt>> {
        if !(1..=1024).contains(&calls.len()) || given.is_some_and(|r| r.len() != calls.len()) {
            return None;
        }
        for c in calls {
            // Plans have no account operands and may only pay account 0.
            // Extra handles remain validated and bound in the signed order.
            if c.deposits.len() > 1 {
                return None;
            }
            env(c).ok()?;
        }
        let mut generated = if given.is_none() {
            Vec::with_capacity(calls.len())
        } else {
            Vec::new()
        };
        let mut start = 0;
        for _ in 0..MAX_GROUPS {
            let first = &calls[start];
            let input = asset(first);
            let plans = self.0.get(&first.contract)?;
            let mut group = plans.iter().find_map(|p| p.bind(first, input))?;
            let mut end = start + 1;
            while end < calls.len()
                && calls[end].contract == first.contract
                && (calls[end].args == first.args
                    || (calls[end].args.len() == first.args.len()
                        && group.plan.fixed.iter().all(|f| match *f {
                            Fixed::Argument(i) => {
                                calls[end].args[i as usize] == first.args[i as usize]
                            }
                            _ => true,
                        })))
                && asset(&calls[end]) == input
            {
                end += 1;
            }
            group.apply(
                state,
                &calls[start..end],
                given.map_or(&[], |r| &r[start..end]),
                &mut generated,
            )?;
            if end == calls.len() {
                return Some(generated);
            }
            start = end;
        }
        None
    }

    pub(super) fn prove(
        &self,
        id: Id,
        ctx: Context,
        pre: &Ledger,
        calls: &[Call],
    ) -> Option<(Ledger, Batch)> {
        let mut state = Window {
            ledger: Some(pre),
            ..Window::default()
        };
        let receipts = self.apply(calls, None, &mut state)?;
        let (post, delta) = Delta::from_values(pre, state.values).ok()?;
        let before = root(pre);
        let after = root(&post);
        let rejected_quotients = state.generated;
        let statement = bind(
            id,
            ctx,
            before,
            after,
            calls,
            (&receipts, &rejected_quotients),
            &delta,
        )
        .ok()?;
        Some((
            post,
            Batch {
                post: after,
                delta,
                receipts,
                proof: Proof::Receipts(ReceiptProof {
                    statement,
                    rejected_quotients,
                }),
            },
        ))
    }

    pub(super) fn verify(
        &self,
        id: Id,
        ctx: Context,
        pre: Id,
        calls: &[Call],
        b: &Batch,
        certificate: &ReceiptProof,
    ) -> Result<()> {
        ensure!(
            b.receipts
                .iter()
                .all(|r| r.events.len() <= 1 && r.payments.len() <= 1),
            "oversized receipt"
        );
        ensure!(
            certificate.rejected_quotients.len() <= calls.len(),
            "too many quotients"
        );
        let mut state = Window {
            boundary: &b.delta.entries,
            rejected: &certificate.rejected_quotients,
            ..Window::default()
        };
        // The verified boundary is the only source of initial values.
        // Even an omitted key with value zero must have an absence proof.
        self.apply(calls, Some(&b.receipts), &mut state)
            .ok_or_else(|| anyhow!("invalid receipt relation"))?;
        ensure!(state.rejected.is_empty(), "unused rejection witness");
        ensure!(
            state.values.len() == b.delta.entries.len(),
            "extraneous key"
        );
        for &(key, _, value) in &b.delta.entries {
            ensure!(state.values.get(&key) == Some(&value), "wrong final state")
        }
        ensure!(
            bind(
                id,
                ctx,
                pre,
                b.post,
                calls,
                (&b.receipts, &certificate.rejected_quotients),
                &b.delta
            )? == certificate.statement,
            "wrong statement"
        );
        Ok(())
    }
}

// This digest binds the envelope. It is public and recomputable. Correctness
// comes from the deterministic checks, never knowledge of a hash preimage.
fn bind(
    id: Id,
    ctx: Context,
    pre: Id,
    post: Id,
    calls: &[Call],
    r: (&[Receipt], &[u128]),
    d: &Delta,
) -> Result<Id> {
    crate::types::digest(
        "Shera public translation certificate v2",
        &(id, ctx, pre, post, calls, r, d),
    )
}

#[cfg(test)]
mod tests;
