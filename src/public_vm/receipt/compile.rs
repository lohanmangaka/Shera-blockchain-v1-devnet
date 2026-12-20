//! At deployment, eliminate registers and PC transitions. Each retained path
//! is a conjunction of guards, outputs and translations. No path supplied
//! by a prover is trusted. Failure to compile only loses an optimization.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Fixed {
    Literal(u128),
    Argument(u8),
    Asset,
    Apply(Op, usize, usize),
}

#[derive(Clone, Copy)]
enum Value {
    Number(Linear),
    Predicate(Guard),
    Limit(u8, Op, Term),
    Update(usize),
}

impl Value {
    fn number(self) -> Option<Linear> {
        match self {
            Self::Number(n) => Some(n),
            _ => None,
        }
    }
    fn fixed(self) -> Option<usize> {
        match self.number()? {
            Linear(Term(Source::Fixed(i), 1), None) => Some(i),
            _ => None,
        }
    }
    fn step(self) -> Option<Term> {
        match self.number()? {
            Linear(t, None) if !t.state() => Some(t),
            _ => None,
        }
    }
}

fn source(s: Source) -> Value {
    Value::Number(Linear(Term(s, 1), None))
}

#[derive(Clone)]
struct Builder {
    plan: Plan,
    regs: [Value; contract::REGISTERS],
    stored: Vec<bool>,
}

impl Builder {
    fn constant(&mut self, v: Fixed) -> Value {
        let table = &mut self.plan.fixed;
        let i = table.iter().position(|x| *x == v).unwrap_or_else(|| {
            table.push(v);
            table.len() - 1
        });
        source(Source::Fixed(i))
    }
    fn read(&mut self, v: V) -> Option<Value> {
        Some(match v {
            V::Reg(i) => self.regs[usize::from(i)],
            V::Imm(x) => self.constant(Fixed::Literal(x)),
            V::Arg(i) => self.constant(Fixed::Argument(i)),
            V::DepositAsset(0) => self.constant(Fixed::Asset),
            V::DepositAmount(0) => source(Source::Amount),
            _ => return None,
        })
    }
    fn binary(&mut self, op: Op, a: Value, b: Value) -> Option<Value> {
        if let (Some(x), Some(y)) = (a.fixed(), b.fixed()) {
            return Some(self.constant(Fixed::Apply(op, x, y)));
        }
        let x = a.number()?;
        let y = b.number()?;
        if matches!(op, Op::Le | Op::Lt | Op::Eq) {
            return Some(Value::Predicate(Guard::Compare(op, x, y)));
        }
        // A direct storage update must be consumed by precisely its own
        // SSTORE. Even a dead checked ADD or SUB could otherwise trap.
        if matches!(op, Op::Add | Op::Sub)
            && let Linear(Term(Source::Slot(i), 1), None) = x
            && let Some(t) = b.step()
        {
            let change = &mut self.plan.slots[i].1;
            if change.is_none() {
                *change = Some(Change {
                    subtract: op == Op::Sub,
                    step: t,
                });
                return Some(Value::Update(i));
            }
        }
        let n = match (op, x, y) {
            (Op::Mul, Linear(t, None), Linear(Term(Source::Fixed(i), 1), None))
            | (Op::Mul, Linear(Term(Source::Fixed(i), 1), None), Linear(t, None)) => {
                let Fixed::Literal(scale) = self.plan.fixed[i] else {
                    return None;
                };
                Linear(Term(t.0, t.1.checked_mul(scale)?), None)
            }
            (Op::Add, Linear(u, None), Linear(v, None)) => Linear(u, Some(v)),
            _ => return None,
        };
        self.plan.guards.push(Guard::Fits(n));
        Some(Value::Number(n))
    }
    fn require(&mut self, check: Requirement) {
        let before_effects = self.plan.payment.is_none()
            && self.plan.slots.iter().all(|(_, change)| change.is_none());
        self.plan
            .limits
            .push((check, before_effects.then_some(self.plan.gas)));
    }
    fn lower(&mut self, ins: &I) -> Option<()> {
        match *ins {
            I::Load(d, a) => self.regs[d as usize] = self.read(a)?,
            // A caller can vary a bound checked against an event or deposit.
            // Other uses still intern the argument and force equality.
            I::Binary(op @ (Op::Le | Op::Lt | Op::Eq), d, V::Arg(j), V::Reg(i))
                if matches!(
                    self.regs[i as usize].step(),
                    Some(Term(Source::Quote | Source::Amount, _))
                ) =>
            {
                self.plan.required_args = self.plan.required_args.max(usize::from(j) + 1);
                self.regs[d as usize] = Value::Limit(j, op, self.regs[i as usize].step()?);
            }
            I::Binary(op, d, a, b) => {
                let (x, y) = (self.read(a)?, self.read(b)?);
                self.regs[d as usize] = self.binary(op, x, y)?;
            }
            I::MulDiv(d, a, b, c) if self.plan.division.is_none() => {
                let args = [
                    self.read(a)?.number()?,
                    self.read(b)?.number()?,
                    self.read(c)?.number()?,
                ];
                // Prevent a quadratic trajectory from passing an endpoints-only check.
                if args[0].state() && args[1].state() {
                    return None;
                }
                self.plan.division = Some(args);
                self.regs[d as usize] = source(Source::Quote);
            }
            I::Assert(a, b) => {
                let g = Guard::Compare(Op::Eq, self.read(a)?.number()?, self.read(b)?.number()?);
                self.plan.guards.push(g);
            }
            I::Require(a) => {
                let g = match self.read(a)? {
                    Value::Number(Linear(t @ Term(Source::Amount | Source::Quote, _), None)) => {
                        self.require(Requirement::Nonzero(t));
                        return Some(());
                    }
                    Value::Number(x) => Guard::Positive(x),
                    Value::Predicate(g) => g,
                    Value::Limit(j, op, t) => {
                        self.require(Requirement::Compare(j, op, t));
                        return Some(());
                    }
                    _ => return None,
                };
                self.plan.guards.push(g);
            }
            I::Load128(d, None, key) if self.plan.slots.len() < MAX_SLOTS => {
                let key = self.read(key)?.fixed()?;
                let i = self.plan.slots.len();
                self.plan.slots.push((key, None));
                self.stored.push(false);
                self.regs[d as usize] = source(Source::Slot(i));
            }
            I::Store128(None, key, v) => {
                let Value::Update(i) = self.read(v)? else {
                    return None;
                };
                if self.stored[i] || self.read(key)?.fixed()? != self.plan.slots[i].0 {
                    return None;
                }
                self.stored[i] = true;
            }
            I::Pay(a, n, 0) if self.plan.payment.is_none() => {
                self.plan.payment = Some((self.read(a)?.fixed()?, self.read(n)?.step()?));
            }
            I::Emit(x) if self.plan.event.is_none() => {
                self.plan.event = Some(self.read(x)?.step()?)
            }
            _ => return None,
        }
        Some(())
    }
    fn finish(self) -> Option<Plan> {
        let p = self.plan;
        if p.division.is_some() && !matches!(p.event, Some(Term(Source::Quote, 1))) {
            return None;
        }
        if p.slots
            .iter()
            .zip(self.stored)
            .any(|((_, d), used)| d.is_some() != used)
        {
            return None;
        }
        Some(p)
    }
}

pub(super) fn paths(program: &Contract) -> Vec<Plan> {
    let code = program.instructions();
    let builder = Builder {
        plan: Plan {
            gas: contract::INVOKE_GAS,
            fixed: vec![Fixed::Literal(0)],
            ..Plan::default()
        },
        regs: [source(Source::Fixed(0)); contract::REGISTERS],
        stored: vec![],
    };
    let mut pending = vec![(0, builder)];
    let mut plans = Vec::new();
    let mut fuel = (code.len() * 4).min(512);
    let mut forks = 0;
    while let Some((mut pc, mut b)) = pending.pop() {
        let plan = (|| {
            while let Some(ins) = code.get(pc) {
                fuel = fuel.checked_sub(1)?;
                pc += 1;
                b.plan.gas += ins.gas();
                match *ins {
                    I::Stop => break,
                    I::Jump(v, to) => {
                        let index = b.read(v)?.fixed()?;
                        if forks >= 8 {
                            return None;
                        }
                        forks += 1;
                        let mut other = b.clone();
                        other.plan.branch.push((index, false));
                        pending.push((pc, other));
                        b.plan.branch.push((index, true));
                        pc = to;
                    }
                    _ => b.lower(ins)?,
                }
            }
            b.finish()
        })();
        if let Some(plan) = plan {
            plans.push(plan);
        }
    }
    plans
}
