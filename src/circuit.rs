//! Shera assembly. The compiler resolves calls and forward branches before registration.
use anyhow::{Context, Result, bail, ensure};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::{
    GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_FINAL as FINAL,
    GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_INITIAL as INITIAL,
    GOLDILOCKS_POSEIDON2_RC_8_INTERNAL as INTERNAL, Goldilocks as F, MATRIX_DIAG_8_GOLDILOCKS,
};
use p3_poseidon2::{MDSMat4, matmul_internal, mds_light_permutation};
use std::collections::BTreeMap;

use crate::types::Id;

pub const MODULUS: u64 = 0xffff_ffff_0000_0001;
pub const MAX_PUBLIC: usize = 20;
pub const MAX_PRIVATE: usize = 8;
pub const MAX_STEPS: usize = 2047;
pub const MAX_SOURCE: usize = 24_576;
pub(crate) const ENV_FIELDS: usize = 12;
pub const STATE_CELLS: usize = 4;
pub(crate) const STATE: usize = 8;
pub(crate) const TEMP: usize = STATE + STATE_CELLS;
pub(crate) const REGS: usize = TEMP + 1;
pub fn field(x: u64) -> Result<F> {
    ensure!(x < MODULUS, "noncanonical Goldilocks value {x}");
    Ok(F::from_u64(x))
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Operand {
    Reg(usize),
    Public(usize),
    Private(usize),
    Environment(usize),
    Imm(F),
}

/// Public values supplied by the ledger independently of user arguments.
#[derive(Clone, Copy, Debug, Default)]
pub struct Environment {
    pub caller: Id,
    pub slot: u64,
    pub height: u64,
}
impl Environment {
    pub(crate) fn values(self) -> [F; ENV_FIELDS] {
        let mut words = [0; ENV_FIELDS];
        for (word, bytes) in words.iter_mut().zip(self.caller.0.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*bytes);
        }
        words[8] = self.slot as u32;
        words[9] = (self.slot >> 32) as u32;
        words[10] = self.height as u32;
        words[11] = (self.height >> 32) as u32;
        words.map(F::from_u32)
    }
}
#[derive(Clone, Copy, Debug)]
pub(crate) enum Math {
    Load,
    Add,
    Sub,
    Mul,
    Fold,
    Accumulate,
}
#[derive(Clone, Debug)]
pub(crate) enum Step {
    Math(Math, usize, Operand, usize),
    Assert(usize, Operand),
    Jump(usize, usize),
    /// One row of a range check: the source register, the bits this row
    /// takes as four two-bit limbs (at most eight), and whether more rows
    /// follow. A row with more to come takes eight bits and leaves the rest
    /// in the scratch register.
    Range(usize, u8, bool),
    Poseidon(Round),
}
impl Step {
    /// The operand this step reads.
    pub(crate) fn operand(&self) -> Option<Operand> {
        match *self {
            Self::Math(_, _, a, _) | Self::Assert(_, a) => Some(a),
            Self::Jump(flag, _) => Some(Operand::Reg(flag)),
            Self::Range(source, ..) => Some(Operand::Reg(source)),
            Self::Poseidon(_) => None,
        }
    }
    /// The second register this step reads.
    pub(crate) fn rhs(&self) -> Option<usize> {
        match *self {
            Self::Math(Math::Add | Math::Sub | Math::Mul | Math::Fold, _, _, b)
            | Self::Assert(b, _) => Some(b),
            _ => None,
        }
    }
    /// The register this step writes.
    pub(crate) fn dest(&self) -> Option<usize> {
        match *self {
            Self::Math(_, d, ..) => Some(d),
            Self::Range(_, _, true) => Some(TEMP),
            _ => None,
        }
    }
}
/// What one step produced for its trace row.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Effect {
    /// The value written to the destination register.
    pub val: F,
    /// The two-bit limbs of a range check row, lowest first.
    pub limbs: [F; 4],
}
impl Default for Effect {
    fn default() -> Self {
        Self {
            val: F::ZERO,
            limbs: [F::ZERO; 4],
        }
    }
}
/// Tests set this to build traces that claim out-of-range values, which the
/// constraints must then reject.
#[cfg(test)]
thread_local! {
    pub(crate) static FORGE_RANGES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
fn forging_ranges() -> bool {
    #[cfg(test)]
    {
        FORGE_RANGES.get()
    }
    #[cfg(not(test))]
    {
        false
    }
}
#[derive(Clone, Copy, Debug)]
pub(crate) enum Round {
    Initial,
    Full([F; 8]),
    Partial(F),
}

pub(crate) fn external<R: PrimeCharacteristicRing>(mut x: [R; 8]) -> [R; 8] {
    mds_light_permutation(&mut x, &MDSMat4);
    x
}
pub(crate) fn internal<R: p3_field::Algebra<F>>(mut x: [R; 8]) -> [R; 8] {
    matmul_internal(&mut x, MATRIX_DIAG_8_GOLDILOCKS);
    x
}
impl Round {
    pub(crate) fn apply(self, x: [F; 8]) -> [F; 8] {
        match self {
            Self::Initial => external(x),
            Self::Full(c) => external(std::array::from_fn(|i| (x[i] + c[i]).exp_const_u64::<7>())),
            Self::Partial(c) => {
                let mut y = x;
                y[0] = (y[0] + c).exp_const_u64::<7>();
                internal(y)
            }
        }
    }
}
#[derive(Clone, Debug)]
pub struct Program {
    pub(crate) steps: Vec<Step>,
    pub(crate) public: usize,
    pub(crate) private: usize,
    pub(crate) cells: usize,
}
impl Default for Program {
    fn default() -> Self {
        Self {
            steps: Vec::new(),
            public: 0,
            private: 0,
            cells: 1,
        }
    }
}
impl Program {
    pub fn public_inputs(&self) -> usize {
        self.public
    }
    pub fn private_inputs(&self) -> usize {
        self.private
    }
    pub fn state_cells(&self) -> usize {
        self.cells
    }
    pub fn len(&self) -> usize {
        self.steps.len()
    }
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }
    pub(crate) fn height(&self) -> usize {
        (self.len() + 1).next_power_of_two().max(128)
    }
}
fn reg(s: &str) -> Result<usize> {
    let idx: usize = s
        .strip_prefix("acc")
        .or_else(|| s.strip_prefix('r'))
        .context("expected r0..r7")?
        .parse()?;
    ensure!(idx < 8, "register out of bounds");
    Ok(idx)
}
fn arg(s: &str, p: &mut Program) -> Result<Operand> {
    if let Some(i) = s.strip_prefix("pub") {
        let i: usize = i.parse()?;
        ensure!(i < MAX_PUBLIC, "too many public inputs");
        p.public = p.public.max(i + 1);
        Ok(Operand::Public(i))
    } else if let Some(i) = s.strip_prefix("priv") {
        let i: usize = i.parse()?;
        ensure!(i < MAX_PRIVATE, "too many private inputs");
        p.private = p.private.max(i + 1);
        Ok(Operand::Private(i))
    } else if let Some(i) = s.strip_prefix("caller") {
        let i: usize = i.parse()?;
        ensure!(i < 8, "caller index out of bounds");
        Ok(Operand::Environment(i))
    } else if let Some(i) = ["slot_lo", "slot_hi", "height_lo", "height_hi"]
        .iter()
        .position(|&name| name == s)
    {
        Ok(Operand::Environment(8 + i))
    } else if s.starts_with('r') || s.starts_with("acc") {
        Ok(Operand::Reg(reg(s)?))
    } else {
        Ok(Operand::Imm(field(s.parse()?)?))
    }
}
fn cell(p: &mut Program, index: &str) -> Result<usize> {
    let cell: usize = index.parse()?;
    ensure!(cell < STATE_CELLS, "state cell outside 0..4");
    p.cells = p.cells.max(cell + 1);
    Ok(STATE + cell)
}
/// A resolved callee shares the caller's registers, input layout and state cell.
pub fn compile(src: &str, resolve: &impl Fn(Id) -> Result<Program>) -> Result<Program> {
    ensure!(src.len() <= MAX_SOURCE, "template exceeds source limit");
    let mut p = Program::default();
    let mut labels = BTreeMap::new();
    let mut jumps = Vec::new();
    let mut halted = false;
    let mut chunk = None;
    for (line_no, line) in src.lines().enumerate() {
        let line = line
            .split(['#', ';'])
            .next()
            .unwrap_or("")
            .trim()
            .replace(',', " ");
        let words: Vec<_> = line.split_whitespace().collect();
        if words.is_empty() {
            continue;
        }
        (|| -> Result<()> {
            ensure!(!halted, "code follows HALT");
            if let [l] = words.as_slice()
                && let Some(l) = l.strip_suffix(':')
            {
                crate::types::valid_name(l)?;
                ensure!(
                    labels.insert(l.to_string(), p.len()).is_none(),
                    "duplicate label"
                );
                return Ok(());
            }
            let op = words[0].to_ascii_uppercase();
            let args = &words[1..];
            let step = match (op.as_str(), args) {
                ("LOAD", [d, a]) => {
                    let a = arg(a, &mut p)?;
                    Step::Math(Math::Load, reg(d)?, a, 0)
                }
                ("ADD" | "MUL" | "SUB" | "FOLD", [d, a, b]) => {
                    let op = match op.as_str() {
                        "ADD" => Math::Add,
                        "MUL" => Math::Mul,
                        "SUB" => Math::Sub,
                        _ => Math::Fold,
                    };
                    Step::Math(op, reg(d)?, arg(a, &mut p)?, reg(b)?)
                }
                ("ACCUMULATE", [d, a]) => Step::Math(Math::Accumulate, reg(d)?, arg(a, &mut p)?, 0),
                ("READ", [d]) => Step::Math(Math::Load, reg(d)?, Operand::Reg(STATE), 0),
                ("READ", [d, n]) => {
                    Step::Math(Math::Load, reg(d)?, Operand::Reg(cell(&mut p, n)?), 0)
                }
                ("WRITE", [a]) => Step::Math(Math::Load, STATE, arg(a, &mut p)?, 0),
                ("WRITE", [n, a]) => Step::Math(Math::Load, cell(&mut p, n)?, arg(a, &mut p)?, 0),
                ("ASSERT", [a, b]) => Step::Assert(reg(a)?, arg(b, &mut p)?),
                ("JUMP", [flag, label]) => {
                    jumps.push((p.len(), label.to_string()));
                    Step::Jump(reg(flag)?, 0)
                }
                ("RANGE_CHECK", [a, n]) => {
                    let bits: usize = n.parse()?;
                    ensure!((1..=63).contains(&bits), "range width must be 1..63");
                    let source = reg(a)?;
                    // Eight bits per row. The last row takes what is left and
                    // passes nothing on.
                    let rows = bits.div_ceil(8);
                    for row in 0..rows - 1 {
                        p.steps
                            .push(Step::Range(if row == 0 { source } else { TEMP }, 8, true));
                    }
                    let last = (bits - 8 * (rows - 1)) as u8;
                    Step::Range(if rows == 1 { source } else { TEMP }, last, false)
                }
                ("POSEIDON", []) => {
                    p.steps.push(Step::Poseidon(Round::Initial));
                    p.steps
                        .extend(INITIAL.into_iter().map(|c| Step::Poseidon(Round::Full(c))));
                    p.steps.extend(
                        INTERNAL
                            .into_iter()
                            .map(|c| Step::Poseidon(Round::Partial(c))),
                    );
                    p.steps
                        .extend(FINAL.into_iter().map(|c| Step::Poseidon(Round::Full(c))));
                    return Ok(());
                }
                ("TEMPLATE_CALL", [id]) => {
                    let callee = resolve(id.parse()?)?;
                    p.public = p.public.max(callee.public);
                    p.private = p.private.max(callee.private);
                    p.cells = p.cells.max(callee.cells);
                    p.steps.extend(callee.steps);
                    return Ok(());
                }
                ("CHUNK_START", []) => {
                    ensure!(chunk.replace(p.len()).is_none(), "nested chunk");
                    return Ok(());
                }
                ("CHUNK_END", []) => {
                    let start = chunk.take().context("unmatched CHUNK_END")?;
                    ensure!(p.len() - start <= 100, "explicit chunk exceeds 100 steps");
                    return Ok(());
                }
                ("HALT", []) => {
                    halted = true;
                    return Ok(());
                }
                _ => bail!("unknown instruction or invalid operands"),
            };
            p.steps.push(step);
            Ok(())
        })()
        .with_context(|| format!("line {} ({line})", line_no + 1))?;
        ensure!(p.len() <= MAX_STEPS, "expanded program too large");
    }
    ensure!(
        chunk.is_none() && halted && !p.is_empty(),
        "expected a nonempty program ending in HALT with closed chunks"
    );
    for (pc, name) in jumps {
        let target = *labels
            .get(&name)
            .with_context(|| format!("unknown label {name}"))?;
        ensure!(target > pc, "JUMP requires a forward label");
        if let Step::Jump(_, skip) = &mut p.steps[pc] {
            *skip = target - pc - 1
        }
    }
    Ok(p)
}

#[derive(Default)]
pub(crate) struct Machine {
    pub regs: [F; REGS],
    pub skip: usize,
}
impl Machine {
    pub fn step(
        &mut self,
        step: &Step,
        public: &[F],
        private: &[F],
        env: &[F; ENV_FIELDS],
    ) -> Result<Effect> {
        let mut effect = Effect::default();
        if self.skip > 0 {
            self.skip -= 1;
            return Ok(effect);
        }
        let read = |v: Operand| match v {
            Operand::Reg(i) => self.regs[i],
            Operand::Imm(x) => x,
            Operand::Private(i) => private[i],
            Operand::Public(i) => public[i],
            Operand::Environment(i) => env[i],
        };
        match *step {
            Step::Math(op, d, a, b) => {
                let a = read(a);
                let b = self.regs[b];
                let value = match op {
                    Math::Load => a,
                    Math::Add => a + b,
                    Math::Sub => a - b,
                    Math::Mul => a * b,
                    Math::Accumulate => self.regs[d] + a,
                    Math::Fold => self.regs[d] + a * b,
                };
                self.regs[d] = value;
                effect.val = value;
            }
            Step::Assert(b, a) => ensure!(self.regs[b] == read(a), "template assertion failed"),
            Step::Jump(flag, n) => {
                let f = self.regs[flag];
                ensure!(f == F::ZERO || f == F::ONE, "jump flag must be boolean");
                if f == F::ONE {
                    self.skip = n
                }
            }
            Step::Range(source, bits, more) => {
                let x = self.regs[source].as_canonical_u64();
                let low = if more {
                    x & 0xff
                } else {
                    ensure!(
                        forging_ranges() || x >> bits == 0,
                        "template range check failed"
                    );
                    x
                };
                // An honest top limb is below four. A forged one keeps the excess.
                effect.limbs = std::array::from_fn(|j| {
                    let limb = low >> (2 * j);
                    F::from_u64(if j == 3 { limb } else { limb & 3 })
                });
                if more {
                    let rest = F::from_u64(x >> 8);
                    self.regs[TEMP] = rest;
                    effect.val = rest;
                }
            }
            Step::Poseidon(round) => {
                let x = std::array::from_fn(|i| self.regs[i]);
                self.regs[..8].copy_from_slice(&round.apply(x));
            }
        }
        Ok(effect)
    }
}
