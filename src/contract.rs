//! The contract VM. Every validator executes contracts directly over unsigned
//! 128-bit integers. Control flow only moves forward, so a call executes each
//! instruction at most once and always terminates.
use std::collections::BTreeMap;

use anyhow::{Context, Result, bail, ensure};

use crate::types::{Id, valid_name};

pub const REGISTERS: usize = 16;
pub const MAX_INSTRUCTIONS: usize = 4096;
pub const MAX_ARGS: usize = 16;
pub const MAX_DEPOSITS: usize = 4;
/// Call accounts, including the sender at index 0.
pub const MAX_ACCOUNTS: usize = 4;
pub const MAX_EVENTS: usize = 16;
pub const MAX_PAYOUTS: usize = 16;

pub const INVOKE_GAS: u64 = 21_000;
pub const DEPOSIT_GAS: u64 = 2_500;
pub const STEP_GAS: u64 = 2;
pub const HEAVY_GAS: u64 = 20;
pub const LOAD_GAS: u64 = 400;
pub const STORE_GAS: u64 = 2_500;
pub const PAY_GAS: u64 = 2_500;
pub const EMIT_GAS: u64 = 100;
pub const CALL_GAS: u64 = 2_500;
/// The outermost call and up to three nested ones.
pub const MAX_CALL_DEPTH: usize = 4;
/// Registers passed to a callee as its arguments and filled with its results.
pub const CALL_WORDS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operand {
    Reg(u8),
    Imm(u128),
    Arg(u8),
    DepositAsset(u8),
    DepositAmount(u8),
    Height,
    Time,
    AccountHigh(u8),
    AccountLow(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Lt,
    Le,
    Eq,
    Min,
    Max,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Hash,
    MulDiv,
}
impl Op {
    fn gas(self) -> u64 {
        match self {
            Self::Div | Self::Mod | Self::Hash | Self::MulDiv => HEAVY_GAS,
            _ => STEP_GAS,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Instruction {
    Load(u8, Operand),
    Binary(Op, u8, Operand, Operand),
    MulDiv(u8, Operand, Operand, Operand),
    /// Continue at the target index if the operand is nonzero.
    Jump(Operand, usize),
    Assert(Operand, Operand),
    Require(Operand),
    Load128(u8, Option<u8>, Operand),
    Store128(Option<u8>, Operand, Operand),
    Pay(Operand, Operand, u8),
    Emit(Operand),
    /// Run another contract: its identifier halves, then a deposit asset and amount.
    Call(Operand, Operand, Operand, Operand),
    /// Read a private template's cell: the destination, a call account or
    /// None for a shared template, the template's identifier halves and the slot.
    Cell(u8, Option<u8>, Operand, Operand, Operand),
    Stop,
}

/// A compiled contract.
#[derive(Clone, Debug)]
pub struct Contract {
    pub(crate) code: Vec<Instruction>,
}
impl Contract {
    pub fn len(&self) -> usize {
        self.code.len()
    }
    pub fn is_empty(&self) -> bool {
        self.code.is_empty()
    }
}

fn register(word: &str) -> Result<u8> {
    let index: usize = word
        .strip_prefix('r')
        .context("expected a register r0..r15")?
        .parse()
        .context("expected a register r0..r15")?;
    ensure!(index < REGISTERS, "register outside r0..r15");
    Ok(index as u8)
}
fn indexed(word: &str, prefix: &str, limit: usize) -> Result<Option<u8>> {
    let Some(rest) = word.strip_prefix(prefix) else {
        return Ok(None);
    };
    let index: usize = rest
        .parse()
        .with_context(|| format!("invalid {prefix} index"))?;
    ensure!(index < limit, "{prefix}{index} is outside 0..{limit}");
    Ok(Some(index as u8))
}
fn operand(word: &str) -> Result<Operand> {
    let lower = word.to_ascii_lowercase();
    let w = lower.as_str();
    if w.starts_with('r') {
        return Ok(Operand::Reg(register(w)?));
    }
    if let Some(i) = indexed(w, "arg", MAX_ARGS)? {
        return Ok(Operand::Arg(i));
    }
    if let Some(i) = indexed(w, "dep_asset", MAX_DEPOSITS)? {
        return Ok(Operand::DepositAsset(i));
    }
    if let Some(i) = indexed(w, "dep_amount", MAX_DEPOSITS)? {
        return Ok(Operand::DepositAmount(i));
    }
    if let Some(rest) = w.strip_prefix("acct")
        && let Some((index, half)) = rest.split_once('_')
    {
        let index: usize = index.parse().context("invalid account index")?;
        ensure!(
            index < MAX_ACCOUNTS,
            "account index outside 0..{MAX_ACCOUNTS}"
        );
        return match half {
            "hi" => Ok(Operand::AccountHigh(index as u8)),
            "lo" => Ok(Operand::AccountLow(index as u8)),
            _ => bail!("expected acct{index}_hi or acct{index}_lo"),
        };
    }
    match w {
        "height" => Ok(Operand::Height),
        "time" => Ok(Operand::Time),
        _ => {
            ensure!(
                w.bytes().all(|b| b.is_ascii_digit()),
                "unknown operand {word}"
            );
            Ok(Operand::Imm(
                w.parse().context("constant exceeds 128 bits")?,
            ))
        }
    }
}
fn account_index(word: &str) -> Result<u8> {
    let index: usize = word.parse().context("expected an account index 0..3")?;
    ensure!(
        index < MAX_ACCOUNTS,
        "account index outside 0..{MAX_ACCOUNTS}"
    );
    Ok(index as u8)
}

/// Compile contract source. Labels resolve to forward instruction indices.
pub fn compile(src: &str) -> Result<Contract> {
    ensure!(
        src.len() <= crate::circuit::MAX_SOURCE,
        "contract exceeds source limit"
    );
    let mut code = Vec::new();
    let mut labels = BTreeMap::new();
    let mut jumps = Vec::new();
    let mut halted = false;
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
            if let [label] = words.as_slice()
                && let Some(label) = label.strip_suffix(':')
            {
                valid_name(label)?;
                ensure!(
                    labels.insert(label.to_owned(), code.len()).is_none(),
                    "duplicate label"
                );
                return Ok(());
            }
            let op = words[0].to_ascii_uppercase();
            let args = &words[1..];
            let binary = |op: Op, args: &[&str]| -> Result<Instruction> {
                let [d, a, b] = args else {
                    bail!("expected a destination register and two operands")
                };
                Ok(Instruction::Binary(
                    op,
                    register(d)?,
                    operand(a)?,
                    operand(b)?,
                ))
            };
            let instruction = match (op.as_str(), args) {
                ("HALT", []) => {
                    halted = true;
                    return Ok(());
                }
                ("LOAD", [d, a]) => Instruction::Load(register(d)?, operand(a)?),
                ("ADD", _) => binary(Op::Add, args)?,
                ("SUB", _) => binary(Op::Sub, args)?,
                ("MUL", _) => binary(Op::Mul, args)?,
                ("DIV", _) => binary(Op::Div, args)?,
                ("MOD", _) => binary(Op::Mod, args)?,
                ("LT", _) => binary(Op::Lt, args)?,
                ("LE", _) => binary(Op::Le, args)?,
                ("EQ", _) => binary(Op::Eq, args)?,
                ("MIN", _) => binary(Op::Min, args)?,
                ("MAX", _) => binary(Op::Max, args)?,
                ("AND", _) => binary(Op::And, args)?,
                ("OR", _) => binary(Op::Or, args)?,
                ("XOR", _) => binary(Op::Xor, args)?,
                ("SHL", _) => binary(Op::Shl, args)?,
                ("SHR", _) => binary(Op::Shr, args)?,
                ("HASH", _) => binary(Op::Hash, args)?,
                ("MULDIV", [d, a, b, c]) => {
                    Instruction::MulDiv(register(d)?, operand(a)?, operand(b)?, operand(c)?)
                }
                ("JUMP", [flag, label]) => {
                    jumps.push((code.len(), (*label).to_owned()));
                    Instruction::Jump(operand(flag)?, 0)
                }
                ("ASSERT", [a, b]) => Instruction::Assert(operand(a)?, operand(b)?),
                ("REQUIRE", [a]) => Instruction::Require(operand(a)?),
                ("SLOAD", [d, k]) => Instruction::Load128(register(d)?, None, operand(k)?),
                ("SSTORE", [k, a]) => Instruction::Store128(None, operand(k)?, operand(a)?),
                ("ALOAD", [d, i, k]) => {
                    Instruction::Load128(register(d)?, Some(account_index(i)?), operand(k)?)
                }
                ("ASTORE", [i, k, a]) => {
                    Instruction::Store128(Some(account_index(i)?), operand(k)?, operand(a)?)
                }
                ("PAY", [asset, amount, i]) => {
                    Instruction::Pay(operand(asset)?, operand(amount)?, account_index(i)?)
                }
                ("EMIT", [a]) => Instruction::Emit(operand(a)?),
                ("CALL", [high, low, asset, amount]) => Instruction::Call(
                    operand(high)?,
                    operand(low)?,
                    operand(asset)?,
                    operand(amount)?,
                ),
                ("ACELL", [d, i, high, low, slot]) => Instruction::Cell(
                    register(d)?,
                    Some(account_index(i)?),
                    operand(high)?,
                    operand(low)?,
                    operand(slot)?,
                ),
                ("SCELL", [d, high, low, slot]) => Instruction::Cell(
                    register(d)?,
                    None,
                    operand(high)?,
                    operand(low)?,
                    operand(slot)?,
                ),
                ("STOP", []) => Instruction::Stop,
                _ => bail!("unknown instruction or invalid operands"),
            };
            code.push(instruction);
            ensure!(code.len() <= MAX_INSTRUCTIONS, "contract is too long");
            Ok(())
        })()
        .with_context(|| format!("line {} ({line})", line_no + 1))?;
    }
    ensure!(
        halted && !code.is_empty(),
        "expected a nonempty contract ending in HALT"
    );
    for (pc, name) in jumps {
        let target = *labels
            .get(&name)
            .with_context(|| format!("unknown label {name}"))?;
        ensure!(target > pc, "JUMP requires a forward label");
        if let Instruction::Jump(_, to) = &mut code[pc] {
            *to = target;
        }
    }
    Ok(Contract { code })
}

/// Ledger values visible to a call.
pub struct Env<'a> {
    pub args: &'a [u128],
    /// Asset number and amount of each deposit, already credited to the contract.
    pub deposits: &'a [(u64, u128)],
    /// The sender followed by the accounts the transaction names.
    pub accounts: &'a [Id],
    pub height: u64,
    pub time: u64,
}

/// Storage and token access provided by the ledger. `None` selects the
/// contract's global keys and `Some(i)` the keys of call account i.
pub trait Host {
    fn load(&mut self, account: Option<usize>, key: u128) -> Result<u128>;
    fn store(&mut self, account: Option<usize>, key: u128, value: u128) -> Result<()>;
    fn pay(&mut self, asset: u128, amount: u128, account: usize) -> Result<()>;
    /// Read cell `slot` that call account i holds under an account template,
    /// or a shared template's cell when `account` is None. Contracts cannot
    /// write cells. Only private calls with valid proofs change them.
    fn cell(&mut self, template: Id, account: Option<usize>, slot: u64) -> Result<u64>;
    /// Run another contract with at most `gas`, after moving the deposit to it.
    fn call(
        &mut self,
        contract: Id,
        args: [u128; CALL_WORDS],
        deposit: Option<(u128, u128)>,
        gas: u64,
    ) -> Execution;
}
/// The 32-byte identifier whose big-endian halves are `high` and `low`.
pub fn id_from_words(high: u128, low: u128) -> Id {
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(&high.to_be_bytes());
    bytes[16..].copy_from_slice(&low.to_be_bytes());
    Id(bytes)
}
/// The big-endian halves of an identifier, as `CALL`, `ACELL` and `SCELL` take them.
pub fn id_words(id: Id) -> [u128; 2] {
    [
        u128::from_be_bytes(id.0[..16].try_into().expect("16 bytes")),
        u128::from_be_bytes(id.0[16..].try_into().expect("16 bytes")),
    ]
}

/// The gas a call consumed and its result. A failed call keeps its gas.
pub struct Execution {
    pub gas_used: u64,
    pub result: Result<Vec<u128>>,
}

/// Both paths share decoding, gas, control, host effects and error messages.
/// A symbolic word only has to be opened at a public boundary.
pub(crate) trait Arithmetic {
    type Word: Copy + From<u128>;
    fn open(&self, word: Self::Word) -> Result<u128>;
    fn apply(
        &self,
        op: Op,
        a: Self::Word,
        b: Self::Word,
        c: Self::Word,
    ) -> Result<Option<Self::Word>>;
}

impl Op {
    pub(crate) fn native(self, a: u128, b: u128, c: u128) -> Option<u128> {
        Some(match self {
            Self::Add => a.checked_add(b)?,
            Self::Sub => a.checked_sub(b)?,
            Self::Mul => a.checked_mul(b)?,
            Self::Div => a.checked_div(b)?,
            Self::Mod => a.checked_rem(b)?,
            Self::MulDiv => mul_div(a, b, c)?,
            Self::Lt => u128::from(a < b),
            Self::Le => u128::from(a <= b),
            Self::Eq => u128::from(a == b),
            Self::Min => a.min(b),
            Self::Max => a.max(b),
            Self::And => a & b,
            Self::Or => a | b,
            Self::Xor => a ^ b,
            Self::Shl => u32::try_from(b)
                .ok()
                .and_then(|n| a.checked_shl(n))
                .unwrap_or(0),
            Self::Shr => u32::try_from(b)
                .ok()
                .and_then(|n| a.checked_shr(n))
                .unwrap_or(0),
            Self::Hash => hash_words(a, b),
        })
    }
    fn failure(self) -> &'static str {
        match self {
            Self::Add => "addition overflow",
            Self::Sub => "subtraction underflow",
            Self::Mul => "multiplication overflow",
            Self::Div | Self::Mod => "division by zero",
            Self::MulDiv => "MULDIV by zero or overflow",
            _ => "invalid arithmetic failure",
        }
    }
}

struct Native;
impl Arithmetic for Native {
    type Word = u128;
    fn open(&self, v: u128) -> Result<u128> {
        Ok(v)
    }
    fn apply(&self, op: Op, a: u128, b: u128, c: u128) -> Result<Option<u128>> {
        Ok(op.native(a, b, c))
    }
}

pub fn run(contract: &Contract, env: &Env<'_>, host: &mut impl Host, gas_limit: u64) -> Execution {
    run_with(contract, env, host, gas_limit, &Native)
}

pub(crate) fn run_with<A: Arithmetic>(
    contract: &Contract,
    env: &Env<'_>,
    host: &mut impl Host,
    gas_limit: u64,
    backend: &A,
) -> Execution {
    let mut gas = 0u64;
    let result = execute(contract, env, host, gas_limit, &mut gas, backend);
    Execution {
        gas_used: gas.min(gas_limit),
        result,
    }
}

fn execute<A: Arithmetic>(
    contract: &Contract,
    env: &Env<'_>,
    host: &mut impl Host,
    gas_limit: u64,
    gas: &mut u64,
    backend: &A,
) -> Result<Vec<u128>> {
    let mut regs = [A::Word::from(0); REGISTERS];
    let mut events = Vec::new();
    let mut payouts = 0usize;
    let mut pc = 0usize;
    let account_word = |index: u8, high: bool| -> Result<u128> {
        let id = env
            .accounts
            .get(usize::from(index))
            .with_context(|| format!("call has no account {index}"))?;
        let half: [u8; 16] = if high {
            id.0[..16].try_into().expect("16 bytes")
        } else {
            id.0[16..].try_into().expect("16 bytes")
        };
        Ok(u128::from_be_bytes(half))
    };
    let account = |index: u8| -> Result<usize> {
        let index = usize::from(index);
        ensure!(index < env.accounts.len(), "call has no account {index}");
        Ok(index)
    };
    while let Some(instruction) = contract.code.get(pc) {
        let word = |regs: &[A::Word; REGISTERS], v: Operand| -> Result<A::Word> {
            Ok(A::Word::from(match v {
                Operand::Reg(i) => return Ok(regs[usize::from(i)]),
                Operand::Imm(x) => x,
                Operand::Arg(i) => *env
                    .args
                    .get(usize::from(i))
                    .with_context(|| format!("missing argument {i}"))?,
                Operand::DepositAsset(i) => env
                    .deposits
                    .get(usize::from(i))
                    .map_or(0, |d| u128::from(d.0)),
                Operand::DepositAmount(i) => env.deposits.get(usize::from(i)).map_or(0, |d| d.1),
                Operand::Height => u128::from(env.height),
                Operand::Time => u128::from(env.time),
                Operand::AccountHigh(i) => account_word(i, true)?,
                Operand::AccountLow(i) => account_word(i, false)?,
            }))
        };
        let read = |regs: &[A::Word; REGISTERS], v| backend.open(word(regs, v)?);
        let cost = match instruction {
            Instruction::Binary(op, ..) => op.gas(),
            Instruction::MulDiv(..) => HEAVY_GAS,
            Instruction::Load128(..) | Instruction::Cell(..) => LOAD_GAS,
            Instruction::Store128(..) => STORE_GAS,
            Instruction::Pay(..) => PAY_GAS,
            Instruction::Emit(..) => EMIT_GAS,
            Instruction::Call(..) => CALL_GAS,
            _ => STEP_GAS,
        };
        *gas = gas.saturating_add(cost);
        ensure!(*gas <= gas_limit, "out of gas");
        let mut next = pc + 1;
        let fail = |reason: &str| anyhow::anyhow!("{reason} at instruction {pc}");
        match *instruction {
            Instruction::Load(d, a) => regs[usize::from(d)] = word(&regs, a)?,
            Instruction::Binary(op, d, a, b) => {
                regs[usize::from(d)] = backend
                    .apply(op, word(&regs, a)?, word(&regs, b)?, A::Word::from(0))?
                    .ok_or_else(|| fail(op.failure()))?;
            }
            Instruction::MulDiv(d, a, b, c) => {
                regs[usize::from(d)] = backend
                    .apply(
                        Op::MulDiv,
                        word(&regs, a)?,
                        word(&regs, b)?,
                        word(&regs, c)?,
                    )?
                    .ok_or_else(|| fail(Op::MulDiv.failure()))?;
            }
            Instruction::Jump(flag, to) => {
                if read(&regs, flag)? != 0 {
                    next = to;
                }
            }
            Instruction::Assert(a, b) => {
                ensure!(read(&regs, a)? == read(&regs, b)?, fail("assertion failed"));
            }
            Instruction::Require(a) => {
                ensure!(read(&regs, a)? != 0, fail("requirement failed"));
            }
            Instruction::Load128(d, owner, key) => {
                let owner = owner.map(&account).transpose()?;
                regs[usize::from(d)] = A::Word::from(host.load(owner, read(&regs, key)?)?);
            }
            Instruction::Store128(owner, key, value) => {
                let owner = owner.map(&account).transpose()?;
                host.store(owner, read(&regs, key)?, read(&regs, value)?)?;
            }
            Instruction::Pay(asset, amount, to) => {
                payouts += 1;
                ensure!(payouts <= MAX_PAYOUTS, fail("too many payouts"));
                let amount = read(&regs, amount)?;
                ensure!(amount > 0, fail("payout must be positive"));
                host.pay(read(&regs, asset)?, amount, account(to)?)?;
            }
            Instruction::Emit(a) => {
                ensure!(events.len() < MAX_EVENTS, fail("too many events"));
                events.push(read(&regs, a)?);
            }
            Instruction::Call(high, low, asset, amount) => {
                let callee = id_from_words(read(&regs, high)?, read(&regs, low)?);
                let amount = read(&regs, amount)?;
                let deposit = (amount > 0)
                    .then(|| read(&regs, asset).map(|asset| (asset, amount)))
                    .transpose()?;
                let mut args = [0u128; CALL_WORDS];
                for (arg, &v) in args.iter_mut().zip(&regs) {
                    *arg = backend.open(v)?;
                }
                let nested = host.call(callee, args, deposit, gas_limit - *gas);
                *gas = gas.saturating_add(nested.gas_used);
                ensure!(*gas <= gas_limit, "out of gas");
                // A failed callee fails the whole call.
                let results = nested
                    .result
                    .map_err(|e| e.context(format!("contract call at instruction {pc}")))?;
                for (i, register) in regs[..CALL_WORDS].iter_mut().enumerate() {
                    *register = A::Word::from(results.get(i).copied().unwrap_or(0));
                }
            }
            Instruction::Cell(d, owner, high, low, slot) => {
                let owner = owner.map(&account).transpose()?;
                let template = id_from_words(read(&regs, high)?, read(&regs, low)?);
                let slot = u64::try_from(read(&regs, slot)?)
                    .map_err(|_| fail("template slot exceeds 64 bits"))?;
                regs[usize::from(d)] = A::Word::from(u128::from(host.cell(template, owner, slot)?));
            }
            Instruction::Stop => break,
        }
        pc = next;
    }
    Ok(events)
}

/// The first 16 bytes of a domain-separated BLAKE3 digest of two words.
pub fn hash_words(a: u128, b: u128) -> u128 {
    let mut h = blake3::Hasher::new_derive_key("Shera v4 contract hash");
    h.update(&a.to_le_bytes());
    h.update(&b.to_le_bytes());
    let digest = h.finalize();
    u128::from_le_bytes(digest.as_bytes()[..16].try_into().expect("16 bytes"))
}

const LOW: u128 = u64::MAX as u128;

/// ⌊a × b ÷ c⌋ with a 256-bit product, or None if c is zero or the quotient
/// does not fit in 128 bits.
pub fn mul_div(a: u128, b: u128, c: u128) -> Option<u128> {
    if c == 0 {
        return None;
    }
    if let Some(product) = a.checked_mul(b) {
        return Some(product / c);
    }
    let (high, low) = mul_wide(a, b);
    if high >= c {
        return None;
    }
    Some(div_wide(high, low, c))
}
fn mul_wide(a: u128, b: u128) -> (u128, u128) {
    let (a1, a0) = (a >> 64, a & LOW);
    let (b1, b0) = (b >> 64, b & LOW);
    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;
    let middle = (p00 >> 64) + (p01 & LOW) + (p10 & LOW);
    let low = (p00 & LOW) | (middle << 64);
    let high = p11 + (p01 >> 64) + (p10 >> 64) + (middle >> 64);
    (high, low)
}
/// Restoring division of (high, low) by c. Requires high < c.
fn div_wide(mut remainder: u128, low: u128, c: u128) -> u128 {
    let mut quotient = 0u128;
    for bit in (0..128).rev() {
        let carry = remainder >> 127;
        remainder = (remainder << 1) | ((low >> bit) & 1);
        quotient <<= 1;
        if carry == 1 || remainder >= c {
            remainder = remainder.wrapping_sub(c);
            quotient |= 1;
        }
    }
    quotient
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_bigint::BigUint;

    struct Memory {
        values: BTreeMap<(Option<usize>, u128), u128>,
        cells: BTreeMap<(Id, Option<usize>, u64), u64>,
        paid: Vec<(u128, u128, usize)>,
    }
    impl Host for Memory {
        fn load(&mut self, account: Option<usize>, key: u128) -> Result<u128> {
            Ok(*self.values.get(&(account, key)).unwrap_or(&0))
        }
        fn store(&mut self, account: Option<usize>, key: u128, value: u128) -> Result<()> {
            self.values.insert((account, key), value);
            Ok(())
        }
        fn pay(&mut self, asset: u128, amount: u128, account: usize) -> Result<()> {
            self.paid.push((asset, amount, account));
            Ok(())
        }
        fn cell(&mut self, template: Id, account: Option<usize>, slot: u64) -> Result<u64> {
            Ok(*self.cells.get(&(template, account, slot)).unwrap_or(&0))
        }
        fn call(
            &mut self,
            _: Id,
            args: [u128; CALL_WORDS],
            _: Option<(u128, u128)>,
            _: u64,
        ) -> Execution {
            // A stand-in callee that doubles its first argument.
            Execution {
                gas_used: 10,
                result: Ok(vec![args[0] * 2]),
            }
        }
    }
    fn memory() -> Memory {
        Memory {
            values: BTreeMap::new(),
            cells: BTreeMap::new(),
            paid: Vec::new(),
        }
    }
    fn env<'a>(args: &'a [u128], deposits: &'a [(u64, u128)], accounts: &'a [Id]) -> Env<'a> {
        Env {
            args,
            deposits,
            accounts,
            height: 7,
            time: 1_000,
        }
    }

    #[test]
    fn mul_div_matches_wide_arithmetic() {
        let samples = [
            0,
            1,
            2,
            997,
            u64::MAX as u128,
            u64::MAX as u128 + 1,
            u128::MAX / 997,
            u128::MAX / 2,
            u128::MAX - 1,
            u128::MAX,
        ];
        for &a in &samples {
            for &b in &samples {
                for &c in &samples[1..] {
                    let exact = BigUint::from(a) * BigUint::from(b) / BigUint::from(c);
                    let expected = u128::try_from(exact).ok();
                    assert_eq!(mul_div(a, b, c), expected, "{a} {b} {c}");
                }
            }
        }
        assert_eq!(mul_div(5, 7, 0), None);
    }

    #[test]
    fn arithmetic_storage_payouts_and_forward_jumps() {
        let src = "
            # Swap-like arithmetic with a minimum output and per-account storage.
            LOAD r0 arg0
            MULDIV r1 r0 997 1000
            LE r2 arg1 r1
            REQUIRE r2
            SLOAD r3 5
            ADD r3 r3 r1
            SSTORE 5 r3
            ALOAD r4 0 9
            ADD r4 r4 1
            ASTORE 0 9 r4
            PAY dep_asset0 r1 0
            EMIT r1
            EQ r5 arg0 1000
            JUMP r5 done
            EMIT 1
            done:
            EMIT height
            HALT
        ";
        let c = compile(src).unwrap();
        let accounts = [Id([1; 32])];
        let deposits = [(3, 1000)];
        let mut host = memory();
        let out = run(
            &c,
            &env(&[1000, 997], &deposits, &accounts),
            &mut host,
            100_000,
        );
        assert_eq!(out.result.unwrap(), vec![997, 7]);
        assert_eq!(host.values[&(None, 5)], 997);
        assert_eq!(host.values[&(Some(0), 9)], 1);
        assert_eq!(host.paid, vec![(3, 997, 0)]);
        let expected_gas = 2
            + HEAVY_GAS
            + 2
            + 2
            + LOAD_GAS
            + 2
            + STORE_GAS
            + LOAD_GAS
            + 2
            + STORE_GAS
            + PAY_GAS
            + EMIT_GAS
            + 2
            + 2
            + EMIT_GAS;
        assert_eq!(out.gas_used, expected_gas);

        let mut host = memory();
        let low = run(
            &c,
            &env(&[1000, 998], &deposits, &accounts),
            &mut host,
            100_000,
        );
        assert!(format!("{:#}", low.result.unwrap_err()).contains("requirement failed"));
        let mut host = memory();
        let starved = run(&c, &env(&[1000, 1], &deposits, &accounts), &mut host, 500);
        assert!(format!("{:#}", starved.result.unwrap_err()).contains("out of gas"));
        assert_eq!(starved.gas_used, 500);
        let mut host = memory();
        let missing = run(&c, &env(&[], &deposits, &accounts), &mut host, 100_000);
        assert!(missing.result.is_err());
    }

    #[test]
    fn compiler_rejects_backward_jumps_unknown_operands_and_unfinished_source() {
        assert!(compile("top:\nJUMP 1 top\nHALT\n").is_err());
        assert!(compile("LOAD r16 1\nHALT\n").is_err());
        assert!(compile("LOAD r0 arg16\nHALT\n").is_err());
        assert!(compile("ALOAD r0 4 1\nHALT\n").is_err());
        assert!(compile("LOAD r0 1\n").is_err());
        assert!(compile("LOAD r0 1\nHALT\nLOAD r0 2\n").is_err());
        assert!(compile("ADD r0 1\nHALT\n").is_err());
        assert!(compile("LOAD r0 340282366920938463463374607431768211456\nHALT\n").is_err());
        assert!(compile("JUMP 1 end\nend:\nHALT\n").is_ok());
    }

    #[test]
    fn calls_pass_registers_and_return_results() {
        let c = compile("LOAD r0 21\nCALL 0 1 0 0\nEMIT r0\nEMIT r1\nHALT\n").unwrap();
        let accounts = [Id([3; 32])];
        let mut host = memory();
        let out = run(&c, &env(&[], &[], &accounts), &mut host, 10_000);
        assert_eq!(out.result.unwrap(), vec![42, 0]);
        assert_eq!(out.gas_used, STEP_GAS + CALL_GAS + 10 + 2 * EMIT_GAS);
        assert_eq!(id_from_words(1, 2).0[15], 1);
        assert_eq!(id_from_words(1, 2).0[31], 2);
    }

    #[test]
    fn private_template_cells_read_like_storage() {
        let c = compile(
            "ACELL r0 1 2 3 9\nSCELL r1 2 3 9\nSCELL r2 2 4 9\nEMIT r0\nEMIT r1\nEMIT r2\nHALT\n",
        )
        .unwrap();
        let accounts = [Id([1; 32]), Id([4; 32])];
        let template = id_from_words(2, 3);
        assert_eq!(id_words(template), [2, 3]);
        let mut host = memory();
        host.cells.insert((template, Some(1), 9), 7);
        host.cells.insert((template, None, 9), 11);
        let out = run(&c, &env(&[], &[], &accounts), &mut host, 10_000);
        // Another template's cell is missing and reads as 0.
        assert_eq!(out.result.unwrap(), vec![7, 11, 0]);
        assert_eq!(out.gas_used, 3 * LOAD_GAS + 3 * EMIT_GAS);
        for src in [
            "ACELL r0 2 2 3 9\nHALT\n",
            "SCELL r0 2 3 18446744073709551616\nHALT\n",
        ] {
            let c = compile(src).unwrap();
            let mut host = memory();
            assert!(
                run(&c, &env(&[], &[], &accounts), &mut host, 10_000)
                    .result
                    .is_err(),
                "{src}"
            );
        }
        assert!(compile("ACELL r0 4 2 3 9\nHALT\n").is_err());
        assert!(compile("SCELL r0 2 3\nHALT\n").is_err());
    }

    #[test]
    fn checked_arithmetic_reverts() {
        let accounts = [Id([2; 32])];
        for src in [
            "SUB r0 0 1\nHALT\n",
            "MUL r0 340282366920938463463374607431768211455 2\nHALT\n",
            "DIV r0 1 0\nHALT\n",
            "PAY 0 0 0\nHALT\n",
            "ALOAD r0 1 0\nHALT\n",
        ] {
            let c = compile(src).unwrap();
            let mut host = memory();
            assert!(
                run(&c, &env(&[], &[], &accounts), &mut host, 10_000)
                    .result
                    .is_err(),
                "{src}"
            );
        }
        let c = compile("SHL r0 1 200\nSHR r1 8 3\nEMIT r0\nEMIT r1\nHALT\n").unwrap();
        let mut host = memory();
        let out = run(&c, &env(&[], &[], &accounts), &mut host, 10_000);
        assert_eq!(out.result.unwrap(), vec![0, 1]);
    }
}
