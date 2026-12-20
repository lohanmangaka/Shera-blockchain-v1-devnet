//! Shared instruction set. ROM entries are *data* committed once at deployment.
//! Transfer instructions expand to debit/credit pairs, each with one RAM port.
use super::*;
use std::collections::BTreeMap;

const START: usize = 0;
const IN: usize = 1;

const PAY: usize = 3;

const LOAD: usize = 5;
const ADD_OP: usize = 6;
const SUB: usize = 7;
const LT: usize = 8;
const LE: usize = 9;
const EQ: usize = 10;
const MIN: usize = 11;
const MAX: usize = 12;
const MULDIV: usize = 13;
const HASH_OP: usize = 14;
const JUMP: usize = 15;
const ASSERT: usize = 16;
const REQUIRE: usize = 17;
const READ: usize = 18;
const WRITE: usize = 19;
const AREAD: usize = 20;
const AWRITE: usize = 21;
const EMIT: usize = 22;
const STOP: usize = 23;
const MOD: usize = 24;
const AND: usize = 25;
const OR: usize = 26;
const XOR: usize = 27;
const SHL: usize = 28;
const SHR: usize = 29;
const CHECK: usize = 2;
const ENTER: usize = 4;
const CELL: usize = 30;
const ACELL: usize = 31;
const OPS: usize = 32;
const ZERO: V = V::Imm(0);
const REG: usize = 20 + OPS;
const SEL: usize = REG + 64;
const SOURCES: usize = 14; // 7 x 7 selectors for 46 sources
const ENTRY: usize = 1 + contract::MAX_DEPOSITS;
pub(super) const WORDS: usize = contract::MAX_ARGS + 2 * contract::MAX_DEPOSITS;
pub(super) const CHILD: usize = 43 + WORDS;
const DST: usize = SEL + 3 * SOURCES;
const X: usize = DST + 8;
const Y: usize = X + 4;
const Z: usize = Y + 4;
const RES: usize = Z + 4;
const OLD: usize = RES + 4;
const DIFF: usize = OLD + 4;
const REM: usize = DIFF + 4;
const TO: usize = REM + 4;
const CARRY: usize = TO + 4;
pub(super) const GASBITS: usize = CARRY + 10;
const ARGBITS: usize = GASBITS + 4;
const LIMITBITS: usize = ARGBITS + 5;
const FRAME: usize = LIMITBITS + 5;
const ANCESTORS: usize = FRAME + 1; // account 1, 2, 3
const DEPTH: usize = ANCESTORS + 3; // one hot
const GLOBAL: usize = DEPTH + 4; // transaction payout counter
const RETURNED: usize = GLOBAL + 1;
const HAS_RETURN: usize = RETURNED + 1; // prefix for first eight emitted words
const OWNER: usize = HAS_RETURN + 8;
const NEED: usize = OWNER + 4;
const MATCH: usize = NEED + 4;
const CLOCK: usize = MATCH + 8;
const REASONS: usize = CLOCK + 4;
const ASSET: usize = REASONS + 1;
const LAST_IN: usize = ASSET + 2;
const ABSENT: usize = LAST_IN + 2;
pub(super) const CPU: usize = ABSENT + 2;
pub(super) const ROM: usize = 23;

#[derive(Clone)]
pub(super) struct Inst {
    op: usize,
    d: usize,
    src: [V; 3],
    target: usize,
    cost: u64,
    need: usize,
    account: usize,
}
fn source(v: V) -> (usize, u128) {
    match v {
        V::Reg(r) => (1 + r as usize, 0),
        V::Imm(n) => (0, n),
        V::Arg(i) => (23 + i as usize, 0),
        V::DepositAsset(i) => (39 + 2 * i as usize, 0),
        V::DepositAmount(i) => (40 + 2 * i as usize, 0),
        V::AccountLow(i) => (17 + i as usize, 0),
        V::AccountHigh(_) => (0, 0),
        V::Height => (21, 0),
        V::Time => (22, 0),
    }
}
impl Inst {
    fn row(&self, id: u32, pc: usize) -> Row {
        let mut r = vec![
            F::from_u32(id),
            f(pc),
            f(self.op),
            f(self.d),
            f(self.target),
            F::from_u64(self.cost),
            f(self.need),
            f(self.account),
        ];
        for &v in &self.src {
            let (i, k) = source(v);
            r.push(f(i));
            put(&mut r, k)
        }
        r
    }
}

pub(super) fn compile(code: &Contract, count: usize) -> Result<Vec<Inst>> {
    let mut result = vec![];
    let mut pos = vec![];
    let mut emit = |op, d, a, b, c, target, cost| -> Result<()> {
        let src = [a, b, c];
        let mut need = 0;
        let mut account = if matches!(op, AREAD | AWRITE | ACELL | PAY) {
            target
        } else {
            0
        };
        for v in src {
            match v {
                V::Arg(i) => need = need.max(1 + usize::from(i)),
                V::Reg(_) | V::Imm(_) | V::Height | V::Time => {}
                V::AccountLow(i) | V::AccountHigh(i) => account = account.max(i as usize),
                V::DepositAsset(_) | V::DepositAmount(_) => {}
            }
        }
        result.push(Inst {
            op,
            d,
            src,
            target,
            account,
            cost,
            need,
        });
        Ok(())
    };
    emit(START, 0, ZERO, ZERO, ZERO, 0, contract::INVOKE_GAS)?;
    for i in 0..contract::MAX_DEPOSITS as u8 {
        emit(IN, 0, V::DepositAsset(i), V::DepositAmount(i), ZERO, 0, 0)?;
    }
    let mut pc = ENTRY;
    for ins in code.instructions() {
        pos.push(pc);
        let gas = ins.gas();
        let (op, d, a, b, c, to) = match *ins {
            I::Load(d, a) => (LOAD, d + 1, a, ZERO, ZERO, 0),
            I::Binary(op, d, a, b) => {
                let k = match op {
                    Op::Add => ADD_OP,
                    Op::Sub => SUB,
                    Op::Lt => LT,
                    Op::Le => LE,
                    Op::Eq => EQ,
                    Op::Min => MIN,
                    Op::Max => MAX,
                    Op::Hash => HASH_OP,
                    Op::Mul | Op::Div => MULDIV,
                    Op::Mod => MOD,
                    Op::And => AND,
                    Op::Or => OR,
                    Op::Xor => XOR,
                    Op::Shl => SHL,
                    Op::Shr => SHR,
                };
                match op {
                    Op::Mul => (k, d + 1, a, b, V::Imm(1), 0),
                    Op::Div | Op::Mod => (k, d + 1, a, V::Imm(1), b, 0),
                    _ => (k, d + 1, a, b, ZERO, 0),
                }
            }
            I::MulDiv(d, a, b, c) => (MULDIV, d + 1, a, b, c, 0),
            I::Jump(a, to) => (JUMP, 0, a, ZERO, ZERO, to),
            I::Require(a) => (REQUIRE, 0, a, ZERO, ZERO, 0),
            I::Assert(a, b) => (ASSERT, 0, a, b, ZERO, 0),
            I::Load128(d, None, k) => (READ, d + 1, k, ZERO, ZERO, 0),
            I::Load128(d, Some(i), k) => (AREAD, d + 1, k, ZERO, ZERO, i as usize),
            I::Store128(None, k, v) => (WRITE, 0, k, v, ZERO, 0),
            I::Store128(Some(i), k, v) => (AWRITE, 0, k, v, ZERO, i as usize),
            I::Pay(a, v, i) => (PAY, 0, a, v, ZERO, i as usize),
            I::Cell(d, owner, hi, lo, slot) => (
                if owner.is_some() { ACELL } else { CELL },
                d + 1,
                hi,
                lo,
                slot,
                owner.unwrap_or(0) as usize,
            ),
            I::Call(hi, lo, asset, amount) => {
                emit(CHECK, 0, lo, V::Imm(count as u128 + 1), hi, 0, gas)?;
                pc += 1;
                (ENTER, 0, lo, asset, amount, 0)
            }
            I::Emit(a) => (EMIT, 0, a, ZERO, ZERO, 0),
            I::Stop => (STOP, 0, ZERO, ZERO, ZERO, 0),
        };
        emit(
            op,
            d as usize,
            a,
            b,
            c,
            to,
            if op == ENTER { 0 } else { gas },
        )?;
        pc += 1;
    }
    pos.push(pc);
    emit(STOP, 0, ZERO, ZERO, ZERO, 0, 0)?;
    for i in 1..result.len() {
        if result[i].op == ENTER {
            match result[i].src[2] {
                V::Arg(j) => result[i - 1].need = result[i - 1].need.max(1 + j as usize),
                V::AccountHigh(j) | V::AccountLow(j) => {
                    result[i - 1].account = result[i - 1].account.max(j as usize)
                }
                _ => {}
            }
        }
    }
    for inst in &mut result {
        if inst.op == JUMP {
            inst.target = pos[inst.target]
        }
    }
    Ok(result)
}

pub(super) struct Image {
    pub rows: Vec<Row>,
    pub code: BTreeMap<u32, (usize, Vec<Inst>)>,
}
impl Image {
    pub fn new(contracts: &BTreeMap<u32, Contract>) -> Result<Self> {
        let mut rows = vec![];
        let mut code = BTreeMap::new();
        for (&id, c) in contracts {
            ensure!(
                id as usize == code.len() + 1,
                "contract handles are sequential from 1"
            );
            let ins = compile(c, contracts.len())?;
            let base = rows.len();
            ensure!(base + ins.len() <= MAX_ROM, "code segment limit");
            rows.extend(ins.iter().enumerate().map(|(pc, i)| i.row(id, pc)));
            code.insert(id, (base, ins));
        }
        Ok(Self { rows, code })
    }
}
fn participants(c: &Call) -> Result<[u32; 4]> {
    ensure!(
        c.accounts.len() < contract::MAX_ACCOUNTS && c.accounts.iter().all(|&n| n >= 1 << 31),
        "invalid participants"
    );
    let mut a = [c.sender, 0, 0, 0];
    a[1..1 + c.accounts.len()].copy_from_slice(&c.accounts);
    Ok(a)
}
pub(super) fn env(c: &Call) -> Result<[u128; WORDS]> {
    ensure!(
        c.sender >= 1 << 31
            && c.contract != 0
            && c.args.len() <= contract::MAX_ARGS
            && c.deposits.len() <= contract::MAX_DEPOSITS,
        "bad call"
    );
    participants(c)?;
    let mut v = [0; WORDS];
    v[..c.args.len()].copy_from_slice(&c.args);
    for (i, &(a, n)) in c.deposits.iter().enumerate() {
        ensure!(a > 0 && n > 0, "empty deposit");
        v[16 + 2 * i] = a.into();
        v[17 + 2 * i] = n;
    }
    Ok(v)
}
pub(super) fn public(
    ctx: Context,
    calls: &[Call],
    receipts: &[Receipt],
) -> Result<(Vec<Row>, Vec<Row>)> {
    ensure!(
        !calls.is_empty() && calls.len() == receipts.len() && calls.len() <= 1024,
        "batch size"
    );
    let mut headers = vec![];
    let mut effects = vec![];
    for (i, (c, r)) in calls.iter().zip(receipts).enumerate() {
        ensure!(
            r.gas <= c.gas
                && r.events.len() <= 16
                && effects.len() + r.events.len() + r.payments.len() <= MAX_CPU
                && (r.ok || (r.events.is_empty() && r.payments.is_empty())),
            "receipt"
        );
        let mut row = vec![
            F::ONE,
            f(i),
            F::from_u32(c.contract),
            F::from_u32(c.sender),
            F::from_u32(c.gas),
            F::from_bool(r.ok),
            F::from_u32(r.gas),
            f(c.args.len()),
            f(c.deposits.len()),
        ];
        row.extend(participants(c)?[1..].iter().copied().map(F::from_u32));
        row.extend(ctx.fields());
        headers.push(row);
        for (j, &x) in r.events.iter().enumerate() {
            let mut v = vec![F::ONE, f(i), F::ZERO, f(j), F::ZERO];
            put(&mut v, x);
            put(&mut v, 0);
            effects.push(v);
        }
        for (j, &(who, a, n)) in r.payments.iter().enumerate() {
            let mut v = vec![F::ONE, f(i), F::ONE, f(j), F::from_u32(who)];
            put(&mut v, a);
            put(&mut v, n);
            effects.push(v);
        }
    }
    Ok((headers, effects))
}

fn zero(r: &mut [F], col: usize, x: u128) {
    let sum: F = word(x).into_iter().sum();
    r[col] = F::from_bool(x == 0);
    r[col + 1] = inv(sum)
}
#[derive(Default)]
struct Frame {
    id: u32,
    accounts: [u32; 4],
    args: [u128; WORDS],
    argc: usize,
    deposits: usize,
    regs: [u128; 16],
    pc: usize,
    events: Vec<(usize, u128)>,
    payouts: usize,
    token: usize,
    child_row: usize,
}
pub(super) fn run(
    ctx: Context,
    t: &mut Tables,
    image: &Image,
    state: &mut Ledger,
    calls: &[Call],
) -> Result<Vec<Receipt>> {
    #[cfg(test)]
    ENTERED.with(|x| x.set(x.get() + 1));
    t.freq = vec![vec![F::ZERO]; image.rows.len()];
    let mut receipts = vec![];
    for (index, c) in calls.iter().enumerate() {
        t.reads.extend([F::ZERO; WORDS]);
        let mut current = Frame {
            id: c.contract,
            accounts: participants(c)?,
            args: env(c)?,
            argc: c.args.len(),
            deposits: c.deposits.len(),
            ..Default::default()
        };
        let mut stack = Vec::<Frame>::new();
        let mut gas = 0u64;
        let mut rec = Receipt::default();
        let begin = t.cpu.len();
        let ram = t.memory.len();
        let mut journal = BTreeMap::new();
        loop {
            ensure!(t.cpu.len() < MAX_CPU, "CPU row budget exceeded");
            let (base, code) = image
                .code
                .get(&current.id)
                .ok_or_else(|| anyhow!("unknown contract"))?;
            let pc = current.pc;
            let regs = &mut current.regs;
            let accounts = current.accounts;
            let inputs = current.args;
            let instr = &code[pc];
            let op = instr.op;
            t.freq[*base + pc][0] += F::ONE;
            let mut r = vec![F::ZERO; CPU];
            r[..17].copy_from_slice(&[
                F::ONE,
                f(t.cpu.len()),
                f(index),
                F::from_u32(current.id),
                F::from_u32(accounts[0]),
                F::from_u32(c.gas),
                F::from_u64(gas),
                F::ZERO,
                F::ZERO,
                F::ZERO,
                f(current.argc),
                f(current.deposits),
                f(pc),
                f(instr.target),
                F::from_u64(instr.cost),
                f(current.events.len()),
                f(current.payouts),
            ]);
            let owner = if matches!(op, PAY | AREAD | AWRITE | ACELL) {
                instr.target
            } else {
                0
            };
            let who = accounts[owner];
            r[FRAME] = f(current.token);
            r[ANCESTORS..DEPTH].copy_from_slice(
                &accounts[1..]
                    .iter()
                    .copied()
                    .map(F::from_u32)
                    .collect::<Vec<_>>(),
            );
            r[DEPTH + stack.len()] = F::ONE;
            r[GLOBAL] = f(rec.payments.len());
            r[OWNER + owner] = F::ONE;
            r[NEED + instr.account] = F::ONE;
            r[CLOCK..CLOCK + 4].copy_from_slice(&ctx.fields());
            r[19] = f(instr.need);
            r[20 + op] = F::ONE;
            for (j, &x) in regs.iter().enumerate() {
                store(&mut r, REG + 4 * j, x)
            }
            if instr.d != 0 {
                r[DST + (instr.d - 1) / 4] = F::ONE;
                r[DST + 4 + (instr.d - 1) % 4] = F::ONE
            }
            let [a, b, d] = std::array::from_fn(|j| {
                let (i, k) = source(instr.src[j]);

                let v = match i {
                    0 => k,
                    1..=16 => regs[i - 1],
                    17..=20 => accounts[i - 17] as u128,
                    21 => ctx.height.into(),
                    22 => ctx.time.into(),
                    _ => {
                        let j = i - 23;
                        if current.token == 0 {
                            t.reads[index * WORDS + j] += F::ONE
                        } else {
                            t.children[current.child_row][43 + j] += F::ONE
                        }
                        inputs[j]
                    }
                };
                if i > 0 {
                    r[SEL + j * SOURCES + (i - 1) / 7] = F::ONE;
                    r[SEL + j * SOURCES + 7 + (i - 1) % 7] = F::ONE
                }
                store(&mut r, X + j * 4, v);
                v
            });
            gas += instr.cost
                + if op == START {
                    contract::DEPOSIT_GAS * current.deposits as u64
                } else {
                    0
                };
            let oog = gas > u64::from(c.gas);
            r[CARRY + 7] = F::from_bool(oog);
            split(
                &mut r[GASBITS..GASBITS + 4],
                u128::from(u64::from(c.gas).wrapping_sub(gas) as u32),
            );
            gas = gas.min(u64::from(c.gas));
            r[7] = F::from_u64(gas);
            let missing = current.argc < instr.need;
            r[CARRY + 8] = F::from_bool(missing);
            bits(
                &mut r[ARGBITS..ARGBITS + 5],
                (32 + current.argc - instr.need) as u64 & 31,
            );
            let count = if matches!(op, EMIT | STOP) {
                current.events.len()
            } else {
                current.payouts
            };
            bits(&mut r[LIMITBITS..LIMITBITS + 5], count as u64);
            let optional = op == ENTER && d == 0;
            let mut fault = oog || (!optional && (missing || accounts[instr.account] == 0));
            let last_in = pc == current.deposits;
            r[LAST_IN] = F::from_bool(last_in);
            r[LAST_IN + 1] = inv(r[12] - r[11]);
            let mut next = if matches!(op, START | IN) && last_in {
                ENTRY
            } else {
                pc + 1
            };
            let mut out = 0;
            let mut diff = 0;
            let mut carry = false;
            match op {
                START | STOP | ENTER => {}
                CHECK => {
                    (diff, carry) = add(t, a, b, true);
                    fault |= a == 0 || !carry || d != 0 || stack.len() == 3;
                    for (j, z) in [current.id, accounts[0], accounts[1], accounts[2]]
                        .into_iter()
                        .enumerate()
                    {
                        let x = r[X] - F::from_u32(z);
                        r[MATCH + j * 2] = F::from_bool(x == F::ZERO);
                        r[MATCH + j * 2 + 1] = inv(x);
                        fault |= x == F::ZERO;
                    }
                }
                CELL | ACELL => {
                    let h = hash_op(t, a, b);
                    let k = hash_op(t, h, d);
                    store(&mut r, DIFF, h);
                    diff = h;
                    store(&mut r, REM, k);
                    let key = (u32::MAX, if op == ACELL { who } else { 0 }, k);
                    out = *state.get(&key).unwrap_or(&0);
                    store(&mut r, OLD, out);
                    fault |= d > u64::MAX as u128;
                    let mut event = vec![F::ZERO; ledger::MEM];
                    event[0] = F::ONE;
                    event[1] = F::from_u32(key.0);
                    event[2] = F::from_u32(key.1);
                    store(&mut event, 3, k);
                    event[7] = r[1] * F::TWO;
                    event[8] = r[2];
                    store(&mut event, 10, out);
                    store(&mut event, 14, out);
                    t.memory.push(event);
                }
                LOAD => out = a,
                JUMP => {
                    if a != 0 {
                        next = instr.target
                    }
                }
                REQUIRE => fault |= a == 0,
                EMIT => {
                    fault |= count == 16;
                    current.events.push((t.cpu.len(), a))
                }
                ADD_OP..=MAX | ASSERT => {
                    (diff, carry) = add(t, a, b, op != ADD_OP);
                    out = match op {
                        ADD_OP | SUB => {
                            fault |= carry;
                            diff
                        }
                        LT => carry as u128,
                        LE => (carry || a == b) as u128,
                        EQ => (a == b) as u128,
                        MIN => a.min(b),
                        MAX => a.max(b),
                        _ => {
                            fault |= a != b;
                            0
                        }
                    };
                }
                AND..=XOR => out = logic(t, a, b, op - AND),
                SHL | SHR => {
                    let power = logic(t, a, b, 3);
                    store(&mut r, OLD, power);
                    let (q, rem, ov) = if op == SHL {
                        wide(t, a, power, 1)
                    } else {
                        wide(t, a, 1, power)
                    };
                    diff = q;
                    carry = ov;
                    store(&mut r, REM, rem);
                    r[CARRY + 9] = F::from_bool(b >= 128);
                    out = if b >= 128 { 0 } else { q }
                }
                MULDIV | MOD => {
                    let (q, rem, ov) = wide(t, a, b, d);
                    fault |= d == 0 || ov;
                    carry = ov;
                    diff = q;
                    store(&mut r, REM, rem);
                    out = if op == MOD { rem } else { q };
                }
                HASH_OP => {
                    out = hash_op(t, a, b);
                }
                READ | WRITE | AREAD | AWRITE | IN | PAY => {
                    let transfer = matches!(op, IN | PAY);
                    let holder = if matches!(op, IN | AREAD | AWRITE) {
                        who
                    } else if transfer {
                        current.id
                    } else {
                        0
                    };
                    let key = (if transfer { 0 } else { current.id }, holder, a);
                    let old = *state.get(&key).unwrap_or(&0);
                    store(&mut r, OLD, old);
                    let mut new = old;
                    if transfer {
                        fault |= a == 0 || a > u64::MAX as u128;
                        (diff, carry) = add(t, old, b, true);
                        let dest = if op == IN { current.id } else { who };
                        let to = (0, dest, a);
                        let before = if to == key {
                            diff
                        } else {
                            *state.get(&to).unwrap_or(&0)
                        };
                        let (after, overflow) = add(t, before, b, false);
                        store(&mut r, TO, before);
                        store(&mut r, REM, after);
                        r[CARRY + 9] = F::from_bool(overflow);
                        fault |= carry || overflow || (op == PAY && (b == 0 || count == 16));
                        let mut event = vec![F::ZERO; ledger::MEM];
                        event[0] = F::ONE;
                        event[2] = F::from_u32(dest);
                        store(&mut event, 3, a);
                        event[7] = r[1] * F::TWO + F::ONE;
                        event[8] = r[2];
                        store(&mut event, 10, before);
                        store(&mut event, 14, after);
                        t.memory.push(event);
                        if to != key {
                            journal.entry(to).or_insert(before);
                            if after != 0 {
                                state.insert(to, after);
                            } else {
                                state.remove(&to);
                            }
                        }
                        new = diff;
                        if op == PAY {
                            current.payouts += 1;
                            rec.payments.push((who, a, b))
                        }
                    } else if op == WRITE || op == AWRITE {
                        new = b
                    } else {
                        out = old
                    }
                    let mut event = vec![F::ZERO; ledger::MEM];
                    event[0] = F::ONE;
                    event[1] = F::from_u32(key.0);
                    event[2] = F::from_u32(key.1);
                    store(&mut event, 3, a);
                    event[7] = r[1] * F::TWO;
                    event[8] = r[2];
                    store(&mut event, 10, old);
                    store(&mut event, 14, new);
                    t.memory.push(event);
                    journal.entry(key).or_insert(old);
                    if transfer && who == current.id {
                        new = old;
                    }
                    if new != 0 {
                        state.insert(key, new);
                    } else {
                        state.remove(&key);
                    }
                }
                _ => unreachable!(),
            }
            store(&mut r, DIFF, diff);
            store(&mut r, RES, out);
            r[CARRY] = F::from_bool(carry);
            zero(&mut r, ABSENT, accounts[instr.account].into());
            zero(&mut r, ASSET, a >> 64);
            zero(&mut r, CARRY + 1, a);
            zero(&mut r, CARRY + 3, if op == PAY { b } else { diff });
            zero(
                &mut r,
                CARRY + 5,
                if matches!(op, CELL | ACELL) {
                    d >> 64
                } else {
                    d
                },
            );
            if instr.d != 0 {
                regs[instr.d - 1] = out
            }
            let reasons = failure::<F, F>(&r);
            ensure!(
                (reasons != F::ZERO) == fault,
                "inconsistent fault at pc {pc}, opcode {op}"
            );
            r[REASONS] = inv(reasons);
            current.pc = next;
            r[17] = F::from_bool(fault);
            let terminal = fault || (op == STOP && stack.is_empty());
            r[18] = F::from_bool(terminal);
            if !terminal && op == ENTER {
                let mut args = [0; WORDS];
                args[..8].copy_from_slice(&regs[..8]);
                if d != 0 {
                    args[16] = b;
                    args[17] = d
                }
                let child_row = t.children.len();
                let mut row = vec![F::ONE, f(index), f(t.cpu.len() + 1)];
                for &v in args[..8].iter().chain(&args[16..18]) {
                    put(&mut row, v)
                }
                row.resize(CHILD, F::ZERO);
                t.children.push(row);
                let child = Frame {
                    child_row,
                    id: a as u32,
                    accounts: [current.id, accounts[0], accounts[1], accounts[2]],
                    args,
                    argc: 8,
                    deposits: usize::from(d != 0),
                    pc: if d != 0 { 1 } else { ENTRY },
                    token: t.cpu.len() + 1,
                    ..Default::default()
                };
                stack.push(std::mem::replace(&mut current, child));
            } else if !terminal && op == STOP {
                let mut parent = stack.pop().unwrap();
                t.cpu[current.token - 1][RETURNED] = F::ONE;
                parent.regs[..8].fill(0);
                for (i, &(at, value)) in current.events.iter().take(8).enumerate() {
                    t.cpu[at][RETURNED] = F::ONE;
                    r[HAS_RETURN + i] = F::ONE;
                    parent.regs[i] = value;
                }
                current = parent;
            }
            t.cpu.push(r);
            if terminal {
                rec.events = current.events.into_iter().map(|(_, v)| v).collect();
                rec.gas = gas as u32;
                rec.ok = !fault;
                if fault {
                    rec.events.clear();
                    rec.payments.clear();
                    for (k, x) in journal {
                        if x == 0 {
                            state.remove(&k);
                        } else {
                            state.insert(k, x);
                        }
                    }
                }
                break;
            }
        }
        for r in &mut t.cpu[begin..] {
            r[8] = F::from_bool(rec.ok);
            r[9] = F::from_u32(rec.gas)
        }
        for r in &mut t.memory[ram..] {
            r[9] = F::from_bool(rec.ok)
        }
        receipts.push(rec);
    }
    Ok(receipts)
}

// Every summand is a small non-negative integer. A single inverse
// witnesses the disjunction without multiplying all fault conditions.
fn failure<R: PrimeCharacteristicRing, T: Into<R> + Copy>(r: &[T]) -> R {
    let x = |i: usize| -> R { r[i].into() };
    let op = |i| x(i + 20);
    let unavailable = x(ABSENT);
    let mut bad = x(CARRY + 7) + (R::ONE - op(ENTER) * x(CARRY + 5)) * (x(CARRY + 8) + unavailable);
    bad += (op(ADD_OP) + op(SUB) + op(IN) + op(PAY) + op(MULDIV) + op(MOD)) * x(CARRY);
    bad += (op(IN) + op(PAY)) * (x(CARRY + 9) + x(CARRY + 1) + R::ONE - x(ASSET));
    bad += op(PAY) * x(CARRY + 3) + (op(PAY) + op(EMIT)) * x(LIMITBITS + 4);
    bad += (op(MULDIV) + op(MOD)) * x(CARRY + 5);
    bad += op(ASSERT) * (R::ONE - x(CARRY + 3)) + op(REQUIRE) * x(CARRY + 1);
    bad += (op(CELL) + op(ACELL)) * (R::ONE - x(CARRY + 5));
    let mut invalid = R::ONE - x(CARRY) + x(CARRY + 1) + (R::ONE - x(CARRY + 5)) + x(DEPTH + 3);
    for i in 0..4 {
        invalid += x(MATCH + i * 2)
    }
    bad + op(CHECK) * invalid
}

fn is_zero<AB: AirBuilder<F = F>>(
    b: &mut AB,
    x: AB::Expr,
    flag: AB::Var,
    inverse: AB::Var,
    on: AB::Var,
) {
    b.assert_zero(x.clone() * flag);
    b.assert_eq(x * inverse, on - flag)
}
pub(super) fn cpu<AB: InteractionBuilder<F = F>>(b: &mut AB, r: &[AB::Var], n: &[AB::Var]) {
    let on = r[0];
    let start = r[20 + START];
    let end = r[18];
    let fault = r[17];
    let ok = r[8];
    let op = |i: usize| r[20 + i];
    let e = |i: usize| -> AB::Expr { r[i].into() };
    let sum = |v: &[AB::Var]| -> AB::Expr { ext::<AB>(v).into_iter().sum() };
    for i in [0, 8, 17, 18, CARRY, CARRY + 7, CARRY + 8] {
        b.assert_bool(r[i])
    }
    for &v in &r[20..REG] {
        b.assert_bool(v)
    }
    b.assert_eq(sum(&r[20..REG]), on);
    b.assert_zero(end * (AB::Expr::ONE - on));
    b.when_first_row().assert_eq(on, start);
    b.when_first_row().assert_zero(r[1]);
    b.when_first_row().assert_zero(r[2]);
    b.when_last_row().assert_eq(on, end);
    b.when_transition()
        .assert_eq(on - end, n[0] - n[20 + START]);
    b.when_transition()
        .when(n[0])
        .assert_eq(n[1], r[1] + F::ONE);
    b.when_transition().when(n[0]).assert_eq(n[2], r[2] + end);
    b.when_transition().assert_zero(n[0] * (AB::Expr::ONE - on));
    for &v in &r[DEPTH..GLOBAL] {
        b.assert_bool(v)
    }
    b.assert_eq(sum(&r[DEPTH..GLOBAL]), on);
    b.when(start).assert_one(r[DEPTH]);
    for i in [6, 12, 15, 16, FRAME, GLOBAL] {
        b.when(start).assert_zero(r[i])
    }
    for &x in &r[REG..SEL] {
        b.when(start).assert_zero(x)
    }
    let mut header = vec![];
    for i in [2, 3, 4, 5, 8, 9, 10, 11] {
        header.push(e(i))
    }

    header.extend(ext::<AB>(&r[ANCESTORS..DEPTH]));
    header.extend(ext::<AB>(&r[CLOCK..CLOCK + 4]));
    bus(b, "header", header, start.into());
    for k in [OWNER, NEED] {
        for &v in &r[k..k + 4] {
            b.assert_bool(v)
        }
        b.assert_eq(sum(&r[k..k + 4]), on);
    }
    let required = r[NEED] * r[4]
        + r[NEED + 1] * r[ANCESTORS]
        + r[NEED + 2] * r[ANCESTORS + 1]
        + r[NEED + 3] * r[ANCESTORS + 2];
    is_zero(b, required, r[ABSENT], r[ABSENT + 1], on);
    let which = |k: usize| r[k + 1] + r[k + 2] * f(2) + r[k + 3] * f(3);
    b.assert_eq(
        which(OWNER),
        (op(PAY) + op(AREAD) + op(AWRITE) + op(ACELL)) * r[13],
    );
    let who = r[OWNER] * r[4]
        + r[OWNER + 1] * r[ANCESTORS]
        + r[OWNER + 2] * r[ANCESTORS + 1]
        + r[OWNER + 3] * r[ANCESTORS + 2];
    let mut rom = vec![e(3), e(12)];
    rom.push(r[20..REG].iter().enumerate().map(|(i, &v)| v * f(i)).sum());
    // A selector is a pair of one-hot indices or two all-zero groups
    // for a literal / absent destination. Both sums are constrained.
    let index = |b: &mut AB, s: &[AB::Var], split: usize| {
        for &v in s {
            b.assert_bool(v)
        }
        let (lo, hi) = s.split_at(split);
        let used = sum(lo);
        b.assert_bool(used.clone());
        b.assert_eq(used.clone(), sum(hi));
        let mut i = used;
        for (j, &v) in lo.iter().enumerate() {
            i += v * f(j * hi.len())
        }
        for (j, &v) in hi.iter().enumerate() {
            i += v * f(j)
        }
        i
    };
    rom.push(index(b, &r[DST..X], 4));
    for i in [13, 14, 19] {
        rom.push(e(i))
    }
    rom.push(which(NEED));
    for k in 0..3 {
        let s = &r[SEL + k * SOURCES..SEL + (k + 1) * SOURCES];
        let code = index(b, s, 7);
        rom.push(code.clone());
        // Sources 23..46 are immutable frame inputs. Source 22 sits
        // in the first column of the fourth selector group.
        let arg = s[3] * (AB::Expr::ONE - s[7]) + s[4] + s[5] + s[6];
        let mut request = vec![e(2), e(FRAME), code - f(23)];
        request.extend(ext::<AB>(&r[X + k * 4..X + k * 4 + 4]));
        bus(b, "argument", request, arg.clone());
        for j in 0..4 {
            let mut value = e(X + 4 * k + j) * (AB::Expr::ONE - arg.clone());
            for i in 0..16 {
                value -= s[i / 7] * s[7 + i % 7] * r[REG + 4 * i + j]
            }
            if j == 0 {
                value -= s[2] * s[9] * r[4];
                for i in 0..3 {
                    value -= s[2] * s[10 + i] * r[ANCESTORS + i]
                }
            }
            if j < 2 {
                value -= s[2] * s[13] * r[CLOCK + j] + s[3] * s[7] * r[CLOCK + 2 + j]
            }
            // The residual is the committed literal, zero for other sources.
            rom.push(value)
        }
    }
    bus(b, "rom", rom, on.into());
    let transfer = op(IN) + op(PAY);
    let cell = op(CELL) + op(ACELL);
    let storage = op(READ) + op(WRITE) + op(AREAD) + op(AWRITE);
    let read = op(READ) + op(AREAD) + cell.clone();
    let write = op(WRITE) + op(AWRITE);
    let sub = op(SUB)
        + op(LT)
        + op(LE)
        + op(EQ)
        + op(MIN)
        + op(MAX)
        + op(ASSERT)
        + op(IN)
        + op(PAY)
        + op(CHECK);
    let wide = op(MULDIV) + op(MOD);
    let add = sub.clone() + op(ADD_OP);
    let carry = r[CARRY];
    let az = r[CARRY + 1];
    let eq = r[CARRY + 3];
    let dz = r[CARRY + 5];
    is_zero(b, r[X + 2] + r[X + 3], r[ASSET], r[ASSET + 1], on);
    is_zero(b, sum(&r[X..Y]), az, r[CARRY + 2], on);
    is_zero(
        b,
        sum(&r[DIFF..REM]) + op(PAY) * (sum(&r[Y..Z]) - sum(&r[DIFF..REM])),
        eq,
        r[CARRY + 4],
        on,
    );
    is_zero(
        b,
        sum(&r[Z..RES]) - cell.clone() * (r[Z] + r[Z + 1]),
        dz,
        r[CARRY + 6],
        on,
    );
    for (j, i) in [3, 4, ANCESTORS, ANCESTORS + 1].into_iter().enumerate() {
        is_zero(
            b,
            op(CHECK) * (r[X] - r[i]),
            r[MATCH + 2 * j],
            r[MATCH + 2 * j + 1],
            op(CHECK),
        );
    }
    let mut m = vec![sub];
    for j in 0..4 {
        m.push(r[X + j] + transfer.clone() * (r[OLD + j] - r[X + j]))
    }
    m.extend(ext::<AB>(&r[Y..Z]));
    m.extend(ext::<AB>(&r[DIFF..REM]));
    m.push(carry.into());
    bus(b, "add", m, add);
    let mut credit = vec![AB::Expr::ZERO];
    credit.extend(ext::<AB>(&r[TO..CARRY]));
    credit.extend(ext::<AB>(&r[Y..Z]));
    credit.extend(ext::<AB>(&r[REM..TO]));
    credit.push(e(CARRY + 9));
    bus(b, "add", credit, transfer.clone());
    let mut credit = vec![AB::Expr::ZERO, op(IN) * r[3] + op(PAY) * who.clone()];
    credit.extend(ext::<AB>(&r[X..Y]));
    credit.extend([r[1] * F::TWO + F::ONE, e(2), e(8)]);
    credit.extend(ext::<AB>(&r[TO..CARRY]));
    credit.extend(ext::<AB>(&r[REM..TO]));
    bus(b, "memory", credit, transfer.clone());
    let shift = op(SHL) + op(SHR);
    let bit = op(AND) + op(OR) + op(XOR);
    for j in 0..4 {
        bus(
            b,
            "logic",
            vec![op(OR) + op(XOR) * F::TWO, e(X + j), e(Y + j), e(RES + j)],
            bit.clone(),
        );
    }
    let mut m = ext::<AB>(&r[Y..Z]);
    m.extend(ext::<AB>(&r[OLD..DIFF]));
    m.push(e(CARRY + 9));
    bus(b, "power", m, shift.clone());
    let mut m = ext::<AB>(&r[X..Y]);
    for j in 0..4 {
        m.push(wide.clone() * r[Y + j] + op(SHL) * r[OLD + j] + op(SHR) * f(usize::from(j == 0)))
    }
    for j in 0..4 {
        m.push(
            wide.clone() * r[Z + j]
                + op(SHR) * r[OLD + j]
                + (op(SHL) + wide.clone() * dz) * f(usize::from(j == 0)),
        )
    }
    m.extend(ext::<AB>(&r[DIFF..TO]));
    m.push(carry.into());
    bus(b, "wide", m, wide.clone() + shift.clone());
    let mut m = ext::<AB>(&r[X..Z]);
    m.extend(ext::<AB>(&r[RES..OLD]));
    bus(b, "hash", m, op(HASH_OP).into());

    let mut m = ext::<AB>(&r[X..Z]);
    m.extend(ext::<AB>(&r[DIFF..REM]));
    bus(b, "hash", m, cell.clone());
    let mut m = ext::<AB>(&r[DIFF..REM]);
    m.extend(ext::<AB>(&r[Z..RES]));
    m.extend(ext::<AB>(&r[REM..TO]));
    bus(b, "hash", m, cell.clone());
    let mut m = vec![
        storage.clone() * r[3] + cell.clone() * F::from_u32(u32::MAX),
        op(IN) * r[4] + (op(AREAD) + op(AWRITE) + op(ACELL)) * who.clone() + op(PAY) * r[3],
    ];
    for j in 0..4 {
        m.push(r[X + j] + cell.clone() * (r[REM + j] - r[X + j]))
    }
    m.extend([r[1] * F::TWO, e(2), e(8)]);
    m.extend(ext::<AB>(&r[OLD..DIFF]));
    for j in 0..4 {
        m.push(
            read.clone() * r[OLD + j] + write.clone() * r[Y + j] + transfer.clone() * r[DIFF + j],
        );
    }
    bus(b, "memory", m, transfer.clone() + storage + cell);
    let mut m = vec![
        e(2),
        op(PAY).into(),
        op(EMIT) * r[15] + op(PAY) * r[GLOBAL],
        op(PAY) * who,
    ];
    m.extend(ext::<AB>(&r[X..Z]));
    bus(b, "effects", m, (op(EMIT) * r[DEPTH] + op(PAY)) * ok);

    // Only a proved u32 result can be written. Full comparison and shift
    // results are zero-extended before entering a register.
    for j in 0..4 {
        let mut out = op(LOAD) * r[X + j]
            + (op(ADD_OP) + op(SUB) + op(MULDIV)) * r[DIFF + j]
            + op(MOD) * r[REM + j]
            + read.clone() * r[OLD + j];
        let delta = r[X + j] - r[Y + j];
        out += op(MIN) * (r[Y + j] + carry * delta.clone()) + op(MAX) * (r[X + j] - carry * delta);
        if j == 0 {
            out += op(LT) * carry + op(LE) * (carry + eq) + op(EQ) * eq
        }
        out += shift.clone() * (AB::Expr::ONE - r[CARRY + 9]) * r[DIFF + j];
        b.when(on - op(HASH_OP) - bit.clone())
            .assert_eq(r[RES + j], out);
    }
    let oog = r[CARRY + 7];
    let missing = r[CARRY + 8];
    let used = r[6] + r[14] + start * r[11] * F::from_u64(contract::DEPOSIT_GAS);
    bytes(b, &r[GASBITS..GASBITS + 4], on);
    let gas_diff = radix::<AB>(&r[GASBITS..GASBITS + 4]);
    b.assert_eq(r[5] - used.clone() + oog * F::from_u64(1 << 32), gas_diff);
    b.assert_eq(r[7], used.clone() + oog * (r[5] - used));
    let arg_diff = small::<AB>(b, &r[ARGBITS..ARGBITS + 5]);
    b.assert_eq(r[10] - r[19] + missing * f(32), arg_diff);
    let count = small::<AB>(b, &r[LIMITBITS..LIMITBITS + 5]);
    b.assert_eq(count, r[16] + (op(EMIT) + op(STOP)) * (r[15] - r[16]));
    b.assert_bool(r[CARRY + 9]);
    let bad = failure::<AB::Expr, _>(r);
    b.assert_eq(bad.clone() * r[REASONS], fault);
    b.assert_zero(bad * (AB::Expr::ONE - fault));
    let leave = op(STOP) * (on - r[DEPTH]) * (on - fault);
    let enter = op(ENTER) * (on - fault);
    b.assert_eq(end, fault + op(STOP) * r[DEPTH] * (on - fault));
    b.when(end).assert_eq(ok, AB::Expr::ONE - fault);
    b.when(end).assert_eq(r[9], r[7]);
    // A frame's timestamp is unique. A return looks up the saved caller
    // directly. Failed subtrees abort the root, consuming no continuations.
    let saved = |q: &[AB::Var], id: AB::Expr, pc: AB::Expr| {
        let mut v = vec![id, pc];
        for i in [3, 4, 10, 11, 15, 16]
            .into_iter()
            .chain(FRAME..GLOBAL)
            .chain(REG + 32..SEL)
        {
            v.push(q[i].into())
        }
        v
    };
    b.assert_bool(r[RETURNED]);
    bus(
        b,
        "frames",
        saved(r, r[1] + F::ONE, r[12] + F::ONE),
        -enter.clone() * r[RETURNED],
    );
    bus(b, "frames", saved(n, e(FRAME), n[12].into()), leave.clone());
    let mut event = vec![e(FRAME), e(15)];
    event.extend(ext::<AB>(&r[X..Y]));
    bus(b, "returns", event, -(op(EMIT) * r[RETURNED]));
    let take = r[LIMITBITS + 3] + r[LIMITBITS + 4];
    b.when(leave.clone()).assert_eq(
        sum(&r[HAS_RETURN..HAS_RETURN + 8]),
        r[15] + take * (AB::Expr::from_u8(8) - r[15]),
    );
    for j in 0..8 {
        let flag = r[HAS_RETURN + j];
        b.assert_bool(flag);
        if j > 0 {
            b.assert_zero(flag * (AB::Expr::ONE - r[HAS_RETURN + j - 1]))
        }
        let result = &n[REG + 4 * j..REG + 4 * j + 4];
        let mut v = vec![e(FRAME), AB::Expr::from_usize(j)];
        v.extend(ext::<AB>(result));
        bus(b, "returns", v, leave.clone() * flag);
        for &x in result {
            b.when(leave.clone())
                .assert_zero(x * (AB::Expr::ONE - flag))
        }
    }
    let mut child = b.when(enter.clone());
    child.assert_eq(n[FRAME], r[1] + F::ONE);
    child.assert_eq(n[3], r[X]);
    child.assert_eq(n[4], r[3]);
    child.assert_eq(n[10], f(8));
    child.assert_eq(n[11], AB::Expr::ONE - dz);
    child.assert_eq(n[12], dz * f(ENTRY - 1) + F::ONE);
    for i in [15, 16, DEPTH] {
        child.assert_zero(n[i])
    }
    for i in 0..3 {
        child.assert_eq(n[DEPTH + i + 1], r[DEPTH + i]);
        child.assert_eq(
            n[ANCESTORS + i],
            r[if i == 0 { 4 } else { ANCESTORS + i - 1 }],
        );
    }
    for &v in &n[REG..SEL] {
        child.assert_zero(v)
    }
    let mut args = vec![e(2), r[1] + F::ONE];
    args.extend(ext::<AB>(&r[REG..REG + 32]));
    for j in 0..4 {
        args.push(r[Y + j] * (AB::Expr::ONE - dz))
    }
    args.extend(ext::<AB>(&r[Z..Z + 4]));
    bus(b, "child-input", args, enter.clone());
    is_zero(b, r[12] - r[11], r[LAST_IN], r[LAST_IN + 1], on);
    let mut shared = b.when(on - end);
    for i in [5, 8, 9, CLOCK, CLOCK + 1, CLOCK + 2, CLOCK + 3] {
        shared.assert_eq(n[i], r[i])
    }
    shared.assert_eq(n[6], r[7]);
    shared.assert_eq(n[GLOBAL], r[GLOBAL] + op(PAY));
    let mut tr = b.when(on - end - enter - leave);
    for i in [3, 4, 10, 11].into_iter().chain(FRAME..GLOBAL) {
        tr.assert_eq(n[i], r[i])
    }
    tr.assert_eq(
        n[12],
        r[12]
            + F::ONE
            + (start + op(IN)) * r[LAST_IN] * (AB::Expr::from_usize(ENTRY - 1) - r[12])
            + op(JUMP) * (AB::Expr::ONE - az) * (r[13] - r[12] - F::ONE),
    );
    tr.assert_eq(n[15], r[15] + op(EMIT));
    tr.assert_eq(n[16], r[16] + op(PAY));
    for i in 0..64 {
        tr.assert_eq(
            n[REG + i],
            r[REG + i] + r[DST + i / 16] * r[DST + 4 + (i / 4) % 4] * (r[RES + i % 4] - r[REG + i]),
        );
    }
}
