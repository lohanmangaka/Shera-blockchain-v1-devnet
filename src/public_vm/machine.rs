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
const OPS: usize = 30;
const ZERO: V = V::Imm(0);
const REG: usize = 20 + OPS;
const ENV: usize = REG + 64; // 8 arguments, 2 deposits
const SEL: usize = ENV + 48;
const SOURCES: usize = 12; // 16 registers, 12 input words, sender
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
const LIMITBITS: usize = ARGBITS + 4;
pub(super) const CPU: usize = LIMITBITS + 5;
pub(super) const ROM: usize = 22;

#[derive(Clone)]
pub(super) struct Inst {
    op: usize,
    d: usize,
    src: [V; 3],
    target: usize,
    cost: u64,
    need: usize,
}
fn source(v: V) -> (usize, u128) {
    match v {
        V::Reg(r) => (1 + r as usize, 0),
        V::Imm(n) => (0, n),
        V::Arg(i) => (17 + i as usize, 0),
        V::DepositAsset(i) => (25 + 2 * i as usize, 0),
        V::DepositAmount(i) => (26 + 2 * i as usize, 0),
        V::AccountLow(0) => (29, 0),
        V::AccountHigh(0) => (0, 0),
        _ => unreachable!(),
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
        ];
        for &v in &self.src {
            let (i, k) = source(v);
            r.push(f(i));
            put(&mut r, k)
        }
        r
    }
}

pub(super) fn compile(code: &Contract) -> Result<Vec<Inst>> {
    let mut result = vec![];
    let mut pos = vec![];
    let mut emit = |op, d, a, b, c, target, cost| -> Result<()> {
        let src = [a, b, c];
        let mut need = 0;
        for v in src {
            match v {
                V::Arg(i) if i < 8 => need = need.max(1 + usize::from(i)),
                V::Reg(_) | V::Imm(_) | V::AccountLow(0) | V::AccountHigh(0) => {}
                V::DepositAsset(i) | V::DepositAmount(i) if i < 2 => {}
                _ => anyhow::bail!("unsupported operand {v:?}"),
            }
        }
        result.push(Inst {
            op,
            d,
            src,
            target,
            cost,
            need,
        });
        Ok(())
    };
    emit(START, 0, ZERO, ZERO, ZERO, 0, contract::INVOKE_GAS)?;
    for i in 0..2 {
        emit(IN, 0, V::DepositAsset(i), V::DepositAmount(i), ZERO, 0, 0)?;
    }
    let mut pc = 3;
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
            I::Load128(d, Some(0), k) => (AREAD, d + 1, k, ZERO, ZERO, 0),
            I::Store128(None, k, v) => (WRITE, 0, k, v, ZERO, 0),
            I::Store128(Some(0), k, v) => (AWRITE, 0, k, v, ZERO, 0),
            I::Pay(a, v, 0) => (PAY, 0, a, v, ZERO, 0),
            I::Emit(a) => (EMIT, 0, a, ZERO, ZERO, 0),
            I::Stop => (STOP, 0, ZERO, ZERO, ZERO, 0),
            _ => anyhow::bail!("unsupported {ins:?}"),
        };
        emit(op, d as usize, a, b, c, to, gas)?;
        pc += 1;
    }
    pos.push(pc);
    emit(STOP, 0, ZERO, ZERO, ZERO, 0, 0)?;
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
            ensure!(id != 0, "reserved contract");
            let ins = compile(c)?;
            let base = rows.len();
            rows.extend(ins.iter().enumerate().map(|(pc, i)| i.row(id, pc)));
            code.insert(id, (base, ins));
        }
        Ok(Self { rows, code })
    }
}
fn env(c: &Call) -> Result<[u128; 12]> {
    ensure!(
        c.sender != 0 && c.contract != 0 && c.args.len() <= 8 && c.deposits.len() <= 2,
        "bad call"
    );
    let mut v = [0; 12];
    v[..c.args.len()].copy_from_slice(&c.args);
    for (i, &(a, n)) in c.deposits.iter().enumerate() {
        ensure!(a > 0 && n > 0, "empty deposit");
        v[8 + 2 * i] = a.into();
        v[9 + 2 * i] = n;
    }
    Ok(v)
}
pub(super) fn public(calls: &[Call], receipts: &[Receipt]) -> Result<(Vec<Row>, Vec<Row>)> {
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
                && r.payments.len() <= 16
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
        for v in env(c)? {
            put(&mut row, v)
        }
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
pub(super) fn run(
    t: &mut Tables,
    image: &Image,
    state: &mut Ledger,
    calls: &[Call],
) -> Result<Vec<Receipt>> {
    t.freq = vec![vec![F::ZERO]; image.rows.len()];
    let mut receipts = vec![];
    for (index, c) in calls.iter().enumerate() {
        let inputs = env(c)?;
        let (base, code) = image
            .code
            .get(&c.contract)
            .ok_or_else(|| anyhow!("missing code"))?;
        let mut regs = [0u128; 16];
        let mut pc = 0;
        let mut gas = 0u64;
        let mut rec = Receipt::default();
        let begin = t.cpu.len();
        let ram = t.memory.len();
        let mut journal = BTreeMap::new();
        loop {
            ensure!(t.cpu.len() < 65534, "CPU row budget exceeded");
            let instr = &code[pc];
            let op = instr.op;
            t.freq[*base + pc][0] += F::ONE;
            let mut r = vec![F::ZERO; CPU];
            r[..17].copy_from_slice(&[
                F::ONE,
                f(t.cpu.len()),
                f(index),
                F::from_u32(c.contract),
                F::from_u32(c.sender),
                F::from_u32(c.gas),
                F::from_u64(gas),
                F::ZERO,
                F::ZERO,
                F::ZERO,
                f(c.args.len()),
                f(c.deposits.len()),
                f(pc),
                f(instr.target),
                F::from_u64(instr.cost),
                f(rec.events.len()),
                f(rec.payments.len()),
            ]);
            r[19] = f(instr.need);
            r[20 + op] = F::ONE;
            for (j, &x) in regs.iter().chain(&inputs).enumerate() {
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
                    17..=28 => inputs[i - 17],
                    _ => c.sender as u128,
                };
                if i > 0 {
                    r[SEL + j * SOURCES + (i - 1) / 7] = F::ONE;
                    r[SEL + j * SOURCES + 5 + (i - 1) % 7] = F::ONE
                }
                store(&mut r, X + j * 4, v);
                v
            });
            gas += instr.cost
                + if op == START {
                    contract::DEPOSIT_GAS * c.deposits.len() as u64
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
            let missing = c.args.len() < instr.need;
            r[CARRY + 8] = F::from_bool(missing);
            bits(
                &mut r[ARGBITS..ARGBITS + 4],
                (16 + c.args.len() - instr.need) as u64 & 15,
            );
            let count = if op == EMIT {
                rec.events.len()
            } else {
                rec.payments.len()
            };
            bits(&mut r[LIMITBITS..LIMITBITS + 5], count as u64);
            let mut fault = oog || missing;
            let mut next =
                if (op == START && c.deposits.is_empty()) || (op == IN && c.deposits.len() == 1) {
                    3
                } else {
                    pc + 1
                };
            let mut out = 0;
            let mut diff = 0;
            let mut carry = false;
            match op {
                START | STOP => {}
                LOAD => out = a,
                JUMP => {
                    if a != 0 {
                        next = instr.target
                    }
                }
                REQUIRE => fault |= a == 0,
                EMIT => {
                    fault |= count == 16;
                    rec.events.push(a)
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
                    let who = if matches!(op, IN | AREAD | AWRITE) {
                        c.sender
                    } else if transfer {
                        c.contract
                    } else {
                        0
                    };
                    let key = (if transfer { 0 } else { c.contract }, who, a);
                    let old = *state.get(&key).unwrap_or(&0);
                    store(&mut r, OLD, old);
                    let mut new = old;
                    if transfer {
                        (diff, carry) = add(t, old, b, true);
                        let dest = if op == IN { c.contract } else { c.sender };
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
                            rec.payments.push((c.sender, a, b))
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
                    if transfer && c.sender == c.contract {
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
            zero(&mut r, CARRY + 1, a);
            zero(&mut r, CARRY + 3, if op == PAY { b } else { diff });
            zero(&mut r, CARRY + 5, d);
            if instr.d != 0 {
                regs[instr.d - 1] = out
            }
            pc = next;
            r[17] = F::from_bool(fault);
            r[18] = F::from_bool(fault || op == STOP);
            t.cpu.push(r);
            if fault || op == STOP {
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
    for i in [6, 12, 15, 16] {
        b.when(start).assert_zero(r[i])
    }
    for &x in &r[REG..ENV] {
        b.when(start).assert_zero(x)
    }
    let mut header = vec![];
    for i in [2, 3, 4, 5, 8, 9, 10, 11] {
        header.push(e(i))
    }
    header.extend(ext::<AB>(&r[ENV..SEL]));
    bus(b, "header", header, start.into());
    let mut rom = vec![e(3), e(12)];
    rom.push(r[20..REG].iter().enumerate().map(|(i, &v)| v * f(i)).sum());
    // A selector is a pair of one-hot indices or two all-zero groups
    // for a literal / absent destination. Both sums are constrained.
    let mut index = |s: &[AB::Var], split: usize| {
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
    rom.push(index(&r[DST..X], 4));
    for i in [13, 14, 19] {
        rom.push(e(i))
    }
    for k in 0..3 {
        let s = &r[SEL + k * SOURCES..SEL + (k + 1) * SOURCES];
        rom.push(index(s, 5));
        for j in 0..4 {
            let mut value = e(X + 4 * k + j);
            for i in 0..28 {
                value -= s[i / 7] * s[5 + i % 7] * r[REG + 4 * i + j]
            }
            if j == 0 {
                value -= s[4] * s[5] * r[4]
            }
            // The residual is the committed literal, zero for other sources.
            rom.push(value)
        }
    }
    bus(b, "rom", rom, on.into());
    let transfer = op(IN) + op(PAY);
    let storage = op(READ) + op(WRITE) + op(AREAD) + op(AWRITE);
    let read = op(READ) + op(AREAD);
    let write = op(WRITE) + op(AWRITE);
    let sub =
        op(SUB) + op(LT) + op(LE) + op(EQ) + op(MIN) + op(MAX) + op(ASSERT) + op(IN) + op(PAY);
    let wide = op(MULDIV) + op(MOD);
    let add = sub.clone() + op(ADD_OP);
    let carry = r[CARRY];
    let az = r[CARRY + 1];
    let eq = r[CARRY + 3];
    let dz = r[CARRY + 5];
    is_zero(b, sum(&r[X..Y]), az, r[CARRY + 2], on);
    is_zero(
        b,
        sum(&r[DIFF..REM]) + op(PAY) * (sum(&r[Y..Z]) - sum(&r[DIFF..REM])),
        eq,
        r[CARRY + 4],
        on,
    );
    is_zero(b, sum(&r[Z..RES]), dz, r[CARRY + 6], on);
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
    let mut credit = vec![AB::Expr::ZERO, op(IN) * r[3] + op(PAY) * r[4]];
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

    let mut m = vec![
        storage.clone() * r[3],
        (op(IN) + op(AREAD) + op(AWRITE)) * r[4] + op(PAY) * r[3],
    ];
    m.extend(ext::<AB>(&r[X..Y]));
    m.extend([r[1] * F::TWO, e(2), e(8)]);
    m.extend(ext::<AB>(&r[OLD..DIFF]));
    for j in 0..4 {
        m.push(
            read.clone() * r[OLD + j] + write.clone() * r[Y + j] + transfer.clone() * r[DIFF + j],
        );
    }
    bus(b, "memory", m, transfer.clone() + storage);
    let mut m = vec![
        e(2),
        op(PAY).into(),
        op(EMIT) * r[15] + op(PAY) * r[16],
        op(PAY) * r[4],
    ];
    m.extend(ext::<AB>(&r[X..Z]));
    bus(b, "effects", m, (op(EMIT) + op(PAY)) * ok);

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
    let arg_diff = small::<AB>(b, &r[ARGBITS..ARGBITS + 4]);
    b.assert_eq(r[10] - r[19] + missing * f(16), arg_diff);
    let count = small::<AB>(b, &r[LIMITBITS..LIMITBITS + 5]);
    b.assert_eq(count, r[16] + op(EMIT) * (r[15] - r[16]));
    let full = r[LIMITBITS + 4];
    let overflow = r[CARRY + 9];
    b.assert_bool(overflow);
    let mut bad = (op(ADD_OP) + op(SUB)) * carry + op(IN) * (carry + overflow - carry * overflow);
    bad += op(PAY)
        * (AB::Expr::ONE
            - (AB::Expr::ONE - carry)
                * (AB::Expr::ONE - eq)
                * (AB::Expr::ONE - full)
                * (AB::Expr::ONE - overflow));
    bad += wide * (carry + dz - carry * dz);
    bad += op(ASSERT) * (AB::Expr::ONE - eq) + op(REQUIRE) * az + op(EMIT) * full;
    b.assert_eq(fault, on - (on - oog) * (on - missing) * (e(0) - bad));
    b.assert_eq(end, fault + op(STOP) - fault * op(STOP));
    b.when(end).assert_eq(ok, AB::Expr::ONE - fault);
    b.when(end).assert_eq(r[9], r[7]);
    let mut tr = b.when_transition();
    let mut tr = tr.when(on - end);
    for i in (3..6).chain(8..12).chain(ENV..SEL) {
        tr.assert_eq(n[i], r[i])
    }
    tr.assert_eq(n[6], r[7]);
    tr.assert_eq(
        n[12],
        r[12]
            + F::ONE
            + start * (r[11] - F::ONE) * (r[11] - f(2))
            + op(IN) * r[11] * (AB::Expr::from_u8(2) - r[11])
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
