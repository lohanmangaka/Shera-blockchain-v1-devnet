//! Deployment-time backend. All generated addresses and jump targets come from
//! the parsed instruction stream. No contract source is interpolated as MASM.
use crate::model::*;
use anyhow::{Result, bail, ensure};
use crt_zkvm::contract::{Contract, Instruction as I, Op, Operand as V};
use miden_core_lib::CoreLibrary;
use miden_vm::{Assembler, Program, assembly::Linkage};

// Addresses here count words. Only emitted instructions use limb offsets.
const PRE: usize = 80;
const POST: usize = 81;
const CALLS: usize = 82;
const RECEIPTS: usize = 83;
const COUNT: usize = 84;
const HEIGHT: usize = 85;
const TIME: usize = 86;
const CALL: usize = 100;
const SENDER: usize = CALL;
const ID: usize = CALL + 1;
const GAS_LIMIT: usize = CALL + 2;
const ARGC: usize = CALL + 3;
const ARG: usize = CALL + 4;
const DEP: usize = CALL + 12;
const REG: usize = 120;
const EVENT: usize = 158;
const PAY: usize = 159;
const GAS: usize = 160;
const OK: usize = 161;
const PC: usize = 162;
const NE: usize = 163;
const NP: usize = 164;
const KEY: usize = 165;
const VALUE: usize = 166;
const TAG: usize = 167;
const SRC: usize = 169;
const DST: usize = 170;
const ASSET: usize = 171;
const AMOUNT: usize = 172;
const PTR: usize = 173;
const TMP: usize = 174;

#[derive(Default)]
struct Emit {
    source: String,
    depth: usize,
    contracts: usize,
}
const RETURN: usize = 140;
// Saved frames never overlap the state journal or the transient registers.
fn saved(depth: usize, word: usize) -> usize {
    200 + 100 * depth + (word - CALL)
}
impl Emit {
    fn op(&mut self, s: impl AsRef<str>) {
        self.source.push_str(s.as_ref());
        self.source.push('\n');
    }
    fn push(&mut self, v: usize) {
        self.op(format!("push.{v}"))
    }
    fn literal(&mut self, n: u128) {
        let [a, b, c, d] = limbs(n);
        self.op(format!("push.{d}.{c}.{b}.{a}"))
    }
    fn load(&mut self, i: usize) {
        self.op(format!("padw mem_loadw_le.{}", 4 * i))
    }
    fn store(&mut self, i: usize) {
        self.op(format!("mem_storew_le.{} dropw", 4 * i))
    }
    fn get(&mut self, i: usize) {
        self.op(format!("mem_load.{}", 4 * i))
    }
    fn set(&mut self, i: usize) {
        self.op(format!("mem_store.{}", 4 * i))
    }
    fn assign(&mut self, i: usize, v: usize) {
        self.push(v);
        self.set(i)
    }
    fn init(&mut self, i: usize, v: u128) {
        self.literal(v);
        self.store(i)
    }
    fn copy(&mut self, from: usize, to: usize) {
        // Used only at a statement boundary, with no live stack operands.
        self.op(format!(
            "mem_loadw_le.{} mem_storew_le.{}",
            4 * from,
            4 * to
        ))
    }
    fn scalar_word(&mut self) {
        self.op("push.0.0.0 movup.3")
    }
    fn fail(&mut self) {
        self.assign(OK, 0)
    }
    fn fault(&mut self) {
        self.op("not");
        self.get(OK);
        self.op("and");
        self.set(OK);
    }
    fn ok(&mut self) {
        self.get(OK);
        self.op("if.true")
    }
    fn limit(&mut self) {
        self.get(GAS);
        self.get(GAS_LIMIT);
        self.op("u32gt if.true");
        self.get(GAS_LIMIT);
        self.set(GAS);
        self.fail();
        self.op("end");
    }
    fn account(&mut self, i: u8) {
        if i == 0 {
            self.get(SENDER)
        } else if usize::from(i) <= self.depth {
            self.get(saved(self.depth - usize::from(i), SENDER))
        } else {
            self.fail();
            self.push(0)
        }
    }
    fn read(&mut self, x: V) -> Result<()> {
        match x {
            V::Reg(r) => self.load(REG + r as usize),
            V::Imm(n) => self.literal(n),
            V::Arg(i) if (i as usize) < ARGS => {
                self.get(ARGC);
                self.push(i as usize);
                self.op("u32lte");
                self.fault();
                self.load(ARG + i as usize)
            }
            V::DepositAsset(i) if i < 2 => self.load(DEP + i as usize * 2),
            V::DepositAmount(i) if i < 2 => self.load(DEP + i as usize * 2 + 1),
            V::Height => self.load(HEIGHT),
            V::Time => self.load(TIME),
            V::AccountLow(i) => {
                self.account(i);
                self.scalar_word()
            }
            V::AccountHigh(i) => {
                self.account(i);
                self.op("drop padw")
            }
            _ => bail!("operand {x:?} exceeds the bounded public domain"),
        }
        Ok(())
    }
    fn binary(&mut self, op: Op, a: V, b: V) -> Result<()> {
        self.read(a)?;
        self.read(b)?;
        match op {
            Op::Add | Op::Sub | Op::Mul => {
                self.op(match op {
                    Op::Add => "exec.u128::overflowing_add",
                    Op::Sub => "exec.u128::overflowing_sub",
                    _ => "exec.u128::overflowing_mul",
                });
                self.fault()
            }
            Op::Lt | Op::Le | Op::Eq => {
                self.op(match op {
                    Op::Lt => "exec.u128::lt",
                    Op::Le => "exec.u128::lte",
                    _ => "exec.u128::eq",
                });
                self.scalar_word()
            }
            Op::Min => self.op("exec.u128::min"),
            Op::Max => self.op("exec.u128::max"),
            Op::Hash => {
                self.op("hmerge");
                for _ in 0..4 {
                    self.op("u32split swap drop movdn.3")
                }
            }
            Op::And => self.op("exec.u128::and"),
            Op::Or => self.op("exec.u128::or"),
            Op::Xor => self.op("exec.u128::xor"),
            Op::Div | Op::Mod => {
                self.op("dupw exec.u128::eqz if.true dropw");
                self.fail();
                self.op("else");
                self.op(if op == Op::Div {
                    "exec.u128::div"
                } else {
                    "exec.u128::mod"
                });
                self.op("end")
            }
            Op::Shl | Op::Shr => {
                self.op("dupw");
                self.literal(128);
                self.op("exec.u128::lt if.true movdn.3 drop drop drop");
                self.op(if op == Op::Shl {
                    "exec.u128::shl"
                } else {
                    "exec.u128::shr"
                });
                self.op("else dropw dropw padw end")
            }
        }
        Ok(())
    }
    fn muldiv(&mut self, a: V, b: V, c: V) -> Result<()> {
        // Zero-extend both inputs to u256. Their product always fits.
        self.read(c)?;
        self.store(TMP);
        self.load(TMP);
        self.op("exec.u128::eqz if.true");
        self.fail();
        self.op("padw else");
        self.read(a)?;
        self.read(b)?;
        self.op("exec.u128::overflowing_mul if.true dropw");
        self.op("padw");
        self.read(a)?;
        self.op("padw");
        self.read(b)?;
        self.op("exec.u256::wrapping_mul padw");
        self.load(TMP);
        self.op("exec.u256::div swapw exec.u128::eqz not");
        self.fault();
        self.op("else");
        self.load(TMP);
        self.op("exec.u128::div end end");
        Ok(())
    }

    fn access(&mut self, owner: Option<u8>, key: V, value: Option<V>) -> Result<()> {
        self.read(key)?;
        self.store(KEY);
        if let Some(v) = value {
            self.read(v)?;
            self.store(VALUE)
        }
        self.get(ID);
        match owner {
            None => {}
            Some(i) => {
                self.account(i);
                self.op("add.1 mul.8 add")
            }
        }
        self.set(TAG);
        // A hit skips the suffix. A store uses the first matching or
        // empty slot. Empty slots are a suffix by construction at genesis
        // and the program never deletes a tag.
        for k in 0..SLOTS {
            let loc = BAL + 3 * k;
            self.get(loc);
            self.get(TAG);
            self.op("eq");
            self.load(KEY);
            self.load(loc + 1);
            self.op("exec.u128::eq and");
            if value.is_some() {
                self.get(loc);
                self.op("eq.0 or")
            }
            self.op("if.true");
            if value.is_some() {
                self.get(TAG);
                self.set(loc);
                self.copy(KEY, loc + 1);
                self.copy(VALUE, loc + 2);
            } else {
                self.copy(loc + 2, VALUE)
            }
            self.op("else");
        }
        if value.is_some() {
            self.fail()
        } else {
            self.init(VALUE, 0)
        }
        for _ in 0..SLOTS {
            self.op("end")
        }
        if value.is_none() {
            self.load(VALUE)
        }
        Ok(())
    }
    fn transfer_proc(&mut self) {
        self.op("proc transfer");
        self.load(ASSET);
        self.literal(1);
        self.op("exec.u128::eq");
        self.load(ASSET);
        self.literal(2);
        self.op("exec.u128::eq or if.true");
        for (who, sub) in [(SRC, true), (DST, false)] {
            self.get(who);
            self.op("mul.2");
            self.get(ASSET);
            self.op("add sub.1 mul.4");
            self.set(PTR);
            self.op("padw");
            self.get(PTR);
            self.op("mem_loadw_le");
            self.load(AMOUNT);
            self.op(if sub {
                "exec.u128::overflowing_sub"
            } else {
                "exec.u128::overflowing_add"
            });
            self.fault();
            self.get(PTR);
            self.op("mem_storew_le dropw");
        }
        self.op("else");
        self.fail();
        self.op("end end");
    }
    fn payout(&mut self, asset: V, n: V, to: u8) -> Result<()> {
        self.read(asset)?;
        self.store(ASSET);
        self.read(n)?;
        self.store(AMOUNT);
        self.load(AMOUNT);
        self.op("exec.u128::eqz");
        self.fault();
        self.get(NP);
        self.op("add.1 dup");
        self.set(NP);
        self.op("gt.16");
        self.fault();
        self.get(ID);
        self.set(SRC);
        self.account(to);
        self.set(DST);
        self.op("exec.transfer");
        self.load(PAY);
        self.get(DST);
        self.op("mul.8");
        self.get(ASSET);
        self.op("add");
        self.scalar_word();
        self.op("hmerge");
        self.load(AMOUNT);
        self.op("hmerge");
        self.store(PAY);
        Ok(())
    }
    fn program(&mut self, code: &Contract) -> Result<()> {
        self.assign(PC, 0);
        // PC is the first reachable instruction. A forward jump can skip
        // whole blocks. Fallthrough needs no writes to PC. Within a block,
        // faults latch OK low. Subsequent operations have no outward effect
        // because the call is atomic. Charge only through the first fault.
        // Saturate before entering a callee and at the end of each block.
        let mut starts = vec![false; code.len() + 1];
        starts[0] = true;
        starts[code.len()] = true;
        for (i, ins) in code.instructions().iter().enumerate() {
            match *ins {
                I::Jump(_, d) => {
                    starts[d] = true;
                    starts[i + 1] = true;
                }
                I::Stop | I::Call(..) => starts[i + 1] = true,
                _ => {}
            }
        }
        for (i, ins) in code.instructions().iter().enumerate() {
            if starts[i] {
                self.get(PC);
                self.push(i);
                self.op("u32lte");
                self.get(OK);
                self.op("and if.true");
            }
            self.get(GAS);
            self.get(OK);
            self.op(format!("mul.{} add", ins.gas()));
            self.set(GAS);
            match *ins {
                I::Load(d, a) => {
                    self.read(a)?;
                    self.store(REG + d as usize)
                }
                I::Binary(op, d, a, b) => {
                    self.binary(op, a, b)?;
                    self.store(REG + d as usize)
                }
                I::MulDiv(d, a, b, c) => {
                    self.muldiv(a, b, c)?;
                    self.store(REG + d as usize)
                }
                I::Jump(a, d) => {
                    self.read(a)?;
                    self.op("exec.u128::eqz not if.true");
                    self.assign(PC, d);
                    self.op("end")
                }
                I::Assert(a, b) => {
                    self.read(a)?;
                    self.read(b)?;
                    self.op("exec.u128::neq");
                    self.fault()
                }
                I::Require(a) => {
                    self.read(a)?;
                    self.op("exec.u128::eqz");
                    self.fault()
                }
                I::Load128(d, owner, k) => {
                    self.access(owner, k, None)?;
                    self.store(REG + d as usize)
                }
                I::Store128(owner, k, v) => self.access(owner, k, Some(v))?,
                I::Pay(asset, n, to) => self.payout(asset, n, to)?,
                I::Call(hi, lo, asset, amount) => self.nested(hi, lo, asset, amount)?,
                I::Emit(a) => {
                    if self.depth > 0 {
                        self.get(NE);
                        self.op("lt.8 if.true");
                        self.read(a)?;
                        self.get(NE);
                        self.op(format!("mul.4 add.{} mem_storew_le dropw end", RETURN * 4));
                    }
                    self.get(NE);
                    self.op("add.1 dup");
                    self.set(NE);
                    self.op("gt.16");
                    self.fault();
                    self.load(EVENT);
                    self.read(a)?;
                    self.op("hmerge");
                    self.store(EVENT);
                }
                I::Stop => self.assign(PC, code.len()),
                _ => bail!("unsupported instruction {ins:?}"),
            }
            if starts[i + 1] {
                self.limit();
                self.op("end");
            }
        }
        Ok(())
    }
    fn absorb(&mut self, root: usize, base: usize, n: usize) {
        self.load(root);
        for i in base..base + n {
            self.load(i);
            self.op("hmerge")
        }
        self.store(root);
    }
    fn input(&mut self, base: usize, n: usize, h: usize) {
        self.load(h);
        for i in base..base + n {
            self.op(format!(
                "adv_push adv_push adv_push adv_push u32assertw mem_storew_le.{} hmerge",
                4 * i
            ));
        }
        self.store(h)
    }
    fn enter(&mut self) {
        self.op("padw");
        for i in (REG..REG + 16).chain(RETURN..RETURN + if self.depth > 0 { 8 } else { 0 }) {
            self.op(format!("mem_storew_le.{}", 4 * i))
        }
        self.op("dropw");
        self.assign(NE, 0);
        self.assign(NP, 0);
        self.init(EVENT, EVENT_TAG);
    }
    fn nested(&mut self, hi: V, lo: V, asset: V, amount: V) -> Result<()> {
        let depth = self.depth;
        if depth + 1 >= self.contracts {
            self.fail();
            return Ok(());
        }
        self.limit();
        self.ok();
        self.read(hi)?;
        self.op("exec.u128::eqz not");
        self.fault();
        self.read(lo)?;
        self.store(TMP);
        self.load(TMP);
        self.literal(USERS as u128);
        self.op("exec.u128::lt");
        self.fault();
        self.load(TMP);
        self.literal((USERS + self.contracts) as u128);
        self.op("exec.u128::gte");
        self.fault();
        for ancestor in 0..=depth {
            self.get(TMP);
            self.get(if ancestor == depth {
                ID
            } else {
                saved(ancestor, ID)
            });
            self.op("eq");
            self.fault();
        }
        self.read(amount)?;
        self.store(AMOUNT);
        self.init(ASSET, 0);
        self.load(AMOUNT);
        self.op("exec.u128::eqz not if.true");
        self.read(asset)?;
        self.store(ASSET);
        self.get(ID);
        self.set(SRC);
        self.get(TMP);
        self.set(DST);
        // No invalid ID can contribute to a memory address.
        self.ok();
        self.op("exec.transfer end end");
        self.ok();
        // The caller's low registers are replaced by return values. Gas,
        // OK, the ordered payment digest and the rollback journal are shared.
        let frame = (CALL..CALL + CALL_SIZE)
            .chain(REG + 8..REG + 16)
            .chain([EVENT, NE, NP, PC])
            .chain(RETURN..RETURN + if depth == 0 { 0 } else { 8 })
            .collect::<Vec<_>>();
        for &i in &frame {
            self.copy(i, saved(depth, i))
        }
        self.copy(ID, SENDER);
        self.copy(TMP, ID);
        self.assign(ARGC, 8);
        for i in 0..8 {
            self.copy(REG + i, ARG + i)
        }
        self.copy(ASSET, DEP);
        self.copy(AMOUNT, DEP + 1);
        self.init(DEP + 2, 0);
        self.init(DEP + 3, 0);
        self.op(format!("exec.dispatch{}", depth + 1));
        for i in 0..8 {
            self.copy(RETURN + i, REG + i)
        }
        for &i in &frame {
            self.copy(saved(depth, i), i)
        }
        self.op("end end");
        Ok(())
    }

    fn driver(mut self, code: &[Contract]) -> Result<String> {
        self.op("use miden::core::math::u128 use miden::core::math::u256");
        self.transfer_proc();
        self.contracts = code.len();
        let nested = code
            .iter()
            .any(|c| c.instructions().iter().any(|i| matches!(i, I::Call(..))));
        // A valid path may not repeat a contract. A leaf therefore needs
        // no copies of the dispatcher below the registry size.
        for depth in (0..if nested { code.len() } else { 1 }).rev() {
            self.depth = depth;
            self.op(format!("proc dispatch{depth}"));
            self.enter();
            for (i, c) in code.iter().enumerate() {
                self.get(ID);
                self.push(USERS + i);
                self.op("eq if.true");
                self.program(c)?;
                self.op("end");
            }
            self.op("end");
        }
        self.op("begin");
        self.set(COUNT);
        self.set(HEIGHT);
        self.set(TIME);
        self.init(PRE, STATE_TAG);
        self.input(0, SIZE, PRE);
        self.init(CALLS, CALL_TAG);
        self.init(RECEIPTS, RECEIPT_TAG);
        self.get(COUNT);
        self.op("neq.0 while.true");
        self.input(CALL, CALL_SIZE, CALLS);
        for i in 0..SIZE {
            self.copy(i, i + 40)
        }
        self.assign(OK, 1);
        self.init(PAY, PAY_TAG);
        self.assign(GAS, crt_zkvm::contract::INVOKE_GAS as usize);
        for d in [DEP, DEP + 2] {
            self.get(d);
            self.op("neq.0 if.true");
            self.get(GAS);
            self.op(format!("add.{}", crt_zkvm::contract::DEPOSIT_GAS));
            self.set(GAS);
            self.op("end");
        }
        self.limit();
        self.get(ID);
        self.push(USERS);
        self.op("u32lt");
        self.get(ID);
        self.push(USERS + code.len());
        self.op("u32gte or");
        self.fault();
        for d in [DEP, DEP + 2] {
            self.get(d);
            self.op("neq.0");
            self.get(OK);
            self.op("and if.true");
            self.copy(d, ASSET);
            self.copy(d + 1, AMOUNT);
            self.get(SENDER);
            self.set(SRC);
            self.get(ID);
            self.set(DST);
            self.op("exec.transfer end");
        }
        self.op("exec.dispatch0");
        self.get(OK);
        self.op("eq.0 if.true");
        for i in 0..SIZE {
            self.copy(i + 40, i)
        }
        self.init(EVENT, EVENT_TAG);
        self.init(PAY, PAY_TAG);
        self.op("end");
        self.load(RECEIPTS);
        for i in [OK, GAS, EVENT, PAY] {
            self.load(i);
            self.op("hmerge")
        }
        self.store(RECEIPTS);
        self.get(COUNT);
        self.op("sub.1 dup");
        self.set(COUNT);
        self.op("neq.0 end");
        self.init(POST, STATE_TAG);
        self.absorb(POST, 0, SIZE);
        for (i, op) in [
            (RECEIPTS, "swapw.3"),
            (CALLS, "swapw.2"),
            (POST, "swapw"),
            (PRE, "end"),
        ] {
            self.op(format!("mem_loadw_le.{} {op}", i * 4));
        }
        Ok(self.source)
    }
}

pub fn build(code: &[Contract]) -> Result<Program> {
    ensure!((1..=CONTRACTS).contains(&code.len()), "bad registry size");
    ensure!(
        code.iter().map(Contract::len).sum::<usize>() <= 512,
        "page exceeds instruction budget"
    );
    let source = Emit::default().driver(code)?;
    ensure!(
        source.len() <= 2 * 1024 * 1024,
        "compiled page exceeds budget"
    );
    let lib = CoreLibrary::default();
    let assembler = Assembler::default()
        .with_package(lib.package(), Linkage::Dynamic)
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    Ok(assembler
        .assemble_program("shera", source)
        .map_err(|e| anyhow::anyhow!("{e:?}"))?
        .unwrap_program())
}
