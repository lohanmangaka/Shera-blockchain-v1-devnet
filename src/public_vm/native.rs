//! Reference path. The contract interpreter is the one used by Shera.
use super::*;
use crate::{
    contract::{self, Contract, Env, Host},
    types::Id,
};
use anyhow::{Result, ensure};

use ledger::Key;
use std::cell::RefCell;

trait State {
    fn get(&self, key: &Key) -> Option<&u128>;
    fn insert(&mut self, key: Key, value: u128);
    fn hash(&self, a: u128, b: u128) -> u128 {
        hash_key(a, b)
    }
}

impl State for Ledger {
    fn get(&self, key: &Key) -> Option<&u128> {
        Ledger::get(self, key)
    }
    fn insert(&mut self, key: Key, value: u128) {
        Ledger::insert(self, key, value)
    }
}

// A second reference backend gives the interpreter the same opportunity
// to share trie paths and pure hashes as the receipt checker. The undo log
// spans all child frames. Zero is an explicit tombstone in the overlay.
struct Overlay<'a> {
    base: &'a Ledger,
    dirty: BTreeMap<Key, u128>,
    undo: Vec<(Key, Option<u128>)>,
    hashes: RefCell<BTreeMap<(u128, u128), u128>>,
}

impl State for Overlay<'_> {
    fn get(&self, key: &Key) -> Option<&u128> {
        self.dirty.get(key).or_else(|| self.base.get(key))
    }
    fn insert(&mut self, key: Key, value: u128) {
        self.undo.push((key, self.dirty.insert(key, value)));
    }
    fn hash(&self, a: u128, b: u128) -> u128 {
        let mut cache = self.hashes.borrow_mut();
        if let Some(&v) = cache.get(&(a, b)) {
            return v;
        }
        let v = hash_key(a, b);
        if cache.len() < 64 {
            cache.insert((a, b), v);
        }
        v
    }
}

impl Overlay<'_> {
    fn settle(&mut self, ok: bool) {
        if ok {
            self.undo.clear();
            return;
        }
        for (key, prior) in self.undo.drain(..).rev() {
            if let Some(value) = prior {
                self.dirty.insert(key, value);
            } else {
                self.dirty.remove(&key);
            }
        }
    }
}

struct Local<'a, S> {
    code: &'a BTreeMap<u32, Contract>,
    state: &'a mut S,
    accounts: Vec<u32>,
    stack: Vec<u32>,
    height: u64,
    time: u64,
    id: u32,
    payments: &'a mut Vec<(u32, u128, u128)>,
}
impl<S: State> Local<'_, S> {
    fn transfer(&mut self, from: u32, to: u32, asset: u128, n: u128) -> Result<()> {
        ensure!(
            asset > 0 && asset <= u64::MAX as u128 && n != 0,
            "invalid deposit"
        );
        let debit = (0, from, asset);
        let credit = (0, to, asset);
        let left = self
            .state
            .get(&debit)
            .copied()
            .unwrap_or_default()
            .checked_sub(n)
            .ok_or_else(|| anyhow!("balance"))?;
        self.state.insert(debit, left);
        let right = self
            .state
            .get(&credit)
            .copied()
            .unwrap_or_default()
            .checked_add(n)
            .ok_or_else(|| anyhow!("overflow"))?;
        self.state.insert(credit, right);
        Ok(())
    }
    fn owner(&self, i: Option<usize>) -> u32 {
        i.map_or(0, |i| self.accounts[i])
    }
}
impl<S: State> Host for Local<'_, S> {
    fn hash(&self, a: u128, b: u128) -> u128 {
        self.state.hash(a, b)
    }
    fn load(&mut self, i: Option<usize>, k: u128) -> Result<u128> {
        Ok(*self.state.get(&(self.id, self.owner(i), k)).unwrap_or(&0))
    }
    fn store(&mut self, i: Option<usize>, k: u128, x: u128) -> Result<()> {
        self.state.insert((self.id, self.owner(i), k), x);
        Ok(())
    }
    fn pay(&mut self, a: u128, n: u128, i: usize) -> Result<()> {
        self.transfer(self.id, self.accounts[i], a, n)?;
        self.payments.push((self.accounts[i], a, n));
        Ok(())
    }
    fn cell(&mut self, template: Id, owner: Option<usize>, slot: u64) -> Result<u64> {
        let [a, b] = contract::id_words(template);
        let k = hash_key(hash_key(a, b), u128::from(slot));
        Ok(u64::try_from(
            *self
                .state
                .get(&(u32::MAX, self.owner(owner), k))
                .unwrap_or(&0),
        )?)
    }
    fn call(
        &mut self,
        callee: Id,
        args: [u128; 8],
        deposit: Option<(u128, u128)>,
        gas: u64,
    ) -> contract::Execution {
        let prepare = (|| -> Result<_> {
            let [high, low] = contract::id_words(callee);
            let id = u32::try_from(low)?;
            ensure!(
                high == 0
                    && self.stack.len() < contract::MAX_CALL_DEPTH
                    && !self.stack.contains(&id),
                "invalid call path"
            );
            let program = self
                .code
                .get(&id)
                .ok_or_else(|| anyhow::anyhow!("unknown callee"))?;
            let mut deposits = vec![];
            if let Some((a, n)) = deposit {
                self.transfer(self.id, id, a, n)?;
                deposits.push((a as u64, n));
            }
            Ok((id, program, deposits))
        })();
        let (id, program, deposits) = match prepare {
            Ok(v) => v,
            Err(e) => {
                return contract::Execution {
                    gas_used: 0,
                    result: Err(e),
                };
            }
        };
        let mut stack = self.stack.clone();
        stack.push(id);
        let accounts: Vec<_> = std::iter::once(self.id)
            .chain(self.accounts.iter().copied())
            .take(contract::MAX_ACCOUNTS)
            .collect();
        let ids: Vec<_> = accounts
            .iter()
            .map(|&i| contract::id_from_words(0, i as u128))
            .collect();
        let env = Env {
            args: &args,
            deposits: &deposits,
            accounts: &ids,
            height: self.height,
            time: self.time,
        };
        let mut nested = Local {
            code: self.code,
            state: self.state,
            accounts,
            stack,
            id,
            height: self.height,
            time: self.time,
            payments: self.payments,
        };
        contract::run(program, &env, &mut nested, gas)
    }
}

fn invoke<S: State>(
    code: &BTreeMap<u32, Contract>,
    state: &mut S,
    ctx: Context,
    c: &Call,
) -> Result<Receipt> {
    machine::env(c)?;
    let program = code
        .get(&c.contract)
        .ok_or_else(|| anyhow!("unknown contract"))?;
    let mut r = Receipt::default();
    let mut gas = contract::INVOKE_GAS + contract::DEPOSIT_GAS * c.deposits.len() as u64;
    let budget = u64::from(c.gas);
    let result = (|| -> Result<_> {
        ensure!(gas <= budget, "gas");
        let mut host = Local {
            code,
            state,
            accounts: std::iter::once(c.sender)
                .chain(c.accounts.iter().copied())
                .collect(),
            stack: vec![c.contract],
            height: ctx.height,
            time: ctx.time,
            id: c.contract,
            payments: &mut r.payments,
        };
        for &(a, n) in &c.deposits {
            host.transfer(c.sender, c.contract, a.into(), n)?;
        }
        let env = Env {
            args: &c.args,
            deposits: &c.deposits,
            accounts: &host
                .accounts
                .iter()
                .map(|&a| contract::id_from_words(0, a.into()))
                .collect::<Vec<_>>(),
            height: ctx.height,
            time: ctx.time,
        };
        let run = contract::run(program, &env, &mut host, budget - gas);
        gas += run.gas_used;
        run.result
    })();
    r.gas = gas.min(budget) as u32;
    if let Ok(events) = result {
        r.ok = true;
        r.events = events;
    } else {
        r.payments.clear();
    }

    Ok(r)
}

/// Direct reference with one path copy per write.
pub fn execute(
    code: &BTreeMap<u32, Contract>,
    state: &mut Ledger,
    ctx: Context,
    calls: &[Call],
) -> Result<Vec<Receipt>> {
    #[cfg(test)]
    ENTERED.with(|v| v.set(v.get() + 1));
    let mut receipts = Vec::with_capacity(calls.len());
    let mut candidate = state.clone();
    for c in calls {
        let mut work = candidate.clone();
        let r = invoke(code, &mut work, ctx, c)?;
        if r.ok {
            candidate = work
        }
        receipts.push(r);
    }
    *state = candidate;
    Ok(receipts)
}

/// Ordinary contract execution, with bounded hash memoization and one
/// authenticated state update for the batch. Never used in proof validation.
pub fn execute_buffered(
    code: &BTreeMap<u32, Contract>,
    state: &mut Ledger,
    ctx: Context,
    calls: &[Call],
) -> Result<Vec<Receipt>> {
    #[cfg(test)]
    ENTERED.with(|v| v.set(v.get() + 1));
    ensure!((1..=1024).contains(&calls.len()), "batch size");
    let mut view = Overlay {
        base: state,
        dirty: BTreeMap::new(),
        undo: Vec::new(),
        hashes: RefCell::default(),
    };
    let mut receipts = Vec::with_capacity(calls.len());
    for c in calls {
        let r = invoke(code, &mut view, ctx, c)?;
        view.settle(r.ok);
        ensure!(view.dirty.len() <= MAX_CPU * 2, "replay write budget");
        receipts.push(r);
    }
    let (post, _) = Delta::from_values(state, view.dirty)?;
    *state = post;
    Ok(receipts)
}
