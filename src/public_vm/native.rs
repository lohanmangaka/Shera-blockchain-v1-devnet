//! Reference path. The contract interpreter is the one used by Shera.
use super::*;
use crate::{
    contract::{self, Contract, Env, Host},
    types::Id,
};
use anyhow::{Result, ensure};

struct Local<'a> {
    code: &'a BTreeMap<u32, Contract>,
    state: &'a mut Ledger,
    accounts: Vec<u32>,
    stack: Vec<u32>,
    height: u64,
    time: u64,
    id: u32,
    payments: &'a mut Vec<(u32, u128, u128)>,
}
impl Local<'_> {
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
impl Host for Local<'_> {
    fn hash(&self, a: u128, b: u128) -> u128 {
        hash_key(a, b)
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

/// Execute the same public profile with the ordinary Shera interpreter.
/// Work on a snapshot so nested failures also revert every child transfer.
pub fn execute(
    code: &BTreeMap<u32, Contract>,
    state: &mut Ledger,
    ctx: Context,
    calls: &[Call],
) -> Result<Vec<Receipt>> {
    #[cfg(test)]
    ENTERED.with(|v| v.set(v.get() + 1));
    let mut receipts = vec![];
    for c in calls {
        machine::env(c)?;
        let program = code
            .get(&c.contract)
            .ok_or_else(|| anyhow!("unknown contract"))?;
        let mut work = state.clone();
        let mut r = Receipt::default();
        let mut gas = contract::INVOKE_GAS + contract::DEPOSIT_GAS * c.deposits.len() as u64;
        let budget = u64::from(c.gas);
        let result = (|| -> Result<_> {
            ensure!(gas <= budget, "gas");
            let mut host = Local {
                code,
                state: &mut work,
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
            *state = work;
        } else {
            r.payments.clear();
        }
        receipts.push(r);
    }
    Ok(receipts)
}
