//! Reference path. The contract interpreter is the one used by Shera.
use crate::model::*;
use anyhow::{Result, ensure};
use crt_zkvm::{
    contract::{self, Contract, Env, Host},
    types::Id,
};

struct Local<'a> {
    code: &'a [Contract],
    state: &'a mut State,
    caller: usize,
    id: usize,
    payments: &'a mut Vec<(usize, u128, u128)>,
}
impl Local<'_> {
    fn transfer(&mut self, from: usize, to: usize, asset: u128, n: u128) -> Result<()> {
        ensure!((1..=ASSETS as u128).contains(&asset), "bad asset");
        let a = asset as usize;
        let left = self
            .state
            .balance(from, a)
            .checked_sub(n)
            .ok_or_else(|| anyhow::anyhow!("balance"))?;
        self.state.set_balance(from, a, left);
        let right = self
            .state
            .balance(to, a)
            .checked_add(n)
            .ok_or_else(|| anyhow::anyhow!("overflow"))?;
        self.state.set_balance(to, a, right);
        Ok(())
    }
}
impl Host for Local<'_> {
    fn hash(&self, a: u128, b: u128) -> u128 {
        hash_key(a, b)
    }
    fn load(&mut self, i: Option<usize>, k: u128) -> Result<u128> {
        Ok(self.state.lookup(self.id, i.map(|_| self.caller), k))
    }
    fn store(&mut self, i: Option<usize>, k: u128, x: u128) -> Result<()> {
        self.state.store(self.id, i.map(|_| self.caller), k, x)
    }
    fn pay(&mut self, a: u128, n: u128, _: usize) -> Result<()> {
        self.transfer(self.id, self.caller, a, n)?;
        self.payments.push((self.caller, a, n));
        Ok(())
    }
    fn cell(&mut self, _: Id, _: Option<usize>, _: u64) -> Result<u64> {
        anyhow::bail!("outside profile")
    }
    fn call(
        &mut self,
        _: Id,
        _: [u128; 8],
        _: Option<(u128, u128)>,
        _: u64,
    ) -> contract::Execution {
        contract::Execution {
            gas_used: 0,
            result: Err(anyhow::anyhow!("outside profile")),
        }
    }
}

pub fn execute(
    code: &[Contract],
    state: &mut State,
    calls: &[Call],
    height: u32,
    time: u32,
) -> Result<Vec<Receipt>> {
    #[cfg(test)]
    super::ENTERED.with(|v| v.set(v.get() + 1));
    let mut receipts = vec![];
    for c in calls {
        c.words()?;
        let mut work = state.clone();
        let mut r = Receipt {
            gas: contract::INVOKE_GAS + contract::DEPOSIT_GAS * c.deposits.len() as u64,
            ok: false,
            events: vec![],
            payments: vec![],
        };
        let caller = c.sender as usize;
        let id = c.contract as usize;
        let budget = u64::from(c.gas);
        let result = (|| -> Result<_> {
            let program = code
                .get(id.wrapping_sub(USERS))
                .ok_or_else(|| anyhow::anyhow!("contract"))?;
            ensure!(r.gas <= budget, "gas");
            let mut host = Local {
                code,
                state: &mut work,
                caller,
                id,
                payments: &mut r.payments,
            };
            for &(a, n) in &c.deposits {
                host.transfer(caller, id, a.into(), n)?;
            }
            let env = Env {
                args: &c.args,
                deposits: &c.deposits,
                accounts: &[contract::id_from_words(0, caller as u128)],
                height: height.into(),
                time: time.into(),
            };
            let run = contract::run(program, &env, &mut host, budget - r.gas);
            r.gas += run.gas_used;
            run.result
        })();
        r.gas = r.gas.min(budget);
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
