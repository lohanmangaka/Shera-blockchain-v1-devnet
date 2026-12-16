//! Anyone can deploy contract source. Compiling it and running the result
//! must never panic, must stop within its gas, and must give the same
//! result twice.
#![no_main]
use std::collections::BTreeMap;

use crt_zkvm::{
    contract::{self, CALL_WORDS, Env, Execution, Host},
    types::Id,
};
use libfuzzer_sys::fuzz_target;

const GAS: u64 = 2_000_000;

#[derive(Default)]
struct Memory {
    storage: BTreeMap<(Option<usize>, u128), u128>,
    paid: Vec<(u128, u128, usize)>,
}
impl Host for Memory {
    fn load(&mut self, account: Option<usize>, key: u128) -> anyhow::Result<u128> {
        Ok(self
            .storage
            .get(&(account, key))
            .copied()
            .unwrap_or_default())
    }
    fn store(&mut self, account: Option<usize>, key: u128, value: u128) -> anyhow::Result<()> {
        self.storage.insert((account, key), value);
        Ok(())
    }
    fn pay(&mut self, asset: u128, amount: u128, account: usize) -> anyhow::Result<()> {
        anyhow::ensure!(amount <= 1_000_000, "the contract cannot pay that much");
        self.paid.push((asset, amount, account));
        Ok(())
    }
    fn cell(&mut self, _template: Id, account: Option<usize>, slot: u64) -> anyhow::Result<u64> {
        Ok(slot ^ account.map_or(0, |a| a as u64))
    }
    fn call(
        &mut self,
        _contract: Id,
        args: [u128; CALL_WORDS],
        _deposit: Option<(u128, u128)>,
        gas: u64,
    ) -> Execution {
        Execution {
            gas_used: gas.min(5_000),
            result: Ok(args[..2].to_vec()),
        }
    }
}

fn execute(program: &contract::Contract) -> (u64, Option<Vec<u128>>, Memory) {
    let accounts = [Id([1; 32]), Id([2; 32]), Id::default()];
    let env = Env {
        args: &[3, 5, u128::MAX, 0, 7, 11, 13, 17],
        deposits: &[(1, 100), (0, 5)],
        accounts: &accounts,
        height: 42,
        time: 1_700_000_000_000,
    };
    let mut host = Memory::default();
    let run = contract::run(program, &env, &mut host, GAS);
    (run.gas_used, run.result.ok(), host)
}

fuzz_target!(|data: &[u8]| {
    let Ok(source) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(program) = contract::compile(source) else {
        return;
    };
    let (gas, result, host) = execute(&program);
    assert!(
        gas <= GAS,
        "a contract used {gas} gas with a limit of {GAS}"
    );
    let (gas_again, result_again, host_again) = execute(&program);
    assert_eq!(gas, gas_again, "gas differs between identical runs");
    assert_eq!(
        result, result_again,
        "results differ between identical runs"
    );
    assert_eq!(host.storage, host_again.storage);
    assert_eq!(host.paid, host_again.paid);
});
