//! Public state and call encoding for a small execution domain.
//! A word is four little-endian 32-bit limbs. No reduction of amounts.
use anyhow::{Result, ensure};
use miden_core::{Felt, Word, crypto::hash::Poseidon2};

pub const USERS: usize = 2;
pub const CONTRACTS: usize = 4;
pub const ASSETS: usize = 2;
pub const BAL: usize = (USERS + CONTRACTS) * ASSETS;
pub const SLOTS: usize = 8;
pub const SIZE: usize = BAL + 3 * SLOTS;
pub const ARGS: usize = 8;
pub const CALL_SIZE: usize = 16;
pub const STATE_TAG: u128 = 1001;
pub const CALL_TAG: u128 = 1002;
pub const RECEIPT_TAG: u128 = 1003;
pub const EVENT_TAG: u128 = 1004;
pub const PAY_TAG: u128 = 1005;
pub const MAX_GAS: u32 = 60_000_000;

pub fn limbs(x: u128) -> [u32; 4] {
    std::array::from_fn(|i| (x >> (32 * i)) as u32)
}
pub fn word(x: u128) -> Word {
    Word::from(limbs(x).map(Felt::from_u32))
}
pub fn extend(prev: Word, x: Word) -> Word {
    Poseidon2::merge(&[x, prev])
}
pub fn root(tag: u128, data: &[u128]) -> Word {
    data.iter().fold(word(tag), |h, &x| extend(h, word(x)))
}
pub fn hash_key(a: u128, b: u128) -> u128 {
    let hash = extend(word(a), word(b));
    hash.iter().enumerate().fold(0, |v, (i, x)| {
        v | ((x.as_canonical_u64() as u32 as u128) << (i * 32))
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State(pub [u128; SIZE]);
impl Default for State {
    fn default() -> Self {
        Self([0; SIZE])
    }
}
impl State {
    pub fn root(&self) -> Word {
        root(STATE_TAG, &self.0)
    }
    pub fn balance(&self, who: usize, asset: usize) -> u128 {
        self.0[ASSETS * who + asset - 1]
    }
    pub fn set_balance(&mut self, who: usize, asset: usize, x: u128) {
        assert!(who < USERS + CONTRACTS && (1..=ASSETS).contains(&asset));
        self.0[ASSETS * who + asset - 1] = x;
    }
    pub fn lookup(&self, contract: usize, owner: Option<usize>, key: u128) -> u128 {
        let tag = namespace(contract, owner);
        self.0[BAL..]
            .as_chunks::<3>()
            .0
            .iter()
            .find(|v| v[0] == tag && v[1] == key)
            .map_or(0, |v| v[2])
    }
    pub fn store(
        &mut self,
        contract: usize,
        owner: Option<usize>,
        key: u128,
        x: u128,
    ) -> Result<()> {
        let tag = namespace(contract, owner);
        for v in self.0[BAL..].as_chunks_mut::<3>().0 {
            if v[0] == 0 || (v[0] == tag && v[1] == key) {
                v.copy_from_slice(&[tag, key, x]);
                return Ok(());
            }
        }
        anyhow::bail!("storage full")
    }
}

fn namespace(contract: usize, owner: Option<usize>) -> u128 {
    (contract + 8 * owner.map_or(0, |i| i + 1)) as u128
}

#[derive(Clone, Debug)]
pub struct Call {
    pub sender: u32,
    pub contract: u32,
    pub gas: u32,
    pub args: Vec<u128>,
    pub deposits: Vec<(u64, u128)>,
}
impl Call {
    pub fn words(&self) -> Result<[u128; CALL_SIZE]> {
        ensure!(
            self.args.len() <= ARGS
                && self.deposits.len() <= 2
                && self.sender < USERS as u32
                && self.gas <= MAX_GAS,
            "call outside execution profile"
        );
        let mut data = [0; CALL_SIZE];
        data[..4].copy_from_slice(&[
            self.sender.into(),
            self.contract.into(),
            self.gas.into(),
            self.args.len() as u128,
        ]);
        data[4..4 + self.args.len()].copy_from_slice(&self.args);
        for (i, &(asset, n)) in self.deposits.iter().enumerate() {
            ensure!(
                n != 0 && (1..=ASSETS as u64).contains(&asset),
                "invalid deposit"
            );
            data[12 + 2 * i] = asset.into();
            data[13 + 2 * i] = n;
        }
        Ok(data)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub ok: bool,
    pub gas: u64,
    pub events: Vec<u128>,
    pub payments: Vec<(usize, u128, u128)>,
}
impl Receipt {
    pub fn extend(&self, h: Word) -> Word {
        let events = root(EVENT_TAG, &self.events);
        let pays = self.payments.iter().fold(word(PAY_TAG), |h, &(to, a, n)| {
            extend(extend(h, word(to as u128 * 8 + a)), word(n))
        });
        extend(
            extend(
                extend(extend(h, word(self.ok.into())), word(self.gas.into())),
                events,
            ),
            pays,
        )
    }
}
