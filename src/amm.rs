//! Protocol 3 single-provider constant product pools. Only the ledger moves funds.
use crate::{
    chain::Token,
    types::{Amount, Id, NATIVE, hash},
};
use anyhow::{Context, Result, bail, ensure};
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    pub symbol: String,
    pub amount: Amount,
}
impl Asset {
    pub fn validate(&self) -> Result<()> {
        Token::validate_symbol(&self.symbol)?;
        ensure!(self.amount.0 > 0, "asset amount must be positive");
        Ok(())
    }
    pub fn native(&self) -> u128 {
        if self.symbol == NATIVE {
            self.amount.0
        } else {
            0
        }
    }
}

pub fn pool_key(id: Id) -> Id {
    hash("Shera v3 pool reserves", &[&id.0])
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Pool {
    pub owner: Id,
    pub a: Asset,
    pub b: Asset,
}

impl Pool {
    pub fn output_asset(&self, symbol: &str) -> Result<&Asset> {
        if self.a.symbol == symbol {
            Ok(&self.b)
        } else if self.b.symbol == symbol {
            Ok(&self.a)
        } else {
            bail!("asset outside pool")
        }
    }

    pub fn quote(&self, input: &Asset) -> Result<Asset> {
        input.validate()?;
        let output = self.output_asset(&input.symbol)?;
        let x = if input.symbol == self.a.symbol {
            self.a.amount.0
        } else {
            self.b.amount.0
        };
        let y = output.amount.0;
        ensure!(x > 0 && y > 0, "closed pool");
        x.checked_add(input.amount.0)
            .context("pool reserve overflow")?;
        // Inputs are u128. The largest intermediate has at most 266 bits.
        // Round down once and leave the entire 30 bp fee in the reserves.
        let amount = quote_atoms(input.amount.0, x, y)?;
        ensure!(amount > 0 && amount < y, "swap output outside reserves");
        Ok(Asset {
            symbol: output.symbol.clone(),
            amount: Amount(amount),
        })
    }

    pub(crate) fn swap(&mut self, input: &Asset, min_out: Amount) -> Result<Asset> {
        let output = self.quote(input)?;
        ensure!(
            min_out.0 > 0 && output.amount.0 >= min_out.0,
            "minimum output not met"
        );
        let (credit, debit) = if input.symbol == self.a.symbol {
            (&mut self.a, &mut self.b)
        } else {
            (&mut self.b, &mut self.a)
        };
        // Both operations were bounded by quote.
        credit.amount.0 += input.amount.0;
        debit.amount.0 -= output.amount.0;
        Ok(output)
    }
}

fn quote_atoms(input: u128, x: u128, y: u128) -> Result<u128> {
    if let Some(net) = input.checked_mul(997)
        && let Some(numerator) = net.checked_mul(y)
        && let Some(denominator) = x.checked_mul(1000).and_then(|v| v.checked_add(net))
    {
        return Ok(numerator / denominator);
    }
    let net = BigUint::from(input) * 997u32;
    let denominator = BigUint::from(x) * 1000u32 + &net;
    let result = net * BigUint::from(y) / denominator;
    u128::try_from(result).ok().context("quote overflow")
}

#[test]
fn quotes_match_wide_arithmetic_across_intermediate_overflow_boundaries() {
    for input in [1, 1000, u128::MAX / 997, u128::MAX / 997 + 1] {
        for x in [1, 1000, u128::MAX / 1000, u128::MAX / 2] {
            for y in [1, 1_000_000, u128::MAX] {
                let net = BigUint::from(input) * 997u32;
                let exact = &net * BigUint::from(y) / (BigUint::from(x) * 1000u32 + &net);
                assert_eq!(BigUint::from(quote_atoms(input, x, y).unwrap()), exact);
            }
        }
    }
}
