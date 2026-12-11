//! Protocol rules shared by nodes and clients that check committee changes.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

use crate::types::{Amount, Id, SUPPLY, UNIT, hash};

pub const MAX_STAKERS: usize = 1024;
pub const DEFAULT_WITHDRAWAL_MS: u64 = 86_400_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StakeRules {
    pub epoch_blocks: u64,
    pub minimum_bond: Amount,
    pub withdrawal_delay_ms: u64,
}
impl StakeRules {
    pub fn validate(&self, block_millis: u64) -> Result<()> {
        ensure!(
            (2..=1_000_000).contains(&self.epoch_blocks),
            "invalid stake epoch length"
        );
        ensure!(
            self.minimum_bond.0 >= UNIT
                && self.minimum_bond.0 <= SUPPLY
                && self.minimum_bond.0.is_multiple_of(UNIT),
            "minimum bond must be a whole SHERA amount"
        );
        let minimum_delay = block_millis
            .checked_mul(self.epoch_blocks)
            .context("stake epoch duration overflows")?;
        ensure!(
            self.withdrawal_delay_ms >= minimum_delay.max(1),
            "withdrawal delay must cover at least one stake epoch"
        );
        Ok(())
    }
    pub fn epoch_ends_at(&self, height: u64) -> bool {
        height > 0 && height.is_multiple_of(self.epoch_blocks)
    }
    pub fn next_committee_height(&self, height: u64) -> Result<u64> {
        height
            .div_ceil(self.epoch_blocks)
            .checked_mul(self.epoch_blocks)
            .and_then(|end| end.checked_add(1))
            .context("stake epoch height overflows")
    }
}

/// The consensus key proves that it accepts this particular owner on this chain.
pub fn possession_message(genesis: Id, owner: Id, validator: Id, peer: Option<SocketAddr>) -> Id {
    let endpoint = peer.map(|p| p.to_string()).unwrap_or_default();
    hash(
        "Shera v2 validator proof of possession",
        &[&genesis.0, &owner.0, &validator.0, endpoint.as_bytes()],
    )
}
pub fn validate_peer(peer: Option<SocketAddr>) -> Result<()> {
    ensure!(
        peer.is_none_or(|p| p.port() != 0 && !p.ip().is_unspecified() && !p.ip().is_multicast()),
        "invalid validator peer address"
    );
    Ok(())
}

#[cfg(feature = "node")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bond {
    pub owner: Id,
    pub validator_key: crate::auth::PublicKey,
    pub amount: Amount,
    pub peer: Option<SocketAddr>,
    pub activates: u64,
    pub exit: Option<Exit>,
}
#[cfg(feature = "node")]
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exit {
    pub inactive_from: u64,
    pub withdraw_after: Option<u64>,
}
#[cfg(feature = "node")]
impl Bond {
    pub fn active_at(&self, height: u64) -> bool {
        self.amount.0 > 0
            && self.activates <= height
            && self.exit.is_none_or(|x| x.inactive_from > height)
    }
    pub fn validator(&self) -> Result<crate::chain::Validator> {
        let power = u64::try_from(self.amount.0 / UNIT)?;
        Ok(crate::chain::Validator::new(self.validator_key.clone(), power).with_peer(self.peer))
    }
}
