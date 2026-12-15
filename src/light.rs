//! Header synchronization anchored to a locally trusted checkpoint. A
//! client applies every committee handoff in order and then the latest
//! header, so it reads a few certificates per epoch instead of every header.
use crate::{
    chain::{CertifiedHeader, Genesis, Header, ValidatorSet},
    transport::{HANDOFFS_PER_PAGE, MAX_HEADER_BYTES, fetch},
    types::Id,
};
use anyhow::{Result, ensure};
use ureq::Agent;
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightClient {
    pub genesis: Genesis,
    pub genesis_hash: Id,
    pub header: Header,
    pub committee: ValidatorSet,
}
impl LightClient {
    #[cfg(feature = "node")]
    pub fn new(genesis: Genesis) -> Result<Self> {
        crate::ledger::Ledger::initialize(std::path::Path::new(":memory:"), genesis)?
            .light_checkpoint()
    }
    pub fn update(&mut self, client: &Agent, peer: &str) -> Result<()> {
        self.update_bounded(client, peer, 4096)
    }
    /// Advance to the peer's head, applying at most `max_handoffs` committee changes.
    pub fn update_bounded(&mut self, client: &Agent, peer: &str, max_handoffs: u64) -> Result<()> {
        self.check_checkpoint()?;
        if let Some(rules) = &self.genesis.staking {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_millis();
            ensure!(
                now.saturating_sub(u128::from(self.header.time))
                    < u128::from(rules.withdrawal_delay_ms),
                "light checkpoint is older than the withdrawal delay"
            );
        }
        ensure!(
            (1..=65_536).contains(&max_handoffs),
            "handoff limit outside 1..=65536"
        );
        let remote: Header = fetch(client, peer, "head", 4096)?;
        ensure!(
            remote.genesis == self.genesis.id()?,
            "peer has a different genesis"
        );
        let mut applied = 0;
        while self.header.height < remote.height {
            let page: Vec<CertifiedHeader> = fetch(
                client,
                peer,
                &format!("handoffs/{}/{HANDOFFS_PER_PAGE}", self.header.height),
                HANDOFFS_PER_PAGE as usize * MAX_HEADER_BYTES,
            )?;
            let due: Vec<_> = page
                .into_iter()
                .filter(|c| c.header.height <= remote.height)
                .collect();
            if due.is_empty() {
                break;
            }
            for next in due {
                ensure!(
                    applied < max_handoffs,
                    "more than {max_handoffs} committee handoffs to apply"
                );
                self.apply(next)?;
                applied += 1;
            }
        }
        if self.header.height < remote.height {
            let latest: CertifiedHeader = fetch(
                client,
                peer,
                &format!("header/{}", remote.height),
                MAX_HEADER_BYTES,
            )?;
            ensure!(latest.header == remote, "peer reported a conflicting tip");
            self.apply(latest)?;
        }
        if self.header.height == remote.height {
            ensure!(self.header == remote, "peer reported a conflicting tip");
        }
        Ok(())
    }
    fn apply(&mut self, next: CertifiedHeader) -> Result<()> {
        self.committee = next.verify_skip(&self.header, &self.genesis, &self.committee)?;
        self.header = next.header;
        Ok(())
    }
    pub fn check_checkpoint(&self) -> Result<()> {
        self.genesis.validate()?;
        ensure!(
            self.header.protocol == self.genesis.protocol
                && self.header.genesis == self.genesis.id()?,
            "inconsistent light checkpoint"
        );
        self.committee.validate()?;
        ensure!(
            self.committee.id()? == self.header.next_validators,
            "checkpoint has an incorrect validator set"
        );
        if self.header.height == 0 {
            ensure!(
                self.header.id()? == self.genesis_hash
                    && self.committee == self.genesis.committee(),
                "inconsistent genesis checkpoint"
            );
        }
        Ok(())
    }
    /// A canonical state or registry value proved against the latest header.
    pub fn value(
        &self,
        client: &Agent,
        peer: &str,
        key: Id,
        registry: bool,
    ) -> Result<Option<Vec<u8>>> {
        let k = if registry { "registry" } else { "state" };
        let path: crate::state_proof::Path = fetch(
            client,
            peer,
            &format!("{k}/{}/{key}", self.header.height),
            262_144,
        )?;
        ensure!(path.key == key, "peer proved a different key");
        let root = if registry {
            self.header.registry_root
        } else {
            self.header.state_root
        };
        Ok(path.verify(root)?.map(<[u8]>::to_vec))
    }
}
