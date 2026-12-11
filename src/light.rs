//! Header synchronization anchored to a locally trusted checkpoint.
use crate::{
    chain::{CertifiedHeader, Genesis, Header, MAX_CERT_BYTES, VERSION, ValidatorSet},
    transport::get_bounded,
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
        let db =
            crate::ledger::Ledger::initialize(std::path::Path::new(":memory:"), genesis.clone())?;
        let header = db.head()?;
        let committee = genesis.committee();
        Ok(Self {
            genesis,
            genesis_hash: header.id()?,
            header,
            committee,
        })
    }
    pub fn update(&mut self, client: &Agent, peer: &str) -> Result<()> {
        self.update_bounded(client, peer, 512)
    }
    pub fn update_bounded(&mut self, client: &Agent, peer: &str, max_headers: u64) -> Result<()> {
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
            (1..=4096).contains(&max_headers),
            "header sync limit outside 1..=4096"
        );
        let remote: Header = get_bounded(client, peer, "head", 4096)?;
        ensure!(
            remote.genesis == self.genesis.id()?,
            "peer has a different genesis"
        );
        let target = remote
            .height
            .min(self.header.height.saturating_add(max_headers));
        while self.header.height < target {
            let height = self.header.anchor()?.height;
            let next: CertifiedHeader = get_bounded(
                client,
                peer,
                &format!("header/{height}"),
                MAX_CERT_BYTES + 65536,
            )?;
            self.committee = next.verify(&self.header, &self.genesis, &self.committee)?;
            self.header = next.header;
        }
        if self.header.height == remote.height {
            ensure!(self.header == remote, "peer reported a conflicting tip");
        }
        Ok(())
    }
    pub fn check_checkpoint(&self) -> Result<()> {
        self.genesis.validate()?;
        ensure!(
            self.header.protocol == VERSION && self.header.genesis == self.genesis.id()?,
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
    pub fn value(
        &self,
        client: &Agent,
        peer: &str,
        key: Id,
        registry: bool,
    ) -> Result<Option<Vec<u8>>> {
        let k = if registry { "registry" } else { "state" };
        let path: crate::state_proof::Path = get_bounded(
            client,
            peer,
            &format!("{k}/{}/{key}", self.header.height),
            262144,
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
