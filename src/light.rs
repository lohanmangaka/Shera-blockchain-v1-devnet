//! Header synchronization anchored to a locally trusted checkpoint.
use crate::{
    chain::{CertifiedHeader, Genesis, Header, ValidatorSet},
    transport::{HEADERS_PER_PAGE, MAX_HEADER_BYTES, get_bounded},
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
        let mut paging = true;
        while self.header.height < target {
            let height = self.header.anchor()?.height;
            let count = (target - self.header.height).min(HEADERS_PER_PAGE);
            if paging && count > 1 {
                let page = get_bounded::<Vec<CertifiedHeader>>(
                    client,
                    peer,
                    &format!("headers/{height}/{count}"),
                    count as usize * (MAX_HEADER_BYTES + 1) + 1,
                );
                match page {
                    Ok(page) => {
                        ensure!(page.len() == count as usize, "incomplete header page");
                        for next in page {
                            self.apply_header(next)?;
                        }
                        continue;
                    }
                    Err(err)
                        if matches!(
                            err.downcast_ref::<ureq::Error>(),
                            Some(ureq::Error::StatusCode(400 | 404))
                        ) =>
                    {
                        // Earlier protocol-2 nodes serve individual headers.
                        paging = false;
                    }
                    Err(err) => return Err(err),
                }
            }
            let next: CertifiedHeader =
                get_bounded(client, peer, &format!("header/{height}"), MAX_HEADER_BYTES)?;
            self.apply_header(next)?;
        }
        if self.header.height == remote.height {
            ensure!(self.header == remote, "peer reported a conflicting tip");
        }
        Ok(())
    }
    fn apply_header(&mut self, next: CertifiedHeader) -> Result<()> {
        self.committee = next.verify(&self.header, &self.genesis, &self.committee)?;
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
