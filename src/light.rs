//! Header synchronization anchored to a locally trusted checkpoint. A
//! client applies every committee handoff in order and then the latest
//! header, so it reads a few certificates per epoch instead of every header.
use crate::{
    chain::{Approval, CertifiedHeader, Genesis, Header, ValidatorSet},
    transport::{HANDOFFS_PER_PAGE, MAX_HEADER_BYTES, fetch},
    types::Id,
};
use anyhow::{Result, ensure};
use ureq::Agent;
/// A normal head plus an optional compact certificate. No committee can
/// change strictly between two heights in the same epoch, nor at its start
/// after the checkpoint at that boundary has already been verified.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CompactTip {
    header: Header,
    seal: Option<Seal>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Seal {
    proposal: Approval,
    final_round: u32,
    votes: Vec<u8>,
}

fn same_epoch(genesis: &Genesis, from: u64, to: u64) -> bool {
    genesis
        .staking
        .as_ref()
        .is_none_or(|r| from / r.epoch_blocks == to / r.epoch_blocks)
}

#[cfg(feature = "node")]
impl CompactTip {
    pub(crate) fn read(ledger: &crate::ledger::Ledger, from: u64) -> Result<Self> {
        let header = ledger.head()?;
        let mut tip = Self { header, seal: None };
        let height = tip.header.height;
        if height <= from
            || !same_epoch(ledger.genesis(), from, height)
            || tip.header.validators != tip.header.next_validators
        {
            return Ok(tip);
        }
        let current = ledger.committee()?;
        // Independent reads can race pruning or a committee change. Send
        // just the head in that case and let the ordinary sync path run.
        if tip.header.validators == current.id()?
            && let Some(c) = ledger.certified_headers(height, 1)?.pop()
            && c.header == tip.header
            && c.next_committee.is_none()
        {
            // The ledger only stores finalized certificates. The recipient
            // still verifies every retained signature with verify_skip.
            let chosen = crate::quorum::select(&current, &c.certificate)?;
            tip.seal = Some(Seal {
                proposal: c.proposal,
                final_round: c.final_round,
                votes: crate::quorum::encode_votes(&current, &chosen)?,
            });
        }
        Ok(tip)
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightClient {
    pub genesis: Genesis,
    pub genesis_hash: Id,
    pub header: Header,
    pub committee: ValidatorSet,
    /// The certificate of the header, once this client has applied one.
    #[serde(skip)]
    pub last: Option<CertifiedHeader>,
    /// The committee handoffs it applied, if a joining node wants to keep them.
    #[serde(skip)]
    pub handoffs: Option<Vec<CertifiedHeader>>,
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
        self.sync(client, peer, max_handoffs, false)
    }
    /// Try one bounded request within an epoch. Older peers and epoch
    /// crossings use the standard committee handoff path.
    pub fn update_compact(&mut self, client: &Agent, peer: &str, max_handoffs: u64) -> Result<()> {
        self.sync(client, peer, max_handoffs, true)
    }
    fn sync(&mut self, client: &Agent, peer: &str, max_handoffs: u64, compact: bool) -> Result<()> {
        self.check_checkpoint()?;
        if let Some(rules) = &self.genesis.staking {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_millis();
            ensure!(
                now.saturating_sub(u128::from(self.header.time))
                    < u128::from(rules.withdrawal_delay_ms),
                "light checkpoint is older than the withdrawal delay. \
                 Export a newer one from a node you trust"
            );
        }
        ensure!(
            (1..=65_536).contains(&max_handoffs),
            "handoff limit outside 1..=65536"
        );
        let remote: Header = if compact
            && let Ok(tip) = fetch::<CompactTip>(
                client,
                peer,
                &format!("compact-tip/{}", self.header.height),
                MAX_HEADER_BYTES,
            ) {
            if let Some(seal) = tip.seal {
                ensure!(
                    tip.header.height > self.header.height
                        && same_epoch(&self.genesis, self.header.height, tip.header.height),
                    "compact certificate crosses a possible handoff"
                );
                let certificate = crate::quorum::decode_votes(&self.committee, &seal.votes)?;
                return self.apply(CertifiedHeader {
                    header: tip.header,
                    proposal: seal.proposal,
                    final_round: seal.final_round,
                    certificate,
                    next_committee: None,
                });
            }
            tip.header
        } else {
            fetch(client, peer, "head", 4096)?
        };
        self.reach(client, peer, &remote, max_handoffs)
    }
    /// Follow a peer to a header it returned. After an error this client is
    /// still at a header it verified.
    pub(crate) fn reach(
        &mut self,
        client: &Agent,
        peer: &str,
        remote: &Header,
        max_handoffs: u64,
    ) -> Result<()> {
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
            ensure!(latest.header == *remote, "peer reported a conflicting tip");
            self.apply(latest)?;
        }
        if self.header.height == remote.height {
            ensure!(self.header == *remote, "peer reported a conflicting tip");
        }
        Ok(())
    }
    fn apply(&mut self, next: CertifiedHeader) -> Result<()> {
        self.committee = next.verify_skip(&self.header, &self.genesis, &self.committee)?;
        self.header = next.header.clone();
        if let Some(handoffs) = &mut self.handoffs
            && next.next_committee.is_some()
        {
            handoffs.push(next.clone());
        }
        self.last = Some(next);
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
