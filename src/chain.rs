//! Wire types and consensus rules shared by full nodes and light clients.
//! Every digest covers the canonical postcard encoding of a structure.
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

#[cfg(feature = "node")]
use crate::{
    auth::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES},
    circuit::{MAX_PUBLIC, MAX_SOURCE, STATE_CELLS},
    contract::{DEPOSIT_GAS, INVOKE_GAS, MAX_ACCOUNTS, MAX_ARGS, MAX_DEPOSITS},
    proof::{MAX_PROOF, VerificationKey},
    types::{NATIVE, NATIVE_ASSET, address},
};
use crate::{
    auth::{PublicKey, Scheme, Signature, SigningKey},
    staking::StakeRules,
    types::{Amount, GWEI, Id, SUPPLY, UNIT, digest, hash, public, valid_name},
};

pub const VERSION: u16 = 5;
/// A full-target block of swaps takes about half a second of validator
/// processing on a Kirin 710 phone with either signature scheme, because
/// ML-DSA-44 signatures pay for their extra cost. See EDGE_RESULTS.md.
pub const BLOCK_GAS_LIMIT: u64 = 60_000_000;
pub const TARGET_GAS: u64 = BLOCK_GAS_LIMIT / 2;
pub const MAX_BLOCK_TXS: usize = 2048;
/// Gas each ML-DSA-44 signature costs beyond an FN-DSA-512 one. On the test
/// phone an ML-DSA-44 swap took 0.37 ms more validator processing than an
/// FN-DSA-512 swap, which is what 22,000 gas pays for at the FN-DSA-512 rate.
/// The extra bytes, checking and storage of the larger signature are in it.
pub const ML_DSA_SIGNATURE_GAS: u64 = 22_000;
/// Extra gas that one signature of this scheme costs.
pub fn scheme_gas(scheme: Scheme) -> u64 {
    match scheme {
        Scheme::MlDsa44 => ML_DSA_SIGNATURE_GAS,
        Scheme::FnDsa512 => 0,
    }
}
/// Canonical bytes of a finalized block, including its certificate.
pub const MAX_BLOCK_BYTES: usize = 4 * 1024 * 1024;
/// A transaction expires at most this many heights after the current head.
pub const MAX_LIFETIME: u64 = 1024;
pub const MAX_VALIDATORS: usize = 32;
/// Canonical bytes of a certificate: one signed vote per validator.
pub const MAX_CERT_BYTES: usize = MAX_VALIDATORS * (crate::auth::SIGNATURE_BYTES + 48) + 1024;
#[cfg(feature = "node")]
pub const MAX_TX_BYTES: usize =
    2 * MAX_PROOF + MAX_SOURCE + 8 * (PUBLIC_KEY_BYTES + SIGNATURE_BYTES + 48) + 4096;
#[cfg(feature = "node")]
pub const REGISTER_FEE: u128 = UNIT;
#[cfg(feature = "node")]
pub const PROOF_GAS: u64 = 5_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Validator {
    pub key: Id,
    pub power: u64,
    pub public_key: PublicKey,
    #[serde(default)]
    pub peer: Option<SocketAddr>,
}
impl Validator {
    pub fn new(public_key: PublicKey, power: u64) -> Self {
        Self {
            key: public_key.id(),
            power,
            public_key,
            peer: None,
        }
    }
    pub fn with_peer(mut self, peer: Option<SocketAddr>) -> Self {
        self.peer = peer;
        self
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Genesis {
    pub protocol: u16,
    pub chain_id: String,
    pub timestamp: u64,
    pub block_millis: u64,
    pub validators: Vec<Validator>,
    #[serde(default)]
    pub staking: Option<StakeRules>,
    pub allocations: BTreeMap<Id, Amount>,
    pub maintenance: Id,
    pub faucet: Option<Id>,
    pub faucet_limit: Amount,
}
impl Genesis {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.protocol == VERSION, "unsupported Shera protocol");
        valid_name(&self.chain_id)?;
        self.committee().validate()?;
        ensure!(
            self.block_millis <= 3_600_000 && (self.validators.len() == 1 || self.block_millis > 0),
            "invalid block interval"
        );
        if let Some(staking) = &self.staking {
            ensure!(self.block_millis > 0, "staking requires a timed network");
            staking.validate(self.block_millis)?;
            for validator in &self.validators {
                let stake = u128::from(validator.power) * UNIT;
                let owner = crate::types::address(validator.key);
                ensure!(
                    stake >= staking.minimum_bond.0
                        && self.allocations.get(&owner).is_some_and(|v| v.0 >= stake),
                    "genesis validator is missing its initial stake"
                );
            }
        }
        ensure!(
            !self.allocations.is_empty() && self.allocations.len() <= 4096,
            "invalid genesis allocation count"
        );
        let total = self.allocations.values().try_fold(0u128, |sum, a| {
            ensure!(a.0 > 0, "empty genesis allocation");
            sum.checked_add(a.0)
                .ok_or_else(|| anyhow::anyhow!("genesis allocation overflow"))
        })?;
        ensure!(
            total == SUPPLY,
            "genesis allocations must exactly equal 100 million SHERA"
        );
        match self.faucet {
            Some(a) => ensure!(
                self.faucet_limit.0 > 0
                    && self
                        .allocations
                        .get(&a)
                        .is_some_and(|x| x.0 >= self.faucet_limit.0),
                "invalid faucet allocation or limit"
            ),
            None => ensure!(
                self.faucet_limit.0 == 0,
                "faucet limit requires a faucet address"
            ),
        }
        Ok(())
    }
    /// The chain identifier signed by every transaction.
    pub fn id(&self) -> Result<Id> {
        digest("Shera v4 genesis parameters", self)
    }
    pub fn committee(&self) -> ValidatorSet {
        ValidatorSet {
            members: self.validators.clone(),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatorSet {
    pub members: Vec<Validator>,
}
impl ValidatorSet {
    pub fn id(&self) -> Result<Id> {
        digest("Shera v4 active validator set", self)
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.members.is_empty() && self.members.len() <= MAX_VALIDATORS,
            "invalid validator count"
        );
        let mut keys = BTreeSet::new();
        for v in &self.members {
            ensure!(
                v.power > 0 && keys.insert(v.key),
                "duplicate or zero-power validator"
            );
            ensure!(
                v.key == v.public_key.id(),
                "validator key fingerprint mismatch"
            );
            crate::staking::validate_peer(v.peer)?;
        }
        Ok(())
    }
    pub fn leader(&self, height: u64, round: u32) -> Id {
        let count = self.members.len() as u64;
        let index = (height.saturating_sub(1) % count + u64::from(round)) % count;
        self.members[index as usize].key
    }
    fn validator(&self, key: Id) -> Result<&Validator> {
        self.members
            .iter()
            .find(|v| v.key == key)
            .ok_or_else(|| anyhow::anyhow!("unknown validator"))
    }
    pub fn check_validator(&self, key: Id) -> Result<()> {
        self.validator(key).map(|_| ())
    }
    pub fn verify_validator(&self, approval: &Approval, message: Id) -> Result<()> {
        ensure!(
            approval.public_key.is_none(),
            "consensus approvals use the registered validator key"
        );
        approval.verify_with_key(&self.validator(approval.key)?.public_key, message)
    }
    pub fn verify_votes(
        &self,
        header: &Header,
        round: u32,
        phase: Phase,
        cert: &[Approval],
    ) -> Result<()> {
        ensure!(round >= header.round, "vote round predates block");

        let total: u128 = self.members.iter().map(|v| u128::from(v.power)).sum();
        let mut signed = 0;
        let message = header.vote_message(round, phase)?;
        for approval in checked_approvals(cert, MAX_VALIDATORS)? {
            self.verify_validator(approval, message)?;
            signed += u128::from(self.validator(approval.key)?.power);
        }
        ensure!(
            signed * 3 > total * 2,
            "certificate needs more than two thirds of voting power"
        );
        Ok(())
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub key: Id,
    pub signature: Signature,
    #[serde(default)]
    pub public_key: Option<PublicKey>,
}
impl Approval {
    pub fn new(key: &SigningKey, message: Id) -> Self {
        Self {
            key: public(key),
            signature: key.sign(message),
            public_key: None,
        }
    }
    pub fn with_public_key(mut self, key: &SigningKey) -> Self {
        self.public_key = Some(key.verifying_key().clone());
        self
    }
    pub fn verify_with_key(&self, key: &PublicKey, message: Id) -> Result<()> {
        ensure!(self.key == key.id(), "signer key fingerprint mismatch");
        key.verify(message, &self.signature)
    }
}
pub fn checked_approvals(approvals: &[Approval], max: usize) -> Result<&[Approval]> {
    ensure!(
        approvals.len() <= max && approvals.windows(2).all(|w| w[0].key < w[1].key),
        "approval keys must be unique and sorted"
    );
    Ok(approvals)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub protocol: u16,
    pub genesis: Id,
    pub height: u64,
    pub round: u32,
    pub parent: Id,
    pub time: u64,
    pub producer: Id,
    pub validators: Id,
    pub next_validators: Id,
    pub state_root: Id,
    pub registry_root: Id,
    pub tx_root: Id,
    pub receipt_root: Id,
    pub tx_count: u32,
    pub gas_used: u64,
    pub base_fee: Amount,
}
impl Header {
    pub fn id(&self) -> Result<Id> {
        digest("Shera v4 block header", self)
    }
    /// Height of the block that extends this header.
    pub fn next_height(&self) -> Result<u64> {
        self.height
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("height overflow"))
    }
    pub fn proposal_message(&self) -> Result<Id> {
        Ok(hash("Shera v4 block proposal", &[&self.id()?.0]))
    }
    pub fn vote_message(&self, round: u32, phase: Phase) -> Result<Id> {
        Ok(vote_message(self.id()?, round, phase))
    }
    pub fn child_fee(&self) -> Result<u128> {
        let Amount(fee) = self.base_fee;
        let diff = self.gas_used.abs_diff(TARGET_GAS);
        let adj = fee
            .checked_mul(u128::from(diff))
            .ok_or_else(|| anyhow::anyhow!("base fee overflow"))?
            / u128::from(TARGET_GAS)
            / 8;
        if self.gas_used > TARGET_GAS {
            Ok(fee
                .checked_add(adj.max(1))
                .ok_or_else(|| anyhow::anyhow!("base fee overflow"))?)
        } else {
            Ok(fee.saturating_sub(adj).max(GWEI))
        }
    }
    pub fn verify_child(
        &self,
        parent: &Header,
        genesis: &Genesis,
        current: &ValidatorSet,
    ) -> Result<()> {
        let height = parent.next_height()?;
        ensure!(
            self.protocol == genesis.protocol
                && self.protocol == parent.protocol
                && self.genesis == parent.genesis
                && self.parent == parent.id()?
                && self.height == height,
            "block does not extend the certified parent"
        );
        ensure!(
            self.validators == parent.next_validators && self.validators == current.id()?,
            "unexpected parent validator set"
        );
        ensure!(
            self.producer == current.leader(height, self.round),
            "unexpected proposer"
        );
        ensure!(
            self.base_fee.0 == parent.child_fee()? && self.gas_used <= BLOCK_GAS_LIMIT,
            "invalid block fee or gas"
        );
        ensure!(
            self.time
                >= parent
                    .time
                    .checked_add(genesis.block_millis)
                    .ok_or_else(|| anyhow::anyhow!("time overflow"))?,
            "block timestamp precedes its slot"
        );
        ensure!(
            self.tx_count as usize <= MAX_BLOCK_TXS,
            "too many transactions"
        );
        Ok(())
    }
    pub fn next_committee(
        &self,
        g: &Genesis,
        current: &ValidatorSet,
        changes: Option<&ValidatorSet>,
    ) -> Result<ValidatorSet> {
        if let Some(next) = changes {
            ensure!(
                g.staking
                    .as_ref()
                    .is_some_and(|s| s.epoch_ends_at(self.height)),
                "validator changes are only allowed at an epoch boundary"
            );
            next.validate()?;
            ensure!(
                next.id()? == self.next_validators && self.next_validators != self.validators,
                "incorrect announced committee"
            );
            Ok(next.clone())
        } else {
            ensure!(
                self.next_validators == self.validators,
                "missing committee announcement"
            );
            Ok(current.clone())
        }
    }
}

#[cfg(feature = "node")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Block {
    pub header: Header,
    pub transactions: Vec<SignedTx>,
    pub proposal: Option<Approval>,
    pub certificate: Vec<Approval>,
    pub final_round: Option<u32>,
    #[serde(default)]
    pub next_committee: Option<ValidatorSet>,
}
#[cfg(feature = "node")]
impl Block {
    pub fn check_body(&self) -> Result<()> {
        ensure!(
            self.transactions.len() == self.header.tx_count as usize
                && tx_root(&self.transactions)? == self.header.tx_root,
            "transaction commitment mismatch"
        );
        ensure!(
            encoded_len(self)? <= MAX_BLOCK_BYTES,
            "block exceeds byte limit"
        );
        Ok(())
    }
    pub fn check_proposal(
        &self,
        parent: &Header,
        genesis: &Genesis,
        current: &ValidatorSet,
    ) -> Result<()> {
        self.header.verify_child(parent, genesis, current)?;
        let sig = self
            .proposal
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing proposer signature"))?;
        ensure!(
            sig.key == self.header.producer,
            "proposer signature uses another key"
        );
        current.verify_validator(sig, self.header.proposal_message()?)?;
        self.header
            .next_committee(genesis, current, self.next_committee.as_ref())?;
        self.check_body()
    }
    pub fn verify_certified(
        &self,
        parent: &Header,
        genesis: &Genesis,
        current: &ValidatorSet,
    ) -> Result<()> {
        self.check_proposal(parent, genesis, current)?;
        let round = self
            .final_round
            .ok_or_else(|| anyhow::anyhow!("missing precommit round"))?;
        current.verify_votes(&self.header, round, Phase::Precommit, &self.certificate)
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertifiedHeader {
    pub header: Header,
    pub proposal: Approval,
    pub certificate: Vec<Approval>,
    pub final_round: u32,
    #[serde(default)]
    pub next_committee: Option<ValidatorSet>,
}
#[cfg(feature = "node")]
impl TryFrom<&Block> for CertifiedHeader {
    type Error = anyhow::Error;
    fn try_from(b: &Block) -> Result<Self> {
        Ok(Self {
            header: b.header.clone(),
            proposal: b
                .proposal
                .clone()
                .ok_or_else(|| anyhow::anyhow!("missing proposer signature"))?,
            certificate: b.certificate.clone(),
            next_committee: b.next_committee.clone(),
            final_round: b
                .final_round
                .ok_or_else(|| anyhow::anyhow!("missing precommit round"))?,
        })
    }
}
impl CertifiedHeader {
    /// Verify a header from its committee's own certificate, without its
    /// parent. A committee changes only at an epoch boundary that it
    /// certifies itself, so a client that applies every handoff in order can
    /// skip the headers between them. A missing handoff makes the committee
    /// check fail, so a peer can stall a client but not mislead it.
    pub fn verify_skip(
        &self,
        last: &Header,
        genesis: &Genesis,
        current: &ValidatorSet,
    ) -> Result<ValidatorSet> {
        let h = &self.header;
        ensure!(
            h.protocol == genesis.protocol && h.genesis == last.genesis && h.height > last.height,
            "header does not extend the checkpoint"
        );
        ensure!(
            h.validators == current.id()?,
            "header was certified by another committee"
        );
        ensure!(
            self.proposal.key == h.producer && h.producer == current.leader(h.height, h.round),
            "unexpected proposer key"
        );
        current.verify_validator(&self.proposal, h.proposal_message()?)?;
        current.verify_votes(h, self.final_round, Phase::Precommit, &self.certificate)?;
        h.next_committee(genesis, current, self.next_committee.as_ref())
    }
    pub fn verify(
        &self,
        parent: &Header,
        genesis: &Genesis,
        current: &ValidatorSet,
    ) -> Result<ValidatorSet> {
        self.header.verify_child(parent, genesis, current)?;
        ensure!(
            self.proposal.key == self.header.producer,
            "unexpected proposer key"
        );
        current.verify_validator(&self.proposal, self.header.proposal_message()?)?;
        current.verify_votes(
            &self.header,
            self.final_round,
            Phase::Precommit,
            &self.certificate,
        )?;
        self.header
            .next_committee(genesis, current, self.next_committee.as_ref())
    }
}

/// What a validator signs to vote in a phase and round for the block whose
/// header has this identifier.
pub fn vote_message(block: Id, round: u32, phase: Phase) -> Id {
    hash(phase.domain(), &[&block.0, &round.to_le_bytes()])
}
/// Prevotes identify the block a quorum considers valid. Only precommits finalize it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Prevote,
    Precommit,
}
impl Phase {
    fn domain(self) -> &'static str {
        match self {
            Self::Prevote => "Shera v4 prevote",
            Self::Precommit => "Shera v4 precommit",
        }
    }
    #[cfg(feature = "node")]
    pub(crate) fn number(self) -> u8 {
        match self {
            Self::Prevote => 0,
            Self::Precommit => 1,
        }
    }
}

#[cfg(feature = "node")]
pub use node::*;

#[cfg(feature = "node")]
mod node {
    use super::*;
    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct PrevoteCertificate {
        pub round: u32,
        pub votes: Vec<Approval>,
    }
    impl PrevoteCertificate {
        pub fn verify(&self, current: &ValidatorSet, h: &Header) -> Result<()> {
            current.verify_votes(h, self.round, Phase::Prevote, &self.votes)
        }
    }
    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct LockedBlock {
        pub block: Block,
        pub prevotes: PrevoteCertificate,
    }
    impl LockedBlock {
        pub fn verify(&self, parent: &Header, g: &Genesis, current: &ValidatorSet) -> Result<()> {
            ensure!(
                self.block.certificate.is_empty() && self.block.final_round.is_none(),
                "locked block already finalized"
            );
            self.block.check_proposal(parent, g, current)?;
            self.prevotes.verify(current, &self.block.header)
        }
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct RoundProposal {
        pub round: u32,
        pub block: Block,
        pub justification: Option<PrevoteCertificate>,
        pub approval: Approval,
    }
    impl RoundProposal {
        pub fn message(round: u32, block: &Block, valid_round: Option<u32>) -> Result<Id> {
            let valid_round = valid_round.map_or(0, |r| u64::from(r) + 1);
            Ok(hash(
                "Shera v4 round proposal",
                &[
                    &block.header.id()?.0,
                    &round.to_le_bytes(),
                    &valid_round.to_le_bytes(),
                ],
            ))
        }
        pub fn verify(&self, parent: &Header, g: &Genesis, current: &ValidatorSet) -> Result<()> {
            ensure!(
                self.block.certificate.is_empty() && self.block.final_round.is_none(),
                "proposal already finalized"
            );
            let expected = current.leader(self.block.header.height, self.round);
            ensure!(self.approval.key == expected, "unexpected round proposer");
            let certified = self.justification.as_ref().map(|p| p.round);
            current.verify_validator(
                &self.approval,
                Self::message(self.round, &self.block, certified)?,
            )?;
            match self.justification.as_ref() {
                Some(qc) => {
                    ensure!(
                        qc.round < self.round,
                        "proposal justification must predate the round"
                    );
                    qc.verify(current, &self.block.header)?;
                }
                None => ensure!(
                    self.block.header.round == self.round,
                    "older block requires a prevote certificate"
                ),
            }
            self.block.check_proposal(parent, g, current)
        }
    }
    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct PrecommitRequest {
        pub proposal: RoundProposal,
        pub prevotes: PrevoteCertificate,
    }

    pub fn tx_root(txs: &[SignedTx]) -> Result<Id> {
        let mut scratch = Vec::new();
        let mut list = blake3::Hasher::new_derive_key("Shera v4 transaction list");
        for tx in txs {
            scratch.clear();
            scratch = postcard::to_extend(tx, std::mem::take(&mut scratch))?;
            let leaf = hash("Shera v4 block transaction", &[&scratch]);
            list.update(&(leaf.0.len() as u64).to_le_bytes());
            list.update(&leaf.0);
        }
        Ok(Id(*list.finalize().as_bytes()))
    }
    /// Commits every receipt, so validators agree on each status, fee, event
    /// and payout. A failure reason is local diagnostics and stays outside.
    pub fn receipt_root(receipts: &[Receipt]) -> Result<Id> {
        let mut scratch = Vec::new();
        let mut list = blake3::Hasher::new_derive_key("Shera v4 receipt list");
        for r in receipts {
            let committed = (
                r.hash,
                r.height,
                r.sender,
                r.succeeded(),
                r.gas_used,
                r.fee,
                r.burned,
                r.output,
                &r.events,
                &r.payouts,
            );
            scratch.clear();
            scratch = postcard::to_extend(&committed, std::mem::take(&mut scratch))?;
            let leaf = hash("Shera v4 block receipt", &[&scratch]);
            list.update(&(leaf.0.len() as u64).to_le_bytes());
            list.update(&leaf.0);
        }
        Ok(Id(*list.finalize().as_bytes()))
    }

    /// Size of the canonical encoding, computed without allocating it.
    pub(crate) fn encoded_len(value: &impl Serialize) -> Result<usize> {
        Ok(postcard::experimental::serialized_size(value)?)
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Account {
        pub nonce: u64,
        pub policy: Option<Policy>,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Policy {
        pub keys: Vec<Id>,
        pub threshold: u8,
        pub template: Option<Id>,
    }
    impl Policy {
        pub fn validate(&self) -> Result<()> {
            ensure!(
                (1..=8).contains(&self.keys.len())
                    && self.keys.windows(2).all(|w| w[0] < w[1])
                    && self.threshold > 0
                    && usize::from(self.threshold) <= self.keys.len(),
                "invalid wallet policy"
            );
            ensure!(
                self.keys.iter().all(|k| *k != Id::default()),
                "empty wallet key fingerprint"
            );
            Ok(())
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Token {
        pub id: Id,
        /// Contracts refer to assets by number. SHERA is number 0.
        pub number: u64,
        pub symbol: String,
        pub name: String,
        pub decimals: u8,
        pub supply: Amount,
        pub issuer: Option<Id>,
    }
    impl Token {
        pub fn native() -> Self {
            Self {
                id: Id::default(),
                number: NATIVE_ASSET,
                symbol: NATIVE.to_owned(),
                name: "Shera".to_owned(),
                decimals: 18,
                supply: Amount(SUPPLY),
                issuer: None,
            }
        }
        pub fn validate_symbol(s: &str) -> Result<()> {
            ensure!(
                (1..=10).contains(&s.len())
                    && s.bytes()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                    && s.as_bytes()[0].is_ascii_uppercase(),
                "invalid token symbol"
            );
            Ok(())
        }
    }
    /// Private kinds run on the caller with a STARK. Contracts run on every validator.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum Kind {
        #[default]
        Account,
        Shared,
        Contract,
    }
    impl Kind {
        fn tag(self) -> u8 {
            match self {
                Self::Account => 0,
                Self::Shared => 1,
                Self::Contract => 2,
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Template {
        pub id: Id,
        pub name: String,
        pub version: u32,
        pub creator: Option<Id>,
        pub height: u64,
        pub source: String,
        pub kind: Kind,
        /// Present for private templates.
        pub key: Option<VerificationKey>,
        /// Expanded private steps or contract instructions.
        pub steps: u16,
        pub public: u8,
        pub private: u8,
        pub cells: u8,
    }
    impl Template {
        pub fn address(kind: Kind, source: &str) -> Id {
            hash("Shera v4 template", &[&[kind.tag()], source.as_bytes()])
        }
        pub fn owner(&self, caller: Id) -> Id {
            match self.kind {
                Kind::Account => caller,
                Kind::Shared | Kind::Contract => Id::default(),
            }
        }
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Deposit {
        pub symbol: String,
        pub amount: Amount,
    }
    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub enum Action {
        Send {
            to: Id,
            symbol: String,
            amount: Amount,
        },
        Faucet {
            to: Id,
            amount: Amount,
        },
        CreateToken {
            name: String,
            symbol: String,
            decimals: u8,
            supply: Amount,
        },
        Deploy {
            name: String,
            version: u32,
            kind: Kind,
            source: String,
        },
        /// A proved transition of a private template's cells.
        Call {
            template: Id,
            slot: u64,
            public: Vec<u64>,
            outputs: Vec<u64>,
        },
        /// A contract call executed by every validator.
        Invoke {
            contract: Id,
            args: Vec<Amount>,
            accounts: Vec<Id>,
            deposits: Vec<Deposit>,
        },
        SetPolicy {
            policy: Option<Policy>,
        },
        Bond {
            validator_key: PublicKey,
            amount: Amount,
            possession: Signature,
            peer: Option<SocketAddr>,
        },
        Unbond {
            validator: Id,
        },
        Withdraw {
            validator: Id,
        },
    }
    impl Action {
        pub fn validate_shape(&self) -> Result<()> {
            match self {
                Self::Send { symbol, amount, .. } => {
                    Token::validate_symbol(symbol)?;
                    ensure!(amount.0 > 0, "amount must be positive");
                }
                Self::Faucet { amount, .. } => ensure!(amount.0 > 0, "amount must be positive"),
                Self::CreateToken {
                    name,
                    symbol,
                    decimals,
                    supply,
                } => {
                    Token::validate_symbol(symbol)?;
                    ensure!(
                        !name.trim().is_empty()
                            && name.len() <= 64
                            && !name.chars().any(char::is_control)
                            && *decimals <= 18
                            && supply.0 > 0,
                        "invalid token metadata or supply"
                    );
                }
                Self::Deploy {
                    name,
                    version,
                    source,
                    ..
                } => {
                    valid_name(name)?;
                    ensure!(
                        *version > 0 && source.len() <= MAX_SOURCE,
                        "invalid template version or source length"
                    );
                }
                Self::Call {
                    public, outputs, ..
                } => {
                    ensure!(
                        public.len() <= MAX_PUBLIC && outputs.len() <= STATE_CELLS,
                        "too many public values"
                    );
                }
                Self::Invoke {
                    args,
                    accounts,
                    deposits,
                    ..
                } => {
                    ensure!(
                        args.len() <= MAX_ARGS
                            && accounts.len() < MAX_ACCOUNTS
                            && deposits.len() <= MAX_DEPOSITS,
                        "too many contract arguments, accounts or deposits"
                    );
                    let mut symbols = BTreeSet::new();
                    for d in deposits {
                        Token::validate_symbol(&d.symbol)?;
                        ensure!(
                            d.amount.0 > 0 && symbols.insert(d.symbol.as_str()),
                            "deposits need positive amounts of distinct assets"
                        );
                    }
                }
                Self::Bond { amount, peer, .. } => {
                    ensure!(
                        amount.0 > 0 && amount.0.is_multiple_of(UNIT),
                        "validator bond must be whole SHERA"
                    );
                    crate::staking::validate_peer(*peer)?;
                }
                Self::Unbond { .. } | Self::Withdraw { .. } => {}
                Self::SetPolicy { policy } => {
                    if let Some(p) = policy {
                        p.validate()?
                    }
                }
            }
            Ok(())
        }
        /// Gas charged before any metered contract execution.
        pub fn gas(&self, template: Option<&Template>, policy_proof: bool) -> Result<u64> {
            let base = match self {
                Self::Send { .. } | Self::Faucet { .. } => 21_000,
                Self::CreateToken { .. } => 32_000,
                Self::Deploy { source, .. } => 32_000 + 200 * source.len() as u64,
                Self::Call { .. } => {
                    let t = template
                        .ok_or_else(|| anyhow::anyhow!("call needs a registered template"))?;
                    21_000 + 700 + PROOF_GAS + 20_800 * u64::from(t.cells) + 10 * u64::from(t.steps)
                }
                Self::Invoke { deposits, .. } => INVOKE_GAS + DEPOSIT_GAS * deposits.len() as u64,
                Self::SetPolicy { .. }
                | Self::Bond { .. }
                | Self::Unbond { .. }
                | Self::Withdraw { .. } => 41_000,
            };
            Ok(base + if policy_proof { PROOF_GAS } else { 0 })
        }
        /// SHERA the action moves out of the sender's balance, excluding fees.
        pub fn native_value(&self) -> u128 {
            match self {
                Self::Send { symbol, amount, .. } if symbol == NATIVE => amount.0,
                Self::Faucet { amount, .. } | Self::Bond { amount, .. } => amount.0,
                Self::Invoke { deposits, .. } => deposits
                    .iter()
                    .filter(|d| d.symbol == NATIVE)
                    .map(|d| d.amount.0)
                    .sum(),
                _ => 0,
            }
        }
        /// First public inputs available to a wallet policy circuit.
        /// The operation code and amount limbs are followed by the intent digest limbs.
        pub fn policy_inputs(&self, intent: Id) -> Vec<u64> {
            let (kind, n) = match self {
                Self::Send { amount, .. } => (0, amount.0),
                Self::Faucet { amount, .. } => (1, amount.0),
                Self::CreateToken { supply, .. } => (2, supply.0),
                Self::Deploy { .. } => (3, 0),
                Self::Call { .. } => (4, 0),
                Self::SetPolicy { .. } => (5, 0),
                Self::Bond { amount, .. } => (6, amount.0),
                Self::Unbond { .. } => (7, 0),
                Self::Withdraw { .. } => (8, 0),
                Self::Invoke { .. } => (9, self.native_value()),
            };
            std::iter::once(kind)
                .chain((0..4).map(|i| u64::from((n >> (32 * i)) as u32)))
                .chain(id_limbs(intent))
                .collect()
        }
    }
    pub fn id_limbs(id: Id) -> impl Iterator<Item = u64> {
        (0..8).map(move |i| {
            u64::from(u32::from_le_bytes(
                id.0[4 * i..4 * i + 4].try_into().unwrap(),
            ))
        })
    }

    /// A transaction is valid on one chain until it expires or its nonce is used.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Intent {
        pub chain: Id,
        pub sender: Id,
        pub nonce: u64,
        /// The last height that may include the transaction.
        pub expires: u64,
        pub gas_limit: u64,
        pub fee_cap: Amount,
        pub tip: Amount,
        pub action: Action,
    }
    impl Intent {
        /// What approvals and proofs commit to.
        pub fn digest(&self) -> Result<Id> {
            digest("Shera v4 transaction intent", self)
        }
        /// The transaction's identifier. The expiry height replaces the first
        /// bytes of the digest, so identifiers sort by age and a database adds
        /// new receipts near the end of their table.
        pub fn id(&self) -> Result<Id> {
            let mut id = self.digest()?;
            let prefix = expiry_prefix(self.expires);
            id.0[..prefix.len()].copy_from_slice(&prefix);
            Ok(id)
        }
        pub fn action_context(&self) -> Result<Id> {
            Ok(hash(
                "Shera v4 action STARK statement",
                &[&self.digest()?.0],
            ))
        }
        pub fn policy_context(&self) -> Result<Id> {
            Ok(hash(
                "Shera v4 wallet STARK statement",
                &[&self.digest()?.0],
            ))
        }
    }
    /// The first bytes of the identifiers of transactions that expire at a height.
    pub fn expiry_prefix(height: u64) -> [u8; 4] {
        u32::try_from(height).unwrap_or(u32::MAX).to_be_bytes()
    }

    #[derive(Clone, PartialEq, Eq)]
    pub struct ProofBytes(pub Vec<u8>);
    impl std::fmt::Debug for ProofBytes {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "ProofBytes({} bytes)", self.0.len())
        }
    }
    impl Serialize for ProofBytes {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            if s.is_human_readable() {
                s.serialize_str(&hex::encode(&self.0))
            } else {
                s.serialize_bytes(&self.0)
            }
        }
    }
    impl<'de> Deserialize<'de> for ProofBytes {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            use serde::de::Error;
            let bytes = if d.is_human_readable() {
                let s = String::deserialize(d)?;
                if s.len() > 2 * MAX_PROOF {
                    return Err(D::Error::custom("invalid proof wire length"));
                }
                hex::decode(s).map_err(D::Error::custom)?
            } else {
                serde_bytes_vec(d)?
            };
            if bytes.is_empty() || bytes.len() > MAX_PROOF {
                return Err(D::Error::custom("invalid proof length"));
            }
            Ok(Self(bytes))
        }
    }
    fn serde_bytes_vec<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        struct Bytes;
        impl<'de> serde::de::Visitor<'de> for Bytes {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a byte string")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
                Ok(v.to_vec())
            }
            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
                Ok(v)
            }
        }
        d.deserialize_byte_buf(Bytes)
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub enum ActionProof {
        None,
        Circuit { stark: ProofBytes },
    }
    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct SignedTx {
        pub intent: Intent,
        pub approvals: Vec<Approval>,
        pub action_proof: ActionProof,
        pub policy_proof: Option<ProofBytes>,
    }
    impl SignedTx {
        /// Extra gas for the ML-DSA-44 signatures among the approvals.
        pub fn signature_gas(&self) -> u64 {
            self.approvals
                .iter()
                .map(|a| scheme_gas(a.signature.scheme()))
                .sum()
        }
        pub fn authorization(&self) -> Result<Id> {
            let action = digest("Shera v4 signed action proof", &self.action_proof)?;
            let policy = self
                .policy_proof
                .as_ref()
                .map(|p| hash("Shera v4 signed policy proof", &[&p.0]));
            digest(
                "Shera v4 transaction authorization",
                &(self.intent.digest()?, action, policy),
            )
        }
        pub fn verify_approvals(
            &self,
            account: &Account,
            mut resolve: impl FnMut(Id) -> Result<Option<PublicKey>>,
        ) -> Result<()> {
            let message = self.authorization()?;
            let approvals = checked_approvals(&self.approvals, 8)?;
            let mut verify = |approval: &Approval| -> Result<()> {
                let resolved;
                let key = if let Some(key) = &approval.public_key {
                    key
                } else {
                    resolved = resolve(approval.key)?
                        .ok_or_else(|| anyhow::anyhow!("unregistered wallet key"))?;
                    &resolved
                };
                ensure!(approval.key == key.id(), "signer key fingerprint mismatch");
                key.verify_wallet(message, &approval.signature)
            };
            match &account.policy {
                Some(policy) => {
                    ensure!(
                        approvals.len() >= usize::from(policy.threshold),
                        "too few wallet approvals"
                    );
                    for a in approvals {
                        ensure!(
                            policy.keys.binary_search(&a.key).is_ok(),
                            "signature key is outside the wallet policy"
                        );
                        verify(a)?;
                    }
                }
                None => {
                    let [a] = approvals else {
                        anyhow::bail!("default wallet requires one signature")
                    };
                    ensure!(
                        address(a.key) == self.intent.sender,
                        "signature key does not own wallet"
                    );
                    verify(a)?;
                }
            }
            Ok(())
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub enum Status {
        Success,
        /// The action failed. Its state changes were undone and its gas was charged.
        Failed(String),
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Payout {
        pub symbol: String,
        pub amount: Amount,
        pub to: Id,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Receipt {
        pub hash: Id,
        pub height: u64,
        pub sender: Id,
        pub status: Status,
        pub gas_used: u64,
        pub fee: Amount,
        pub burned: Amount,
        pub output: Option<Id>,
        pub events: Vec<Amount>,
        pub payouts: Vec<Payout>,
    }
    impl Receipt {
        pub fn succeeded(&self) -> bool {
            self.status == Status::Success
        }
    }
}
