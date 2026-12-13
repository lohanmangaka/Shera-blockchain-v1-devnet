//! Local schema 5. The canonical wire and commitment encodings stay in chain.rs.
//! A body borrows its certificate and anchor fields from its row's header.
//! Proofs and ML-DSA material are raw bytes. Decode one transaction at a time.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::{
    amm::Asset,
    auth::{PublicKey, SIGNATURE_BYTES, Signature},
    chain::{
        Action, ActionProof, Anchor, Approval, Block, CertifiedHeader, Intent, MAX_BLOCK_TXS,
        ProofBytes, Receipt, SendProof, SignedTx,
    },
    proof::MAX_PROOF,
    types::{Amount, Id},
};

type Hash = [u8; 32];
type StoredApproval<'a> = (Hash, &'a [u8], Option<&'a [u8]>);

#[derive(Serialize, Deserialize)]
enum Payload {
    Swap(Hash, String, u128, u128),
    Call(Hash, u64, Vec<u64>, Vec<u64>),
    // Preserve the wire form for uncommon operations, including deployments.
    Other(Vec<u8>),
}

#[derive(Serialize, Deserialize)]
enum Witness<'a> {
    None,
    Public,
    Circuit(&'a [u8]),
    Transfer(u128, u128, &'a [u8]),
    Batch(u128, u128),
}

#[derive(Serialize, Deserialize)]
struct Entry<'a> {
    sender: Hash,
    nonce: u64,
    gas: u64,
    cap: u128,
    tip: u128,
    action: Payload,
    #[serde(borrow)]
    proof: Witness<'a>,
    policy: Option<&'a [u8]>,
    signatures: Vec<StoredApproval<'a>>,
}

impl<'a> Entry<'a> {
    fn pack(tx: &'a SignedTx) -> Result<Self> {
        let i = &tx.intent;
        let action = match &i.action {
            Action::Swap {
                pool,
                input,
                min_out,
            } => Payload::Swap(pool.0, input.symbol.clone(), input.amount.0, min_out.0),
            Action::Call {
                template,
                slot,
                public,
                outputs,
            } => Payload::Call(template.0, *slot, public.clone(), outputs.clone()),
            other => Payload::Other(serde_json::to_vec(other)?),
        };
        let proof = match &tx.action_proof {
            ActionProof::None => Witness::None,
            ActionProof::PublicExecution => Witness::Public,
            ActionProof::Circuit { stark } => Witness::Circuit(&stark.0),
            ActionProof::Transfer(t) => {
                Witness::Transfer(t.debit_after.0, t.credit_after.0, &t.stark.0)
            }
            ActionProof::BatchTransfer {
                debit_after,
                credit_after,
            } => Witness::Batch(debit_after.0, credit_after.0),
            ActionProof::DeferredTransfer => anyhow::bail!("unfinished transfer in finalized body"),
        };
        Ok(Self {
            sender: i.sender.0,
            nonce: i.nonce,
            gas: i.gas_limit,
            cap: i.fee_cap.0,
            tip: i.tip.0,
            action,
            proof,
            policy: tx.policy_proof.as_ref().map(|p| p.0.as_slice()),
            signatures: tx
                .approvals
                .iter()
                .map(|a| {
                    (
                        a.key.0,
                        a.signature.bytes(),
                        a.public_key.as_ref().map(PublicKey::bytes),
                    )
                })
                .collect(),
        })
    }

    fn unpack(self, anchor: Anchor) -> Result<SignedTx> {
        let action = match self.action {
            Payload::Swap(pool, symbol, amount, min_out) => Action::Swap {
                pool: Id(pool),
                input: Asset {
                    symbol,
                    amount: Amount(amount),
                },
                min_out: Amount(min_out),
            },
            Payload::Call(template, slot, public, outputs) => Action::Call {
                template: Id(template),
                slot,
                public,
                outputs,
            },
            Payload::Other(raw) => serde_json::from_slice(&raw)?,
        };
        let action_proof = match self.proof {
            Witness::None => ActionProof::None,
            Witness::Public => ActionProof::PublicExecution,
            Witness::Circuit(raw) => ActionProof::Circuit { stark: proof(raw)? },
            Witness::Transfer(d, c, raw) => ActionProof::Transfer(SendProof {
                debit_after: Amount(d),
                credit_after: Amount(c),
                stark: proof(raw)?,
            }),
            Witness::Batch(d, c) => ActionProof::BatchTransfer {
                debit_after: Amount(d),
                credit_after: Amount(c),
            },
        };
        ensure!(self.signatures.len() <= 8, "excess stored approvals");
        let mut approvals = Vec::with_capacity(self.signatures.len());
        for (key, signature, public) in self.signatures {
            approvals.push(Approval {
                key: Id(key),
                signature: Signature::from_bytes(signature)?,
                public_key: public.map(PublicKey::from_bytes).transpose()?,
            });
        }
        Ok(SignedTx {
            intent: Intent {
                anchor,
                sender: Id(self.sender),
                nonce: self.nonce,
                gas_limit: self.gas,
                fee_cap: Amount(self.cap),
                tip: Amount(self.tip),
                action,
            },
            approvals,
            action_proof,
            policy_proof: self.policy.map(proof).transpose()?,
        })
    }
}

fn proof(raw: &[u8]) -> Result<ProofBytes> {
    ensure!(
        (1..=MAX_PROOF).contains(&raw.len()),
        "invalid stored proof size"
    );
    Ok(ProofBytes(raw.to_vec()))
}

#[derive(Serialize, Deserialize)]
struct Prefix<'a> {
    roots: Option<(Hash, Hash)>,
    #[serde(borrow)]
    transfers: Option<&'a [u8]>,
}

pub fn body(block: &Block) -> Result<Vec<u8>> {
    let anchor = block.transactions.first().map(|t| &t.intent.anchor);
    let prefix = Prefix {
        roots: anchor.map(|a| (a.state_root.0, a.registry_root.0)),
        transfers: block.transfer_proof.as_ref().map(|p| p.0.as_slice()),
    };
    let capacity = block.transactions.len() * (SIGNATURE_BYTES + 256);
    let mut bytes = postcard::to_extend(&prefix, Vec::with_capacity(capacity))?;
    for tx in &block.transactions {
        ensure!(Some(&tx.intent.anchor) == anchor, "mixed block anchors");
        bytes = postcard::to_extend(&Entry::pack(tx)?, bytes)?;
    }
    Ok(bytes)
}

pub fn block(cert: CertifiedHeader, bytes: &[u8]) -> Result<Block> {
    let (prefix, mut rest) = postcard::take_from_bytes::<Prefix>(bytes)?;
    let header = cert.header;
    let count = header.tx_count as usize;
    ensure!(
        count <= MAX_BLOCK_TXS && prefix.roots.is_some() == (count != 0),
        "bad stored count"
    );
    let mut transactions = Vec::with_capacity(count);
    for _ in 0..count {
        let (state, registry) = prefix.roots.context("missing stored roots")?;
        let (entry, next) = postcard::take_from_bytes::<Entry>(rest)?;
        rest = next;
        transactions.push(entry.unpack(Anchor {
            genesis: header.genesis,
            parent: header.parent,
            height: header.height,
            state_root: Id(state),
            registry_root: Id(registry),
        })?);
    }
    ensure!(rest.is_empty(), "trailing block bytes");
    let block = Block {
        header,
        transactions,
        transfer_proof: prefix.transfers.map(proof).transpose()?,
        proposal: Some(cert.proposal),
        certificate: cert.certificate,
        final_round: Some(cert.final_round),
        next_committee: cert.next_committee,
    };
    block.check_body()?;
    Ok(block)
}

#[derive(Serialize, Deserialize)]
struct Outcome<'a> {
    height: u64,
    sender: Hash,
    gas: u64,
    fee: u128,
    burned: u128,
    output: Option<Hash>,
    #[serde(borrow)]
    swap: Option<(&'a str, u128)>,
}

pub fn outcome(r: &Receipt) -> Result<Vec<u8>> {
    Ok(postcard::to_allocvec(&Outcome {
        height: r.height,
        sender: r.sender.0,
        gas: r.gas_used,
        fee: r.fee.0,
        burned: r.burned.0,
        output: r.output.map(|id| id.0),
        swap: r
            .swap_output
            .as_ref()
            .map(|a| (a.symbol.as_str(), a.amount.0)),
    })?)
}

pub fn receipt(hash: Id, bytes: &[u8]) -> Result<Receipt> {
    let (r, rest) = postcard::take_from_bytes::<Outcome>(bytes)?;
    ensure!(rest.is_empty(), "trailing receipt bytes");
    Ok(Receipt {
        hash,
        height: r.height,
        sender: Id(r.sender),
        gas_used: r.gas,
        fee: Amount(r.fee),
        burned: Amount(r.burned),
        output: r.output.map(Id),
        swap_output: r.swap.map(|(symbol, amount)| Asset {
            symbol: symbol.into(),
            amount: Amount(amount),
        }),
    })
}
