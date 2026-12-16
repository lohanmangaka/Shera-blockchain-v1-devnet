//! Local schema 6. Bodies, certificates and receipts use the canonical
//! encoding, so a stored block round-trips to the exact committed bytes.
//! A body holds the transactions. Its certificate row holds the header.
use anyhow::{Result, ensure};

use crate::{
    chain::{Block, CertifiedHeader, MAX_BLOCK_TXS, Receipt, SignedTx},
    types::{Id, decode, encode},
};

pub fn body(block: &Block) -> Result<Vec<u8>> {
    encode(&block.transactions)
}

pub fn block(cert: CertifiedHeader, bytes: &[u8]) -> Result<Block> {
    let transactions: Vec<SignedTx> = decode(bytes)?;
    ensure!(
        transactions.len() <= MAX_BLOCK_TXS,
        "stored body has too many transactions"
    );
    let block = Block {
        header: cert.header,
        transactions,
        proposal: Some(cert.proposal),
        certificate: cert.certificate,
        final_round: Some(cert.final_round),
        next_committee: cert.next_committee,
    };
    block.check_body()?;
    Ok(block)
}

pub fn outcome(r: &Receipt) -> Result<Vec<u8>> {
    encode(r)
}

pub fn receipt(hash: Id, bytes: &[u8]) -> Result<Receipt> {
    let receipt: Receipt = decode(bytes)?;
    ensure!(
        receipt.hash == hash,
        "stored receipt belongs to another transaction"
    );
    Ok(receipt)
}
