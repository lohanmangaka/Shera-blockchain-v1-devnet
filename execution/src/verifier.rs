//! This module must not depend on a compiler, interpreter, state, or guest advice.
use anyhow::{Result, anyhow, ensure};
use miden_vm::{
    ExecutionClaim, ExecutionProof, HashFunction, KernelDescriptor, StackInputs, StackOutputs,
    Verifier, Word,
};

pub fn check(image: Word, inputs: StackInputs, outputs: StackOutputs, bytes: &[u8]) -> Result<u32> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= 2 * 1024 * 1024,
        "bad proof size"
    );
    let proof = ExecutionProof::read_from_bytes(bytes).map_err(|e| anyhow!("{e:?}"))?;
    ensure!(
        !proof.has_precompiles() && proof.vm().proof.hash_fn() == HashFunction::Blake3_256,
        "unexpected proof configuration"
    );
    ensure!(proof.to_bytes() == bytes, "non-canonical proof");
    let claim = ExecutionClaim::new(image, KernelDescriptor::default(), inputs, outputs);
    let result = Verifier::new()
        .verify(&claim, &proof)
        .map_err(|e| anyhow!("{e:?}"))?;
    ensure!(result.is_complete(), "outstanding proof work");
    let bits = result.vm_security_parameters().conjectured_security_level();
    ensure!(bits >= 96, "below research profile");
    Ok(bits)
}

use crate::model::*;
use crt_zkvm::{
    auth::{PublicKey, Signature},
    types::{Id, hash},
};
use miden_core::Felt;

#[derive(Debug, Clone, Copy)]
pub struct Context {
    pub chain: Id,
    pub image: Word,
    pub pre: Word,
    pub height: u32,
    pub time: u32,
}

impl Context {
    pub(crate) fn inputs(self, n: usize) -> Result<StackInputs> {
        ensure!((1..=64).contains(&n), "invalid batch size");
        StackInputs::new(&[n as u32, self.height, self.time].map(Felt::from_u32))
            .map_err(|e| anyhow!("{e:?}"))
    }
    /// Sign the exact ordered batch and position, including the authenticated parent.
    pub fn messages(self, calls: &[Call]) -> Result<Vec<Id>> {
        self.inputs(calls.len())?;
        let batch = hash(
            "Shera public domain v1",
            &[
                &self.chain.0,
                &self.image.as_bytes(),
                &self.pre.as_bytes(),
                &self.height.to_le_bytes(),
                &self.time.to_le_bytes(),
                &call_root(calls)?.as_bytes(),
                &(calls.len() as u32).to_le_bytes(),
            ],
        );
        Ok((0..calls.len() as u32)
            .map(|i| hash("Shera public slot v1", &[&batch.0, &i.to_le_bytes()]))
            .collect())
    }
    pub fn signatures(
        self,
        keys: &[PublicKey; USERS],
        calls: &[Call],
        sigs: &[Signature],
    ) -> Result<()> {
        ensure!(sigs.len() == calls.len(), "wrong signature count");
        for ((c, m), s) in calls.iter().zip(self.messages(calls)?).zip(sigs) {
            keys[c.sender as usize].verify(m, s)?;
        }
        Ok(())
    }
    pub fn execution(
        self,
        calls: &[Call],
        post: Word,
        receipts: &[Receipt],
        proof: &[u8],
    ) -> Result<u32> {
        let inputs = self.inputs(calls.len())?;
        check(
            self.image,
            inputs,
            outputs(self.pre, calls, post, receipts)?,
            proof,
        )
    }
}

fn call_root(calls: &[Call]) -> Result<Word> {
    let mut h = word(CALL_TAG);
    for c in calls {
        for x in c.words()? {
            h = extend(h, word(x))
        }
    }
    Ok(h)
}

pub(crate) fn outputs(
    pre: Word,
    calls: &[Call],
    post: Word,
    receipts: &[Receipt],
) -> Result<StackOutputs> {
    ensure!(calls.len() == receipts.len(), "receipt count");
    let mut h = word(RECEIPT_TAG);
    for (c, r) in calls.iter().zip(receipts) {
        ensure!(
            r.gas <= c.gas.into()
                && r.events.len() <= 16
                && r.payments.len() <= 1024
                && (r.ok || (r.events.is_empty() && r.payments.is_empty())),
            "invalid receipt"
        );
        for &(to, a, n) in &r.payments {
            ensure!(
                to < USERS + CONTRACTS && (1..=ASSETS as u128).contains(&a) && n > 0,
                "invalid payment"
            )
        }
        h = r.extend(h);
    }
    let fields = [pre, post, call_root(calls)?, h]
        .into_iter()
        .flat_map(|w| std::array::from_fn::<_, 4, _>(|i| w[i]))
        .collect::<Vec<_>>();
    StackOutputs::new(&fields).map_err(|e| anyhow!("{e:?}"))
}
