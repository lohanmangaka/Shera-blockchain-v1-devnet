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
    let claim = ExecutionClaim::new(image, KernelDescriptor::default(), inputs, outputs);
    let result = Verifier::new()
        .verify(&claim, &proof)
        .map_err(|e| anyhow!("{e:?}"))?;
    ensure!(result.is_complete(), "outstanding proof work");
    Ok(result.vm_security_parameters().conjectured_security_level())
}
