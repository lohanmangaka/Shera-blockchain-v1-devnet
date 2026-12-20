use crate::{
    model::*,
    verifier::{Context, outputs},
};
use anyhow::{Result, anyhow, ensure};
use miden_vm::{
    DefaultHost, ExecutionOptions, ExecutionWitness, FastProcessor, Program, Prover, Word,
    advice::{AdviceInputs, AdviceStack},
};

pub(crate) fn witness(
    program: &Program,
    ctx: Context,
    state: &State,
    calls: &[Call],
) -> Result<ExecutionWitness> {
    ensure!(
        program.hash() == ctx.image && state.root() == ctx.pre,
        "incorrect parent"
    );
    let inputs = ctx.inputs(calls.len())?;
    let mut data = state.0.to_vec();
    for c in calls {
        data.extend(c.words()?);
    }
    let stack = AdviceStack::try_from_values(
        data.into_iter()
            .flat_map(|x| limbs(x).into_iter().rev().map(u64::from)),
    )
    .map_err(|e| anyhow!("{e:?}"))?;
    let a = AdviceInputs::default().with_stack(stack);
    let mut host = DefaultHost::default()
        .with_library(&miden_core_lib::CoreLibrary::default())
        .map_err(|e| anyhow!("{e:?}"))?;
    FastProcessor::new_with_options(
        inputs,
        a,
        ExecutionOptions::new(Some(1 << crate::verifier::MAX_LOG_HEIGHT), 4096, 4096)
            .map_err(|e| anyhow!("{e:?}"))?
            .with_overlapped_trace_build(false),
    )
    .map_err(|e| anyhow!("{e:?}"))?
    .execute_for_proving_sync(program, &mut host)
    .map_err(|e| anyhow!("{e:?}"))
}

pub fn prove(
    program: &Program,
    ctx: Context,
    state: &State,
    calls: &[Call],
    post: Word,
    receipts: &[Receipt],
) -> Result<Vec<u8>> {
    let expected = outputs(ctx.pre, calls, post, receipts)?;
    let w = witness(program, ctx, state, calls)?;
    let actual = *w.claim().stack_outputs();
    ensure!(actual == expected, "guest {actual:?}, native {expected:?}");
    let p = Prover::new()
        .with_max_prover_memory_bytes(512 << 20)
        .prove(w)
        .map_err(|e| anyhow!("{e:?}"))?;
    Ok(p.to_bytes())
}

use crate::{
    native,
    verifier::{Batch, GROUP, MAX_BATCH, Segment},
};
use crt_zkvm::{auth::Signature, contract::Contract};

/// The prover retains the state. Only return a new state after every
/// segment has succeeded. The caller can retry with a smaller group size.
pub fn batch(
    program: &Program,
    code: &[Contract],
    ctx: Context,
    state: &State,
    calls: Vec<Call>,
    signatures: Vec<Signature>,
    group: usize,
) -> Result<(State, Batch)> {
    ensure!(
        (1..=MAX_BATCH).contains(&calls.len())
            && signatures.len() == calls.len()
            && (1..=GROUP).contains(&group),
        "invalid batch"
    );
    let mut current = state.clone();
    let mut receipts = Vec::with_capacity(calls.len());
    let mut segments = vec![];
    let mut sub = ctx;
    for slice in calls.chunks(group) {
        let mut next = current.clone();
        let result = native::execute(code, &mut next, slice, ctx.height, ctx.time)?;
        let post = next.root();
        let proof = prove(program, sub, &current, slice, post, &result)?;
        receipts.extend(result);
        segments.push(Segment {
            end: receipts.len(),
            post,
            proof,
        });
        sub.pre = post;
        current = next;
    }
    Ok((
        current,
        Batch {
            calls,
            signatures,
            receipts,
            segments,
            post: sub.pre,
        },
    ))
}
