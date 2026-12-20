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
        ExecutionOptions::new(Some(65536), 4096, 4096)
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
