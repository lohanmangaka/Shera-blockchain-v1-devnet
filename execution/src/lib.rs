//! Public proofs for a bounded contract execution domain.
pub mod verifier;

#[cfg(test)]
mod tests {
    use super::verifier::check;
    use miden_vm::{
        Assembler, DefaultHost, ExecutionOptions, FastProcessor, Prover, StackInputs,
        advice::{AdviceInputs, AdviceStack},
    };
    #[test]
    fn smoke() {
        let p = Assembler::default()
            .assemble_program(
                "shera",
                "begin adv_push.1 mem_store.0 mem_load.0 push.5 add swap drop end",
            )
            .unwrap()
            .unwrap_program();
        let a = AdviceInputs::default().with_stack(AdviceStack::try_from_values([3]).unwrap());
        let w =
            FastProcessor::new_with_options(StackInputs::default(), a, ExecutionOptions::default())
                .unwrap()
                .execute_for_proving_sync(&p, &mut DefaultHost::default())
                .unwrap();
        let out = *w.claim().stack_outputs();
        let proof = Prover::new().prove(w).unwrap().to_bytes();
        let sec = check(p.hash(), StackInputs::default(), out, &proof).unwrap();
        println!("smoke {} bytes {sec}", proof.len());
    }
}
