use crt_zkvm::{
    circuit,
    proof::{self, Transfer},
    types::Id,
};

#[test]
fn circuit_proof_binds_key_context_and_state() {
    let source = "CHUNK_START\nREAD r0\nLOAD r1 priv0\nRANGE_CHECK r1 8\nADD r0 r0 r1\nWRITE r0\nCHUNK_END\nHALT\n";
    let program = circuit::compile(source, &|_| unreachable!()).unwrap();
    let key = proof::verification_key(&program).unwrap();
    let txn = Id([1; 32]);
    let (output, stark) = proof::prove_call(&program, txn, &[], &[25], 9).unwrap();
    assert_eq!(output, 34);
    proof::verify_call(key, txn, &[], 9, 34, &stark).unwrap();
    assert!(proof::verify_call(key, Id([2; 32]), &[], 9, 34, &stark).is_err());
    assert!(proof::verify_call(key, txn, &[], 9, 35, &stark).is_err());
    assert!(proof::verify_call(key, txn, &[], 8, 34, &stark).is_err());
    assert!(proof::prove_call(&program, txn, &[], &[256], 9).is_err());
    let mut corrupt = stark.clone();
    corrupt[stark.len() / 2] ^= 1;
    assert!(proof::verify_call(key, txn, &[], 9, 34, &corrupt).is_err());
}
#[test]
fn transfer_proof_covers_full_width_with_borrow_and_carry() {
    let transfer = Transfer {
        debit_before: 1 << 90,
        amount: (1 << 70) + 1,
        debit_after: (1 << 90) - (1 << 70) - 1,
        credit_before: (1 << 100) - 1,
        credit_after: (1 << 100) + (1 << 70),
    };
    let txn = Id([3; 32]);
    let bytes = proof::prove_transfer(txn, transfer).unwrap();
    proof::verify_transfer(txn, transfer, &bytes).unwrap();
    let mut altered = transfer;
    altered.credit_after += 1;
    assert!(proof::verify_transfer(txn, altered, &bytes).is_err());
    assert!(proof::prove_transfer(txn, altered).is_err());
}

#[test]
fn reusable_template_binds_caller_and_every_state_cell() {
    let src = "LOAD r2 caller0\nLOAD r1 priv0\nJUMP r1 increment\nASSERT r2 0\nincrement:\nREAD r0 1\nADD r0 slot_lo r0\nWRITE 1 r0\nWRITE r2\nHALT\n";
    let program = circuit::compile(src, &|_| unreachable!()).unwrap();
    assert_eq!(program.state_cells(), 2);
    let prepared = proof::PreparedCircuit::new(program).unwrap();
    let call = proof::Call {
        context: Id([1; 32]),
        env: circuit::Environment {
            caller: Id([1; 32]),
            slot: 5,
            height: 77,
        },
        public: &[],
        old: [8, 4, 0, 0],
    };
    let (out, bytes) = prepared.prove(call, &[1]).unwrap();
    assert_eq!(out, [0x01010101, 9, 0, 0]);
    proof::verify_call_in(prepared.key(), call, out, &bytes).unwrap();
    let mut forged = call;
    forged.env.caller = Id([2; 32]);
    assert!(proof::verify_call_in(prepared.key(), forged, out, &bytes).is_err());
    let mut forged = out;
    forged[1] = 8;
    assert!(proof::verify_call_in(prepared.key(), call, forged, &bytes).is_err());
    assert!(prepared.prove(call, &[0]).is_err());
}

#[test]
fn batch_binds_each_row_and_handles_padding() {
    let mut batch: Vec<_> = [3, 5, 7]
        .into_iter()
        .map(|amount| Transfer {
            debit_before: 10,
            amount,
            debit_after: 10 - amount,
            credit_before: 5,
            credit_after: 5 + amount,
        })
        .collect();
    let context = Id([8; 32]);
    let proof = proof::prove_batch(context, &batch).unwrap();
    proof::verify_batch(context, &batch, &proof).unwrap();
    batch.rotate_left(1);
    assert!(proof::verify_batch(context, &batch, &proof).is_err());
}
