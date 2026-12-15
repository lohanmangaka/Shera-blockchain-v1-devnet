use crt_zkvm::{circuit, proof, types::Id};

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
