#![cfg(feature = "recursion")]

use crt_zkvm::{
    circuit,
    proof::recursive::{self, Aggregate, Invocation, Leaf, Output},
    types::Id,
};

#[test]
fn recursive_contract_proof_binds_both_programs_and_ordered_calls() {
    let compile = |source| circuit::compile(source, &|_| unreachable!()).unwrap();
    let add = compile("READ r0 0\nLOAD r1 priv0\nRANGE_CHECK r1 8\nADD r0 r0 r1\nWRITE 0 r0\nHALT");
    let multiply = compile("READ r0 1\nLOAD r1 pub0\nMUL r0 r0 r1\nWRITE 1 r0\nHALT");
    let invocation = |context, public, old| Invocation {
        context: Id([context; 32]),
        caller: Id([12; 32]),
        slot: 4,
        height: 23,
        public,
        old,
    };
    let started = std::time::Instant::now();
    let (sample, sample_bytes) =
        recursive::prove_leaf(&add, invocation(1, vec![], [3, 0, 0, 0]), &[4]).unwrap();
    let (left_claim, left_bytes) =
        recursive::prove_leaf(&add, invocation(2, vec![], [4, 0, 0, 0]), &[7]).unwrap();
    let (right_claim, right_bytes) =
        recursive::prove_leaf(&multiply, invocation(3, vec![6], [2, 3, 0, 0]), &[]).unwrap();
    let leaves_ms = started.elapsed().as_millis();
    assert_eq!(left_claim.new, [11, 0, 0, 0]);
    assert_eq!(right_claim.new, [2, 18, 0, 0]);
    let sample = Leaf {
        program: &add,
        claim: &sample,
        proof: &sample_bytes,
    };
    let left = Leaf {
        program: &add,
        claim: &left_claim,
        proof: &left_bytes,
    };
    let right = Leaf {
        program: &multiply,
        claim: &right_claim,
        proof: &right_bytes,
    };
    recursive::verify_leaf(&left).unwrap();
    let wrong = compile("READ r0 0\nLOAD r1 priv0\nSUB r0 r0 r1\nWRITE 0 r0\nHALT");
    assert!(
        recursive::verify_leaf(&Leaf {
            program: &wrong,
            ..left
        })
        .is_err()
    );
    let started = std::time::Instant::now();
    let verifier = recursive::pair(&sample, &right, Output::Verifier).unwrap();
    let verifier_ms = started.elapsed().as_millis();
    let verifier_id = recursive::verifier_id(&verifier);
    let started = std::time::Instant::now();
    let proof = recursive::pair(
        &left,
        &right,
        Output::Proof {
            expected_verifier: verifier_id,
        },
    )
    .unwrap();
    let merge_ms = started.elapsed().as_millis();
    let claims = vec![left_claim, right_claim];
    let aggregate = Aggregate {
        verifier: &verifier,
        verifier_id,
        proof: &proof,
        claims: &claims,
    };
    let started = std::time::Instant::now();
    recursive::verify(&aggregate).unwrap();
    let verify_ms = started.elapsed().as_millis();
    // Shown with --nocapture: how long proving, merging and checking take.
    println!(
        "three leaf proofs {leaves_ms} ms, verifier setup {verifier_ms} ms, \
         merging two proofs {merge_ms} ms, verifying the merged proof {verify_ms} ms"
    );
    let swapped = vec![claims[1].clone(), claims[0].clone()];
    assert!(
        recursive::verify(&Aggregate {
            claims: &swapped,
            ..aggregate
        })
        .is_err()
    );
    let mut changed = claims.clone();
    changed[0].invocation.caller.0[0] ^= 1;
    assert!(
        recursive::verify(&Aggregate {
            claims: &changed,
            ..aggregate
        })
        .is_err()
    );
    let fake_id = Id([99; 32]);
    assert!(
        recursive::verify(&Aggregate {
            verifier_id: fake_id,
            ..aggregate
        })
        .is_err()
    );
    let mut changed_proof = proof.clone();
    changed_proof[100] ^= 1;
    assert!(
        recursive::verify(&Aggregate {
            proof: &changed_proof,
            ..aggregate
        })
        .is_err()
    );
    println!(
        "leaf bytes {} and {}, aggregate bytes {}, verifier bytes {}",
        left_bytes.len(),
        right_bytes.len(),
        proof.len(),
        verifier.len()
    );
}
