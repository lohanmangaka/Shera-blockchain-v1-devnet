# Public VM handoff

Branch research/provable-vm from f5e6707. All builds, tests, clippy and profiling in GitHub Actions only. Restore checks.yml before the final full run. No change to consensus.

## Corrected acceptance rule

The verifier may read public commitments and signed calls. It must never enter the interpreter, construct an instruction tape, or verify a trie path for each access. The earlier Plonky3 implementation in ledger/vm is only an arithmetic baseline. 2c62aca passed ARM64 run 50574755417. Its 58 real swaps cost 48.833 ms proving, 6.748 ms verifying, and 3.074 ms replaying. 065e669 packed arithmetic comparisons (run 50575111207). Neither solves execution verification.

## New design

Use a transparent universal machine STARK with a program commitment fixed at deployment. Compile the forward-only contract instruction set and a common state-transition driver to Miden VM. One registry image dispatches all its contracts, including nested calls. Prove the batch loop, code, register/gas flow, rollback, balance and storage changes and receipt emission. Hash the pre-state, ordered public calls, post-state and ordered receipts inside the guest. The verifier gets a pinned image digest and public roots. It must never load the compiler or any state witness. Signatures remain a separate native check.

Use a new bounded edge genesis, checked 32-bit quantities, a deterministic compact state table and a single-threaded CPU prover. This changes the state format and needs independent review. Test against native execution and benchmark growing batches in fresh ARM64 processes. No execution proving claim until all public commitments and the no-replay test pass. The composition is unreviewed math.

Next checkpoint: isolate the execution prover and establish an ARM64 guest smoke test, then connect the contracts, native reference and benchmark.
