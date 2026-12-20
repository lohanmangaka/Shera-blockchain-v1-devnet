# Public VM handoff

Branch research/provable-vm from f5e6707. All builds, tests, clippy and profiling in GitHub Actions only. Restore checks.yml before the final full run. No change to consensus.

## Corrected acceptance rule

The verifier may read public commitments and signed calls. It must never enter the interpreter, construct an instruction tape, or verify a trie path for each access. The earlier Plonky3 implementation in ledger/vm is only an arithmetic baseline. 2c62aca passed ARM64 run 50574755417. Its 58 real swaps cost 48.833 ms proving, 6.748 ms verifying, and 3.074 ms replaying. 065e669 packed arithmetic comparisons (run 50575111207). Neither solves execution verification.

## Current implementation plan

Execution is isolated in execution/. The first Miden job 50575626749 exposed a syntax mismatch in 5494b40. Miden 0.36.7 takes adv_push without an immediate. The lockfile came from that run.

Full u128 words and 256-bit MULDIV intermediates are required. 32-bit limbs are only an encoding. Use a transparent STARK over a common machine. Commit code at deployment, with the authenticated registry digest in the parent state. A deterministic deployment transition accepts anyone’s valid source and recomputes the new commitment on validators at deployment only. A block prover cannot choose this commitment. Contract execution verification consumes public claims and a proof, without code or a state witness. Wallet signatures stay separate.

First measure one signed swap, the proof and a CPU-only memory budget before scaling. If one large Miden trace cannot fit on an edge device, use a compact execution AIR. Report native replay, committed cells, peak RSS, serialized proof and verification separately. Test wrong branch, gas, code, state, proof and receipt. All new composition is unreviewed math. No full execution claim until those checks pass.

## Swap checkpoint

571b907 passed smoke on ARM64 (50623803560). This checkpoint targets the unchanged examples/amm.shera and measures exactly one swap first. Runs under taskset and one Rayon worker. The state is a small dense domain of 12 u128 balances and eight namespaced slots, with a Poseidon2 root. HASH changes to the low 32 bits of each Poseidon2 digest field, so this needs fresh state. Native and compiled calls must agree on output and gas before proof generation. The deployment transition and nested calls are pending the sizing result. The 96-bit Miden conjectured security report on smoke is a research profile, not evidence of parity with Shera's current FRI configuration.
