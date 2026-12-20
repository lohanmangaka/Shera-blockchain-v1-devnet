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

## First full swap and design decision

43b0e38, ARM64 Actions 50624917396. The unmodified AMM source succeeded (gas 32,026 and 132 paid). One pinned core, one swap. 13,729 cycles, 1,540,096 padded main cells (835,584 + 180,224 + 524,288), 1,735.204 ms proving including guest execution, 97,596 bytes, 1.427 ms verification and 214,428 KiB process high water. Native execution plus output root 39.388 µs. Separate signature path 31.971 µs including batch hashing. This is a small dense domain, not protocol 4 replay.

Simple linear projections from that cold proof for 58 and 936 standalone swaps are 100.6 s and 1,624 s. Allocating 58 or 936 times the single-proof RSS would require 11.9 or 191.4 GiB. These are scale warnings, not measured batch costs. Sharing the initial/final root, padding, Merkle machinery and executable can change these ratios.

Switch from the monolithic design to bounded groups whose outputs chain, with a 512 MiB Miden model budget and 65,536-cycle witness guard. A small proof fits a normal phone in principle. No proof of a whole target block in one allocation. The engine is retained only for the bounded groups. First remeasure after lowering whole basic blocks and a narrow-product fast path with exact wide fallback. If a call alone exceeds the model budget, return an error. Do not silently drop it or fall back to replay. Verifier overhead will scale per group in addition to the public data.

88ba6f3 passed 50625281264. For 1/2/4 swaps the guest needed 8,417/14,484/26,618 cycles. Four swaps fit at 251,848 KiB RSS, 2.765 s prove and 1.813 ms verify. Next checkpoint fuses input hashing, saves frames for nested CALL and compares failure gas including reentrancy and wide arithmetic.

ec11ca0 passed 50625714349. 7,499 cycles and 100,844 KiB high water on a single swap. Four swaps took 2.258 s proving and 1.501 ms verifying in one proof. Next checkpoint adds parent-derived deployments and signed segmented acceptance to a standalone in-memory chain. A page accepts up to four different contracts, two senders, two assets and eight storage slots. Anyone can open an empty page, without inheriting any other page's funds. There is no cross-page transfer or proof aggregation.

## Frozen Miden reference

e7ee2ef ARM64 run 50626305114 passed execution tests. The only failure was two Clippy constant chunk warnings, fixed here. The pinned engine accepts at least 96 conjectured bits per proof. At this commit the verified maximum AIR height is 32,768, the max group is six, the prover uses a 512 MiB model limit, and the one-core serial benchmark exercises 58 swaps. At e7ee2ef one swap took 788.89 ms, 6,866 cycles and 101,792 KiB RSS. Five took 2,780.28 ms, 26,478 cycles, 253,424 KiB (247.5 MiB), 97,468 proof bytes and 1.820 ms verification. Proving is the next priority.
