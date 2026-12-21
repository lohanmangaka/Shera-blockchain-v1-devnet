# Public VM handoff

Branch `research/provable-vm` from `f5e6707`. All builds, tests, Clippy and profiling run in GitHub Actions. The normal checks workflow is restored. Main, the node protocol and consensus are unchanged.

## Current implementation

**Latest tested code** [60c4152](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/commit/60c415269d536dad1d9cb514288f1ed8f43e5d7e) passed [ARM64 public VM and Clippy](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50744310137) and [the full checks](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50744310167). On one ARM64 core, 936 equal swaps took 0.271 ms to certify, 0.193 ms to verify and 0.670 ms to replay with shared state updates. Signatures are separate. With 936 different wallets signing 936 varied calls, signed acceptance took 24.375 ms versus 25.166 ms for signed buffered replay. This is an opt-in experiment. Keep ordinary validators on native replay pending review.

See [section 7](RESEARCH.md#7-checking-public-receipts) for the public certificate, [section 6](RESEARCH.md#6-proving-public-contract-execution) for the general STARK and [execution](execution/) for the frozen Miden comparison. The entries below the review boundary record earlier experiments and superseded limits.

### Using the library

1. Enable the `public-vm` feature. Start from an authenticated ordered catalog and pass contracts compiled by Shera to [`Registry::new`](src/public_vm/mod.rs). Handles start at 1. Each validator runs `deploy(parent_digest, next_handle, source)` for appends, derives its own receipt plans and compares the new digest with the proposed registry root. Persist the authenticated sources for later appends. A proof never supplies a plan or verifier. The deployment transaction is still outside the node.
2. Populate a `Ledger` with balances and storage. Missing keys read as zero. Zero writes delete leaves. Externally owned account handles have bit 31 set. Authenticate their FN-DSA-512 keys separately. A call supplies a sender, up to three additional accounts, up to 16 arguments and up to four deposits.
3. Finalize the chain-specific parent, height, timestamp, pre-root, registry and call order before signing. Use `Verifier::messages` for per-position signatures or `bundle_messages` for explicit consent to all positions belonging to one sender. Choose a single mode per proposal. A wallet must sign again if the order changes.
4. For a strict CPU budget, call `Registry::certify`. This attempts one public certificate and never builds a CPU trace. `None` means the whole proposal is uncertified. For mixed execution, [`Registry::prove_block`](src/public_vm/block.rs) tries one certificate first, then splits contiguous groups and isolates calls needing the general STARK. It returns a proposed snapshot and a `BlockProof`. Reject on budget failure and rebuild a smaller proposal before collecting fresh signatures. Never skip calls. For one batch, `prove` tries a certificate then a STARK. `prove_bounded` limits padded STARK cells. `prove_stark` forces the general proof.
5. `Registry::into_verifier` discards the interpreter programs and prover data while retaining the trusted compiled plans and STARK verifier data. Full validators use `accept_block` with `Authorizations::Positions` or `Authorizations::Bundles`. The state changes only after every segment passes. For one batch use `accept` or `accept_bundled`. A peer with just roots must call `signatures` or `bundles` for the whole order, then `verify_block` or `verify`. Verification alone checks execution without authorizing the calls.

### Reproduction

[The dedicated workflow](.github/workflows/public-air.yml) pins one ARM64 CPU for each release-mode benchmark, uses one test thread and sets one Rayon worker. A commit message containing `[compare]` also repeats the single-proof measurements and runs the frozen Miden benchmarks on the same runner. `SHERA_RECEIPT` measures fixed batches. `SHERA_USERS` varies signer count with varying deposits and public limits. The separate `SHERA_COMMIT` process measures the first commitment. Its extra work is excluded from end-to-end timings. There are no phone measurements here.

### Review boundary

This is an experimental new-genesis profile. The state is an in-memory, structurally shared Patricia tree. No disk persistence, crash recovery, authenticated directory of public keys, admission fees, propagation or migration from protocol 4 is implemented. The caller must obtain the parent and verifier parameters through trusted consensus. The VM verifies execution of the specified calls, not availability or completeness of a proposed block. Treat all new composition as **unreviewed math** pending external review.

## Historical checkpoints

## Corrected acceptance rule

The verifier may read public commitments and signed calls. It must never enter the interpreter, construct an instruction tape, or verify a trie path for each access. The earlier Plonky3 implementation in ledger/vm is only an arithmetic baseline. 2c62aca passed ARM64 run 50574755417. Its 58 real swaps cost 48.833 ms proving, 6.748 ms verifying, and 3.074 ms replaying. 065e669 packed arithmetic comparisons (run 50575111207). Neither solves execution verification.

## Original implementation plan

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

## Shera AIR sizing before implementation

The frozen Miden reference ac3f8eb passed ARM64 run 50629718946 (one core, 96 conjectured bits). Serial proving of 58 swaps actually took 23.403 s in ten groups, 275,004 KiB peak, 970,584 proof bytes, 17.710 ms for signed acceptance. Native replay of those calls took 0.243 ms plus 1.862 ms for signatures. At 936 calls it took 3.375 ms plus 30.105 ms for signatures. This bounded fixture has cheaper replay than protocol 4. Linear extrapolation from the 58-call proof gives about 378 s serial or 11.8 s at ideal 32-way distribution before communication. The guard is six calls and 32,768 rows, not thirteen.

First custom design, **unreviewed math**. Target a shared Goldilocks batch STARK and separate lookup tables. Estimate from the unchanged forward swap path, before padding and auxiliary columns.

- About 35 executed instructions plus entry, deposit, payment and exit. Budget 40–50 CPU rows at 200–300 fields each for register flow, operands, code address, control and gas.
- Fewer than 20 arithmetic rows including four balance changes, two products and a wide quotient. Budget 2,000–5,000 values including range checks.
- Three storage HASH operations with a Poseidon2 permutation table. Budget under 1,000 values.
- Eight logical ledger operations across six distinct keys. Budget around 400 values plus a single ordered public state delta for the batch. The goal is to authenticate unique keys once and avoid trie work per instruction.
- A code table shared by all calls to registered programs, an ordered public input and receipt table, and a small range table. Fixed overhead matters on one call. No swap-specific opcodes.

Target roughly 12k–22k active values per swap versus 593,920 padded Miden main values at one. They are different counts. Use elapsed time, proof bytes and high-water memory to decide. Pin the Shera FRI settings of blowup 16, 39 queries, 16 query grinding bits, cubic extension and BLAKE3. The nominal query budget is 172 bits, not an end-to-end security claim for a composition with lookups.

The custom CPU, range, arithmetic, permutation, memory and state frontier tables are in src/public_vm under the public-vm feature. This checkpoint type-checks them in Actions. Next connect the prover and verify a real swap before completing op coverage. The state interface exposes one sorted public change set including boundary values and an authenticated compressed frontier. Unlike the Miden page interface, verifier cost includes checking this shared public frontier. No CPU rows, code execution or individual access paths are sent.

f0fc7e8, run 50634477798, first real custom swap passed before adding the other opcodes. FRI 4/39/16 as specified above. 39 CPU rows of 351 values, 16 add/sub, 3 wide, 3 Poseidon2 and 10 memory rows. Proving 28.710 ms, verification 4.233 ms, STARK 640,527 bytes plus 247 bytes of delta, 13,928 KiB high water. The public swap visits 8 keys including zero second deposits. ac3f8eb run 50629718946 at Miden 96 conjectured bits measured 622.622 ms, 1.148 ms, 81,236 bytes and 101,800 KiB. A clear win on proving and memory, a loss on verification and wire bytes. These runs do not establish equal end-to-end security.

343e34f run 50635176765, FRI 4/39/16. 100 swaps in one proof needed 1.454 s proving, 5.013 ms checking, 698,763 bytes and 356,624 KiB. The narrower selectors and atomic transfer ports in ffb5a2c run 50637153416 reduced 58 swaps to 2,030 rows before padding, 879.898 ms proving and 155,552 KiB. The 7e35f33 lookup packing run passed swaps but detected a shift range constraint applied to unrelated logic rows. Corrected its selector.

6e47338 passed 50637603283 with full-width shifts and bitwise logic. FRI 4/39/16, 58 swaps in one proof took 686.827 ms proving, 4.925 ms verification and 140,232 KiB RSS. The following checkpoint adds nested frames with return lookups, read-only template cells, caller ancestry and block environment. New genesis handles separate externally owned accounts (top bit set) from contracts (1-based deployment order).

587ca7f passed ARM64 50638135337. With nested calls and all opcodes, 58 swaps took 837.021 ms proving, 5.415 ms verifying, 541,281 STARK bytes plus 253 delta bytes and 154,484 KiB high water at FRI 4/39/16. The next checkpoint checks gas, receipts and post-state against contract::run, validates 64-bit asset identifiers and times ordered FN-DSA-512 authorizations separately. Adversarial tests mutate inputs, state, code, branches, registers and gas before and after proving. Remaining work includes persistence for the shared state frontier, deployment admission, edge trace bounds and full checks.

8dd16e7 passed 50639823876 including Clippy, Patricia insertion and deletion, forged witnesses and native differential tests across six contracts. At FRI 4/39/16 on one ARM core 58 swaps took 1,055.948 ms proving, 6.162 ms checking and 155,680 KiB peak. Next checkpoint exercises an owned verifier after dropping code and prover data, signed atomic state application, deploy-by-append and a larger 234-call batch. Also testing Plonky3's split FFT on one thread and using its direct Poseidon2 permutation in the native baseline so replay pays no witness cost.

d456649 passed 50640221765. One CPU, FRI 4/39/16, 234 swaps in 4,039.367 ms proving, 6.765 ms checking, 594,396 KiB peak and 558,441 proof bytes. Replay took 4.722 ms, with a separate 5.191 ms for FN-DSA-512. Split FFT improved the earlier 58-call result modestly. Next change separates immutable inputs from register state to support 16 arguments and four deposits while reducing CPU width.

49121d0 passed 50640793588 including full input widths. At FRI 4/39/16 the 58-swap proof took 753.897 ms proving, 5.454 ms checking, 147,588 KiB peak and 553,196 STARK bytes. Cross-run CPU speeds differ. The next CI job includes a standalone first commitment, all four account positions and a serial block of 936 with nine chained groups, keeping each trace at or below 4,096 CPU rows for the latter experiment.

4df8f42 passed 50641437519. All 936 swaps matched native receipts and root. At FRI 4/39/16, nine chained proofs took 16.807 s to produce and 64.270 ms to verify, 301,264 KiB high water, 5,139,542 STARK bytes, with 18.874 ms native execution and 20.661 ms separate signatures. Isolated 58-call first commitment median 239.237 ms. This fails phase one. The final comparison job restores the full checks, repeats noisy measurements and runs the frozen Miden reference on the same CPU. Proving defaults to a 1.6 million padded main-cell budget. The 234-call stress test explicitly requests the larger budget.

## Receipt certificate checkpoints

Use section 6 as the matched STARK baseline. The next experiment compiles successful translation paths at deployment. Public calls and emitted quotients determine all increments. The verifier checks bounds on batches, exact quotient inequalities and the existing authenticated state boundary. Unsupported code, ambiguous aliases, uncertain bounds or failure require the existing proof. No contract gets a built-in rule. A certificate checks public data linearly and is not a succinct general proof. This is **unreviewed math**. Keep main and the default node unchanged.

Initial compiler and batch dispatch added. A public certificate checks the original gas schedule, affine slot changes, ordered transfers and emitted quotient. Plan selection uses locally compiled code. The first ARM64 trial runs native comparisons and signed acceptance on 1, 58 and 936 calls before the forced-STARK baseline. Restore the ordinary checks workflow after development.

49947dc passed ARM run 50668030418. One core, fixed 936 public swaps, receipt construction 0.288 ms, checking 0.184 ms, native execution 18.817 ms, native FN-DSA-512 signatures 20.717 ms. The next trial adds per-call public bounds, exact opened-key coverage, mixed-direction differential tests, recomputed-digest forgeries, and optional whole-proposal consent per sender. Compare 1, 16 and 936 distinct wallets. This path has no hidden witness and no FRI parameters. It relies on deterministic integer checks, authentic state and the trusted deployed compiler. No general succinctness claim.

e6092c4 passed ARM run 50669067431. For 936 varied deposits, 16 senders took 0.593 ms generating and 0.955 ms accepting with ordered wallet bundles. With 936 senders these rose to 24.382 ms and 44.491 ms. Next change walks sorted updates and the Patricia tree together, builds a shared frontier once and checks full-state acceptance against the local pre-state. Root-only validation still computes both roots. Compare against this run before attributing gains to the ledger.

83b6e56 passed ARM run 50669455822. Varied 936-call case with 936 authorizations now needs 3.503 ms to produce, 5.280 ms for root-only verification, 20.990 ms for authorization and 24.256 ms for atomic full-state acceptance including authorization. Next checkpoint adds prove_block, verify_block and accept_block to isolate expensive fallback calls while keeping one signed order. These are chained proofs, not recursive aggregation.

c15e4ae passed the public VM tests on ARM64 run 50669865563. Isolating one failed minimum-output check still took 28.668 ms proving and 6.467 ms verifying, with a 527,860-byte block. The next change certifies an early failed requirement only when its exact prefix, deposit, gas, quotient and rollback are checkable. A failed attempt doesn't advance any prefix. Other failures still need the general proof. On two attempts the independent 32-validator network test failed in setup while funding wallets. The harness now retries identical signed setup bytes over its existing HTTP client and checks the exact IDs and receipts before the timed workload.

24a0e66 passed ARM64 run 50674852880. With one early minimum-output failure in 936 calls the certificate took 0.267 ms to construct and 0.193 ms to check, 13,565 bytes. A gas failure still required a STARK. The next run adds a matched replay baseline. It runs the original interpreter with an undo log, caches up to 64 pure hashes and uses the same batched authenticated state update as the prover. Compare it both with and without the identical FN-DSA authorizations.

003f29a passed ARM run 50675929581 and full checks 50675929712. For 936 repeated swaps, sharing hashes and one state update in the interpreter reduced replay from 18.898 ms to 0.693 ms. Certificate generation took 0.269 ms and checking took 0.189 ms. One out-of-gas call still cost 31.724 ms and 5.745 ms. Next checkpoint checks a tentative execution at the exact failed position, including slot range, payment, deposit and any earlier failing requirement. Gas exhaustion can then be certified without committing effects. An extra-account case still exercises the mixed STARK path.

72fccf7 passed ARM64 run 50679590999. One gas exhaustion in 936 swaps took 0.263 ms to certify and 0.192 ms to check. A deliberately ineligible call with an extra account demonstrated the cost of the fallback. The test for an earlier fault now meters STOP because HALT ends the source without emitting an instruction. The main remaining risks are correctness of the compiler and composed proof, general proof cost, and independent authorizations. See section 7 for review questions.

60c4152 passed ARM64 run 50744310137. Registry::certify declines unsupported proposals without building a CPU trace. Attaching an unused account to the 24,000-gas call now costs 0.266 ms to certify and 0.193 ms to check for the entire 936-call block. The mixed negative case now uses a genuine failed two-asset liquidity addition. It took 41.773 ms to produce and 5.941 ms to check.
