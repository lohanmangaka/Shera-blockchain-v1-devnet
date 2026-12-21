# Shera research notes

## Can phones check proofs instead of re-running blocks?

**December 21 update.** [Section 7](#7-checking-public-receipts) measures a different approach. For some public contracts the validator can check the effects directly, without an instruction trace or a recursive merge. That beats optimized execution on a busy pool with repeated users. The advantage almost disappears with an independent signer for every call. The default node still replays blocks.

### Original question, December 18

Can a block proof replace replay while keeping proving on phones? The original experiments investigated a general trace and recursive aggregation. On a four-core GitHub Actions x86 runner, merging two small template proofs took **47.7 seconds**. The reference Kirin 710 replays a 936-swap block in about **0.5 seconds**. These are different machines and workloads. The gap motivated the studies below. Section 6 gives a matched comparison for the full execution circuit.

### 1. Where trace proving spends time

A conventional trace prover computes intermediate values, encodes them as polynomials, commits to them and answers verifier queries. When it starts from the same interpreter as replay, that adds work. This argument applies only to that design. It gives no lower bound for a compiler that eliminates intermediate values or for a public certificate whose checker consumes different data.

### 2. Shared proving, and why merging decides it

One proof is made once and checked by everyone, so the proving can be split. With N validators, each proves 1/N of a block, the pieces are merged in a tree, and every validator checks the merged proof. Re-running costs every validator the whole block whatever N is. Shared proving costs less per validator as N grows.

For a block that takes E seconds to re-run, with proving overhead Ω, merge cost M and verification cost V, each validator spends about

    Ω · E / N + M + V      with shared proving
    E                      re-running

In a merge tree every validator performs about one merge per block, so shared proving can only win when M is well below E. Shera's recursion experiment, timed in CI on December 18, 2026 (`tests/recursion.rs`, run 50312912303):

| Step | Four-core x86 runner |
| --- | ---: |
| Prove three small template calls | 1.2 s |
| Prepare the merged verifier, once per pair of programs | 11.3 s |
| Merge two proofs into one | 47.7 s |
| Verify the merged proof | 16 ms |

E is about 0.5 s on the phone. M is 47.7 s on the runner and would be several times longer on the phone, so M exceeds E by two to three orders of magnitude before any slice is proved. Verifying is cheap. Merging is what fails.

Verifying every slice's proof without merging does not help either. Each STARK proof here is about 85 KB, so 100 validators would download 8.5 MB of proofs per block.

### 3. Research that could change the answer

Merging is slow because STARK recursion proves that the verifier of each input proof accepted, and that verifier hashes and checks a lot. Folding and accumulation schemes merge claims without verifying them inside a proof:

- **WARP** (Bünz, Chiesa, Fenzi and Wang, [ePrint 2025/753](https://eprint.iacr.org/2025/753)) accumulates claims about codewords with a prover whose time is linear in the data and a verifier whose time is logarithmic. It uses only hashing, so it is plausibly post-quantum, and it allows unbounded depth. It builds on **Arc** ([ePrint 2024/1731](https://eprint.iacr.org/2024/1731)).
- **Neo** (Nguyen and Setty, [ePrint 2025/294](https://eprint.iacr.org/2025/294)) and **SuperNeo** ([ePrint 2026/242](https://eprint.iacr.org/2026/242)) fold constraint systems with lattice commitments over small fields, Goldilocks among them, which is Shera's field.

The original search did not locate a public implementation with a matching phone benchmark. The initial experiment asked whether merging a slice could cost about as much as hashing its data. The proposed steps were as follows.

1. Implement a WARP-style accumulator over Goldilocks with Plonky3's hashing, for the trace of one batch of transfers.
2. Measure on the phone the cost of proving one slice and merging two accumulators, against re-running the same transfers.
3. Continue only if one slice plus one merge costs under a tenth of re-running the block on the phone. Otherwise record the numbers and stop.

This is new cryptographic engineering whose mistakes break soundness silently. It needs review by cryptographers before anything depends on it.

### 4. What phones can do now: random audits

Polkadot's ELVES protocol ([ePrint 2024/961](https://eprint.iacr.org/2024/961)), in production since 2021, checks each block with a small committee that selects itself at random, and resolves any disagreement with a dispute in which every validator re-runs the block and the wrong side is slashed. For Shera:

- A proposer would publish state roots after each slice of a block and the witnesses each slice needs, so a checker can re-run a slice without the full state.
- Each validator would re-run the slices a verifiable random function assigns it, about k of N slices per block. Its processing per block falls as validators join.
- A wrong slice found by any honest checker starts a dispute, and slashing makes cheating costly. Shera has no slashing yet, so this waits for it.

Sampling would change the security and dispute model. The experiments below instead require every validator to check every proposed transition.

### 5. Would a leaner or provable VM pass phase one?

The first commitment experiment ran on branch [`research/accumulation`](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/tree/research/accumulation). Phase one asks what it costs just to commit to one validator's share of a block, 58 of 936 swaps, before any proving or merging. On two ARM64 runners, uninstrumented replay of the whole block took E = 33.3 and 55.6 ms, so the early-stop limits E/20 were 1.67 and 2.78 ms. The following table reports the stacked Reed–Solomon and BLAKE3 commitment times.

| Values per call, padded | Commitment for 58 calls (runs 50367477220 and 50368095039) | Passes E/20? |
| --- | ---: | --- |
| 512 | 1.03 and 1.38 ms | Yes |
| 1,024 | 2.14 and 2.90 ms | No |
| 4,096 (the old template trace) | 9.53 and 12.66 ms | No |

For that commitment layout the target was about 512 values per call. The [lean template trace](EDGE_RESULTS.md#a-leaner-private-template-trace) used 425 values (25 steps × 17 columns) for the quote arithmetic. Real swaps run in the u128 contract VM.

**Original estimate, December 18.** The swap path of [`examples/amm.shera`](examples/amm.shera) runs 33 to 36 instructions. It reads about 41 register values and writes about 21. The first estimate assumed 16 committed byte limbs per word. That suggested roughly 1,000 values just for the register accesses and 2,000 to 4,000 after including comparisons, range checks, state, wide arithmetic and three storage-key hashes. This was a projection for one design. Section 6 measures a built general circuit with different word decomposition and higher overall cost. Section 7 eliminates the per-instruction trace for eligible paths.

**Separate scenario.** The [accumulation branch](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/tree/research/accumulation) estimated a commitment and merge roots at 1.75 ms for a per-contract circuit with a tenfold smaller trace. Signature verification accounted for about 38% of replay in that earlier workload. The fraction changes with the interpreter, storage and authorization model. No contract-supplied circuit is used in sections 6 or 7.

### December 18 decision

The original plan retained direct replay and the lean template VM. Further work on [edge proof paths](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/tree/research/edge-proof-paths) and the experimental VM below tested the assumptions behind that decision.

### Sources

- Bünz, Chiesa, Fenzi and Wang, [WARP](https://eprint.iacr.org/2025/753), ePrint 2025/753.
- Bünz, Mishra, Nguyen and Wang, [Arc: Accumulation for Reed–Solomon codes](https://eprint.iacr.org/2024/1731), ePrint 2024/1731.
- Nguyen and Setty, [Neo](https://eprint.iacr.org/2025/294), ePrint 2025/294, and [Neo and SuperNeo](https://eprint.iacr.org/2026/242), ePrint 2026/242.
- [Formalization and analysis of ELVES](https://eprint.iacr.org/2024/961), ePrint 2024/961, and the [Polkadot disputes design](https://paritytech.github.io/polkadot/book/protocol-disputes.html).
- [FibRace](https://arxiv.org/pdf/2510.14693), a benchmark of client-side proving on about 6,000 phones.

## 6. Proving public contract execution

**Decision for the general STARK. Keep native replay for validators.** The shared Shera circuit proves a real swap from the ledger root before the call to the root after it. The verifier can discard both the contract code and the state. Proving 58 swaps is about 31 times faster than the bounded Miden implementation on the same runner. Checking that proof still takes 6.405 ms versus 1.189 ms for native execution. No measured batch crossed the verification target.

### Experiment and security profiles

All numbers in the comparison below come from [commit 3f96168](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/commit/3f96168652715e63c5a490ee6f5670c4545dae65), [Actions run 50641917573](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50641917573). Release builds ran on the same pinned logical CPU on an ARM64 Ubuntu runner, with one Rayon worker and one test thread. These are runner results. No Kirin, Raspberry Pi or other device was benchmarked. Neither prover needs a GPU, a trusted setup service or a remote proving service.

| Profile | What was checked |
| --- | --- |
| M96 | Frozen [Miden VM 0.36.7 verifier](execution/src/verifier.rs), BLAKE3-256, complete proof, at least 96 conjectured bits per STARK. Miden describes [its security and review status](https://github.com/0xMiden/miden-vm/security). |
| S4 | [Shera public AIR](src/public_vm/mod.rs) with Plonky3 0.9.0-rc.2. Non-hiding Goldilocks STARK, cubic extension, BLAKE3-256, FRI log blowup 4, 39 queries, 16 query grinding bits, max log arity 3 and final log length 2. These match the FRI settings in [Shera's template proofs](src/proof.rs). |

S4 uses the nominal query calculation `39 × 4 + 16 = 172`. This counts the conjectured FRI query and grinding budget only. It does not establish a security level for the AIR, the LogUp interactions, polynomial openings, Fiat–Shamir composition or the hash functions. No settings were weakened to fit a timing goal. M96 and S4 are comparisons at their stated profiles. There is no demonstrated equal-bit comparison of the composed protocols. The custom construction is **unreviewed math**. It uses transparent hash-based proofs and FN-DSA-512 authorization. Its end-to-end post-quantum security remains unassessed.

Both paths use the unmodified [AMM source](examples/amm.shera). A provider deposits 300,000 and 400,000 units. Each subsequent call deposits 100 units of asset 1 and requests asset 2. The first pays 132 units and costs 32,026 gas. The minimum output is 132 for one and five calls, then 1 for longer batches. Setup and code registration are outside the timers. The domains have different account identifiers, state commitments and message hashing. M96 uses its small dense page. S4 uses a shared ledger with one sender repeatedly touching the same pool. Neither benchmark models a diverse live order book.

### Proving and verification

Times are milliseconds for the entire row. Peak is process high water in MiB. Proof bytes exclude receipts, calls, signatures and the public state delta. S4 uses one proof except for the last row. S4 adds 253 delta bytes per proof in this workload. Native includes state updates and the output root. The separate signature column includes constructing signed messages and checking every FN-DSA-512 signature with the native library. Neither path proves signatures.

| Profile | Swaps | Proofs | Prove ms | Verify ms | Native ms | Signatures ms | Proof bytes | Peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| M96 | 1 | 1 | 789.221 | 1.469 | 0.0536 | 0.0445 | 81,236 | 99.4 |
| S4 | 1 | 1 | 45.201 | 5.514 | 0.0204 | 0.0230 | 512,596 | 13.4 |
| M96 | 5 | 1 | 2,786.613 | 1.835 | 0.0722 | 0.2196 | 97,468 | 247.5 |
| S4 | 5 | 1 | 120.708 | 5.670 | 0.1019 | 0.1113 | 518,485 | 24.1 |
| M96 | 58 | 10 | 29,440.951 | 22.197 signed | 0.3228 | 2.5418 | 970,584 | 268.6 |
| S4 | 58 | 1 | 936.263 | 6.405 | 1.1893 | 1.2832 | 558,636 | 144.7 |
| S4 | 100 | 1 | 1,888.747 | 6.782 | 2.0405 | 2.2113 | 568,582 | 282.7 |
| S4 stress | 234 | 1 | 3,831.413 | 7.694 | 4.7658 | 5.1739 | 584,118 | 562.9 |
| S4 serial | 936 | 9 | 16,589.672 | 64.381 | 19.0312 | 20.6979 | 5,146,614 | 294.0 |

The 58-call M96 acceptance time already includes signatures. All other verification entries exclude them. M96 precomputes receipts before its one- and five-call prover timers and includes native execution for the ten-group case. S4 includes trace generation, state updates, delta construction and proof serialization. M96 computes a Poseidon-based call root while constructing signature messages. S4 hashes the encoded order with BLAKE3. The difference in signature-column times cannot be attributed to the circuit.

S4 single-proof rows are medians across three fresh processes. Each process times one proof, five verifications and seven samples of native replay and signature checks, using the median for repeated operations. The 58-call proving range was 934.268–937.206 ms. M96 and the serial S4 row each timed one proving run and seven verifications. A separate S4 run at [4df8f42, Actions 50641437519](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50641437519) took 16.807 s to prove and 64.270 ms to verify all 936. The serial test checks one ordered proposal in nine consecutive groups of 104, preserving the root chain, comparing every receipt and retaining the proofs. It performs no recursive merging.

### Where the work goes

S4's one-swap trace has 35 CPU rows of 267 values, 14 add/subtract rows, three wide arithmetic rows, three Poseidon2 rows and eight RAM accesses to six distinct keys. Counting the byte and code multiplicity rows, public tables and input rows gives 11,874 main values before padding. Fixed columns committed at deployment, quotient polynomials, Merkle nodes and FRI data are excluded. The auxiliary counts below include each lookup fraction and accumulator in base-field units. These are trace sizes before the 16-fold low-degree extension.

| S4 swaps per proof | Padded main | Auxiliary | Padded main per swap |
| ---: | ---: | ---: | ---: |
| 1 | 22,880 | 8,280 | 22,880 |
| 5 | 83,952 | 21,384 | 16,790.4 |
| 58 | 708,992 | 162,408 | 12,224 |
| 100 | 1,416,192 | 321,000 | 14,161.9 |
| 234 | 2,830,592 | 638,184 | 12,096.5 |

M96 uses 593,920 padded main cells for one call and 2,113,536 for five. The S4 CPU alone occupies 546,816 of the 708,992 main cells at 58 swaps, about 77%. In particular, the register file is copied across CPU rows. Immutable arguments use frame-indexed lookups. The step from 58 to 100 crosses the 2,048-row CPU boundary. The 234-swap case has 8,190 CPU rows and exceeds a 512 MiB target. It explicitly requests a larger cell budget. Measured memory is workload-specific and excludes other node processes.

**Phase one fails.** In a separate process the S4 benchmark fed the real 58-swap padded main matrices to the same polynomial commitment backend, excluding trace creation and matrix cloning. The three low-degree extension and Merkle commitment times were 233.674, 234.331 and 235.342 ms. This is about one quarter of the end-to-end prover time, before lookup commitments, quotient work and openings. It measures S4's first round, not the stacked Arc experiment in section 5.

On this runner the two measured parts of S4 replay sum to 39.729 ms for 936 calls. This gives 1.986 ms at E/20 and 3.973 ms at E/10. The first commitment alone costs about 118 times E/20. Producing one 58-call proof costs about 236 times E/10 before any merge. With cached signatures the denominator is even smaller. Using the original 41 ms protocol-4 yardstick gives the same decision. The earlier estimate of 512 committed values per swap concerned a different commitment. The earlier claim that every register word must always occupy 16 committed bytes is too strong. Four 32-bit limbs suffice for many operands here, but register flow and auxiliary checks dominate the built machine.

For 936 calls the separate verification and signature timers sum to 85.079 ms, versus 39.729 ms for signed replay. Signatures remain linear in the number of calls and common to both paths. The 58-swap proof alone also exceeds the existing 512 KiB template-proof cap. At this point changing the batch length alone cannot justify adoption on the measured workload. The next performance experiment should target the cost of carrying register state and the verifier's fixed work per proof.

## 7. Checking public receipts

**December 21, 2026.** Keep the compiler experimental and use buffered execution as the baseline. On a pool with repeated signers, one core can produce a certificate for all 936 calls more cheaply than it can interpret the calls. With 936 independent wallets the verifier spends most of its time on authorization. A general edge proof that beats replay across workloads remains an open problem.

### What the validator checks

This is **unreviewed math**. The protocol exposes calls, receipts and touched state. It gives up privacy and general succinctness. Its advantage comes from eliminating work before it reaches a proof system.

1. At deployment the validator compiles the committed program into a bounded set of possible paths. It removes register copies, records the path conditions and charges the same gas as the interpreter. It keeps checked arithmetic even when a result is dead. The prover cannot supply rules. There are no AMM opcodes or addresses in the [compiler](src/public_vm/receipt/compile.rs).
2. Consecutive calls sharing a path and the relevant arguments can vary in sender, amount and certain public bounds. An eligible storage word moves in one direction by increments derived from fixed values, deposits or events. Its value at a position follows from the totals for earlier successful calls. The checker bounds intermediate arithmetic over the full range of slot and input values. Loose bounds can force a more expensive proof.
3. When a program exposes the quotient of `MULDIV(a,b,d)` as an event, the [checker](src/public_vm/receipt.rs) demands `d > 0` and `0 ≤ a·b − q·d < d`. It uses exact wide products when needed. In a run with identical input and quotient, each slot changes by a fixed step. At most one numerator factor can depend on state. Both inequalities are then affine in the run index, so their endpoints suffice. A failed attempt breaks the run. Varying inputs may need a check at every position.
4. Disjoint input and payout assets allow one aggregate transfer per direction per sender. Each early failing requirement must have the right prefix, a funded deposit, its first failure charge and empty effects. A missing quotient on a revert is supplied and checked separately. For gas exhaustion the checker establishes the would-be path, including tentative changes that could overflow or run out of funds, or the earlier failing requirement. The charge is capped by the call budget. A revert never advances the totals.
5. The [Patricia update](src/public_vm/ledger.rs) authenticates the initial values, missing keys and final values against both roots. A full validator can check the old values against its own snapshot and update the tree once. A peer with only roots reconstructs both. The public digest covers the registry, context, roots, order, receipts, auxiliary quotients and state opening. Anyone can recompute it. The arithmetic and state checks establish correctness.

The verifier reads every public call and receipt. Work also grows with path groups, signers, distinct keys and the shared tree frontier. There is no instruction tape, per-access trie traversal or recursive merge. The certificate uses **zero committed VM trace cells**. The nonzero cost of its public data is measured below.

The [implementation](src/public_vm/mod.rs) uses FN-DSA-512 for authorization and BLAKE3 for the envelope and authenticated state. The new-genesis contract `HASH` uses Poseidon2 with a 128-bit output. Slot aliases within a plan force fallback. This deterministic public relation has no FRI security parameter. Its security depends on the compiler, integer checks, hash choices, authenticated registry and keys. The general STARK still uses S4 from section 6 with FRI 4/39/16. Its nominal `39 × 4 + 16 = 172` counts only the query and grinding budget. Neither path has an audited end-to-end post-quantum security level.

### One core, one pool

All tables here use [60c4152, ARM64 run 50744310137](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50744310137) unless explicitly marked. The [release workflow](.github/workflows/public-air.yml) pins a logical CPU with one Rayon worker and one test thread. Each size or traffic profile has its own process. Peak is the entire process high-water mark in KiB, including setup. No phone measurements, network throughput or finality times are implied.

For the fixed workload from section 6, each swap deposits 100 units into the unmodified [AMM](examples/amm.shera). The first pays 132 and costs 32,026 gas. Direct replay updates the tree per write. [Buffered replay](src/public_vm/native.rs) gives the same interpreter a rollback log, a 64-entry pure hash cache and one authenticated update. All receipts and roots must match. The following times are medians of seven in milliseconds. Each FN-DSA signature covers one position. The batch size includes receipts, state opening, statement and post-root, excluding calls and signatures.

| Public certificate | Direct replay | Buffered replay | Produce | Check from roots | Signatures | Batch bytes | Peak KiB |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 swap | 0.02043 | 0.01273 | 0.01408 | 0.02272 | 0.02295 | 336 | 7,280 |
| 58 | 1.17834 | 0.05228 | 0.03117 | 0.03461 | 1.28150 | 1,246 | 7,280 |
| 936 | 18.98262 | 0.66953 | 0.27114 | 0.19286 | 20.72526 | 13,539 | 8,496 |

Forcing S4 on the same workload gives the following reference. These are single proving runs. The byte column covers just the STARK payloads. The 936-call row chains nine groups of 104.

| S4 swaps | Produce ms | Check ms | STARK bytes | Peak KiB |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 46.109 | 5.565 | 512,596 | 13,924 |
| 58 | 935.271 | 6.454 | 558,636 | 148,748 |
| 936 | 16,593.634 | 63.305 | 5,146,614 | 302,692 |

**Yardstick, calculated from the timers.** At 936 calls, direct replay plus individual signatures gives E = 39.708 ms. E/10 is 3.971 ms and E/20 is 1.985 ms. Producing the entire public certificate fits both, without distributing work or merging. Producing a 58-call certificate takes 0.03117 ms. Even with cached signatures and buffered replay, this slice narrowly fits E/20 of 0.03348 ms. There is no experiment merging independently produced slices. The full certificate costs 40% of buffered execution alone, well above 10%. Just checking the 936 signatures costs 20.725 ms, so signed validation misses the 10% target. General S4 also misses it.

Most of the apparent improvement over direct replay comes from batching the state update and sharing hashes. At 936 calls that alone gives a 28.4-fold speedup. Against the faster interpreter, producing is 2.47 times faster and checking is 3.47 times faster. At one call both lose to buffered execution.

### Changing amounts and signer count

The [second fixture](src/public_vm/receipt/tests.rs) rotates 936 calls across the indicated wallets. Deposits range from 10 to 190 and minimum outputs from 1 to 7. The optional bundle mode requires one fresh FN-DSA-512 signature per sender on the complete ordered proposal in a separate domain. A caller signs for every one of their positions. Both signed paths check the same signatures. Changing any call, the order, context, registry or starting root requires new consent. This trades flexibility at submission time for fewer repeated checks. It does nothing to compress 936 unrelated signatures.

These are median milliseconds over 11 runs. Produce returns the certificate and proposed snapshot. Root check verifies execution only. Signed acceptance measures authorization, the receipt relation and atomic application to an existing ledger together. The signed replay timer includes authorization and buffered interpretation. They are independent measurements.

| Senders | Direct | Buffered | Produce | Root check | Auth only | Signed replay | Signed acceptance | Time saved |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 19.000 | 0.674 | 0.281 | 0.216 | 0.113 | 0.797 | 0.320 | 59.8% |
| 16 | 25.442 | 0.781 | 0.345 | 0.310 | 0.451 | 1.235 | 0.720 | 41.7% |
| 936 | 33.084 | 3.930 | 3.498 | 5.301 | 21.043 | 25.166 | 24.375 | 3.1% |

| Senders | Keys | Calls B | Batch B | Of which delta B | Signatures B | Peak KiB | Max produce ms | Max signed replay ms | Max signed acceptance ms |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 6 | 16,241 | 14,077 | 253 | 674 | 7,656 | 0.309 | 0.803 | 0.339 |
| 16 | 36 | 16,241 | 14,467 | 643 | 10,769 | 7,748 | 0.357 | 1.252 | 0.729 |
| 936 | 1,876 | 16,241 | 38,388 | 24,564 | 629,930 | 13,644 | 3.572 | 25.190 | 24.420 |

**Against the improved signed baseline**, one tenth of measured signed replay is 0.080, 0.123 and 2.517 ms respectively. Producing the full 936-call certificate exceeds all three budgets. It still beats replay in each case when considered separately from authorization. This comparison concerns a whole proposal. The 58-call slice above uses a single repeated wallet, and its cost should not be extrapolated to many wallets.

At 936 senders the root-only check is slower than buffered replay. A full validator avoids rebuilding the old root. A producer that also validates its own output must budget for both jobs. Adding the two medians gives an **estimate** of 27.87 ms there, above 25.17 ms for signed replay. With 16 signers that sum is 1.07 ms against 1.23 ms. Neither result is a tenfold improvement end to end.

The encoded sizes exclude the key directory, transport framing, consensus and any retries. Clients still have to receive the final order and sign it. Signing, admission queues, gossip, persistent storage and recovery are outside the measurements. With one signer per call, the signature map alone accounts for about 92% of the three encoded objects. Adding peers multiplies the bytes sent across relay links. These CPU measurements cannot establish block time or TPS.

An earlier run with 936 wallets took 24.382 ms to produce and 44.491 ms to accept ([e6092c4, run 50669067431](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50669067431)). Sharing Patricia paths and removing redundant work brought those to 3.503 ms and 24.256 ms ([83b6e56, run 50669455822](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50669455822)). The independent signatures still cost 20.990 ms. These runs use the same public relation and authorization profile, with possible speed variation between runners.

### Failures and mixed execution

The following cases change call 468 of 936. Each has 935 successes and one revert. Tests compare the ordered receipts and post-root against the interpreter. Times cover [block production and root verification](src/public_vm/block.rs) excluding signatures. The first three rows are medians of 11 trials. The last is a single run with two certificates surrounding one general proof. Block bytes include segment boundaries and the final root.

| One change | Produce ms | Check ms | Block bytes |
| --- | ---: | ---: | ---: |
| Failed minimum output | 0.267 | 0.195 | 13,565 |
| Gas limit of 24,000 | 0.264 | 0.192 | 13,565 |
| Same gas limit plus an unused account | 0.266 | 0.193 | 13,565 |
| Failed two-asset liquidity addition | 41.773 | 5.941 | 528,133 |

The gas case originally cost 31.724 ms and 5.745 ms ([003f29a, run 50675929581](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50675929581)). Checking tentative effects removed that general proof. The unused account still cost 35.484 ms and 5.747 ms at [72fccf7, run 50679590999](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50679590999). The compiler already excludes paths that can read additional accounts. Validating those handles and binding them to the statement and signature is sufficient when they are unused. That earlier run also measured the unchanged fixed 936-swap case at 0.272 ms producing, 0.194 ms checking and 0.673 ms buffered replay.

An eligible path has at most one deposit, eight distinct global slots, one payout to the sender, one event and one exposed division. The compiler explores up to eight forks with a total instruction budget of the smaller of 512 and four times the program length. It declines unsupported expressions, aliases and uncertain ranges. Account-dependent operations, nested calls and multiple deposits can use S4. A batch allows 1,024 calls. A certificate covers up to 64 contiguous groups. A block allows 32 chained parts and 8 MiB of STARK payloads. This cap excludes the rest of the wire data. The default S4 prover budget of 1.6 million padded main cells limits trace size and does not guarantee a peak RSS.

For a phone with a strict proving budget, [`Registry::certify`](src/public_vm/mod.rs) attempts a single public certificate without constructing any instruction trace. An unsuccessful attempt authorizes nothing. The optional mixed producer searches for eligible prefixes, tries smaller general batches on failure and returns an error on exhaustion. Its splitting heuristic can be expensive. The order and all calls must remain intact. Full-state acceptance checks every authorization, segment boundary and intermediate root on a snapshot before committing. All of this remains behind `public-vm`. The default node, disk format and network have no dependency on this experiment.

### Alternatives and review questions

[BinarySpartan](https://www.microsoft.com/en-us/research/publication/binaryspartan-spartan-over-binary-fields/) uses a binary-field R1CS and Ligerito commitment. [Nguyen and Setty, Neo and SuperNeo, ePrint 2026/242](https://opencryptology.org/2026/242) study folding with lattice commitments. Both are candidates for general proofs. Neither removes the need to represent instruction flow and state in the relation by itself. Neither backend was implemented or timed here. [Powdr's work on formally verified autoprecompiles](https://powdr.org/blog/formally-verified-autoprecompiles) is a useful precedent for verifying the translation from instructions to constraints. Its guarantees do not transfer to Shera.

The [receipt tests](src/public_vm/receipt/tests.rs) cover both swap directions, mixed programs, wide products, gas boundaries, payout faults, rollback, changed account lists, digest recomputation after tampering and atomic rejection of damaged segments. The [S4 tests](src/public_vm/tests.rs) include forged instruction witnesses, changed roots, mixed failures, deployment and nested calls. The ARM64 job checks that verification never enters the instrumented interpreter or trace producer. The separate [default checks](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50744310167) exercise the ordinary devnet. Its network and fuzz jobs do not establish safety or throughput of the new certificate protocol.

Before consensus use, the following questions need independent review.

- Can the compiler be proved to preserve every checked operation, branch, first fault, gas charge and rollback, including dead values, aliases and exact-width arithmetic?
- Are the interval and endpoint arguments complete for all admitted dependencies? Can a machine-checked specification show equivalence to the interpreter for every accepted certificate?
- Are the truncated contract hash, state frontier, registry commitment, transcript and mixed proof composition suitable together for the intended post-quantum security target?
- How should users authorize calls without having to sign the final proposal interactively? What admission limits cover proof bytes, decoding allocations, fallback computation, reorgs and storage recovery?
- Does the advantage survive on a thermally limited phone with realistic wallet diversity, a large cold ledger, interleaved contracts and actual network latency?

The next measurements should separate authorization and state access on a real device using a CI-built binary, with the owner's approval. A general proof remains too expensive. For this workload the practical gain available even without certificates is to reuse pure hashes and update the ledger once per batch.
