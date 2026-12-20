# Shera research notes

## Can phones check proofs instead of re-running blocks?

December 18, 2026. Today every Shera validator re-runs every transaction. The question is whether validators could instead check one proof per block, with every step done on phones and no powerful machine anywhere. To keep the cost per validator flat as block size grows, the proof would have to cover authorization as well as execution, or some other mechanism would have to cover signatures.

### Short answer

Shera has no demonstrated edge-only path today. On a four-core GitHub Actions x86 runner, Shera's STARK recursion merged two small proofs in **47.7 seconds**. The [Kirin 710 reference estimate](EDGE_RESULTS.md) for executing 936 FN-DSA-512 swaps is about **0.5 seconds**. These figures come from different machines.

[Section 5](#5-can-a-phone-afford-the-first-commitment) tests how much work remains even if merging becomes free. Packing helps, but with the original trace on both ARM64 runners the first commitment alone exceeds the full slice-plus-merge budget. Checking signatures outside the proof also leaves each validator work proportional to block size.

[Section 6](#6-can-an-edge-validator-spend-less-than-replay) extends the search beyond merging. It tests a leaner trace size, public STARKs, layered arithmetic, batched authorization and stateless replay on ARM64. We found no complete proof that beats replay on the measured workload. Partial replay reduces an auditor's work at the cost of relying on a committee.

### 1. Compare proving with executing the same workload

Shera's current STARK prover first builds the trace and then commits to it and proves the constraints. Even if the witness were cheap to construct, the extra work would still need to beat a fast native interpreter. This is a question about the cost of two implementations of the same operation. The measurements below do not establish an impossibility theorem.

### 2. Shared proving, and why merging decides it

One proof is made once and checked by everyone, so the proving can be split. With N validators, each proves 1/N of a block, the pieces are merged in a tree, and every validator checks the merged proof. Re-running costs every validator the whole block whatever N is. Only the slice term necessarily shrinks in this idealized model as N grows.

For a block that takes E seconds to re-run, with proving overhead Ω, merge cost M and verification cost V, each validator spends about

    Ω · E / N + M + V      with shared proving
    E                      re-running

In a merge tree every validator performs about one merge per block, so shared proving can only win when M is well below E. The [December 18 recursion test](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50312912303) used commit `4ca88ea`.

| Step | Four-core x86 runner |
| --- | ---: |
| Prove three small template calls | 1.2 s |
| Prepare the merged verifier, once per pair of programs | 11.3 s |
| Merge two proofs into one | 47.7 s |
| Verify the merged proof | 16 ms |

The x86 test measured a much cheaper verifier than merger. It did not measure phone merge time. Section 5 uses matched hardware for its decision.

Checking all slices directly shifts the bottleneck to verification and bandwidth. Each STARK proof here is about 85 KB, so 100 validators would download 8.5 MB of proofs per block.

### 3. Research that could change the answer

Merging is slow because STARK recursion proves that the verifier of each input proof accepted, and that verifier hashes and checks a lot. Folding and accumulation schemes merge claims without verifying them inside a proof:

- **WARP** (Bünz, Chiesa, Fenzi and Wang, [ePrint 2025/753](https://eprint.iacr.org/2025/753)) accumulates claims about codewords with a prover whose time is linear in the data and a verifier whose time is logarithmic. It uses only hashing, so it is plausibly post-quantum, and it allows unbounded depth. It builds on **Arc** ([ePrint 2024/1731](https://eprint.iacr.org/2024/1731)).
- **Neo** (Nguyen and Setty, [ePrint 2025/294](https://eprint.iacr.org/2025/294)) and **SuperNeo** ([ePrint 2026/242](https://eprint.iacr.org/2026/242)) fold constraint systems with lattice commitments over small fields, Goldilocks among them, which is Shera's field.

The research test is whether one slice proof plus one merge costs less than a tenth of replay on the same device. Section 5 measures only the initial commitments and applies the early stop before implementing a protocol. Any new construction requires cryptographic review.

### 4. What phones can do now: random audits

Polkadot's ELVES protocol ([ePrint 2024/961](https://eprint.iacr.org/2024/961)), in production since 2021, checks each block with a small committee that selects itself at random, and resolves any disagreement with a dispute in which every validator re-runs the block and the wrong side is slashed. For Shera:

- A proposer would publish state roots after each slice of a block and the witnesses each slice needs, so a checker can re-run a slice without the full state.
- Each validator would re-run the slices a verifiable random function assigns it, about k of N slices per block. Its processing per block falls as validators join.
- A wrong slice found by any honest checker starts a dispute, and slashing makes cheating costly. Shera has no slashing yet, so this waits for it.

This is a possible route to reducing replay. Section 6 tests a deterministic coverage rule and explains the limits of sampling.

### 5. Can a phone afford the first commitment?

**Original Phase 1 decision for the 3,328-cell template fixture.** On [ARM64 run 50367477220](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50367477220) (`e8e0830`), uninstrumented replay of 936 swaps took **33.32 ms** on one core. The cheapest measured encoding and root for 58 calls took **9.53 ms**, or **2.86 times** the entire **3.33 ms** allowance for one slice proof plus one merge. The encoding alone took 4.49 ms. Even a free merge loses on this implementation. The [repeat on Neoverse-N2](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50368095039) (`a88640d`) took **12.66 ms** against **5.56 ms** (2.28×). Even the fastest trials, 9.50 and 12.46 ms respectively, missed.

Section 5 used **prove + merge < E/10**, with an early stop when one commitment costs over **E/20**. E is the median plain block replay on the **same runner** as the floor. The packed benchmarks and plain baseline are pinned to the same logical CPU. Using four-core replay instead would lower the two budgets to 2.53 and 4.16 ms. The [Kirin 710 reference](EDGE_RESULTS.md) is an extrapolation from 468-swap blocks at 0.53 ms per swap, roughly 500 ms for 936 swaps. Its corresponding thresholds are about 50 and 25 ms. We did no phone runs and cannot substitute a runner time for a Kirin time. No Phase 2 or relay experiment was started.

#### Phase 0. What the validator does

[The workload](scripts/amm_bench.py) alternates FN-DSA-512 swaps by four wallets in one hot pool. All 8,424 swaps finalized and balances matched. In each mode, three fresh observers each replayed the same nine certified blocks. Each block contained 936 swaps and used 29,979,144 gas. The order of modes rotated. [Replay](research/accumulation/replay.rs) times `Ledger::accept` after the setup history, including certificate checks, execution, roots and SQLite commit. It excludes production, submission, gossip, download, decoding and subsequent header and receipt checks. Every receipt succeeded. This is local replay, with no contention from other pools or network.

Each row gives medians in ms, with p95 in parentheses for the one-core baseline. The last four columns are **means** from the separate one-core [instrumented copy](research/accumulation/prepare.py), in ms per block. They sum to the probed mean. E excludes probes.

| ARM64 CI run · commit | Plain E (p95) | Four cores | E/10 | E/20 | Signatures | State hashing | Trie hashing | Rest |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| [50354572919](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50354572919) · `8c6a49e` | 54.66 (65.08) | 38.86 | 5.47 | 2.73 | 20.989 | 5.934 | 0.051 | 28.050 |
| [50355499346](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50355499346) · `3dc3df5` | 54.47 (66.56) | 39.41 | 5.45 | 2.72 | 20.992 | 5.931 | 0.051 | 28.266 |
| [50367477220](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50367477220) · `e8e0830` | 33.32 (42.03) | 25.27 | 3.33 | 1.67 | 15.230 | 4.858 | 0.044 | 15.529 |
| [50368095039](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50368095039) · `a88640d` | 55.55 (67.11) | 41.58 | 5.56 | 2.78 | 20.994 | 5.941 | 0.051 | 29.732 |

In run 50355499346 the split was **38.00% signatures, 10.83% state and trie hashing, 51.17% other**. Probes measured 55.24 ms against 54.75 ms plain mean. They counted 938 public-key checks per block including the two block checks. State hashing covers key derivation and contract word hashes. The trie batches writes to shared keys, leaving only 148–168 leaf and branch hashes per block in that run. The rest includes VM execution, policy and signature-cache lookups, transaction and receipt commitments, traversal, serialization, I/O and instrumentation. In the faster run 50367477220, signatures accounted for **42.71%**. We repeated the entire comparison because of this change.

**Keep signatures outside.** The existing AIR has no FN-DSA verifier. Putting it inside would add an unmeasured relation and more witness work. Each validator still needs the ordered transactions and signatures. It must check the transaction root, network, keys or first-use registration, signatures, wallet policy, nonce and expiry against the right state. It must also check proposer, committee, finality and data availability. A future execution proof must bind those same ordered intents to the state changes. This design leaves verification work linear in the number of signatures.

**Trace size.** The public [pool](examples/amm.shera) runs in the u128 interpreter. There is no complete swap AIR to count. The sizing harness used the first 58 real inputs in the existing general template VM, checked quotient and reserve arithmetic against integer division, rejected quotes off by one in both directions and extracted the actual padded trace. This omits full-width integer constraints, authenticated storage, fees, token transfers, limits, authorization and links between slices sharing reserves. It cannot prove a swap.

The compiler emits 85 steps occupying 128 rows × 26 dynamic columns = **3,328 cells per call**. At eight bytes per Goldilocks element the slice contains **193,024 cells, 1,544,192 bytes**, of which 71,214 cells are nonzero. Eight of 16 slices need 59 calls (196,352 cells), so this test favors proving. All runs used identical trace bytes checked by SHA-256.

#### Phase 1. How much packing saves

**Yes for rows of parallel words.** [WARP, June 2026, Construction 10.4 step 2(c) and Remark D.4](https://eprint.iacr.org/2025/753.pdf) commits to one tuple of same-index symbols per leaf for parallel witnesses under one relation. [Arc, October 2024, §§3.3, 6.1 and 7.1](https://eprint.iacr.org/2024/1731.pdf) describes indexed Merkle openings and interleaved words. We timed two distinct ways to reduce tree work.

- **Stack 58 calls.** Encode one 3,328-cell witness per call padded to 4,096 coefficients. Transpose into a batched Plonky3 FFT and hash all 58 evaluations at position i together. At rate 1/2 this is 8,192 leaves of 464 payload bytes each. This changes the encoding and padding as well as the leaves. It assumes one common relation. The benchmark omits linking the calls and any dummy claims to round the fan-in to a power of two (WARP Remark 9.3).
- **Group one word.** Keep the original 262,144-coefficient polynomial and its evaluation domain intact. An opening of position i would authenticate the entire bucket at floor(i/B) and select offset i mod B. The verifier must still sample positions over the full domain. No query discount applies. This implementation of the indexed interface is **unreviewed math**. Neither paper gives a security or hiding argument for this exact wrapper. With 32-byte digests, each isolated opening changes by 8(B−1) − 32 log₂ B bytes before path sharing, an extra 792 bytes at B=128. Splitting a single polynomial into independent short polynomials would change the claim.

[The kernels](research/accumulation/floor.rs) use Goldilocks coefficient padding and Plonky3 Radix2Dit. Arc discusses rate 1/2 for prover cost and uses 1/16 in an example. WARP also allows other linear codes. This tests these RS implementations only. A single slice word has 524,288 or 4,194,304 evaluations respectively. We keep only a binary tree frontier and charge no paths, retained tree, salts, witness production, sumchecks, transcript, communication, verification or merge.

The table gives medians of five trials in ms per slice. Each total includes encoding once per trial. The first trial includes planning. RSS is the process high-water mark in KiB for the shared run of both hash choices. The workflow capped virtual memory at 96 MiB.

| Run | Rate | Layout | RS | RS + BLAKE3 | RS + Poseidon2 | Peak KiB |
|---|---:|---|---:|---:|---:|---:|
| 50355499346 | 1/2 | Scalar | 21.31 | 115.56 | 1448.01 | 13,024 |
| 50355499346 | 1/16 | Scalar | 211.35 | 965.99 | 11621.95 | 70,372 |
| 50367477220 | 1/2 | Scalar | 16.91 | 94.52 | 1065.04 | 12,964 |
| 50367477220 | 1/2 | Adjacent 8 | 15.77 | 30.70 | 146.91 | 13,020 |
| 50367477220 | 1/2 | Adjacent 64 | 15.71 | 21.29 | 89.51 | 13,156 |
| 50367477220 | 1/2 | Adjacent 128 | 15.74 | 21.02 | 85.36 | 13,020 |
| 50367477220 | 1/2 | Stacked 58 | 4.49 | 9.53 | 78.22 | 8,744 |
| 50367477220 | 1/16 | Scalar | 161.68 | 780.79 | 8544.39 | 70,364 |
| 50367477220 | 1/16 | Adjacent 8 | 157.52 | 276.98 | 1206.74 | 70,356 |
| 50367477220 | 1/16 | Adjacent 64 | 156.70 | 202.70 | 747.46 | 70,308 |
| 50367477220 | 1/16 | Adjacent 128 | 156.88 | 200.32 | 714.24 | 70,500 |
| 50367477220 | 1/16 | Stacked 58 | 44.61 | 86.05 | 635.08 | 34,912 |
| 50368095039 | 1/2 | Scalar | 21.46 | 115.78 | 1448.31 | 13,028 |
| 50368095039 | 1/2 | Adjacent 8 | 21.42 | 39.49 | 200.05 | 13,012 |
| 50368095039 | 1/2 | Adjacent 64 | 21.43 | 28.35 | 121.94 | 13,156 |
| 50368095039 | 1/2 | Adjacent 128 | 21.45 | 28.02 | 116.33 | 13,028 |
| 50368095039 | 1/2 | Stacked 58 | 6.44 | 12.66 | 107.01 | 8,808 |
| 50368095039 | 1/16 | Scalar | 218.13 | 972.54 | 11629.18 | 70,368 |
| 50368095039 | 1/16 | Adjacent 8 | 221.74 | 366.13 | 1650.72 | 70,500 |
| 50368095039 | 1/16 | Adjacent 64 | 220.96 | 275.87 | 1024.77 | 70,364 |
| 50368095039 | 1/16 | Adjacent 128 | 220.54 | 272.79 | 979.73 | 70,500 |
| 50368095039 | 1/16 | Stacked 58 | 64.07 | 113.83 | 868.13 | 35,432 |

The earlier scalar-leaf measurement overstated the cost of a row commitment. In run 50367477220 at rate 1/2, packing 128 adjacent evaluations cut the BLAKE3 tree alone from 77.41 to 5.29 ms. Stacking also reduced the transform to 4.49 ms by doing shorter transforms with a different padding boundary. This is why a change in leaf width alone does not explain the full speedup.

**Neo.** [Definitions 9 and 11 and §6.2](https://eprint.iacr.org/2025/294.pdf) use Goldilocks p = 2⁶⁴ − 2³² + 1, Fp[X]/(X⁵⁴ + X²⁷ + 1), κ = 16, m = 2²⁴, b = 2, k = 12, B = 2¹² and T = 216. One cell maps to one ring element in binary. The largest value here needs 38 bits. The code rejects more than 54. The remaining columns multiply zero. A commitment is 6,912 bytes. A dense public matrix takes 108 GiB. Even skipping zeros streams 492,231,168 bytes of coefficients through one reusable column. The sparse implementation leaks positions and Hamming weights and is suitable only for public benchmarks.

| Run | Expand matrix (ms) | Online estimate (ms) | Streamed total (ms) | Peak KiB |
|---|---:|---:|---:|---:|
| 50355499346 | 675.20 | 374.47 | 1049.74 | 4,988 |
| 50367477220 | 527.21 | 367.00 | 894.35 | 4,988 |
| 50368095039 | 684.71 | 374.38 | 1059.06 | 4,992 |

Subtracting timed matrix generation leaves an optimistic estimate with hot columns. Even this exceeds every matching budget by more than 60×. Each column is generated as needed. The three reported medians need not add exactly.

**What these timings establish.** The [CI workflow](.github/workflows/accumulation.yml) builds the research examples in temporary copies of the crate. Five tests check fixture shape, RS against Horner evaluation, batched columns against individual transforms, scalar and grouped roots against direct trees including boundary mutations, and Neo against direct polynomial multiplication. [Raw samples and run metadata](research/accumulation/results/) retain cold trials, individual timings, CPU and wall totals for each floor group, peak RSS and commitment digests. Files are keyed by run ID. The `pool` records cover fixture production, `phase0` covers replay, and `phase1` covers the kernels. The two packed runs agreed on all 149 reported hash and commitment digests. The CI artifacts contain the witness and binary. These are measured costs of specific kernels, with no claim of an optimal lower bound for all codes or implementations.

#### How far could the general VM shrink?

[The trace](src/proof.rs) contains 13 registers (eight work, four state and one temporary), eight private-input columns and five auxiliary columns. [The compiler](src/circuit.rs) rounds steps plus one up to a power of two with minimum 128. Each of the two 32-bit range checks expands into a copy, 32 halving steps and a zero test. That leaves **17 other steps**. A generic hash precompile can help a full contract, but the fixture contains no hash steps to remove.

The following are **size estimates** using only general VM changes. The times are real rate-1/2 BLAKE3 measurements on prefixes of the public trace, without executing a smaller circuit. Adjacent packing uses B=128. Stacking pads per call. Both projections optimistically assume that call boundaries, lookups and any extra tables cost nothing.

| General layout estimate | Cells per call | Reduction | Adjacent / stacked ms, 50367477220 | Adjacent / stacked ms, 50368095039 |
|---|---:|---:|---:|---:|
| Current 26 × 128 | 3,328 | 1.00× | 21.02 / 9.53 | 28.02 / 12.66 |
| 18 columns, no per-call row padding, 18 × 86 | 1,548 | 2.15× | 9.96 / 4.63 | 13.39 / 6.02 |
| Also use 4-bit range lookups, 18 × (17 + 2 × 10 + 1) | 684 | 4.87× | 4.71 / 2.15 | 6.43 / 2.89 |
| Use byte lookups instead, 18 × (17 + 2 × 6 + 1) | 540 | 6.16× | 2.25 / 2.14 | 3.06 / 2.90 |

Eliminating eight private columns means specializing the generic trace layout by input count or moving those values into a constrained side table. Simply removing columns breaks programs that read them. Removing padding requires a new multi-call layout or different height rules. With the existing 128-row minimum, even 18 columns still occupy 2,304 cells and round up to the same 4,096-coefficient word per call.

**General-VM verdict.** Even 540 cells round up to 1,024 per call in the stacked layout. The 2.14 and 2.90 ms commitment medians fit E/10 alone but exceed their respective E/20 gates (1.67 and 2.78 ms). The next useful target is **at most 512 cells per call including overhead**, a 6.5× reduction. At 333 cells in that same 512 bucket, the two stacked floors were 1.03 and 1.38 ms. The single-word layout needs at most 282 cells per call to reach 16,384 coefficients across 58 calls. Its 256-cell probes took 1.10 and 1.45 ms with B=128.

A more aggressive general design might fuse each byte check's copy and final zero test into its four steps, reaching 18 × (17 + 8 + 1) = 468 cells. That leaves only 44 cells per call before the next padding jump. This is an engineering target, with no demonstrated accounting for lookups, authenticated state, wider values or links. At rate 1/16, even the 111-cell probes exceed E/20 on both runners (2.14 and 2.82 ms). A smaller VM would need to clear the gate at a justified security level. **Stop for the measured VM**, which already misses E/10 before proving or merging.

#### Scenario only. What if the registry accepted a circuit per contract?

This hypothetical Mina-style permission model lets a proof update only its own contract's state. Deposits, payouts, other accounts and token changes still follow the general rules. The numbers below generously shrink **all** measured arithmetic. They do not shrink those surrounding operations. No registry or contract changes were made.

Use run 50368095039, the Neoverse-N2 repeat, with E/10 = 5.555 ms and E/20 = 2.778 ms. Divide 3,328 by each factor and round up per call. **S** is measured encoding plus a stacked BLAKE3 commitment for 58 same-program prefixes. **R** is a measured scalar BLAKE3 tree on one encoded column of the same length. WARP Construction 10.4 step 3(f) creates one new commitment when accumulating the slice and another when merging it with a peer. Estimate **S + 2R** for just those operations, using the sum of component medians and assuming no second FFT. The model uses base-field data for both output roots. Values are rounded after summing. It omits forming linear combinations, extension fields, evaluation claims, sumchecks, openings, transcript and all actual relation work. The remaining time must cover **all** of these for both stages. Only the component timings are measured. The cost of a secure merge remains unknown.

| Size | Cells / call → padded | S at 1/2 (ms) | R (ms) | S + 2R (ms) | Remaining to E/10 (ms) | S + 2R at 1/16 (ms) |
|---|---:|---:|---:|---:|---:|---:|
| 3× smaller | 1,110 → 2,048 | 5.977 | 0.748 | 7.473 | -1.918 | 64.966 |
| 10× smaller | 333 → 512 | 1.379 | 0.186 | 1.751 | +3.804 | 15.207 |
| 30× smaller | 111 → 128 | 0.316 | 0.047 | 0.409 | +5.146 | 3.573 |

- **3×** looks plausible for direct arithmetic without VM instruction dispatch or copied registers. It still fails before a merge, even at 1/2. The other runner independently measured S = 4.51 ms against 3.33 ms.
- **10×** is aggressive. Direct field arithmetic and efficient range checks could fit a narrow, bounded relation. Fitting integer limbs, comparisons, and state binding into 333 cells remains unproven. At 1/2 the proof-only test is possible if everything omitted fits in 3.80 ms. At 1/16 even S fails.
- **30×** is speculative for a complete state transition. Just expressing the two 32-bit ranges as separate bits uses 64 of 111 cells before arithmetic and state binding. Lookups could share that work. At 1/2 the model leaves 5.15 ms. Even here at 1/16, S = 2.82 ms narrowly exceeds the early-stop gate.

**Authorization stays outside.** Checking signatures for the whole block still costs each validator about 21 ms on the repeat (37.0% of instrumented replay, 38.0% in 50355499346). Even making everything else free misses a 10% end-to-end target. Prorating just 58 of 936 calls gives roughly 1.30 ms, but checking only those signatures would require an additional authorization mechanism. The proof-only test could have room at 10× or 30×. There is **no end-to-end pass** at any of the three sizes.

**Mixed programs.** WARP Construction 10.4 uses one index. Different programs would need separate groups and a checked way to join their results, or a common relation with dispatch, padding and binding to the registered program and version. Two unlike children cannot simply use the same-index cost above. [The existing x86 recursion test](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50312912303) (`4ca88ea`, [source](tests/recursion.rs)) took 11,343 ms to prepare a verifier for a pair and **47,741 ms** to merge. Caching a pair for U uses amortizes preparation to 11,343/U ms per use on that x86 runner. Even 1,000 uses leave 11.34 ms of setup per use, plus the merge. New pairs or versions incur cold setup again. These are historical costs for Shera recursion. We have no measured WARP mixed-program merge cost and do not add x86 seconds to ARM milliseconds.

#### Security limits and questions for review

- [Shera's FRI parameters](src/proof.rs) give the conjectured query target **39 × 4 + 16 = 172 bits**. Without grinding, the rate-only heuristic ⌈172 / log₂(1/ρ)⌉ gives 172 and 43 queries. Arc Theorems 7.1 and 7.4 require more. Even ignoring finite-domain slack, δ < 1 − 1.05√ρ makes ⌈172 / −log₂(1−δ)⌉ at least 401 and 90 respectively. Theorem 7.1 alone requires |F| ≥ 2¹⁷² × (10/ρ) × m. Base-field timings leave out extension arithmetic. WARP Theorems 9.1 and 10.3 impose separate proximity, field-size and composition conditions. A 256-bit digest gives only about 128 bits against generic classical collisions. These benchmarks establish no 172-bit end-to-end or post-quantum security claim.
- Neo §6.2 estimates approximately 128 bits for its module-SIS parameters at 8TB = 7,077,888. Its challenge set has log₂(5⁵⁴) ≈ 125.38 bits and Fp² has just under 128 bits. This is a paper reference point and cannot establish the requested target.
- **Unreviewed math** includes the adjacent bucket wrapper, hash conventions and deterministic matrix expansion. BLAKE3 uses little-endian u64 symbols, a one-byte symbol count for groups, and two 32-byte digests for nodes. Poseidon2 uses width 12, four digest limbs, eight overwrite lanes with zero fill and a capacity tag of 1 for scalars, 2 for nodes or 2 + width for groups. Neo uses indexed BLAKE3 XOF output with rejection sampling from a public test seed in place of storing a uniform matrix. None is a reviewed setup or proof format.

Before reconsidering Phase 2, a cryptographer should resolve the following.

1. Which code, degrees, extension, hash, opening layout and Fiat–Shamir analysis meet the target across all folds and quantum queries? Can the extra revealed symbols preserve the intended privacy?
2. How should a transcript bind every parameter, public input, key, commitment and opening, including network, height, program, ordered intents, slice boundaries, child order and pre/post roots? How are omitted, overlapping or reordered slices and inconsistent pool states excluded?
3. How large is the authenticated u128 relation with lookups and state links? How would distinct relations compose without granting one program authority over another?
4. Is there a reviewed Neo setup meeting the target for full-width cells within edge memory?

There is no proof, Fiat–Shamir transcript or proof decoder at this phase. Honest proof acceptance, adversarial proof and transcript tests, wrong-relation rejection, differential verification and decoder fuzzing remain prerequisites for any future protocol. Nothing here enters consensus.

### 6. Can an edge validator spend less than replay?

**We found no complete, independently verifiable block proof that met the target.** We did find a cheaper way to check real transactions under the committee's honesty assumption. An auditor can start with an empty database, check an assigned slice including FN-DSA, and sign its result. With enough overlap to cover every slice with at least one honest validator, estimated ordinary validator work was about a third of replay. The producer still does a full pass. This trades independent verification for committee trust, extra data and a new liveness problem.

The most promising **cryptographic** result was public, data-parallel sumcheck. It avoids committing to every VM cell. Each worker proves one slice and checks all proofs in the cost model. The measured relation is much simpler than a general contract, and directly evaluating that same relation remains faster.

#### Measurements and comparability

We treated E/10 as the target and E/20 as extra margin throughout. Each [CI job](.github/workflows/edge-research.yml) generated nine 936-swap blocks, checked balances and 8,424 successful receipts, and ran the section 5 replay control. E is the median of 27 uninstrumented one-core replays including the SQLite commit. Kernels use the same logical CPU as E within each job. We kept the faster and slower runners separate. All times below are milliseconds. Job letters identify both the commit and CI run. E always denotes the corresponding job’s replay time.

| Job | ARM64 run | Commit | CPU | E | E/10 | E/20 | Signature share¹ |
|---|---|---|---|---:|---:|---:|---:|
| A | [50381024138](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50381024138) | `fca22c2` | Neoverse-N2 | 55.291 | 5.529 | 2.765 | 37.8% |
| B | [50381585852](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50381585852) | `1dde0d4` | Neoverse-V3 | 35.622 | 3.562 | 1.781 | 42.2% |
| C | [50382278713](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50382278713) | `1dfa208` | Neoverse-V3 | 37.996 | 3.800 | 1.900 | 40.6% |
| D | [50382742862](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50382742862) | `b388403` | Neoverse-N2 | 45.820 | 4.582 | 2.291 | 42.7% |
| Final | [50384015121](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50384015121) | `93647aa` | Neoverse-N2 | 47.013 | 4.701 | 2.351 | 42.2% |

¹ Share of mean time on the separate instrumented replay. Only successful research jobs contribute measurements.

See [archived samples](research/edge/results/) and [the checker](research/edge/results.py). Each gzip archive contains the job's replay, workload, CPU description, kernel samples, process peak RSS and timing summaries. Run `python3 research/edge/results.py --show bundle` to recheck the medians and nearest-rank p95s and print the proof groups in nanoseconds. Runs A through D added experiments incrementally. The matched controls matter even on the same CPU model. No measurements were made on the Kirin or a Raspberry Pi. The old phone estimate implies a target near 50 ms. A runner time below 50 ms tells us nothing by itself about passing on the phone.

**Scope.** Real transactions here execute [ordinary u128 contracts](src/contract.rs). They have no AIR. For proof experiments we modeled 25 rows × 17 columns = 425 cells per call. The lean template benchmark below confirms that shape for quote arithmetic only. No contract-specific gates or protocol changes were used. All Shera-specific constructions, cost models and security reasoning here are **unreviewed math**. The prototypes run only in a temporary CI checkout and make no changes to consensus.

#### Real execution with overlapping checks

The [producer](research/edge/packet.rs) executes the ordered block once, including wallet checks. At each boundary it finishes the staged trie, carries forward registry and state roots, cumulative gas and fee burn, and commits to the slice's transactions and receipts. This preserves nonce order and shared contract storage. The last slice applies the accumulated burn once. Production checks the certified block and compares the reconstructed state, registry, gas and whole receipt root. The fixture uses a fixed committee without staking or epoch handoff.

Each packet includes the original signed calls and [trie nodes actually needed](research/edge/nodes.rs), including parent signing keys and contract definitions. A compressed branch's representative key is not authenticated separately. We include its leftmost path so the checker can derive it. In a separate process each check opens a new empty in-memory database, decodes the packet, rehashes the supplied nodes, runs the normal executor with all wallet signatures and checks the output claim. The checker cannot fetch a missing node from a complete state database. Removing leaves, substituting another packet, dropping part of the manifest, omitting a signer and exchanging two votes were rejected.

**Coverage model.** With N equal-weight validators and strictly less than one third faulty, let f = floor(N/3) for N = 16 or 32. Divide into N contiguous slices. Each participant checks f+1 consecutive slices cyclically and signs the entire ordered manifest plus its assignment once. With all signatures present, f+1 distinct participants cover each slice, so at least one is honest under this model. This uses six checks per slice at 16 and eleven at 32. It assumes honest participants check the assigned data before signing and everyone sees the same manifest. It does not establish consensus or availability.

| Job | Participants | Producer | One stateless check | Assigned, median (p95) | Estimated bytes received per auditor |
|---|---:|---:|---:|---:|---:|
| C | 16 | 31.56 | 1.87 | 11.66 (13.77) | 382,360 |
| C | 32 | 33.94 | 1.01 | 11.98 (13.86) | 437,320 |
| D | 16 | 41.60 | 2.51 | 15.61 (18.42) | 393,477 |
| D | 32 | 44.75 | 1.38 | 16.21 (18.55) | 457,703 |
| Final | 16 | 41.74 | 2.51 | 15.62 (18.37) | 384,105 |
| Final | 32 | 44.81 | 1.38 | 16.27 (18.56) | 440,521 |

The table reports medians. The [benchmark](research/edge/audit.rs) measures the producer, each slice, one signature per checker, and decoding the manifest and verifying every coverage signature. The **assigned** column is a local estimate computed per window by summing its separately timed checks, one signature and one full coverage check. There is no merge. The times exclude network transport. We did not time a live committee. Three trials over nine blocks give 432 or 864 windows per job. Different windows reuse measured slice times and are correlated. A missing required trie node prevents the check from succeeding.

**Against the yardstick.** In the final job at 16 participants, the estimated 15.62 ms per auditor is 33% of replay, 3.32 times the 4.701 ms target. The producer alone took 41.74 ms. Adding more participants raised both costs in all three jobs.

**Bandwidth and concentration.** In D, median signed transaction bytes were 774,805. The unique packets totaled 1,008,742 bytes at 16 and 1,243,958 at 32. The manifest and coverage signatures added 14,721 or 29,451 bytes to each auditor's download. Estimated aggregate packet delivery before relays, retry and headers is 6 × 1,008,742 or 11 × 1,243,958 bytes. More participants duplicate more paths. Producer and checker processes peaked at 18,064 KiB or less in D on this tiny hot state. Neither traffic nor memory was tested with a mature state tree.

**Who still pays.** The producer's pass lies on the critical path because the pool state is sequential. Rotating the producer distributes that work over time. It does not shorten a block. The auditors omit full-node persistence, network, finality and recovery. As a narrower control, D re-executed the whole block as a single slice with a warm shared trie and no SQLite commit in 35.52 ms. A single 1/16, 1/32, 1/64 or 1/128 slice in that mode cost 2.35, 1.24, 0.69 or 0.40 ms. Those figures omit independent starting state and redundancy. The current [validator cap](src/chain.rs) is 32. Splitting into 128 pieces cannot create 128 independent validators.

**Why fewer checks change the guarantee.** For a single bad slice fixed before a uniform draw without replacement from 32 participants with 10 faulty, k checks miss it with probability C(10,k)/C(32,k). One gives 31.25%, three give 2.42%, and eleven give zero under those assumptions. At three, D's estimated work per validator is about 3 × 1.376 + 0.190 + 0.801 = 5.12 ms, already above 4.58 ms. These are estimates. A known fixed assignment with too few checkers can be targeted. Adaptive corruption, withholding and repeated attempts invalidate a simple one-draw interpretation. [ELVES, ePrint 2024/961](https://eprint.iacr.org/2024/961) separates backing, availability, approvals and disputes. Its guarantees do not transfer to the experiment. [Al-Bassam, Sonnino and Buterin](https://sonnino.com/papers/fraudproofs.pdf) describe how intermediate roots and witnesses can support fraud proofs. We did not implement their availability protocols.

**What would have to be built.** Today's header commits to flat ordered transaction and receipt lists. Segment digests cannot reconstruct them. The harness checks the full lists at production. An auditor is still missing a consensus-bound link between its segment and those lists. A new design needs ordered range commitments, exact coverage and boundary rules, a binding to the active committee and chain, and separate finality. It also needs weight-aware reassignment, data availability, bounded witness validation, recovery and a dispute path. The fixed schedule waits for every signer. One offline signer can stall it.

With N auditors, each downloading a common list of N signatures, even this part alone costs O(N²) delivered bytes in aggregate. Let P be the total size of all distinct packets, including repeated trie paths. The schedule delivers (f+1)P packet bytes, so total traffic still grows with the committee. At a sustained arrival rate above any required participant's checking or download rate, the queue grows.

Test forced refusals and equivocation, missing or oversized witnesses, reverts, registry and policy changes, state growth, epoch transitions, and real links before predicting throughput. A full-replay fallback restores the original work during faults. The experiment assumes the producer has the full state. It measures neither long-term storage growth nor the cost of catching up from a checkpoint.

#### What a circuit VM would change

**What changed with a lean trace.** In the [earlier ARM64 template control](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50378807942) (`44ecef3`), proving just the arithmetic fixture with hiding took 31.0 ms and verifying took 1.13 ms, medians of five. This was a separate job. [Lean compiler source](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/blob/2768fa64c5bd696a784521adb018dc53de1fadca/src/circuit.rs) gives 17 ordinary steps + 2 × 4 range steps = 25. [Its layout](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/blob/2768fa64c5bd696a784521adb018dc53de1fadca/src/proof.rs) implies 11 registers including the temporary, two value/operand columns and four limbs. Thus 425 active cells is a useful public size estimate. Counting an extra final row gives 442. Flattened for the commitment probe, either would pad to 512 coefficients. The private minimum of 128 rows still gives 2,176 cells before hiding.

The [lean ARM64 job](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50386276490/job/155452083170) (`2768fa6`) confirmed 25 steps and 17 columns. The median private quote took **16.6 ms to prove and 0.63 ms to verify**, with 80,415 proof bytes against 111,567 before. Both jobs timed five proofs with a prepared circuit. The byte counts are for the last proof in each job. Neither job had the paired replay control.

**Would a fully circuit-based VM help?** It could make more contracts provable and remove a second set of semantics. A circuit can be evaluated directly. A mandatory proof per call would add witness generation, padding, commitments and openings even for public execution. Keep one versioned, deterministic instruction set with fast native evaluation and an optional trace generator. Batch public work without hiding only where all intermediate values may be disclosed. Keep private templates separate at the privacy boundary. Differentially test overflow, rounding, gas exhaustion, failure, reverts and state roots against the native path.

The [byte-limb estimate](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/blob/6f923d96e3d2cc221cafb9f159e82af30d9e2cd1/RESEARCH.md) is a warning about one implementation. Sixteen bytes per u128 need not cost sixteen fresh field cells on every read. For example, four 32-bit chunks fit in four Goldilocks cells, with extra checks for range and carries. Reusing values may save more. Conversely, the quote omits wide MULDIV intermediates, comparisons, authenticated reads and writes, payouts, fees, nonces and authorization. No measured size for that general relation exists here. Neither 425 cells nor the section 5 padding threshold is a universal lower bound.

Using 425-cell prefixes of the old fixture as **size probes**, A measured 1.38 ms at rate 1/2 and 12.28 ms at 1/16 for one stacked RS + BLAKE3 commitment. B measured 1.03 and 9.41 ms. The smaller trace makes the first commitment competitive at the higher rate for 58 calls. No full accumulator, security-equivalent parameter set or merge is measured. I found no public, reviewed implementation of this exact Shera/WARP composition. The Neo measurements in section 5 already exclude its tested parameters as an attractive first implementation.

#### Public proving without recursive merging

**Complete STARKs on a synthetic relation.** [The same AIR](research/edge/stark.rs) has 17 field lanes. It checks the initial and final values and applies x ↦ x² + x at every transition. A 58- or 59-call budget rounds up to 2,048 rows. Extra rows do real arithmetic. It is one long recurrence, with no VM decode, memory, integer bounds, authorization or state paths. It measures proving plumbing at this size. The sumcheck below instead processes many short independent instances, so the two timings are not a protocol speed ratio.

Final job, seven trials per configuration. Proving includes trace generation and serialization. Verification includes decoding. Each run also rejected a changed public output. With seven samples the empirical p95 is the maximum.

| Field | Rows | Hiding | Queries + grind bits | Prove (p95) | Verify | Proof bytes |
|---|---:|---|---|---:|---:|---:|
| Goldilocks | 128 | false | 43 + 0 | 2.111 (2.385) | 0.425 | 35,279 |
| Goldilocks | 128 | true | 43 + 0 | 10.048 (11.121) | 0.643 | 73,307 |
| Goldilocks | 2,048 | true | 43 + 0 | 186.746 (193.969) | 0.978 | 114,167 |
| Goldilocks | 2,048 | false | 39 + 16 | 38.212 (48.704) | 0.634 | 61,506 |
| Goldilocks | 2,048 | false | 43 + 0 | 34.072 (36.905) | 0.672 | 66,558 |
| BabyBear | 128 | false | 43 + 0 | 2.106 (2.356) | 0.463 | 36,287 |
| BabyBear | 128 | true | 43 + 0 | 11.887 (12.637) | 0.759 | 82,019 |
| BabyBear | 2,048 | true | 43 + 0 | 205.376 (214.315) | 1.116 | 125,431 |
| BabyBear | 2,048 | false | 39 + 16 | 34.933 (41.033) | 0.682 | 66,086 |
| BabyBear | 2,048 | false | 43 + 0 | 34.712 (36.196) | 0.750 | 71,442 |

Both use BLAKE3, Plonky3 FRI at rate 1/16 and the same query heuristic of 43 × 4 = 39 × 4 + 16 = 172 bits. This does not certify equal soundness or privacy. The cubic Goldilocks and degree-eight BabyBear extensions use three and eight mask columns respectively for hiding. The [BabyBear build](research/edge/public31.rs) reported four packed base elements on ARM64. That does not imply vectorization throughout the prover. Process peaks across the sweeps were 61,876 KiB and 65,336 KiB respectively.

Dropping hiding substantially reduced time. Switching fields alone did little at this size. Even the 34.072 ms public Goldilocks proof costs 7.25 times E/10 before anyone checks it. **Estimate** at 16 slices, checking all 16 identical-size proofs at the median 0.672 ms each would add about 10.8 ms. At the opposite extreme the 32-row public Goldilocks control with no grinding took 0.672 ms to prove and 0.288 ms to verify. Checking 936 such proofs would take about 269 ms at that median. Moving proof generation to clients leaves that work with every validator.

**Public layered sumcheck.** [The prototype](research/edge/layers.rs) follows the data-parallel idea in [Thaler, Time-Optimal Interactive Proofs for Circuit Evaluation, CRYPTO 2013](https://arxiv.org/abs/1304.3812). [Expander](https://github.com/PolyhedraZK/Expander) is a public GKR implementation. Our code is an independent special case for deterministic public arithmetic. Each instance has 17 inputs and 24 transitions. There is no private memory or committed witness. A second version mixes lanes, replacing the linear term by the value at an index with one bit flipped, rotating the bit each layer. It exposes the entire padded output. Neither version models a branch or storage access.

For each layer, the verifier starts with a claimed multilinear evaluation at r. In each coordinate the prover sends the three coefficients of a quadratic h after summing over the remaining Boolean suffix with equality weights. The verifier checks the old claim equals (1−rᵢ)h(0)+rᵢh(1), then reduces to h(t) at a fresh challenge. The coupled gate needs two child evaluations. Their points differ in one coordinate, so the verifier combines them by affine interpolation at fresh randomness. Finally it evaluates the input directly. The BLAKE3 transcript binds the field, gate, shape, padding, ordered public inputs and outputs, and each message before subsequent challenges. The synthetic statements have no block context. A real system must bind the chain, program, keys, slot, indices, ordered actions and state roots.

Final job, nine trials per split of 936 instances. **Measured** columns give the time to generate every trace directly, the slowest single proof including its trace, and the time for one validator to check every distinct proof including its own. The second verifier factors each public evaluation into two short tables of weights and a row and column dot product. It checks the same proof bytes. We alternated verifier order and tested the factored calculation against folding.

**Estimated** total per trial = slowest prover + all checks, assuming simultaneous starts and free delivery. The table gives medians of the sums and the optimized p95. The maxima and checks were timed sequentially on one core. The estimate uses only times measured on the CI runner and assumes no recursion. At 64 slices the assumed one worker per slice exceeds the current validator cap.

| Gate | Slices | Direct, all | Slowest prove | Check all, folded → factored | Total, folded → factored (p95) | Proof bytes |
|---|---:|---:|---:|---:|---:|---:|
| Independent | 8 | 0.873 | 3.039 | 2.258 → 1.973 | 5.293 → 5.012 (5.084) | 156,672 |
| Independent | 16 | 0.888 | 1.580 | 3.175 → 2.899 | 4.753 → 4.489 (4.525) | 285,696 |
| Independent | 32 | 0.915 | 0.856 | 4.655 → 4.382 | 5.523 → 5.247 (5.302) | 516,096 |
| Independent | 64 | 0.956 | 0.482 | 7.208 → 6.926 | 7.696 → 7.420 (7.499) | 921,600 |
| Coupled | 8 | 0.886 | 3.455 | 2.347 → 2.081 | 5.806 → 5.535 (5.550) | 161,280 |
| Coupled | 16 | 0.894 | 1.799 | 3.324 → 3.067 | 5.124 → 4.868 (4.930) | 294,912 |
| Coupled | 32 | 0.917 | 0.960 | 4.964 → 4.716 | 5.926 → 5.678 (5.981) | 534,528 |
| Coupled | 64 | 0.964 | 0.535 | 7.805 → 7.562 | 8.342 → 8.099 (8.115) | 958,464 |

**Closest to the yardstick.** At 16 independent slices the change brought 4.753 ms down to **4.489 ms**, just inside 4.701 ms and well above 2.351 ms. D repeated the original design at 4.761 ms. Mixing lanes pushed the improved result to **4.868 ms**. These results still require 254,592 or 262,144 public input and output bytes respectively at 16 slices, in addition to the proofs. Some inputs may already be on the receiver. The layer process peaked at 5,912 KiB over the full sweep. The independent gate is unchanged across splits. For the coupled gate, changing the split also changes which values interact and how much padding is needed.

The decisive comparison is with **the same computation**. Directly evaluating all 936 instances in the 16-slice splits took 0.888 or 0.894 ms. Even checking the proofs alone cost more. The independent result leaves only 0.212 ms against the unrelated full-block target. A serial chain of storage writes cannot be replaced by independent arithmetic instances. More workers eventually increase verification and bytes faster than they save proving time.

**Security boundary.** For the interactive toy calculation, with m ≤ 14 and q = (2⁶⁴−2³²+1)³, a candidate union bound is (m + 24(2m+1))/q per proof. Here m is the log₂ of the padded width. The first term tests the output polynomial. Each quadratic contributes at most 2/q per coordinate and the final affine combination at most 1/q per layer. Even 64 × 710/q is roughly 2⁻¹⁷⁶.⁵. This is **unreviewed math** assuming independent challenges. It excludes Fiat–Shamir losses, quantum queries and hash security. A 256-bit hash has only about 128 classical collision bits. The tests compare against direct computations and reject changed traces, outputs, proof bytes, lengths, noncanonical encodings and the wrong gate. They provide no proof of soundness.

#### Who verifies the signatures?

**Keep authorization explicit.** All stateless replay measurements above include the original signatures in every assigned packet. Neither arithmetic proof checks a signature. In A, verifying 936 FN-DSA signatures against resolved keys and precomputed messages via the uncached API took 20.46 ms. Constructing the authorizations took another 1.31 ms. In C the corresponding figures were 14.86 and 1.06 ms.

[Centelles et al., Aerie, §3.2](https://opencryptology.org/2026/2501.pdf#page=9) lets the verifier compute each hash target and proves the algebraic and norm checks. The [public Aerie implementation](https://github.com/a16z/aerie) uses different message framing and an empty context. We measured [Shera's own equivalent work](research/edge/native.rs) with `fn-dsa-comm` 0.4, cached key hashes, real salts and authorization messages, the Shera context, `compute_mu` and `hash_to_point`. **6.68 ms in A and 4.72 ms in C** exceed their respective E/10 targets before checking any aggregate. These timings cover Shera's current hash loop. An Aerie port might change them. Deployment would need compatibility analysis and faster hashing or different work allocation. Ethereum's [leanVM](https://github.com/leanEthereum/leanVM) targets hash-based signatures. Replacing the signature system entails new wallets, signing-state management and recovery. No evidence here prices such a migration.

**An alternative for repeat users.** We tested one FN-DSA signature per ordered list from one wallet. The fixture uses fresh test keys over real authorization digests. The verifier reconstructs and checks every group. Reordering two calls from the same wallet is rejected. There were 27 samples per case.

| Maximum calls per list | Signatures for four wallets | Total signing time A | Rebuild + check A | Rebuild + check C |
|---|---:|---:|---:|---:|
| 8 | 120 | 22.36 | 4.07 | 3.03 |
| 32 | 32 | 5.98 | 2.10 | 1.61 |
| 234 | 4 | 0.76 | 1.46 | 1.15 |

This changes what a wallet authorizes. The client must approve a complete ordered list up front. Wallet authorization covers order within a list. The block still has to enforce per-intent ownership, nonces, fees, expiry and policy changes. Four wallets repeating 234 times is especially favorable. With 936 distinct single-call wallets the signature count remains 936. This benchmark was separate from replay. No combined ledger speedup is claimed.

**Estimate for the final job.** The 936 separate checks took 20.418 ms plus 1.348 ms to construct authorizations. The hash-target loop alone took 6.738 ms and overlaps the work in the separate checks. Even with the most favorable four-list measurement of 1.456 ms, the independent arithmetic model would cost about 4.489 + 1.456 = **5.945 ms** before authenticated state and program dispatch. These are separate measurements added for illustration. Reducing signature work also makes direct replay cheaper, so a production comparison must remeasure E with the same authorization rules.

#### Other directions screened

- [Circle STARKs, ePrint 2024/278](https://eprint.iacr.org/2024/278) and [Stwo](https://github.com/starkware-libs/stwo) offer a different route to small-field arithmetic. The BabyBear test isolates field choice within the existing stack. A circle implementation changes the domain, transform and opening scheme. We have no measured basis for assigning it that speedup.
- [Binius64](https://github.com/binius-zk/binius64) is worth testing for bitwise operations and hashes. A faithful comparison requires a general u128 execution circuit with carry, division, memory and revert semantics. Counting only bitwise gates would miss those costs.
- Lookup arguments could shrink instruction selection, range and RAM work. [Jolt's documented Dory backend](https://jolt.a16zcrypto.com/how/dory.html) relies on pairings. A post-quantum candidate needs a separately justified commitment and benchmark. This rules out that backend for this experiment, while leaving lookup techniques open.
- [WHIR, ePrint 2024/1586](https://eprint.iacr.org/2024/1586) addresses polynomial openings. It does not by itself turn the public interpreter into a relation, authenticate inputs or combine programs. We did not transfer external desktop performance figures to these runners.

#### Recommendation and questions for a cryptographer

Keep full validation for now. For a **trust-preserving public proof**, first build a differential compiler for general deterministic, bounded regions with regular wiring. Count all limbs, carry and range checks, control flow and memory before choosing a proof backend. Calls that repeatedly update the same storage key still need authenticated intermediate results. Require each proof to bind its ordered calls and post-state to the next proof's pre-state, and include signature authorization or independently check a reviewed batch scheme. Re-run against both direct evaluation of the identical computation and full block replay. The simpler engineering experiment is opt-in wallet batching with explicit ordering, fee caps, expiry, cancellation and key rotation rules.

1. Can a general data-parallel reduction handle shuffles, RAM, failed calls and ordered state without paying a full witness commitment or revealing private inputs? What are the composition and quantum Fiat–Shamir bounds?
2. Can a proof bind FN-DSA 0.4 message representatives, key registration, policies and distinct messages while removing the verifier's per-message hashing? What are the costs with one wallet per transaction?
3. For partial replay, what statement links every signed intent, receipt, fee and state path to one canonical block? What weighted coverage and recovery protocol tolerates a missing signer and guarantees availability without routine full replay?
4. Can the producer and final checker stay within edge memory, bandwidth and duty-cycle limits under cold state, adversarial inputs and sustained load? No phone or network test here answers that.

### Decision

Keep native replay as the baseline. Section 5 stopped at the first commitment for the original trace. Section 6 tested alternatives beyond that stop rule. No end-to-end method tested here meets the target with independent verification. Wallet batching warrants a separate experiment. Overlapping audits need a consensus, availability and recovery design before use.

### Sources

- Bünz, Chiesa, Fenzi and Wang, [WARP](https://eprint.iacr.org/2025/753), ePrint 2025/753.
- Bünz, Mishra, Nguyen and Wang, [Arc: Accumulation for Reed–Solomon codes](https://eprint.iacr.org/2024/1731), ePrint 2024/1731.
- Nguyen and Setty, [Neo](https://eprint.iacr.org/2025/294), ePrint 2025/294, and [Neo and SuperNeo](https://eprint.iacr.org/2026/242), ePrint 2026/242.
- [Formalization and analysis of ELVES](https://eprint.iacr.org/2024/961), ePrint 2024/961, and the [Polkadot disputes design](https://paritytech.github.io/polkadot/book/protocol-disputes.html).
- [FibRace](https://arxiv.org/pdf/2510.14693), a benchmark of client-side proving on about 6,000 phones.
