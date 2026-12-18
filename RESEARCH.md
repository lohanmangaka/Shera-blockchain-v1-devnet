# Shera research notes

## Can phones check proofs instead of re-running blocks?

December 18, 2026. Today every Shera validator re-runs every transaction. The question is whether validators could instead check one proof per block, with every step done on phones and no powerful machine anywhere. To keep the cost per validator flat as block size grows, the proof would have to cover authorization as well as execution, or some other mechanism would have to cover signatures.

### Short answer

Shera has no demonstrated edge-only path today. On a four-core GitHub Actions x86 runner, Shera's STARK recursion merged two small proofs in **47.7 seconds**. The [Kirin 710 reference estimate](EDGE_RESULTS.md) for executing 936 FN-DSA-512 swaps is about **0.5 seconds**. These figures come from different machines.

[Section 5](#5-can-a-phone-afford-the-first-commitment) tests how much work remains even if merging becomes free. Packing helps, but on both ARM64 runners the first commitment alone exceeds the full slice-plus-merge budget. Checking signatures outside the proof also leaves each validator work proportional to block size.

### 1. One phone cannot prove faster than it re-runs

To prove a computation, the prover must first run it to obtain every intermediate value, then encode those values as polynomials, commit to them and answer the verifier's queries. Proving therefore costs the execution plus a multiple of it. Specialized STARK circuits typically cost tens to hundreds of times the execution, and general zkVMs more. Faster provers shrink that multiple but cannot bring it below one. This follows from how proofs work, not from today's hardware.

### 2. Shared proving, and why merging decides it

One proof is made once and checked by everyone, so the proving can be split. With N validators, each proves 1/N of a block, the pieces are merged in a tree, and every validator checks the merged proof. Re-running costs every validator the whole block whatever N is. Shared proving costs less per validator as N grows.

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

Verifying every slice's proof without merging does not help either. Each STARK proof here is about 85 KB, so 100 validators would download 8.5 MB of proofs per block.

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

This uses known techniques, not new mathematics. It is the edge-only way to stop every phone from re-running everything.

### 5. Can a phone afford the first commitment?

**Stop after Phase 1 for the current general VM.** On [ARM64 run 50367477220](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50367477220) (`e8e0830`), uninstrumented replay of 936 swaps took **33.32 ms** on one core. The cheapest measured encoding and root for 58 calls took **9.53 ms**, or **2.86 times** the entire **3.33 ms** allowance for one slice proof plus one merge. The encoding alone took 4.49 ms. Even a free merge loses on this implementation. The [repeat on Neoverse-N2](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50368095039) (`a88640d`) took **12.66 ms** against **5.56 ms** (2.28×). Even the fastest trials, 9.50 and 12.46 ms respectively, missed.

The test requires **prove + merge < E/10**, with an early stop when one commitment costs over **E/20**. E is the median plain block replay on the **same runner** as the floor. The packed benchmarks and plain baseline are pinned to the same logical CPU. Using four-core replay instead would lower the two budgets to 2.53 and 4.16 ms. The [Kirin 710 reference](EDGE_RESULTS.md) is an extrapolation from 468-swap blocks at 0.53 ms per swap, roughly 500 ms for 936 swaps. Its corresponding thresholds are about 50 and 25 ms. We did no phone runs and cannot substitute a runner time for a Kirin time. No Phase 2 or relay experiment was started.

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

### Decision

Shera does not build block proofs while merging needs a powerful machine. Direct vote broadcast comes next, because consensus messages limit 16 validators on 4G today. This accumulation experiment stops at the commitment stage. Random audits follow once slashing exists.

### Sources

- Bünz, Chiesa, Fenzi and Wang, [WARP](https://eprint.iacr.org/2025/753), ePrint 2025/753.
- Bünz, Mishra, Nguyen and Wang, [Arc: Accumulation for Reed–Solomon codes](https://eprint.iacr.org/2024/1731), ePrint 2024/1731.
- Nguyen and Setty, [Neo](https://eprint.iacr.org/2025/294), ePrint 2025/294, and [Neo and SuperNeo](https://eprint.iacr.org/2026/242), ePrint 2026/242.
- [Formalization and analysis of ELVES](https://eprint.iacr.org/2024/961), ePrint 2024/961, and the [Polkadot disputes design](https://paritytech.github.io/polkadot/book/protocol-disputes.html).
- [FibRace](https://arxiv.org/pdf/2510.14693), a benchmark of client-side proving on about 6,000 phones.
