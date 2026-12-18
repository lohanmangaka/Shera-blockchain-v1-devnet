# Shera research notes

## Can phones check proofs instead of re-running blocks?

December 18, 2026. Today every Shera validator re-runs every transaction. The question is whether validators could instead check one proof per block, with every step done on phones and no powerful machine anywhere. If proving on the edge were cheaper than re-running, a phone's cost per block would stay flat however busy the chain became.

### Short answer

Not with today's tools. Merging proofs is the blocker. On a four-core GitHub Actions x86 runner, Shera's post-quantum recursion merged two small proofs in **47.7 seconds**. A Kirin 710 phone re-runs a whole full-target block of 936 FN-DSA-512 swaps in about **0.5 seconds**. Merging costs about 100 times more than re-running a block before allowing for the phone's slower processor. Block proofs would therefore need powerful machines, so Shera does not build them now.

Two schemes from 2025 could remove the blocker, but neither has public code or benchmarks yet. Testing one on a phone is Shera's research bet. Meanwhile, random audits let each phone re-run only part of each block, and they need no proofs.

### 1. One phone cannot prove faster than it re-runs

To prove a computation, the prover must first run it to obtain every intermediate value, then encode those values as polynomials, commit to them and answer the verifier's queries. Proving therefore costs the execution plus a multiple of it. Specialized STARK circuits typically cost tens to hundreds of times the execution, and general zkVMs more. Faster provers shrink that multiple but cannot bring it below one. This follows from how proofs work, not from today's hardware.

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

Neither has a public implementation or benchmark that we found. If merging a slice cost about as much as hashing its data, merges would take milliseconds and shared proving would beat re-running once a committee is large enough. That is Shera's research bet:

1. Implement a WARP-style accumulator over Goldilocks with Plonky3's hashing, for the trace of one batch of transfers.
2. Measure on the phone the cost of proving one slice and merging two accumulators, against re-running the same transfers.
3. Continue only if one slice plus one merge costs under a tenth of re-running the block on the phone. Otherwise record the numbers and stop.

This is new cryptographic engineering whose mistakes break soundness silently. It needs review by cryptographers before anything depends on it.

### 4. What phones can do now: random audits

Polkadot's ELVES protocol ([ePrint 2024/961](https://eprint.iacr.org/2024/961)), in production since 2021, checks each block with a small committee that selects itself at random, and resolves any disagreement with a dispute in which every validator re-runs the block and the wrong side is slashed. For Shera:

- A proposer would publish state roots after each slice of a block and the witnesses each slice needs, so a checker can re-run a slice without the full state.
- Each validator would re-run the slices a verifiable random function assigns it, about k of N slices per block. Its processing per block falls as validators join.
- A wrong slice found by any honest checker starts a dispute, and slashing makes cheating costly. Shera has no slashing yet, so this waits for it.

This uses known techniques, not new mathematics. It is the edge-only way to stop every phone from re-running everything.

### 5. Would a leaner or provable VM pass phase one?

Codex ran phase one of the accumulation bet on branch [`research/accumulation`](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/tree/research/accumulation). Phase one asks what it costs just to commit to one validator's share of a block, 58 of 936 swaps, before any proving or merging. On two ARM64 runners, uninstrumented replay of the whole block took E = 33.3 and 55.6 ms, so the early-stop limits E/20 were 1.67 and 2.78 ms. Codex's stacked Reed–Solomon and BLAKE3 commitment measured:

| Values per call, padded | Commitment for 58 calls (runs 50367477220 and 50368095039) | Passes E/20? |
| --- | ---: | --- |
| 512 | 1.03 and 1.38 ms | Yes |
| 1,024 | 2.14 and 2.90 ms | No |
| 4,096 (the old template trace) | 9.53 and 12.66 ms | No |

So a call must fit in about 512 committed values. The [lean template trace](EDGE_RESULTS.md#a-leaner-private-template-trace) brings Codex's swap fixture to 425 (25 steps × 17 columns). But that fixture only checks a swap's quote arithmetic in the template VM. Real swaps run in the u128 contract VM, which has no proof circuit.

**A general provable contract VM cannot reach 512.** The swap path of [`examples/amm.shera`](examples/amm.shera) runs 33 to 36 instructions. They read about 41 register values and write about 21. In a provable VM every one of those values is committed, and a 128-bit value needs at least 16 range-checked byte limbs. That alone is roughly 1,000 values per swap. Comparisons, lookup or range check helpers, proven storage reads and writes, MULDIV's 256-bit intermediate and three storage-key hashes come on top. Realistic designs would commit 2,000 to 4,000 values, four to eight times over the limit. Moving several calls into one trace, dropping zero knowledge for public execution, and sharing one circuit across contracts change padding and layout, not the values each call must commit. This is a sizing argument from measured limits, not a built circuit.

**Only per-contract circuits could fit.** A field-native circuit written for one contract, registered under limited permissions, could plausibly stay under 512. Codex's scenario puts a ten-times-smaller circuit at 1.75 ms for commitment and merge roots together. Signatures would still block an end-to-end win. They are about 38 percent of replay, and no circuit shrinks them unless signature checking is also shared or aggregated.

### Decision

Shera does not build block proofs while merging needs a powerful machine. Direct vote broadcast comes next, because consensus messages limit 16 validators on 4G today. The accumulation prototype is a research track with a stop rule. Random audits follow once slashing exists.

December 18, 2026: Shera does not build a provable contract VM, for the reasons in section 5. The lean template trace stays, because it makes private proofs two to five times faster to produce on its own. Codex's open-ended search for cheaper edge checking continues on [`research/edge-proof-paths`](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/tree/research/edge-proof-paths).

### Sources

- Bünz, Chiesa, Fenzi and Wang, [WARP](https://eprint.iacr.org/2025/753), ePrint 2025/753.
- Bünz, Mishra, Nguyen and Wang, [Arc: Accumulation for Reed–Solomon codes](https://eprint.iacr.org/2024/1731), ePrint 2024/1731.
- Nguyen and Setty, [Neo](https://eprint.iacr.org/2025/294), ePrint 2025/294, and [Neo and SuperNeo](https://eprint.iacr.org/2026/242), ePrint 2026/242.
- [Formalization and analysis of ELVES](https://eprint.iacr.org/2024/961), ePrint 2024/961, and the [Polkadot disputes design](https://paritytech.github.io/polkadot/book/protocol-disputes.html).
- [FibRace](https://arxiv.org/pdf/2510.14693), a benchmark of client-side proving on about 6,000 phones.
