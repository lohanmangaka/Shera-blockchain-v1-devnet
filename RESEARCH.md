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

## 6. Proving public contract execution

**Decision. Keep native replay for validators.** The shared Shera circuit proves a real swap from the ledger root before the call to the root after it. The verifier can discard both the contract code and the state. Proving 58 swaps is about 31 times faster than the bounded Miden implementation on the same runner. Checking that proof still takes 6.405 ms versus 1.189 ms for native execution. No measured batch crossed the verification target.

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
