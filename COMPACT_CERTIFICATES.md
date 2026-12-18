# Compact post-quantum certificates for Shera light clients

The experimental `shera-light sync --compact` option fetches the head and a compressed quorum certificate together. It leaves direct validator voting, ledger storage, block IDs and signature algorithms unchanged. It needs a trusted checkpoint, just like ordinary sync.

```sh
shera-light --checkpoint light.json sync --peer 127.0.0.1:30304 --compact
```

## What travels

The new endpoint is `GET /v1/compact-tip/<checkpoint-height>`. The light client checks checkpoint validity, the withdrawal window and the handoff bound before any update. For a newer height in the same epoch, the response can include the header, proposer signature, final round and packed precommit witness. The client independently checks the epoch interval and reconstructs a regular certified header. Its existing verifier authenticates the committee commitment, proposer, block, round and sufficient precommit power before replacing the checkpoint.

At a possible committee boundary the client follows the ordinary handoff sequence. A server can return just the head if the certificate became unavailable during a concurrent update. If the compact request fails, the client can use the legacy API. A decoded but invalid seal fails verification. No cache of peer votes, extra voting key or signing service is required.

For each public witness, the first byte selects raw (0x10) or entropy-coded (0x11) signatures. Four little-endian bytes identify committee positions. ML-DSA-44 bytes come first in committee order, followed by FN-DSA-512 signatures, also in committee order. Reconstructed approvals are sorted by key for the standard verifier. Index 31 is valid. A missing or repeated signer, insufficient weight, wrong context or invalid signature cannot authenticate a new header.

- **Vote selection.** Within each scheme, take the largest weights first. For fixed counts of each kind, those prefixes maximize weight. Enumerating the two prefix lengths finds an exact minimum in raw signature bytes subject to the strict quorum rule. The result can omit valid votes. Keep the original certificate for participation accounting. With n ≤ 32 the search and reconstruction cost at most O(n²) comparisons with O(n) working entries. Weight arithmetic uses u128.
- **Lossless encoding.** The signer and verifier still receive the original bytes. One byte-oriented rANS stream shares the final state across FN-DSA polynomials. The 41-byte prefix of each signature is retained. Only public signature coefficients are recoded, using a fixed distribution and the pinned FN-DSA codec. Raw mode bounds expansion. No voting power is inferred from the encoding.
- **Verification.** Library callers can use `quorum::pack` and `quorum::verify` for a committee, header, round and phase. Neither replaces chain validation. The node endpoint selects from an already finalized ledger record. The receiving client authenticates every retained signature through `CertifiedHeader::verify_skip`. Signature verification still grows with the number of retained votes.

## Phone measurements

[Two runs on a Kirin 710](benchmarks/quorum/phone.json), 31 samples per case per run with deterministic test keys and both phases. An ARM64 release binary from [1875506](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50328564477) ran at low priority. These timings cover witness decoding and cryptographic verification, excluding network, database, proposal validation and signing. The phone runs predate the extra timing of ordinary verification for the identical signer set.

| Equal-power FN-DSA validators | Required votes | All approvals B | Quorum approvals B | Raw signatures B | Packed p50 B | Unpack + verify p50 ms | p95 ms |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 4 | 3 | 2,805 | 2,104 | 1,998 | 1,942 | 0.594 / 0.590 | 1.085 / 0.711 |
| 8 | 6 | 5,609 | 4,207 | 3,996 | 3,872 | 1.168 / 1.188 | 2.110 / 2.156 |
| 16 | 11 | 11,217 | 7,712 | 7,326 | 7,101 | 2.240 / 2.130 | 3.893 / 3.781 |
| 32 | 22 | 22,433 | 15,423 | 14,652 | 14,182 | 4.810 / 4.462 | 11.016 / 7.424 |

At 16 members, the 4,116-byte reduction from a full vector breaks down into 3,505 bytes of surplus votes, 381 bytes of metadata after adding the five-byte prefix, and 230 bytes of signature encoding. If the validator already collected exactly 11 votes, the reduction is 611 bytes (7.9%). With direct voting, actual input size depends on the votes held when each node finalizes. The weighted mixed fixture reduced a complete 18,233-byte vector to 5,805 bytes by selecting nine FN-DSA signatures. A committee requiring ML-DSA signatures will retain their full bytes.

The example's sampled process high-water marks were 4,592 and 4,552 KiB. The child resource counters reported 9,764 and 9,804 KiB, which can include process launch overhead. These are process measurements for a microbenchmark with a pool of synthetic keys. They do not measure the memory of a running validator.

## Integrated checks

The [ARM64 integration run](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50345185652/job/155307797925) includes the direct-vote changes from main at `7221017`. With four validators and the initial leader offline, the real light binary replayed the same certified height through both routes. The ordinary path read 3,420 response-body bytes in three GETs. Compact sync read 2,954 bytes in one GET, a 13.6% reduction plus two fewer requests. This counts canonical bodies and excludes HTTP overhead. It does not establish a particular wall-clock or consensus speedup.

The smoke test rejects a changed final byte without modifying the trusted checkpoint, handles a missing endpoint on a legacy server and follows a real staked committee transition. Tests also exercise every single-bit mutation of one FN-DSA witness, mixed committees, maximum weights, changed contexts, 32-member masks and exhaustive subset comparisons for small committees. These checks do not constitute an independent security audit.

Compression costs CPU. For the exact same 11 retained signers on the ARM64 runner, median ordinary verification took 242 µs, while decoding, binding the committee and verifying took 390 µs (21 samples). The first timing starts with in-memory approvals and excludes ordinary wire parsing. Verifying all 16 took 357 µs. The server's compact endpoint also spends CPU on selecting and encoding on each request. The option is useful when eliminating network round trips is worth this cost.

## Research context

A transferable proof of a quorum is a different target. At Shera's current limit of 32 members, a candidate proof must beat about 14.2 KB for 22 equal-weight FN-DSA votes, counting any public inputs needed beyond the known committee and header. At 16 it must beat 7.1 KB. It must also bind each distinct member, the full signing domain, weights, round and phase, and fit a phone's CPU and memory budget. A single proof still needs someone to collect the votes and perform the proving work.

[Ethereum's EIP-8292](https://eips.ethereum.org/EIPS/eip-8292) reports 127–344 KiB aggregate proofs for a different hash-based scheme. [Aerie](https://a16zfrontier.com/posts/article/fast-post-quantum-signature-aggregation-with-lattice-snarks/) reports about 66 KiB for its large Falcon batches plus public salts. Those numbers describe their published configurations, not lower bounds. [Peregrine](https://opencryptology.org/2026/3192) studies interactive joint signing with Falcon verification, which requires changes to key management and signing. [Shorter Hash-and-Sign Lattice-Based Signatures](https://eprint.iacr.org/2022/785) describes prior work on ANS coding for Falcon.

The Shera experiment combines existing techniques for an edge client. It makes no claim of a new signature primitive, a STARK, or constant-size aggregation. The [separate leader-delivery lab](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/blob/aeab5a9/QUORUM_LAB.md) also measured reuse of local votes and 671-byte repair packets. Those depend on receiver state, and the side traffic did not justify a second broadcast mechanism.

## Reproduction

Build on a suitable host or download the ARM64 example from the checks workflow. The example contains only synthetic keys. Use a separate trusted devnet checkpoint for the sync command above.

```sh
cargo test --locked --release --lib quorum
cargo build --locked --release --example quorum_lab
python3 benchmarks/quorum/phone.py target/release/examples/quorum_lab
cargo build --locked --release --bin shera
cargo build --locked --release --no-default-features --features light --bin shera-light
python3 scripts/devnet_smoke.py target/release/shera target/release/shera-light
```
