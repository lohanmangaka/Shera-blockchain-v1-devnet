# Shera quorum transport experiments

Use [the compact certificates branch](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/tree/research/compact-certificates) for the standalone codec and light-client integration. This branch keeps the comparison against the leader-driven protocol at `a205afc`. Its consensus networking code conflicts with the direct-vote work on `edge-scale`. Keep it separate.

## What changed

In protocol 4 the voter persists its decision before signing. The leader collects approvals for the block digest, round and phase. Originally it then sent every approval to each peer for precommit and again to deliver finality. With n validators, q sufficient signatures and a signature length s, the leader sends roughly 2n(n−1)s signature bytes when everyone answers. A certificate is part of the stored block. The block identifier hashes the header, so different valid signer subsets can certify the same block.

Set `SHERA_QUORUM` consistently across a test network. Unset selects the legacy behavior.

- **legacy** sends the full vector.
- **packed** uses a sufficient weighted subset, signer bitmap and a lossless FN-DSA coefficient stream. Anyone with the committee and signed context can verify this independently. Mixed committees are supported. The leader's signature upload scales as 2q(n−1)s before entropy coding.
- **local** lets each recipient reuse the exact vote it already cast. For equal voting power, partition m respondents into groups of at most m−q+1. Encode q−1 votes from outside each group, once for the whole group. With 16 respondents, three encodings serve groups of 6, 6 and 4. Each recipient contributes its own eleventh vote. The encoder limits itself to three such groups and uses packed delivery for any remaining peers. No additional vote broadcasts. The actual signed subsets can differ by recipient.
- **repair** rotates q publishers with the leader. Each publisher sends its authenticated vote directly to the other non-leader validators. The leader sends a signer mask and one XOR parity of the selected signatures. The 671-byte body plus reference and framing is 707 bytes at the tested heights. With q−1 matching votes, XOR recovers the last signature. With q votes, the residual must vanish. Fewer votes require retry. The side traffic still scales as q(n−2) votes per phase. Parity supplies no authentication.

Local and repair delivery use equal-power FN-DSA committees with announced addresses and at least four members. Other sets use packed delivery. Receipt of a message never causes a validator to make a replacement signature. Side votes use the proposal reference, including height, round and header hash, plus phase and key. Four cache entries and two queued publish jobs bound retained work. A failed or delayed publisher can increase retries. Verified shares can still be used to churn this research cache. Each vote can be checked twice, on arrival and by the ledger.

The ordinary ledger verifies the reconstructed certificate, including strict greater-than-two-thirds power, before a new lock or finalization. A peer can ask for the full packed witness or the proposal. Stale voting requests stop. Old peers fall back to ordinary references and then full requests. The compact modes can omit surplus signatures, so these records cannot establish the full participation list. No protocol upgrade, signature aggregation proof or deployment is implied.

## Measurements

[Second run](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50339137832) at `9b50963`. All 84,000 transfers succeeded across 16 trials. Zero dropped, failed or unfinalized transfers. All 16 validator processes in each trial agreed at the checked height. Each profile used the same ARM64 runner for both trial orders, forward then reverse. The nodes share a machine. These are shaped network tests, not phone throughput or DeFi swap measurements.

| Link | Mode | Mean body B | First request success | Finalized tx/s by trial | p95 finality ms by trial | Mean total sent MB | Mean total CPU s |
|---|---|---:|---:|---:|---:|---:|---:|
| 4G | legacy | 11,113 | 97.0% | 88.9 / 85.7 | 4550 / 9091 | 70.87 | 10.84 |
| 4G | packed | 7,130 | 95.3% | 78.3 / 87.4 | 9073 / 6006 | 67.17 | 11.13 |
| 4G | local | 6,486 | 98.1% | 90.5 / 85.9 | 6752 / 4606 | 67.23 | 11.23 |
| 4G | repair | 707 | 69.9% | 85.9 / 88.2 | 4532 / 4936 | 77.79 | 13.62 |
| Wi-Fi | legacy | 11,242 | 99.9% | 422.3 / 458.6 | 3248 / 3576 | 140.18 | 14.20 |
| Wi-Fi | packed | 7,133 | 98.9% | 356.9 / 417.6 | 5777 / 3262 | 142.64 | 15.11 |
| Wi-Fi | local | 6,487 | 100% | 423.1 / 402.8 | 2730 / 3947 | 137.60 | 15.22 |
| Wi-Fi | repair | 707 | 86.1% | 429.1 / 428.4 | 2822 / 2926 | 144.42 | 17.21 |

Mean body and success use requests of the named kind only, pooled across both trials, from process start including warmup. Local mode can also send individual packed requests. The 4G legacy and packed requests can contain fewer votes if some validators were unavailable. Total sent and CPU sum the 16 nodes during submission and drain, averaged across trials, including side traffic, retries, gossip and polling. Max per-node RSS reached 61.7 MiB in Wi-Fi repair. See [per-trial counters](benchmarks/quorum/9b50963.csv).

[First run](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50333927376) at `a75363d` compared legacy, packed and repair. All 63,000 transfers finalized. Packed 4G trial 1 attempted 20,889,909 bytes in full retries and p95 reached 26,374 ms. See [counters](benchmarks/quorum/a75363d.csv). The second implementation distinguishes stale, missing proposal and missing vote replies. Packed 4G observed 36 stale responses across both later trials and 158,291 full retry bytes. These are different runs with different block and retry counts.

**Decision** Keep the standalone codec. Local reuse is worth further study if the leader sends certificates. Repair reduced the leader's first message substantially but cost more total upload and CPU. None of the modes established a repeatable throughput win. No reason here to add another vote broadcast to a system already distributing votes directly.

## Reproduction

Use Linux with network namespaces, netem and a release build. Repeat for each mode, in reverse order for trial two. Use `wifi` at 500 offered transfers/s or `4g` at 200. Each trial submits through one validator with fan-out four, 32 warmed senders, 500 ms target slots and 15 seconds of load followed by drain. The 4G links use 8/25 Mbit/s up/down, 35 ms per link direction and 0.1% loss. Wi-Fi uses 20/50 Mbit/s, 10 ms and no loss. Each direct message traverses two links.

```sh
cargo test --release --locked --lib quorum
cargo build --release --locked --bin shera
sudo python3 scripts/net_bench.py target/release/shera --validators 16 --profile 4g \
  --entry 1 --fanout 4 --tps 200 --seconds 15 --block-ms 500 \
  --quorum-mode local --out qc-4g-1-local.json
gh run download 50339137832 --pattern 'quorum-network-*' -D target/quorum-results
python3 benchmarks/quorum/summarize.py target/quorum-results
```

[Distributed Quorum Signatures](https://arxiv.org/abs/2607.17700) also investigates moving certification into local validator state. This is a different experiment on an existing two-phase ledger. A small per-recipient message is insufficient evidence of a small transferable proof or a new cryptographic primitive.
