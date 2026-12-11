# Shera on an ARM64 phone

On December 11, 2026 a single full validator settled **25,000 individually signed token swaps in 122.30 seconds** on a 3.6 GiB Android phone. The wallet ran on the same device. A fresh database configured to keep four recent block bodies and receipts used 17.94 MiB after the run. The validator's peak resident memory was 37.49 MiB.

These are local devnet measurements. The network had one fixed validator and loopback HTTP. There was no inter-validator propagation or geographic latency. Four funded test wallets shared a single pool. A public network with many independent users, conflicts and reordering needs separate measurements.

## Five 50-block runs

| Workload | Tx per block | End-to-end TPS | Submission to finality TPS | Median / p95 finality (ms) | Peak validator MiB | SQLite MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| STARK template, four simulated pools | 4 | 0.84 | 2.86 | 1,096 / 2,254 | 45.45 | 103.13 |
| Direct public template, four simulated pools | 4 | 13.27 | 26.67 | 144 / 204 | 8.36 | 4.55 |
| Direct public template, one simulated pool | 267 | 210.18 | 446.58 | 602 / 861 | 29.02 | 63.21 |
| Wallet settlement, archive | 500 | 201.95 | 428.08 | 1,029 / 2,220 | 48.14 | 117.83 |
| Wallet settlement, four recent bodies | 500 | 204.42 | 444.90 | 979 / 2,158 | 37.49 | 17.94 |

[Per-block measurements](benchmarks/phone-50.csv) include build commits, gas-limited workload sizes, batch and block bytes, CPU time, signing and admission timings. The binaries came from GitHub Actions ARM64 release builds. The benchmark ran at low scheduling priority inside the phone's Linux environment.

- **End-to-end TPS** divides finalized transactions by wall time across the 50 batches. It includes local quoting, CLI startup, wallet simulation, proof generation where applicable, ML-DSA signing, file operations, HTTP admission, waiting for the next header, and receipt checks. Pool setup and final balance checks are outside this interval.
- **Submission to finality TPS** divides the same count by the sum of the 50 intervals from starting each POST to first observing the corresponding finalized head. Certificate and receipt checks follow each observation. It excludes client preparation. The per-block p95 uses nearest rank. The 250 ms setting is the minimum slot interval.
- **Memory** is the validator process's peak RSS from Linux `VmHWM`. Wallet, Python and OS memory are separate. SQLite size is page count times page size, including reusable pages and excluding the WAL and shared-memory files. The two settlement runs used different fresh databases. Small differences in throughput can reflect scheduling and device conditions.

## What changed

The registry saves compilation and verifier setup. Each proof still binds a particular input, prior state and signed transaction. In the baseline, 200 simulated swaps took 238.84 seconds, including 163.14 seconds of preparation and signing. Each submitted envelope averaged 491,405 bytes, including JSON and the hex-encoded proof. Increasing the block cap to 16 MiB let one probe include 31 prepared calls, but it still took 8.26 seconds from submission. Excluded envelopes expire on the next commit.

With protocol 3 public execution, the four-call workload took 15.07 seconds and averaged 4,482 submitted bytes per transaction. The wallet simulated consecutive results in one process. Validators executed the registered public program and checked its signed outputs. The client changed from one process per proof to a batch and the benchmark switched from HTTP receipt polling to a read-only SQLite snapshot. The speedup includes those changes. The original STARK path remains available. Private inputs still require it.

The simulated template tracks four virtual cells. It costs 112,110 gas per call, so 267 calls use 29,933,370 gas. The separate pool workload trades two ledger tokens. Each swap uses 60,000 gas, so 500 swaps fill the 30 million gas limit. Its median certified block was 2,030,090 bytes. The benchmark checked every fill against integer reference arithmetic, checked all trader and provider balances and reconciled both token supplies with the pool.

In the retained run, local preparation and signing took 61.86 seconds, admission took 13.85 seconds and waiting after admission took 42.34 seconds. The remaining time included polling and verification by the harness. This points to client preparation, signature handling and block processing as the next areas to profile. The timings combine several operations within each stage and do not isolate signature cost.

## Independent verification

A fresh full node running `fb67946` replayed the archive from genesis through height 66, including 16 setup blocks, in 20.626 seconds. It reproduced the exact certified head. With four recent bodies and 2,000 receipts, the replica database used 11.83 MiB. The live validator also writes pending batches, votes, proposals and locks, so it can allocate more SQLite pages.

After restarting the replica, `shera-light` followed all 66 certificates from a fresh genesis checkpoint in 1.002 seconds. It verified eight token balances against Merkle proofs. Catch-up time excludes signing, admission and consensus. Retention leaves headers, votes and historical Merkle nodes on disk. A long-running deployment still needs a storage plan and an archival peer.

## Reproduce

Use sibling release binaries `shera` and `shera-light` in `target/release`, or change the binary path to the extracted ARM64 artifact. Run one workload at a time from the repository root. Each destination must be new. The generated directories include disposable signing keys and should stay private.

```bash
python3 scripts/dex_long_bench.py target/release/shera --public --blocks 50 --transactions-per-block 4 --pools 4 --state-dir target/public-four
python3 scripts/dex_long_bench.py target/release/shera --public --blocks 50 --transactions-per-block 267 --state-dir target/public-full
python3 scripts/dex_long_bench.py target/release/shera --settled --blocks 50 --transactions-per-block 500 --state-dir target/archive
python3 scripts/dex_replay.py target/release/shera target/archive target/replica --retain-blocks 4
python3 scripts/dex_long_bench.py target/release/shera --settled --blocks 50 --transactions-per-block 500 --retain-blocks 4 --state-dir target/recent
```

To exercise the proof path, omit `--public` and `--settled` and set `--transactions-per-block 4`. The recorded baseline used the experimental protocol 2 build `c8c9ce2`. The current proposer also reuses the verified transition for unchanged proposals, so a new proof run can have different timings.
