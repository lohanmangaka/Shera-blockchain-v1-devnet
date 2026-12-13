# Shera on an ARM64 phone

## December 13, 2026 · compact storage and execution

The ARM64 phone finalized **25,000 individually signed token swaps per run** in 62.39 seconds and 81.80 seconds using build [`1aa3473`](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/49114616612). The wallet, benchmark harness and one fixed validator shared the device. Four traders used a single pool. The script checked every fill, the closing reserves, all five wallets including the provider and both token supplies. Each 500-swap batch filled 30 million gas. The minimum slot was 250 ms. Both builds enforced the same gas cap and signature and proof rules.

| Build and workload | Calls per block | End-to-end TPS | Submission to finality TPS | Median / p95 finality (ms) | Peak validator MiB | SQLite MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `fb67946` wallet settlement, four recent bodies | 500 | 148.07 | 284.03 | 1,468 / 3,432 | 72.70 | 17.96 |
| `1aa3473` wallet settlement, four recent bodies | 500 | 400.71 | 1,108.85 | 502 / 626 | 11.69 | 9.67 |
| `1aa3473` wallet settlement, repeat | 500 | 305.62 | 731.25 | 731 / 912 | 18.87 | 9.67 |
| `e359df7` wallet settlement, full archive | 500 | 259.65 | 605.73 | 738 / 1,368 | 38.89 | 69.17 |
| `fb67946` public template, full archive | 267 | 173.78 | 412.83 | 665 / 813 | 33.88 | 63.22 |
| `1aa3473` public template, full archive | 267 | 192.32 | 415.42 | 602 / 825 | 28.78 | 37.45 |

Each row covers 50 blocks after setup. The archive settlement run used an intermediate build with the new storage format, before the two-core validator verification change. The public template simulates a pool in four shared cells without moving tokens. The [per-block data](benchmarks/phone-50.csv) includes all runs. For schema 5, `block_bytes` measures the local packed body alone. Schema 4 stores JSON including the certificate. Both send the same signed JSON structures over HTTP. The newer CLI writes compact JSON and the harness verifies receipt batches through the snapshot RPC after finality. The older harness reads receipts from SQLite.

The public contract used 18.50 validator CPU seconds in the submission windows, down from 28.01. Its end-to-end throughput rose 10.7% against the same-day baseline but remained below the earlier 210.18 TPS. Submission-to-finality throughput was nearly unchanged. Admission took 20.12 seconds, up from 8.67, offsetting faster execution and finalization after admission.

For the baseline and first optimized four-body runs, wallet preparation and signing took 75.16 and 34.10 seconds respectively. Admission took 22.01 and 11.29 seconds. Waiting after admission took 66.01 and 11.25 seconds. The validator used 52.60 and 23.61 seconds of CPU across the submission windows. In the repeat the three stages took 40.85, 17.98 and 16.21 seconds, with 26.04 validator CPU seconds. Wallet preparation was the largest remaining cost in both optimized runs. The validator reused successful signature checks, committed only the final value for each updated state key and combined its isolated voting and finalization writes. Multi-validator networks still need separate voting rounds.

These low-priority runs are sensitive to background activity, clocks and scheduling. For example, the same baseline build previously peaked at 37.49 MiB and achieved 204.42 end-to-end TPS. Treat single-run speedups and memory peaks as observations. The timings do not establish sustained network capacity, minimum RAM for arbitrary workloads or speed across multiple validators.

### Archive compatibility

The same original schema 4 archive contained 66 blocks including setup, 25,016 receipts and 25,000 swaps. Each full sync below started at genesis on a fresh database with a four-body window. All replicas reached the same certified head and state root `0x6061614b8b275f3aaa5a30cc7895fa858ad055e2bee25140bcdfd59ee1222bbd`. After restart, the light verifier synchronized all headers and checked eight token balances against Merkle proofs.

| Client | Full sync wall time (s) | Full sync CPU (s) in timed pair | Light sync (s) in timed pair | Replica MiB |
| --- | ---: | ---: | ---: | ---: |
| `fb67946` | 26.032, 50.506 | 18.991 | 1.783 | 11.83 |
| `1aa3473` | 35.621, 23.831 | 13.666 | 0.948 | 7.44 |

The second measurement in each row was a back-to-back run with CPU accounting for the syncing client, excluding the serving peer. The wall times varied in both directions. The intermediate builds `c802ce3` and `e359df7` took 30.586 and 23.575 seconds respectively. An independent replay of the new schema 5 archive on `e359df7` also verified all 66 blocks and the eight balances after restart.

## December 11, 2026 · earlier measurements

On December 11, 2026 a single full validator settled **25,000 individually signed token swaps in 122.30 seconds** on a 3.6 GiB Android phone. The wallet ran on the same device. A fresh database configured to keep four recent block bodies and receipts used 17.94 MiB after the run. The validator's peak resident memory was 37.49 MiB.

These are local devnet measurements. The network had one fixed validator and loopback HTTP. There was no inter-validator propagation or geographic latency. Four funded test wallets shared a single pool. A public network with many independent users, conflicts and reordering needs separate measurements.

### Five 50-block runs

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

### What changed

The registry saves compilation and verifier setup. Each proof still binds a particular input, prior state and signed transaction. In the baseline, 200 simulated swaps took 238.84 seconds, including 163.14 seconds of preparation and signing. Each submitted envelope averaged 491,405 bytes, including JSON and the hex-encoded proof. Increasing the block cap to 16 MiB let one probe include 31 prepared calls, but it still took 8.26 seconds from submission. Excluded envelopes expire on the next commit.

With protocol 3 public execution, the four-call workload took 15.07 seconds and averaged 4,482 submitted bytes per transaction. The wallet simulated consecutive results in one process. Validators executed the registered public program and checked its signed outputs. The client changed from one process per proof to a batch and the benchmark switched from HTTP receipt polling to a read-only SQLite snapshot. The speedup includes those changes. The original STARK path remains available. Private inputs still require it.

The simulated template tracks four virtual cells. It costs 112,110 gas per call, so 267 calls use 29,933,370 gas. The separate pool workload trades two ledger tokens. Each swap uses 60,000 gas, so 500 swaps fill the 30 million gas limit. Its median certified block was 2,030,090 bytes. The benchmark checked every fill against integer reference arithmetic, checked all trader and provider balances and reconciled both token supplies with the pool.

In the retained run, local preparation and signing took 61.86 seconds, admission took 13.85 seconds and waiting after admission took 42.34 seconds. The remaining time included polling and verification by the harness. This points to client preparation, signature handling and block processing as the next areas to profile. The timings combine several operations within each stage and do not isolate signature cost.

### Independent verification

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

For serial proof-based liquidity operations, use `scripts/dex_bench.py`. To test byte-limited inclusion of independently proved calls, use `scripts/dex_batch_bench.py` with `--batch-sizes 14,31,32`. Those probes exercise different paths from direct public execution and native token settlement.
