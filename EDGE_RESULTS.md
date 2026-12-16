# Shera on an ARM64 phone

These measurements predate protocol 4. Rows labeled wallet settlement used the protocol 3 native pool, which protocol 4 removes. Contract pools replace it. The public template rows measured a field template that updated four shared cells without moving tokens.

## December 15, 2026 · protocol 4 contract pool

The same ARM64 phone ran the pool as a contract, `examples/amm.shera`, with builds from GitHub Actions. Each run finalized 50 blocks of 500 individually signed swaps from four traders against one pool with a 250 ms minimum slot. The wallet, the harness and one fixed validator shared the device. `scripts/amm_bench.py` checked every payout against an exact integer reference, then the pool balances, every trader and provider balance and both token supplies.

| Build and workload | Swaps per block | End-to-end TPS | Submission to finality TPS | Median / p95 finality (ms) | Peak validator MiB | SQLite MiB | Validator CPU ms per swap |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `9fb0fc8` contract pool, four recent bodies | 500 | 367.69 | 901.00 | 497 / 956 | 28.0 | 9.54 | 1.10 |
| `bba5a3b` contract pool, full archive | 500 | 200.85 | 1,290.92 | 396 / 469 | 50.6 | 70.79 | 0.85 |
| `1aa3473` native pool, four recent bodies | 500 | 400.71 | 1,108.85 | 502 / 626 | 11.69 | 9.67 | 0.94 |
| `e359df7` native pool, full archive | 500 | 259.65 | 605.73 | 738 / 1,368 | 38.89 | 69.17 | |

A contract swap used 32,029 gas and stored 2,582 canonical bytes, against 3,856 bytes for a native swap in the compact schema 5 body. The full-archive run used a wallet that re-read the head and each sender's account for every call and spent 2.07 seconds signing each block. `9fb0fc8` reads each sender once and signed each block in 592 ms. End-to-end throughput with four recent bodies was 367.69 TPS, 8.2 percent below the best native run at 400.71 TPS and above its repeat. The validator's peak memory was higher than in the native runs. The per-block data is in [`phone-contract-amm-four-bodies.json`](benchmarks/phone-contract-amm-four-bodies.json) and [`phone-contract-amm-archive.json`](benchmarks/phone-contract-amm-archive.json). These runs are sensitive to background activity, clocks and scheduling, so treat single runs as observations.

### Gas calibration

On the same phone, `shera bench --samples 3 --batch-size 500` sealed a block of 500 plain transfers in 156 ms, and an observer replayed it in 169 ms, about 0.33 ms per transfer including signature checks. A contract swap took about 0.5 to 0.6 ms of execution and signature time. The schedule charges 21,000 gas for a transfer and 32,029 for a swap, a ratio of 1.53 against a measured 1.5 to 1.8, so protocol 4 keeps its initial weights. At the 15 million gas target a block holds about 470 swaps, roughly half a second of validator CPU on this phone. Slots of 500 ms or more suit phone validators.

The same run proved the private range-and-add template in 531 ms and verified it in 14 ms. Its proof was 206,835 bytes, about 11 percent smaller than under the protocol 3 parameters.

### Private proofs without program columns

Build `d1a7685` moves the program out of the proof into verifier-built periodic columns and leaves all-zero columns out. On the same phone, `shera bench` proved the same template in 202 ms and verified it in 6.1 ms. Its proof was 85,479 bytes, 59 percent smaller than before. The template never hashes or multiplies, so its constraints dropped to degree 4. Templates that use Poseidon2 keep degree 9 and save less.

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

The scripts and template behind these rows, `scripts/dex_long_bench.py`, `scripts/dex_bench.py`, `scripts/dex_batch_bench.py`, `scripts/dex_replay.py` and `examples/dex-pool.shera`, remain at commit `fb79c18`. Protocol 4 replaces them with the contract pool benchmark.
