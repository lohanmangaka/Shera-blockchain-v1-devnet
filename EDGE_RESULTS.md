# Shera on an ARM64 phone

The sections from December 13, 2026 and earlier predate protocol 4. Rows labeled wallet settlement used the protocol 3 native pool, which protocol 4 removes. Contract pools replace it. The public template rows measured a field template that updated four shared cells without moving tokens.

## December 22, 2026 · a million receipts, grouped accounts and joining

The runs in the next section stored few receipts, which hid a cost. The database kept receipts in the order of their hashes, so on a long chain each new receipt changed a different part of it. These runs repeat the benchmark with a million old receipts in place, as many as 1,070 full blocks leave. The swaps expire at eight different heights. They compare two versions:

- **Main** (`b63bcfc`) is the storage of the next section.
- **Protocol 5** (`6dcc7d2`) stores receipts in block order, with a small index over identifiers that sort by age. It stores each account's nonce, balances and registered key together, and hashes a branch of the trees in one block instead of three.

| Accounts | Version | Replay, cached | Replay, uncached | Disk writes per block | Database |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1,000 | Main | 0.15 s (0.13–0.27) | 1.15 s (0.66–1.24) | 52 MB | 225 MB |
| 1,000 | Protocol 5 | 0.07 s (0.06–0.16) | 0.16 s (0.11–0.22) | 2 MB | 207 MB |
| 100,000 | Main | 0.28 s (0.25–0.77) | 2.51 s (1.33–3.18) | 81 MB | 343 MB |
| 100,000 | Protocol 5 | 0.11 s (0.09–0.18) | 0.64 s (0.35–0.74) | 10 MB | 326 MB |
| 1,000,000 | Main | 0.47 s (0.29–0.76) | 2.09 s (1.89–2.45) | 83 MB | 1,419 MB |
| 1,000,000 | Protocol 5 | 0.11 s (0.10–0.38) | 0.76 s (0.39–1.19) | 10 MB | 1,401 MB |

[Three ARM64 runners](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/51016818230) measured the two smaller sizes and three more measured a million accounts. Each ran every version on one core. Times are medians, with the range over all machines and blocks in brackets. Disk writes are those of the cached runs. The disks of these machines differ in speed, but on each machine protocol 5 replayed the blocks with 100,000 or a million accounts 2.4 to 5.2 times as fast as main.

At a million accounts, the disk reads of an uncached block fell from 58 MB to 12 MB. A node computes the hashes of both trees when it starts. That now takes 2.3 s (2.1–2.5) uncached and 0.74 s cached, against 2.5 s (2.5–3.0) and 1.6 s. Buckets of 32 entries instead of 16 used 17 MB for the hashes instead of 32 MB, but on the same machine they replayed a block about 6% slower, averaged over this run and two earlier ones.

Any receipt takes one search of the index to find. With an empty page cache, the receipts of the latest block took 5 µs each instead of 379 µs. Old ones took 370 µs instead of 373 µs, and unknown ones 208 µs instead of 308 µs.

The same run joined a chain with a million accounts by snapshot, from a peer on the same machine. The state takes 1.2 GB on disk. The join took 85 s with protocol 5, which stores its progress after every step, and 71 s with main. In [three](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/51002411451) [earlier](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/51009244240) [runs](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/51013938407) it took 66 to 74 s and 66 to 99 s, so the two versions take about as long. A download that was killed halfway took another 45 s to finish. One that lost its connection for 10 s retried four times and took 97 s in total. The joining process used at most 33 MB of memory. At 14 to 18 MB per second, it was faster than most phone connections.

The data for every block is in [`benchmarks/edge-storage.csv`](benchmarks/edge-storage.csv), and the benchmark is in [`bench`](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/tree/023c0ad/bench) on the `bench/edge-storage` branch.

## December 22, 2026 · state storage with up to a million accounts

Every earlier result on this page used a handful of wallets. These runs first fill the state with idle accounts, each with a native balance, a nonce record and a registered key. They then time full blocks of 936 swaps signed by 936 different wallets. **Before** gave every trie node a row of its own, as in commit `f5e6707`. **After** keeps entries in buckets and the hashes in memory, as in commit `4f9e909`. [PROTOCOL.md](PROTOCOL.md#local-storage) describes the layout.

ARM64 runners in GitHub Actions each measured every size on one core: three machines [before](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50968288940) and six after, in [two](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50984971653) [runs](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50986940644). Times are medians, with the range over all machines and blocks in brackets. These are server cores and a cloud disk, not a phone.

| Accounts | Storage | Replay, cached | Replay, uncached | Disk writes per block | Database |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1,000 | Before | 0.25 s (0.18–0.37) | 0.85 s (0.56–1.19) | 23 MB | 7 MB |
| 1,000 | After | 0.07 s (0.04–0.07) | 0.25 s (0.16–0.53) | 3 MB | 5 MB |
| 100,000 | Before | 1.76 s (1.48–2.81) | 9.76 s (8.26–11.73) | 262 MB | 182 MB |
| 100,000 | After | 0.20 s (0.18–0.71) | 1.02 s (0.83–1.71) | 33 MB | 124 MB |
| 1,000,000 | Before | 5.00 s (4.50–5.45) | 31.9 s (30.3–36.8) | 607 MB | 1,769 MB |
| 1,000,000 | After | 0.28 s (0.20–0.44) | 1.55 s (1.25–2.99) | 37 MB | 1,199 MB |

**Cached** runs hold the whole database in the system's page cache. **Uncached** runs empty that cache before each block. Disk writes are those of the cached runs, including SQLite's log.

A block reads 4,689 state entries and changes 3,749 at every size. At a million accounts, the disk reads of an uncached block fell from 1,073 MB to 44 MB. The 936 signatures take 24 ms, so storage is still most of the time. The values a block replaced take 148 KB.

A node now reads every entry when it starts. With a million accounts this took 2.5 s (1.7–3.0) uncached and 1.6 s cached, and added 20 to 30 MB to the process. The whole benchmark process peaked at 67 MB, against 80 to 87 MB before.

The new storage keeps every state root. A [four-validator network](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/blob/f74bf30/scripts/mixed_versions.py) ran two validators on each storage format, so every certificate needed both. In two runs all four agreed on every header, 54 and 46 blocks with 1,813 transactions each, while three validators were killed and restarted. Fresh nodes of each format then replayed the chain from a peer of the other one.

The data for every block is in [`benchmarks/state-storage.csv`](benchmarks/state-storage.csv), and the benchmark is [`src/ledger/scale.rs`](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/blob/f74bf30/src/ledger/scale.rs) on the `bench/state-storage` branch.

## December 16, 2026 · four validators on simulated phone links

Every earlier result on this page used one validator. These runs put four validators on one GitHub Actions ARM64 runner, each in its own Linux network namespace, behind a link that `tc netem` shapes ([`scripts/net_bench.py`](scripts/net_bench.py)):

- **Wired**: no shaping.
- **Wi-Fi**: 10 ms each way, 20 Mbit/s up and 50 Mbit/s down.
- **4G**: 35 ms each way, 8 Mbit/s up and 25 Mbit/s down, with 0.1 percent of packets lost.

A message between two validators crosses both validators' links, so its delay is twice the link delay. The script signs transfers from 32 senders in advance and submits them in 100 ms chunks to the validators in turn for 20 seconds. It retries a refused chunk for up to 20 seconds and then waits up to 60 seconds for the backlog. Blocks have a 500 ms minimum slot. Finality time runs from the start of the submission a validator accepted to the moment a client polling the first validator saw the transfer's block. The runner's four cores run all four validators and the client. From the Missing only column on, each case ran on its own runner, and repeated cases varied by up to about 20 percent.

Each column below is one commit on the `edge-scale` branch:

- **Pull** (`b62a2d6`): the leader downloads every peer's pending pool at each block, then sends the full block to every validator. Wallets sign with ML-DSA-44.
- **Gossip** (`967a732`): each node forwards the transactions it receives to every peer once, and proposals name transactions by identifier.
- **Missing only** (`576a9cb`): a validator missing some proposed transactions receives just those.
- **FN-DSA** (`594926c`): wallets and validators sign with FN-DSA-512, so a transfer is 825 bytes instead of 2,579.
- **All cores** (`d04090b`): signature checks use every core, full pools still admit transactions that let queued ones run, gossip offers refused transactions again, and blocks may hold 2,048 transactions.
- **Nonce order** (`8725d1d`): proposers take each sender's transactions in nonce order, and the benchmark signs with a fee cap high enough that a rising base fee does not price out its load.

Each cell gives finalized transfers per second and the median finality time:

| Link | Offered TPS | Pull | Gossip | Missing only | FN-DSA | All cores | Nonce order |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Wired | 500 | 94 · 30.55 s | 492 · 0.37 s | 487 · 0.39 s | 492 · 0.36 s | 493 · 0.36 s | 492 · 0.37 s |
| Wired | 1,000 | 148 · 30.07 s | 985 · 0.54 s | 822 · 0.53 s | 942 · 0.41 s | 947 · 0.40 s | 966 · 0.38 s |
| Wired | 2,000 |  |  |  |  | 982 · 2.39 s | 1,970 · 0.44 s |
| Wi-Fi | 250 | 13 · 36.85 s | 233 · 0.96 s | 231 · 1.07 s | 238 · 0.56 s | 246 · 0.53 s | 248 · 0.50 s |
| Wi-Fi | 500 | 12 · 21.36 s | 72 · 37.74 s | 73 · 35.69 s | 472 · 0.69 s | 491 · 0.73 s | 486 · 0.61 s |
| Wi-Fi | 1,000 |  |  |  |  | 186 · 27.38 s | 942 · 0.91 s |
| 4G | 100 | 4 · 35.23 s | 87 · 2.47 s | 90 · 1.82 s | 97 · 0.88 s | 95 · 0.86 s | 95 · 0.92 s |
| 4G | 250 | 2 · 50.95 s | 28 · 28.32 s | 27 · 31.72 s | 51 · 16.46 s | 95 · 14.59 s | 235 · 1.19 s |
| 4G | 500 |  |  |  |  | 70 · 44.59 s | 266 · 3.49 s |

Each cell below gives the kilobytes (1,000 bytes) that each validator received and sent per finalized transfer, excluding the submissions themselves:

| Link | Offered TPS | Pull | Gossip | Missing only | FN-DSA | All cores | Nonce order |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Wired | 500 | 62.1 / 60.3 | 2.4 / 2.4 | 2.3 / 2.3 | 0.8 / 0.8 | 0.8 / 0.8 | 0.8 / 0.8 |
| Wired | 1,000 | 42.2 / 36.7 | 2.8 / 2.8 | 2.8 / 2.8 | 0.8 / 0.8 | 0.8 / 0.8 | 0.8 / 0.8 |
| Wired | 2,000 |  |  |  |  | 1.2 / 1.0 | 0.9 / 0.9 |
| Wi-Fi | 250 | 64.5 / 59.7 | 2.3 / 2.4 | 2.5 / 2.5 | 0.9 / 0.9 | 0.8 / 0.9 | 0.9 / 0.9 |
| Wi-Fi | 500 | 98.0 / 65.0 | 7.8 / 5.2 | 7.6 / 5.3 | 0.8 / 0.8 | 0.8 / 0.8 | 0.8 / 0.8 |
| Wi-Fi | 1,000 |  |  |  |  | 2.0 / 1.2 | 0.8 / 0.8 |
| 4G | 100 | 50.1 / 50.9 | 2.5 / 2.6 | 2.5 / 2.5 | 1.0 / 1.0 | 0.9 / 1.0 | 1.0 / 1.0 |
| 4G | 250 | 121.8 / 112.8 | 7.4 / 5.7 | 7.7 / 5.6 | 1.5 / 1.4 | 0.9 / 1.0 | 0.8 / 0.8 |
| 4G | 500 |  |  |  |  | 1.8 / 1.5 | 1.1 / 1.1 |

What each change did:

- **Gossip** removed the pending pull, which was about 95 percent of all traffic. Wherever the links had room, data per transfer fell from 40 to 120 KB to about one copy of the transfer and finality fell from about 30 seconds to under a second. Peak validator memory fell from up to 116 MiB to under 90 MiB.
- **FN-DSA** cut a transfer from 2,579 to 825 bytes. Wi-Fi at 500 TPS went from 72 to 472 finalized per second, and peak memory fell to 18 to 37 MiB in those runs.
- **All cores** let full pools drain. 4G at 250 TPS finalized every transfer for the first time.
- **Nonce order** fixed small blocks. Gossip often delivers a sender's later transactions first, and a proposer that walked its pool in arrival order left them for the next block. Wired at 2,000 TPS now finalizes 1,970 per second in 0.44 seconds, Wi-Fi at 1,000 TPS finalizes 942, and 4G at 250 TPS finalizes 235 in 1.2 seconds.

4G at 500 TPS sits at the edge of the uplink. Uploads reached the 8 Mbit/s link limit in bursts, and two runs of the same commit finalized 266 and 452 per second, with medians of 3.5 and 2.5 seconds. The repeat run (`1fad6e4`, in [`benchmarks/network/6-nonce-order-repeat`](benchmarks/network/6-nonce-order-repeat)) otherwise reproduced the last column within 4 percent: 1,913 per second wired at 2,000 TPS, 978 on Wi-Fi at 1,000 TPS and 235 on 4G at 250 TPS, all with every transfer finalized. Peak validator memory in the last column was 18 to 60 MiB, the most at 2,000 TPS.

At 2,000 TPS a block carried about 1,081 transfers, about 22.7 million gas, at 1.8 blocks per second. That was above the 15 million gas target of these runs, so a real network's base fee would rise until demand fell to about 1,300 transfers per second. The phone measurements below raise the target to 30 million gas, about 2,570 transfers per second at that block rate.

These runs share one machine. They show what the protocol does under each link's delay, bandwidth and loss, not how fast a phone's processor checks a block. On the runner's ARM64 cores a 256-transfer FN-DSA block replayed in 8.1 ms against 11.1 ms for ML-DSA-44, and its canonical size was 214 KB against 666 KB. The result files are in [`benchmarks/network`](benchmarks/network).

### Sixteen validators and one busy entry point

With four validators a node sends each batch to all three others, so relay trees leave the tables above unchanged. Commit `50a02e2` added runs with 16 validators in which every client submits to the first validator, as when most users share one node. Each case ran with fan-out 15, so that validator sends every batch directly to all 15 others, and with relay trees of fan-out 4:

| Link | Offered TPS | Fan-out | Finalized TPS | Median / p95 finality | Entry validator sent per transfer | Entry validator sent in total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Wi-Fi | 500 | 15 | 168 | 2.38 / 3.93 s | 13.6 KB | 136 MB |
| Wi-Fi | 500 | 4 | 441 | 2.03 / 3.80 s | 4.0 KB | 40 MB |
| 4G | 200 | 15 | 52 | 4.18 / 9.63 s | 13.6 KB | 55 MB |
| 4G | 200 | 4 | 85 | 3.30 / 4.58 s | 4.5 KB | 18 MB |

Relay trees cut the busiest validator's upload by about three times and raised throughput 2.6 times on Wi-Fi and 1.6 times on 4G. Every transfer finalized in all four runs, and peak validator memory stayed under 63 MiB. On 4G the next limit is consensus. With 16 validators a block took a median 1.5 seconds, against about 0.6 seconds with four, because the leader sends every validator the proposal and two certificates of more than ten signatures each. Validators sending their votes to each other directly, instead of through the leader, would spread that load. The result files are in [`benchmarks/network/7-relay-trees`](benchmarks/network/7-relay-trees).

### Votes sent directly between validators

Commit `8630f13` replaced the leader's certificates with votes that each validator sends straight to every other one. A validator precommits once it holds prevotes from more than two thirds of voting power and finalizes once it holds precommits from more than two thirds. Each vote is about 800 bytes and its signature is checked on arrival. Commit `5f097a2` let one thread at a time act on held votes, after every validator in the first run logged a harmless race between two workers finalizing the same block. The 16-validator runs repeated on that commit:

| Link | Fan-out | Finalized TPS | Median / p95 finality | Median time between blocks | CPU per validator |
| --- | ---: | ---: | ---: | ---: | ---: |
| Wi-Fi, 500 offered | 4 | 441 → 399 | 2.03 / 3.80 → 1.56 / 3.40 s | 0.75 → 0.68 s | 1.85 → 2.70 s |
| Wi-Fi, 500 offered | 15 | 168 → 167 | 2.38 / 3.93 → 3.11 / 4.25 s | 1.18 → 1.30 s | 1.67 → 3.65 s |
| 4G, 200 offered | 4 | 85 → 90 | 3.30 / 4.58 → 2.16 / 3.17 s | 1.48 → 0.88 s | 1.54 → 2.59 s |
| 4G, 200 offered | 15 | 52 → 52 | 4.17 / 9.62 → 4.14 / 8.26 s | 1.74 → 1.52 s | 1.92 → 3.13 s |

On 4G with relay trees a block now takes a median 0.88 seconds against 1.48 seconds, and the first run on `8630f13` measured 0.94 seconds. Throughput did not change, because the validator every client uses is limited by uploading their transactions, not by voting. The Wi-Fi run with fan-out 15 was slower in both runs on the new code. Each validator now receives about 60 votes per block instead of three requests from the leader and checks every signature, so CPU per validator roughly doubled, and sixteen validators share the runner's four cores. We estimate, without measuring, that a phone validator would spend about 17 ms per block on these checks with 32 validators. With four validators finality changed little.

A new run puts 32 validators on simulated Wi-Fi with every client on the first. It finalized all 6,000 transfers at 167 of 300 offered TPS, with median and p95 finality of 3.84 and 7.09 seconds and 1.5 seconds between blocks. Five of its 15 blocks needed a later round. Thirty-two validators used about 4 CPU seconds each on four cores, so the runner itself limits this run. The first attempt failed before any transfer: the harness gave up after five seconds while the first validator admitted the funding batch, and the repeat passed. The result files are in [`benchmarks/network/8-direct-votes`](benchmarks/network/8-direct-votes).

### The same phone after these changes

The Kirin 710 phone from the earlier sections ran `shera bench --samples 3 --batch-size 500` from build `1fad6e4` at the lowest priority, once per scheme. The benchmark process saw three of its eight cores. Each figure is the median of three 500-transfer blocks:

| Scheme | Bytes per transfer | Seal | Replay | Prevote check | Commit after prevote |
| --- | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 | 2,592 | 101 ms | 118 ms | 95 ms | 47 ms |
| FN-DSA-512 | 831 | 94 ms | 83 ms | 52 ms | 28 ms |

Before this branch the phone replayed the same 500 ML-DSA-44 transfers in 169 ms. Checking signatures on several cores brought that to 118 ms, and FN-DSA-512 to 83 ms, about 0.17 ms per transfer instead of 0.33. The output is in [`phone-bench-ml-dsa-44.json`](benchmarks/phone-bench-ml-dsa-44.json) and [`phone-bench-fn-dsa-512.json`](benchmarks/phone-bench-fn-dsa-512.json).

Swaps also run contract code, so the phone then ran `scripts/amm_bench.py` for 30 blocks of 468 swaps per scheme, with one validator, the wallet and the harness on the device, a 500 ms minimum slot and four retained bodies. The FN-DSA-512 run came first and the ML-DSA-44 run directly after it. Every fill, balance and token supply matched the integer reference:

| Scheme | Bytes per swap | Validator CPU per block, median / p90 | Per swap | Median finality | Peak validator memory |
| --- | ---: | ---: | ---: | ---: | ---: |
| FN-DSA-512 | 828 | 250 / 329 ms | 0.53 ms | 307 ms | 21 MiB |
| ML-DSA-44 | 2,582 | 420 / 460 ms | 0.90 ms | 744 ms | 47 MiB |

Before this branch a swap cost the validator about 1.10 ms, so the 15 million gas target, 470 swaps, took about half a second. An ML-DSA-44 swap now costs 0.37 ms more than an FN-DSA-512 swap, and at the FN-DSA-512 rate of 0.53 ms per 32,029 gas that is about 22,000 gas. Each ML-DSA-44 signature now pays 22,000 extra gas, and the target is 30 million gas with a 60 million limit. A full-target block takes about half a second either way: 936 FN-DSA-512 swaps at 0.53 ms or 555 ML-DSA-44 swaps at 0.90 ms. The per-block data is in [`phone-swaps-fn-dsa-512.json`](benchmarks/phone-swaps-fn-dsa-512.json) and [`phone-swaps-ml-dsa-44.json`](benchmarks/phone-swaps-ml-dsa-44.json).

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

### A leaner private template trace

Codex found the template trace to be the main cost of proving on an edge device. Branch `lean-trace` changes three things:
- A range check takes eight bits per row as four two-bit limbs, instead of one bit per row.
- The trace has a column only for each register, private input and helper the template uses.
- Templates that multiply or jump commit their operand values, which keeps every constraint at degree four or less. Poseidon2 rounds are now degree eight instead of nine.

Fewer quotient chunks shrink every proof. [`examples/template_bench.rs`](examples/template_bench.rs) proved each template five times on CI's ARM64 runner, before (run [50378807942](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50378807942), `44ecef3`) and after (run [50386276490](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/runs/50386276490), `2768fa6`):

| Template | Steps | Columns | Proof bytes | Prove ms (median) | Verify ms (median) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `field_add` | 4 → 4 | 26 → 4 | 84,359 → 73,399 | 21.1 → 12.5 | 0.85 → 0.58 |
| `private_range` | 20 → 4 | 26 → 9 | 84,967 → 77,663 | 18.8 → 13.1 | 0.86 → 0.59 |
| `identity_age` | 91 → 49 | 26 → 19 | 164,479 → 108,087 | 51.3 → 22.9 | 1.75 → 0.96 |
| `swap_quote` | 85 → 25 | 26 → 17 | 111,567 → 80,415 | 31.0 → 16.6 | 1.13 → 0.63 |
| `eight_ranges` | 274 → 34 | 26 → 9 | 102,369 → 78,175 | 75.0 → 14.8 | 1.08 → 0.59 |
| `branch` | 15 → 6 | 26 → 16 | 112,367 → 82,423 | 30.2 → 14.6 | 1.10 → 0.60 |

`eight_ranges` fell from 512 rows to 128, the minimum that zero knowledge needs at 39 queries. `swap_quote` is Codex's sizing fixture for a swap's arithmetic: it is now 25 steps over 17 columns, 425 cells against the 512-cell target in `RESEARCH.md`. The fixture leaves out the hashing, storage access and comparisons a real swap needs. The x86 runner showed the same proof sizes and proved about twice as fast. Keys change with the circuit, so the branch needs a new genesis.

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
