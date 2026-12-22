# Shera Blockchain

Shera is a Rust devnet for contracts on edge hardware such as phones. Contracts run on every validator in a small 128-bit integer VM, hold tokens and pay them out. Private templates let a caller prove a state change with a Goldilocks STARK without revealing its inputs. Each transaction carries its own post-quantum signature, FN-DSA-512 or ML-DSA-44, and stays valid until its expiry height.

## Run Shera

```bash
cargo install --locked --path .
shera init
shera wallet create --name alice
shera faucet --address alice --amount 100
shera send --to alice --amount 12.125
shera wallet balance --wallet alice
shera query status
```

A standalone instance finalizes blocks in its SQLite database. To try multiple validators, see the [CLI guide](CLI_GUIDE.md) or run the process-level smoke test after a release build.

```bash
cargo test --release --locked
cargo build --release --locked
python3 scripts/devnet_smoke.py target/release/shera target/release/shera-light
shera bench --samples 7 --batch-size 512
```

Measure batch admission and finality across four local validator processes with `cargo run --release --locked --example finality_bench -- --transfers 512` after building the node. The workload reports the time from the first slot to all four nodes observing the certified header.

The ARM64 job in [Shera checks](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/workflows/checks.yml) publishes a `shera-linux-arm64` artifact for every run. Extract `shera-linux-arm64.tar.gz` to run the prebuilt `shera` node and `shera-light` verifier on ARM64 Linux with glibc.

To measure a single validator and compare full block replay with light sync, run `python3 scripts/edge_profile.py target/release/shera target/release/shera-light` on Linux with GNU `time` installed.

[RESEARCH.md](RESEARCH.md) asks whether phones could check block proofs instead of re-running blocks, with the measurements behind its answer.

The `fuzz` directory holds cargo-fuzz targets for the canonical decoders, the contract compiler and VM, and the private template compiler. With a nightly toolchain and `cargo install cargo-fuzz`, run one with `cargo fuzz run decode`. CI fuzzes each target for five minutes on every push and keeps each target's corpus between runs.

For a reproducible phone workload, see the [50-block measurements](EDGE_RESULTS.md). They report wallet preparation time, admission, finality, memory and storage. The same page shows four validators on simulated links: with 4G links they finalized 235 transfers per second in a median 1.2 seconds, and with unshaped links 1,970 per second in 0.44 seconds. With a million accounts and a million old receipts in the database, one ARM64 server core replays a full block of 936 swaps in 0.11 seconds from memory and 0.50 seconds from disk.

## How it works

- **Contracts.** Contract assembly compiles to at most 4,096 forward-only instructions over unsigned 128-bit integers with checked arithmetic, a 256-bit multiply-divide, comparisons, hashing, key-value storage and token payouts. Validators compute every result in block order, so many users can trade on one shared pool. A call can deposit tokens into the contract's account. A failed call is undone and charged.
- **Private templates.** A separate assembly compiles into a deterministic instruction schedule over Goldilocks. Each immutable, versioned template records its source, input layout and verification commitment in the registry trie. A call proves its update to up to four adjacent state cells.
- **STARKs.** Plonky3 provides hiding FRI commitments over Goldilocks. Full validators verify template proofs using the authenticated key and public statement. They check transaction signatures, nonces, gas and state changes separately. Token transfers use checked integer arithmetic and carry no proof.
- **Ledger.** SQLite WAL stores canonical postcard bodies and receipts, separate certified headers and the current state. State entries sit in buckets of up to 16, with each account's entries together, and the Merkle hashes above them stay in memory. A block reads and writes only the buckets it touches. Repeated writes to one balance produce a single final leaf for the block. SHERA begins with 100 million coins and 18 decimal places. Checked integer balances support custom assets. Base fees burn SHERA, proposers receive tips and template registrations fund the maintenance account.
- **Finality.** A weighted validator set runs two voting phases. In a staked devnet, any funded wallet can bond a validator key and enter the next epoch election. A precommit certificate requires more than two thirds of voting power. Validators persist votes and locks and can retry with a different proposer in a later round, which starts after about two seconds on a fast network.
- **Edge networking.** Nodes exchange canonical binary bodies. Each node forwards the transactions it receives to every peer once, and a proposal names its transactions by identifier, so each validator receives each transaction about once. An idle chain finalizes a heartbeat block once a minute instead of one every slot. Light clients skip to committee handoffs. A new node can join from a verified snapshot and continue a download that stopped, a node with a history window keeps its database bounded, and a validator behind carrier NAT can take part through a relay hub.
- **Wallets and credentials.** FN-DSA-512 or ML-DSA-44 authenticates wallets, validators and credential issuers. New keys use FN-DSA-512, whose 666-byte signatures make a transfer about 825 bytes. An ML-DSA-44 signature costs 22,000 more gas. A wallet can adopt a threshold key policy and a circuit-based spending rule. A holder can prove an issuer-attested age threshold while keeping the birth date and salt out of the presentation.

## Edge verification

Create a local checkpoint with the full CLI and use the separate header and Merkle verifier on an edge device. Its build excludes SQLite and the proving engine.

```bash
cargo build --release --locked --no-default-features --features light --bin shera-light
```

New networks use protocol 5. It needs a fresh genesis and database. Protocol 4 remains available at commit `b81453a`, protocol 3 at commit `fb79c18` and protocol 1 at commit `e3e53fc`.

On a fresh node, `shera init --retain-blocks 128` keeps the latest 128 finalized bodies and receipts, plus genesis, the certificates of committee changes and what the last 1,024 blocks changed in the state. `shera node retain 128` does the same on an existing node and deletes what is older. Keep an archive peer available for nodes that need older blocks. The database then grows with the state and the number of committee changes, not with every block.

## Operating a private devnet

Use the [CLI guide](CLI_GUIDE.md) to create a shared genesis and one database per validator. Confirm the genesis ID on each machine. Keep plain HTTP RPC on a trusted network and protect the unencrypted wallet seed files. Run only one signer for a validator key. Preserve that signer's database across restarts so it retains votes and locks. Use a separate observer to exercise recovery from an archive.

Before a deployment, run the four-validator smoke test with both release binaries. It exercises proposer failover, independent replay, light sync, stake enrollment and a committee change. Check the node logs, the certified height on every peer, free space including the SQLite WAL, and the age of any light checkpoint. The [protocol notes](PROTOCOL.md) describe the trust assumptions and storage formats.

This is an experimental devnet for test assets. The signature schemes are [ML-DSA-44](https://csrc.nist.gov/pubs/fips/204/final) and FN-DSA-512, whose NIST standard, FIPS 206, is not yet published. The node pins one FN-DSA implementation, so its keys stay valid on this chain whatever the final standard says. Independent security review of the implementation, circuit soundness and consensus remains open.

## Development scope

The executable targets a devnet with fixed or stake-elected validators. The optional `shera-recursion` command aggregates proofs for Shera templates off-chain. Consensus integration for aggregates, a public proof-of-stake rollout, and sustained multi-host throughput benchmarks are open milestones. The performance figures in the [original whitepaper](WHITEPAPER.md) are design targets. The benchmark command reports measured proof sizes and timings on the machine that runs it.

See the [protocol notes](PROTOCOL.md) for the concrete wire, proof, consensus and fee rules. Shera is distributed under the [MIT license](LICENSE).
