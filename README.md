# Shera Blockchain

Shera is a Rust devnet for reusable, proof-verified contracts on edge hardware. A developer registers a circuit template once. A prover later executes it with public inputs and a private witness. Validators verify a Goldilocks STARK against the registered key and apply the proved state changes.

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
python3 scripts/devnet_smoke.py target/release/shera
shera bench --samples 7 --batch-size 512
```

Measure batch admission and finality across four local validator processes with `cargo run --release --locked --example finality_bench -- --transfers 512` after building the node. The workload reports the time from the first slot to all four nodes observing the certified header.

The ARM64 job in [Shera checks](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/workflows/checks.yml) publishes a `shera-linux-arm64` artifact on pushes. Extract `shera-linux-arm64.tar.gz` to run the prebuilt `shera` node and `shera-light` verifier on ARM64 Linux with glibc.

To measure a single validator and compare full block replay with light sync, run `python3 scripts/edge_profile.py target/release/shera target/release/shera-light` on Linux with GNU `time` installed.

## How it works

- **Circuit registry.** Shera assembly compiles into a deterministic instruction schedule over Goldilocks. Each immutable, versioned template records its source, input layout and verification commitment in a Merkle trie. Template calls can compose registered code and update up to four adjacent state cells atomically.
- **STARKs.** Plonky3 provides hiding FRI commitments over Goldilocks. Full validators verify template proofs using the authenticated key and public statement. They check transaction signatures, nonces, gas and state changes separately. A block can share one STARK across many public-balance transfers.
- **Ledger.** SQLite WAL stores blocks, receipts and immutable, path-compressed Merkle tries. SHERA begins with 100 million coins and 18 decimal places. Checked integer balances support custom assets. Base fees burn SHERA, proposers receive tips and template registrations fund the maintenance account.
- **Finality.** A weighted validator set runs two voting phases. In a staked devnet, any funded wallet can bond a validator key and enter the next epoch election. A precommit certificate requires more than two thirds of voting power. Validators persist votes and locks and can retry with a different proposer in a later round. Light clients follow signed headers and verify state and registry proofs from peers.
- **Wallets and credentials.** ML-DSA-44 authenticates wallets, validators and credential issuers. A wallet can adopt a threshold key policy and a circuit-based spending rule. A holder can prove an issuer-attested age threshold while keeping the birth date and salt out of the presentation.

## Edge verification

Create a local checkpoint with the full CLI and use the separate header and Merkle verifier on an edge device. Its build excludes SQLite and the proving engine.

```bash
cargo build --release --locked --no-default-features --features light --bin shera-light
```

Protocol 2 uses fresh ML-DSA keys and a new genesis. The previous devnet remains readable using the protocol 1 commit `e3e53fc`. Use a new database and wallet directory for protocol 2.

## Development scope

The executable targets a devnet with fixed or stake-elected validators. The optional `shera-recursion` command aggregates proofs for Shera templates off-chain. Consensus integration for aggregates, a public proof-of-stake rollout, and sustained multi-host throughput benchmarks are open milestones. The performance figures in the [original whitepaper](WHITEPAPER.md) are design targets. The benchmark command reports measured proof sizes and timings on the machine that runs it.

See the [protocol notes](PROTOCOL.md) for the concrete wire, proof, consensus and fee rules. Shera is distributed under the [MIT license](LICENSE).
