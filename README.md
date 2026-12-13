# Shera Blockchain

Shera is a Rust devnet for reusable contracts on edge hardware. Developers register a circuit template once. Callers can prove a state change with a Goldilocks STARK, including calls with private inputs. Protocol 3 also lets validators execute small public templates directly and settle token swaps in shared pools. Each transaction carries its own ML-DSA authorization.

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

The ARM64 job in [Shera checks](https://github.com/lohanmangaka/Shera-blockchain-v1-devnet/actions/workflows/checks.yml) publishes a `shera-linux-arm64` artifact on pushes. Extract `shera-linux-arm64.tar.gz` to run the prebuilt `shera` node and `shera-light` verifier on ARM64 Linux with glibc.

To measure a single validator and compare full block replay with light sync, run `python3 scripts/edge_profile.py target/release/shera target/release/shera-light` on Linux with GNU `time` installed.

For a reproducible phone workload, see the [50-block DeFi measurements](EDGE_RESULTS.md). The benchmark separates public template computations from swaps that debit and credit token balances. It reports wallet preparation time, admission, finality, memory and storage.

## How it works

- **Circuit registry.** Shera assembly compiles into a deterministic instruction schedule over Goldilocks. Each immutable, versioned template records its source, input layout and verification commitment in a Merkle trie. Template calls can compose registered code and update up to four adjacent state cells atomically.
- **Public execution.** An ordered batch can update the same cells repeatedly. The wallet signs each result and validators check it against the preceding transaction's state. Private inputs and proof-based wallet policies retain their proof requirements.
- **Token pools.** A single liquidity provider can deposit two assets into a constant product pool. Traders sign an input amount and a minimum output. Validators compute each fill in block order and update both wallet balances and the pool atomically.
- **STARKs.** Plonky3 provides hiding FRI commitments over Goldilocks. Full validators verify template proofs using the authenticated key and public statement. They check transaction signatures, nonces, gas and state changes separately. A block can share one STARK across many public-balance transfers.
- **Ledger.** SQLite WAL stores compact binary bodies and receipts, separate certified headers and immutable Merkle tries. Repeated writes to one balance or pool produce a single final leaf for the block. SHERA begins with 100 million coins and 18 decimal places. Checked integer balances support custom assets. Base fees burn SHERA, proposers receive tips and template registrations fund the maintenance account.
- **Finality.** A weighted validator set runs two voting phases. In a staked devnet, any funded wallet can bond a validator key and enter the next epoch election. A precommit certificate requires more than two thirds of voting power. Validators persist votes and locks and can retry with a different proposer in a later round. Light clients follow signed headers and verify state and registry proofs from peers.
- **Wallets and credentials.** ML-DSA-44 authenticates wallets, validators and credential issuers. A wallet can adopt a threshold key policy and a circuit-based spending rule. A holder can prove an issuer-attested age threshold while keeping the birth date and salt out of the presentation.

## Edge verification

Create a local checkpoint with the full CLI and use the separate header and Merkle verifier on an edge device. Its build excludes SQLite and the proving engine.

```bash
cargo build --release --locked --no-default-features --features light --bin shera-light
```

New networks use protocol 3. Use a fresh genesis and database for the new actions. Protocol 2 networks keep their original rules and 8 MiB cap. The experimental 16 MiB protocol 2 benchmark used a separate disposable network. Protocol 1 remains readable with commit `e3e53fc`.

On a fresh node, `shera init --retain-blocks 128` keeps the latest 128 finalized bodies and receipts, plus genesis, all certified headers and historical Merkle nodes. Keep an archive peer available for nodes that need older blocks. This option limits the largest history tables. The whole database can still grow.

## Operating a private devnet

Use the [CLI guide](CLI_GUIDE.md) to create a shared genesis and one database per validator. Confirm the genesis ID on each machine. Keep plain HTTP RPC on a trusted network and protect the unencrypted wallet seed files. Run only one signer for a validator key. Preserve that signer's database across restarts so it retains votes and locks. Use a separate observer to exercise recovery from an archive.

Before a deployment, run the four-validator smoke test with both release binaries. It exercises proposer failover, independent replay, light sync, stake enrollment and a committee change. Check the node logs, the certified height on every peer, free space including the SQLite WAL, and the age of any light checkpoint. The [protocol notes](PROTOCOL.md) describe the trust assumptions and storage formats.

This is an experimental devnet for test assets. The signature scheme is [ML-DSA-44](https://csrc.nist.gov/pubs/fips/204/final). Independent security review of the implementation, circuit soundness and consensus remains open.

## Development scope

The executable targets a devnet with fixed or stake-elected validators. The optional `shera-recursion` command aggregates proofs for Shera templates off-chain. Consensus integration for aggregates, a public proof-of-stake rollout, and sustained multi-host throughput benchmarks are open milestones. The performance figures in the [original whitepaper](WHITEPAPER.md) are design targets. The benchmark command reports measured proof sizes and timings on the machine that runs it.

See the [protocol notes](PROTOCOL.md) for the concrete wire, proof, consensus and fee rules. Shera is distributed under the [MIT license](LICENSE).
