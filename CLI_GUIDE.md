# Shera CLI

Install with `cargo install --locked --path .` or use `target/release/shera` after `cargo build --release --locked`. The CLI uses `config.toml` in the current directory by default. Use `--config`, `--db-path` and `--wallet-dir` to choose other locations. They also accept `SHERA_CONFIG`, `SHERA_DB_PATH` and `SHERA_WALLET_DIR`.

## Standalone ledger

The standalone defaults are built into the CLI. With no local configuration it uses `shera-dev`, `data/shera.db` and loopback port 30303. A local `config.toml` overrides these defaults. Generated multi-validator configurations are specific to their devnet.

```bash
shera init --chain-id my-devnet --export-genesis genesis.json
shera wallet create --name alice
shera faucet --address alice --amount 1000
shera wallet balance --wallet alice
shera send --from alice --to default --amount 12.5
shera query status
```

A recipient can be a local wallet name or a 32-byte hex address. The wallet directory defaults to the database filename plus `.keys`. `shera wallet public-key` prints the ML-DSA-44 verification key. `shera wallet key-id` prints its 32-byte fingerprint for policies and issuer trust, and `shera wallet address` prints the account address. Use `shera wallet export --name alice --out alice.key` and `shera wallet import --name alice --file alice.key` when moving keys. On Unix the CLI creates secret files with mode `0600`.

For a smaller local history, pass `--retain-blocks 128` to `shera init` or `shera devnet` at genesis. The node still verifies every block. It retains the latest 128 bodies and receipts along with genesis, header certificates and historical Merkle nodes. Old bodies and receipts expire automatically. Keep at least one archival peer for full synchronization from earlier heights. Omitting the flag creates an archive.

New databases use schema 5. Existing schema 4 nodes continue to read and write JSON records. To obtain compact storage for an existing chain, initialize a separate observer with the same genesis and sync it from an archive. Verify the certified head and balances before retiring an old observer. Keep the original voting database with its validator key to preserve outstanding votes and locks. Older binaries cannot open a schema 5 database.

For batch settlement, send a JSON array of up to 1,024 transaction IDs to `POST /v1/receipts`. The response is an array in request order from one SQLite snapshot. A missing or expired receipt gives `null` at its position. A receipt query is a convenience for a trusted node. Use certified state proofs to check balances independently.

```bash
shera token create --name "Alice Token" --symbol ALC --decimals 6 --supply 1000 --from alice
shera send --from alice --to default --amount 2.125 --token ALC
shera token info ALC
shera wallet balance --token ALC
shera query block 1
```

Amount flags are whole units with an optional fractional part. JSON protocol amounts are strings in the asset's smallest unit. Transaction flags include `--gas-limit` in gas units, `--gas-price` for the fee cap in gwei, and `--priority-fee` for the proposer tip in gwei. The CLI estimates gas from the action and current wallet policy. The faucet has a fixed starting balance and a per-request limit in genesis.

## Register and call a template

```bash
shera deploy --code examples/counter.shera --name counter | tee deployment.json
template=$(jq -r .output deployment.json)
shera call "$template" --public 5 --slot 0
shera call "$template" --public 7 --slot 0
shera template state "$template"
shera template info "$template"
```

The final cell value is 12. Cells are scoped to the caller's account by default. A template registered with `--scope shared` can update shared cells and use the authenticated `caller0` through `caller7` inputs in its access rules. Pick a new `--version` and register new source to deploy a new template version.

Use `--witness-file` with a JSON array of Goldilocks field values for private input. The file is read locally. It stays outside the transaction envelope. Distinct block parents and wallet nonces bind proofs to the context in which they were authorized.

### Ordered public calls

On a protocol 3 node, a public-only program can run directly on each validator. The following command signs two additional increments against the same slot. The wallet computes both results in order against its local database and signs a separate transaction for each.

```bash
printf '%s\n' '[{"public":[5]},{"public":[7]}]' > increments.json
shera public-batch "$template" increments.json --from default --out signed-calls.json
```

On a live network, replace `--out signed-calls.json` with `--peer 127.0.0.1:30303` to submit immediately. Use the network's config and current local ledger. Each item accepts a `slot` and a zero-based `signer` index into the repeated `--from` arguments. Both default to zero. Batch signing uses one key per transaction and zero tip. Regular `shera call` retains the proof path and supports private witnesses.

### Trade devnet tokens

These standalone commands create a single-provider pool, trade against it and return the remaining liquidity to the provider. Use a fresh protocol 3 devnet with an initialized default wallet. The commands use whole units. JSON quotes and receipts use the smallest unit of each token.

```bash
shera faucet --amount 100
shera token create --name Alpha --symbol DEXA --decimals 0 --supply 100000
shera token create --name Beta --symbol DEXB --decimals 0 --supply 100000
pool=$(shera pool open DEXA 30000 DEXB 40000 | jq -r .output)
shera pool quote "$pool" DEXA 100
shera pool swap "$pool" DEXA 100 --min-out 132
shera pool info "$pool"
shera pool close "$pool"
```

With the initial reserves above, 100 DEXA buys 132 DEXB. A swap below the signed minimum fails. The provider can close the pool at any time. To submit orders to a live node, use the open pool ID and a funded trader wallet with the input token.

```bash
printf '%s\n' '[{"signer":0,"input":{"symbol":"DEXA","amount":"100"},"min_out":"132"}]' > orders.json
shera pool batch "$pool" orders.json --from trader --peer 127.0.0.1:30303
```

Batch files use decimal strings in the smallest token units. The wallet simulates each order before signing. The actual output depends on earlier trades in the block. Check each transaction's receipt for `swap_output`. The [phone benchmark](EDGE_RESULTS.md) exercises both transaction types from a fresh network.

### Standalone proof

```bash
challenge="0x$(openssl rand -hex 32)"
printf '[7]\n' > witness.json
shera proof prove --code examples/private-range.shera --witness-file witness.json \
  --context "$challenge" --out result.proof
shera proof verify --code examples/private-range.shera --context "$challenge" result.proof
```

Verification prints the exact public inputs, prior cells and output cells that the proof authenticates. A caller that has its own expected values compares them to these fields.

### Recursive aggregation

Build the optional `shera-recursion` binary with `cargo build --release --locked --features recursion --bin shera-recursion`. Use the same Shera assembly as for registered contracts. Supply `--registry <database>` when the source uses `TEMPLATE_CALL`.

Each invocation JSON file contains `context` and `caller` as 32-byte hex IDs, integer `slot` and `height`, a `public` input array, and a four-element `old` array with unused cells set to zero. Run `shera-recursion prove --source <template> --call <invocation.json> --witness <private-inputs.json> --out <leaf.json>`. The output contains the public invocation, four new cells and a salted STARK.

Create two child specifications for the ordered templates. Each leaf specification is an object such as `{"kind":"leaf","source":"template.shera","leaf":"sample.json"}`. Paths are relative to each specification.

```bash
shera-recursion prepare --left left.json --right right.json --out pair.verifier
shera-recursion aggregate --left left.json --right right.json --verifier-id "$VERIFIER_ID" --out pair.proof
shera-recursion verify --verifier pair.verifier --verifier-id "$VERIFIER_ID" --proof pair.proof --claims expected.json
```

Prepare the verifier with locally trusted template sources. Its fingerprint is the value printed by `prepare`. Provide the fingerprint to verifiers independently of the proof and authority files. The prover can replace the sample leaves with other valid calls under the same template pair. The verifier supplies `expected.json` with the ordered public claims, each with the `invocation` and `new` fields from the expected call.

Merge two aggregates with the same commands by using child specifications with `"kind":"aggregate"` and the fields `verifier`, `verifier_id`, `proof` and `claims`. Use trusted fingerprints for both children. The resulting claim order is all left claims followed by all right claims. A proof can cover up to 16 calls. This workflow runs off-chain.

### Wallet policies

Switch a wallet to a threshold of public keys with `wallet policy --key <key-id> --key <key-id> --threshold 2`. For a wallet that uses different signing keys from its initial address, send with `--account <original-address> --from <signer-one> --co-signer <signer-two>`.

A policy may also require a registered `--template` whose single output equals one. The policy circuit starts with a zero state cell. Public inputs are the action code, four low-to-high 32-bit amount limbs, then eight intent-hash limbs. The policy sees the wallet address and target height as authenticated environment inputs. When the circuit uses private inputs, pass `--policy-witness-file`. `wallet policy --reset` restores the default key rule after the current policy approves the change.

## Multi-validator devnet

Generate four directories with separate validator keys, databases and configs.

```bash
shera devnet ./localnet
shera --config localnet/node-0/config.toml node serve
shera --config localnet/node-1/config.toml node serve
shera --config localnet/node-2/config.toml node serve
shera --config localnet/node-3/config.toml node serve
```

Run each server in its own terminal. The top-level `localnet/config.toml` points the client at the first database and keeps its wallets separate from the validator keys. Use `--peer` to send an envelope to a running peer. A transaction hash is returned when the peer accepts it into its pending pool. The receipt appears after finality.

```bash
shera --config localnet/config.toml wallet create --name alice
shera --config localnet/config.toml faucet --address alice --amount 100 --peer 127.0.0.1:30304
shera --config localnet/config.toml wallet balance --wallet alice
```

Use `--out signed.json` to prepare an envelope for later submission with `shera submit signed.json --peer 127.0.0.1:30304`. Transactions expire when their parent is finalized into a different tip. Build a fresh envelope against the new tip if the transaction misses its block.

Clients that already have signed envelopes can post a JSON array to `/v1/submit-batch`. The node checks the entire batch against one finalized parent and admits it in a single SQLite transaction. The reply contains the transaction IDs in submission order. An invalid envelope rolls back admission. Individual transactions can still miss the block during execution or when the gas or byte budget runs out. Once the tip advances, excluded envelopes expire and require fresh signatures.

### Enroll a validator

Generated networks support staking. Use `--block-ms 600` to choose a shorter block interval, `--epoch-blocks 8` for an eight-block epoch, or `--fixed-committee` for genesis-only membership.

```bash
shera --config localnet/config.toml wallet create --name newcomer
shera --config localnet/config.toml stake bond --validator-wallet newcomer --amount 300 \
  --listen 127.0.0.1:30307 --peer 127.0.0.1:30303
shera -d newcomer.db init --genesis localnet/genesis.json
shera -d newcomer.db --wallet-dir localnet/wallets node serve --validator newcomer \
  --listen 127.0.0.1:30307 --peer 127.0.0.1:30303
```

The node follows the chain in standby until its bonded key joins the certified committee. Compare `stake list` and `stake validators` to see pending candidates and current voters. Other nodes discover the elected validator's signed listen address. Use `stake unbond <key-id>` and then `stake withdraw <key-id>` after the finalized exit and its withdrawal delay. The bond owner signs both actions.

### Observer and light client

```bash
shera -d observer.db init --genesis localnet/genesis.json
shera -d observer.db node sync --peer 127.0.0.1:30304
shera light init --genesis localnet/genesis.json --checkpoint light.json
shera light sync --peer 127.0.0.1:30304 --checkpoint light.json
alice=$(shera --config localnet/config.toml wallet address --name alice)
shera light balance --peer 127.0.0.1:30304 --checkpoint light.json "$alice"
```

The observer verifies full blocks, including STARKs. The light client trusts its local genesis and verifies quorum certificates and Merkle paths from peers. The checkpoint file records its latest verified header. The separate `shera-light` executable accepts the same checkpoint and verifies the same signatures and paths with no ledger database or prover.

For a staked chain older than its withdrawal delay, export a recent checkpoint from a trusted full node with `shera light checkpoint --checkpoint recent.json`. Send its printed `checkpoint_hash` through a trusted channel. Verify the file with `shera-light --checkpoint recent.json --checkpoint-hash "$CHECKPOINT_HASH" status`, then sync the checkpoint from peers.

```bash
cargo build --release --locked --no-default-features --features light --bin shera-light
target/release/shera-light --checkpoint light.json sync --peer 127.0.0.1:30304
target/release/shera-light --checkpoint light.json balance "$alice" --peer 127.0.0.1:30304
```

The initial checkpoint is trusted local input. Pass `--genesis-hash` when you have the genesis header fingerprint from a separate trusted channel.

## Age credentials

The holder keeps `holder.key`. The issuer verifies the disclosed birth date in `enrollment.json` against its records before issuing a credential. A relying party provides its trusted issuer public key, age threshold, date and fresh challenge.

```bash
shera wallet create --name issuer
shera identity enroll --birth 2004-01-31 --secret holder.key --out enrollment.json
shera identity issue --enrollment enrollment.json --issuer issuer --expires 2030-01-01 --out credential.json
issuer=$(shera wallet key-id --name issuer)
challenge="0x$(openssl rand -hex 32)"
shera identity prove-age --secret holder.key --credential credential.json \
  --minimum-age 21 --as-of 2026-01-31 --challenge "$challenge" --out age.proof
shera identity verify-age --presentation age.proof --issuer-key "$issuer" \
  --minimum-age 21 --as-of 2026-01-31 --challenge "$challenge"
```

The enrollment contains the birth date for the issuer. The presentation reveals the issuer attestation, commitment and threshold request. Repeated presentations of the same credential share a commitment.
