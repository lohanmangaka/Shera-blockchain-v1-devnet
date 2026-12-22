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

A recipient can be a local wallet name or a 32-byte hex address. The wallet directory defaults to the database filename plus `.keys`. New wallets sign with FN-DSA-512, whose signatures are 666 bytes. `shera wallet create --scheme ml-dsa-44` makes a FIPS 204 ML-DSA-44 wallet instead, with 2,420-byte signatures. Each ML-DSA-44 signature costs 22,000 more gas, which pays for its extra bytes and checking, and the CLI adds it to its gas estimates. Both kinds verify on the same chain, and wallet files from earlier releases load as ML-DSA-44. `shera wallet public-key` prints the verification key. `shera wallet key-id` prints its 32-byte fingerprint for policies and issuer trust, and `shera wallet address` prints the account address. Use `shera wallet export --name alice --out alice.key` and `shera wallet import --name alice --file alice.key` when moving keys. On Unix the CLI creates secret files with mode `0600`.

For a smaller local history, pass `--retain-blocks 128` to `shera init` or `shera devnet` at genesis. The node still verifies every block. It retains the latest 128 bodies and receipts along with genesis, the certificates of committee changes and what the last 1,024 blocks changed in the state. Older ones expire automatically. Keep at least one archival peer for full synchronization from earlier heights. Omitting the flag creates an archive.

`shera node retain 128` sets the same window on an existing database, including one that joined by snapshot, and deletes what is older. Stop the node first, because deleting a long history can lock the database for longer than a running node waits. New blocks reuse the freed space, but the file does not shrink.

This release uses protocol 5 and database schema 8. It does not open a database or join a network of an earlier release, so create a new genesis and a fresh database for every node. Wallets and validator keys stay valid.

To give a validator a fresh database on the same network, stop it and move `shera.db`, `shera.db-wal` and `shera.db-shm` aside. Keep the `shera.db.keys` directory, which holds its key. Then sync a fresh database at the same path. The new database does not know the old votes and locks, so its head must be past the old database's head before the validator serves again. Do this for one validator at a time, so that the others keep finalizing blocks.

For batch settlement, send a JSON array of up to 2,048 transaction IDs to `POST /v1/receipts`. The response is an array in request order from one SQLite snapshot. A missing or expired receipt gives `null` at its position. A receipt query is a convenience for a trusted node. Use certified state proofs to check balances independently.

```bash
shera token create --name "Alice Token" --symbol ALC --decimals 6 --supply 1000 --from alice
shera send --from alice --to default --amount 2.125 --token ALC
shera token info ALC
shera wallet balance --token ALC
shera query block 1
```

Amount flags are whole units with an optional fractional part. JSON protocol amounts are strings in the asset's smallest unit. Transaction flags include `--gas-limit` in gas units, `--gas-price` for the fee cap in gwei, `--priority-fee` for the proposer tip in gwei and `--expires-in` for the number of heights the transaction stays valid, 128 by default. The CLI estimates gas from the action and current wallet policy, and simulates contract calls. The faucet has a fixed starting balance and a per-request limit in genesis.

## Private templates

```bash
shera deploy --code examples/counter.shera --name counter | tee deployment.json
template=$(jq -r .output deployment.json)
shera call "$template" --public 5 --slot 0
shera call "$template" --public 7 --slot 0
shera template state "$template"
shera template info "$template"
```

The final cell value is 12. Each call carries a STARK proof of its state transition. Cells are scoped to the caller's account by default. A template registered with `--kind shared` can update shared cells and use the authenticated `caller0` through `caller7` inputs in its access rules. Pick a new `--version` and register new source to deploy a new template version.

Use `--witness-file` with a JSON array of Goldilocks field values for private input. The file is read locally. It stays outside the transaction envelope. The proof binds the signed intent, and validators check it against the cells at execution. If another transaction changes those cells first, the call fails and its gas is charged.

## Contracts

A contract runs on every validator. It can hold tokens, keep global and per-account storage and pay tokens out. The escrow example credits deposits to the sender and lets the sender withdraw them.

```bash
shera token create --name Gold --symbol GOLD --decimals 0 --supply 1000
escrow=$(shera deploy --code examples/escrow.shera --kind contract | jq -r .output)
shera invoke "$escrow" --arg 0 --deposit GOLD:300
shera template storage "$escrow" 1 --account default
shera invoke "$escrow" --arg 1,1,120 --dry-run
shera invoke "$escrow" --arg 1,1,120
```

Arguments are unsigned 128-bit integers. `--deposit SYMBOL:AMOUNT` moves whole token units into the contract before it runs. `--with-account` names up to three more accounts the contract can address. GOLD is asset number 1 because SHERA is 0. `--dry-run` prints the receipt the call would produce now, including events and payouts, without signing. A call that would fail is refused unless `--gas-limit` is given. A failed call in a block is undone and charged, and its receipt says why it failed.

To sign many calls from several wallets, list them in a JSON file. Each item accepts `signer`, an index into the repeated `--from` arguments, plus `args`, `accounts` and `deposits`:

```bash
printf '%s\n' '[{"signer":0,"args":["0"],"deposits":[{"symbol":"GOLD","amount":"5"}]}]' > calls.json
shera invoke-batch "$escrow" calls.json --from default --out signed-calls.json
```

Replace `--out signed-calls.json` with `--peer 127.0.0.1:30303` to submit immediately. Arguments and amounts are decimal strings in JSON.

`send-batch` signs transfers the same way. Each item has `to`, a wallet name or address, `amount` in whole units, and optional `signer` and `token`, which default to 0 and SHERA:

```bash
printf '%s\n' '[{"to":"alice","amount":"1.5"},{"signer":1,"to":"default","amount":"2","token":"ALC"}]' > transfers.json
shera send-batch transfers.json --from default --from alice --peer 127.0.0.1:30303
```

Both batch commands accept `--gas-price` in gwei as the fee cap of every transaction. Without it each transaction caps its fee at twice the next base fee, which a run of full blocks can overtake. A batch sent with `--peer` holds at most one block of 2,048 transactions. An export with `--out` can hold up to 100,000, with each sender's nonces in order, for a client that submits it in parts. `--encoded` writes each transaction as hex of its canonical bytes. A client can then post any run of them to `/v1/submit-batch` as one canonical body: the count as a LEB128 varint followed by the transactions, with content type `application/x-shera`.

A contract can read the cells that private templates prove, but cannot write them. `template info` prints a template's identifier as the two numbers a contract uses. This contract reads the counter from the private template section above:

```bash
read -r high low < <(shera template info "$template" | jq -r '.words | join(" ")')
printf 'ACELL r0 0 %s %s 0\nEMIT r0\nHALT\n' "$high" "$low" > reader.shera
reader=$(shera deploy --code reader.shera --kind contract | jq -r .output)
shera invoke "$reader" --dry-run
```

The receipt's event is 12, the sender's cell 0. `SCELL` reads a shared template's cell instead. Write the numbers into the contract source rather than passing them as arguments, so that a caller cannot point the contract at a template that accepts anything.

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

Run each server in its own terminal. The top-level `localnet/config.toml` points the client at the first database and keeps its wallets separate from the validator keys. Use `--peer` to send an envelope to a running peer. A transaction hash is returned when the peer accepts it into its pending pool. The node passes it to the other validators through relay trees, so any one validator is enough. Each node sends a batch to four validators by default, and `node serve --relay-fanout` changes that number. A larger fan-out cuts a hop of delay at the cost of more upload from the validators clients use. The receipt appears after finality.

Validators listen on 127.0.0.1 with ports counting up from `--base-port`. `--host` gives every validator one address, or each validator its own when repeated once per validator. Validator keys and the generated wallets use FN-DSA-512 unless `--scheme ml-dsa-44` is given.

```bash
shera --config localnet/config.toml wallet create --name alice
shera --config localnet/config.toml faucet --address alice --amount 100 --peer 127.0.0.1:30304
shera --config localnet/config.toml wallet balance --wallet alice
```

Use `--out signed.json` to prepare an envelope for later submission with `shera submit signed.json --peer 127.0.0.1:30304`. An envelope stays valid until its expiry height or until its nonce is used, so it can wait for a busy block or a later submission.

Clients that already have signed envelopes can post a JSON array to `/v1/submit-batch`. The node admits the batch in a single SQLite transaction and replies with the transaction IDs in submission order. An invalid envelope rolls back admission. A transaction that misses one block because of its nonce order or the gas and byte budget stays pending for later blocks until it expires.

### Simulated phone networks

`scripts/net_bench.py` runs a devnet with each validator in its own Linux network namespace. Each validator gets a link shaped by `tc netem`. The `lan` profile leaves links unshaped. `wifi` adds 10 ms each way and limits uploads to 20 Mbit/s and downloads to 50 Mbit/s. `4g` adds 35 ms each way, limits uploads to 8 Mbit/s and downloads to 25 Mbit/s, and drops 0.1 percent of packets. A message between two validators crosses both links, so its delay is twice the link delay. The script signs transfers in advance, submits them to the validators in turn and prints throughput, finality time, bytes per transfer, CPU time and memory. It needs root:

```bash
sudo python3 scripts/net_bench.py target/release/shera --profile 4g --tps 250 --seconds 20 --out 4g.json
python3 scripts/net_bench.py --summarize *.json
```

`--validators` sets the committee size, `--entry 1` sends every transfer to the first validator, as when most clients use one node, and `--fanout` sets each node's relay fan-out. CI runs thirteen combinations on ARM64 for every push, each on its own runner, and publishes the table with each run. The script signs with a fee cap of 100,000 gwei so that a rising base fee does not price out its load. [EDGE_RESULTS.md](EDGE_RESULTS.md) has the results.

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

The observer verifies full blocks, including STARKs. The light client trusts its local genesis and verifies quorum certificates and Merkle paths from peers. It applies each committee handoff and then the latest header, so a sync reads a few certificates per epoch. The checkpoint file records its latest verified header. The separate `shera-light` executable accepts the same checkpoint and verifies the same signatures and paths with no ledger database or prover.

The optional [compact sync](COMPACT_CERTIFICATES.md) flag requests the head and its quorum certificate together. Within an epoch this can complete in one request. The verifier uses the regular handoff procedure across epoch boundaries and can sync with older peers.

### Snapshot sync

A new node can start at a peer's latest certified state instead of replaying every block:

```bash
shera -d phone.db node snapshot --genesis localnet/genesis.json --peer 127.0.0.1:30304
shera -d phone.db node serve --observer --peer 127.0.0.1:30304
```

The node verifies the peer's head from genesis like a light client, downloads the state in pages and checks each page against a certified header. It also fetches what newer blocks changed in the meantime, and then follows new blocks.

When the connection fails, the node tries again for about four minutes. If the download stops anyway, run the same command again. It continues where it was, from this peer or another one. No other command opens the database before the download is complete.

A peer without a history window keeps what every block changed. A peer with one keeps the changes of its last 1,024 blocks, or of its window if that is longer. If a download pauses for longer, the peer answers that `the changes at height N are no longer stored`. Continue from a peer that keeps more, or delete the database and start again.

On a staked chain older than its withdrawal delay, a node cannot start from genesis. Export a checkpoint from a full node you trust with `shera light checkpoint --checkpoint recent.json`, verify its hash as described in the next section, and start from it:

```bash
shera -d phone.db node snapshot --checkpoint recent.json --peer 127.0.0.1:30304
```

After it joins, the node serves light clients that start from the same genesis or checkpoint, or a later one. It keeps every new block. `shera -d phone.db node retain 128` limits that to a window, so the database grows with the state and not with every block.

### Validators behind carrier NAT

A phone usually cannot accept connections. Announce a reachable hub as the validator's address in genesis or in its bond, run the hub with `node serve --relay-hub`, and run the phone with `node serve --relay <hub address>`. The phone keeps an outbound connection to the hub, signs in with its validator key and answers the consensus requests the hub passes on. `shera devnet --relayed 1` builds a local network whose last validator works this way.

For a staked chain older than its withdrawal delay, export a recent checkpoint from a trusted full node with `shera light checkpoint --checkpoint recent.json`. Send its printed `checkpoint_hash` through a trusted channel. Verify the file with `shera-light --checkpoint recent.json --checkpoint-hash "$CHECKPOINT_HASH" status`, then sync the checkpoint from peers.

```bash
cargo build --release --locked --no-default-features --features light --bin shera-light
target/release/shera-light --checkpoint light.json sync --peer 127.0.0.1:30304 --compact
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
