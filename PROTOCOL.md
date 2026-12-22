# Shera protocol 5

The [February 2025 whitepaper](WHITEPAPER.md) records the original design. This document is the protocol 5 specification for this tree. Protocol 4 is available at commit `b81453a` and protocol 3 at commit `fb79c18`.

Shera targets phones and single-board computers as full validators. Validators execute public contracts directly. STARK proofs are used only where an input stays private. The ledger keeps every balance as a checked `u128`. Contracts decide amounts, and the ledger moves the tokens.

| Area | Status |
| --- | --- |
| No native pools, no transfer proofs, idle heartbeat blocks | Implemented |
| Canonical binary encoding, expiring transactions, persistent pending pool | Implemented |
| Contract VM, contract storage, contract accounts and payouts | Implemented |
| Failed calls included and charged | Implemented |
| Calls between contracts | Implemented |
| Header skipping for light clients, adaptive rounds, canonical wire | Implemented |
| State in buckets, bounded history, snapshot sync that resumes, relays for validators behind NAT | Implemented |
| Each account's entries stored together | Implemented |
| Gas measured on an ARM64 phone | 30 million target, 22,000 extra per ML-DSA-44 signature, see EDGE_RESULTS.md |
| Smaller private-call proofs | Implemented |
| Contracts read private template cells | Implemented |
| Transaction gossip and proposals by transaction identifier | Implemented |
| FN-DSA-512 signatures beside ML-DSA-44 | Implemented, pending FIPS 206 |
| Four validators on simulated Wi-Fi and 4G links | Measured in CI, see EDGE_RESULTS.md |
| Votes sent directly between validators | Implemented |
| Slashing, rewards | Open |

## Encoding and identifiers

Every consensus structure is encoded with [postcard](https://postcard.jamesmunk.ooo/) 1.x in its Rust field order. Integers are unsigned LEB128 varints, including `u128` amounts. A 32-byte identifier is 32 raw bytes. Signatures, public keys and proofs are length-prefixed byte strings. The length of a key or signature names its scheme: an ML-DSA-44 key is 1,312 bytes and its signature 2,420, and an FN-DSA-512 key is 897 bytes and its signature 666. No other lengths decode. Options carry a one-byte tag. Enums carry their variant index as a varint followed by their fields. Maps are ordered by key.

A digest is `BLAKE3-derive-key(domain)` over the little-endian 64-bit length and the postcard bytes of the value. Each structure has its own domain string, such as `Shera v4 block header` or `Shera v4 transaction intent`.

Human interfaces use JSON. In JSON an identifier is lowercase `0x` hex, an amount is a decimal string, signatures and public keys are unpadded base64 and proofs are hex. Enums use the variant name as the key, for example `{"Send": {...}}`. JSON never enters a hash.

Block size is measured in canonical bytes. A block holds at most 4 MiB, 2,048 transactions and 60 million gas.

## Genesis, blocks and finality

A genesis commits the protocol version, chain ID, timestamp, block interval in milliseconds, validator keys and weights, optional staking rules, native allocations, maintenance address and faucet limit. Allocations sum to 100 million SHERA with 18 decimal places. The genesis digest is the chain identifier that every transaction signs.

A header commits the protocol, genesis, height, round, parent, time, producer, current and next validator set, state root, registry root, transaction list root, transaction count, gas used and base fee. The transaction root hashes the canonical bytes of every signed transaction in order.

A proposal needs prevotes from more than two thirds of voting power, and a precommit quorum finalizes it. Each validator sends its prevote and precommit directly to every other validator, about 800 bytes each with FN-DSA-512. A validator precommits once it holds prevotes from more than two thirds of voting power, and finalizes the block once it holds precommits from more than two thirds, building each certificate itself. No leader sends certificates to the whole committee, so a validator's upload per block grows with the committee size, not with its square. A validator checks each vote's signature when it arrives, keeps at most eight votes from each validator, and holds votes for one height beyond its own in case it finalized a block a moment later than the sender. A validator sends its open votes again every 1.5 seconds until their height is final, and a validator it cannot reach delays no one else's votes. Validators persist votes and locks. A later proposer can carry the highest valid prevote certificate. Leaders rotate by height and round. Round zero lasts eight block intervals, between 2 and 12 seconds, and each later round doubles up to sixteen times that, so an offline leader on a fast network costs about two seconds while slow links still get longer rounds. A leader cannot be skipped by its record, because a block's certificate can hold any two-thirds subset of signatures and nodes may disagree on it.

A proposer with no pending transaction and no lock waits for an idle interval, 60 seconds by default, before it finalizes an empty heartbeat block. Staking epochs therefore advance on an idle chain without a header every slot.

A node sends the transactions that enter its pending pool from clients or a local wallet into relay trees. Each batch has its own tree: the origin comes first, the other committee members follow in the order of a hash of the batch and their key, and member i passes the batch to members 4i+1 to 4i+4. No validator sends a batch more than four times, wherever clients submit, and a batch reaches a 16-member committee in two hops. A member that cannot be reached is skipped, and its children receive the batch directly. The origin retries a member that missed its batch after a delay that doubles up to 30 seconds, and offers again, after a second, what a member's full pool refused. `node serve --relay-fanout` sets a node's fan-out. A proposer takes pending transactions in order of their depth in each sender's queue, so a sender's nonces run in order even when gossip delivered them out of order. It first sends anything still queued, then sends its proposal with the block's transactions replaced by their intent identifiers. Each validator rebuilds the block from its own pending pool. A validator that lacks a transaction, or holds a different copy of one, answers with the missing positions and receives just those. Votes name the cached proposal, so each validator receives each transaction about once.

## State trees

A header commits two trees, the state and the registry of templates and contracts. Each is a path-compressed binary Merkle trie over 32-byte keys, read from the highest bit of the first byte. An empty tree has the zero root. An entry hashes as `BLAKE3-derive-key("Shera v5 trie leaf")` over its key and its value. A branch at bit *d* hashes as `BLAKE3-derive-key("Shera v5 trie branch d")` over its two children, with *d* in decimal. The children fill one 64-byte block. A branch exists only where the keys below it differ, so the root of a tree with one entry is that entry's hash.

The key of a state entry is a hash of what identifies it. The entries that hold an account's nonce and policy, its balances and its registered public key share the first three bytes of their keys. A node that keeps neighbouring keys together then finds most of an account in one place. Those bytes come from a hash of the address, and a balance is identified by the number the chain gave its asset, not by the symbol its issuer chose. Contract storage and template cells do not join an account's group, because callers choose their keys.

Nobody can choose a grouped key directly. Whoever wants to crowd one place has to search for addresses whose entries land there. Each such entry takes about 2^62 hashes, divided by the number of assets, because one account can hold them all. Crowding makes a node slower at that place and has no other effect. The other 29 bytes of a grouped key are a hash as well, so a collision between two keys takes at least 2^116 attempts.

## Transactions

```text
Intent { chain, sender, nonce, expires, gas_limit, fee_cap, tip, action }
SignedTx { intent, approvals, action_proof, policy_proof }
```

`chain` is the genesis digest. `expires` is the last height that may include the transaction. A node admits a transaction when the chain matches, its nonce is within 2,048 of the account nonce, `expires` is at least the next height and at most 1,024 heights ahead, the fee cap covers the next base fee and the signatures verify. Admitted transactions stay pending across blocks. A node drops a pending transaction once it is included, its nonce is used or it expires. A pending pool holds up to 8,192 transactions and 32 MiB. When it is full it still admits a sender's next transaction, or one that fills a gap below the sender's queued transactions, up to a quarter more, so queued transactions can always run and the pool drains.

A transaction's identifier is the digest of its intent with the first four bytes replaced by `expires` in big-endian order. Identifiers therefore sort by age, and a database that keeps receipts in their order adds new ones near the end. Approvals and proofs commit to the whole digest.

A transaction does not name a parent block or state root. A wallet can sign offline and submit to any node until expiry. The nonce prevents replay, and the chain identifier prevents replay on another network.

The authorization message is the digest of the intent digest, the action proof and the policy proof hash. Every approval signs it with ML-DSA-44 (FIPS 204) or FN-DSA-512 (Falcon). A key's fingerprint hashes its bytes under a domain for its scheme, so the two schemes never share an identifier. An FN-DSA-512 signature cuts a transfer from about 2,580 to about 825 bytes. NIST has not yet published FIPS 206, so the node pins one FN-DSA implementation and a final standard would arrive as a third scheme rather than a change to this one. Wallets and validators can use either scheme on the same chain. Validators sign consensus votes with the same key types. A wallet without a policy has one key whose fingerprint derives its address. A wallet policy lists up to eight keys, a threshold and an optional private template that must accept the intent.

### Validity and failure

A proposer can include a transaction only if it is valid at that position in the block:

- the chain identifier, nonce and expiry are correct,
- the approvals satisfy the sender's policy and any policy proof verifies,
- the gas limit covers the action's intrinsic gas, including 22,000 for each ML-DSA-44 signature, and fits the block,
- the fee cap is at least the block base fee, and
- the sender's SHERA covers `fee_cap × gas_limit` plus any SHERA the action moves or burns.

An invalid transaction is skipped and never appears in a block. After these checks the action runs. If it fails, for example on a contract revert, insufficient token balance, an output below the caller's minimum or a stale private proof, the block still includes the transaction. Its state changes are undone. The sender pays for the gas used and the nonce advances.

### Receipts

```text
Receipt { hash, height, sender, status, gas_used, fee, burned, output, events, payouts }
```

`status` is `Success` or `Failed` with a reason. `output` identifies a created token, template, validator bond or contract call target. `events` holds up to 16 values a contract emitted. `payouts` lists up to 16 token transfers a contract made, each with an asset symbol, amount and recipient.

## Fees and gas

The block limit is 60 million gas with a 30 million target. On the test phone a full-target block takes about half a second of validator processing, whether it holds 936 FN-DSA-512 swaps or 555 ML-DSA-44 swaps. The base fee moves toward the target by at most one eighth per block, with a minimum of one gwei. The base fee burns. The proposer receives the priority fee, limited by the fee cap. Registering a template or token costs one SHERA, 80 percent burned and the rest paid to the maintenance address.

| Action | Gas |
| --- | --- |
| Send, faucet | 21,000 |
| Create token | 32,000 |
| Deploy template | 32,000 plus 200 per source byte |
| Bond, unbond, withdraw, set policy | 41,000 |
| Private call | 26,700 plus 20,800 per state cell plus 10 per expanded step |
| Contract call | 21,000 plus metered execution |
| Wallet policy proof | 5,000 extra |
| Each ML-DSA-44 signature | 22,000 extra |

Contract execution is metered per instruction and storage operation (see below). On an ARM64 phone a contract swap costs 1.5 to 1.8 times the validator time of a transfer, and the schedule charges 1.53 times as much.

## Assets

SHERA is asset number 0. `CreateToken` registers a symbol of one to ten uppercase letters and digits, a name, decimals and a fixed supply credited to the issuer. Each token receives the next asset number. Contracts refer to assets by number, and transactions and wallets refer to them by symbol. `Send` moves any asset between accounts with checked arithmetic and no proof.

## Templates

A deployment registers immutable source under a kind:

| Kind | Executes on | Language | State |
| --- | --- | --- | --- |
| `account` | the caller, with a STARK | field ISA | up to four cells per caller |
| `shared` | the caller, with a STARK | field ISA | up to four shared cells |
| `contract` | every validator | contract VM | key-value storage and a token account |

The template identifier is the digest of the kind and source. A creator names each deployment and version. The registry is a second Merkle trie whose root every header commits.

### Private templates

Private templates keep the protocol 3 field ISA and STARK. A call states the template, slot, public inputs and the new cell values. The caller proves the transition from the cells it read. The proof binds the intent digest. Validators verify the proof against the current cells when the transaction executes. If an earlier transaction changed those cells, the call fails and the sender pays its gas.

There are eight accumulators, `r0` through `r7`. Field values are below `18446744069414584321`. Operands include `pub0` through `pub19`, `priv0` through `priv7`, registers, decimal constants, `caller0` through `caller7` as 32-bit limbs of the caller address, and `slot_lo`, `slot_hi`, `height_lo` and `height_hi`.

| Instruction | Semantics |
| --- | --- |
| `LOAD d a` | Copy an operand into register d |
| `ADD d a b`, `SUB d a b`, `MUL d a b` | Field arithmetic with operand a and register b |
| `FOLD d a b` | Add a × b to d |
| `ACCUMULATE d a` | Add a to d |
| `READ d [i]`, `WRITE [i] a` | Read or write state cell i, numbered 0 to 3. The default cell is 0 |
| `ASSERT r a` | Require equality between the register and operand |
| `RANGE_CHECK r bits` | Require an unsigned range of 1 to 63 bits, at one proof row per eight bits |
| `JUMP r label` | Forward branch on a boolean register |
| `POSEIDON` | Apply the width-eight Poseidon2 permutation to all eight accumulators |
| `TEMPLATE_CALL id` | Inline an existing private template with shared registers, inputs and cells |
| `HALT` | End the template source |

Calls expand at compile time and are acyclic. An expanded program has at most 2,047 steps. Deployment compiles a template once and stores the result. Each call reuses it with no per-call setup.

One set of constraints describes the register machine for every template. The program enters as public periodic columns: opcode and operand selectors, immediates, jump spans, Poseidon2 round constants and range check limb widths, one row per expanded step. The verifier rebuilds them from the registered source, so a proof carries no program data. The trace has a column only for each register, private input and helper the program uses, so a small template has a narrow trace. A range check row splits eight bits into four two-bit limbs and passes the rest to the next row. A template that multiplies or jumps also commits its operand values. Without Poseidon2 no constraint then exceeds degree four, and a proof carries eight quotient chunks. Poseidon2 rounds have degree eight, which doubles the chunks. A state cell the template never names keeps its value. Plonky3 binds only the number of periodic columns into its transcript, so each call's transcript starts from a BLAKE3 digest of the full program table. That digest is the template's verification key. A proof made for one program fails against another, even when both produce the same outputs.

Plonky3 supplies a hiding FRI commitment with BLAKE3, a cubic extension, a factor-16 domain expansion, folding by eight to a four-coefficient final polynomial, 39 queries and 16 bits of query grinding. That is about 172 bits of conjectured security and about 94 bits provable. These are devnet parameters.

### Contract VM

Contracts run on every validator. Values are unsigned 128-bit integers. Execution only moves forward, so a call runs at most once per instruction and always terminates. A program has at most 4,096 instructions. Labels end with a colon. Lines starting with `#` or `;` are comments.

There are sixteen registers, `r0` through `r15`, starting at zero. Operands are registers, decimal constants and these read-only values:

| Operand | Value |
| --- | --- |
| `arg0` … `arg15` | Call arguments. Reading a missing argument reverts |
| `dep_asset0` … `dep_asset3` | Asset number of each deposit, or 0 |
| `dep_amount0` … `dep_amount3` | Amount of each deposit, or 0 |
| `height`, `time` | Height and timestamp in milliseconds of the executing block |
| `acct0_hi`, `acct0_lo` … `acct3_hi`, `acct3_lo` | High and low 16 bytes of each call account. Account 0 is the sender |

| Instruction | Semantics |
| --- | --- |
| `LOAD d a` | d = a |
| `ADD`, `SUB`, `MUL d a b` | Checked arithmetic. Overflow or underflow reverts |
| `DIV`, `MOD d a b` | Integer division and remainder. Division by zero reverts |
| `MULDIV d a b c` | ⌊a × b ÷ c⌋ with a 256-bit product. Reverts if c is zero or the result exceeds 128 bits |
| `LT`, `LE`, `EQ d a b` | d = 1 if the comparison holds, else 0 |
| `MIN`, `MAX d a b` | Smaller or larger operand |
| `AND`, `OR`, `XOR d a b` | Bitwise operations |
| `SHL`, `SHR d a b` | Shift by b bits. A shift of 128 or more gives 0 |
| `HASH d a b` | First 16 bytes of the BLAKE3 digest of a and b, for storage keys |
| `JUMP c label` | Skip forward to the label if c is not zero |
| `ASSERT a b` | Revert unless a equals b |
| `REQUIRE a` | Revert if a is zero |
| `SLOAD d k`, `SSTORE k a` | Read or write the contract's key k. Missing keys read as 0 |
| `ALOAD d i k`, `ASTORE i k a` | Read or write key k of call account i, numbered 0 to 3 |
| `ACELL d i hi lo s` | Read cell s that call account i holds under the account template whose identifier halves are hi and lo |
| `SCELL d hi lo s` | Read cell s of the shared template whose identifier halves are hi and lo |
| `PAY asset amount i` | Move tokens from the contract account to call account i |
| `EMIT a` | Append a value to the receipt events, or return it to a calling contract |
| `CALL hi lo asset amount` | Run the contract whose identifier halves are hi and lo, after moving amount of asset from this contract to it. Registers r0 to r7 become its arguments and then hold its first eight emitted values |
| `STOP` | End the call successfully |
| `HALT` | End the source |

A contract call names the contract, up to sixteen arguments, up to three extra accounts and up to four deposits of distinct assets:

```text
Invoke { contract, args, accounts, deposits }
```

The ledger moves each deposit from the sender to the contract account before execution. The contract account address is the digest of the template identifier under `Shera v4 contract account`. No key controls it. Only `PAY` moves tokens out, and the ledger checks the contract's balance for each payout. Storage keys are scoped by contract and by account, so one contract can hold global state, such as pool reserves, and per-user state, such as liquidity shares, at the same time. A revert undoes the deposits, storage writes and payouts.

| Operation | Gas |
| --- | --- |
| Contract call | 21,000 |
| Each deposit | 2,500 |
| Arithmetic, comparison, logic, jump, load, `STOP` | 2 |
| `DIV`, `MOD`, `MULDIV`, `HASH` | 20 |
| `SLOAD`, `ALOAD`, `ACELL`, `SCELL` | 400 |
| `SSTORE`, `ASTORE` | 2,500 |
| `PAY` | 2,500 |
| `EMIT` | 100 |

A call that runs out of gas fails and pays its full gas limit. `CALL` costs 2,500 gas plus the callee's own metered gas.

Calls nest at most four deep, and a contract cannot be called again while it is running, so reentrancy cannot occur. A callee sees the calling contract as account 0 and the caller's accounts after it, so the original sender is account 1. Its payouts to account 0 go to the calling contract. A callee that fails fails the whole transaction. `examples/router.shera` swaps through the pool contract this way.

A constant-product pool in this VM stores reserves under the pool's key, takes the input token as a deposit, computes `MULDIV(997 × input, reserve_out, 1000 × reserve_in + 997 × input)`, checks the caller's minimum with `LE` and `REQUIRE`, updates the reserves and pays the output. Liquidity shares are per-account storage entries. See `examples/amm.shera`.

Contracts can read the cells of private templates but cannot write them. Only an account can change its own cells of an account template, and only through a private call whose proof validators accept under that template's program. A contract can therefore treat an account's cell as what that account proved, while the private inputs behind it stay with the account. Any caller's valid proof can change a shared template's cells. Missing cells read as 0. Shared cells are stored under the zero address, which `ACELL` never reads, so each instruction finds only cells of its own template kind. Name a template with constants in the contract source. A template passed as an argument could be one that a caller wrote to accept anything. `shera template info` prints a template's identifier halves as `words`.

For example, a template can fix the Poseidon2 digest of a claim code and write 1 for a caller who proves knowledge of the code. A contract can then pay the first account whose cell holds 1. The code never appears on chain, so nobody can copy it from a pending transaction.

## Wallet policies

A policy lists up to eight sorted key fingerprints, a threshold and an optional private template with at most 13 public inputs and one cell. The template receives the operation code, four 32-bit limbs of the amount and eight 32-bit limbs of the intent digest. It must write 1 to accept. Operation codes are 0 send, 1 faucet, 2 create token, 3 deploy, 4 private call, 5 set policy, 6 bond, 7 unbond, 8 withdraw and 9 contract call.

## Staking

In a staked network any wallet can bond at least the minimum whole-SHERA amount to a validator key with a proof of possession. An epoch elects the highest bonded candidates up to 32 validators, with key-ID tie breaking. The boundary header names the next committee, which votes from the following height. An exit takes effect at an epoch boundary, and the bond unlocks after the withdrawal delay. A light client on a staked network needs a checkpoint younger than that delay. Slashing, rewards beyond priority fees and governance are open work.

## Light clients

A light client pins genesis and verifies Merkle paths from peers against certified state and registry roots. It needs no ledger database or prover. A committee changes only at an epoch boundary that it certifies itself, so the client applies each committee handoff in order and then the latest header, checking each against the current committee's certificate. On a fixed committee it reads one header. A peer that hides a handoff makes the committee check fail, so it can stall the client but not mislead it. A client on a staked network needs a checkpoint younger than the withdrawal delay. A peer proves an older height by undoing the blocks after it and refuses once that takes more than about 1 MiB of changes, which is about seven full blocks of swaps. The last two heights always work, so a client on a busy chain syncs right before it reads a balance.

## Networking

Nodes exchange canonical bodies with the media type `application/x-shera`, about half the size of JSON. Every route also accepts and returns JSON for people and scripts. Each route has a body limit that is checked before any byte is read.

A validator behind carrier NAT cannot accept connections. It announces a relay hub's address, logs in by signing a fresh timestamp with its consensus key and keeps an outbound long poll open to the hub. Committee members and bonded candidates can log in. Requests for a committee member carry its key in an `x-shera-validator` header. The hub passes them through the matching poll and returns the answer. Consensus messages carry their own signatures, so a hub can delay them but cannot forge them.

A new node can join at a peer's latest certified header instead of replaying every block. It verifies the header with a light client, from genesis or from a checkpoint that its operator trusts, and downloads the state and registry entries in pages of about 256 KiB. Each page comes with the hashes beside its key range and must match a certified header's root before the node stores it. The chain keeps moving during the download, so the node also asks what the newer blocks changed. When the connection fails, it repeats the request for about four minutes. It stores its position with every step, so a download that stops continues there. The node starts only once both trees have the roots of the latest header it verified. If they do not, it deletes the download. It builds the token and template listings from the verified entries. Elections read validator bonds from a sorted index in state, so the snapshot carries everything consensus needs. The node has no certificates from before it joined, so a light client that starts from an older header needs another peer.

## Local storage

SQLite in WAL mode stores the state, certified headers, block bodies, receipts, pending transactions, votes, proposals and locks. Bodies and receipts use the canonical encoding. Votes, proposals and locks are deleted at finality. Receipts are stored in the order of their transaction identifiers. A block's receipts therefore go near the end of the table, and finding any receipt takes one lookup.

The state and registry entries at the head sit in buckets. One row holds up to 16 entries that share a key prefix, and a value over 64 bytes has a row of its own. The hashes above the buckets stay in memory. A node computes them from every entry when it starts, checks them against its head's roots and then updates only the paths a block changes. Each block also stores the values it replaced. Undoing them gives the trees of an older height for Merkle paths, and they list what changed for a joining node. This layout is local. It does not change a header, a root or a proof.

A node can keep only a window of recent bodies and receipts. Its operator can set the window at any height. A receipt stays until its transaction's expiry height has left the window, so a wallet that waits for a transaction until it expires finds the receipt. Such a node also deletes older certificates that do not hand off the committee, and the replaced values of blocks that are older than both the window and 1,024 heights. Paths and receipts from before then need an archive peer.

## Age presentations

An issuer signs a salted Poseidon2 commitment after checking an enrollment proof against its own records. The presentation proves that the birth date is on or before the verifier's cutoff under the signed commitment, without revealing it. Revocation and issuer governance are open work.

## Recursive proofs

The optional `shera-recursion` command aggregates proofs for private templates off-chain with a recursion-compatible configuration: a quadratic extension, Poseidon2 commitments, factor-16 expansion and 43 queries. A recursive STARK checks two child proofs and binds their preprocessing commitments and ordered call statements, up to 16 calls. Consensus does not use aggregates yet.
