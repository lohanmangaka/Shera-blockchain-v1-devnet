# Shera devnet protocol

The [February 2025 whitepaper](WHITEPAPER.md) records the original design. This document describes the implementation in this tree.

## Authenticated state and replay

A genesis file commits the chain ID, timestamp, block interval in milliseconds, validator public keys and weights, native allocations, maintenance address and faucet limit. Allocations must sum to 100 million SHERA. A header commits the genesis ID, parent ID, origin round, producer, time, state and template roots, ordered transaction list and any shared transfer proof. Hashes are domain-separated BLAKE3. Transaction intents, headers and other signed structs use their Rust-defined JSON field order and canonical 32-byte hexadecimal IDs. Amounts use canonical unsigned decimal strings. Tests cover the Rust wire implementation.

Signed intents bind the full parent ID, target height, genesis, state root, registry root, account nonce, fee cap, priority fee, gas limit and action. A replay against another chain, block parent or nonce fails authorization. SQLite transactions atomically commit both Merkle roots, the finalized block and receipts. The immutable path-compressed binary trie supports historical inclusion and absence proofs. Nodes updated within a block are staged in memory. SQLite writes only the nodes reachable from the two final roots, while preexisting nodes remain available for historical proofs.

Both native and custom balances are checked `u128` integers. Field arithmetic is reserved for circuits. Every transfer proves debit and credit equations using four 32-bit limbs with boolean carry and borrow bits. Final carry and borrow must be zero. A proposer can prove many deferred transfers in one STARK. The verifier derives the transfer table from the signed actions, the prior balances and public outputs, then checks the proof before committing. Fees, nonces and Merkle writes remain explicit consensus checks.

## Gas and wallets

The gas target is 15 million within a 30 million block limit. Base fees adjust toward the target with a minimum of one gwei. Send operations use 21,000 base gas and 5,000 verification gas. Deployment costs 32,000 plus 200 per source byte. Circuit calls add call, verification, storage and expanded-step costs. The base fee burns, and the proposer receives the effective priority fee. Creating a custom token burns one SHERA. Registering a template charges one SHERA with 80 percent burned and the rest credited to the maintenance address. Custom token supply is fixed at registration.

Protocol 2 uses [ML-DSA-44](https://csrc.nist.gov/pubs/fips/204/final) for transactions, proposals, votes and credentials. Wallet addresses and key fingerprints remain 32-byte domain-separated digests. Verifying keys and signatures use the standard 1,312-byte and 2,420-byte encodings, represented as unpadded base64 on the JSON wire. A wallet carries its public key on first use. Later blocks can resolve the key from the authenticated state anchored by the transaction. Validator approvals reference keys in the trusted set. A wallet policy can require multiple keys and a proof of its spending rule.

These are post-quantum signatures. End-to-end quantum security also depends on the hash commitments and the proof system, including their assumptions about quantum adversaries. The protocol keeps 256-bit BLAKE3 identifiers, and the devnet parameters carry no quantified end-to-end quantum security claim.

## ZK-ISA

There are eight accumulators, named `r0` through `r7` or `acc0` through `acc7`. Instructions are case-insensitive. Lines starting with `#` or `;` are comments. Field inputs are elements strictly below `18446744069414584321`. User operands include `pub0` through `pub19`, `priv0` through `priv7`, registers and decimal constants. Ledger operands include `caller0` through `caller7` as little-endian 32-bit limbs of the authenticated caller address, plus `slot_lo`, `slot_hi`, `height_lo` and `height_hi`.

| Instruction | Semantics |
| --- | --- |
| `LOAD d a` | Copy an operand into register d |
| `ADD d a b`, `SUB d a b`, `MUL d a b` | Field arithmetic with operand a and register b |
| `FOLD d a b` | Add a × b to d |
| `ACCUMULATE d a` | Add a to d |
| `READ d [i]`, `WRITE [i] a` | Read or write state cell i, numbered from 0 to 3. The default cell is 0 |
| `ASSERT r a` | Require equality between the register and operand |
| `RANGE_CHECK r bits` | Require an unsigned range of 1 to 63 bits |
| `JUMP r label` | Forward branch on a boolean register |
| `POSEIDON` | Apply the width-eight Poseidon2 permutation to all eight accumulators |
| `TEMPLATE_CALL id` | Inline an existing template with shared registers, inputs and cells |
| `CHUNK_START`, `CHUNK_END` | Mark and bound a region to 100 expanded steps |
| `HALT` | End the template source |

A template with multiple cells addresses consecutive slots starting at the caller-provided base slot. Calls are acyclic and expand at compile time. The compiler bounds source size, call depth and expanded steps. One STARK covers the expanded schedule. Prepared circuits reuse the public preprocessing commitment and the proposer-side data across proof jobs in the same process.

Plonky3 supplies transparent FRI, BLAKE3 commitments and witness blinding. The field extension is cubic, with a factor-16 FRI domain expansion and 43 queries. These parameters are devnet parameters. Independent review and comparative device benchmarks are open milestones.

### Recursive contract proofs

The optional recursion prover uses the same execution AIR and circuit preprocessing with a recursion-compatible Goldilocks configuration. Each leaf uses a quadratic extension, Poseidon2 commitments with independent input and FRI salts, fresh OS randomness, factor-16 expansion and 43 queries. A recursive STARK checks two child proofs. Its verifier binds the child preprocessing commitments and the ordered call statements. Further layers can combine two previous aggregates, with a bound of 16 calls. The outer trace uses the hiding leaf proofs as its witnesses.

The verifier requires an independently authenticated fingerprint of the prepared verifier and expected public claims. Proofs and prepared verifier files are portable. Validators use cubic BLAKE3 protocol proofs for consensus. The experimental recursion parameters await independent end-to-end quantum security analysis.

## Consensus and light nodes

Validators rotate by height and round using the committee announced by the certified parent. A proposed value first needs prevotes from more than two thirds of voting power. A validator records its lock before releasing a precommit. A later proposer can bring the highest known valid prevote certificate to re-propose its block. A conflicting block needs a newer prevote quorum to move a lock. Finality requires a precommit quorum for one block and one round. Votes and locks survive restart in SQLite. Run one durable voting database per validator key.

Peers are configured IP addresses. The consensus driver uses synchronized clocks and timed proposer rounds. The network uses HTTP on a trusted devnet network, with signed proposals and certificates at the protocol layer. Multiple validators can verify and replicate the same chain independently. Genesis establishes the initial committee. In staking mode, any wallet can post the minimum whole-SHERA bond and a proof of possession of the validator key. An epoch elects the highest bonded candidates up to the committee size, with key-ID tie breaking. The boundary block includes the next committee's identifier and any changed membership. The previous committee certifies that boundary. New members enter voting from the following height. Both full nodes and header clients verify the handoff. Full nodes also recompute the election from bonded state.

An exit takes effect at an epoch boundary. The minimum withdrawal delay starts when that exit is finalized and remains enforceable across restarts. A light client on a staked network needs a trusted checkpoint younger than that delay. Slashing and public-network governance are open protocol work.

The proposer sends the full proposal for the prevote. Peers cache the verified proposal for that height and round. Precommit and commit requests can then carry the proposal reference and certificates, with full payload fallback after a cache miss.

The batch submission endpoint checks every signed envelope against a single finalized parent and admits the batch with one durable SQLite commit. Proposers also merge peer queues in batches. Single-validator staked devnets finalize empty blocks so epoch elections proceed when traffic is idle.

Validators also retain the verified state changes and receipts for one proposal in memory. Finalization checks the certificate and the full body commitments before writing those changes atomically. A validator that missed the vote or restarted computes the transition from the finalized parent. Proposal execution stages stake and registry indexes with the authenticated nodes, so rejected proposals and skipped transactions leave the indexes intact.

Light clients pin genesis, follow the finality chain with header signatures and verify paths against the certified roots. Full observers fetch full blocks and also check their state transitions and proofs.

Light sync requests up to four certified headers per round trip and verifies each in order, including any committee handoff. Nodes decode just the certificate fields from their stored blocks for these requests. Earlier protocol-2 peers remain compatible through individual header requests.

## Age presentations

An issuer signs a salted Poseidon2 commitment after verifying an enrollment proof and checking the disclosed birth date with its own records. The presentation proves that date is on or before the verifier's cutoff under the signed commitment. Dates use the proleptic Gregorian calendar. At the February 29 cutoff in a year without that day, the comparison uses February 28. A verifier supplies an independent age, as-of date, issuer key and challenge, and checks credential expiry. Commitment reuse makes presentations linkable. Revocation and issuer governance are open protocol work.


## Protocol 1 ARM64 benchmark

Run `shera bench --samples 7 --batch-size 512` with a release binary. The December 2026 run of protocol 1 at commit `e3e53fc` on the development ARM64 host measured these medians over seven samples.

| Workload | Prove or assemble | Verify or apply | Proof size |
| --- | ---: | ---: | ---: |
| Standalone transfer proof | 67 ms | 5.2 ms | 73 KiB |
| Private range and addition with a prepared circuit | 389 ms | 15.0 ms | 227 KiB |
| Block of 512 deferred transfers | 948 ms | 716 ms | 93 KiB |

The block measurement includes signatures, state updates, a full observer check and a SQLite commit. The block-local trie cache reduced the median observer measurement from 2.30 seconds to 716 milliseconds on the same host and workload. Peak benchmark RSS was 31 MiB. These measurements describe one local process and database pair.

## Protocol 2 loopback benchmark

The [finality benchmark](examples/finality_bench.rs) starts four independent validator processes with separate SQLite databases on one host and submits one batch over HTTP. It measures admission and the interval from the scheduled slot to all four nodes exposing the certified header.

On the development ARM64 host at commit `fdb788a`, both blocks finalized in round zero. These single runs used release builds with local optimization level 1 for Shera and `p3-blake3`. The optional recursion backend was compiling during the measurements.

| Transfers | Admission | Slot to all four headers | Transfers per second over that interval |
| ---: | ---: | ---: | ---: |
| 512 | 622 ms | 5.55 s | 92.3 |
| 1024 | 1.84 s | 17.59 s | 58.2 |
