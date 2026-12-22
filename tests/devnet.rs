use std::collections::BTreeMap;

use crt_zkvm::auth::{Scheme, SigningKey};
use crt_zkvm::{
    chain::{
        Action, Approval, Block, CertifiedHeader, Deposit, Genesis, Intent, Kind, MAX_BLOCK_TXS,
        ML_DSA_SIGNATURE_GAS, Payout, Policy, PrecommitRequest, PrevoteCertificate, RoundProposal,
        SignedTx, Status, Validator,
    },
    circuit,
    contract::id_words,
    ledger::{self, Import, Ledger},
    network::LightClient,
    proof, state_proof,
    types::{
        Amount, GWEI, Id, NATIVE, NATIVE_ASSET, SUPPLY, UNIT, address, decode, encode, public,
    },
};
use tempfile::tempdir;

fn key(n: u8) -> SigningKey {
    SigningKey::from_seed(&[n; 32])
}
fn wallet(k: &SigningKey) -> Id {
    address(public(k))
}
fn genesis(validators: &[SigningKey], owner: &SigningKey) -> Genesis {
    Genesis {
        protocol: crt_zkvm::chain::VERSION,
        chain_id: "test-devnet".into(),
        timestamp: 1_700_000_000,
        block_millis: if validators.len() == 1 { 0 } else { 1 },
        staking: None,
        validators: validators
            .iter()
            .map(|key| Validator::new(key.verifying_key().clone(), 1))
            .collect(),
        allocations: BTreeMap::from([(wallet(owner), Amount(SUPPLY))]),
        maintenance: wallet(&key(9)),
        faucet: None,
        faucet_limit: Amount(0),
    }
}
fn intent(ledger: &Ledger, sender: Id, action: Action) -> Intent {
    Intent {
        chain: ledger.id(),
        sender,
        nonce: ledger.next_nonce(sender).unwrap(),
        expires: ledger.head().unwrap().height + 64,
        gas_limit: 1_000_000,
        fee_cap: Amount(2 * GWEI),
        tip: Amount(0),
        action,
    }
}
fn prepare(ledger: &Ledger, from: &SigningKey, action: Action) -> SignedTx {
    ledger
        .prove_transaction(intent(ledger, wallet(from), action), &[from], &[], &[])
        .unwrap()
}
fn send(to: Id, amount: u128, symbol: &str) -> Action {
    Action::Send {
        to,
        symbol: symbol.to_owned(),
        amount: Amount(amount),
    }
}
/// Finalize the next block from the pending pool through the voting path.
fn finalize(l: &mut Ledger, v: &SigningKey) -> Block {
    let time = l.head().unwrap().time;
    let proposal = l.propose(v, 0, time, None).unwrap();
    let prevote = l.prevote(v, &proposal).unwrap();
    let request = PrecommitRequest {
        proposal,
        prevotes: PrevoteCertificate {
            round: 0,
            votes: vec![prevote],
        },
    };
    let precommit = l.precommit(v, &request).unwrap();
    let mut block = request.proposal.block;
    block.final_round = Some(0);
    block.certificate = vec![precommit];
    l.accept(&block).unwrap();
    block
}

const ESCROW: &str = "
# arg0 0 credits the deposit to the sender. arg0 1 withdraws arg2 units of asset arg1.
LOAD r0 arg0
JUMP r0 withdraw
REQUIRE dep_amount0
ALOAD r1 0 dep_asset0
ADD r1 r1 dep_amount0
ASTORE 0 dep_asset0 r1
SLOAD r2 dep_asset0
ADD r2 r2 dep_amount0
SSTORE dep_asset0 r2
EMIT r1
STOP
withdraw:
ALOAD r1 0 arg1
SUB r1 r1 arg2
ASTORE 0 arg1 r1
SLOAD r2 arg1
SUB r2 r2 arg2
SSTORE arg1 r2
PAY arg1 arg2 0
EMIT r1
HALT
";

#[test]
fn contract_escrow_moves_tokens_and_records_charged_failures() {
    let tmp = tempdir().unwrap();
    let (v, alice, bob) = (key(1), key(2), key(3));
    let g = genesis(std::slice::from_ref(&v), &alice);
    let mut l = Ledger::initialize(&tmp.path().join("node.db"), g.clone()).unwrap();
    let mut observer = Ledger::initialize(&tmp.path().join("observer.db"), g).unwrap();
    let token = prepare(
        &l,
        &alice,
        Action::CreateToken {
            name: "Gold".into(),
            symbol: "GOLD".into(),
            decimals: 0,
            supply: Amount(1_000),
        },
    );
    let (_, r) = l.seal(&v, vec![token]).unwrap();
    assert!(r[0].succeeded());
    assert_eq!(l.token("GOLD").unwrap().number, 1);
    let deploy = prepare(
        &l,
        &alice,
        Action::Deploy {
            name: "escrow".into(),
            version: 1,
            kind: Kind::Contract,
            source: ESCROW.into(),
        },
    );
    let (_, r) = l.seal(&v, vec![deploy]).unwrap();
    let escrow = r[0].output.unwrap();
    assert_eq!(l.template(escrow).unwrap().kind, Kind::Contract);
    let holder = state_proof::contract_account(escrow);
    let call = |args: &[u128], deposits: Vec<Deposit>| Action::Invoke {
        contract: escrow,
        args: args.iter().copied().map(Amount).collect(),
        accounts: vec![],
        deposits,
    };
    let gold = |n| Deposit {
        symbol: "GOLD".into(),
        amount: Amount(n),
    };

    let tx = prepare(&l, &alice, call(&[0], vec![gold(300)]));
    let (_, r) = l.seal(&v, vec![tx]).unwrap();
    assert!(r[0].succeeded(), "{:?}", r[0].status);
    assert_eq!(r[0].events, vec![Amount(300)]);
    assert_eq!(l.balance(holder, "GOLD").unwrap(), 300);
    assert_eq!(l.balance(wallet(&alice), "GOLD").unwrap(), 700);
    assert_eq!(
        l.contract_value(escrow, Some(wallet(&alice)), 1).unwrap(),
        300
    );
    assert_eq!(l.contract_value(escrow, None, 1).unwrap(), 300);

    // Withdrawing more than the record underflows. The block still includes
    // the call and charges it, and every write it made is undone.
    let before = l.balance(wallet(&alice), NATIVE).unwrap();
    let nonce = l.account(wallet(&alice)).unwrap().nonce;
    let tx = prepare(&l, &alice, call(&[1, 1, 500], vec![]));
    let (block, r) = l.seal(&v, vec![tx]).unwrap();
    assert_eq!(block.header.tx_count, 1);
    assert!(
        matches!(&r[0].status, Status::Failed(reason) if reason.contains("underflow")),
        "{:?}",
        r[0].status
    );
    assert!(r[0].fee.0 > 0 && r[0].payouts.is_empty());
    assert_eq!(
        l.balance(wallet(&alice), NATIVE).unwrap(),
        before - r[0].fee.0
    );
    assert_eq!(l.account(wallet(&alice)).unwrap().nonce, nonce + 1);
    assert_eq!(l.balance(holder, "GOLD").unwrap(), 300);
    assert_eq!(
        l.contract_value(escrow, Some(wallet(&alice)), 1).unwrap(),
        300
    );

    let tx = prepare(&l, &alice, call(&[1, 1, 120], vec![]));
    let (_, r) = l.seal(&v, vec![tx]).unwrap();
    assert!(r[0].succeeded(), "{:?}", r[0].status);
    assert_eq!(
        r[0].payouts,
        vec![Payout {
            symbol: "GOLD".into(),
            amount: Amount(120),
            to: wallet(&alice)
        }]
    );
    assert_eq!(l.balance(wallet(&alice), "GOLD").unwrap(), 820);
    assert_eq!(l.balance(holder, "GOLD").unwrap(), 180);

    // A deposit the sender cannot cover fails, and an empty record cannot
    // withdraw another account's tokens.
    let tx = prepare(&l, &alice, send(wallet(&bob), UNIT, NATIVE));
    l.seal(&v, vec![tx]).unwrap();
    let tx = prepare(&l, &bob, call(&[0], vec![gold(5)]));
    let (_, r) = l.seal(&v, vec![tx]).unwrap();
    assert!(!r[0].succeeded());
    let tx = prepare(&l, &bob, call(&[1, 1, 1], vec![]));
    let (_, r) = l.seal(&v, vec![tx]).unwrap();
    assert!(!r[0].succeeded());
    assert_eq!(l.balance(holder, "GOLD").unwrap(), 180);

    // A preview executes against the head without writing anything.
    let preview = l
        .simulate(intent(&l, wallet(&alice), call(&[1, 1, 80], vec![])))
        .unwrap();
    assert!(preview.succeeded());
    assert_eq!(preview.payouts[0].amount, Amount(80));
    assert_eq!(l.balance(holder, "GOLD").unwrap(), 180);

    for height in 1..=l.head().unwrap().height {
        observer.accept(&l.block(height).unwrap().unwrap()).unwrap();
    }
    assert_eq!(observer.head().unwrap(), l.head().unwrap());
    assert_eq!(observer.receipt(r[0].hash).unwrap().unwrap(), r[0]);
}

#[test]
fn contracts_read_the_cells_that_private_templates_prove() {
    let tmp = tempdir().unwrap();
    let (v, alice, bob, carol) = (key(1), key(2), key(3), key(4));
    let g = genesis(std::slice::from_ref(&v), &alice);
    let mut l = Ledger::initialize(&tmp.path().join("node.db"), g.clone()).unwrap();
    let mut observer = Ledger::initialize(&tmp.path().join("observer.db"), g).unwrap();
    let deploy = |name: &str, kind: Kind, source: String| Action::Deploy {
        name: name.into(),
        version: 1,
        kind,
        source,
    };
    let invoke = |contract: Id, args: &[u128], accounts: Vec<Id>| Action::Invoke {
        contract,
        args: args.iter().copied().map(Amount).collect(),
        accounts,
        deposits: vec![],
    };
    let prove = |l: &Ledger, from: &SigningKey, template: Id, public: Vec<u64>, witness: &[u64]| {
        let call = Action::Call {
            template,
            slot: 0,
            public,
            outputs: Vec::new(),
        };
        l.prove_transaction(intent(l, wallet(from), call), &[from], witness, &[])
    };

    // Only the Poseidon2 digest of the claim code is public. A claimer
    // proves knowledge of the code, and the proof sets the claimer's cell.
    let code = 9_876_543_210;
    let digest = proof::evaluate(
        &circuit::compile(
            "LOAD r0 priv0\nPOSEIDON\nWRITE r0\nHALT\n",
            &|_| unreachable!(),
        )
        .unwrap(),
        proof::Call::detached(Id::default(), &[], 0),
        &[code],
    )
    .unwrap()[0];
    let tx = prepare(
        &l,
        &alice,
        Action::CreateToken {
            name: "Gold".into(),
            symbol: "GOLD".into(),
            decimals: 0,
            supply: Amount(1_000),
        },
    );
    l.seal(&v, vec![tx]).unwrap();
    let tx = prepare(
        &l,
        &alice,
        deploy(
            "claim_code",
            Kind::Account,
            format!("LOAD r0 priv0\nPOSEIDON\nASSERT r0 {digest}\nWRITE 1\nHALT\n"),
        ),
    );
    let (_, r) = l.seal(&v, vec![tx]).unwrap();
    let gate = r[0].output.unwrap();
    // The contract names the template by constants, so a caller cannot
    // substitute a template that accepts anything. It pays one claim.
    let [high, low] = id_words(gate);
    let source = format!(
        "SLOAD r0 0\nEQ r0 r0 0\nREQUIRE r0\nACELL r1 0 {high} {low} 0\nREQUIRE r1\nSSTORE 0 1\nPAY 1 100 0\nEMIT r1\nHALT\n"
    );
    let tx = prepare(&l, &alice, deploy("claim", Kind::Contract, source));
    let (_, r) = l.seal(&v, vec![tx]).unwrap();
    let claim = r[0].output.unwrap();
    let holder = state_proof::contract_account(claim);
    let tx = prepare(&l, &alice, send(holder, 100, "GOLD"));
    l.seal(&v, vec![tx]).unwrap();
    for to in [&bob, &carol] {
        let tx = prepare(&l, &alice, send(wallet(to), UNIT, NATIVE));
        l.seal(&v, vec![tx]).unwrap();
    }

    // Before any proof the cell reads as 0 and the claim fails.
    let tx = prepare(&l, &bob, invoke(claim, &[], vec![]));
    let (_, r) = l.seal(&v, vec![tx]).unwrap();
    assert!(
        matches!(&r[0].status, Status::Failed(reason) if reason.contains("requirement failed")),
        "{:?}",
        r[0].status
    );
    // A wrong code cannot produce a proof. The right one sets only bob's cell.
    assert!(prove(&l, &bob, gate, vec![], &[code + 1]).is_err());
    let tx = prove(&l, &bob, gate, vec![], &[code]).unwrap();
    let (_, r) = l.seal(&v, vec![tx]).unwrap();
    assert!(r[0].succeeded(), "{:?}", r[0].status);
    assert_eq!(l.slot(gate, wallet(&bob), 0).unwrap(), 1);
    assert_eq!(l.slot(gate, wallet(&carol), 0).unwrap(), 0);
    let tx = prepare(&l, &bob, invoke(claim, &[], vec![]));
    let (_, r) = l.seal(&v, vec![tx]).unwrap();
    assert!(r[0].succeeded(), "{:?}", r[0].status);
    assert_eq!(r[0].events, vec![Amount(1)]);
    assert_eq!(l.balance(wallet(&bob), "GOLD").unwrap(), 100);
    assert_eq!(l.balance(holder, "GOLD").unwrap(), 0);
    let tx = prepare(&l, &bob, invoke(claim, &[], vec![]));
    let (_, r) = l.seal(&v, vec![tx]).unwrap();
    assert!(!r[0].succeeded());

    // A shared template keeps one set of cells that any caller's proof updates.
    let tx = prepare(
        &l,
        &alice,
        deploy(
            "tally",
            Kind::Shared,
            "READ r0\nACCUMULATE r0 pub0\nWRITE r0\nHALT\n".into(),
        ),
    );
    let (_, r) = l.seal(&v, vec![tx]).unwrap();
    let tally = r[0].output.unwrap();
    let tx = prove(&l, &carol, tally, vec![5], &[]).unwrap();
    let (_, r) = l.seal(&v, vec![tx]).unwrap();
    assert!(r[0].succeeded(), "{:?}", r[0].status);

    // Each instruction finds only cells of its own template kind, even when
    // a caller names the zero address that holds shared cells as an account.
    let source = "ACELL r0 0 arg0 arg1 0\nACELL r1 1 arg0 arg1 0\nSCELL r2 arg0 arg1 0\nEMIT r0\nEMIT r1\nEMIT r2\nHALT\n";
    let tx = prepare(&l, &alice, deploy("probe", Kind::Contract, source.into()));
    let (_, r) = l.seal(&v, vec![tx]).unwrap();
    let probe = r[0].output.unwrap();
    let read = |l: &mut Ledger, template: Id, other: Id| -> Vec<u128> {
        let tx = prepare(l, &bob, invoke(probe, &id_words(template), vec![other]));
        let (_, r) = l.seal(&v, vec![tx]).unwrap();
        assert!(r[0].succeeded(), "{:?}", r[0].status);
        r[0].events.iter().map(|value| value.0).collect()
    };
    assert_eq!(read(&mut l, gate, wallet(&carol)), vec![1, 0, 0]);
    assert_eq!(read(&mut l, tally, Id::default()), vec![0, 0, 5]);

    for height in 1..=l.head().unwrap().height {
        observer.accept(&l.block(height).unwrap().unwrap()).unwrap();
    }
    assert_eq!(observer.head().unwrap(), l.head().unwrap());
}

#[test]
fn pending_transactions_survive_blocks_until_included_used_or_expired() {
    let tmp = tempdir().unwrap();
    let (v, alice, bob) = (key(1), key(2), key(3));
    let g = genesis(std::slice::from_ref(&v), &alice);
    let mut l = Ledger::initialize(&tmp.path().join("node.db"), g).unwrap();
    let head = l.head().unwrap().height;
    let signed = |l: &Ledger, nonce: u64, expires: u64, amount: u128| {
        let mut i = intent(l, wallet(&alice), send(wallet(&bob), amount, NATIVE));
        i.nonce = nonce;
        i.expires = expires;
        l.prove_transaction(i, &[&alice], &[], &[]).unwrap()
    };
    let short = signed(&l, 0, head + 1, 1);
    let later = signed(&l, 1, head + 10, 2);
    assert!(l.enqueue(&signed(&l, 0, head, 3)).is_err());
    let mut foreign = intent(&l, wallet(&alice), send(wallet(&bob), 3, NATIVE));
    foreign.chain = Id([7; 32]);
    assert!(l.prove_transaction(foreign, &[&alice], &[], &[]).is_err());
    l.enqueue(&short).unwrap();
    l.enqueue(&later).unwrap();
    assert_eq!(l.next_nonce(wallet(&alice)).unwrap(), 2);

    // A block without either transaction keeps the later one and expires the other.
    l.seal(&v, vec![]).unwrap();
    let pending = l.pending().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].intent.nonce, 1);
    assert!(l.enqueue(&short).is_err());

    // Nonce 1 arrived first. The proposer orders a sender's transactions by
    // nonce, so one block includes both.
    l.enqueue(&signed(&l, 0, head + 10, 5)).unwrap();
    let first = finalize(&mut l, &v);
    assert_eq!(first.transactions.len(), 2);
    assert_eq!(first.transactions[0].intent.nonce, 0);
    assert_eq!(first.transactions[1].intent.nonce, 1);
    assert!(l.pending().unwrap().is_empty());
    assert_eq!(l.balance(wallet(&bob), NATIVE).unwrap(), 7);
}

#[test]
fn an_exported_batch_spans_blocks_with_consecutive_nonces() {
    let tmp = tempdir().unwrap();
    let (v, alice, bob) = (key(1), key(2), key(3));
    let g = genesis(std::slice::from_ref(&v), &alice);
    let mut l = Ledger::initialize(&tmp.path().join("node.db"), g).unwrap();
    let transfers = |count: usize| -> Vec<(usize, Action, u64)> {
        (0..count)
            .map(|_| (0, send(wallet(&bob), 1, NATIVE), 21_000))
            .collect()
    };
    let signers = std::slice::from_ref(&alice);
    let options = |limit| ledger::BatchOptions {
        lifetime: 64,
        limit,
        fee_cap: None,
    };
    // A batch for one submission holds at most one block of transactions.
    assert!(
        l.sign_actions(
            signers,
            transfers(MAX_BLOCK_TXS + 1),
            options(MAX_BLOCK_TXS)
        )
        .is_err()
    );
    let batch = l
        .sign_actions(signers, transfers(1_100), options(100_000))
        .unwrap();
    assert_eq!(batch.len(), 1_100);
    assert!(
        batch
            .iter()
            .enumerate()
            .all(|(i, tx)| tx.intent.nonce == i as u64)
    );
    // Submitted in parts, the export finalizes in order.
    l.enqueue_batch(&batch[..600]).unwrap();
    assert_eq!(finalize(&mut l, &v).transactions.len(), 600);
    l.enqueue_batch(&batch[600..]).unwrap();
    assert_eq!(finalize(&mut l, &v).transactions.len(), 500);
    assert_eq!(l.balance(wallet(&bob), NATIVE).unwrap(), 1_100);
}

#[test]
fn ml_dsa_signatures_pay_for_their_extra_cost() {
    let tmp = tempdir().unwrap();
    let (v, ml) = (key(1), key(2));
    let small = SigningKey::from_seed_with(Scheme::FnDsa512, &[3; 32]);
    let g = genesis(std::slice::from_ref(&v), &ml);
    let mut l = Ledger::initialize(&tmp.path().join("node.db"), g).unwrap();
    l.seal(
        &v,
        vec![prepare(&l, &ml, send(wallet(&small), 10 * UNIT, NATIVE))],
    )
    .unwrap();
    let transfer = |l: &Ledger, from: &SigningKey, gas_limit: u64| {
        let mut i = intent(l, wallet(from), send(wallet(&v), 1, NATIVE));
        i.gas_limit = gas_limit;
        l.prove_transaction(i, &[from], &[], &[]).unwrap()
    };
    // A transfer's 21,000 gas covers one FN-DSA-512 signature only.
    let head = l.head().unwrap();
    assert!(l.seal(&v, vec![transfer(&l, &ml, 21_000)]).is_err());
    assert_eq!(l.head().unwrap(), head);
    let (_, receipts) = l.seal(&v, vec![transfer(&l, &small, 21_000)]).unwrap();
    assert_eq!(receipts[0].gas_used, 21_000);
    let tx = transfer(&l, &ml, 21_000 + ML_DSA_SIGNATURE_GAS);
    assert_eq!(tx.signature_gas(), ML_DSA_SIGNATURE_GAS);
    let (_, receipts) = l.seal(&v, vec![tx]).unwrap();
    assert_eq!(receipts[0].gas_used, 21_000 + ML_DSA_SIGNATURE_GAS);
}

#[test]
fn retained_history_keeps_certified_headers_and_merkle_paths() {
    let tmp = tempdir().unwrap();
    let (v, alice, bob) = (key(1), key(2), key(3));
    let g = genesis(std::slice::from_ref(&v), &alice);
    let mut l = Ledger::initialize(&tmp.path().join("node.db"), g.clone()).unwrap();
    let mut observer = Ledger::initialize(&tmp.path().join("observer.db"), g).unwrap();
    assert!(observer.retain_blocks(0).is_err());
    observer.retain_blocks(2).unwrap();
    // These expire with the next block, so their receipts go when it does.
    let brief = |l: &Ledger, action: Action| {
        let mut i = intent(l, wallet(&alice), action);
        i.expires = l.head().unwrap().height + 1;
        l.prove_transaction(i, &[&alice], &[], &[]).unwrap()
    };
    for symbol in ["AAA", "BBB"] {
        let tx = brief(
            &l,
            Action::CreateToken {
                name: symbol.into(),
                symbol: symbol.into(),
                decimals: 0,
                supply: Amount(100_000),
            },
        );
        l.seal(&v, vec![tx]).unwrap();
    }
    let mut receipts = Vec::new();
    for action in [
        send(wallet(&bob), UNIT, NATIVE),
        send(wallet(&bob), 500, "AAA"),
        send(wallet(&bob), 700, "BBB"),
    ] {
        let tx = brief(&l, action);
        let (block, r) = l.seal(&v, vec![tx]).unwrap();
        let stored = l.block(block.header.height).unwrap().unwrap();
        assert_eq!(
            serde_json::to_vec(&stored).unwrap(),
            serde_json::to_vec(&block).unwrap()
        );
        receipts.extend(r);
    }
    assert_eq!(l.balance(wallet(&bob), "AAA").unwrap(), 500);
    assert_eq!(l.balance(wallet(&bob), "BBB").unwrap(), 700);
    for symbol in ["AAA", "BBB"] {
        assert_eq!(
            l.balance(wallet(&alice), symbol).unwrap() + l.balance(wallet(&bob), symbol).unwrap(),
            100_000
        );
    }
    for height in 1..=l.head().unwrap().height {
        observer.accept(&l.block(height).unwrap().unwrap()).unwrap();
    }
    drop(observer);
    let mut observer = Ledger::open(&tmp.path().join("observer.db")).unwrap();
    let first = l.block(1).unwrap().unwrap();
    let first_id = first.transactions[0].intent.id().unwrap();
    assert!(observer.block(0).unwrap().is_some());
    assert!(observer.block(1).unwrap().is_none());
    assert!(observer.receipt(first_id).unwrap().is_none());
    let last = receipts.last().unwrap();
    assert!(observer.receipt(last.hash).unwrap().is_some());
    assert!(
        observer
            .block(l.head().unwrap().height - 1)
            .unwrap()
            .is_some()
    );
    // A window also drops certificates that do not hand off the committee.
    observer.accept(&first).unwrap();
    assert!(observer.path(1, ledger::token_key("AAA"), false).is_err());
    let head = l.head().unwrap();
    let path = observer
        .path(head.height, ledger::token_key("AAA"), false)
        .unwrap();
    assert!(path.verify(head.state_root).unwrap().is_some());
    for height in [head.height - 1, head.height] {
        let root = l.block(height).unwrap().unwrap().header.state_root;
        let path = observer
            .path(height, ledger::balance_key(wallet(&bob), 1), false)
            .unwrap();
        assert!(path.verify(root).unwrap().is_some());
    }
    assert_eq!(observer.light_checkpoint().unwrap().header, head);
    assert_eq!(observer.head().unwrap(), head);

    // An archive can start to forget at any time.
    l.retain_blocks(1).unwrap();
    assert!(l.block(0).unwrap().is_some());
    assert!(l.block(head.height - 1).unwrap().is_none());
    assert!(l.block(head.height).unwrap().is_some());
    assert!(l.receipt(receipts[1].hash).unwrap().is_none());
    assert_eq!(l.receipt(last.hash).unwrap().as_ref(), Some(last));
    let tx = prepare(&l, &alice, send(wallet(&bob), 1, "AAA"));
    let (block, r) = l.seal(&v, vec![tx]).unwrap();
    assert!(l.receipt(last.hash).unwrap().is_none());
    observer.accept(&block).unwrap();
    // This one has not expired. Its receipt outlives its block.
    let tx = brief(&l, send(wallet(&bob), 2, "AAA"));
    l.seal(&v, vec![tx]).unwrap();
    assert!(l.block(block.header.height).unwrap().is_none());
    assert_eq!(l.receipt(r[0].hash).unwrap().as_ref(), r.first());
}

#[test]
fn ledger_commits_only_valid_transactions_and_preserves_historical_paths() {
    let tmp = tempdir().unwrap();
    let path = tmp.path().join("chain.db");
    let (validator, alice, bob) = (key(1), key(2), key(3));
    let mut l =
        Ledger::initialize(&path, genesis(std::slice::from_ref(&validator), &alice)).unwrap();
    let a = wallet(&alice);
    let b = wallet(&bob);
    let tx = prepare(&l, &alice, send(b, 2 * UNIT, NATIVE));
    assert!(tx.approvals[0].public_key.is_some());
    let (_, r) = l.seal(&validator, vec![tx.clone()]).unwrap();
    assert_eq!(l.balance(b, NATIVE).unwrap(), 2 * UNIT);
    assert_eq!(
        l.balance(a, NATIVE).unwrap(),
        SUPPLY - 2 * UNIT - r[0].fee.0
    );
    assert_eq!(l.token(NATIVE).unwrap().supply.0, SUPPLY - r[0].burned.0);
    assert!(l.seal(&validator, vec![tx]).is_err());

    let root = l.head().unwrap();
    let absent = l
        .path(0, ledger::balance_key(b, NATIVE_ASSET), false)
        .unwrap();
    assert!(
        absent
            .verify(l.block(0).unwrap().unwrap().header.state_root)
            .unwrap()
            .is_none()
    );
    let present = l
        .path(1, ledger::balance_key(b, NATIVE_ASSET), false)
        .unwrap();
    assert_eq!(
        decode::<Amount>(present.verify(root.state_root).unwrap().unwrap()).unwrap(),
        Amount(2 * UNIT)
    );
    assert!(present.verify(root.registry_root).is_err());

    let mut tx = prepare(&l, &alice, send(b, UNIT, NATIVE));
    assert!(tx.approvals[0].public_key.is_none());
    let key_id = public(&alice);
    let key_path = l.path(1, ledger::signer_key(key_id), false).unwrap();
    let key: crt_zkvm::auth::PublicKey =
        decode(key_path.verify(root.state_root).unwrap().unwrap()).unwrap();
    assert_eq!(key.id(), key_id);
    // Any change to the signed intent invalidates its authorization.
    tx.intent.action = send(b, UNIT + 1, NATIVE);
    assert!(l.seal(&validator, vec![tx]).is_err());
    assert_eq!(l.head().unwrap(), root);
    assert_eq!(l.receipt(r[0].hash).unwrap().unwrap().height, 1);
    let persisted = Ledger::open(&path).unwrap();
    assert_eq!(persisted.head().unwrap(), root);
    assert_eq!(persisted.account(a).unwrap().nonce, 1);
}

#[test]
fn token_registry_deploy_call_and_multisig_policy_are_persistent() {
    let tmp = tempdir().unwrap();
    let (v, a, b, c) = (key(1), key(2), key(3), key(4));
    let mut l = Ledger::initialize(
        &tmp.path().join("chain.db"),
        genesis(std::slice::from_ref(&v), &a),
    )
    .unwrap();
    let tx = prepare(
        &l,
        &a,
        Action::CreateToken {
            name: "Test token".into(),
            symbol: "TEST".into(),
            decimals: 6,
            supply: Amount(10_000_000),
        },
    );
    l.seal(&v, vec![tx]).unwrap();
    let tx = prepare(&l, &a, send(wallet(&b), 1_230_000, "TEST"));
    l.seal(&v, vec![tx]).unwrap();
    assert_eq!(l.balance(wallet(&b), "TEST").unwrap(), 1_230_000);
    assert_eq!(l.balance(wallet(&a), "TEST").unwrap(), 8_770_000);

    let callee = l
        .templates()
        .unwrap()
        .into_iter()
        .find(|t| t.name == "field_add")
        .unwrap();
    let code = format!(
        "TEMPLATE_CALL {}\nREAD r0\nMUL r0 r0 r0\nWRITE r0\nWRITE 1 r0\nHALT\n",
        callee.id
    );
    let tx = prepare(
        &l,
        &a,
        Action::Deploy {
            name: "square_sum".into(),
            version: 1,
            kind: Kind::Account,
            source: code,
        },
    );
    let (_, r) = l.seal(&v, vec![tx]).unwrap();
    let id = r[0].output.unwrap();
    let tx = prepare(
        &l,
        &a,
        Action::Call {
            template: id,
            slot: 1,
            public: vec![2, 3],
            outputs: Vec::new(),
        },
    );
    l.seal(&v, vec![tx]).unwrap();
    assert_eq!(l.slot(id, wallet(&a), 1).unwrap(), 25);
    assert_eq!(l.slot(id, wallet(&a), 2).unwrap(), 25);
    assert_eq!(l.slot(id, wallet(&b), 1).unwrap(), 0);
    let root = l.head().unwrap().registry_root;
    let entry = l.path(l.head().unwrap().height, id, true).unwrap();
    assert!(entry.verify(root).unwrap().is_some());

    let private_range = l
        .templates()
        .unwrap()
        .into_iter()
        .find(|t| t.name == "private_range")
        .unwrap();
    let mut keys = vec![public(&b), public(&c)];
    keys.sort();
    let tx = prepare(
        &l,
        &a,
        Action::SetPolicy {
            policy: Some(Policy {
                keys,
                threshold: 2,
                template: Some(private_range.id),
            }),
        },
    );
    l.seal(&v, vec![tx]).unwrap();
    let i = intent(&l, wallet(&a), send(wallet(&b), UNIT, NATIVE));
    assert!(l.prove_transaction(i.clone(), &[&b], &[], &[7]).is_err());
    assert!(
        l.prove_transaction(i.clone(), &[&b, &c], &[], &[65_536])
            .is_err()
    );
    let tx = l.prove_transaction(i, &[&c, &b], &[], &[7]).unwrap();
    l.seal(&v, vec![tx]).unwrap();
    assert_eq!(l.balance(wallet(&b), NATIVE).unwrap(), UNIT);
}

#[test]
fn validators_and_light_client_agree_on_finalized_roots() {
    let tmp = tempdir().unwrap();
    let validators = [key(1), key(2), key(3), key(4)];
    let sender = key(5);
    let g = genesis(&validators, &sender);
    let mut nodes = (0..4)
        .map(|i| Ledger::initialize(&tmp.path().join(format!("node{i}.db")), g.clone()).unwrap())
        .collect::<Vec<_>>();
    let light = LightClient::new(g.clone()).unwrap();
    assert_eq!(light.header, nodes[0].head().unwrap());
    let b = wallet(&key(6));
    let c = wallet(&key(7));
    let mut payment_batch = Vec::new();
    for (nonce, to) in [b, c].into_iter().enumerate() {
        let mut i = intent(&nodes[0], wallet(&sender), send(to, 7 * UNIT, NATIVE));
        i.nonce = nonce as u64;
        let tx = nodes[0].prove_transaction(i, &[&sender], &[], &[]).unwrap();
        payment_batch.push(tx);
    }
    let mut invalid = payment_batch[1].clone();
    invalid.intent.nonce += 1;
    assert!(
        nodes[0]
            .enqueue_batch(&[payment_batch[0].clone(), invalid])
            .is_err()
    );
    assert!(nodes[0].pending().unwrap().is_empty());
    let accepted = nodes[0].enqueue_batch(&payment_batch).unwrap();
    assert_eq!(accepted.len(), 2);
    assert_eq!(nodes[0].enqueue_batch(&payment_batch).unwrap(), accepted);
    assert_eq!(nodes[0].pending().unwrap().len(), 2);
    let proposal = nodes[0]
        .propose(&validators[0], 0, g.timestamp + 1, None)
        .unwrap();
    assert_eq!(proposal.block.transactions.len(), 2);
    let mut prevotes = Vec::new();
    for i in 0..3 {
        prevotes.push(nodes[i].prevote(&validators[i], &proposal).unwrap());
    }
    let mut alternate = proposal.clone();
    alternate.block.header.time += 1;
    alternate.block.proposal = Some(Approval::new(
        &validators[0],
        alternate.block.header.proposal_message().unwrap(),
    ));
    alternate.approval = Approval::new(
        &validators[0],
        RoundProposal::message(0, &alternate.block, None).unwrap(),
    );
    assert!(nodes[0].prevote(&validators[0], &alternate).is_err());

    // One validator locks the block before the round-zero leader becomes unavailable.
    prevotes.sort_by_key(|v| v.key);
    let request = PrecommitRequest {
        proposal: proposal.clone(),
        prevotes: PrevoteCertificate {
            round: 0,
            votes: prevotes,
        },
    };
    nodes[0].precommit(&validators[0], &request).unwrap();
    let locked = Ledger::open(&tmp.path().join("node0.db"))
        .unwrap()
        .locked()
        .unwrap()
        .unwrap();

    // A fresh value without a justification cannot override that lock.
    let fresh = nodes[1]
        .propose(&validators[1], 1, g.timestamp + 2, None)
        .unwrap();
    assert!(nodes[0].prevote(&validators[0], &fresh).is_err());

    // The next leader re-proposes the justified block and obtains a finality certificate.
    let carry = nodes[2]
        .propose(&validators[2], 2, g.timestamp + 3, Some(locked))
        .unwrap();
    assert_eq!(carry.block.header, proposal.block.header);
    let mut votes = Vec::new();
    for i in 0..3 {
        votes.push(nodes[i].prevote(&validators[i], &carry).unwrap());
    }
    votes.sort_by_key(|v| v.key);
    let request = PrecommitRequest {
        proposal: carry,
        prevotes: PrevoteCertificate { round: 2, votes },
    };
    let mut cert = Vec::new();
    for i in 0..3 {
        cert.push(nodes[i].precommit(&validators[i], &request).unwrap());
    }
    cert.sort_by_key(|v| v.key);
    let mut block = request.proposal.block;
    block.final_round = Some(2);
    block.certificate = cert[..2].to_vec();
    assert!(nodes[3].accept(&block).is_err());
    block.certificate = cert;
    let mut altered = block.clone();
    altered.transactions.swap(0, 1);
    assert!(nodes[0].accept(&altered).is_err());
    assert_eq!(nodes[0].head().unwrap(), light.header);
    nodes[2] = Ledger::open(&tmp.path().join("node2.db")).unwrap();
    CertifiedHeader::try_from(&block)
        .unwrap()
        .verify(&light.header, &g, &light.committee)
        .unwrap();
    for node in &mut nodes {
        node.accept(&block).unwrap();
        node.accept(&block).unwrap();
        assert_eq!(node.head().unwrap(), block.header);
        assert_eq!(node.balance(b, NATIVE).unwrap(), 7 * UNIT);
        assert_eq!(node.balance(c, NATIVE).unwrap(), 7 * UNIT);
    }
}

#[test]
fn stored_blocks_round_trip_reject_corruption_and_refuse_old_schemas() {
    let tmp = tempdir().unwrap();
    let validator = key(1);
    let owner = key(2);
    let genesis = genesis(std::slice::from_ref(&validator), &owner);
    let path = tmp.path().join("chain.db");
    let mut node = Ledger::initialize(&path, genesis.clone()).unwrap();
    let tx = prepare(&node, &owner, send(wallet(&key(3)), UNIT, NATIVE));
    let (block, receipts) = node.seal(&validator, vec![tx]).unwrap();
    drop(node);
    let node = Ledger::open(&path).unwrap();
    let stored = node.block(1).unwrap().unwrap();
    assert_eq!(encode(&stored).unwrap(), encode(&block).unwrap());
    assert_eq!(
        node.receipt(receipts[0].hash).unwrap().unwrap(),
        receipts[0]
    );
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute(
        "UPDATE blocks SET bytes=substr(bytes,1,length(bytes)-1) WHERE height=1",
        [],
    )
    .unwrap();
    assert!(node.block(1).is_err());
    db.execute("UPDATE receipts SET bytes=x'00'", []).unwrap();
    assert!(node.receipt(receipts[0].hash).is_err());

    let old = tmp.path().join("old.db");
    drop(Ledger::initialize(&old, genesis.clone()).unwrap());
    rusqlite::Connection::open(&old)
        .unwrap()
        .execute_batch("PRAGMA user_version=6;")
        .unwrap();
    assert!(Ledger::open(&old).is_err());
    assert!(Ledger::initialize(&old, genesis.clone()).is_err());

    // Neither a new chain nor a snapshot takes over another program's file.
    let foreign = tmp.path().join("foreign.db");
    rusqlite::Connection::open(&foreign)
        .unwrap()
        .execute_batch("CREATE TABLE notes (text);")
        .unwrap();
    assert!(Ledger::initialize(&foreign, genesis.clone()).is_err());
    assert!(Import::open(&foreign, genesis, 1).is_err());
}

#[test]
fn snapshot_import_joins_at_a_certified_head_and_follows_new_blocks() {
    let tmp = tempdir().unwrap();
    let (v, alice, bob) = (key(1), key(2), key(3));
    let g = genesis(std::slice::from_ref(&v), &alice);
    let mut a = Ledger::initialize(&tmp.path().join("a.db"), g.clone()).unwrap();
    let token = prepare(
        &a,
        &alice,
        Action::CreateToken {
            name: "Gold".into(),
            symbol: "GOLD".into(),
            decimals: 0,
            supply: Amount(1_000),
        },
    );
    a.seal(&v, vec![token]).unwrap();
    let deploy = prepare(
        &a,
        &alice,
        Action::Deploy {
            name: "escrow".into(),
            version: 1,
            kind: Kind::Contract,
            source: ESCROW.into(),
        },
    );
    let (_, r) = a.seal(&v, vec![deploy]).unwrap();
    let escrow = r[0].output.unwrap();
    let deposit = prepare(
        &a,
        &alice,
        Action::Invoke {
            contract: escrow,
            args: vec![Amount(0)],
            accounts: vec![],
            deposits: vec![Deposit {
                symbol: "GOLD".into(),
                amount: Amount(250),
            }],
        },
    );
    let (_, r) = a.seal(&v, vec![deposit]).unwrap();
    assert!(r[0].succeeded());
    let latest = |l: &Ledger| {
        let head = l.head().unwrap();
        let block = l.block(head.height).unwrap().unwrap();
        (head, CertifiedHeader::try_from(&block).unwrap())
    };
    let next_page = |l: &Ledger, import: &Import| {
        let (space, start) = import.wanted().unwrap();
        l.page(space, start).unwrap()
    };
    let committee = a.committee().unwrap();

    let path = tmp.path().join("b.db");
    let mut import = Import::open(&path, g.clone(), 3).unwrap();
    let (head, page) = next_page(&a, &import);
    let mut forged = page.clone();
    forged.entries.pop();
    assert!(import.page(&head, forged).is_err());
    import.page(&head, page).unwrap();
    // The source finalizes a block between the pages of the two trees.
    let tx = prepare(&a, &alice, send(wallet(&bob), UNIT, NATIVE));
    a.seal(&v, vec![tx]).unwrap();
    while import.wanted().is_some() {
        let (head, page) = next_page(&a, &import);
        import.page(&head, page).unwrap();
    }
    // Those pages lead to no certified header, so this is no ledger yet.
    let (head, certified) = latest(&a);
    assert!(!import.matches(&head));
    assert!(import.adopt(&certified, &committee).is_err());
    assert!(Ledger::open(&path).is_err());
    assert!(Ledger::initialize(&path, g.clone()).is_err());

    // The download continues later, but not with a peer that is behind it.
    assert!(Import::open(&path, g.clone(), 3).is_err());
    let mut import = Import::open(&path, g.clone(), 4).unwrap();
    let mut second = Import::open(&path, g.clone(), 4).unwrap();
    assert_eq!((import.wanted(), import.through()), (None, 3));
    let (_, changes) = a.changes(import.through()).unwrap();
    import.changes(&head, changes.clone()).unwrap();
    assert_eq!(import.through(), 4);
    assert!(import.changes(&head, changes.clone()).is_err());
    assert!(second.changes(&head, changes).is_err());
    let mut b = import.adopt(&certified, &committee).unwrap();
    assert_eq!(b.head().unwrap(), head);
    assert_eq!(b.balance(wallet(&alice), "GOLD").unwrap(), 750);
    assert_eq!(
        b.contract_value(escrow, Some(wallet(&alice)), 1).unwrap(),
        250
    );
    assert_eq!(b.tokens().unwrap(), a.tokens().unwrap());
    assert_eq!(b.templates().unwrap(), a.templates().unwrap());
    assert!(Import::open(&path, g, 4).is_err());
    let gold = ledger::token_key("GOLD");
    let path = b.path(head.height, gold, false).unwrap();
    assert!(path.verify(head.state_root).unwrap().is_some());
    assert!(b.path(0, gold, false).is_err());

    // The snapshot node replays the next block like any full node.
    let tx = prepare(&a, &alice, send(wallet(&bob), 5, NATIVE));
    let (block, _) = a.seal(&v, vec![tx]).unwrap();
    b.accept(&block).unwrap();
    assert_eq!(b.head().unwrap(), a.head().unwrap());
    assert_eq!(b.balance(wallet(&bob), NATIVE).unwrap(), UNIT + 5);
}

#[test]
fn a_damaged_database_stops_the_block_and_charges_nobody() {
    let tmp = tempdir().unwrap();
    let path = tmp.path().join("node.db");
    let (v, alice) = (key(1), key(2));
    let mut l = Ledger::initialize(&path, genesis(std::slice::from_ref(&v), &alice)).unwrap();
    let deploy = prepare(
        &l,
        &alice,
        Action::Deploy {
            name: "escrow".into(),
            version: 1,
            kind: Kind::Contract,
            source: ESCROW.into(),
        },
    );
    let (block, r) = l.seal(&v, vec![deploy]).unwrap();
    let call = Action::Invoke {
        contract: r[0].output.unwrap(),
        args: vec![Amount(1), Amount(0), Amount(0)],
        accounts: vec![],
        deposits: vec![],
    };
    let tx = prepare(&l, &alice, call);
    let removed = rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "DELETE FROM long_values WHERE instr(bytes, CAST('withdraw:' AS BLOB)) > 0",
            [],
        )
        .unwrap();
    assert_eq!(removed, 1);
    let error = l.seal(&v, vec![tx]).unwrap_err();
    assert!(format!("{error:#}").contains("damaged state database"));
    assert_eq!(l.head().unwrap(), block.header);
}
