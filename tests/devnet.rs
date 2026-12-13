use std::collections::BTreeMap;

use crt_zkvm::auth::SigningKey;
use crt_zkvm::{
    chain::{
        Action, Approval, CertifiedHeader, Genesis, Intent, Policy, PrecommitRequest,
        PrevoteCertificate, RoundProposal, Scope, SignedTx, Validator,
    },
    ledger::{self, Ledger},
    network::LightClient,
    types::{Amount, GWEI, Id, NATIVE, SUPPLY, UNIT, address, public},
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
        anchor: ledger.head().unwrap().anchor().unwrap(),
        sender,
        nonce: ledger.account(sender).unwrap().nonce,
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

#[test]
fn public_calls_execute_in_order_and_replay_on_an_independent_validator() {
    use ledger::PublicCall;
    let tmp = tempdir().unwrap();
    let v = key(1);
    let signers = [key(2)];
    let alice = &signers[0];
    let g = genesis(std::slice::from_ref(&v), alice);
    let mut l = Ledger::initialize(&tmp.path().join("node.db"), g.clone()).unwrap();
    let mut observer = Ledger::initialize(&tmp.path().join("observer.db"), g).unwrap();
    let deploy = prepare(
        &l,
        alice,
        Action::Deploy {
            name: "counter".into(),
            version: 1,
            scope: Scope::Shared,
            source: include_str!("../examples/counter.shera").into(),
        },
    );
    let (block, receipts) = l.seal(&v, vec![deploy]).unwrap();
    observer.accept(&block).unwrap();
    let id = receipts[0].output.unwrap();
    let increment = |n| PublicCall {
        signer: 0,
        slot: 2,
        public: vec![n],
    };
    let batch = l
        .prepare_public_calls(id, &signers, vec![increment(5), increment(7)])
        .unwrap();
    assert_eq!(l.slot(id, wallet(alice), 2).unwrap(), 0);
    assert_eq!(batch[1].intent.nonce, batch[0].intent.nonce + 1);
    let mut forged = batch[0].clone();
    if let Action::Call { outputs, .. } = &mut forged.intent.action {
        outputs[0] += 1;
    }
    assert!(l.enqueue(&forged).is_err());
    forged.approvals = vec![Approval::new(alice, forged.authorization().unwrap())];
    assert!(
        l.seal(&v, vec![forged])
            .unwrap_err()
            .to_string()
            .contains("output mismatch")
    );
    assert!(
        l.seal(&v, vec![batch[1].clone(), batch[0].clone()])
            .is_err()
    );
    let private = l
        .templates()
        .unwrap()
        .into_iter()
        .find(|t| t.private > 0)
        .unwrap();
    assert!(
        l.prepare_public_calls(private.id, &signers, vec![increment(0)])
            .is_err()
    );
    let mut wrong = batch[0].clone();
    wrong.intent.action = Action::Call {
        template: private.id,
        slot: 0,
        public: vec![],
        outputs: vec![1],
    };
    wrong.approvals = vec![Approval::new(alice, wrong.authorization().unwrap())];
    assert!(l.enqueue(&wrong).is_err());
    assert!(l.seal(&v, vec![wrong]).is_err());
    let (block, receipts) = l.seal(&v, batch.clone()).unwrap();
    assert_eq!(receipts.len(), 2);
    let stored = l.block(block.header.height).unwrap().unwrap();
    assert_eq!(
        serde_json::to_vec(&stored).unwrap(),
        serde_json::to_vec(&block).unwrap()
    );
    observer.accept(&block).unwrap();
    assert_eq!(l.head().unwrap(), observer.head().unwrap());
    assert_eq!(observer.slot(id, wallet(alice), 2).unwrap(), 12);
    assert!(l.enqueue_batch(&batch).is_err());
    let batch = l
        .prepare_public_calls(id, &signers, (0..33).map(|_| increment(1)).collect())
        .unwrap();
    assert!(batch.iter().all(|t| t.approvals[0].public_key.is_none()));
    let mut corrupt = batch.clone();
    corrupt[32].approvals = corrupt[0].approvals.clone();
    assert!(l.enqueue_batch(&corrupt).is_err());
    assert!(l.pending().unwrap().is_empty());
    assert_eq!(l.enqueue_batch(&batch).unwrap().len(), 33);
    assert!(l.enqueue_batch(&corrupt).is_err());
    let (block, _) = l.seal(&v, batch).unwrap();
    observer.accept(&block).unwrap();
    assert_eq!(observer.slot(id, wallet(alice), 2).unwrap(), 45);
    let mut keys = vec![public(alice), public(&key(5))];
    keys.sort();
    let policy = prepare(
        &l,
        alice,
        Action::SetPolicy {
            policy: Some(Policy {
                keys,
                threshold: 2,
                template: None,
            }),
        },
    );
    l.seal(&v, vec![policy]).unwrap();
    assert!(
        l.prepare_public_calls(id, &signers, vec![increment(1)])
            .is_err()
    );
}

#[test]
fn legacy_genesis_cannot_enable_public_execution() {
    use crt_zkvm::chain::{ActionProof, LEGACY_VERSION};
    let tmp = tempdir().unwrap();
    let v = key(1);
    let alice = key(2);
    let mut g = genesis(std::slice::from_ref(&v), &alice);
    g.protocol = LEGACY_VERSION;
    let mut l = Ledger::initialize(&tmp.path().join("legacy.db"), g).unwrap();
    let id = l
        .templates()
        .unwrap()
        .into_iter()
        .find(|t| t.name == "field_add")
        .unwrap()
        .id;
    let normal = prepare(
        &l,
        &alice,
        Action::Call {
            template: id,
            slot: 0,
            public: vec![1, 2],
            outputs: vec![],
        },
    );
    let mut wrong = normal.clone();
    wrong.action_proof = ActionProof::PublicExecution;
    wrong.approvals =
        vec![Approval::new(&alice, wrong.authorization().unwrap()).with_public_key(&alice)];
    assert!(l.enqueue(&wrong).is_err());
    assert!(l.seal(&v, vec![wrong]).is_err());
    let (block, _) = l.seal(&v, vec![normal]).unwrap();
    assert_eq!(block.header.protocol, LEGACY_VERSION);
}

#[test]
fn token_pool_conserves_assets_enforces_limits_and_replays() {
    use crt_zkvm::{amm::Asset, ledger::SwapOrder};
    let tmp = tempdir().unwrap();
    let (v, alice, bob) = (key(1), key(2), key(3));
    let g = genesis(std::slice::from_ref(&v), &alice);
    let mut l = Ledger::initialize(&tmp.path().join("pool.db"), g.clone()).unwrap();
    let mut observer = Ledger::initialize(&tmp.path().join("observer.db"), g).unwrap();
    assert!(observer.retain_blocks(0).is_err());
    observer.retain_blocks(2).unwrap();
    let asset = |symbol: &str, n| Asset {
        symbol: symbol.into(),
        amount: Amount(n),
    };
    for symbol in ["AAA", "BBB"] {
        let tx = prepare(
            &l,
            &alice,
            Action::CreateToken {
                name: symbol.into(),
                symbol: symbol.into(),
                decimals: 0,
                supply: Amount(100_000),
            },
        );
        l.seal(&v, vec![tx]).unwrap();
    }
    for action in [
        send(wallet(&bob), UNIT, NATIVE),
        send(wallet(&bob), 500, "AAA"),
    ] {
        let tx = prepare(&l, &alice, action);
        l.seal(&v, vec![tx]).unwrap();
    }
    let open = prepare(
        &l,
        &alice,
        Action::OpenPool {
            a: asset("AAA", 30_000),
            b: asset("BBB", 40_000),
        },
    );
    let (_, receipts) = l.seal(&v, vec![open]).unwrap();
    let pool = receipts[0].output.unwrap();
    let start = l.pool(pool).unwrap();
    assert_eq!(start.quote(&asset("AAA", 100)).unwrap(), asset("BBB", 132));
    assert!(start.quote(&asset("AAA", u128::MAX)).is_err());
    assert!(start.quote(&asset("CCC", 1)).is_err());
    let rejected = [
        Action::ClosePool { pool },
        Action::Swap {
            pool,
            input: asset("AAA", 100),
            min_out: Amount(133),
        },
        Action::Swap {
            pool,
            input: asset("AAA", 501),
            min_out: Amount(1),
        },
    ];
    for action in rejected {
        let tx = prepare(&l, &bob, action);
        assert!(l.seal(&v, vec![tx]).is_err());
        assert_eq!(l.pool(pool).unwrap(), start);
        assert_eq!(l.account(wallet(&bob)).unwrap().nonce, 0);
    }
    let orders = vec![
        SwapOrder {
            signer: 0,
            input: asset("AAA", 100),
            min_out: Amount(132),
        },
        SwapOrder {
            signer: 0,
            input: asset("BBB", 100),
            min_out: Amount(75),
        },
    ];
    let batch = l
        .prepare_swaps(pool, std::slice::from_ref(&bob), orders)
        .unwrap();
    let (swaps, receipts) = l.seal(&v, batch).unwrap();
    let stored = l.block(swaps.header.height).unwrap().unwrap();
    assert_eq!(
        serde_json::to_vec(&stored).unwrap(),
        serde_json::to_vec(&swaps).unwrap()
    );
    for r in &receipts {
        let saved = l.receipt(r.hash).unwrap().unwrap();
        assert_eq!(
            serde_json::to_vec(&saved).unwrap(),
            serde_json::to_vec(r).unwrap()
        );
    }
    assert_eq!(receipts[0].swap_output, Some(asset("BBB", 132)));
    assert_eq!(receipts[1].swap_output, Some(asset("AAA", 75)));
    let updated = l.pool(pool).unwrap();
    assert_eq!(updated.a.amount.0, 30_025);
    assert_eq!(updated.b.amount.0, 39_968);
    assert!(updated.a.amount.0 * updated.b.amount.0 >= 30_000 * 40_000);
    assert_eq!(l.balance(wallet(&bob), "AAA").unwrap(), 475);
    assert_eq!(l.balance(wallet(&bob), "BBB").unwrap(), 32);
    let close = prepare(&l, &alice, Action::ClosePool { pool });
    l.seal(&v, vec![close]).unwrap();
    assert!(l.pool(pool).unwrap().quote(&asset("AAA", 100)).is_err());
    let repeat = prepare(&l, &alice, Action::ClosePool { pool });
    assert!(l.seal(&v, vec![repeat]).is_err());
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
    assert!(observer.retain_blocks(10).is_err());
    assert!(observer.block(0).unwrap().is_some());
    assert!(observer.block(1).unwrap().is_none());
    assert!(observer.receipt(first_id).unwrap().is_none());
    assert!(observer.receipt(receipts[0].hash).unwrap().is_some());
    assert!(
        observer
            .block(l.head().unwrap().height - 1)
            .unwrap()
            .is_some()
    );
    observer.accept(&first).unwrap();
    let path = observer.path(1, ledger::token_key("AAA"), false).unwrap();
    assert!(path.verify(first.header.state_root).unwrap().is_some());
    assert_eq!(
        observer.light_checkpoint().unwrap().header,
        l.head().unwrap()
    );
    assert_eq!(observer.head().unwrap(), l.head().unwrap());
}

#[test]
fn ledger_commits_only_valid_proofs_and_preserves_historical_paths() {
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
    let absent = l.path(0, ledger::balance_key(b, NATIVE), false).unwrap();
    assert!(
        absent
            .verify(l.block(0).unwrap().unwrap().header.state_root)
            .unwrap()
            .is_none()
    );
    let present = l.path(1, ledger::balance_key(b, NATIVE), false).unwrap();
    assert_eq!(
        serde_json::from_slice::<Amount>(present.verify(root.state_root).unwrap().unwrap())
            .unwrap(),
        Amount(2 * UNIT)
    );
    assert!(present.verify(root.registry_root).is_err());

    let mut tx = prepare(&l, &alice, send(b, UNIT, NATIVE));
    assert!(tx.approvals[0].public_key.is_none());
    let key_id = public(&alice);
    let key_path = l.path(1, ledger::signer_key(key_id), false).unwrap();
    let key: crt_zkvm::auth::PublicKey =
        serde_json::from_slice(key_path.verify(root.state_root).unwrap().unwrap()).unwrap();
    assert_eq!(key.id(), key_id);
    if let crt_zkvm::chain::ActionProof::Transfer(ref mut p) = tx.action_proof {
        p.credit_after.0 += 1;
    }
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
            scope: Scope::Account,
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
        let tx = nodes[0]
            .prepare_transaction(i, &[&sender], &[], &[], true)
            .unwrap();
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
    assert!(proposal.block.transfer_proof.is_some());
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
fn compact_bodies_reject_corruption_and_legacy_databases_remain_writable() {
    let tmp = tempdir().unwrap();
    let validator = key(1);
    let owner = key(2);
    let genesis = genesis(std::slice::from_ref(&validator), &owner);
    for schema in [4, 5] {
        let path = tmp.path().join(format!("schema-{schema}.db"));
        drop(Ledger::initialize(&path, genesis.clone()).unwrap());
        let db = rusqlite::Connection::open(&path).unwrap();
        if schema == 4 {
            // Schema 4 genesis is identical, but an archive has no certificates table.
            db.execute_batch("DROP TABLE certificates; PRAGMA user_version=4;")
                .unwrap();
        }
        let mut node = Ledger::initialize(&path, genesis.clone()).unwrap();
        let tx = prepare(&node, &owner, send(wallet(&key(3)), UNIT, NATIVE));
        let (block, receipts) = node.seal(&validator, vec![tx]).unwrap();
        drop(node);
        let node = Ledger::open(&path).unwrap();
        let stored = node.block(1).unwrap().unwrap();
        assert_eq!(
            serde_json::to_vec(&stored).unwrap(),
            serde_json::to_vec(&block).unwrap()
        );
        assert!(node.receipt(receipts[0].hash).unwrap().is_some());
        let version: i32 = db
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, schema);
        if schema == 5 {
            db.execute(
                "UPDATE blocks SET bytes=substr(bytes,1,length(bytes)-1) WHERE height=1",
                [],
            )
            .unwrap();
            assert!(node.block(1).is_err());
            db.execute("UPDATE receipts SET bytes=x'00'", []).unwrap();
            assert!(node.receipt(receipts[0].hash).is_err());
        }
    }
}
