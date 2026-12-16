use std::collections::BTreeMap;

use crt_zkvm::{
    auth::SigningKey,
    chain::{
        Action, Block, CertifiedHeader, Genesis, Intent, Phase, PrecommitRequest,
        PrevoteCertificate, VERSION, Validator, scheme_gas,
    },
    ledger::Ledger,
    light::LightClient,
    staking::{StakeRules, possession_message},
    types::{Amount, GWEI, Id, NATIVE, SUPPLY, UNIT, address},
};

fn finish(nodes: &mut [Ledger], keys: &[SigningKey], time: u64) -> Block {
    let current = nodes[0].committee().unwrap();
    let height = nodes[0].head().unwrap().height + 1;
    let producer = current.leader(height, 0);
    let leader = keys
        .iter()
        .position(|k| k.verifying_key().id() == producer)
        .unwrap();
    let proposal = nodes[leader].propose(&keys[leader], 0, time, None).unwrap();
    let mut prevotes = Vec::new();
    for (l, k) in nodes.iter_mut().zip(keys) {
        if current.check_validator(k.verifying_key().id()).is_ok() {
            prevotes.push(l.prevote(k, &proposal).unwrap());
        }
    }
    prevotes.sort_by_key(|vote| vote.key);
    let request = PrecommitRequest {
        proposal,
        prevotes: PrevoteCertificate {
            round: 0,
            votes: prevotes,
        },
    };
    let mut cert = Vec::new();
    for (l, k) in nodes.iter_mut().zip(keys) {
        if current.check_validator(k.verifying_key().id()).is_ok() {
            cert.push(l.precommit(k, &request).unwrap());
        }
    }
    cert.sort_by_key(|vote| vote.key);
    let mut block = request.proposal.block;
    block.final_round = Some(0);
    block.certificate = cert;
    for l in nodes {
        l.accept(&block).unwrap();
    }
    block
}
fn queue(ledger: &mut Ledger, owner: &SigningKey, action: Action) -> Id {
    let sender = address(owner.verifying_key().id());
    let intent = Intent {
        chain: ledger.id(),
        sender,
        nonce: ledger.next_nonce(sender).unwrap(),
        expires: ledger.head().unwrap().height + 64,
        gas_limit: 41_000 + scheme_gas(owner.scheme()),
        fee_cap: Amount(GWEI),
        tip: Amount(0),
        action,
    };
    let tx = ledger
        .prove_transaction(intent, &[owner], &[], &[])
        .unwrap();
    ledger.enqueue(&tx).unwrap()
}

#[test]
fn bonded_key_enters_with_a_certified_epoch_and_withdraws_after_its_exit_delay() {
    let keys = [1, 2, 3, 4].map(|n| SigningKey::from_seed(&[n; 32]));
    let owner = SigningKey::from_seed(&[5; 32]);
    let sender = address(owner.verifying_key().id());
    let candidate = keys[3].verifying_key().id();
    let validators: Vec<_> = keys[..3]
        .iter()
        .map(|key| Validator::new(key.verifying_key().clone(), 100))
        .collect();
    let mut allocations: BTreeMap<_, _> = validators
        .iter()
        .map(|v| (address(v.key), Amount(100 * UNIT)))
        .collect();
    allocations.insert(sender, Amount(SUPPLY - 300 * UNIT));
    let genesis = Genesis {
        protocol: VERSION,
        chain_id: "stake-test".into(),
        timestamp: 100,
        block_millis: 1,
        validators,
        staking: Some(StakeRules {
            epoch_blocks: 2,
            minimum_bond: Amount(100 * UNIT),
            withdrawal_delay_ms: 30,
        }),
        allocations,
        maintenance: sender,
        faucet: None,
        faucet_limit: Amount(0),
    };
    let mut light = LightClient::new(genesis.clone()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut nodes = (0..4)
        .map(|i| Ledger::initialize(&dir.path().join(format!("n{i}.db")), genesis.clone()).unwrap())
        .collect::<Vec<_>>();
    let initial = nodes[0].committee().unwrap();
    let peer = Some("127.0.0.1:19004".parse().unwrap());
    let wrong = keys[3].sign(possession_message(
        nodes[0].id(),
        Id([42; 32]),
        candidate,
        peer,
    ));
    let bad = queue(
        &mut nodes[0],
        &owner,
        Action::Bond {
            validator_key: keys[3].verifying_key().clone(),
            amount: Amount(200 * UNIT),
            possession: wrong,
            peer,
        },
    );
    // A block proposer may select from any node's pool. Keep the invalid envelope on the first proposer.
    let first = finish(&mut nodes, &keys, 101);
    // A signed bond with a bad possession proof is included, charged and undone.
    let rejected = nodes[0].receipt(bad).unwrap().unwrap();
    assert!(!rejected.succeeded() && rejected.fee.0 > 0);
    assert_eq!(first.header.tx_count, 1);
    assert!(nodes[0].bond(candidate).unwrap().is_none());
    assert_eq!(nodes[0].committee().unwrap(), initial);

    let proposer = initial.leader(2, 0);
    let leader = keys
        .iter()
        .position(|k| k.verifying_key().id() == proposer)
        .unwrap();
    let possession = keys[3].sign(possession_message(
        nodes[leader].id(),
        sender,
        candidate,
        peer,
    ));
    let bonded = queue(
        &mut nodes[leader],
        &owner,
        Action::Bond {
            validator_key: keys[3].verifying_key().clone(),
            amount: Amount(200 * UNIT),
            possession,
            peer,
        },
    );
    let epoch = finish(&mut nodes, &keys, 102);
    assert!(nodes[0].receipt(bonded).unwrap().is_some());
    assert_eq!(epoch.header.validators, initial.id().unwrap());
    assert_ne!(epoch.header.next_validators, epoch.header.validators);
    assert_eq!(nodes[0].committee().unwrap().members.len(), 4);
    let first_cert = CertifiedHeader::try_from(&first).unwrap();
    light.committee = first_cert
        .verify(&light.header, &genesis, &light.committee)
        .unwrap();
    light.header = first.header;
    let mut certified = CertifiedHeader::try_from(&epoch).unwrap();
    let mut missing = certified.clone();
    missing.next_committee = None;
    assert!(
        missing
            .verify(&light.header, &genesis, &light.committee)
            .is_err()
    );
    light.committee = certified
        .verify(&light.header, &genesis, &light.committee)
        .unwrap();
    light.header = epoch.header;
    let next = light.committee.clone();
    assert_eq!(
        next.members
            .iter()
            .find(|v| v.key == candidate)
            .unwrap()
            .peer,
        peer
    );

    let leader = keys
        .iter()
        .position(|k| k.verifying_key().id() == next.leader(3, 0))
        .unwrap();
    queue(
        &mut nodes[leader],
        &owner,
        Action::Unbond {
            validator: candidate,
        },
    );
    let exit = finish(&mut nodes, &keys, 103);
    assert!(exit.certificate.iter().any(|a| a.key == candidate));
    let old_only = exit
        .certificate
        .iter()
        .filter(|a| a.key != candidate)
        .cloned()
        .collect::<Vec<_>>();
    assert!(
        next.verify_votes(&exit.header, 0, Phase::Precommit, &old_only)
            .is_err()
    );
    certified = CertifiedHeader::try_from(&exit).unwrap();
    light.committee = certified
        .verify(&light.header, &genesis, &light.committee)
        .unwrap();
    light.header = exit.header;

    let leader = keys
        .iter()
        .position(|k| k.verifying_key().id() == next.leader(4, 0))
        .unwrap();
    let early = queue(
        &mut nodes[leader],
        &owner,
        Action::Withdraw {
            validator: candidate,
        },
    );
    let retired = finish(&mut nodes, &keys, 150);
    assert!(!nodes[0].receipt(early).unwrap().unwrap().succeeded());
    let position = nodes[0].bond(candidate).unwrap().unwrap();
    assert_eq!(position.exit.unwrap().withdraw_after, Some(180));
    certified = CertifiedHeader::try_from(&retired).unwrap();
    light.committee = certified
        .verify(&light.header, &genesis, &light.committee)
        .unwrap();
    light.header = retired.header;
    assert!(light.committee.check_validator(candidate).is_err());

    let leader = keys
        .iter()
        .position(|k| k.verifying_key().id() == light.committee.leader(5, 0))
        .unwrap();
    let previous = nodes[0].balance(sender, NATIVE).unwrap();
    let withdrawal = queue(
        &mut nodes[leader],
        &owner,
        Action::Withdraw {
            validator: candidate,
        },
    );
    finish(&mut nodes, &keys, 180);
    let receipt = nodes[0].receipt(withdrawal).unwrap().unwrap();
    assert_eq!(
        nodes[0].balance(sender, NATIVE).unwrap(),
        previous + 200 * UNIT - receipt.fee.0
    );
    assert_eq!(nodes[0].bond(candidate).unwrap().unwrap().amount, Amount(0));
}
