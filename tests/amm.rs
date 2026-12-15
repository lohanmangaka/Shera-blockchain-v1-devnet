//! The constant-product pool contract in examples/amm.shera.
use std::collections::BTreeMap;

use crt_zkvm::{
    auth::SigningKey,
    chain::{Action, Deposit, Genesis, Intent, Kind, Payout, Receipt, Status, Validator},
    contract::hash_words,
    ledger::Ledger,
    state_proof::contract_account,
    types::{Amount, GWEI, Id, NATIVE, SUPPLY, UNIT, address, public},
};
use tempfile::tempdir;

const AMM: &str = include_str!("../examples/amm.shera");

fn key(n: u8) -> SigningKey {
    SigningKey::from_seed(&[n; 32])
}
fn wallet(k: &SigningKey) -> Id {
    address(public(k))
}
struct Chain {
    ledger: Ledger,
    validator: SigningKey,
}
impl Chain {
    fn run(&mut self, from: &SigningKey, action: Action) -> Receipt {
        let sender = wallet(from);
        let intent = Intent {
            chain: self.ledger.id(),
            sender,
            nonce: self.ledger.next_nonce(sender).unwrap(),
            expires: self.ledger.head().unwrap().height + 8,
            gas_limit: 2_000_000,
            fee_cap: Amount(2 * GWEI),
            tip: Amount(0),
            action,
        };
        let tx = self
            .ledger
            .prove_transaction(intent, &[from], &[], &[])
            .unwrap();
        let (_, mut receipts) = self.ledger.seal(&self.validator, vec![tx]).unwrap();
        receipts.pop().unwrap()
    }
}
fn deposit(symbol: &str, amount: u128) -> Deposit {
    Deposit {
        symbol: symbol.into(),
        amount: Amount(amount),
    }
}

#[test]
fn pool_contract_trades_adds_and_removes_liquidity_and_conserves_tokens() {
    let tmp = tempdir().unwrap();
    let (alice, bob) = (key(2), key(3));
    let validator = key(1);
    let genesis = Genesis {
        protocol: crt_zkvm::chain::VERSION,
        chain_id: "amm-test".into(),
        timestamp: 1_700_000_000,
        block_millis: 0,
        staking: None,
        validators: vec![Validator::new(validator.verifying_key().clone(), 1)],
        allocations: BTreeMap::from([(wallet(&alice), Amount(SUPPLY))]),
        maintenance: wallet(&key(9)),
        faucet: None,
        faucet_limit: Amount(0),
    };
    let mut chain = Chain {
        ledger: Ledger::initialize(&tmp.path().join("amm.db"), genesis).unwrap(),
        validator,
    };
    for symbol in ["AAA", "BBB"] {
        let r = chain.run(
            &alice,
            Action::CreateToken {
                name: symbol.into(),
                symbol: symbol.into(),
                decimals: 0,
                supply: Amount(1_000_000),
            },
        );
        assert!(r.succeeded());
    }
    let r = chain.run(
        &alice,
        Action::Deploy {
            name: "amm".into(),
            version: 1,
            kind: Kind::Contract,
            source: AMM.into(),
        },
    );
    let amm = r.output.unwrap();
    let send = |to: Id, symbol: &str, amount: u128| Action::Send {
        to,
        symbol: symbol.into(),
        amount: Amount(amount),
    };
    for (symbol, amount) in [(NATIVE, UNIT), ("AAA", 10_000), ("BBB", 10_000)] {
        assert!(
            chain
                .run(&alice, send(wallet(&bob), symbol, amount))
                .succeeded()
        );
    }
    let invoke = |args: &[u128], deposits: Vec<Deposit>| Action::Invoke {
        contract: amm,
        args: args.iter().copied().map(Amount).collect(),
        accounts: vec![],
        deposits,
    };
    let (aaa, bbb) = (1u128, 2u128);
    let pool = hash_words(aaa, bbb);
    let reserves = |chain: &Chain| {
        [1, 2, 3].map(|field| {
            chain
                .ledger
                .contract_value(amm, None, hash_words(pool, field))
                .unwrap()
        })
    };

    let r = chain.run(
        &alice,
        invoke(
            &[0, 0],
            vec![deposit("AAA", 30_000), deposit("BBB", 40_000)],
        ),
    );
    assert!(r.succeeded(), "{:?}", r.status);
    assert_eq!(r.events, vec![Amount(30_000)]);
    assert_eq!(reserves(&chain), [30_000, 40_000, 30_000]);

    let r = chain.run(&bob, invoke(&[1, bbb, 132], vec![deposit("AAA", 100)]));
    assert!(r.succeeded(), "{:?}", r.status);
    assert_eq!(
        r.payouts,
        vec![Payout {
            symbol: "BBB".into(),
            amount: Amount(132),
            to: wallet(&bob)
        }]
    );
    let before = reserves(&chain);
    let r = chain.run(&bob, invoke(&[1, bbb, 133], vec![deposit("AAA", 100)]));
    assert!(matches!(r.status, Status::Failed(_)) && r.fee.0 > 0);
    assert_eq!(reserves(&chain), before);
    let r = chain.run(&bob, invoke(&[1, aaa, 75], vec![deposit("BBB", 100)]));
    assert!(r.succeeded(), "{:?}", r.status);
    assert_eq!(r.events, vec![Amount(75)]);
    assert_eq!(reserves(&chain), [30_025, 39_968, 30_000]);

    let r = chain.run(
        &bob,
        invoke(&[0, 299], vec![deposit("AAA", 300), deposit("BBB", 400)]),
    );
    assert!(r.succeeded(), "{:?}", r.status);
    assert_eq!(r.events, vec![Amount(299)]);
    assert_eq!(
        chain
            .ledger
            .contract_value(amm, Some(wallet(&bob)), pool)
            .unwrap(),
        299
    );
    // Bob cannot burn Alice's shares.
    let r = chain.run(&bob, invoke(&[2, aaa, bbb, 300, 0, 0], vec![]));
    assert!(!r.succeeded());

    let r = chain.run(
        &alice,
        invoke(&[2, bbb, aaa, 15_000, 19_000, 15_000], vec![]),
    );
    assert!(r.succeeded(), "{:?}", r.status);
    assert_eq!(r.events, vec![Amount(19_984), Amount(15_012)]);
    assert_eq!(reserves(&chain), [30_325 - 15_012, 40_368 - 19_984, 15_299]);

    let holder = contract_account(amm);
    let state = reserves(&chain);
    for (index, symbol) in ["AAA", "BBB"].into_iter().enumerate() {
        let held = chain.ledger.balance(holder, symbol).unwrap();
        assert_eq!(held, state[index], "{symbol} reserve");
        let total = held
            + chain.ledger.balance(wallet(&alice), symbol).unwrap()
            + chain.ledger.balance(wallet(&bob), symbol).unwrap();
        assert_eq!(total, 1_000_000, "{symbol} supply");
    }
}

#[test]
fn router_contract_composes_the_pool_and_a_contract_cannot_reenter_itself() {
    let tmp = tempdir().unwrap();
    let (alice, bob) = (key(2), key(3));
    let validator = key(1);
    let genesis = Genesis {
        protocol: crt_zkvm::chain::VERSION,
        chain_id: "router-test".into(),
        timestamp: 1_700_000_000,
        block_millis: 0,
        staking: None,
        validators: vec![Validator::new(validator.verifying_key().clone(), 1)],
        allocations: BTreeMap::from([(wallet(&alice), Amount(SUPPLY))]),
        maintenance: wallet(&key(9)),
        faucet: None,
        faucet_limit: Amount(0),
    };
    let mut chain = Chain {
        ledger: Ledger::initialize(&tmp.path().join("router.db"), genesis).unwrap(),
        validator,
    };
    for symbol in ["AAA", "BBB"] {
        let r = chain.run(
            &alice,
            Action::CreateToken {
                name: symbol.into(),
                symbol: symbol.into(),
                decimals: 0,
                supply: Amount(1_000_000),
            },
        );
        assert!(r.succeeded());
    }
    let deploy = |chain: &mut Chain, name: &str, source: &str| {
        let r = chain.run(
            &alice,
            Action::Deploy {
                name: name.into(),
                version: 1,
                kind: Kind::Contract,
                source: source.into(),
            },
        );
        r.output.unwrap()
    };
    let amm = deploy(&mut chain, "amm", AMM);
    let router = deploy(
        &mut chain,
        "router",
        include_str!("../examples/router.shera"),
    );
    let selfish = deploy(&mut chain, "selfish", "CALL arg0 arg1 0 0\nHALT\n");
    let halves = |id: Id| {
        [
            u128::from_be_bytes(id.0[..16].try_into().unwrap()),
            u128::from_be_bytes(id.0[16..].try_into().unwrap()),
        ]
    };
    let invoke = |contract: Id, args: &[u128], deposits: Vec<Deposit>| Action::Invoke {
        contract,
        args: args.iter().copied().map(Amount).collect(),
        accounts: vec![],
        deposits,
    };
    let r = chain.run(
        &alice,
        invoke(
            amm,
            &[0, 0],
            vec![deposit("AAA", 30_000), deposit("BBB", 40_000)],
        ),
    );
    assert!(r.succeeded(), "{:?}", r.status);
    let send = |symbol: &str, amount: u128| Action::Send {
        to: wallet(&bob),
        symbol: symbol.into(),
        amount: Amount(amount),
    };
    assert!(chain.run(&alice, send(NATIVE, UNIT)).succeeded());
    assert!(chain.run(&alice, send("AAA", 1_000)).succeeded());

    let [high, low] = halves(amm);
    let r = chain.run(
        &bob,
        invoke(router, &[high, low, 2, 132], vec![deposit("AAA", 100)]),
    );
    assert!(r.succeeded(), "{:?}", r.status);
    assert_eq!(r.events, vec![Amount(132)]);
    let holder = contract_account(router);
    assert_eq!(
        r.payouts,
        vec![
            Payout {
                symbol: "BBB".into(),
                amount: Amount(132),
                to: holder
            },
            Payout {
                symbol: "BBB".into(),
                amount: Amount(132),
                to: wallet(&bob)
            },
        ]
    );
    assert_eq!(chain.ledger.balance(wallet(&bob), "BBB").unwrap(), 132);
    assert_eq!(chain.ledger.balance(holder, "AAA").unwrap(), 0);
    assert_eq!(chain.ledger.balance(holder, "BBB").unwrap(), 0);

    // A minimum the pool cannot meet fails the router call and undoes everything.
    let r = chain.run(
        &bob,
        invoke(router, &[high, low, 2, 1_000], vec![deposit("AAA", 100)]),
    );
    assert!(matches!(r.status, Status::Failed(_)));
    assert_eq!(chain.ledger.balance(wallet(&bob), "AAA").unwrap(), 900);

    let [high, low] = halves(selfish);
    let r = chain.run(&bob, invoke(selfish, &[high, low], vec![]));
    assert!(
        matches!(&r.status, Status::Failed(reason) if reason.contains("cannot call itself")),
        "{:?}",
        r.status
    );
}
