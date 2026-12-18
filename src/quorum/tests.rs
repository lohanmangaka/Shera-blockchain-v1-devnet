use super::*;
use crate::{
    auth::SigningKey,
    chain::{VERSION, Validator},
    types::{Amount, Id},
};

fn fixture(schemes: &[Scheme], weights: &[u64]) -> (ValidatorSet, Header, Vec<Approval>) {
    let keys: Vec<_> = schemes
        .iter()
        .enumerate()
        .map(|(i, s)| SigningKey::from_seed_with(*s, &[i as u8; 32]))
        .collect();
    let set = ValidatorSet {
        members: keys
            .iter()
            .zip(weights)
            .map(|(k, &w)| Validator::new(k.verifying_key().clone(), w))
            .collect(),
    };
    let h = Header {
        protocol: VERSION,
        genesis: Id([7; 32]),
        height: 42,
        round: 1,
        parent: Id([5; 32]),
        time: 2026000,
        producer: set.leader(42, 1),
        validators: set.id().unwrap(),
        next_validators: set.id().unwrap(),
        state_root: Id([2; 32]),
        registry_root: Id([3; 32]),
        tx_root: Id([4; 32]),
        receipt_root: Id([6; 32]),
        tx_count: 0,
        gas_used: 0,
        base_fee: Amount(1_000_000_000),
    };
    let mut votes: Vec<_> = keys
        .iter()
        .map(|k| Approval::new(k, h.vote_message(2, Phase::Precommit).unwrap()))
        .collect();
    votes.sort_unstable_by_key(|v| v.key);
    (set, h, votes)
}

#[test]
fn reject_corruption_context_switch_and_non_quorums() {
    let (s, h, v) = fixture(&[Scheme::FnDsa512; 6], &[1; 6]);
    let p = Phase::Precommit;
    let packet = pack(&s, &h, 2, p, &v).unwrap();
    assert_eq!(packet[0], ANS);
    let good = verify(&s, &h, 2, p, &packet).unwrap();
    assert_eq!(good.len(), 5);
    assert!(good.iter().all(|a| v.contains(a)));
    assert!(verify(&s, &h, 2, Phase::Prevote, &packet).is_err());
    assert!(verify(&s, &h, 3, p, &packet).is_err());
    let mut header = h.clone();
    header.state_root = Id::default();
    assert!(verify(&s, &header, 2, p, &packet).is_err());
    let mut other = s.clone();
    other.members[0].power += 1;
    assert!(verify(&other, &h, 2, p, &packet).is_err());
    assert!(pack(&s, &h, 2, p, &v[..4]).is_err());
    let mut duplicate = v.clone();
    duplicate[1] = v[0].clone();
    assert!(pack(&s, &h, 2, p, &duplicate).is_err());
    let mut extra = packet.clone();
    extra.push(0);
    assert!(verify(&s, &h, 2, p, &extra).is_err());
    for len in [0, 1, 2, 3, 4, 5, 6, 32, packet.len() / 2, packet.len() - 1] {
        assert!(verify(&s, &h, 2, p, &packet[..len]).is_err());
    }
    for i in [
        0,
        1,
        4,
        5,
        packet.len() / 2,
        packet.len() - 20,
        packet.len() - 1,
    ] {
        let mut bad = packet.clone();
        bad[i] ^= 128;
        assert!(verify(&s, &h, 2, p, &bad).is_err());
    }
}

#[test]
fn mixed_weighted_subset_is_optimal_against_exhaustive_search() {
    use Scheme::*;
    let (mut s, _, v) = fixture(
        &[
            FnDsa512, MlDsa44, FnDsa512, MlDsa44, FnDsa512, FnDsa512, MlDsa44,
        ],
        &[1; 7],
    );
    for case in 0..48u64 {
        for (i, m) in s.members.iter_mut().enumerate() {
            m.power = if case == 0 {
                u64::MAX
            } else {
                1 + ((i as u64 * case + 15) % 23)
            };
        }
        let witness = select(&s, &v).unwrap();
        let actual: usize = witness
            .iter()
            .map(|a| a.signature.scheme().signature_bytes())
            .sum();
        let mut optimum = usize::MAX;
        for mask in 0..1u32 << s.members.len() {
            let (mut power, mut cost) = (0u128, 0);
            for (i, m) in s.members.iter().enumerate() {
                if mask & member_bit(i) != 0 {
                    power += u128::from(m.power);
                    cost += m.public_key.scheme().signature_bytes();
                }
            }
            if power * 3 > total(&s) * 2 {
                optimum = optimum.min(cost)
            }
        }
        assert_eq!(actual, optimum);
    }
}

#[test]
fn exact_round_trip_for_both_schemes_and_bit_31() {
    use Scheme::*;
    for schemes in [
        vec![MlDsa44; 4],
        vec![MlDsa44, FnDsa512, FnDsa512, MlDsa44],
        vec![FnDsa512; 32],
    ] {
        let (s, h, v) = fixture(&schemes, &vec![u64::MAX; schemes.len()]);
        let full = encode_votes(&s, &v).unwrap();
        assert_eq!(verify(&s, &h, 2, Phase::Precommit, &full).unwrap(), v);
        let packed = pack(&s, &h, 2, Phase::Precommit, &v).unwrap();
        assert_eq!(
            verify(&s, &h, 2, Phase::Precommit, &packed).unwrap().len(),
            v.len() * 2 / 3 + 1
        );
    }
}

#[test]
fn every_single_bit_change_in_a_one_vote_witness_is_rejected() {
    let (set, h, votes) = fixture(&[Scheme::FnDsa512], &[1]);
    let packet = pack(&set, &h, 2, Phase::Precommit, &votes).unwrap();
    assert_eq!(packet[0], ANS);
    let mut corrupt = packet.clone();
    for i in 0..packet.len() {
        for bit in 0..8 {
            corrupt[i] ^= 1 << bit;
            assert!(
                verify(&set, &h, 2, Phase::Precommit, &corrupt).is_err(),
                "byte {i}, bit {bit}"
            );
            corrupt[i] = packet[i];
        }
    }
}
