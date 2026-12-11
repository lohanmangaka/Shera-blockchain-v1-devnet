use crt_zkvm::{
    identity::{Credential, HolderSecret, Request},
    types::{Id, public},
};
use ed25519_dalek::SigningKey;

#[test]
fn birth_date_stays_in_enrollment_and_age_proof_is_challenge_bound() {
    let holder = HolderSecret::new("2005-01-31".parse().unwrap()).unwrap();
    let issuer = SigningKey::from_bytes(&[31; 32]);
    let request = Request {
        minimum_age: 21,
        as_of: "2026-01-31".parse().unwrap(),
        challenge: Id([7; 32]),
    };
    let e = holder.enrollment().unwrap();
    let c = Credential::issue(&e, &issuer, "2030-01-01".parse().unwrap()).unwrap();
    let p = holder.present(c.clone(), request.clone()).unwrap();
    p.verify(public(&issuer), &request).unwrap();
    assert!(!serde_json::to_string(&p).unwrap().contains("2005-01-31"));
    let mut wrong = request.clone();
    wrong.challenge = Id([8; 32]);
    assert!(p.verify(public(&issuer), &wrong).is_err());
    wrong.as_of = "2026-01-30".parse().unwrap();
    assert!(holder.present(c, wrong).is_err());
    assert!(
        p.verify(public(&SigningKey::from_bytes(&[32; 32])), &request)
            .is_err()
    );
}
