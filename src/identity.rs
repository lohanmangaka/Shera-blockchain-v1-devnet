//! Issuer-attested age proofs with a holder-generated Poseidon2 commitment.
use anyhow::{Context, Result, ensure};
use chrono::{Datelike, NaiveDate};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::{Goldilocks, default_goldilocks_poseidon2_8};
use p3_symmetric::Permutation;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::{
    auth::SigningKey,
    chain::{Approval, ProofBytes},
    circuit::{self, Program},
    proof,
    types::{Id, digest, public},
};
const OPEN_COMMITMENT: &str = "LOAD r0 priv0
LOAD r1 priv1
LOAD r2 priv2
LOAD r3 priv3
POSEIDON
ASSERT r0 pub0
ASSERT r1 pub1
ASSERT r2 pub2
ASSERT r3 pub3
LOAD r0 priv0
";
const ENROLL: &str = "ASSERT r0 pub4\nWRITE 1\nHALT\n";
const AGE: &str =
    "RANGE_CHECK r0 22\nLOAD r1 pub4\nSUB r2 r1 r0\nRANGE_CHECK r2 22\nWRITE 1\nHALT\n";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HolderSecret {
    birth: NaiveDate,
    salt: [u64; 3],
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub birth: NaiveDate,
    pub commitment: [u64; 4],
    pub proof: ProofBytes,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attestation {
    pub issuer: Id,
    pub commitment: [u64; 4],
    pub expires: NaiveDate,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub statement: Attestation,
    pub approval: Approval,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub minimum_age: u8,
    pub as_of: NaiveDate,
    pub challenge: Id,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Presentation {
    pub credential: Credential,
    pub request: Request,
    pub proof: ProofBytes,
}

fn ordinal(date: NaiveDate) -> Result<u64> {
    ensure!(
        (1..=9999).contains(&date.year()),
        "date outside the supported Gregorian range"
    );
    Ok(date.num_days_from_ce() as u64)
}
fn program(check: &str) -> Result<Program> {
    circuit::compile(&format!("{OPEN_COMMITMENT}{check}"), &|_| {
        unreachable!("fixed program")
    })
}
fn public_values(c: [u64; 4], last: u64) -> [u64; 5] {
    [c[0], c[1], c[2], c[3], last]
}
fn cutoff(r: &Request) -> Result<u64> {
    ensure!(
        (1..=130).contains(&r.minimum_age) && r.challenge != Id::default(),
        "invalid age or missing challenge"
    );
    ordinal(r.as_of)?;
    let year = r.as_of.year() - i32::from(r.minimum_age);
    let date = r
        .as_of
        .with_year(year)
        .or_else(|| NaiveDate::from_ymd_opt(year, r.as_of.month(), 28))
        .context("invalid age cutoff")?;
    ordinal(date)
}
impl HolderSecret {
    pub fn new(birth: NaiveDate) -> Result<Self> {
        ordinal(birth)?;
        let mut salt = [0; 3];
        for x in &mut salt {
            loop {
                let mut bytes = [0; 8];
                OsRng
                    .try_fill_bytes(&mut bytes)
                    .map_err(|e| anyhow::anyhow!("OS entropy unavailable: {e}"))?;
                *x = u64::from_le_bytes(bytes);
                if *x < circuit::MODULUS {
                    break;
                }
            }
        }
        Ok(Self { birth, salt })
    }
    fn witness(&self) -> Result<[u64; 4]> {
        Ok([
            ordinal(self.birth)?,
            self.salt[0],
            self.salt[1],
            self.salt[2],
        ])
    }
    fn commitment(&self) -> Result<[u64; 4]> {
        let mut input = [Goldilocks::ZERO; 8];
        for (slot, word) in input.iter_mut().zip(self.witness()?) {
            *slot = circuit::field(word)?;
        }
        let out = default_goldilocks_poseidon2_8().permute(input);
        Ok(std::array::from_fn(|i| out[i].as_canonical_u64()))
    }
    pub fn enrollment(&self) -> Result<Enrollment> {
        let commitment = self.commitment()?;
        let context = digest("Shera v1 credential enrollment", &(self.birth, commitment))?;
        let (_, proof) = proof::prove_call(
            &program(ENROLL)?,
            context,
            &public_values(commitment, ordinal(self.birth)?),
            &self.witness()?,
            0,
        )?;
        Ok(Enrollment {
            birth: self.birth,
            commitment,
            proof: ProofBytes(proof),
        })
    }
    pub fn present(&self, credential: Credential, request: Request) -> Result<Presentation> {
        credential.verify(credential.statement.issuer, request.as_of)?;
        ensure!(
            self.commitment()? == credential.statement.commitment,
            "credential does not belong to this witness"
        );
        let context = digest("Shera v1 age presentation", &(&credential, &request))?;
        let (_, proof) = proof::prove_call(
            &program(AGE)?,
            context,
            &public_values(credential.statement.commitment, cutoff(&request)?),
            &self.witness()?,
            0,
        )?;
        Ok(Presentation {
            credential,
            request,
            proof: ProofBytes(proof),
        })
    }
}
impl Credential {
    /// The issuer checks the enrollment's disclosed birth date against its own records.
    pub fn issue(enrollment: &Enrollment, issuer: &SigningKey, expires: NaiveDate) -> Result<Self> {
        let date = ordinal(enrollment.birth)?;
        ensure!(
            ordinal(expires)? >= date,
            "credential expires before the birth date"
        );
        let context = digest(
            "Shera v1 credential enrollment",
            &(enrollment.birth, enrollment.commitment),
        )?;
        proof::verify_call(
            proof::verification_key(&program(ENROLL)?)?,
            context,
            &public_values(enrollment.commitment, date),
            0,
            1,
            &enrollment.proof.0,
        )?;
        let statement = Attestation {
            issuer: public(issuer),
            commitment: enrollment.commitment,
            expires,
        };
        let approval = Approval::new(issuer, digest("Shera v2 credential signature", &statement)?)
            .with_public_key(issuer);
        Ok(Self {
            statement,
            approval,
        })
    }
    fn verify(&self, issuer: Id, as_of: NaiveDate) -> Result<()> {
        ensure!(
            self.statement.issuer == issuer && self.approval.key == issuer,
            "untrusted credential issuer"
        );
        ensure!(
            ordinal(self.statement.expires)? >= ordinal(as_of)?,
            "credential expired"
        );
        let issuer_key = self
            .approval
            .public_key
            .as_ref()
            .context("credential omits issuer key")?;
        self.approval.verify_with_key(
            issuer_key,
            digest("Shera v2 credential signature", &self.statement)?,
        )
    }
}
impl Presentation {
    pub fn verify(&self, issuer: Id, request: &Request) -> Result<()> {
        ensure!(
            &self.request == request,
            "presentation does not match verifier request"
        );
        self.credential.verify(issuer, request.as_of)?;
        let context = digest("Shera v1 age presentation", &(&self.credential, request))?;
        proof::verify_call(
            proof::verification_key(&program(AGE)?)?,
            context,
            &public_values(self.credential.statement.commitment, cutoff(request)?),
            0,
            1,
            &self.proof.0,
        )
    }
}
