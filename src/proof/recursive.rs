//! Standalone recursive aggregation for the Shera contract AIR.
mod leaf_config;

use anyhow::{Context, Result, anyhow, ensure};
use p3_circuit_prover::{CircuitVerifier, TablePacking};
use p3_recursion::artifact::{
    ArtifactLimits, CanonicalStatement, ExpectedVerifierArtifact, PortableArtifactExport,
    PortableArtifactImport, TypedArtifactVerifier, VerifiedArtifactProof,
};
use p3_recursion::builtin_config::{
    FriConfigV1, GoldilocksD2Poseidon2BinaryConfig, SuiteIdV1, goldilocks_d2_poseidon2_binary,
};
use p3_recursion::{
    BatchOnly, FriRecursionBackend, ProveNextLayerParams, RecursionOutput,
    TrustedPreparedAggregation, TrustedPreparedInput, TrustedPreparedSource,
};

use crate::types::hash;
use leaf_config::{LeafConfig, PERMUTATION};

use super::{
    Call, CircuitAir, Environment, F, FULL_LAYOUT, Id, LOG_BLOWUP, MAX_PROOF,
    PrimeCharacteristicRing, PrimeField64, Program, Proof, QUERIES, RowMajorMatrix, STATE_CELLS,
    SeedableRng, StdRng, call_values, execute, private_rng, prove_with_preprocessed,
    setup_preprocessed, verify_with_preprocessed,
};

pub const MAX_CLAIMS: usize = 16;
type OuterConfig = GoldilocksD2Poseidon2BinaryConfig;
type LeafKey = p3_uni_stark::PreprocessedVerifierKey<LeafConfig>;
type LeafProverData = p3_uni_stark::PreprocessedProverData<LeafConfig>;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invocation {
    pub context: Id,
    pub caller: Id,
    pub slot: u64,
    pub height: u64,
    pub public: Vec<u64>,
    pub old: [u64; STATE_CELLS],
}
impl Invocation {
    fn call(&self) -> Call<'_> {
        Call {
            context: self.context,
            env: Environment {
                caller: self.caller,
                slot: self.slot,
                height: self.height,
            },
            public: &self.public,
            old: self.old,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub invocation: Invocation,
    pub new: [u64; STATE_CELLS],
}

pub struct Leaf<'a> {
    pub program: &'a Program,
    pub claim: &'a Claim,
    pub proof: &'a [u8],
}

pub struct Aggregate<'a> {
    pub verifier: &'a [u8],
    pub verifier_id: Id,
    pub proof: &'a [u8],
    pub claims: &'a [Claim],
}

fn leaf_config() -> Result<LeafConfig> {
    // Public circuit preprocessing and verification use this seed only.
    LeafConfig::new(StdRng::seed_from_u64(0), QUERIES)
}

fn setup(program: &Program, config: &LeafConfig) -> Result<(LeafProverData, LeafKey)> {
    setup_preprocessed(
        config,
        &CircuitAir(Some(program)),
        program.height().ilog2() as usize,
    )
    .map_err(|err| anyhow!("recursive leaf setup: {err:?}"))?
    .context("missing circuit preprocessing")
}

pub fn prove_leaf(
    program: &Program,
    invocation: Invocation,
    witness: &[u64],
) -> Result<(Claim, Vec<u8>)> {
    let public_setup = leaf_config()?;
    let (data, _) = setup(program, &public_setup)?;
    let call = invocation.call();
    let layout = &*FULL_LAYOUT;
    let mut trace = F::zero_vec(program.height() * layout.width);
    let new = execute(program, call, witness, Some((layout, &mut trace[..])))?;
    let config = LeafConfig::new(private_rng()?, QUERIES)?;
    let proof = prove_with_preprocessed(
        &config,
        &CircuitAir(Some(program)),
        RowMajorMatrix::new(trace, layout.width),
        &call_values(call, new)?,
        Some(&data),
    )
    .map_err(|err| anyhow!("recursive leaf proving: {err:?}"))?;
    let bytes = postcard::to_allocvec(&proof)?;
    ensure!(
        bytes.len() <= MAX_PROOF,
        "recursive leaf proof exceeds size limit"
    );
    Ok((Claim { invocation, new }, bytes))
}

struct VerifiedLeaf {
    config: LeafConfig,
    key: LeafKey,
    proof: Proof<LeafConfig>,
    statement: Vec<F>,
}
impl VerifiedLeaf {
    fn check(leaf: &Leaf<'_>) -> Result<Self> {
        let call = leaf.claim.invocation.call();
        ensure!(
            call.public.len() == leaf.program.public_inputs(),
            "incorrect public input count for the trusted template"
        );
        let statement = call_values(call, leaf.claim.new)?;
        ensure!(
            !leaf.proof.is_empty() && leaf.proof.len() <= MAX_PROOF,
            "invalid leaf proof length"
        );
        let height = leaf.program.height().ilog2() as usize;
        let config = leaf_config()?;
        let (_, key) = setup(leaf.program, &config)?;
        let proof = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let (proof, rest) = postcard::take_from_bytes::<Proof<LeafConfig>>(leaf.proof)?;
            ensure!(
                rest.is_empty() && proof.degree_bits == height + 1,
                "unexpected leaf proof shape"
            );
            verify_with_preprocessed(&config, &CircuitAir(None), &proof, &statement, Some(&key))
                .map_err(|err| anyhow!("recursive leaf verification: {err:?}"))?;
            Ok::<_, anyhow::Error>(proof)
        }))
        .map_err(|_| anyhow!("invalid leaf proof"))??;
        Ok(Self {
            config,
            key,
            proof,
            statement,
        })
    }

    fn source<'air, 'proof>(
        &'proof self,
        air: &'air CircuitAir<'air>,
    ) -> TrustedPreparedSource<'air, 'proof, LeafConfig, CircuitAir<'air>> {
        TrustedPreparedSource::UniStark {
            config: self.config.clone(),
            air,
            preprocessed_commit: Some(self.key.commitment.clone()),
            proof: &self.proof,
            public_inputs: &self.statement,
        }
    }

    fn input(&self) -> TrustedPreparedInput<'_, LeafConfig> {
        TrustedPreparedInput::UniStark {
            proof: &self.proof,
            public_inputs: &self.statement,
        }
    }
}

pub fn verify_leaf(leaf: &Leaf<'_>) -> Result<()> {
    VerifiedLeaf::check(leaf).map(|_| ())
}

fn outer_config() -> Result<OuterConfig> {
    let descriptor = FriConfigV1::new(
        SuiteIdV1::GoldilocksD2Poseidon2BinaryFri,
        LOG_BLOWUP as u32,
        0,
        2,
        QUERIES as u32,
        0,
        0,
        0,
        0,
        0,
        0,
    );
    Ok(goldilocks_d2_poseidon2_binary(
        &descriptor,
        &ArtifactLimits::default().verifier,
    )?)
}

fn packing() -> ProveNextLayerParams {
    ProveNextLayerParams {
        table_packing: TablePacking::new(4, 4).with_min_trace_height(32),
        ..Default::default()
    }
}

/// Bind an authority file to a fingerprint published independently of a proof producer.
pub fn verifier_id(artifact: &[u8]) -> Id {
    hash("Shera recursive contract verifier v1", &[artifact])
}

pub enum Output {
    /// Export the public verifier derived from locally trusted templates and verified samples.
    Verifier,
    /// Produce an aggregate only when the derived verifier matches a trusted fingerprint.
    Proof { expected_verifier: Id },
}

fn build_artifact(
    verifier: CircuitVerifier<OuterConfig>,
    output: Output,
    prove: impl FnOnce() -> Result<RecursionOutput<OuterConfig>>,
) -> Result<Vec<u8>> {
    let limits = ArtifactLimits::default();
    let artifact = verifier.encode_verifier_artifact(limits)?;
    match output {
        Output::Verifier => Ok(artifact),
        Output::Proof { expected_verifier } => {
            ensure!(
                verifier_id(&artifact) == expected_verifier,
                "recursive verifier fingerprint mismatch"
            );
            Ok(verifier.encode_proof_artifact(&prove()?.0, limits)?)
        }
    }
}

/// Prove two executions in order, binding both verifier keys and both public statements.
pub fn pair(left: &Leaf<'_>, right: &Leaf<'_>, output: Output) -> Result<Vec<u8>> {
    let left = VerifiedLeaf::check(left)?;
    let right = VerifiedLeaf::check(right)?;
    // The program-specific preprocessing commitments are pinned by the owner.
    let air = CircuitAir(None);
    let owner = TrustedPreparedAggregation::<LeafConfig, OuterConfig, _, _, _, 2>::new(
        left.source(&air),
        right.source(&air),
        outer_config()?,
        FriRecursionBackend::<8, 4, _>::new(PERMUTATION).for_extension_degree::<2>(),
        packing(),
    )?;
    build_artifact(owner.verifier(), output, || {
        Ok(owner.prove(left.input(), right.input())?)
    })
}

fn statements(claims: &[Claim]) -> Result<Vec<u8>> {
    ensure!(
        (2..=MAX_CLAIMS).contains(&claims.len()),
        "invalid aggregate claim count"
    );
    let mut bytes = Vec::new();
    for claim in claims {
        for value in call_values(claim.invocation.call(), claim.new)? {
            bytes.extend_from_slice(&value.as_canonical_u64().to_le_bytes());
        }
    }
    Ok(bytes)
}

fn trusted_verifier<'a>(src: &Aggregate<'a>) -> Result<ExpectedVerifierArtifact<'a>> {
    ensure!(
        verifier_id(src.verifier) == src.verifier_id,
        "recursive verifier fingerprint mismatch"
    );
    Ok(ExpectedVerifierArtifact::from_trusted_bytes(src.verifier))
}

pub fn verify(aggregate: &Aggregate<'_>) -> Result<()> {
    import(aggregate).map(|_| ())
}

fn import(aggregate: &Aggregate<'_>) -> Result<VerifiedArtifactProof<OuterConfig>> {
    let expected = trusted_verifier(aggregate)?;
    let statement = statements(aggregate.claims)?;
    let verifier = TypedArtifactVerifier::decode_with_config(
        outer_config()?,
        aggregate.verifier,
        expected,
        ArtifactLimits::default(),
    )?;
    Ok(verifier.import_proof(
        aggregate.proof,
        CanonicalStatement::new(&statement, statement.len() / size_of::<u64>()),
    )?)
}

/// Combine two previously aggregated proofs under independently pinned child authorities.
pub fn merge(left: &Aggregate<'_>, right: &Aggregate<'_>, output: Output) -> Result<Vec<u8>> {
    ensure!(
        left.claims.len() + right.claims.len() <= MAX_CLAIMS,
        "too many aggregate claims"
    );
    let left = import(left)?;
    let right = import(right)?;
    let owner =
        TrustedPreparedAggregation::<OuterConfig, OuterConfig, BatchOnly, BatchOnly, _, 2>::new(
            left.as_source(),
            right.as_source(),
            outer_config()?,
            FriRecursionBackend::<8, 4, _>::new(PERMUTATION).for_extension_degree::<2>(),
            packing(),
        )?;
    build_artifact(owner.verifier(), output, || {
        Ok(owner.prove(left.as_input(), right.as_input())?)
    })
}
