//! Salted Goldilocks FRI adapter for the Plonky3 recursive verifier.
//!
//! The MMCS opening adapter follows Plonky3's KoalaBear salted FRI implementation.

use anyhow::Result;
use p3_challenger::DuplexChallenger;
use p3_circuit::ops::{GoldilocksD2Width8, generate_poseidon2_trace, generate_recompose_trace};
use p3_circuit::{CircuitBuilder, CircuitRunner, NonPrimitiveOpId};
use p3_commit::{ExtensionMmcs, Pcs};
use p3_dft::Radix2DitParallel;
use p3_field::Field;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_goldilocks::Poseidon2Goldilocks;
use p3_lookup::logup::LogUpGadget;
use p3_merkle_tree::{MerkleTreeHidingMmcs, MerkleTreeMmcs};
use p3_recursion::builtin_config::fixed_goldilocks_poseidon2_8;
use p3_recursion::generation::{
    OpeningTranscript, merge_hiding_random_openings, observe_opened_values,
};
use p3_recursion::pcs::fri::{
    HidingFriProofTargets, InputProofTargets, MerkleCapTargets, RecExtensionValMmcs,
    RecValHidingMmcs, Witness,
};
use p3_recursion::pcs::{restore_hiding_fri_query_paths, set_fri_mmcs_private_data};
use p3_recursion::traits::RecursiveAir;
use p3_recursion::verifier::VerificationError;
use p3_recursion::{
    FriRecursionConfig, FriVerifierParams, NativeFriParams, Poseidon2Config, RecursionInput,
};
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::{StarkConfig, StarkGenericConfig};
use rand::{SeedableRng, rngs::StdRng};

use super::super::F;

const CAP_HEIGHT: usize = 0;
const RANDOM_CODEWORDS: usize = 2;
const SALT: usize = 4;
pub(super) const PERMUTATION: Poseidon2Config = Poseidon2Config::GOLDILOCKS_D2_W8;

type Challenge = BinomialExtensionField<F, 2>;
type Perm = Poseidon2Goldilocks<8>;
type Hash = PaddingFreeSponge<Perm, 8, 4, 4>;
type Compress = TruncatedPermutation<Perm, 2, 4, 8>;
type Challenger = DuplexChallenger<F, Perm, 8, 4>;
type Pack = <F as Field>::Packing;
type Salted = MerkleTreeHidingMmcs<Pack, Pack, Hash, Compress, StdRng, 2, 4, SALT>;
type Plain = MerkleTreeMmcs<Pack, Pack, Hash, Compress, 2, 4>;
type CommitMmcs = ExtensionMmcs<F, Challenge, Salted>;
type LeafPcs = HidingFriPcs<F, Radix2DitParallel<F>, Salted, CommitMmcs, StdRng>;
type RecursiveMmcs = RecValHidingMmcs<F, 4, SALT, Hash, Compress, StdRng>;
type Input = InputProofTargets<F, Challenge, RecursiveMmcs>;
type Opening = HidingFriProofTargets<
    F,
    Challenge,
    RecExtensionValMmcs<F, Challenge, 4, RecursiveMmcs>,
    Input,
    Witness<F>,
>;

fn salted(rng: StdRng) -> Salted {
    let perm = fixed_goldilocks_poseidon2_8();
    Salted::new(
        Hash::new(perm.clone()),
        Compress::new(perm),
        CAP_HEIGHT,
        rng,
    )
}

fn fri(commit_rng: StdRng, queries: usize) -> FriParameters<CommitMmcs> {
    FriParameters {
        log_blowup: super::super::LOG_BLOWUP,
        log_final_poly_len: 0,
        max_log_arity: 2,
        num_queries: queries,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 0,
        mmcs: ExtensionMmcs::new(salted(commit_rng)),
    }
}

#[derive(Clone)]
pub(super) struct LeafConfig {
    inner: StarkConfig<LeafPcs, Challenge, Challenger>,
    native: NativeFriParams,
    recursive: FriVerifierParams,
}
impl LeafConfig {
    pub(super) fn new(mut rng: StdRng, queries: usize) -> Result<Self> {
        let fri = fri(StdRng::from_rng(&mut rng), queries);
        let native = NativeFriParams::try_from_native::<F, _>(&fri)?;
        let recursive = FriVerifierParams::try_with_mmcs(
            fri.log_blowup,
            fri.log_final_poly_len,
            fri.max_log_arity,
            fri.commit_proof_of_work_bits,
            fri.query_proof_of_work_bits,
            fri.num_queries,
            PERMUTATION,
        )?;
        let pcs = LeafPcs::new(
            Radix2DitParallel::default(),
            salted(StdRng::from_rng(&mut rng)),
            fri,
            RANDOM_CODEWORDS,
            rng,
        );
        Ok(Self {
            inner: StarkConfig::new(pcs, Challenger::new(fixed_goldilocks_poseidon2_8())),
            native,
            recursive,
        })
    }
}
impl StarkGenericConfig for LeafConfig {
    type Pcs = LeafPcs;
    type Challenge = Challenge;
    type Challenger = Challenger;

    fn pcs(&self) -> &LeafPcs {
        self.inner.pcs()
    }
    fn initialise_challenger(&self) -> Challenger {
        self.inner.initialise_challenger()
    }
}
impl FriRecursionConfig for LeafConfig {
    type Commitment = MerkleCapTargets<F, 4>;
    type InputProof = Input;
    type OpeningProof = Opening;
    type RawOpeningProof = <LeafPcs as Pcs<Challenge, Challenger>>::Proof;

    const DIGEST_ELEMS: usize = 4;

    fn native_fri_validation_params(&self) -> Option<NativeFriParams> {
        Some(self.native)
    }

    fn with_fri_opening_proof<A, R>(
        input: &RecursionInput<'_, Self, A>,
        f: impl FnOnce(&Self::RawOpeningProof) -> R,
    ) -> R
    where
        A: RecursiveAir<F, Challenge, LogUpGadget>,
    {
        match input {
            RecursionInput::UniStark { proof, .. } => f(&proof.opening_proof),
            RecursionInput::BatchStark { proof, .. } => f(&proof.proof.opening_proof),
        }
    }

    fn prepare_circuit_for_verification(
        &self,
        circuit: &mut CircuitBuilder<Challenge>,
    ) -> Result<(), VerificationError> {
        circuit.enable_poseidon2_perm_width_8::<GoldilocksD2Width8, _>(
            generate_poseidon2_trace::<Challenge, GoldilocksD2Width8>,
            fixed_goldilocks_poseidon2_8(),
        );
        circuit.enable_recompose::<F>(generate_recompose_trace::<F, Challenge>);
        circuit.set_recompose_coeff_ctl_for_decompose_links(true);
        Ok(())
    }

    fn pcs_verifier_params(&self) -> &FriVerifierParams {
        &self.recursive
    }

    fn set_fri_private_data(
        config: &Self,
        runner: &mut CircuitRunner<'_, Challenge>,
        ops: &[NonPrimitiveOpId],
        proof: &Self::RawOpeningProof,
        transcript: OpeningTranscript<Self>,
    ) -> Result<(), &'static str> {
        let OpeningTranscript {
            mut challenger,
            mut commitments_with_opening_points,
        } = transcript;
        merge_hiding_random_openings::<Self>(&mut commitments_with_opening_points, &proof.0)
            .map_err(|_| "invalid random-codeword openings")?;
        observe_opened_values::<Self>(&mut challenger, &commitments_with_opening_points, 0);
        let claims: Vec<_> = commitments_with_opening_points
            .into_iter()
            .map(Into::into)
            .collect();
        let perm = fixed_goldilocks_poseidon2_8();
        let tree = Plain::new(Hash::new(perm.clone()), Compress::new(perm), CAP_HEIGHT);
        // Verification-only helpers authenticate the supplied salts without drawing randomness.
        let paths = restore_hiding_fri_query_paths(
            &fri(StdRng::seed_from_u64(0), config.native.num_queries()),
            &salted(StdRng::seed_from_u64(0)),
            &tree,
            &tree,
            &proof.1,
            &mut challenger,
            &claims,
        )
        .map_err(|_| "invalid salted FRI query paths")?;
        set_fri_mmcs_private_data::<F, Challenge, 4>(runner, ops, &paths, PERMUTATION)
    }
}
