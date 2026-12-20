use p3_blake3::Blake3;
use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2Dit;
use p3_field::{PrimeCharacteristicRing, PrimeField64, extension::CubicTrinomialExtensionField};
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_goldilocks::Goldilocks as F;
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::StarkConfig;
type H = SerializingHasher<Blake3>;
type C = CompressionFunctionFromHasher<Blake3, 2, 32>;
type M = MerkleTreeMmcs<F, u8, H, C, 2, 32>;
type Ext = CubicTrinomialExtensionField<F>;
type Pcs = TwoAdicFriPcs<F, Radix2Dit<F>, M, ExtensionMmcs<F, Ext, M>>;
type Challenger = SerializingChallenger64<F, HashChallenger<u8, Blake3, 32>>;
type Config = StarkConfig<Pcs, Ext, Challenger>;
fn config(domain: &[u8]) -> Config {
    let m = M::new(H::new(Blake3), C::new(Blake3), 0);
    let fri = FriParameters {
        log_blowup: 4,
        log_final_poly_len: 2,
        max_log_arity: 3,
        num_queries: 39,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 16,
        mmcs: ExtensionMmcs::new(m.clone()),
    };
    Config::new(
        Pcs::new(Radix2Dit::default(), m, fri),
        Challenger::from_hasher(domain.to_vec(), Blake3),
    )
}
