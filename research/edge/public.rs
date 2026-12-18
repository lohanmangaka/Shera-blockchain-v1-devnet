//! A public, deterministic 17-lane transition. This is not Shera VM execution.
//! The benchmark deliberately omits the interpreter, lookups and state paths.
use anyhow::{Result, ensure};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_blake3::Blake3;
use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2Dit;
use p3_field::{PrimeCharacteristicRing, extension::CubicTrinomialExtensionField};
use p3_fri::{FriParameters, HidingFriPcs, TwoAdicFriPcs};
use p3_goldilocks::Goldilocks as F;
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::{MerkleTreeHidingMmcs, MerkleTreeMmcs};
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::{StarkConfig, prove, verify};
use rand::{
    SeedableRng,
    rngs::{StdRng, SysRng},
};
use serde_json::json;
use std::time::Instant;

type Ext = CubicTrinomialExtensionField<F>;
type H = SerializingHasher<Blake3>;
type Compress = CompressionFunctionFromHasher<Blake3, 2, 32>;
type Open = MerkleTreeMmcs<F, u8, H, Compress, 2, 32>;
type Hidden = MerkleTreeHidingMmcs<F, u8, H, Compress, StdRng, 2, 32, 4>;
type Challenger = SerializingChallenger64<F, HashChallenger<u8, Blake3, 32>>;
const W: usize = 17;
struct Layers;
impl BaseAir<F> for Layers {
    fn width(&self) -> usize {
        W
    }
    fn num_public_values(&self) -> usize {
        2 * W
    }
}
impl<B: AirBuilder<F = F>> Air<B> for Layers {
    fn eval(&self, b: &mut B) {
        let main = b.main();
        let pv = b.public_values().to_vec();
        for i in 0..W {
            let x = main.current_slice()[i];
            b.when_first_row().assert_eq(x, pv[i]);
            b.when_last_row().assert_eq(x, pv[W + i]);
            b.when_transition()
                .assert_eq(main.next_slice()[i], x * x + x);
        }
    }
}

fn elapsed(t: Instant) -> u64 {
    t.elapsed().as_nanos() as u64
}

fn main() -> Result<()> {
    for trial in 0..7 {
        for log in [5, 7, 9, 11] {
            for (hidden, grind) in [(false, 0), (false, 16), (true, 0)] {
                if hidden && log < 7 {
                    continue;
                }
                let rows = 1usize << log;
                let q = if grind == 0 { 43 } else { 39 };
                let t = Instant::now();
                let mut data = Vec::with_capacity(rows * W);
                let mut v = std::array::from_fn::<_, W, _>(|j| F::from_usize(2 + j + trial * W));
                for _ in 0..rows {
                    data.extend(v);
                    v = v.map(|x| x * x + x);
                }
                let mut pv = [&data[..W], &data[data.len() - W..]].concat();
                let trace = RowMajorMatrix::new(data, W);
                let trace_ns = elapsed(t);
                let domain = format!(
                    "Shera research square-plus-self/v1/goldilocks-cubic/blake3/width={W}/log={log}/zk={hidden}/logrho=4/final=2/arity=3/q={q}/bits={grind}/salts=4/random=3"
                );
                let challenger = Challenger::from_hasher(domain.into_bytes(), Blake3);
                macro_rules! measure {
                ($tree:expr,$pcs:ident $(,$extra:expr)*) => {{
                    let merkle=$tree;
                    let fri=FriParameters{
                        log_blowup:4,log_final_poly_len:2,max_log_arity:3,num_queries:q,
                        batch_proof_of_work_bits:0,commit_proof_of_work_bits:0,
                        query_proof_of_work_bits:grind,mmcs:ExtensionMmcs::<F,Ext,_>::new(merkle.clone()),
                    };
                    let config=StarkConfig::new($pcs::new(Radix2Dit::default(),merkle,fri $(,$extra)*),challenger);
                    let proof=prove(&config,&Layers,trace,&pv).map_err(|e|anyhow::anyhow!("{e:?}"))?;
                    ensure!(proof.degree_bits==log+usize::from(hidden));
                    let bytes=postcard::to_allocvec(&proof)?;
                    let total=elapsed(t);
                    let check=Instant::now();
                    let (decoded,rest)=postcard::take_from_bytes(&bytes)?;
                    ensure!(rest.is_empty());
                    verify(&config,&Layers,&decoded,&pv).map_err(|e|anyhow::anyhow!("{e:?}"))?;
                    let verified=elapsed(check);
                    pv[W]+=F::ONE;
                    ensure!(verify(&config,&Layers,&decoded,&pv).is_err());
                    println!("{}",json!({"kind":format!("stark-{rows}-{hidden}-{grind}"),"trial":trial,
                        "trace_ns":trace_ns,"prove_ns":total,"verify_ns":verified,"bytes":bytes.len()}));
                }};
            }
                if hidden {
                    let mut rng = StdRng::try_from_rng(&mut SysRng)
                        .map_err(|_| anyhow::anyhow!("OS randomness"))?;
                    measure!(
                        Hidden::new(
                            H::new(Blake3),
                            Compress::new(Blake3),
                            0,
                            StdRng::from_rng(&mut rng)
                        ),
                        HidingFriPcs,
                        3,
                        StdRng::from_rng(&mut rng)
                    );
                } else {
                    measure!(
                        Open::new(H::new(Blake3), Compress::new(Blake3), 0),
                        TwoAdicFriPcs
                    );
                }
            }
        }
    }
    Ok(())
}
