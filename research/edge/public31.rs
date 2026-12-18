use p3_baby_bear::BabyBear as F;
use p3_challenger::SerializingChallenger32 as Transcript;
type Ext = p3_field::extension::BinomialExtensionField<F, 8>;
const FIELD: &str = "baby-bear-X8-11";
const SALTS: usize = 8;
const LABEL: &str = "baby";
include!("kernel/stark.rs");
