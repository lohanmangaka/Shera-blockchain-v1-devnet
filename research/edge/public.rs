use p3_challenger::SerializingChallenger64 as Transcript;
use p3_goldilocks::Goldilocks as F;
type Ext = p3_field::extension::CubicTrinomialExtensionField<F>;
const FIELD: &str = "goldilocks-cubic";
const SALTS: usize = 4;
const LABEL: &str = "stark";
include!("kernel/stark.rs");
