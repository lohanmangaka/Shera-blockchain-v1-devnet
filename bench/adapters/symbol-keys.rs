use super::*;
use rusqlite::params;

/// The key of a balance.
pub fn held(a: Id, asset: u64) -> Id {
    balance_key(a, [NATIVE, "AAA", "BBB"][asset as usize])
}
