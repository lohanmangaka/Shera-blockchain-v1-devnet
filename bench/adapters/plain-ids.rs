
/// The identifier of a transaction from long ago.
pub fn old_id(kind: &str, i: u64) -> Id {
    hash(
        "Shera scale transaction",
        &[kind.as_bytes(), &i.to_le_bytes()],
    )
}
