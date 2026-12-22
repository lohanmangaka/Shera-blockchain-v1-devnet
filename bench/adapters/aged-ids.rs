
/// The identifier of a transaction from long ago. It starts with an expiry
/// height before those of the new blocks.
pub fn old_id(kind: &str, i: u64) -> Id {
    let mut id = hash(
        "Shera scale transaction",
        &[kind.as_bytes(), &i.to_le_bytes()],
    );
    id.0[..4].fill(0);
    id
}
