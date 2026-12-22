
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
/// Store an old receipt. The table is in the order of blocks. Negative numbers
/// come before the receipts of every block.
pub fn put_old(db: &Connection, seq: i64, receipt: &Receipt) -> Result<()> {
    db.prepare_cached("INSERT INTO receipts(seq,bytes) VALUES(?,?)")?
        .execute(rusqlite::params![seq, encode(receipt)?])?;
    Ok(())
}
