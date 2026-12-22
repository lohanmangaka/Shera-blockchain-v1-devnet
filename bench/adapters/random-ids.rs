
/// The identifier of a transaction from long ago.
pub fn old_id(kind: &str, i: u64) -> Id {
    hash(
        "Shera scale transaction",
        &[kind.as_bytes(), &i.to_le_bytes()],
    )
}
/// Store an old receipt. The table is in the order of identifiers.
pub fn put_old(db: &Connection, _seq: i64, receipt: &Receipt) -> Result<()> {
    db.prepare_cached("INSERT INTO receipts(id,bytes) VALUES(?,?)")?
        .execute(rusqlite::params![receipt.hash, encode(receipt)?])?;
    Ok(())
}
