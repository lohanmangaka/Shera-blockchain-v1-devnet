/// Old receipts like the ones of the latest block, under other hashes.
fn old_receipts(db: &Connection, count: u64) -> Result<impl Iterator<Item = Receipt>> {
    let like: Vec<u8> = db.query_row(
        "SELECT bytes FROM receipts ORDER BY length(bytes) DESC LIMIT 1",
        [],
        |r| r.get(0),
    )?;
    let like: Receipt = decode(&like)?;
    Ok((0..count).map(move |i| Receipt {
        hash: hash("Shera scale receipt", &[&i.to_le_bytes()]),
        ..like.clone()
    }))
}
pub fn fill_receipts(db: &Connection, _: u64, count: u64) -> Result<()> {
    let mut rows = old_receipts(db, count)?
        .map(|r| Ok((r.hash, encode(&r)?)))
        .collect::<Result<Vec<_>>>()?;
    rows.sort_unstable();
    let mut put = db.prepare("INSERT INTO receipts(id,bytes) VALUES(?,?)")?;
    for (id, bytes) in rows {
        put.execute(params![id, bytes])?;
    }
    Ok(())
}
