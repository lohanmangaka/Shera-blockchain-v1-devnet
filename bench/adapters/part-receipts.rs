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
pub fn fill_receipts(db: &Connection, height: u64, count: u64) -> Result<()> {
    let mut row = last_receipt(db, height)?.context("missing certificate")?;
    let mut put = db.prepare("INSERT INTO receipts(id,bytes) VALUES(?,?)")?;
    let mut index = db.prepare("INSERT INTO receipt_index(part,hash,id) VALUES(?,?,?)")?;
    for r in old_receipts(db, count)? {
        row += 1;
        put.execute(params![row, encode(&r)?])?;
        index.execute([row >> PART, short_hash(r.hash), row])?;
    }
    db.execute(
        "UPDATE certificates SET receipts=? WHERE height=?",
        params![row, height as i64],
    )?;
    Ok(())
}
