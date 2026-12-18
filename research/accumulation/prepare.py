"""Build a throwaway profiling crate in CI. Production sources stay untouched."""
import os
from pathlib import Path
import shutil
import sys

root = Path(__file__).resolve().parents[2]
dest = Path(sys.argv[1]).resolve()
if os.environ.get("GITHUB_ACTIONS") != "true" or dest.exists():
    raise SystemExit("use a fresh CI scratch directory")
dest.mkdir()
for name in ("Cargo.toml", "Cargo.lock"):
    shutil.copy(root / name, dest)
for name in ("src", "examples"):
    shutil.copytree(root / name, dest / name)
shutil.copy(Path(__file__).with_name("replay.rs"), dest / "examples" / "replay.rs")


def append(name, text):
    with (dest / "src" / name).open("a") as f:
        f.write(text)


def insert(name, marker, probe):
    p = dest / "src" / name
    source = p.read_text()
    assert source.count(marker) == 1
    p.write_text(source.replace(marker, marker + "\n" + probe))


# The same trace observation and counter reader exist in both binaries.
append("proof.rs", """
pub fn research_trace(program:&Program, call:Call<'_>) -> Result<(Vec<u64>,usize,[u64; STATE_CELLS])> {
    let rows=program.height();
    let mut trace=F::zero_vec(rows*WIDTH);
    let output=execute(program,call,&[],Some(&mut trace))?;
    Ok((trace.iter().map(|v| v.as_canonical_u64()).collect(),rows,output))
}
""")
append("lib.rs", """
pub mod probes {
    use std::{cell::Cell, time::Instant};
    thread_local! { static TIMES:Cell<[u64;6]>=const {Cell::new([0;6])}; }
    pub fn take()->[u64;6] { TIMES.with(Cell::take) }
    pub struct Timer(usize,Instant);
    impl Timer {
        pub fn new(i:usize)->Self {Self(i,Instant::now())}
    }
    impl Drop for Timer {
        fn drop(&mut self) {
            let ns=self.1.elapsed().as_nanos() as u64;
            TIMES.with(|t| {
                let mut v=t.get();
                v[self.0]+=ns;
                v[self.0+3]+=1;
                t.set(v);
            });
        }
    }
}
""")
if sys.argv[2] == "probes":
    insert("auth.rs", "pub fn verify(&self, msg: Id, signature: &Signature) -> Result<()> {",
           "let _clock=crate::probes::Timer::new(0);")
    insert("contract.rs", "pub fn hash_words(a: u128, b: u128) -> u128 {",
           "let _clock=crate::probes::Timer::new(1);")
    insert("types.rs", "pub fn hash(domain: &str, parts: &[&[u8]]) -> Id {", """
    let _clock=match domain {
        "Shera v1 trie leaf" | "Shera v1 trie branch" => Some(crate::probes::Timer::new(2)),
        "Shera v1 account key" | "Shera v1 balance key" | "Shera v1 asset key" |
        "Shera v2 registered signing key" | "Shera v4 asset number" | "Shera v4 asset count" |
        "Shera v4 contract account" | "Shera v4 contract storage" | "Shera v2 wallet address" |
        "Shera local pending state" => Some(crate::probes::Timer::new(1)),
        _=>None
    };
""")
elif sys.argv[2] != "plain":
    raise SystemExit("expected plain or probes")
