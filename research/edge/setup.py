"""Only prepare a scratch copy under the Actions runner's temporary directory."""
import os
from pathlib import Path
import shutil
import sys

here = Path(__file__).resolve().parent
dest = Path(sys.argv[1]).resolve()
if not os.environ.get("GITHUB_ACTIONS") or not dest.is_relative_to(Path(os.environ["RUNNER_TEMP"])):
    raise SystemExit("CI scratch directory required")

# Refer to the same transitive package and lockfile checksum as Shera.
for name, old, new in [
    ("Cargo.toml", 'fn-dsa = "=0.4.0"\n', 'fn-dsa = "=0.4.0"\nfn-dsa-comm = "=0.4.0"\n'),
    ("Cargo.lock", ' "fn-dsa",\n', ' "fn-dsa",\n "fn-dsa-comm",\n'),
]:
    p = dest / name
    contents = p.read_text()
    assert contents.count(old) == 1
    contents = contents.replace(old, new)
    if name == "Cargo.toml":
        contents = contents.replace('[dependencies]\n', '[dependencies]\np3-baby-bear = "=0.9.0-rc.2"\n')
    else:
        # Add the already locked crate to the root package only.
        contents = contents.replace(' "p3-air",\n "p3-blake3",', ' "p3-air",\n "p3-baby-bear",\n "p3-blake3",', 1)
    p.write_text(contents)
with (dest / "src/ledger.rs").open("a") as ledger:
    ledger.write("\n" + (here / "slices.rs").read_text())
    ledger.write("\n" + (here / "packet.rs").read_text())
merkle = dest / "src/merkle.rs"
source = merkle.read_text()
for marker, probe in [
    ("pub(crate) struct Trie<'a> {", "observed: RefCell<Option<HashSet<Id>>>,"),
    ("cache: RefCell::default(),", "observed: RefCell::default(),"),
    ("fn node(&self, id: Id) -> Result<Rc<Node>> {",
     "if let Some(set)=self.observed.borrow_mut().as_mut() {set.insert(id);}"),
]:
    assert source.count(marker) == 1, marker
    source = source.replace(marker, marker+"\n"+probe)
merkle.write_text(source+"\n"+(here / "nodes.rs").read_text())
(dest / "examples/kernel").mkdir()
shutil.copy(here / "stark.rs", dest / "examples/kernel/stark.rs")
for name in ("native.rs", "public.rs", "public31.rs", "layers.rs", "audit.rs"):
    shutil.copy(here / name, dest / "examples" / name)
shutil.copy(here.parent / "accumulation/floor.rs", dest / "examples/floor.rs")
shutil.copy("slice.bin", dest / "examples/slice.bin")
