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
    p.write_text(contents.replace(old, new))
with (dest / "src/ledger.rs").open("a") as ledger:
    ledger.write("\n" + (here / "slices.rs").read_text())
for name in ("native.rs", "public.rs", "layers.rs"):
    shutil.copy(here / name, dest / "examples" / name)
shutil.copy(here.parent / "accumulation/floor.rs", dest / "examples/floor.rs")
shutil.copy("slice.bin", dest / "examples/slice.bin")
