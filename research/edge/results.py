"""Check and summarize CI results. No builds or benchmark runs.

With a downloaded edge-research artifact directory as argument, archive its raw
JSON data. With no argument, re-check the archived samples. Optional second
argument after '--show' is a prefix for printing more groups.
"""
import argparse
import gzip
import json
import math
from pathlib import Path
from statistics import median

out = Path(__file__).resolve().parent / "results"


def inspect(data, prefix):
    report = data["edge"]
    replay = data["phase0"]
    assert data["pool"]["swaps_finalized"] == 8424 and data["pool"]["balances_verified"]
    assert replay["commit"] == report["commit"] and replay["run"] == report["run"]
    assert report["arch"] == "aarch64"
    blocks = replay["samples"]
    assert len(blocks["plain"]) == 3
    baseline = [b for trial in blocks["plain"] for b in trial]
    assert len(baseline) == 27 and len(set(b["id"] for b in baseline)) == 9
    assert all(b["swaps"] == 936 and b["cores"] == 1 for b in baseline)
    assert all(b["checks"] == 938 for run in blocks["probes"] for b in run)
    e = median(b["ns"] for b in baseline) / 1e6
    assert e == replay["summary"]["plain"]["p50_ms"]
    print(report["run"], report["commit"][:7], f"E={e:.3f} ms, E/10={e/10:.3f}, E/20={e/20:.3f}")
    for name, group in report["summary"].items():
        samples = report["samples"][name]
        if name.startswith(("stark-", "baby-", "stack-")):
            assert len(samples) == 7
        if name.startswith(("bundle-", "sum-")):
            assert len(samples) == 9
        if name.startswith(("assigned-", "one-", "audit-")):
            assert len(samples) == 27 * int(name.split("-")[-1])
        if name.startswith("bundle-"):
            for r in samples:
                assert r["slowest_ns"] + r["verify_ns"] == r["total_ns"]
                if "tensor_ns" in r:
                    assert r["slowest_ns"] + r["tensor_ns"] == r["tensor_total_ns"]
        for key, pair in group.items():
            v = sorted(row[key] for row in samples)
            assert pair == [median(v), v[math.ceil(.95 * len(v)) - 1]], (name, key)
        if prefix is not None and name.startswith(prefix):
            print(name, json.dumps(group))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", nargs="?", type=Path)
    parser.add_argument("--show")
    args = parser.parse_args()
    if args.artifact:
        root = args.artifact
        obj = {p.stem if p.stem != "results" else "pool": json.loads((root / p).read_bytes())
               for p in map(Path, ["phase0.json", "edge.json", "pool/results.json"])}
        obj["cpu"] = (root / "model.txt").read_text()
        inspect(obj, args.show)
        out.mkdir(exist_ok=True)
        raw = json.dumps(obj, separators=(",", ":")).encode()
        (out / (obj["edge"]["run"] + ".json.gz")).write_bytes(gzip.compress(raw, mtime=0))
    else:
        files = sorted(out.glob("*.json.gz"))
        assert files
        for path in files:
            inspect(json.loads(gzip.decompress(path.read_bytes())), args.show)
