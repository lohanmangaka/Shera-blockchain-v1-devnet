"""Replay the same signed archive in fresh processes and verify matched samples."""
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess

cpu = min(os.sched_getaffinity(0))
modes = ["plain", "probes", "parallel"]
groups = {m: [] for m in modes}
roots = None
digest = None
fixture = json.loads(Path("pool/results.json").read_text())
assert fixture["balances_verified"] and fixture["swaps_finalized"] == 9 * 936
for repeat in range(3):
    for mode in modes[repeat:] + modes[:repeat]:
        command = ["./probes" if mode == "probes" else "./plain", "pool", mode]
        if mode != "parallel":
            command = ["taskset", "-c", str(cpu), *command]
        raw = subprocess.check_output(command, text=True)
        rows = [json.loads(line) for line in raw.splitlines()]
        trace = rows.pop(0)
        assert trace["slice_bytes"] == Path("slice.bin").stat().st_size
        sha = hashlib.sha256(Path("slice.bin").read_bytes()).hexdigest()
        ids = [r["id"] for r in rows]
        if roots is None:
            roots, digest = ids, sha
        assert ids == roots and len(ids) == len(set(ids)) == 9 and sha == digest
        groups[mode].append(rows)


def report(runs):
    rows = sum(runs, [])
    times = sorted(r["ns"] for r in rows)
    sums = {k: sum(r[k] for r in rows) for k in ("ns", "sig_ns", "state_ns", "trie_ns", "rest_ns")}
    return dict(cores=rows[0]["cores"], samples=len(rows), p50_ms=times[13]/1e6,
                p95_ms=times[25]/1e6, per_run_median_ms=[
                    statistics.median(r["ns"] for r in run)/1e6 for run in runs],
                mean_ms={k: round(v/len(rows)/1e6, 5) for k, v in sums.items()},
                share_pct={k: round(100*v/sums["ns"], 3) for k, v in sums.items()})


result = dict(commit=os.environ["GITHUB_SHA"], run=os.environ["GITHUB_RUN_ID"],
              fixture_sha256=digest, trace=trace,
              summary={k: report(v) for k, v in groups.items()})
print(json.dumps(result, indent=2))
result["samples"] = groups
Path("phase0.json").write_text(json.dumps(result, indent=2) + "\n")
