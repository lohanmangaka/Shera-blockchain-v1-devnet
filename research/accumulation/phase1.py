"""Run the three single-threaded kernels and retain every sample."""
import json
import os
from pathlib import Path
import resource
import statistics
import subprocess
import sys
import time

binary = Path(sys.argv[1]).resolve(strict=True)
reps = int(sys.argv[2])
if not 1 <= reps <= 9:
    raise ValueError("expected 1..9 repetitions")
groups = {}
for mode in ("arc2", "neo", "arc16"):
    cpu0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic()
    output = subprocess.check_output([binary, mode, str(reps)], text=True, timeout=300)
    cpu1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    samples = [json.loads(line) for line in output.splitlines()]
    assert len(samples) == reps and all(s["cells"] == 193024 for s in samples)
    group = dict(wall_s=time.monotonic() - start,
                 cpu_s=cpu1.ru_utime + cpu1.ru_stime - cpu0.ru_utime - cpu0.ru_stime,
                 median_ms={k: statistics.median(s[k] for s in samples) / 1e6
                            for k in samples[0] if k.endswith("_ns")},
                 hwm_kib=max(s["hwm_kib"] for s in samples))
    print(mode, json.dumps(group), flush=True)
    groups[mode] = dict(**group, samples=samples)
result = dict(commit=os.environ["GITHUB_SHA"], run=os.environ["GITHUB_RUN_ID"],
              arch=os.uname().machine, results=groups)
Path("phase1.json").write_text(json.dumps(result, indent=2) + "\n")
