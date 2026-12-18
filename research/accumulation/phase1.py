"""Run each layout in a fresh process on the same logical CPU as plain replay."""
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
os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})


def measure(mode, *args):
    key = "-".join(map(str, (mode, *args)))
    cpu0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic()
    output = subprocess.check_output([binary, mode, str(reps), *map(str, args)], text=True, timeout=300)
    cpu1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    samples = [json.loads(line) for line in output.splitlines()]
    expected = args[1] * 58 if args else 193024
    assert len(samples) == reps and all(s["cells"] == expected for s in samples)
    if args:
        rate, per_call, width = args
        capacity = (1 << (per_call - 1).bit_length()) * 58 if width == 58 else 1 << (expected - 1).bit_length()
        assert all(s["symbols"] == capacity * rate and s["width"] == width for s in samples)
    group = dict(wall_s=time.monotonic() - start,
                 cpu_s=cpu1.ru_utime + cpu1.ru_stime - cpu0.ru_utime - cpu0.ru_stime,
                 median_ms={k: statistics.median(s[k] for s in samples) / 1e6
                            for k in samples[0] if k.endswith("_ns") and samples[0][k] is not None},
                 hwm_kib=max(s["hwm_kib"] for s in samples))
    print(key, json.dumps(group), flush=True)
    groups[key] = dict(**group, samples=samples)


for mode in ("arc2", "neo", "arc16"):
    measure(mode)

# Match both kinds of padding at different capacities, including ceil(3328 / d)
# for d = 3, 10, 30. Only the full size is a trace. All others are cost probes.
for rate in (2, 16):
    for cells in (3328, 1548, 1110, 684, 540, 333, 256, 111, 64):
        for width in (8, 64, 128, 58):
            measure("packed", rate, cells, width)

result = dict(commit=os.environ["GITHUB_SHA"], run=os.environ["GITHUB_RUN_ID"],
              arch=os.uname().machine, cpu=min(os.sched_getaffinity(0)),
              model={item["field"].rstrip(":"): item["data"] for item in
                     json.loads(subprocess.check_output(["lscpu", "--json"]))["lscpu"]
                     if item["field"] in {"Model name:", "Vendor ID:", "CPU(s):", "Architecture:"}},
              results=groups)
Path("phase1.json").write_text(json.dumps(result, indent=2) + "\n")
