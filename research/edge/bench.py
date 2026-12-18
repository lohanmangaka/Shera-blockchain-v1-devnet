"""Use fresh processes so a previous sample cannot pre-verify wallet signatures."""
import collections
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import tempfile

cpu = min(os.sched_getaffinity(0))
os.sched_setaffinity(0, {cpu})
samples = collections.defaultdict(list)
processes = []


def run(name, *args):
    command = ["target/release/examples/" + name, *map(str, args)]
    with tempfile.NamedTemporaryFile() as timer:
        raw = subprocess.check_output(
            ["/usr/bin/time", "-f", "%M %U %S %e", "-o", timer.name, *command],
            text=True, timeout=180)
        rss, user, kernel, wall = Path(timer.name).read_text().split()
        processes.append(dict(name=name, args=args, kib=int(rss),
                              user_s=float(user), system_s=float(kernel), wall_s=float(wall)))
    return [json.loads(line) for line in raw.splitlines()]


for row in run("layers") + run("public") + run("public31"):
    samples[row.pop("kind")].append(row)
for rate in (2, 16):
    for row in run("floor", "packed", 7, rate, 425, 58):
        assert row["cells"] == 425 * 58 and row["symbols"] == 512 * rate * 58
        samples[f"stack-{rate}"].append(row)
for rep in range(3):
    counts = [0, 1, 16, 32, 64, 128]
    for count in counts[rep:] + counts[:rep]:
        rows = run("native", count)
        assert len(rows) == (9 if count else 36)
        for row in rows:
            name = row.pop("kind")
            if count:
                slices = row.pop("slices")
                assert len(slices) == count and sum(s[0] for s in slices) == 936
                row.update(sum_ns=sum(s[-1] for s in slices),
                           max_ns=max(s[-1] for s in slices))
                for size, apply, finish, total in slices:
                    samples[f"one-{count}"].append(dict(size=size, apply_ns=apply,
                                                      finish_ns=finish, total_ns=total))
            samples[name].append(row)

# Separate producers and verifiers so wallet cache entries cannot cross over.
for count in (16, 32):
    for _ in range(3):
        for op in ("build", "check"):
            for row in run("audit", op, count):
                samples[row.pop("kind")].append(row)
    assert len(samples[f"audit-{count}"]) == count * 27

summary = {}
for name, rows in samples.items():
    stats = {}
    for k in rows[0]:
        if k.endswith("_ns") or k.endswith("bytes") or k in {"nodes", "groups"}:
            v = sorted(r[k] for r in rows)
            stats[k] = [statistics.median(v), v[math.ceil(len(v)*.95)-1]]
    print(name, len(rows), stats, flush=True)
    summary[name] = stats
result = dict(commit=os.environ["GITHUB_SHA"], run=os.environ["GITHUB_RUN_ID"],
              arch=os.uname().machine, cpu=cpu, processes=processes, summary=summary,
              samples=samples)
Path("edge.json").write_text(json.dumps(result, separators=(",", ":")) + "\n")
