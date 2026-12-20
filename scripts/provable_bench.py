"""Run in CI on one core. Each measurement starts with an empty signature cache."""
import json
import math
import os
from pathlib import Path
from statistics import median
import subprocess
import sys
import tempfile


def run(phase, path, calls):
    timer = path / "time.txt"
    cmd = ["/usr/bin/time", "-f", "%M", "-o", str(timer),
           sys.argv[1], "--ignored", "--exact", "profile_contract_vm", "--nocapture"]
    result = subprocess.check_output(cmd, text=True, timeout=120, env=dict(
        os.environ, VM_CALLS=str(calls), VM_PHASE=phase, VM_FIXTURE=str(path)))
    assert "1 passed" in result, result
    if phase == "setup":
        return {}
    row, = (json.loads(s.split("MEASURE ", 1)[1]) for s in result.splitlines() if "MEASURE " in s)
    row[phase+"_kib"] = int(timer.read_text())
    row.update(row.pop("stats", {}))
    return row


def quantiles(v):
    return [median(v), sorted(v)[math.ceil(.95*len(v))-1]]


def summarize(data):
    out = {}
    for name, samples in data.items():
        out[name] = {k: quantiles([s[k] for s in samples]) for k in samples[0]}
    return out


def main():
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    model = next(s.split(":", 1)[1].strip() for s in subprocess.check_output(
        ["lscpu"], text=True).splitlines() if s.startswith("Model name:"))
    samples = {}
    for n in [1, 0, 58, 936]:
        case = str(n) if n else "mixed"
        samples[case] = []
        # Three independently signed blocks per case. Rotate position of
        # native replay. The verifier always gets a newly created proof.
        for rep in range(3):
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)
                run("setup", path, n)
                for trial in range(3):
                    phases = ["prove", "verify"]
                    phases.insert((rep+trial) % 3, "native")
                    row = {}
                    for phase in phases:
                        row.update(run(phase, path, n))
                    assert row["calls"] == (n or 9) and row["successes"] == (n or 4)
                    assert row["proof_bytes"] == sum(row[k+"_bytes"] for k in ("state", "advice", "stark"))
                    row["committed"] = row["padded_rows"] * row["width"]
                    row["active"] = row["active_rows"] * row["width"]
                    samples[case].append(row)
        print(case, summarize({case: samples[case]})[case], flush=True)
    report = dict(commit=os.environ["GITHUB_SHA"], run=os.environ["GITHUB_RUN_ID"],
                  cpu=cpu, model=model, samples=samples, summary=summarize(samples))
    Path("vm-results.json").write_text(json.dumps(report, indent=2)+"\n")


if __name__ == "__main__":
    main()
