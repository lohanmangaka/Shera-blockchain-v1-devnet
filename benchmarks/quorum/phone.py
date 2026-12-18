"""Run the small quorum example twice, with low priority on Linux."""

import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time


def measure(binary):
    start = time.monotonic()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    peak = 0
    # Five short records fit comfortably in a pipe for 31 samples.
    with subprocess.Popen([binary, "31"], stdout=subprocess.PIPE, text=True) as child:
        while child.poll() is None:
            try:
                status = Path(f"/proc/{child.pid}/status").read_text()
            except OSError:
                break
            for line in status.splitlines():
                if line.startswith("VmHWM:"):
                    peak = max(peak, int(line.split()[1]))
            time.sleep(0.02)
        output, _ = child.communicate()
        if child.returncode:
            raise SystemExit(f"quorum_lab exited with {child.returncode}")
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    return {
        "wall_seconds": round(time.monotonic() - start, 3),
        "cpu_seconds": round(after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime, 3),
        "sampled_hwm_kib": peak,
        "ru_maxrss_kib": after.ru_maxrss,
        "results": [json.loads(line) for line in output.splitlines()],
    }


if __name__ == "__main__":
    os.nice(15)
    binary = Path(sys.argv[1]).resolve(strict=True)
    first = measure(binary)
    time.sleep(0.25)
    print(json.dumps([first, measure(binary)], indent=2))
