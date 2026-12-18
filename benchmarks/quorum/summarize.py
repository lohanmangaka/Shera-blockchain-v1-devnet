"""Summarize the two quorum-network-* artifacts from one Shera checks run."""

import csv
import json
import sys
from collections import Counter
from pathlib import Path


def summarize(path):
    data = json.loads(path.read_text())
    nodes = data["validator_stats"]
    _, profile, trial, mode = path.stem.split("-")
    if (profile, mode) != (data["profile"], data["quorum_mode"]):
        raise ValueError(f"incorrect label for {path}")
    if data["validators"] != len(nodes) or data["signed"] != data["accepted"] + data["dropped"]:
        raise ValueError(f"incomplete load accounting in {path}")
    if data["accepted"] != data["finalized"] + data["unfinalized"]:
        raise ValueError(f"incomplete finality accounting in {path}")
    result = dict(profile=profile, trial=trial, mode=mode)
    for key in ("validators", "offered_tps", "signed", "accepted", "dropped", "failed",
                "unfinalized", "finalized", "window_seconds", "finalized_tps", "blocks",
                "late_round_blocks"):
        result[key] = data[key]
    result.update(
        p50_ms=data["finality_ms"]["p50"],
        p95_ms=data["finality_ms"]["p95"],
        total_upload_mb=round(sum(n["sent_mb"] for n in nodes), 3),
        total_cpu_s=round(sum(n["cpu_seconds"] for n in nodes), 2),
        max_node_rss_mib=max(n["peak_rss_mib"] for n in nodes),
        timeouts=sum(n["timeouts"] for n in nodes),
    )
    # RPC counters include warmup and drain checks. Never subtract these
    # from the link counters, whose observation window is shorter.
    for kind in ("legacy", "packed", "local", "repair", "share", "full", "stale", "skipped"):
        total = Counter()
        for node in nodes:
            total.update(node["quorum_traffic_since_start"].get(kind, {}))
        result[kind + "_attempts"] = total["attempts"]
        if kind not in ("stale", "skipped"):
            result[kind + "_ok"] = total["successes"]
            result[kind + "_bytes"] = total["body_bytes"]
    return result


def main():
    rows = [summarize(p) for p in sorted(Path(sys.argv[1]).rglob("qc-*.json"))]
    if not rows:
        raise SystemExit("Expected the artifact directory with qc-*.json files")
    writer = csv.DictWriter(sys.stdout, fieldnames=rows[0].keys(), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)


if __name__ == "__main__":
    main()
