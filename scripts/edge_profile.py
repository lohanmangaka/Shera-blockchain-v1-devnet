#!/usr/bin/env python3
"""Measure native Shera processes on Linux with one validator and one transfer."""

import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


def snapshot(pid):
    stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    status = dict(line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines())
    return {
        "cpu_ms": (int(stat[11]) + int(stat[12])) * 1000 / os.sysconf("SC_CLK_TCK"),
        "rss_kib": int(status["VmRSS"].split()[0]),
        "peak_rss_kib": int(status["VmHWM"].split()[0]),
        "threads": int(status["Threads"]),
        "voluntary_context_switches": int(status["voluntary_ctxt_switches"]),
    }


def sample(before, after, start):
    return {
        "wall_ms": round((time.monotonic() - start) * 1000, 1),
        "cpu_ms": after["cpu_ms"] - before["cpu_ms"],
        "rss_kib": after["rss_kib"],
        "peak_rss_kib": after["peak_rss_kib"],
        "threads": after["threads"],
        "main_thread_voluntary_context_switches": (
            after["voluntary_context_switches"] - before["voluntary_context_switches"]
        ),
    }


def profile(node, light, work, staked):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]

    env = {key: value for key, value in os.environ.items() if not key.startswith("SHERA_")}
    env["LC_ALL"] = "C"
    network = work / "net"
    client = [node, "--config", network / "config.toml"]
    config = network / "node-0/config.toml"
    local = [node, "--config", config]
    peer = f"127.0.0.1:{port}"

    def run(*args):
        return subprocess.check_output(args, cwd=work, env=env, text=True, timeout=45).strip()

    def timed(*args):
        stats = work / "process.stats"
        output = run("/usr/bin/time", "-f", "%U %S %M", "-o", stats, *args)
        user, system, peak = stats.read_text().split()
        return json.loads(output), {
            "cpu_ms": round((float(user) + float(system)) * 1000, 1),
            "peak_rss_kib": int(peak),
        }

    def read(route):
        with urllib.request.urlopen(f"http://{peer}/v1/{route}", timeout=1) as result:
            return json.load(result)

    # A fixed standalone validator waits for pending work. The staked variant
    # also advances empty blocks so epoch transitions can activate new voters.
    rules = [] if staked else ["--fixed-committee"]
    run(node, "devnet", network, "--validators", "1", "--base-port", str(port),
        "--block-ms", "1000", *rules)
    log = work / "validator.log"
    with log.open("wb") as stream:
        server = subprocess.Popen([*local, "node", "serve"], cwd=work, env=env,
                                  stdout=stream, stderr=subprocess.STDOUT)

    def wait(route):
        deadline = time.monotonic() + 20
        while server.poll() is None and time.monotonic() < deadline:
            try:
                value = read(route)
                if value is not None:
                    return value
            except (urllib.error.URLError, TimeoutError):
                pass
            time.sleep(0.02)
        raise RuntimeError(f"validator did not answer {route}: {log.read_text()}")

    try:
        first = wait("head")["height"]
        start = time.monotonic()
        before = snapshot(server.pid)
        time.sleep(8)
        empty = sample(before, snapshot(server.pid), start)
        empty["blocks"] = read("head")["height"] - first
        if staked:
            assert empty["blocks"] > 0, empty
            return {"staked_without_transactions": empty}
        assert empty["blocks"] == 0, empty

        observer = work / "observer.db"
        checkpoint = work / "checkpoint.json"
        genesis = network / "genesis.json"
        run(node, "-d", observer, "init", "--genesis", genesis)
        run(node, "light", "init", "--genesis", genesis, "--checkpoint", checkpoint)
        bob = json.loads(run(*client, "wallet", "create", "--name", "bob"))["address"]
        start = time.monotonic()
        before = snapshot(server.pid)
        tx = run(*client, "faucet", "--address", bob, "--amount", "10", "--peer", peer)
        receipt = wait(f"receipt/{tx}")
        produce = sample(before, snapshot(server.pid), start)
        block = read(f"block/{receipt['height']}")
        assert block["header"]["tx_count"] == 1 and block["transfer_proof"], block["header"]

        observed, replay = timed(node, "-d", observer, "node", "sync", "--peer", peer)
        certified, sync = timed(light, "--checkpoint", checkpoint, "sync", "--peer", peer)
        assert observed == certified == block["header"]
        return {"fixed_idle": empty, "produce_one_transfer": produce,
                "full_replay_one_block": replay, "light_sync_one_header": sync}
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=5)


if __name__ == "__main__":
    node, light = (Path(arg).resolve(strict=True) for arg in sys.argv[1:])
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        result = {"system": platform.machine(), "node_bytes": node.stat().st_size,
                  "light_bytes": light.stat().st_size}
        for staked in (False, True):
            case = work / str(staked)
            case.mkdir()
            result.update(profile(node, light, case, staked))
        print(json.dumps(result, indent=2))
