#!/usr/bin/env python3
"""Independently replay a completed, unpruned dex_long_bench.py --settled run."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import resource
import socket
import sqlite3
import subprocess
import time
import urllib.error
import urllib.request


def child_cpu():
    # During sync the serving peer is still running. Only the completed
    # client contributes to this delta, including both verification threads.
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def database_size(path):
    reader = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    try:
        count, = reader.execute("PRAGMA page_count").fetchone()
        page_size, = reader.execute("PRAGMA page_size").fetchone()
        bodies, = reader.execute("SELECT count(*) FROM blocks WHERE height>0").fetchone()
        receipts, = reader.execute("SELECT count(*) FROM receipts").fetchone()
        return {"bytes": count * page_size, "bodies": bodies, "receipts": receipts}
    finally:
        reader.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="shera, with shera-light in the same directory")
    parser.add_argument("archive", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--retain-blocks", type=int, default=4)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    light = binary.with_name("shera-light").resolve(strict=True)
    archive = args.archive.resolve(strict=True)
    source = json.loads((archive / "results.json").read_text())
    if source["mode"] != "settled" or not source.get("wallets_and_supply_verified"):
        parser.error("need a completed token settlement run")
    if not 1 <= args.retain_blocks <= source["blocks_completed"]:
        parser.error("choose a history window within the measured run")
    network = archive / "net"
    database = network / "node-0/shera.db"
    genesis = network / "genesis.json"
    stored = database_size(database)
    if stored["bodies"] != source["batches"][-1]["height"]:
        parser.error("source history is incomplete")
    work = args.destination.resolve()
    work.mkdir(parents=True, exist_ok=False)
    replica = work / "replica.db"
    checkpoint = work / "light.json"
    env = {k: v for k, v in os.environ.items() if not k.startswith("SHERA_")}

    def run(*command):
        return subprocess.check_output([*map(str, command)], text=True, cwd=work,
                                       env=env, timeout=300).strip()

    @contextmanager
    def observer(path):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            peer = f"127.0.0.1:{sock.getsockname()[1]}"
        with (work / (path.stem + ".log")).open("w") as output:
            server = subprocess.Popen([binary, "--db-path", path, "node", "serve",
                                       "--observer", "--listen", peer], cwd=work, env=env,
                                      stdout=output, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 15
                while server.poll() is None and time.monotonic() < deadline:
                    try:
                        with urllib.request.urlopen(f"http://{peer}/v1/head", timeout=2) as response:
                            head = json.load(response)
                        break
                    except (urllib.error.URLError, TimeoutError):
                        time.sleep(0.05)
                else:
                    raise RuntimeError("observer did not start")
                yield peer, head
            finally:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)

    run(binary, "--db-path", replica, "init", "--genesis", genesis,
        "--retain-blocks", args.retain_blocks)
    run(binary, "light", "init", "--genesis", genesis, "--checkpoint", checkpoint)
    with observer(database) as (peer, archived):
        cpu = child_cpu()
        start = time.monotonic()
        full = json.loads(run(binary, "--db-path", replica, "node", "sync", "--peer", peer))
        full_seconds = time.monotonic() - start
        full_cpu = child_cpu() - cpu
        if full != archived:
            raise RuntimeError("full replay diverged from the archive")

    retained = database_size(replica)
    if (retained["bodies"] != args.retain_blocks
            or retained["receipts"] != args.retain_blocks * source["transactions_per_block"]):
        raise RuntimeError("retention window mismatch")
    # The light client sees only the restarted replica, including pruned heights.
    with observer(replica) as (peer, restarted):
        cpu = child_cpu()
        start = time.monotonic()
        synced = json.loads(run(light, "--checkpoint", checkpoint, "sync", "--peer", peer,
                                "--max-headers", 4096))
        light_seconds = time.monotonic() - start
        light_cpu = child_cpu() - cpu
        if synced != archived or restarted != archived:
            raise RuntimeError("light or restarted full node disagrees with the archive")
        wallet = (binary, "--config", network / "config.toml", "wallet")
        for i in range(source["traders"]):
            name = f"trader-{i:03d}"
            address = run(*wallet, "address", "--name", name)
            expected = json.loads(run(*wallet, "balance", "--wallet", name))
            for symbol in ("DEXA", "DEXB"):
                verified = json.loads(run(light, "--checkpoint", checkpoint, "balance",
                                          address, "--peer", peer, "--token", symbol))
                if verified["balance"] != expected[symbol] or verified["height"] != archived["height"]:
                    raise RuntimeError("light balance mismatch")
    result = {
        "archive": stored, "replica": retained, "height": archived["height"],
        "swaps": source["transactions_finalized"], "state_root": archived["state_root"],
        "full_sync_seconds": round(full_seconds, 3), "light_sync_seconds": round(light_seconds, 3),
        "full_sync_cpu_seconds": round(full_cpu, 3), "light_sync_cpu_seconds": round(light_cpu, 3),
        "verified_token_balances": 2 * source["traders"],
    }
    (work / "results.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
