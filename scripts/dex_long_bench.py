#!/usr/bin/env python3
"""Run repeated batches through one edge-device Shera validator."""

import argparse
import json
import os
from pathlib import Path
import socket
import statistics
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

from edge_profile import snapshot


POOL_SOURCE = Path(__file__).resolve().parents[1] / "examples/dex-pool.shera"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--blocks", type=int, default=50)
    parser.add_argument("--transactions-per-block", type=int, default=8)
    parser.add_argument("--block-ms", type=int, default=250)
    parser.add_argument("--state-dir", type=Path, required=True)
    args = parser.parse_args()
    if args.blocks < 1 or args.transactions_per_block < 1:
        parser.error("block and transaction counts must be positive")

    binary = args.binary.resolve(strict=True)
    args.state_dir.mkdir(parents=True, exist_ok=False)
    directory = args.state_dir.resolve()
    env = {key: value for key, value in os.environ.items() if not key.startswith("SHERA_")}
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    peer = f"127.0.0.1:{port}"
    network = directory / "net"
    client = ("--config", network / "config.toml")
    log = directory / "validator.log"
    report_path = directory / "results.json"

    def cli(*command):
        return subprocess.run([binary, *map(str, command)], cwd=directory, env=env,
                              capture_output=True, text=True, timeout=45, check=True)

    def request(path, body=None):
        url = f"http://{peer}/v1/{path}"
        request = urllib.request.Request(url, body, {"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=3) as response:
            return json.load(response)

    cli("devnet", network, "--validators", 1, "--fixed-committee", "--base-port", port,
        "--block-ms", args.block_ms, "--chain-id", "shera-dex-long-bench")
    with log.open("wb") as output:
        server = subprocess.Popen([binary, "--config", network / "node-0/config.toml", "node", "serve"],
                                  cwd=directory, env=env, stdout=output, stderr=subprocess.STDOUT)

    def await_value(path, timeout=30):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and server.poll() is None:
            try:
                value = request(path)
                if value is not None:
                    return value
            except (urllib.error.URLError, TimeoutError):
                pass
            time.sleep(0.02)
        raise RuntimeError(f"Timed out waiting for {path}: {log.read_text()}")

    def submit_one(*command):
        tx = cli(*client, *command, "--peer", peer).stdout.strip()
        return await_value(f"receipt/{tx}")

    try:
        await_value("head")
        submit_one("faucet", "--amount", 1000)
        deployment = submit_one("deploy", "--code", POOL_SOURCE, "--name", "dex-pool", "--scope", "shared")
        pool = deployment["output"]
        traders = []
        reserves = []
        for index in range(args.transactions_per_block):
            name = f"trader-{index:03d}"
            trader = json.loads(cli(*client, "wallet", "create", "--name", name).stdout)["address"]
            submit_one("faucet", "--address", trader, "--amount", 100)
            slot = index * 4
            submit_one("call", pool, "--slot", slot, "--public", "1,0,0,0,0")
            traders.append((name, trader, slot))
            reserves.append([30000, 40000])

        outcomes = []
        run_started = time.monotonic()
        for block_index in range(args.blocks):
            parent = await_value("head")
            previous_height = parent["height"]
            prepared_start = time.monotonic()
            envelopes = []
            next_reserves = []
            for index, (name, _, slot) in enumerate(traders):
                reserve_a, reserve_b = reserves[index]
                reverse = (block_index + index) % 2 == 1
                amount = 100 + ((block_index * 17 + index * 37) % 261)
                reserve_in, reserve_out = (reserve_b, reserve_a) if reverse else (reserve_a, reserve_b)
                quote = 997 * amount * reserve_out // (1000 * reserve_in + 997 * amount)
                public = f"0,0,{int(reverse)},{amount},{quote}"
                envelope = directory / f"batch-{block_index:03d}-{index:03d}.json"
                txid = cli(*client, "call", pool, "--slot", slot, "--from", name,
                           "--public", public, "--out", envelope).stdout.strip()
                transaction = json.loads(envelope.read_text())
                if transaction["intent"]["anchor"]["height"] != previous_height + 1:
                    raise RuntimeError("a swap was prepared against another block")
                envelopes.append((txid, envelope.read_bytes()))
                next_reserves.append([reserve_a + amount, reserve_b - quote] if not reverse
                                     else [reserve_a - quote, reserve_b + amount])
            prepared = time.monotonic()

            body = b"[" + b",".join(raw for _, raw in envelopes) + b"]"
            before = snapshot(server.pid)
            submitted = time.monotonic()
            if request("submit-batch", body) != [txid for txid, _ in envelopes]:
                raise RuntimeError("node returned different batch transaction IDs")
            accepted = time.monotonic()
            deadline = time.monotonic() + 45
            while time.monotonic() < deadline and server.poll() is None:
                head = await_value("head")
                if head["height"] > previous_height:
                    break
                time.sleep(0.02)
            else:
                raise RuntimeError(f"block {block_index + 1} did not finalize: {log.read_text()}")

            block = request(f"block/{head['height']}")
            if block["header"]["tx_count"] != len(envelopes) or not block["certificate"]:
                raise RuntimeError("a full batch did not finalize in one certified block")
            for txid, _ in envelopes:
                receipt = await_value(f"receipt/{txid}")
                if receipt["height"] != head["height"]:
                    raise RuntimeError("batch receipts do not share the finalized block")
            finalized = time.monotonic()
            after = snapshot(server.pid)
            reserves = next_reserves
            row = {
                "block": block_index + 1, "height": head["height"], "transactions": len(envelopes),
                "proof_generation_ms": round((prepared - prepared_start) * 1000, 1),
                "batch_admission_ms": round((accepted - submitted) * 1000, 1),
                "admission_to_finality_ms": round((finalized - accepted) * 1000, 1),
                "submit_to_finality_ms": round((finalized - submitted) * 1000, 1),
                "observed_tps": round(len(envelopes) * 1000 / ((finalized - submitted) * 1000), 2),
                "validator_cpu_ms": round(after["cpu_ms"] - before["cpu_ms"], 1),
                "validator_peak_rss_kib": after["peak_rss_kib"],
                "certificate_signatures": len(block["certificate"]),
            }
            outcomes.append(row)
            timings = [sample["submit_to_finality_ms"] for sample in outcomes]
            report = {
                "system": os.uname().machine, "block_limit_bytes": 16 * 1024 * 1024,
                "blocks_requested": args.blocks, "transactions_per_block": args.transactions_per_block,
                "blocks_completed": len(outcomes), "transactions_finalized": sum(r["transactions"] for r in outcomes),
                "wall_seconds": round(time.monotonic() - run_started, 2),
                "median_submit_to_finality_ms": round(statistics.median(timings), 1),
                "median_submit_to_finality_tps": round(statistics.median(
                    r["transactions"] * 1000 / r["submit_to_finality_ms"] for r in outcomes), 2),
                "max_validator_cpu_ms_per_block": max(r["validator_cpu_ms"] for r in outcomes),
                "max_validator_peak_rss_kib": max(r["validator_peak_rss_kib"] for r in outcomes),
                "batches": outcomes,
            }
            report_path.write_text(json.dumps(report, indent=2) + "\n")
            if (block_index + 1) % 5 == 0 or block_index + 1 == args.blocks:
                print(json.dumps({"progress_blocks": block_index + 1, "height": head["height"],
                                  "block_ms": row["submit_to_finality_ms"],
                                  "proof_ms": row["proof_generation_ms"],
                                  "max_rss_mib": round(after["peak_rss_kib"] / 1024, 1)}), flush=True)
        actual = []
        for _, _, slot in traders:
            actual.extend(json.loads(cli(*client, "template", "state", pool, "--slot", slot + offset).stdout)
                          for offset in range(4))
        expected = [value for reserve_a, reserve_b in reserves
                    for value in (reserve_a, reserve_b, 65536 - reserve_a, 65536 - reserve_b)]
        if actual != expected:
            raise RuntimeError("final DEX reserves do not match the reference calculations")
        print(json.dumps(report, indent=2))
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=5)


if __name__ == "__main__":
    main()
