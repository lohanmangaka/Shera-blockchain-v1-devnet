#!/usr/bin/env python3
"""Measure same-block Shera DEX calls on one Linux full validator."""

import argparse
from contextlib import nullcontext
import json
import os
from pathlib import Path
import socket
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
    parser.add_argument("--batch-sizes", default="14,31,32")
    parser.add_argument("--block-ms", type=int, default=1000)
    parser.add_argument("--state-dir", type=Path, help="Store the isolated devnet and results here")
    args = parser.parse_args()
    sizes = [int(value) for value in args.batch_sizes.split(",")]
    if not sizes or any(size < 1 or size > 48 for size in sizes):
        parser.error("batch sizes must be between 1 and 48")
    if len(set(sizes)) != len(sizes):
        parser.error("batch sizes must be unique")
    if args.block_ms < 50:
        parser.error("--block-ms must be at least 50")

    binary = args.binary.resolve(strict=True)
    if args.state_dir:
        args.state_dir.mkdir(parents=True)
    temporary = tempfile.TemporaryDirectory(prefix="shera-dex-batches-") if not args.state_dir else None
    directory = Path(args.state_dir or temporary.name).resolve()
    result_path = directory / "results.json"
    env = {key: value for key, value in os.environ.items() if not key.startswith("SHERA_")}

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    peer = f"127.0.0.1:{port}"
    network = directory / "net"
    client = ("--config", network / "config.toml")
    node_log = directory / "validator.log"

    def cli(*command):
        return subprocess.run([binary, *map(str, command)], cwd=directory, env=env,
                              capture_output=True, text=True, timeout=45, check=True)

    def request(path, body=None):
        url = f"http://{peer}/v1/{path}"
        request = urllib.request.Request(url, body, {"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=45) as response:
            return json.load(response)

    cli("devnet", network, "--validators", 1, "--fixed-committee", "--base-port", port,
        "--block-ms", args.block_ms, "--chain-id", "shera-dex-batch-bench")

    with node_log.open("wb") as log:
        server = subprocess.Popen([binary, "--config", network / "node-0/config.toml", "node", "serve"],
                                  cwd=directory, env=env, stdout=log, stderr=subprocess.STDOUT)

    def await_value(path):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and server.poll() is None:
            try:
                value = request(path)
                if value is not None:
                    return value
            except (urllib.error.URLError, TimeoutError):
                pass
            time.sleep(0.02)
        raise RuntimeError(f"Timed out waiting for {path}: {node_log.read_text()}")

    def submit_one(*command):
        tx = cli(*client, *command, "--peer", peer).stdout.strip()
        return await_value(f"receipt/{tx}")

    outcomes = []
    try:
        await_value("head")
        submit_one("faucet", "--amount", 1000)
        deployment = submit_one("deploy", "--code", POOL_SOURCE, "--name", "dex-pool", "--scope", "shared")
        pool = deployment["output"]
        wallet_index = 0

        for batch_size in sizes:
            traders = []
            slots = []
            for _ in range(batch_size):
                name = f"trader-{wallet_index:03d}"
                trader = json.loads(cli(*client, "wallet", "create", "--name", name).stdout)["address"]
                submit_one("faucet", "--address", trader, "--amount", 10)
                slot = wallet_index * 4
                initialized = submit_one("call", pool, "--slot", slot, "--public", "1,0,0,0,0")
                slots.append((slot, initialized["height"]))
                traders.append((name, trader))
                wallet_index += 1

            previous = await_value("head")
            envelopes = []
            reference_reserves = []
            metadata_by_id = {}
            proof_started = time.monotonic()
            for index, ((name, _), (slot, _)) in enumerate(zip(traders, slots)):
                amount = 100 + (index * 37 % 261)
                reserve_a, reserve_b = 30000, 40000
                reverse = index % 2 == 1
                reserve_in, reserve_out = (reserve_b, reserve_a) if reverse else (reserve_a, reserve_b)
                output = 997 * amount * reserve_out // (1000 * reserve_in + 997 * amount)
                args_public = f"0,0,{int(reverse)},{amount},{output}"
                envelope = directory / f"{name}.json"
                txid = cli(*client, "call", pool, "--slot", slot, "--from", name,
                           "--public", args_public, "--out", envelope).stdout.strip()
                data = json.loads(envelope.read_text())
                if (data["intent"]["nonce"] != 0
                        or data["intent"]["anchor"]["height"] != previous["height"] + 1):
                    raise RuntimeError("batched swap is anchored to the wrong block or nonce")
                envelopes.append((txid, envelope.read_bytes()))
                envelope.unlink()
                reference_reserves.append((slot, reserve_a + amount if not reverse else reserve_a - output,
                                           reserve_b + amount if reverse else reserve_b - output))
                metadata_by_id[txid] = reference_reserves[-1]
            proof_seconds = time.monotonic() - proof_started

            bodies = [body for _, body in envelopes]
            total_bytes = sum(map(len, bodies))
            batch_body = b"[" + b",".join(bodies) + b"]"
            start = time.monotonic()
            before = snapshot(server.pid)
            admitted_ids = request("submit-batch", batch_body)
            submitted = time.monotonic()
            expected_ids = [txid for txid, _ in envelopes]
            if admitted_ids != expected_ids:
                raise RuntimeError("node returned different batch transaction IDs")

            deadline = time.monotonic() + 45
            while time.monotonic() < deadline and server.poll() is None:
                head = await_value("head")
                if head["height"] > previous["height"]:
                    break
                time.sleep(0.02)
            else:
                raise RuntimeError(f"batch of {batch_size} did not finalize: {node_log.read_text()}")
            finalized = time.monotonic()
            after = snapshot(server.pid)
            block = request(f"block/{head['height']}")
            if block["header"]["tx_count"] > batch_size:
                raise RuntimeError("the block contains transactions outside the submitted batch")
            identity = lambda intent: json.dumps(intent, sort_keys=True, separators=(",", ":"))
            submitted_intents = {identity(json.loads(body)["intent"]): txid
                                 for txid, body in envelopes}
            included_ids = [submitted_intents.get(identity(tx["intent"])) for tx in block["transactions"]]
            if any(txid is None for txid in included_ids) or len(included_ids) != block["header"]["tx_count"]:
                raise RuntimeError("the block transaction bodies differ from the submitted pool calls")
            receipts = [await_value(f"receipt/{txid}") for txid in included_ids]
            if any(receipt["height"] != head["height"] for receipt in receipts):
                raise RuntimeError("batched calls finalized at different heights")
            if not block["certificate"]:
                raise RuntimeError("finalized pool block has no commit certificate")

            for txid in included_ids:
                slot, reserve_a, reserve_b = metadata_by_id[txid]
                actual = [json.loads(cli(*client, "template", "state", pool, "--slot", slot + index).stdout)
                          for index in range(4)]
                expected = [reserve_a, reserve_b, 65536 - reserve_a, 65536 - reserve_b]
                if actual != expected:
                    raise RuntimeError(f"slot {slot} differs from the reference: {actual} != {expected}")

            wall_ms = (finalized - start) * 1000
            outcome = {
                "submitted_calls": batch_size, "finalized_calls": len(included_ids),
                "excluded": batch_size - len(included_ids), "pending_after_commit": len(request("pending")),
                "finalized_height": head["height"],
                "envelope_bytes_total": total_bytes, "prepare_and_sign_seconds": round(proof_seconds, 2),
                "batch_admission_ms": round((submitted - start) * 1000, 1),
                "admission_to_finality_ms": round((finalized - submitted) * 1000, 1),
                "submit_to_finality_ms": round(wall_ms, 1),
                "submit_to_finality_transactions_per_second": round(len(included_ids) * 1000 / wall_ms, 2),
                "validator_cpu_ms": after["cpu_ms"] - before["cpu_ms"],
                "validator_peak_rss_kib": after["peak_rss_kib"],
                "certificate_signatures": len(block["certificate"]),
            }
            outcomes.append(outcome)
            report = {"pool_template": pool, "block_ms": args.block_ms,
                      "note": "Each independent swap uses the same registered template, a distinct initialized pool slot, and a separately funded signer. Proofs are prepared locally before timed batch submission.",
                      "batches": outcomes}
            result_path.write_text(json.dumps(report, indent=2) + "\n")
            print(json.dumps(outcome), flush=True)

        print(json.dumps(report, indent=2))
    except subprocess.CalledProcessError as error:
        raise RuntimeError(error.stderr.strip()) from error
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=5)
        if temporary:
            temporary.cleanup()


if __name__ == "__main__":
    main()
