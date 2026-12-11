#!/usr/bin/env python3
"""Deploy a simulated DEX and measure serial transactions on one Linux node."""

import argparse
from contextlib import nullcontext
import json
import os
from pathlib import Path
import resource
import socket
import statistics
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

from edge_profile import snapshot


POOL_SOURCE = Path(__file__).resolve().parents[1] / "examples/dex-pool.shera"
SUPPLY = 65536


def benchmark(binary, directory, swaps, block_ms):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    peer = f"127.0.0.1:{port}"
    network = directory / "net"
    env = {name: value for name, value in os.environ.items() if not name.startswith("SHERA_")}
    client = ("--config", network / "config.toml")

    def cli(*args, check=True):
        return subprocess.run([binary, *map(str, args)], cwd=directory, env=env,
                              capture_output=True, text=True, timeout=45, check=check)

    cli("devnet", network, "--validators", 1, "--fixed-committee", "--base-port", port,
        "--block-ms", block_ms, "--chain-id", "shera-dex-bench")
    trader = json.loads(cli(*client, "wallet", "create", "--name", "trader").stdout)["address"]
    log = directory / "validator.log"
    with log.open("wb") as output:
        server = subprocess.Popen([binary, "--config", network / "node-0/config.toml", "node", "serve"],
                                  cwd=directory, env=env, stdout=output, stderr=subprocess.STDOUT)

    def request(path, body=None):
        url = f"http://{peer}/v1/{path}"
        request = urllib.request.Request(url, body, {"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=2) as response:
            return json.load(response)

    def await_value(path):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and server.poll() is None:
            try:
                value = request(path)
                if value is not None:
                    return value
            except (urllib.error.URLError, TimeoutError):
                pass
            time.sleep(0.02)
        raise RuntimeError(f"Timed out waiting for {path}: {log.read_text()}")

    def send(*args):
        tx = cli(*client, *args, "--peer", peer).stdout.strip()
        return await_value(f"receipt/{tx}")

    try:
        await_value("head")
        send("faucet", "--address", trader, "--amount", 10)
        deployed = send("deploy", "--code", POOL_SOURCE, "--name", "dex-pool", "--scope", "shared")
        pool = deployed["output"]
        initialized = send("call", pool, "--public", "1,0,0,0,0")
        reserve_a, reserve_b = 30000, 40000
        height = initialized["height"]
        print(f"Pool {pool} initialized at block {height}", flush=True)

        args = (*client, "call", pool, "--out", directory / "rejected.json")
        quote = 997 * 200 * reserve_b // (1000 * reserve_a + 997 * 200)
        for wrong_quote in (quote - 1, quote + 1):
            rejected = cli(*args, "--public", f"0,0,0,200,{wrong_quote}", check=False)
            if rejected.returncode == 0 or "template assertion failed" not in rejected.stderr:
                raise RuntimeError(f"Incorrect swap quote was not rejected by the circuit: {rejected.stderr}")

        def prepare_call(signer, liquidity, reverse, amount_in, amount_out, envelope):
            public = f"0,{int(liquidity)},{int(reverse)},{amount_in},{amount_out}"
            return cli(*client, "call", pool, "--from", signer, "--public", public,
                       "--out", envelope).stdout.strip()

        def call(operation, signer, liquidity, reverse, amount_in, amount_out):
            nonlocal height
            envelope = directory / f"transaction-{height + 1}.json"
            start = time.monotonic()
            tx = prepare_call(signer, liquidity, reverse, amount_in, amount_out, envelope)
            prepared = time.monotonic()
            body = envelope.read_bytes()
            if request("submit", body) != tx:
                raise RuntimeError("node returned another transaction ID")
            admitted = time.monotonic()
            receipt = await_value(f"receipt/{tx}")
            finalized = time.monotonic()
            if receipt["height"] != height + 1:
                raise RuntimeError("unexpected finalized block height")
            height = receipt["height"]
            proof = json.loads(body)["action_proof"]["stark"]
            amounts = {"delta_a": amount_in, "delta_b": amount_out} if liquidity else {
                "amount_in": amount_in, "amount_out": amount_out,
            }
            return {"operation": operation, "signer": signer, "height": height,
                    **amounts, "proof_bytes": len(proof) // 2,
                    "prepare_ms": (prepared - start) * 1000,
                    "admit_ms": (admitted - prepared) * 1000,
                    "finality_ms": (finalized - admitted) * 1000,
                    "end_to_end_ms": (finalized - start) * 1000}

        records = []
        start = time.monotonic()
        validator_before = snapshot(server.pid)
        delta_a = 1800
        delta_b = delta_a * reserve_b // reserve_a
        records.append(call("add_liquidity", "default", True, False, delta_a, delta_b))
        reserve_a += delta_a
        reserve_b += delta_b
        for index in range(swaps):
            reverse = index % 2 == 1
            amount = 100 + (index * 37 % 261)
            reserve_in, reserve_out = (reserve_b, reserve_a) if reverse else (reserve_a, reserve_b)
            output = 997 * amount * reserve_out // (1000 * reserve_in + 997 * amount)
            if (reserve_in + amount) * (reserve_out - output) < reserve_in * reserve_out:
                raise RuntimeError("reference swap lowered the constant product")
            if reverse:
                records.append(call("swap_b_to_a", "default", False, True, amount, output))
                reserve_b += amount
                reserve_a -= output
            else:
                records.append(call("swap_a_to_b", "trader", False, False, amount, output))
                reserve_a += amount
                reserve_b -= output
        delta_a = 900
        delta_b = delta_a * reserve_b // reserve_a
        records.append(call("remove_liquidity", "default", True, True, delta_a, delta_b))
        reserve_a -= delta_a
        reserve_b -= delta_b
        elapsed = time.monotonic() - start
        validator_after = snapshot(server.pid)

        # An independent wallet transfer can finalize in the same block as the swap.
        asset = "DXB"
        created = send("token", "create", "--name", "DEX Bench Token", "--symbol", asset,
                       "--decimals", 0, "--supply", 10000)
        swap_envelope = directory / "mixed-swap.json"
        transfer_envelope = directory / "mixed-transfer.json"
        amount = 250
        output = 997 * amount * reserve_b // (1000 * reserve_a + 997 * amount)
        start = time.monotonic()
        swap_id = prepare_call("trader", False, False, amount, output, swap_envelope)
        transfer_id = cli(*client, "send", "--from", "default", "--to", trader, "--amount", 10,
                          "--token", asset, "--out", transfer_envelope).stdout.strip()
        body = b"[" + b",".join(path.read_bytes() for path in (swap_envelope, transfer_envelope)) + b"]"
        prepared = time.monotonic()
        ids = [swap_id, transfer_id]
        if request("submit-batch", body) != ids:
            raise RuntimeError("node returned different batch transaction IDs")
        admitted = time.monotonic()
        height = created["height"] + 1
        if [await_value(f"receipt/{tx}")["height"] for tx in ids] != [height, height]:
            raise RuntimeError("swap and wallet transfer did not finalize in the same block")
        finalized = time.monotonic()
        reserve_a += amount
        reserve_b -= output
        mixed = {
            "height": height, "transactions": 2, "transfer_asset": asset, "transfer_amount": 10,
            "prepare_ms": round((prepared - start) * 1000, 1),
            "admit_ms": round((admitted - prepared) * 1000, 1),
            "finality_ms": round((finalized - admitted) * 1000, 1),
            "end_to_end_ms": round((finalized - start) * 1000, 1),
        }
        peak_cli = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        validator_peak = snapshot(server.pid)["peak_rss_kib"]

        expected = [reserve_a, reserve_b, SUPPLY - reserve_a, SUPPLY - reserve_b]
        actual = [json.loads(cli(*client, "template", "state", pool, "--slot", slot).stdout)
                  for slot in range(len(expected))]
        if actual != expected:
            raise RuntimeError(f"Pool state {actual} differs from reference {expected}")
        final = await_value(f"header/{height}")
        if not final["certificate"] or final["header"]["tx_count"] != 2:
            raise RuntimeError("Missing finality certificate or unexpected block contents")
        balances = json.loads(cli(*client, "wallet", "balance", "--wallet", "trader", "--token", asset).stdout)
        if balances[asset] != "10":
            raise RuntimeError(f"Unexpected transferred token balance: {balances}")

        swaps_only = records[1:-1]
        return {
            "pool": pool, "block_ms": block_ms, "swaps": swaps, "serial_finalized": len(records),
            "wall_seconds": round(elapsed, 3), "observed_tps": round(len(records) / elapsed, 3),
            "serial_swap_tps": round(swaps * 1000 / sum(row["end_to_end_ms"] for row in swaps_only), 3),
            "median_swap_ms": {phase: round(statistics.median(row[phase] for row in swaps_only), 1)
                               for phase in ("prepare_ms", "admit_ms", "finality_ms", "end_to_end_ms")},
            "validator_cpu_ms": validator_after["cpu_ms"] - validator_before["cpu_ms"],
            "validator_peak_rss_kib": validator_peak, "cli_peak_rss_kib": peak_cli,
            "reserve_a": reserve_a, "reserve_b": reserve_b, "rejected_quotes": 2,
            "mixed_block": mixed, "serial_transactions": records,
        }
    except subprocess.CalledProcessError as error:
        raise RuntimeError(error.stderr.strip()) from error
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--swaps", type=int, default=8)
    parser.add_argument("--block-ms", type=int, default=250)
    parser.add_argument("--state-dir", type=Path, help="Keep the new devnet and results in this directory")
    args = parser.parse_args()
    if args.swaps < 1:
        parser.error("--swaps must be positive")
    binary = args.binary.resolve(strict=True)
    if args.state_dir:
        args.state_dir.mkdir(parents=True)
    directory = nullcontext(args.state_dir) if args.state_dir else tempfile.TemporaryDirectory(prefix="shera-dex-")
    with directory as path:
        report = benchmark(binary, Path(path).resolve(), args.swaps, args.block_ms)
        report_json = json.dumps(report, indent=2)
        if args.state_dir:
            (args.state_dir / "results.json").write_text(report_json + "\n")
        print(report_json)


if __name__ == "__main__":
    main()
