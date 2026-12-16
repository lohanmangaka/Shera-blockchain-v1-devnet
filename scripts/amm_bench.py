#!/usr/bin/env python3
"""Run blocks of contract pool swaps through one edge-device Shera validator.

Each block holds independently signed swaps from several traders against one
pool of examples/amm.shera. The validator computes every fill. The script
checks each payout against an exact integer reference, the final pool
balances and the supply of both tokens.
"""

import argparse
import json
import os
from pathlib import Path
import socket
import sqlite3
import statistics
import subprocess
import time
import urllib.error
import urllib.request

from edge_profile import snapshot


AMM_SOURCE = Path(__file__).resolve().parents[1] / "examples/amm.shera"
SYMBOLS = ("AMMA", "AMMB")


def quote(amount, reserve_in, reserve_out):
    return 997 * amount * reserve_out // (1000 * reserve_in + 997 * amount)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--blocks", type=int, default=50)
    parser.add_argument("--swaps-per-block", type=int, default=500)
    parser.add_argument("--traders", type=int, default=4)
    parser.add_argument("--retain-blocks", type=int, help="Number of recent block bodies and receipts to keep")
    parser.add_argument("--block-ms", type=int, default=250)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--scheme", choices=("fn-dsa-512", "ml-dsa-44"), default="fn-dsa-512",
                        help="signature scheme of the validator and every wallet")
    args = parser.parse_args()
    count = args.swaps_per_block
    if args.blocks < 1 or not 1 <= count <= 1024 or args.block_ms < 50:
        parser.error("need positive blocks, 1..1024 swaps and block time >= 50 ms")
    if not 1 <= args.traders <= count:
        parser.error("trader count must be in 1..swaps-per-block")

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
        try:
            return subprocess.run([binary, *map(str, command)], cwd=directory, env=env,
                                  capture_output=True, text=True, timeout=60, check=True)
        except subprocess.CalledProcessError as error:
            raise RuntimeError(error.stderr.strip()) from error

    def request(path, body=None):
        url = f"http://{peer}/v1/{path}"
        request = urllib.request.Request(url, body, {"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=60) as response:
            return json.load(response)

    retention = [] if args.retain_blocks is None else ["--retain-blocks", args.retain_blocks]
    cli("devnet", network, "--validators", 1, "--fixed-committee", "--base-port", port,
        "--block-ms", args.block_ms, "--chain-id", "shera-amm-bench", "--scheme", args.scheme, *retention)
    with log.open("wb") as output:
        server = subprocess.Popen([binary, "--config", network / "node-0/config.toml", "node", "serve"],
                                  cwd=directory, env=env, stdout=output, stderr=subprocess.STDOUT)

    def await_value(path, timeout=60):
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
        receipt = await_value(f"receipt/{tx}")
        if receipt["status"] != "Success":
            raise RuntimeError(f"{command[0]} failed: {receipt['status']}")
        return receipt

    try:
        await_value("head")
        submit_one("faucet", "--amount", 1000)
        per_trader = -(-count * args.blocks // args.traders)
        funding = per_trader * 400 + 10_000
        reserves = [300_000, 400_000]
        supply = funding * args.traders + reserves[1] + 1_000_000
        for symbol in SYMBOLS:
            submit_one("token", "create", "--name", symbol, "--symbol", symbol,
                       "--supply", supply, "--decimals", 0)
        amm = submit_one("deploy", "--code", AMM_SOURCE, "--name", "amm", "--kind", "contract")["output"]
        added = submit_one("invoke", amm, "--arg", "0,0",
                           "--deposit", f"{SYMBOLS[0]}:{reserves[0]}", "--deposit", f"{SYMBOLS[1]}:{reserves[1]}")
        if added["events"] != [str(reserves[0])]:
            raise RuntimeError(f"unexpected initial shares {added['events']}")
        traders = []
        balances = []
        for index in range(args.traders):
            name = f"trader-{index:03d}"
            address = json.loads(cli(*client, "wallet", "create", "--name", name,
                                     "--scheme", args.scheme).stdout)["address"]
            submit_one("faucet", "--address", address, "--amount", 1000)
            for symbol in SYMBOLS:
                submit_one("send", "--to", address, "--amount", funding, "--token", symbol)
            traders.append(name)
            balances.append([funding, funding])

        db = network / "node-0/shera.db"
        signer_args = [arg for name in traders for arg in ("--from", name)]
        calls_file = directory / "calls.json"
        signed_file = directory / "signed.json"
        outcomes = []
        run_started = time.monotonic()
        for block_index in range(args.blocks):
            parent = await_value("head")
            previous_height = parent["height"]
            prepared_start = time.monotonic()
            calls = []
            expected = []
            for index in range(count):
                signer = index % args.traders
                amount = 100 + ((block_index * 17 + index * 37) % 261)
                incoming = (block_index + index) % 2
                outgoing = 1 - incoming
                out = quote(amount, reserves[incoming], reserves[outgoing])
                reserves[incoming] += amount
                reserves[outgoing] -= out
                balances[signer][incoming] -= amount
                balances[signer][outgoing] += out
                # Asset numbers: SHERA is 0, then the two tokens in creation order.
                calls.append({"signer": signer, "args": ["1", str(outgoing + 1), str(out)],
                              "deposits": [{"symbol": SYMBOLS[incoming], "amount": str(amount)}]})
                expected.append((SYMBOLS[outgoing], str(out)))
            calls_file.write_text(json.dumps(calls))
            ids = json.loads(cli(*client, "invoke-batch", amm, calls_file, *signer_args,
                                 "--out", signed_file).stdout)
            body = signed_file.read_bytes()
            signed_file.unlink()
            if len(ids) != count or len(set(ids)) != count:
                raise RuntimeError("the wallet did not sign a distinct transaction per swap")
            prepared = time.monotonic()

            before = snapshot(server.pid)
            submitted = time.monotonic()
            if request("submit-batch", body) != ids:
                raise RuntimeError("node returned different batch transaction IDs")
            accepted = time.monotonic()
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline and server.poll() is None:
                head = await_value("head")
                if head["height"] > previous_height:
                    break
                time.sleep(0.02)
            else:
                raise RuntimeError(f"block {block_index + 1} did not finalize: {log.read_text()}")
            finalized = time.monotonic()
            after = snapshot(server.pid)
            if head["height"] != previous_height + 1 or head["tx_count"] != count:
                raise RuntimeError(f"a full batch did not finalize in one block: {head}")
            block = request(f"header/{head['height']}")
            if block["header"] != head or not block["certificate"]:
                raise RuntimeError("missing certificate for the batch block")
            receipts = request("receipts", json.dumps(ids).encode())
            for receipt, txid, (symbol, amount) in zip(receipts, ids, expected):
                if not receipt or receipt["hash"] != txid or receipt["height"] != head["height"]:
                    raise RuntimeError("missing or unordered batch receipt")
                if receipt["status"] != "Success" or receipt["output"] != amm:
                    raise RuntimeError(f"swap failed: {receipt['status']}")
                payout = receipt["payouts"]
                if len(payout) != 1 or payout[0]["symbol"] != symbol or payout[0]["amount"] != amount:
                    raise RuntimeError(f"contract fill {payout} differs from the reference {symbol} {amount}")
            reader = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)
            try:
                block_bytes, = reader.execute("SELECT length(bytes) FROM blocks WHERE height=?",
                                              (head["height"],)).fetchone()
            finally:
                reader.close()
            row = {
                "block": block_index + 1, "height": head["height"], "transactions": count,
                "batch_bytes": len(body), "block_bytes": block_bytes, "gas_used": head["gas_used"],
                "prepare_and_sign_ms": round((prepared - prepared_start) * 1000, 1),
                "batch_admission_ms": round((accepted - submitted) * 1000, 1),
                "admission_to_finality_ms": round((finalized - accepted) * 1000, 1),
                "submit_to_finality_ms": round((finalized - submitted) * 1000, 1),
                "observed_tps": round(count / (finalized - submitted), 2),
                "validator_cpu_ms": round(after["cpu_ms"] - before["cpu_ms"], 1),
                "validator_peak_rss_kib": after["peak_rss_kib"],
                "certificate_signatures": len(block["certificate"]),
            }
            outcomes.append(row)
            timings = [sample["submit_to_finality_ms"] for sample in outcomes]
            elapsed = time.monotonic() - run_started
            total = count * len(outcomes)
            report = {
                "system": os.uname().machine, "protocol": head["protocol"], "contract": amm,
                "mode": "contract_amm", "scheme": args.scheme, "traders": args.traders,
                "block_ms": args.block_ms,
                "balances_verified": False,
                "blocks_requested": args.blocks, "swaps_per_block": count,
                "blocks_completed": len(outcomes), "swaps_finalized": total,
                "wall_seconds": round(elapsed, 2),
                "sustained_tps": round(total / elapsed, 2),
                "submit_to_finality_tps": round(total * 1000 / sum(timings), 2),
                "p95_submit_to_finality_ms": sorted(timings)[(95 * len(timings) - 1) // 100],
                "median_submit_to_finality_ms": round(statistics.median(timings), 1),
                "median_gas_per_swap": round(statistics.median(r["gas_used"] / r["transactions"] for r in outcomes)),
                "median_canonical_bytes_per_swap": round(statistics.median(
                    r["block_bytes"] / r["transactions"] for r in outcomes)),
                "max_validator_cpu_ms_per_block": max(r["validator_cpu_ms"] for r in outcomes),
                "max_validator_peak_rss_kib": max(r["validator_peak_rss_kib"] for r in outcomes),
                "batches": outcomes,
            }
            report_path.write_text(json.dumps(report, indent=2) + "\n")
            if (block_index + 1) % 5 == 0 or block_index + 1 == args.blocks:
                print(json.dumps({"progress_blocks": block_index + 1, "height": head["height"],
                                  "block_ms": row["submit_to_finality_ms"],
                                  "prepare_ms": row["prepare_and_sign_ms"],
                                  "max_rss_mib": round(after["peak_rss_kib"] / 1024, 1)}), flush=True)

        pool = json.loads(cli(*client, "template", "account", amm).stdout)
        held = [int(pool["balances"][symbol]) for symbol in SYMBOLS]
        if held != reserves:
            raise RuntimeError(f"pool holds {held}, reference reserves are {reserves}")
        totals = list(held)
        for name, reference in zip(traders, balances):
            wallet = json.loads(cli(*client, "wallet", "balance", "--wallet", name).stdout)
            holdings = [int(wallet[symbol]) for symbol in SYMBOLS]
            if holdings != reference:
                raise RuntimeError(f"token balance mismatch at {name}: {holdings} {reference}")
            totals = [x + y for x, y in zip(totals, holdings)]
        provider = json.loads(cli(*client, "wallet", "balance", "--wallet", "default").stdout)
        totals = [x + int(provider[symbol]) for x, symbol in zip(totals, SYMBOLS)]
        if totals != [supply, supply]:
            raise RuntimeError(f"token supply check failed: {totals}")
        report["balances_verified"] = True
        reader = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)
        try:
            page_count, = reader.execute("PRAGMA page_count").fetchone()
            page_size, = reader.execute("PRAGMA page_size").fetchone()
            stored, = reader.execute("SELECT count(*) FROM blocks WHERE height>0").fetchone()
            report["database_bytes"] = page_count * page_size
            report["retained_bodies"] = stored
            if args.retain_blocks is not None:
                if stored != min(head["height"], args.retain_blocks):
                    raise RuntimeError("incorrect number of retained bodies")
                certificates, = reader.execute("SELECT count(*) FROM certificates").fetchone()
                if certificates != min(head["height"], args.retain_blocks):
                    raise RuntimeError("a fixed committee keeps only the window's certificates")
                latest = request(f"header/{head['height']}")
                if latest["header"] != head or not latest["certificate"]:
                    raise RuntimeError("missing latest certificate")
                if args.blocks >= args.retain_blocks:
                    stored_receipts, = reader.execute("SELECT count(*) FROM receipts").fetchone()
                    if stored_receipts != count * args.retain_blocks:
                        raise RuntimeError("incorrect number of retained receipts")
        finally:
            reader.close()
        report_path.write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps({k: v for k, v in report.items() if k != "batches"}))
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=5)


if __name__ == "__main__":
    main()
