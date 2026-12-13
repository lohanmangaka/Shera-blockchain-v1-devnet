#!/usr/bin/env python3
"""Run repeated batches through one edge-device Shera validator."""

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


POOL_SOURCE = Path(__file__).resolve().parents[1] / "examples/dex-pool.shera"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--blocks", type=int, default=50)
    parser.add_argument("--transactions-per-block", type=int, default=8)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--public", action="store_true", help="Use protocol 3 direct execution")
    mode.add_argument("--settled", action="store_true", help="Trade wallet tokens on a protocol 3 pool")
    parser.add_argument("--pools", type=int, help="Rotate through this many independent pools")
    parser.add_argument("--traders", type=int, help="Rotate through this many funded wallets")
    parser.add_argument("--retain-blocks", type=int, help="Number of recent block bodies and receipts to keep")
    parser.add_argument("--block-ms", type=int, default=250)
    parser.add_argument("--state-dir", type=Path, required=True)
    args = parser.parse_args()
    count = args.transactions_per_block
    ordered = args.public or args.settled
    if args.blocks < 1 or not 1 <= count <= 1024 or args.block_ms < 50:
        parser.error("need positive blocks, 1..1024 calls and block time >= 50 ms")
    if args.pools is None:
        args.pools = 1 if ordered else count
    if args.traders is None:
        args.traders = min(count, 4) if ordered else count
    if not (1 <= args.pools <= count and 1 <= args.traders <= count):
        parser.error("pool and trader counts must be in 1..transactions-per-block")
    if args.settled and args.pools != 1:
        parser.error("the settled benchmark uses one shared pool")
    if not ordered and (args.pools != count or args.traders != count):
        parser.error("the single-call prover needs distinct traders and pools in a block")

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
                                  capture_output=True, text=True, timeout=45, check=True)
        except subprocess.CalledProcessError as error:
            raise RuntimeError(error.stderr.strip()) from error

    def request(path, body=None):
        url = f"http://{peer}/v1/{path}"
        request = urllib.request.Request(url, body, {"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=45) as response:
            return json.load(response)

    retention = [] if args.retain_blocks is None else ["--retain-blocks", args.retain_blocks]
    cli("devnet", network, "--validators", 1, "--fixed-committee", "--base-port", port,
        "--block-ms", args.block_ms, "--chain-id", "shera-dex-long-bench", *retention)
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
        symbols = ["DEXA", "DEXB"]
        funding = count * args.blocks * 360
        supply = funding * args.traders + 100000
        if args.settled:
            for symbol in symbols:
                submit_one("token", "create", "--name", symbol, "--symbol", symbol,
                           "--supply", supply, "--decimals", 0)
            pool = submit_one("pool", "open", symbols[0], 30000, symbols[1], 40000)["output"]
        else:
            pool = submit_one("deploy", "--code", POOL_SOURCE, "--name", "dex-pool",
                              "--scope", "shared")["output"]
        traders = []
        balances = [[funding, funding] for _ in range(args.traders)]
        reserves = []
        for index in range(args.traders):
            name = f"trader-{index:03d}"
            trader = json.loads(cli(*client, "wallet", "create", "--name", name).stdout)["address"]
            submit_one("faucet", "--address", trader, "--amount", 1000 if ordered else 100)
            if args.settled:
                for symbol in symbols:
                    submit_one("send", "--to", trader, "--amount", funding, "--token", symbol)
            traders.append(name)
        for index in range(args.pools):
            slot = index * 4
            if not args.settled:
                submit_one("call", pool, "--slot", slot, "--public", "1,0,0,0,0")
            reserves.append([30000, 40000])

        db = network / "node-0/shera.db"
        signer_args = [arg for name in traders for arg in ("--from", name)]
        inputs_file = directory / "calls.json"
        output_file = directory / "signed.json"
        # New nodes expose a snapshot RPC. Keep the original reader for schema 4 baselines.
        sql = "SELECT bytes FROM receipts WHERE id IN (" + ",".join("?" * count) + ")"
        outcomes = []
        run_started = time.monotonic()
        for block_index in range(args.blocks):
            parent = await_value("head")
            previous_height = parent["height"]
            prepared_start = time.monotonic()
            calls = []
            outputs = []
            next_reserves = reserves.copy()
            for index in range(count):
                pool_index = index % args.pools
                reserve_a, reserve_b = next_reserves[pool_index]
                reverse = (block_index + pool_index + index // args.pools) % 2 == 1
                amount = 100 + ((block_index * 17 + index * 37) % 261)
                reserve_in, reserve_out = (reserve_b, reserve_a) if reverse else (reserve_a, reserve_b)
                quote = 997 * amount * reserve_out // (1000 * reserve_in + 997 * amount)
                signer = index % args.traders
                if args.settled:
                    incoming, outgoing = (1, 0) if reverse else (0, 1)
                    calls.append({"signer": signer, "min_out": str(quote),
                                  "input": {"symbol": symbols[incoming], "amount": str(amount)}})
                    balances[signer][incoming] -= amount
                    balances[signer][outgoing] += quote
                    outputs.append({"symbol": symbols[outgoing], "amount": str(quote)})
                else:
                    calls.append({"signer": signer, "slot": pool_index * 4,
                                  "public": [0, 0, int(reverse), amount, quote]})
                next_reserves[pool_index] = ([reserve_a + amount, reserve_b - quote] if not reverse
                                             else [reserve_a - quote, reserve_b + amount])
            if ordered:
                inputs_file.write_text(json.dumps(calls))
                command = ("pool", "batch") if args.settled else ("public-batch",)
                ids = json.loads(cli(*client, *command, pool, inputs_file, *signer_args,
                                     "--out", output_file).stdout)
                body = output_file.read_bytes()
                output_file.unlink()
            else:
                envelopes = []
                ids = []
                for call in calls:
                    public = ",".join(map(str, call["public"]))
                    ids.append(cli(*client, "call", pool, "--slot", call["slot"], "--from",
                                   traders[call["signer"]], "--public", public,
                                   "--out", output_file).stdout.strip())
                    envelopes.append(output_file.read_bytes())
                    output_file.unlink()
                body = b"[" + b",".join(envelopes) + b"]"
            if len(ids) != count or len(set(ids)) != count:
                raise RuntimeError("the wallet did not prepare a distinct transaction per swap")
            prepared = time.monotonic()

            before = snapshot(server.pid)
            submitted = time.monotonic()
            if request("submit-batch", body) != ids:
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

            finalized = time.monotonic()
            after = snapshot(server.pid)
            if head["height"] != previous_height + 1:
                raise RuntimeError("unexpected block height")
            block = request(f"header/{head['height']}")
            if block["header"] != head or head["tx_count"] != count or not block["certificate"]:
                raise RuntimeError("a full batch did not finalize in one certified block")
            reader = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)
            try:
                reader.execute("BEGIN")
                version, = reader.execute("PRAGMA user_version").fetchone()
                if version == 4:
                    keys = [bytes.fromhex(txid.removeprefix("0x")) for txid in ids]
                    receipts = [json.loads(row[0]) for row in reader.execute(sql, keys)]
                else:
                    receipts = request("receipts", json.dumps(ids).encode())
                    if [r and r["hash"] for r in receipts] != ids:
                        raise RuntimeError("missing or unordered batch receipt")
                block_bytes, = reader.execute("SELECT length(bytes) FROM blocks WHERE height=?",
                                              (head["height"],)).fetchone()
            finally:
                reader.close()
            if {r["hash"] for r in receipts} != set(ids) or any(
                    r["height"] != head["height"] or r["output"] != pool for r in receipts):
                raise RuntimeError("incorrect batch receipts")
            if args.settled and {r["hash"]: r["swap_output"] for r in receipts} != dict(zip(ids, outputs)):
                raise RuntimeError("settlement receipt disagrees with the reference quote")
            reserves = next_reserves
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
                "system": os.uname().machine, "protocol": head["protocol"], "pool": pool,
                "mode": "settled" if args.settled else "public_execution" if args.public else "stark",
                "pools": args.pools, "traders": args.traders,
                "block_ms": args.block_ms, "reserves_verified": False,
                "blocks_requested": args.blocks, "transactions_per_block": args.transactions_per_block,
                "blocks_completed": len(outcomes), "transactions_finalized": sum(r["transactions"] for r in outcomes),
                "wall_seconds": round(elapsed, 2),
                "sustained_tps": round(total / elapsed, 2),
                "submit_to_finality_tps": round(total * 1000 / sum(timings), 2),
                "p95_submit_to_finality_ms": sorted(timings)[(95 * len(timings) - 1) // 100],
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
                                  "prepare_ms": row["prepare_and_sign_ms"],
                                  "max_rss_mib": round(after["peak_rss_kib"] / 1024, 1)}), flush=True)
        if args.settled:
            state = json.loads(cli(*client, "pool", "info", pool).stdout)
            actual = [int(state[k]["amount"]) for k in ("a", "b")]
            expected = reserves[0]
            totals = actual.copy()
            for name, reference in zip(traders + ["default"], balances + [[70000, 60000]]):
                wallet = json.loads(cli(*client, "wallet", "balance", "--wallet", name).stdout)
                holdings = [int(wallet[s]) for s in symbols]
                if holdings != reference:
                    raise RuntimeError(f"token balance mismatch at {name}")
                totals = [x + y for x, y in zip(totals, holdings)]
            if totals != [supply, supply]:
                raise RuntimeError("token conservation check failed")
            report["wallets_and_supply_verified"] = True
        else:
            actual = []
            for slot in range(0, 4 * args.pools, 4):
                actual.extend(json.loads(cli(*client, "template", "state", pool, "--slot", slot + offset).stdout)
                              for offset in range(4))
            expected = [value for reserve_a, reserve_b in reserves
                        for value in (reserve_a, reserve_b, 65536 - reserve_a, 65536 - reserve_b)]
        if actual != expected:
            raise RuntimeError("final DEX reserves do not match the reference calculations")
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
                old = request("header/1")
                if old["header"]["height"] != 1 or not old["certificate"]:
                    raise RuntimeError("missing historical certificate")
                if args.blocks >= args.retain_blocks:
                    stored_receipts, = reader.execute("SELECT count(*) FROM receipts").fetchone()
                    if stored_receipts != count * args.retain_blocks:
                        raise RuntimeError("incorrect number of retained receipts")
        finally:
            reader.close()
        report["reserves_verified"] = True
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
