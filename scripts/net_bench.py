#!/usr/bin/env python3
"""Measure a Shera validator network over simulated phone links.

Every validator runs in its own Linux network namespace behind a virtual
link. tc netem gives each link a one-way delay, an upload and a download
limit and packet loss, so a profile can stand in for Wi-Fi or a 4G phone.
The script signs transfers in advance, submits them to the validators in
turn at a target rate and records throughput, finality time, the bytes each
validator sent and received and its CPU time. It needs root.

    sudo python3 scripts/net_bench.py target/release/shera --profile 4g --tps 100
    python3 scripts/net_bench.py --summarize results/*.json
"""

import argparse
import http.client
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import threading
import time

# One-way delay of each link in milliseconds, upload and download in Mbit/s
# and packet loss in percent. A message between two validators crosses the
# sender's upload and the receiver's download, so its delay is twice the
# link delay.
PROFILES = {
    "lan": None,
    "wifi": {"delay_ms": 10, "up_mbit": 20, "down_mbit": 50, "loss_pct": 0.0},
    "4g": {"delay_ms": 35, "up_mbit": 8, "down_mbit": 25, "loss_pct": 0.1},
}
BRIDGE = "shbr0"
PREFIX = "10.88.0"
BASE_PORT = 31000
CANONICAL = "application/x-shera"
TICK = 0.1
# A chunk that the network keeps refusing for this long is dropped.
GIVE_UP = 20.0
# Stop waiting for the backlog when finality makes no progress for this long.
STALL = 20.0


class RequestError(Exception):
    def __init__(self, status, body):
        super().__init__(f"HTTP {status}: {body}")
        self.status = status
        self.body = body


class Client:
    """One keep-alive HTTP connection to a node."""

    def __init__(self, address, timeout=30):
        host, port = address.rsplit(":", 1)
        self.host, self.port, self.timeout = host, int(port), timeout
        self.conn = None

    def request(self, method, path, body=None, canonical=False):
        headers = {"accept": "application/json"}
        if body is not None:
            headers["content-type"] = CANONICAL if canonical else "application/json"
        for attempt in (0, 1):
            if self.conn is None:
                self.conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
            try:
                self.conn.request(method, f"/v1/{path}", body=body, headers=headers)
                response = self.conn.getresponse()
                data = response.read()
            except (OSError, http.client.HTTPException):
                self.close()
                if attempt:
                    raise
                continue
            if response.will_close:
                self.close()
            if response.status != 200:
                raise RequestError(response.status, data.decode(errors="replace")[:300])
            return json.loads(data)
        raise AssertionError("unreachable")

    def close(self):
        if self.conn is not None:
            self.conn.close()
            self.conn = None


def run(*args, check=True):
    result = subprocess.run([str(a) for a in args], capture_output=True, text=True)
    if check and result.returncode != 0:
        raise RuntimeError(f"{' '.join(map(str, args))}: {result.stderr.strip()}")
    return result


def namespace(index):
    return f"shera{index}"


def host_side(index):
    return f"shv{index}h"


def inner_side(index):
    return f"shv{index}n"


def peer_address(index):
    return f"{PREFIX}.{index + 1}:{BASE_PORT + index}"


def shape(prefix, device, link, rate):
    if link is None:
        return
    command = [*prefix, "tc", "qdisc", "add", "dev", device, "root", "netem",
               "delay", f"{link['delay_ms']}ms", "rate", f"{rate}mbit", "limit", "1000"]
    if link["loss_pct"]:
        command += ["loss", f"{link['loss_pct']}%"]
    run(*command)


def links():
    """Names of this script's interfaces that still exist in the root namespace."""
    names = []
    for line in run("ip", "-o", "link", "show", check=False).stdout.splitlines():
        parts = line.split(":")
        if len(parts) > 1:
            name = parts[1].strip().split("@")[0]
            if name.startswith("shv") or name == BRIDGE:
                names.append(name)
    return names


def teardown():
    for line in run("ip", "netns", "list", check=False).stdout.splitlines():
        name = line.split()[0] if line.split() else ""
        if name.startswith("shera"):
            run("ip", "netns", "del", name, check=False)
    # The kernel frees a deleted namespace's links later. Deleting one end
    # of a veth pair removes both at once.
    for name in links():
        run("ip", "link", "del", name, check=False)
    deadline = time.monotonic() + 10
    while links() and time.monotonic() < deadline:
        time.sleep(0.1)
    if links():
        raise RuntimeError(f"links left from an earlier run: {links()}")
    run("iptables", "-D", "FORWARD", "-i", BRIDGE, "-j", "ACCEPT", check=False)


def build_network(count, link):
    """Give each validator a namespace, an address and a shaped link to one bridge."""
    teardown()
    run("ip", "link", "add", BRIDGE, "type", "bridge")
    run("ip", "addr", "add", f"{PREFIX}.254/24", "dev", BRIDGE)
    run("ip", "link", "set", BRIDGE, "up")
    # Hosts that run Docker pass bridged frames through a dropping FORWARD chain.
    run("sysctl", "-qw", "net.bridge.bridge-nf-call-iptables=0", check=False)
    run("iptables", "-I", "FORWARD", "-i", BRIDGE, "-j", "ACCEPT", check=False)
    for i in range(count):
        inside = ("ip", "netns", "exec", namespace(i))
        run("ip", "netns", "add", namespace(i))
        run("ip", "link", "add", host_side(i), "type", "veth", "peer", "name", inner_side(i))
        run("ip", "link", "set", inner_side(i), "netns", namespace(i))
        run("ip", "link", "set", host_side(i), "master", BRIDGE)
        run("ip", "link", "set", host_side(i), "up")
        run(*inside, "ip", "addr", "add", f"{PREFIX}.{i + 1}/24", "dev", inner_side(i))
        run(*inside, "ip", "link", "set", inner_side(i), "up")
        run(*inside, "ip", "link", "set", "lo", "up")
        # The namespace side sends the validator's upload, the bridge side its download.
        shape(inside, inner_side(i), link, link and link["up_mbit"])
        shape((), host_side(i), link, link and link["down_mbit"])


def counters(index):
    """Bytes the validator has sent and received, read on the bridge side."""
    base = Path("/sys/class/net") / host_side(index) / "statistics"
    sent = int((base / "rx_bytes").read_text())
    received = int((base / "tx_bytes").read_text())
    return sent, received


def cpu_seconds(pid):
    fields = Path(f"/proc/{pid}/stat").read_text()
    rest = fields[fields.rfind(")") + 2:].split()
    return (int(rest[11]) + int(rest[12])) / os.sysconf("SC_CLK_TCK")


def peak_rss_mib(pid):
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmHWM:"):
            return int(line.split()[1]) / 1024
    return None


def varint(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def nearest_rank(values, fraction):
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(0, min(len(ordered) - 1, math.ceil(fraction * len(ordered)) - 1))]


def wait_until(action, timeout, what):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            value = action()
            if value:
                return value
        except (OSError, http.client.HTTPException, RequestError) as error:
            last = error
        time.sleep(0.2)
    raise RuntimeError(f"timed out waiting for {what}: {last}")


def bench(args):
    binary = args.binary.resolve(strict=True)
    link = PROFILES[args.profile]
    count = args.validators
    env = {key: value for key, value in os.environ.items() if not key.startswith("SHERA_")}
    state = Path(tempfile.mkdtemp(prefix="shera-net-"))
    net = state / "net"
    processes = []
    logs = []

    def cli(*command, timeout=600):
        result = subprocess.run([binary, *map(str, command)], cwd=state, env=env,
                                capture_output=True, text=True, timeout=timeout)
        if result.returncode != 0:
            raise RuntimeError(f"shera {command[0]}: {result.stderr.strip()}")
        return result.stdout.strip()

    client_args = ("--config", net / "config.toml")
    try:
        build_network(count, link)
        hosts = [arg for i in range(count) for arg in ("--host", f"{PREFIX}.{i + 1}")]
        cli("devnet", net, "--validators", count, "--fixed-committee", "--base-port", BASE_PORT,
            "--block-ms", args.block_ms, "--chain-id", "shera-net-bench", *hosts)
        genesis = json.loads((net / "genesis.json").read_text())
        keys = {v["key"]: i for i, v in enumerate(genesis["validators"])}
        for i in range(count):
            log = (state / f"validator-{i}.log").open("wb")
            logs.append(log)
            fanout = ["--relay-fanout", args.fanout] if args.fanout else []
            processes.append(subprocess.Popen(
                ["ip", "netns", "exec", namespace(i), binary, "--config", net / f"node-{i}/config.toml",
                 "node", "serve", *map(str, fanout)],
                cwd=state, env=env, stdout=log, stderr=subprocess.STDOUT,
            ))
        peers = [peer_address(i) for i in range(count)]
        for peer in peers:
            probe = Client(peer, timeout=5)
            wait_until(lambda: probe.request("GET", "head"), 60, f"validator at {peer}")
            probe.close()
        observer = Client(peers[0])

        def finalize(ids, what, timeout=180):
            def done():
                receipts = []
                for start in range(0, len(ids), 500):
                    part = json.dumps(ids[start:start + 500]).encode()
                    receipts += observer.request("POST", "receipts", part)
                return receipts if len(receipts) == len(ids) and all(receipts) else None
            receipts = wait_until(done, timeout, what)
            failed = [r for r in receipts if r["status"] != "Success"]
            if failed:
                raise RuntimeError(f"{what}: {len(failed)} failed, first {failed[0]['status']}")
            return receipts

        def sign_transfers(name, transfers, signers, *delivery):
            path = state / f"{name}.json"
            path.write_text(json.dumps(transfers))
            senders = [arg for signer in signers for arg in ("--from", signer)]
            return json.loads(cli(*client_args, "send-batch", path, *senders, *delivery))

        def prepare(name, transfers, signers, label):
            # During setup, a lost response must never cause the faucet or
            # wallets to sign another order. Retry the identical bytes, and
            # require successful finalization of every original identifier.
            path = state / f"{name}-signed.json"
            ids = sign_transfers(name, transfers, signers, "--out", path, "--encoded")
            encoded = json.loads(path.read_text())
            if len(encoded) != len(transfers) or len(ids) != len(transfers):
                raise RuntimeError(f"incomplete {name} signatures")
            body = varint(len(ids)) + b"".join(bytes.fromhex(h) for h in encoded)

            def submit_setup():
                try:
                    accepted = observer.request("POST", "submit-batch", body, canonical=True)
                except RequestError as error:
                    # A retry after finalization can encounter a spent nonce.
                    receipts = observer.request("POST", "receipts", json.dumps(ids).encode())
                    if len(receipts) == len(ids) and all(receipts):
                        return True
                    raise RuntimeError(f"{name} submission rejected: {error}") from error
                if accepted != ids:
                    raise RuntimeError(f"peer returned different {name} transaction IDs")
                return True

            wait_until(submit_setup, 60, f"{name} submission")
            finalize(ids, label)

        names = [f"sender-{k:03d}" for k in range(args.senders)]
        addresses = [json.loads(cli(*client_args, "wallet", "create", "--name", name))["address"]
                     for name in names]
        sink = json.loads(cli(*client_args, "wallet", "create", "--name", "sink"))["address"]
        prepare("funding", [{"to": a, "amount": "1000"} for a in addresses],
                ["faucet"], "funding transfers")
        # One transfer from each sender registers its key, so the measured
        # transfers carry signatures but no public keys.
        prepare("warmup", [{"signer": k, "to": sink, "amount": "0.001"}
                           for k in range(args.senders)], names, "key registration transfers")

        total = max(1, round(args.tps * args.seconds))
        transfers = [{"signer": j % args.senders, "to": sink, "amount": "0.000001"} for j in range(total)]
        signed_path = state / "signed.json"
        signing_started = time.monotonic()
        # A high fee cap keeps a rising base fee from pricing out the load, so
        # runs measure capacity up to the gas limit. Senders pay only the base fee.
        ids = sign_transfers("load", transfers, names, "--out", signed_path, "--encoded",
                             "--expires-in", 1000, "--gas-price", 100000)
        signing_seconds = time.monotonic() - signing_started
        encoded = [bytes.fromhex(h) for h in json.loads(signed_path.read_text())]
        if len(encoded) != total or len(ids) != total:
            raise RuntimeError("the wallet signed a different number of transfers")
        tx_bytes = statistics.fmean(len(tx) for tx in encoded)
        per_chunk = max(1, round(args.tps * TICK))
        chunks = []
        for index, start in enumerate(range(0, total, per_chunk)):
            part = encoded[start:start + per_chunk]
            chunks.append((index, ids[start:start + per_chunk], varint(len(part)) + b"".join(part)))
        del encoded

        pids = [p.pid for p in processes]
        cpu_before = [cpu_seconds(pid) for pid in pids]
        bytes_before = [counters(i) for i in range(count)]
        first_height = observer.request("GET", "head")["height"]
        seen = {}
        samples = []
        stop = threading.Event()

        def sample():
            while not stop.is_set():
                now = time.monotonic()
                samples.append((now, [counters(i) for i in range(count)]))
                time.sleep(max(0.0, now + 0.05 - time.monotonic()))

        def observe():
            client = Client(peers[0], timeout=10)
            last = first_height
            while not stop.is_set():
                now = time.monotonic()
                try:
                    head = client.request("GET", "head")
                    if head["height"] > last:
                        for height in range(last + 1, head["height"]):
                            seen[height] = (now, client.request("GET", f"header/{height}")["header"])
                        seen[head["height"]] = (now, head)
                        last = head["height"]
                except (OSError, http.client.HTTPException, RequestError):
                    pass
                time.sleep(max(0.0, now + 0.05 - time.monotonic()))
            client.close()

        accepted = []
        rejections = [0] * count
        dropped = [0] * count
        last_error = [None] * count
        submitted_bytes = [0] * count
        lock = threading.Lock()

        def submit(validator, mine, start):
            client = Client(peers[validator], timeout=30)
            for index, chunk_ids, body in mine:
                due = start + index * TICK
                time.sleep(max(0.0, due - time.monotonic()))
                while True:
                    sent = time.monotonic()
                    try:
                        client.request("POST", "submit-batch", body, canonical=True)
                    except (OSError, http.client.HTTPException, RequestError) as error:
                        with lock:
                            rejections[validator] += 1
                            last_error[validator] = str(error)
                        if time.monotonic() - due > GIVE_UP:
                            with lock:
                                dropped[validator] += len(chunk_ids)
                            break
                        time.sleep(TICK)
                        continue
                    done = time.monotonic()
                    with lock:
                        accepted.append((chunk_ids, sent, done, validator))
                        submitted_bytes[validator] += len(body)
                    break
            client.close()

        watcher = threading.Thread(target=observe, daemon=True)
        sampler = threading.Thread(target=sample, daemon=True)
        watcher.start()
        sampler.start()
        start = time.monotonic() + 0.2
        # Clients use the first `entry` validators, or all of them.
        entry = min(args.entry, count) if args.entry else count
        workers = [threading.Thread(target=submit, args=(v, chunks[v::entry], start), daemon=True)
                   for v in range(entry)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join()
        submitted_at = time.monotonic()
        accepted_count = sum(len(chunk_ids) for chunk_ids, *_ in accepted)

        def finalized_count():
            return sum(header["tx_count"] for _, header in list(seen.values()))

        progress = (time.monotonic(), finalized_count())
        drain_deadline = submitted_at + args.drain_seconds
        while finalized_count() < accepted_count and time.monotonic() < drain_deadline:
            time.sleep(0.2)
            current = finalized_count()
            if current > progress[1]:
                progress = (time.monotonic(), current)
            elif time.monotonic() - progress[0] > STALL:
                break
        drained_at = time.monotonic()
        stop.set()
        watcher.join()
        sampler.join()
        bytes_after = [counters(i) for i in range(count)]
        cpu_after = [cpu_seconds(pid) for pid in pids]
        rss = [peak_rss_mib(pid) for pid in pids]
        for process in processes:
            if process.poll() is not None:
                raise RuntimeError(f"a validator exited with status {process.returncode}")

        # Unmeasured checks: receipts, block rounds and agreement on the head.
        receipt_of = {}
        all_ids = [tx for chunk_ids, *_ in accepted for tx in chunk_ids]
        for start_index in range(0, len(all_ids), 500):
            part = all_ids[start_index:start_index + 500]
            for tx, receipt in zip(part, observer.request("POST", "receipts", json.dumps(part).encode())):
                receipt_of[tx] = receipt
        latencies = []
        failed = 0
        missing = 0
        for chunk_ids, sent, done, _ in accepted:
            for tx in chunk_ids:
                receipt = receipt_of.get(tx)
                if receipt is None:
                    missing += 1
                    continue
                if receipt["status"] != "Success":
                    failed += 1
                observed = seen.get(receipt["height"])
                if observed is not None:
                    latencies.append((observed[0] - sent) * 1000)
        finalized = accepted_count - missing
        heads = []
        for peer in peers:
            probe = Client(peer, timeout=10)
            heads.append(wait_until(lambda: probe.request("GET", "head"), 30, f"head of {peer}"))
            probe.close()
        target = max(h["height"] for h in heads)
        agreed = []
        for peer in peers:
            probe = Client(peer, timeout=10)
            agreed.append(wait_until(lambda: probe.request("GET", f"header/{target}")["header"], 30,
                                     f"height {target} at {peer}"))
            probe.close()
        if any(header != agreed[0] for header in agreed):
            raise RuntimeError(f"validators disagree at height {target}")

        def log_summary(index):
            lines = (state / f"validator-{index}.log").read_text(errors="replace").splitlines()
            problems = [line for line in lines if "listening at" not in line and line.strip()]
            recent = []
            for line in reversed(problems):
                if line not in recent:
                    recent.append(line[:200])
                if len(recent) == 5:
                    break
            return {
                "log_lines": len(problems),
                "gossip_errors": sum("gossip" in line for line in problems),
                "timeouts": sum("timed out" in line or "timeout" in line.lower() for line in problems),
                "recent_log": recent,
            }

        heights = sorted(h for h in seen if h > first_height)
        blocks = [seen[h][1] for h in heights]
        busy = [b for b in blocks if b["tx_count"]]
        window = drained_at - start
        validators = []
        for i in range(count):
            sent = bytes_after[i][0] - bytes_before[i][0]
            received = bytes_after[i][1] - bytes_before[i][1]
            # Peak upload over any window of at least one second.
            peak = 0.0
            later = 0
            for earlier in range(len(samples)):
                while later < len(samples) and samples[later][0] - samples[earlier][0] < 1.0:
                    later += 1
                if later == len(samples):
                    break
                span = samples[later][0] - samples[earlier][0]
                peak = max(peak, (samples[later][1][i][0] - samples[earlier][1][i][0]) * 8 / span / 1e6)
            led = sum(1 for b in blocks if keys.get(b["producer"]) == i)
            validators.append({
                "index": i,
                "sent_mb": round(sent / 1e6, 3),
                "received_mb": round(received / 1e6, 3),
                "submissions_mb": round(submitted_bytes[i] / 1e6, 3),
                "sent_bytes_per_tx": round(sent / finalized) if finalized else None,
                "received_bytes_per_tx": round((received - submitted_bytes[i]) / finalized) if finalized else None,
                "mean_upload_mbit": round(sent * 8 / window / 1e6, 2),
                "peak_upload_mbit": round(peak, 2),
                "cpu_seconds": round(cpu_after[i] - cpu_before[i], 2),
                "peak_rss_mib": round(rss[i], 1) if rss[i] is not None else None,
                "blocks_led": led,
                "rejected_submissions": rejections[i],
                "dropped_transactions": dropped[i],
                "last_rejection": last_error[i],
                **log_summary(i),
            })
        result = {
            "profile": args.profile,
            "link": link,
            "validators": count,
            "entry_validators": entry,
            "relay_fanout": args.fanout,
            "block_ms": args.block_ms,
            "offered_tps": args.tps,
            "seconds": args.seconds,
            "senders": args.senders,
            "transfer_bytes": round(tx_bytes, 1),
            "signing_seconds": round(signing_seconds, 2),
            "signed": total,
            "accepted": accepted_count,
            "dropped": sum(dropped),
            "finalized": finalized,
            "unfinalized": missing,
            "failed": failed,
            "submission_seconds": round(submitted_at - start, 2),
            "window_seconds": round(window, 2),
            "accepted_tps": round(accepted_count / max(submitted_at - start, 1e-9), 1),
            "finalized_tps": round(finalized / window, 1) if window > 0 else None,
            "finality_ms": {
                "p50": round(nearest_rank(latencies, 0.5)) if latencies else None,
                "p95": round(nearest_rank(latencies, 0.95)) if latencies else None,
                "max": round(max(latencies)) if latencies else None,
            },
            "blocks": len(blocks),
            "blocks_with_transactions": len(busy),
            "late_round_blocks": sum(1 for b in blocks if b["round"] > 0),
            "mean_transactions_per_busy_block": round(statistics.fmean(b["tx_count"] for b in busy), 1)
            if busy else 0,
            "final_height": target,
            # Height, seconds after the first submission when first seen,
            # transactions, round and the producer's validator index.
            "block_log": [[h, round(seen[h][0] - start, 3), seen[h][1]["tx_count"], seen[h][1]["round"],
                           keys.get(seen[h][1]["producer"])] for h in heights],
            "validator_stats": validators,
        }
        return result
    except Exception:
        for process in processes:
            if process.poll() is None:
                process.terminate()
        for i, log in enumerate(logs):
            log.flush()
            text = (state / f"validator-{i}.log").read_text(errors="replace")
            print(f"--- validator-{i}.log (last 40 lines)\n" + "\n".join(text.splitlines()[-40:]),
                  file=sys.stderr)
        raise
    finally:
        for process in processes:
            if process.poll() is None:
                process.terminate()
        for process in processes:
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
        for log in logs:
            log.close()
        teardown()
        if not args.keep:
            subprocess.run(["rm", "-rf", str(state)], check=False)
        else:
            print(f"kept {state}", file=sys.stderr)


def summarize(paths):
    rows = [json.loads(Path(p).read_text()) for p in paths]
    rows.sort(key=lambda r: (list(PROFILES).index(r["profile"]), r["validators"], r["offered_tps"],
                             r.get("entry_validators") or r["validators"], r.get("relay_fanout") or 0))
    print("| Link | Validators | Entry | Fan-out | Offered TPS | Finalized TPS | Finality p50 / p95 (s) "
          "| Late rounds / blocks | KB per tx received / sent | Most sent KB per tx | Peak upload Mbit/s "
          "| CPU ms per tx | Not finalized |")
    print("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for r in rows:
        stats = r["validator_stats"]
        finalized = r["finalized"] or 0
        received = [v["received_bytes_per_tx"] for v in stats if v["received_bytes_per_tx"] is not None]
        sent = [v["sent_bytes_per_tx"] for v in stats if v["sent_bytes_per_tx"] is not None]
        cpu = sum(v["cpu_seconds"] for v in stats)
        p50, p95 = r["finality_ms"]["p50"], r["finality_ms"]["p95"]
        finality = f"{p50 / 1000:.2f} / {p95 / 1000:.2f}" if p50 is not None else "none"
        per_tx = (f"{statistics.fmean(received) / 1024:.1f} / {statistics.fmean(sent) / 1024:.1f}"
                  if received and sent else "none")
        cpu_ms = f"{cpu * 1000 / finalized / r['validators']:.2f}" if finalized else "none"
        entry = r.get("entry_validators") or r["validators"]
        fanout = r.get("relay_fanout") or "4"
        most = f"{max(sent) / 1024:.1f}" if sent else "none"
        print(f"| {r['profile']} | {r['validators']} | {entry} | {fanout} | {r['offered_tps']} "
              f"| {r['finalized_tps']} | {finality} | {r['late_round_blocks']} / {r['blocks']} | {per_tx} "
              f"| {most} | {max(v['peak_upload_mbit'] for v in stats):.1f} | {cpu_ms} "
              f"| {r['dropped'] + r.get('unfinalized', 0)} of {r.get('signed', finalized)} |")
    print()
    print("Per-transaction bytes are averages over validators and exclude the submissions themselves. "
          "CPU is per validator. Not finalized counts transfers the network refused for 20 seconds "
          "or had not finalized 60 seconds after the last submission.")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("binary", type=Path, nargs="?")
    parser.add_argument("--validators", type=int, default=4)
    parser.add_argument("--profile", choices=sorted(PROFILES), default="lan")
    parser.add_argument("--tps", type=int, default=200)
    parser.add_argument("--seconds", type=float, default=20)
    parser.add_argument("--block-ms", type=int, default=500)
    parser.add_argument("--senders", type=int, default=32)
    parser.add_argument("--drain-seconds", type=float, default=60,
                        help="longest wait for the backlog after the last submission")
    parser.add_argument("--entry", type=int, default=0,
                        help="submit only to the first N validators (default: all)")
    parser.add_argument("--fanout", type=int,
                        help="validators each node relays a batch to (default: the node's)")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--keep", action="store_true", help="keep the state directory")
    parser.add_argument("--summarize", type=Path, nargs="+", metavar="RESULT")
    args = parser.parse_args()
    if args.summarize:
        summarize(args.summarize)
        return
    if args.binary is None:
        parser.error("the shera binary is required")
    if not 1 <= args.validators <= 32 or args.tps <= 0 or args.seconds <= 0 or args.senders < 1:
        parser.error("need 1 to 32 validators, a positive rate and duration and at least one sender")
    if os.geteuid() != 0:
        parser.error("namespaces and traffic shaping need root")
    result = bench(args)
    text = json.dumps(result, indent=2)
    if args.out:
        args.out.write_text(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
