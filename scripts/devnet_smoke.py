#!/usr/bin/env python3
"""Exercise four independent validator databases, proposer failover and light sync."""
import http.server
import json
import threading
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


def free_ports(count=4):
    # Hold every socket until a contiguous range is confirmed available.
    for base in range(31030, 32030, count):
        sockets = []
        try:
            for port in range(base, base + count):
                sock = socket.socket()
                sockets.append(sock)
                sock.bind(("127.0.0.1", port))
            return base
        except OSError:
            continue
        finally:
            for sock in sockets:
                sock.close()
    raise RuntimeError("no free four-port range for the smoke test")


def read(peer, path):
    with urllib.request.urlopen(f"http://{peer}/v1/{path}", timeout=3) as response:
        return json.load(response)


def wait_for(action, timeout=45):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            result = action()
            if result:
                return result
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            pass
        time.sleep(0.3)
    raise RuntimeError("network check timed out")


def compact_smoke(peer, light_binary, checkpoint, env, expected):
    """Replay the exact responses and count requests from the real client."""
    def body(path):
        req = urllib.request.Request(f"http://{peer}/v1/{path}", headers={"accept": "application/x-shera"})
        with urllib.request.urlopen(req, timeout=3) as response:
            return response.read()

    legacy = ["head", "handoffs/0/16", "header/1"]
    compact = "compact-tip/0"
    replies = {path: body(path) for path in [*legacy, compact]}
    before = checkpoint.read_bytes()
    paths = []

    class Replay(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            path = self.path.removeprefix("/v1/")
            paths.append(path)
            if path not in replies:
                self.send_error(404)
                return
            data = replies[path]
            self.send_response(200)
            self.send_header("Content-Type", "application/x-shera")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    with http.server.HTTPServer(("127.0.0.1", 0), Replay) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            command = [light_binary, "--checkpoint", checkpoint, "sync",
                       "--peer", f"127.0.0.1:{server.server_port}"]
            for args, requests in [([], legacy), (["--compact"], [compact])]:
                paths.clear()
                checkpoint.write_bytes(before)
                result = subprocess.check_output(command + args, env=env, timeout=15)
                assert json.loads(result) == expected and paths == requests, paths
            legacy_size = sum(len(replies[k]) for k in legacy)
            packed = replies[compact]
            assert len(packed) < legacy_size
            print(f"Light sync response bodies from {legacy_size} bytes in 3 requests to {len(packed)} in 1.")
            checkpoint.write_bytes(before)
            replies[compact] = packed[:-1] + bytes([packed[-1] ^ 128])
            paths.clear()
            rejected = subprocess.run(command + ["--compact"], env=env, capture_output=True, timeout=15)
            assert rejected.returncode != 0 and checkpoint.read_bytes() == before and paths == [compact]
            del replies[compact]
            paths.clear()
            result = subprocess.check_output(command + ["--compact"], env=env, timeout=15)
            assert json.loads(result) == expected and paths == [compact, *legacy], paths
        finally:
            server.shutdown()
            worker.join()
            checkpoint.write_bytes(before)


def smoke(binary, directory, light_binary=None):
    base = free_ports()
    net = directory / "network"
    processes = {}
    env = {key: value for key, value in os.environ.items() if not key.startswith("SHERA_")}

    def cli(*args):
        return subprocess.check_output([binary, *map(str, args)], cwd=directory, env=env, text=True, timeout=45).strip()

    def client(*args):
        return cli("--config", net / "config.toml", "--db-path", net / "node-1/shera.db", *args)

    def start(index):
        with (directory / f"validator-{index}.log").open("wb") as log:
            processes[index] = subprocess.Popen(
                [binary, "--config", net / f"node-{index}/config.toml", "node", "serve"],
                cwd=directory, env=env, stdout=log, stderr=subprocess.STDOUT,
            )

    cli("devnet", net, "--base-port", base, "--block-seconds", 2)
    alice = json.loads(client("wallet", "create", "--name", "alice"))["address"]
    bob = json.loads(client("wallet", "create", "--name", "bob"))["address"]
    faucet_tx = client("faucet", "--address", alice, "--amount", "9")
    send_tx = client("send", "--to", bob, "--amount", "4.25")
    peer = f"127.0.0.1:{base + 1}"
    checkpoint = directory / "checkpoint.json"
    cli("light", "init", "--genesis", net / "genesis.json", "--checkpoint", checkpoint)

    try:
        # Node zero owns round zero. The three online validators can finalize in a later round.
        for index in (1, 2, 3):
            start(index)
        receipt = wait_for(lambda: read(peer, f"receipt/{send_tx}"))
        block = read(peer, f"block/{receipt['height']}")
        assert receipt["height"] == 1, receipt
        assert block["final_round"] > 0 and len(block["certificate"]) == 3, block["header"]
        assert block["header"]["tx_count"] == 2
        assert read(peer, f"receipt/{faucet_tx}")["height"] == 1
        expected = block["header"]

        start(0)
        for index in range(4):
            p = f"127.0.0.1:{base + index}"
            assert wait_for(lambda: read(p, "block/1"))["header"] == expected

        def light(*args):
            if light_binary is None:
                return cli("light", *args, "--checkpoint", checkpoint)
            return subprocess.check_output(
                [light_binary, "--checkpoint", checkpoint, *args], cwd=directory, env=env, text=True, timeout=45,
            ).strip()

        if light_binary is not None:
            compact_smoke(peer, light_binary, checkpoint, env, expected)
        light("sync", "--peer", peer)
        alice_balance = json.loads(light("balance", "--peer", peer, alice))
        bob_balance = json.loads(light("balance", "--peer", peer, bob))
        assert alice_balance["balance"] == "9", alice_balance
        assert bob_balance["balance"] == "4.25", bob_balance

        observer = directory / "observer.db"
        cli("--db-path", observer, "init", "--genesis", net / "genesis.json")
        cli("--db-path", observer, "node", "sync", "--peer", peer)
        synced = json.loads(cli("--db-path", observer, "query", "block", 1))
        assert synced["header"] == expected
        snapshot = directory / "snapshot.db"
        snapped = json.loads(cli("--db-path", snapshot, "node", "snapshot",
                                 "--genesis", net / "genesis.json", "--peer", peer))
        assert snapped == expected, snapped
        joined = json.loads(cli("--db-path", snapshot, "wallet", "balance", "--wallet", bob))
        assert joined["SHERA"] == "4.25", joined
        print(f"Four validator databases and an observer agreed on {expected['state_root']}.")
        print(f"Round {block['final_round']} finalized two transfers with the initial proposer offline.")
        print("The light client verified both balances from certified roots.")
        print("A snapshot node joined at the certified head with the same balances.")
    except Exception:
        for index in processes:
            try:
                head=read(f"127.0.0.1:{base+index}","head")
                print(f"validator-{index} height {head['height']}",file=sys.stderr)
            except (urllib.error.URLError, TimeoutError):
                pass
        for path in directory.glob("validator-*.log"):
            print(f"{path.name}\n{path.read_text()}", file=sys.stderr)
        raise
    finally:
        for process in processes.values():
            process.terminate()
        for process in processes.values():
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


def stake_smoke(binary, directory, light_binary=None, validators=4):
    directory.mkdir()
    base = free_ports(validators + 1)
    net = directory / "stake-network"
    work = directory / "stake-newcomer.db"
    env = {key: value for key, value in os.environ.items() if not key.startswith("SHERA_")}
    newcomer = f"127.0.0.1:{base + validators}"
    first = f"127.0.0.1:{base}"
    processes = []

    def cli(*args):
        return subprocess.check_output([binary, *map(str, args)], cwd=directory, env=env, text=True, timeout=45).strip()

    def client(*args):
        return cli("--config", net / "config.toml", *args)

    def start(name, *args):
        with (directory / f"{name}.log").open("wb") as log:
            processes.append(subprocess.Popen(
                [binary, *map(str, args)], cwd=directory, env=env, stdout=log, stderr=subprocess.STDOUT,
            ))

    cli("devnet", net, "--base-port", base, "--validators", validators, "--block-ms", 600, "--epoch-blocks", 2,
        "--idle-ms", 600)
    candidate = json.loads(client("wallet", "create", "--name", "newcomer"))["key_id"]
    bond = client("stake", "bond", "--validator-wallet", "newcomer", "--amount", 300, "--listen", newcomer)
    cli("--db-path", work, "init", "--genesis", net / "genesis.json")
    checkpoint = directory / "stake-checkpoint.json"
    cli("light", "init", "--genesis", net / "genesis.json", "--checkpoint", checkpoint)

    try:
        start("newcomer", "--db-path", work, "--wallet-dir", net / "wallets",
              "node", "serve", "--validator", "newcomer", "--listen", newcomer, "--peer", first,
              "--idle-ms", 600)
        for index in range(validators):
            start(f"stake-validator-{index}", "--config", net / f"node-{index}/config.toml", "node", "serve")
        assert wait_for(lambda: read(first, f"receipt/{bond}"))["height"] == 1
        boundary = wait_for(lambda: read(first, "block/2"))
        assert any(v["key"] == candidate and v["power"] == 300 for v in boundary["next_committee"]["members"])
        successor = wait_for(lambda: read(first, "block/3"))
        assert any(v["key"] == candidate for v in successor["certificate"])
        assert wait_for(lambda: read(newcomer, "block/3"))["header"] == successor["header"]
        page = read(newcomer, "headers/1/3")
        assert page == [read(newcomer, f"header/{height}") for height in (1, 2, 3)]
        assert page[1]["next_committee"] == boundary["next_committee"]
        if light_binary is None:
            head = json.loads(cli("light", "sync", "--peer", newcomer, "--checkpoint", checkpoint))
        else:
            head = json.loads(subprocess.check_output(
                [light_binary, "--checkpoint", checkpoint, "sync", "--peer", newcomer, "--compact"],
                cwd=directory, env=env, text=True, timeout=45,
            ))
        assert head["height"] >= 3
        light_state = json.loads(checkpoint.read_text())
        assert any(v["key"] == candidate for v in light_state["committee"]["members"])
        wait_for(lambda: read(newcomer, f"block/{head['height'] + 1}"))
        joined = directory / "stake-snapshot.db"
        snapped = json.loads(cli("--db-path", joined, "node", "snapshot", "--checkpoint", checkpoint,
                                 "--peer", newcomer))
        assert snapped["height"] > head["height"]
        wait_for(lambda: read(newcomer, f"block/{snapped['height'] + 2}"))
        followed = json.loads(cli("--db-path", joined, "node", "sync", "--peer", newcomer))
        assert followed["height"] >= snapped["height"] + 2
        retained = json.loads(cli("--db-path", joined, "node", "retain", 1))
        assert retained == {"height": followed["height"], "retained_blocks": 1}
        if light_binary is not None:
            fresh = directory / "fresh-checkpoint.json"
            saved = json.loads(client("light", "checkpoint", "--checkpoint", fresh))
            pinned = [light_binary, "--checkpoint", fresh, "--checkpoint-hash"]
            status = subprocess.check_output(
                [*pinned, saved["checkpoint_hash"], "status"], cwd=directory, env=env, text=True, timeout=45,
            )
            assert json.loads(status)["height"] == saved["height"] >= 3
            wrong = subprocess.run(
                [*pinned, "00" * 32, "status"], cwd=directory, env=env, capture_output=True, timeout=45,
            )
            assert wrong.returncode != 0 and b"checkpoint contains another header" in wrong.stderr
        print(f"A new ML-DSA validator joined the {validators}-validator devnet at the certified epoch and voted.")
    except Exception:
        for path in directory.glob("stake-*.log"):
            print(f"{path.name}\n{path.read_text()}", file=sys.stderr)
        raise
    finally:
        for process in processes:
            process.terminate()
        for process in processes:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


def relay_smoke(binary, directory):
    """A validator that cannot accept connections leads and votes through a hub.

    Three equal validators need all three votes for every block, so each
    certificate shows the relayed validator's vote arrived. With four, any
    three would do, and the first three to arrive need not include it.
    """
    directory.mkdir()
    count = 3
    base = free_ports(count)
    net = directory / "relay-network"
    hub = f"127.0.0.1:{base}"
    env = {key: value for key, value in os.environ.items() if not key.startswith("SHERA_")}
    processes = []

    def cli(*args):
        return subprocess.check_output([binary, *map(str, args)], cwd=directory, env=env, text=True, timeout=45).strip()

    def client(*args):
        return cli("--config", net / "config.toml", *args)

    cli("devnet", net, "--base-port", base, "--validators", count, "--fixed-committee", "--block-ms", 400,
        "--relayed", 1)
    genesis = json.loads((net / "genesis.json").read_text())
    relayed = genesis["validators"][-1]["key"]
    assert genesis["validators"][-1]["peer"] == hub, genesis["validators"][-1]
    try:
        for index in range(count):
            with (directory / f"relay-validator-{index}.log").open("wb") as log:
                processes.append(subprocess.Popen(
                    [binary, "--config", net / f"node-{index}/config.toml", "node", "serve"],
                    cwd=directory, env=env, stdout=log, stderr=subprocess.STDOUT,
                ))
        alice = json.loads(client("wallet", "create", "--name", "alice"))["address"]
        # Consecutive heights rotate through every leader, including the relayed one.
        for _ in range(count + 1):
            tx = client("faucet", "--address", alice, "--amount", "1", "--peer", hub)
            wait_for(lambda: read(hub, f"receipt/{tx}"), timeout=90)
        head = read(hub, "head")
        blocks = [read(hub, f"block/{height}") for height in range(1, head["height"] + 1)]
        assert any(b["header"]["producer"] == relayed for b in blocks), "the relayed validator never led"
        assert all(any(v["key"] == relayed for v in b["certificate"]) for b in blocks), "a relayed vote is missing"
        own = f"127.0.0.1:{base + count - 1}"
        assert wait_for(lambda: read(own, f"block/{head['height']}"))["header"] == head
        print("A validator reachable only through a relay hub led a block and voted.")
    except Exception:
        for path in directory.glob("relay-*.log"):
            print(f"{path.name}\n{path.read_text()}", file=sys.stderr)
        raise
    finally:
        for process in processes:
            process.terminate()
        for process in processes:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


if __name__ == "__main__":
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else "target/release/shera").resolve(strict=True)
    light_binary = Path(sys.argv[2]).resolve(strict=True) if len(sys.argv) > 2 else None
    with tempfile.TemporaryDirectory(prefix="shera-devnet-") as tmp:
        smoke(binary, Path(tmp), light_binary)
        for validators in (4, 1):
            stake_smoke(binary, Path(tmp) / f"stake-{validators}", light_binary, validators)
        relay_smoke(binary, Path(tmp) / "relay")
