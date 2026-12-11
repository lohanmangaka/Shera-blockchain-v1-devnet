#!/usr/bin/env python3
"""Exercise four independent validator databases, proposer failover and light sync."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


def free_ports():
    # Hold every socket until a contiguous range is confirmed available.
    for base in range(31030, 32030, 4):
        sockets = []
        try:
            for port in range(base, base + 4):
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
        assert block["transfer_proof"] and block["header"]["tx_count"] == 2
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
        print(f"Four validator databases and an observer agreed on {expected['state_root']}.")
        print(f"Round {block['final_round']} finalized two batched transfers with the initial proposer offline.")
        print("The light client verified both balances from certified roots.")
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


if __name__ == "__main__":
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else "target/release/shera").resolve(strict=True)
    light_binary = Path(sys.argv[2]).resolve(strict=True) if len(sys.argv) > 2 else None
    with tempfile.TemporaryDirectory(prefix="shera-devnet-") as tmp:
        smoke(binary, Path(tmp), light_binary)
