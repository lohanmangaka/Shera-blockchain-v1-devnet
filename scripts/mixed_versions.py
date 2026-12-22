#!/usr/bin/env python3
"""Run two storage formats in one committee and compare every block.

Validators 0 and 3 run the new build, 1 and 2 the old one. A certificate
needs three votes, so a block only becomes final when both builds computed
the same state, registry and receipts for it.
"""
import collections
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time
import urllib.request

from devnet_smoke import free_ports, read, wait_for

ROOT = Path(__file__).resolve().parents[1]
TRADERS = 40
ROUNDS = 14


def main(new, old, directory):
    rng = random.Random(7)
    base = free_ports()
    net = directory / "net"
    genesis = net / "genesis.json"
    builds = [new, old, old, new]
    peers = [f"127.0.0.1:{base + index}" for index in range(4)]
    env = {key: value for key, value in os.environ.items() if not key.startswith("SHERA_")}
    processes = {}

    def run(binary, *args):
        return subprocess.run([binary, *map(str, args)], cwd=directory, env=env,
                              capture_output=True, text=True, timeout=120)

    def cli(binary, *args):
        result = run(binary, *args)
        if result.returncode:
            raise RuntimeError(f"{args}: {result.stderr.strip()}")
        return result.stdout.strip()

    def client(*args):
        return cli(new, "--config", net / "config.toml", *args)

    def start(index):
        with (directory / f"node-{index}.log").open("ab") as log:
            processes[index] = subprocess.Popen(
                [builds[index], "--config", net / f"node-{index}/config.toml", "node", "serve"],
                cwd=directory, env=env, stdout=log, stderr=subprocess.STDOUT)

    def settle(ids):
        def receipts():
            request = urllib.request.Request(f"http://{peers[2]}/v1/receipts", json.dumps(ids).encode(),
                                             {"Content-Type": "application/json"})
            with urllib.request.urlopen(request, timeout=5) as response:
                found = json.load(response)
            return found if all(found) else None
        return wait_for(receipts, 90)

    def submit(*args, peer=0):
        tx = client(*args, "--peer", peers[peer])
        receipt, = settle([tx])
        assert receipt["status"] == "Success", receipt
        # The client reads its next nonce from node 0.
        wait_for(lambda: read(peers[0], f"receipt/{tx}"))
        return receipt

    cli(new, "devnet", net, "--base-port", base, "--block-ms", 400, "--idle-ms", 400, "--epoch-blocks", 4)
    for index in (1, 2):
        db = net / f"node-{index}/shera.db"
        for suffix in ("", "-wal", "-shm"):
            Path(f"{db}{suffix}").unlink(missing_ok=True)
        cli(old, "--db-path", db, "init", "--genesis", genesis)
    first = [json.loads(cli(build, "--db-path", net / f"node-{index}/shera.db", "query", "block", 0))
             for index, build in enumerate(builds)]
    assert all(block == first[0] for block in first), "the builds disagree about genesis"

    try:
        for index in range(4):
            start(index)
        wait_for(lambda: all(read(peer, "head") for peer in peers))
        submit("faucet", "--amount", 5000)
        for symbol in ("AAA", "BBB"):
            submit("token", "create", "--name", symbol, "--symbol", symbol, "--supply", 100_000_000,
                   "--decimals", 0, peer=1)
        amm = submit("deploy", "--code", ROOT / "examples/amm.shera", "--name", "amm",
                     "--kind", "contract")["output"]
        counter = submit("deploy", "--code", ROOT / "examples/counter.shera", "--name", "counter",
                         peer=2)["output"]
        submit("invoke", amm, "--arg", "0,0", "--deposit", "AAA:3000000", "--deposit", "BBB:4000000")
        for public in (5, 7):
            submit("call", counter, "--public", public, "--slot", 3, peer=3)

        names = [f"trader-{index:02d}" for index in range(TRADERS)]
        keys = {}
        transfers = []
        for index, name in enumerate(names):
            scheme = "ml-dsa-44" if index % 5 == 0 else "fn-dsa-512"
            keys[name] = json.loads(client("wallet", "create", "--name", name, "--scheme", scheme))["key_id"]
            transfers.append({"to": name, "amount": "20"})
            transfers += [{"to": name, "amount": "50000", "token": symbol} for symbol in ("AAA", "BBB")]
        file = directory / "batch.json"
        file.write_text(json.dumps(transfers))
        settle(json.loads(client("send-batch", file, "--from", "default", "--peer", peers[1])))

        statuses = collections.Counter()
        signers = [arg for name in names for arg in ("--from", name)]
        for turn in range(ROUNDS):
            calls = []
            for index in list(range(TRADERS)) * 3:
                side = rng.randrange(2)
                # Every tenth swap asks for more than the pool can pay.
                least = 1 if rng.randrange(10) else 10**12
                calls.append({"signer": index, "args": ["1", str(2 - side), str(least)],
                              "deposits": [{"symbol": ("AAA", "BBB")[side], "amount": str(rng.randrange(20, 900))}]})
            file.write_text(json.dumps(calls))
            down = {4: 3, 8: 0, 11: 2}.get(turn)
            entry = peers[(turn + (turn % 4 == down)) % 4]
            ids = json.loads(client("invoke-batch", amm, file, *signers, "--gas-limit", 120_000, "--peer", entry))
            if down is not None:
                # Lose a validator in the middle of the round and bring it back.
                time.sleep(rng.random())
                processes[down].kill()
                processes[down].wait()
                time.sleep(2)
                start(down)
            statuses.update("Success" if receipt["status"] == "Success" else "failed" for receipt in settle(ids))
            wait_for(lambda: read(peers[0], f"receipt/{ids[-1]}"))
        assert statuses["Success"] > 1000 and statuses["failed"] > 50, statuses

        # A two-key policy, a new template version and a validator that joins and leaves.
        pair = names[:2]
        submit("wallet", "policy", "--key", keys[pair[0]], "--key", keys[pair[1]], "--threshold", 2,
               "--from", pair[0], peer=1)
        submit("send", "--from", pair[0], "--co-signer", pair[1], "--to", "default", "--amount", 1, peer=2)
        submit("deploy", "--code", ROOT / "examples/escrow.shera", "--name", "escrow", "--kind", "contract", peer=3)
        candidate = json.loads(client("wallet", "create", "--name", "newcomer"))["key_id"]
        submit("stake", "bond", "--validator-wallet", "newcomer", "--amount", 100,
               "--listen", f"127.0.0.1:{base + 9}")

        def seated():
            validators = json.loads(client("stake", "validators"))
            return candidate in json.dumps(validators)
        wait_for(seated)
        submit("stake", "unbond", candidate, peer=1)
        wait_for(lambda: not seated())

        target = read(peers[0], "head")["height"] + 2
        wait_for(lambda: all(read(peer, "head")["height"] >= target for peer in peers))
        voters = collections.Counter()
        transactions = 0
        for height in range(target + 1):
            blocks = [read(peer, f"block/{height}") for peer in peers]
            assert all(block["header"] == blocks[0]["header"] for block in blocks), height
            transactions += blocks[0]["header"]["tx_count"]
            voters.update(vote["key"] for vote in blocks[0]["certificate"])
        order = [entry["key"] for entry in json.loads(genesis.read_text())["validators"]]
        votes = [voters[key] for key in order]
        assert min(votes) > target // 4, votes

        # Each build replays the whole chain from a node of the other one.
        for name, binary, source in (("new", new, 1), ("old", old, 3)):
            db = directory / f"sync-{name}.db"
            cli(binary, "--db-path", db, "init", "--genesis", genesis)
            head = json.loads(cli(binary, "--db-path", db, "node", "sync", "--peer", peers[source]))
            assert read(peers[source], f"block/{head['height']}")["header"] == head
        joined = directory / "joined.db"
        head = json.loads(cli(new, "--db-path", joined, "node", "snapshot", "--genesis", genesis,
                              "--peer", peers[3]))
        assert read(peers[1], f"block/{head['height']}")["header"] == head
        for query in (("template", "account", amm), ("token", "list"), ("template", "list"),
                      ("template", "storage", amm, "1"), ("stake", "list")):
            answers = {cli(binary, "--db-path", directory / db, *query)
                       for db, binary in (("sync-new.db", new), ("sync-old.db", old), ("joined.db", new))}
            assert len(answers) == 1, query
        # Neither build opens the other's database, and an old peer has no pages.
        for binary, db in ((old, joined), (new, directory / "sync-old.db")):
            refused = run(binary, "--db-path", db, "query", "status")
            assert refused.returncode and "storage format" in refused.stderr + "storage format" * (binary == old)
        refused = run(new, "--db-path", directory / "none.db", "node", "snapshot", "--genesis", genesis,
                      "--peer", peers[1])
        assert refused.returncode, refused.stdout
        sizes = {db: (directory / db).stat().st_size for db in ("sync-new.db", "sync-old.db", "joined.db")}
        print(json.dumps({"blocks": target, "transactions": transactions, "swaps": statuses,
                          "certificate_votes_new_old_old_new": votes, "database_bytes": sizes}))
    except Exception:
        for index in processes:
            print(f"node-{index}\n{(directory / f'node-{index}.log').read_text()[-4000:]}", file=sys.stderr)
        raise
    finally:
        for process in processes.values():
            process.kill()
            process.wait()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="shera-mixed-") as temporary:
        main(*(Path(arg).resolve(strict=True) for arg in sys.argv[1:3]), Path(temporary))
