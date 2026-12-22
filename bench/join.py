"""Joining a chain by snapshot, on one machine, with and without trouble.

Usage: join.py SHERA STATE VARIANT [trouble]

STATE holds the sequencer.db and genesis.json that `ledger::scale::prepare`
leaves. With `trouble`, one download is killed halfway and continued, and
another one loses its connection for a while.
"""
import json
import os
import pathlib
import resource
import signal
import subprocess
import sys
import time
import urllib.request

PORT = 30500
PEER = f"127.0.0.1:{PORT}"
shera, state, variant = pathlib.Path(sys.argv[1]).resolve(), pathlib.Path(sys.argv[2]), sys.argv[3]


def command(database, *args):
    return [str(shera), "--db-path", str(database), *map(str, args)]


def snapshot(database):
    return command(database, "node", "snapshot", "--genesis", state / "genesis.json", "--peer", PEER)


def finish(process, database, start):
    out, err = process.communicate(timeout=600)
    assert process.returncode == 0, err
    assert json.loads(out) == head, "the node joined at another block"
    return time.monotonic() - start, err, os.path.getsize(database)


def start(database):
    return subprocess.Popen(snapshot(database), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def firewall(action):
    rule = ["INPUT", "-p", "tcp", "--dport", str(PORT), "-j", "REJECT", "--reject-with", "tcp-reset"]
    subprocess.run(["sudo", "-n", "iptables", action, *rule], check=True)


server = subprocess.Popen(command(state / "sequencer.db", "node", "serve", "--observer", "--listen", PEER))
try:
    for _ in range(200):
        try:
            with urllib.request.urlopen(f"http://{PEER}/v1/head", timeout=5) as reply:
                head = json.load(reply)
            break
        except OSError:
            time.sleep(0.1)
    result = {"variant": variant, "height": head["height"]}

    began = time.monotonic()
    result["seconds"], _, result["database_bytes"] = finish(start("plain.db"), "plain.db", began)
    result["peak_memory_bytes"] = 1024 * resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    os.remove("plain.db")

    if sys.argv[4:] == ["trouble"]:
        half = result["seconds"] / 2
        process = start("killed.db")
        time.sleep(half)
        process.send_signal(signal.SIGKILL)
        process.communicate()
        opened = subprocess.run(command("killed.db", "node", "sync", "--peer", PEER), capture_output=True, text=True)
        assert opened.returncode != 0 and "node snapshot" in opened.stderr, opened.stderr
        began = time.monotonic()
        result["seconds_after_kill"], _, _ = finish(start("killed.db"), "killed.db", began)
        assert result["seconds_after_kill"] < 0.8 * result["seconds"], result
        subprocess.run(command("killed.db", "node", "sync", "--peer", PEER), check=True, stdout=subprocess.DEVNULL)

        began = time.monotonic()
        process = start("cut.db")
        time.sleep(half)
        firewall("-I")
        time.sleep(10)
        firewall("-D")
        result["seconds_with_10_s_cut"], err, _ = finish(process, "cut.db", began)
        result["retries"] = err.count("Trying again")
        assert result["retries"] >= 2, err
        print(err)
    print("JOIN", json.dumps(result))
finally:
    server.terminate()
    server.wait(timeout=10)
