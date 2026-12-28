#!/usr/bin/env python3
"""Is somebody taking my account over? One read-only look; run it from a scheduler, at least daily. 2026-12-23.

Usage: python3 scripts/recovery_watch.py ADDRESS --rpc URL --rpc URL2 --state FILE
       first time, and after an alert you have dealt with, by hand:  … --accept ROOT BACKUPROOT
A recovery started by the backup key takes effect after recoveryDelay (3 to 90 days). The owner can veto it only if
they notice. This compares the account with the state of the last look and says so when a recovery is pending, was
started and vetoed in between, or a key changed. --state keeps the last ACCEPTED look. ROOT and BACKUPROOT come from
your own devices: a baseline is saved only if the chain shows exactly these, so a lost file or a finished takeover is
never taken for normal. Never put --accept in the scheduled command.
Exit 0 quiet, 1 ALERT, 2 CANNOT TELL (treat it as an alert if it lasts: silence is not safety). One RPC can hide a
recovery, so two are required (that they have different operators is for you to know); each must answer, with a recent block, or the result is at best 2.
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time

sys.path[:0] = [os.path.dirname(os.path.dirname(os.path.abspath(__file__))), os.path.dirname(os.path.abspath(__file__))]
from accept_account import distinct, keccak, rpc, word  # noqa: E402

KEYS = ["root", "pubSeed", "verifier", "epoch", "backupRoot", "backupPubSeed", "backupVerifier", "backupEpoch",
        "backupNonce", "vetoes"]
V7 = "vetoCommit"                                        # the DRAFT account v7 only: whoever changes it takes the paper codes' power away
COUNTER = ["nonce"]                                      # moves with every payment: shown, never an alert here, not in the baseline
PENDING = ["pendingRoot", "pendingBackupRoot", "readyAt", "escalated"]
LOOK_TIME = 90                                           # seconds for all nodes together
MAX_AGE = 900                                            # seconds: an older head block means a stuck node


def look(url: str, addr: str, now: float) -> dict:
    b = rpc(url, "eth_getBlockByNumber", ["latest", False])
    if now - word(b["timestamp"]) > MAX_AGE:
        raise RuntimeError(f"stale node: its last block is {int(now - word(b['timestamp']))} s old")
    at = b["number"]                                     # every read at one block
    code = bytes.fromhex(rpc(url, "eth_getCode", [addr, at])[2:])
    s = {"chainId": word(rpc(url, "eth_chainId", [])), "code": keccak(code).hex(), "time": word(b["timestamp"])}
    names = KEYS + PENDING + COUNTER + [V7] * (b"\x63" + keccak(f"{V7}()".encode())[:4] in code)      # PUSH4 and its selector
    for n in names:
        r = rpc(url, "eth_call", [{"to": addr, "data": "0x" + keccak((n + "()").encode())[:4].hex()}, at])
        if len(r) != 66:
            raise RuntimeError(f"no answer to {n}(): is this a PqAccount?")
        s[n] = hex(word(r))
    if any(int(s[n], 16) >> 256 for n in names) or (s["chainId"] | s["time"]) >> 64:
        raise RuntimeError("impossible numbers")         # too long to print: would stop compare(), and hide the other node
    return s


def look_all(urls: list, addr: str, now: float) -> list:
    """One look or exception per URL, side by side: a node that trickles its answer must not hide what another shows."""
    out = [TimeoutError(f"no full answer within {LOOK_TIME} s") for _ in urls]

    def one(i):
        try:
            out[i] = look(urls[i], addr, now)
        except Exception as e:  # noqa: BLE001
            out[i] = e

    ts = [threading.Thread(target=one, args=(i,), daemon=True) for i in range(len(urls))]
    for t in ts:
        t.start()
    end = time.monotonic() + LOOK_TIME
    for t in ts:
        t.join(max(0, end - time.monotonic()))
    return list(out)


def compare(old: dict, s: dict) -> list:
    out = []
    if s["pendingRoot"] != "0x0":
        left = int(s["readyAt"], 16) - s["time"]
        when = f"takes effect in {left / 3600:.1f} hours" if left > 0 else "can be finalized NOW by anyone"
        out.append(f"RECOVERY PENDING, {when}; new root {s['pendingRoot']}, new backup root "
                   f"{s['pendingBackupRoot']}. If it is not yours: "
                   + ("it can no longer be vetoed, move the assets out NOW" if s["escalated"] != "0x0" else
                      f"veto it with the everyday key: python3 scripts/owner.py veto --pending {s['pendingRoot']} "
                      "(on the computer with your signer, inside the repository folder), ask owner.py landed whether it "
                       "really happened, and move the assets out (a stolen backup key can start again)"))
    for n in ["chainId", "code"] + KEYS + [V7] * (V7 in old or V7 in s):
        if old.get(n) != s.get(n):                           # a baseline of an older version may lack a field: say so
            out.append(f"{n} changed: {old.get(n)} -> {s.get(n)}")
    return out


def main(argv: list) -> int:
    val = lambda f: [argv[i + 1] for i, x in enumerate(argv[:-1]) if x == f]  # noqa: E731
    urls, path = val("--rpc"), val("--state")
    if not argv or argv[0].startswith("--") or not urls or len(path) != 1:
        print(__doc__)
        return 2
    code, looks = 0, []
    if distinct(urls) < 2:
        print("CANNOT TELL: one RPC could hide a recovery; give two from different operators")
        code = 2
    got = look_all(urls, argv[0], time.time())
    for u, r in zip(urls, got):
        if isinstance(r, dict):
            looks.append(r)
        else:
            print(f"CANNOT TELL from {u}: {type(r).__name__}: {str(r)!r:.200}")   # a node's words: one line, never an ALERT
            code = 2
    first, old = not os.path.exists(path[0]), None
    if not first:                                        # a bad baseline must not hide a pending recovery: go on
        try:
            with open(path[0]) as f:
                old = json.load(f)
            if not isinstance(old, dict) or old.get("address") != argv[0].lower():
                raise ValueError("it belongs to another account")
        except (OSError, ValueError) as e:
            old, code = None, 2
            print(f"CANNOT TELL whether a key changed: the baseline {path[0]} is unusable ({e}). Check the keys "
                  f"against your own devices, move the file away and make a new one with --accept")
    if looks:                                            # watch_notify.py remembers it: a jump means a leaf far ahead was used
        seen = [int(s["nonce"], 16) for s in looks]
        print(f"leaf counter: {min(seen)} to {max(seen)}")
    alerts = sorted({a for s in looks for a in compare(old or looks[0], s)})
    mine = argv[argv.index("--accept") + 1:][:2] if "--accept" in argv else []
    if first and not mine:
        print("CANNOT TELL: no baseline. Lost the file? Then compare the keys below with your own devices first")
        for s in looks[:1]:
            print("  on chain now:", s["root"], s["backupRoot"])
        code = 2
    for a in alerts:
        print("ALERT:", a)
    if mine and looks and code == 0:
        if len(mine) != 2 or any([word(x) for x in mine] != [word(s["root"]), word(s["backupRoot"])] for s in looks):
            print("ALERT: the chain does not show the keys you gave; baseline NOT changed")
            return 1
        tmp = path[0] + ".tmp"
        with open(tmp, "w") as f:
            json.dump({**{n: x for n, x in looks[0].items() if n not in COUNTER}, "address": argv[0].lower()}, f, indent=1)
        os.replace(tmp, path[0])
        print("baseline saved")
    if alerts:
        return 1
    if code == 0:
        print("quiet: no recovery pending, keys unchanged")
    return code


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as e:  # noqa: BLE001
        print(f"CANNOT TELL: {type(e).__name__}: {e}")
        sys.exit(2)
