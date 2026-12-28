"""Checks of the remote high-water prototype (pq/remote_hw.py; SIGNER-SPEC 5.4, 5.4b item 3). TEST keys only.
The server runs in a thread on an ephemeral 127.0.0.1 port; nothing leaves the machine.
Runs in the default protected mode (ledger + mark required), unlike most of signer_selftest.py.
Usage: python3 scripts/remote_hw_selftest.py   (exit 0 = all checks passed)"""
from __future__ import annotations

import http.client
import json
import multiprocessing as mp
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import warnings

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pq import account as A  # noqa: E402
from pq import pqsig as PQ  # noqa: E402
from pq import remote_hw as R  # noqa: E402

ACCT = "0x" + "11" * 20
ok = 0


def check(cond: bool, what: str) -> None:
    global ok
    if not cond:
        raise SystemExit(f"FAIL: {what}")
    ok += 1
    print(f"ok  {what}")


def raises(exc, fn, what: str) -> None:
    try:
        fn()
    except exc:
        check(True, what)
        return
    except Exception as e:  # noqa: BLE001
        raise SystemExit(f"FAIL ({type(e).__name__} instead of {exc.__name__}: {e}): {what}")
    raise SystemExit(f"FAIL (no {exc.__name__}): {what}")


def wrap(hw, f) -> None:
    """Put f(request_dict, raw_body, real_post) -> raw_response between this client and the server."""
    real = R.RemoteHighWater._post.__get__(hw)
    hw._post = lambda body: f(json.loads(body), body, real)


def unwrap(hw) -> None:
    hw.__dict__.pop("_post", None)


def remac(secret: bytes, q: dict, r: dict) -> bytes:
    """What a server that HOLDS the MAC key could send: any receipt, correctly MAC'd for this request."""
    r["tag"] = R.receipt_tag(R.mac_key(secret, q["fp"]), q["fp"], q["nonce"], q["op"], r["status"], r["seq"],
                             r["gen"], r["mac"], r["next"], r["prev"], r["head"])
    return json.dumps(r).encode()


def loglen(srvdir: str, fp: str) -> int:
    p = os.path.join(srvdir, fp + ".log")
    return len(open(p).read().splitlines()) if os.path.exists(p) else 0


def digest_of(path: str, leaf: int):
    return json.load(open(path))["used"][str(leaf)]["digest"]


def rot(sg, tag: bytes) -> int:
    leaf = sg.allocate("rotate")
    op = A.ExecOp(1, ACCT, 0, leaf, 2**32, ACCT, 0, 100000, A.rotate_data(PQ.keccak(tag), PQ.keccak(b"seed/" + PQ.keccak(tag)), (0, [bytes(32)] * 64, [bytes(32)] * 4)))
    sg.sign(leaf, op.digest(), op=op)
    return leaf


def _racer(args):
    label, path, pin, url, secret_hex, tag, bar = args
    warnings.simplefilter("ignore")
    k = PQ.WotsKey.test(label, 3)
    try:
        sg = PQ.Signer(k, path, high_water=R.RemoteHighWater(pin, url, bytes.fromhex(secret_hex), timeout=5))
        bar.wait()
        leaf = sg.allocate()
        m = PQ.keccak(tag)
        sg.sign(leaf, m)
        return leaf, m.hex()
    except Exception as e:  # noqa: BLE001
        return type(e).__name__


def main() -> None:
    warnings.simplefilter("ignore")
    ctx = mp.get_context("fork")
    pool = ctx.Pool(2)                                  # forked before any server thread exists
    mgr = ctx.Manager()
    d = tempfile.mkdtemp()
    secret = R.new_secret()
    srvdir = os.path.join(d, "srv")
    state = {"srv": R.HighWaterServer.create(srvdir, secret).start()}

    def client(pin: str, new: bool = False, sec: bytes = secret, timeout: float = 2.0):
        return (R.RemoteHighWater.create if new else R.RemoteHighWater)(pin, state["srv"].url, sec, timeout)

    def restart(from_copy: str | None = None) -> None:
        state["srv"].stop()
        if from_copy is not None:
            shutil.rmtree(srvdir)
            shutil.copytree(from_copy, srvdir)
        state["srv"] = R.HighWaterServer(srvdir, secret).start()

    def env(label: str, sub: str):
        """A fresh key with its own ledger, pin and state file under d/sub."""
        e = os.path.join(d, sub)
        os.mkdir(e)
        led = PQ.KeyLedger.create(os.path.join(e, "keys.jsonl"))
        hw = client(os.path.join(e, "pin.json"), new=True)
        k = PQ.WotsKey.test(label, 3)
        s = PQ.Signer.new(k, os.path.join(e, "s.json"), reserve=2, ledger=led, high_water=hw)
        return e, led, hw, k, PQ.KeyLedger.fingerprint(k), s

    try:
        # ---- 1. normal flow through an unchanged Signer
        e, led, hw, k, fp, s = env("remote-a", "a")
        sp, pin = s.path, hw.path
        check(not PQ.UNPROTECTED_TEST_MODE, "running in the default protected mode (ledger and mark required)")
        leaf, m = s.allocate(), PQ.keccak(b"a")
        salt, sig, auth = s.sign(leaf, m)
        check(PQ.verify(k.pub_seed, k.root, leaf, m, salt, sig, auth), "normal flow: Signer signs through the remote mark")
        rec = hw.get(fp)
        check((rec["gen"], rec["next"]) == (3, 1) and loglen(srvdir, fp) == 3,
              "server log has one line per state write (new, allocate, sign)")
        check(PQ.Signer(k, sp, high_water=client(pin)).next == 1, "reopen with a new client object on the same pin")
        check(client(os.path.join(e, "pin-fresh.json"), new=True).get(fp) == rec,
              "a client with no pin verifies the whole chain from the genesis hash")
        raises(PQ.Unprotected, lambda: PQ.Signer(k, sp), "opening without the mark is refused (Unprotected)")
        check(k.sk_seed.hex() not in open(os.path.join(srvdir, fp + ".log")).read() + open(pin).read(),
              "neither the server log nor the pin holds the sk_seed")

        # ---- 2. server down or silent: fail closed, and not as a lost state
        leaf2, m2 = s.allocate(), PQ.keccak(b"b")
        state["srv"].stop()
        raises(R.RemoteUnavailable, lambda: PQ.Signer(k, sp, high_water=hw), "server down: open refused")
        raises(R.RemoteUnavailable, lambda: s.sign(leaf2, m2), "server down: no signature")
        raises(R.RemoteUnavailable, lambda: s.allocate(), "server down: no leaf handed out")
        check(digest_of(sp, leaf2) is None and not os.path.exists(sp + ".pending"),
              "server down: state file untouched")
        check(not issubclass(R.RemoteUnavailable, (PQ.StateLost, ValueError, OSError)) and
              not issubclass(R.ReceiptRejected, (PQ.StateLost, ValueError, OSError)),
              "an outage or a bad receipt is not reported as a lost state (no reserved leaf is spent on it)")
        mute = socket.socket()
        mute.bind((R.LOOPBACK, 0))
        mute.listen(1)
        slow = R.RemoteHighWater(pin, f"http://{R.LOOPBACK}:{mute.getsockname()[1]}", secret, timeout=0.3)
        raises(R.RemoteUnavailable, lambda: PQ.Signer(k, sp, high_water=slow), "server accepts but never answers: timeout, refused")
        mute.close()
        state["srv"] = R.HighWaterServer(srvdir, secret).start()
        hw = client(pin)
        s = PQ.Signer(k, sp, high_water=hw)
        salt, sig, auth = s.sign(leaf2, m2)
        check(PQ.verify(k.pub_seed, k.root, leaf2, m2, salt, sig, auth), "server back (log kept across restart): signing resumes")

        # ---- 3. forged or altered receipts (attacker on the path, WITHOUT the MAC key)
        def flip(x):
            if isinstance(x, int):
                return x + 1
            return ("conflict" if x == "ok" else "ok") if x in ("ok", "conflict") else \
                (("1" if x[:1] == "0" else "0") + x[1:] if x else "00")

        for fld in ("tag", "status", "seq", "gen", "mac", "next", "prev", "head"):
            def alter(q, body, real, fld=fld):
                r = json.loads(real(body))
                r[fld] = flip(r[fld])
                return json.dumps(r).encode()
            wrap(hw, alter)
            raises(R.ReceiptRejected, lambda: hw.get(fp), f"receipt with altered {fld}: rejected")
        wrap(hw, lambda q, body, real: b"<html>502 bad gateway</html>")
        raises(R.ReceiptRejected, lambda: hw.get(fp), "receipt that is not JSON: rejected")

        def forge_extension(q, body, real):
            # a well-formed extra entry (hashes right, gen and next rising), but the tag is a guess
            r = json.loads(real(body))
            g, mc, n = r["gen"] + 1, "ab" * 32, r["next"] + 4
            h = R.entry_hash(q["fp"], r["seq"] + 1, g, mc, n, r["head"])
            r.update(seq=r["seq"] + 1, gen=g, mac=mc, next=n, prev=r["head"], head=h, chain=r["chain"] + [[g, mc, n]],
                     tag="5a" * 32)
            return json.dumps(r).encode()
        wrap(hw, forge_extension)
        raises(R.ReceiptRejected, lambda: hw.get(fp), "forged log extension with consistent hashes but no key: rejected (MAC)")
        raises(R.ReceiptRejected, lambda: PQ.Signer(k, sp, high_water=hw), "forged receipt: Signer does not open")
        unwrap(hw)
        leaf3 = s.allocate()
        wrap(hw, forge_extension)
        raises(R.ReceiptRejected, lambda: s.sign(leaf3, PQ.keccak(b"c")), "forged receipt: no signature")
        check(digest_of(sp, leaf3) is None, "forged receipt: nothing recorded for the leaf")
        unwrap(hw)

        def forge_absent(q, body, real):
            return json.dumps({"v": 1, "fp": q["fp"], "nonce": q["nonce"], "op": q["op"], "status": "ok", "seq": 0,
                               "gen": 0, "mac": "", "next": 0, "prev": "", "head": R.genesis(q["fp"]), "chain": [],
                               "tag": "5a" * 32}).encode()
        newdev = client(os.path.join(e, "pin-newdev.json"), new=True)
        wrap(newdev, forge_absent)
        raises(R.ReceiptRejected, lambda: newdev.get(fp),
               "forged 'this key has no record' sent to a client with no pin: rejected (MAC)")

        # ---- 4. replayed receipts
        tape = []

        def record(q, body, real):
            tape.append(real(body))
            return tape[-1]
        wrap(hw, record)
        hw.get(fp)
        wrap(hw, lambda q, body, real: tape[0])
        raises(R.ReceiptRejected, lambda: hw.get(fp),
               "replay of a genuine receipt for the SAME head (only the nonce differs): rejected")
        raises(R.ReceiptRejected, lambda: PQ.Signer(k, sp, high_water=hw), "replayed receipt: Signer does not open")
        unwrap(hw)
        s.sign(leaf3, PQ.keccak(b"c"))
        wrap(hw, lambda q, body, real: tape[0])
        raises(R.ReceiptRejected, lambda: hw.get(fp), "replay of an older receipt after the log moved on: rejected")
        unwrap(hw)
        ek, _, hwk, kk, fpk, _ = env("remote-otherkey", "otherkey")

        def cross(q, body, real):                       # a genuine receipt, but for another key id
            q2 = dict(q, fp=fp, since=0)
            q2["tag"] = R.request_tag(R.mac_key(secret, fp), fp, q["nonce"], q["op"], 0, None, 0, 0, "")
            return real(json.dumps(q2).encode())
        wrap(hwk, cross)
        raises(R.ReceiptRejected, lambda: hwk.get(fpk), "genuine receipt for another key id (same nonce): rejected")
        unwrap(hwk)

        # ---- 5. server log rolled back (restart from an older copy of the log directory)
        e, led, hw, k, fp, s = env("remote-rollback", "rb")
        sp, pin = s.path, hw.path
        s.sign(s.allocate(), PQ.keccak(b"r0"))
        snap_srv, snap_state = os.path.join(e, "srv-snap"), os.path.join(e, "s-snap.json")
        shutil.copytree(srvdir, snap_srv)
        shutil.copy(sp, snap_state)
        lf, mA = s.allocate(), PQ.keccak(b"after the snapshot: A")
        sigA = s.sign(lf, mA)
        seq_seen = json.load(open(pin))["pins"][fp]["seq"]
        restart(from_copy=snap_srv)
        hw = client(pin)
        check(loglen(srvdir, fp) < seq_seen, "the restarted server is behind what this client pinned")
        raises(R.ReceiptRejected, lambda: hw.get(fp), "rolled-back server: a client that saw a newer head rejects it")
        shutil.copy(sp, os.path.join(e, "s-current.json"))
        shutil.copy(snap_state, sp)                     # the old state restored too: it matches the rolled-back log
        raises(R.ReceiptRejected, lambda: PQ.Signer(k, sp, high_water=hw),
               "rolled-back server + restored old state: the pinned client still refuses (only the pin can)")
        os.remove(sp)                                   # the state is lost: recovery reads `next` from the mark
        raises(R.ReceiptRejected, lambda: PQ.Signer.recover(k, os.path.join(e, "rec.json"), chain_nonce=0, reserve=2,
                                                            ledger=led, high_water=hw),
               "rolled-back server: recover() refused before a reserved leaf is counted")
        check(led.recoveries(k) == 0 and not os.path.exists(os.path.join(e, "rec.json")),
              "the refused recovery cost no reserved leaf")
        # KNOWN GAP, shown on purpose: a client with NO pin cannot see the rollback. One server is not enough.
        twin_path = os.path.join(e, "twin.json")
        shutil.copy(snap_state, twin_path)
        twin = PQ.Signer(k, twin_path, high_water=client(os.path.join(e, "pin-twin.json"), new=True))
        lfB, mB = twin.allocate(), PQ.keccak(b"after the snapshot: B")
        sigB = twin.sign(lfB, mB)
        check(lfB == lf and mA != mB and PQ.verify(k.pub_seed, k.root, lf, mA, *sigA)
              and PQ.verify(k.pub_seed, k.root, lfB, mB, *sigB),
              "KNOWN GAP (documented): rolled-back server + old state + client without a pin -> one leaf, two "
              "messages. Needs >= 2 witnesses")
        twin.allocate()
        check(loglen(srvdir, fp) > seq_seen, "the forked log is now LONGER than what the first client pinned")
        raises(R.ReceiptRejected, lambda: hw.get(fp),
               "forked log (rolled back, then extended past the pinned seq): rejected by the hash chain, not by seq")

        # ---- 6. two copies of one state: only the first write proceeds
        e, led, hw, k, fp, s = env("remote-twins", "tw")
        sp, pin = s.path, hw.path
        sp2, pin2 = os.path.join(e, "s-copy.json"), os.path.join(e, "pin-copy.json")
        shutil.copy(sp, sp2)
        shutil.copy(pin, pin2)
        hw2 = client(pin2)
        c1, c2 = PQ.Signer(k, sp, high_water=hw), PQ.Signer(k, sp2, high_water=hw2)
        before = hw.get(fp)
        first = c1.allocate()
        first_rec = hw.get(fp)
        raises(PQ.StateLost, lambda: c2.allocate(), "two copies: the second copy is refused (StateLost) at its next use")
        raises(PQ.StateLost, lambda: hw2.cas(fp, (first_rec["gen"], "00" * 32), first_rec["gen"] + 1, 5, "cd" * 32),
               "two copies: a swap with the right gen but another state MAC is refused (authenticated conflict)")
        raises(PQ.StateLost, lambda: hw2.cas(fp, (before["gen"], before["mac"]), before["gen"] + 1, 5, "cd" * 32),
               "two copies: a stale compare-and-swap is refused by the server (authenticated conflict)")
        after = hw.get(fp)
        check((after["gen"], after["next"]) == (before["gen"] + 1, first + 1), "the refused write left the log unchanged")
        raises(PQ.StateLost, lambda: PQ.Signer.new(k, os.path.join(e, "again.json"), ledger=PQ.KeyLedger.create(
            os.path.join(e, "keys2.jsonl")), high_water=client(os.path.join(e, "pin-new.json"), new=True)),
               "a key the server knows never restarts at leaf 0 through Signer.new on a new device")
        # 8 raw requests at once (not through RemoteHighWater: its process-wide lock would queue them on the
        # client side), with the server's append slowed down: exactly one compare-and-swap wins
        cur, n0 = hw.get(fp), loglen(srvdir, fp)
        outs, bar, port = [], threading.Barrier(8), int(state["srv"].url.rsplit(":", 1)[1])

        def contend(i: int) -> None:
            nonce, mc = os.urandom(32).hex(), f"{i:02x}" * 32
            q = {"v": 1, "fp": fp, "nonce": nonce, "op": "cas", "since": 0, "expect": [cur["gen"], cur["mac"]],
                 "gen": cur["gen"] + 1, "next": cur["next"], "mac": mc}
            q["tag"] = R.request_tag(R.mac_key(secret, fp), fp, nonce, "cas", 0, (cur["gen"], cur["mac"]),
                                     cur["gen"] + 1, cur["next"], mc)
            bar.wait()
            c = http.client.HTTPConnection(R.LOOPBACK, port, timeout=10)
            c.request("POST", "/", json.dumps(q).encode())
            resp = c.getresponse()
            outs.append(json.loads(resp.read()).get("status", resp.status))
            c.close()
        real_write = R._write_all

        def slow_write(fd, data):                       # widen the server's window between compare and append
            if b'"prev"' in data:
                time.sleep(0.05)
            return real_write(fd, data)
        R._write_all = slow_write
        ts = [threading.Thread(target=contend, args=(i,)) for i in range(8)]
        try:
            [t.start() for t in ts]
            [t.join() for t in ts]
        finally:
            R._write_all = real_write
        check(sorted(map(str, outs)) == ["conflict"] * 7 + ["ok"] and loglen(srvdir, fp) == n0 + 1,
              "8 requests swap from one record at once: exactly 1 wins, 7 get a conflict, one line appended")
        check(hw.get(fp)["gen"] == cur["gen"] + 1, "and the log still verifies for a client that pinned the old head")
        hits = wins = 0
        for i in range(10):
            ei, _, hwi, ki, _, si = env(f"remote-race-{i}", f"race{i}")
            ci, pi = os.path.join(ei, "copy.json"), os.path.join(ei, "pin-copy.json")
            shutil.copy(si.path, ci)
            shutil.copy(hwi.path, pi)
            b = mgr.Barrier(2)
            a, bb = pool.map(_racer, [(f"remote-race-{i}", si.path, hwi.path, state["srv"].url, secret.hex(), b"A", b),
                                      (f"remote-race-{i}", ci, pi, state["srv"].url, secret.hex(), b"B", b)])
            wins += isinstance(a, tuple) + isinstance(bb, tuple)
            if isinstance(a, tuple) and isinstance(bb, tuple) and a[0] == bb[0] and a[1] != bb[1]:
                hits += 1
        check(hits == 0 and wins == 10, "two copies in two processes, 10 races: exactly one signs each time, never one leaf twice")

        # ---- 7. pending roll-forward
        e, led, hw, k, fp, s = env("remote-pending", "pd")
        sp = s.path
        real_replace = os.replace

        def boom(a, b):
            if a.endswith(".pending"):
                raise OSError("simulated crash before rename")
            return real_replace(a, b)
        os.replace = boom
        try:
            raises(OSError, lambda: s.allocate(), "crash between the server's advance and the rename")
        finally:
            os.replace = real_replace
        check(os.path.exists(sp + ".pending") and hw.get(fp)["gen"] == 2, "the server advanced and the pending file is kept")
        s = PQ.Signer(k, sp, high_water=hw)
        check(s.next == 1 and not os.path.exists(sp + ".pending"), "next open rolls the pending write forward")
        check(s.allocate() == 0 and s.allocate() == 1,
              "the crashed allocate() never returned its leaf: the retry gets it back once, then the next leaf")

        # [7b
        def drop_reply(q, body, real):
            real(body)
            if q["op"] == "cas":
                raise R.RemoteUnavailable("simulated: the reply was lost after the server recorded the write")
            return real(body)
        n0 = loglen(srvdir, fp)
        wrap(hw, drop_reply)
        raises(R.RemoteUnavailable, lambda: s.allocate(), "reply lost after the server recorded the write: no leaf returned")
        unwrap(hw)
        check(loglen(srvdir, fp) == n0 + 1 and os.path.exists(sp + ".pending"), "the write is in the log; pending file kept")
        s = PQ.Signer(k, sp, high_water=hw)
        check(s.next == 3 and not os.path.exists(sp + ".pending") and s.allocate() == 2 and s.allocate() == 3,
              "lost reply: next open re-sends the same write (already recorded), rolls forward; the unreturned leaf "
              "is handed back once, then the next leaf")
        # 7b]
        # [7c

        def drop_request(q, body, real):
            if q["op"] == "cas":
                raise R.RemoteUnavailable("simulated: the request never reached the server")
            return real(body)
        n0 = loglen(srvdir, fp)
        wrap(hw, drop_request)
        raises(R.RemoteUnavailable, lambda: s.allocate(), "request lost before the server: no leaf returned")
        unwrap(hw)
        check(loglen(srvdir, fp) == n0 and json.load(open(hw.path))["inflight"].get(fp, {}).get("gen") == s.gen + 1,
              "the unanswered write is noted in the pin file as in flight")
        s = PQ.Signer(k, sp, high_water=hw)
        check(loglen(srvdir, fp) == n0 + 1 and s.next == 5 and not os.path.exists(sp + ".pending")
              and not json.load(open(hw.path))["inflight"],
              "request lost: the next open re-sends exactly that write and rolls forward")
        lf = s.allocate()
        s.sign(lf, PQ.keccak(b"p"))
        check(lf == 4, "signing continues after the re-sent write (on the leaf that write allocated, handed back once)")
        # 7c]

        # ---- 8. the server answers only after its line is durable
        e, led, hw, k, fp, s = env("remote-fsync", "fs")
        sp = s.path
        real_fsync, main_thread, fault = R._full_fsync, threading.current_thread(), [True]

        def bad_fsync(fd):
            if fault[0] and threading.current_thread() is not main_thread:     # the server's threads only
                raise OSError("simulated fsync failure on the server")
            return real_fsync(fd)
        R._full_fsync = bad_fsync
        try:
            raises(R.RemoteUnavailable, lambda: s.allocate(), "server fsync fails: no receipt, no leaf")
            check(loglen(srvdir, fp) == 2, "(the line reached the file, but was never acknowledged)")
            raises(R.RemoteUnavailable, lambda: PQ.Signer(k, sp, high_water=hw),
                   "while that line is not durable the server answers nothing for this key")
            fault[0] = False
            s = PQ.Signer(k, sp, high_water=hw)
            check(s.next == 1 and s.allocate() == 0 and s.allocate() == 1,
                  "after the fault clears: the recorded write is rolled forward; its unreturned leaf is handed back once")
        finally:
            R._full_fsync = real_fsync

        # ---- 9. the server checks its own log
        state["srv"].stop()
        logp = os.path.join(srvdir, fp + ".log")
        good = open(logp).read()
        lines = good.splitlines()
        row = json.loads(lines[1])
        row["next"] = 0
        open(logp, "w").write("\n".join([lines[0], json.dumps(row, sort_keys=True)] + lines[2:]) + "\n")
        state["srv"] = R.HighWaterServer(srvdir, secret).start()
        hw = client(hw.path)
        raises(R.RemoteUnavailable, lambda: hw.get(fp), "edited server log: the server refuses to answer for that key")
        state["srv"].stop()
        open(logp, "w").write(good + '{"seq": 9, "gen"')            # a torn last append
        state["srv"] = R.HighWaterServer(srvdir, secret).start()
        hw = client(hw.path)
        check(PQ.Signer(k, sp, high_water=hw).next == 2 and open(logp).read() == good,
              "torn last line (append that was never acknowledged) is cut; the log still serves")
        raises(RuntimeError, lambda: R.HighWaterServer(srvdir, secret), "a second server on the same log directory is refused")
        raises(ValueError, lambda: R.HighWaterServer(srvdir, secret, host="0.0.0.0"), "the prototype server binds 127.0.0.1 only")
        raises(FileNotFoundError, lambda: R.HighWaterServer(os.path.join(d, "nope"), secret),
               "a missing log directory is an error, not an empty log")
        raises(FileNotFoundError, lambda: R.RemoteHighWater(os.path.join(d, "nopin.json"), state["srv"].url, secret),
               "a missing pin file is an error, not an empty pin")

        # ---- 10. requests are authenticated too
        n0 = loglen(srvdir, fp)
        cur = hw.get(fp)
        stranger = client(os.path.join(e, "pin-stranger.json"), new=True, sec=R.new_secret())
        raises(R.RemoteUnavailable, lambda: stranger.cas(fp, (cur["gen"], cur["mac"]), cur["gen"] + 1, 7, "ee" * 32),
               "a write from someone without the secret is refused")
        check(loglen(srvdir, fp) == n0 and hw.get(fp) == cur, "and it did not move the mark")
        raises(ValueError, lambda: R.RemoteHighWater(hw.path, state["srv"].url, b"short"), "a short secret is refused")
        check(R.secret_from_seed(k.sk_seed) != k.sk_seed and R.mac_key(secret, fp) != R.mac_key(secret, fpk)
              and R.mac_key(secret, fp) != secret, "MAC keys are derived per key id; the seed helper is one-way tagged")

        # ---- 11. a server that HOLDS the key and lies, against a client that has a pin
        e, led, hw, k, fp, s = env("remote-liar", "liar")
        sp = s.path
        s.sign(s.allocate(), PQ.keccak(b"l"))

        def lower_next(q, body, real):                  # appends a correctly hashed entry whose `next` went down
            r = json.loads(real(body))
            g, mc, n = r["gen"] + 1, "ab" * 32, 0
            h = R.entry_hash(q["fp"], r["seq"] + 1, g, mc, n, r["head"])
            r.update(seq=r["seq"] + 1, gen=g, mac=mc, next=n, prev=r["head"], head=h, chain=r["chain"] + [[g, mc, n]])
            return remac(secret, q, r)
        wrap(hw, lower_next)
        raises(R.ReceiptRejected, lambda: hw.get(fp), "keyed server lowers `next` in a new entry: rejected (monotonic)")

        def wrong_record(q, body, real):                # same head, another record
            r = json.loads(real(body))
            r["next"] = 0
            return remac(secret, q, r)
        wrap(hw, wrong_record)
        raises(R.ReceiptRejected, lambda: hw.get(fp), "keyed server sends a record that is not the head entry: rejected")

        def says_absent(q, body, real):
            r = json.loads(real(body))
            r.update(seq=0, gen=0, mac="", next=0, prev="", head=R.genesis(q["fp"]), chain=[])
            return remac(secret, q, r)
        wrap(hw, says_absent)
        raises(R.ReceiptRejected, lambda: hw.get(fp), "keyed server says 'no record' to a client that pinned one: rejected")

        def says_absent_same_head(q, body, real):       # 'no record', but the head stays where the client pinned it
            r = json.loads(real(body))
            r.update(seq=0, gen=0, mac="", next=0, prev="", chain=[])
            return remac(secret, q, r)
        pinned = open(hw.path).read()
        wrap(hw, says_absent_same_head)
        raises(R.ReceiptRejected, lambda: hw.get(fp),
               "keyed server says 'no record' and repeats the pinned head: rejected (seq must match the proof)")
        check(open(hw.path).read() == pinned, "and the pin was not reset")

        def ack_without_write(q, body, real):           # answers a write with the unchanged head, status ok
            if q["op"] != "cas":
                return real(body)
            g = dict(q, op="get")
            for f in ("expect", "gen", "next", "mac"):
                g.pop(f)
            g["tag"] = R.request_tag(R.mac_key(secret, q["fp"]), q["fp"], q["nonce"], "get", q["since"], None, 0, 0, "")
            r = json.loads(real(json.dumps(g).encode()))
            r["op"] = "cas"
            return remac(secret, q, r)
        n0 = loglen(srvdir, fp)
        wrap(hw, ack_without_write)
        raises(R.ReceiptRejected, lambda: s.allocate(), "keyed server acknowledges a write it did not record: rejected")
        unwrap(hw)
        check(loglen(srvdir, fp) == n0 and os.path.exists(sp + ".pending"), "and the mark did not advance")
        check(PQ.Signer(k, sp, high_water=hw).next == 2 and loglen(srvdir, fp) == n0 + 1,
              "reopening sends the interrupted write again (its parent is still the head) and finishes it (N2 fix)")

        # ---- 12. recovery through the remote mark (exercises .path and locked())
        e, led, hw, k, fp, s = env("remote-recover", "rc")
        sp = s.path
        s.sign(s.allocate(), PQ.keccak(b"x"))
        lost = os.path.join(e, "s-lost.json")
        os.rename(sp, lost)
        rec = PQ.Signer.recover(k, os.path.join(e, "rec.json"), chain_nonce=1, reserve=2, ledger=led, high_water=hw)
        lf = rot(rec, b"new root")
        check(rec.mode == "recovery" and lf == 6 and led.recoveries(k) == 1 and hw.get(fp)["next"] == 7,
              "recover() through the remote mark hands out one reserved leaf and records it")
        raises(PQ.StateLost, lambda: PQ.Signer(k, lost, high_water=hw), "the old normal state is refused after the recovery")
        state["srv"].stop()
        raises(R.RemoteUnavailable, lambda: PQ.Signer.recover(k, os.path.join(e, "rec2.json"), chain_nonce=1, reserve=2,
                                                              ledger=led, high_water=hw),
               "server down: recover() refused")
        check(led.recoveries(k) == 1, "and that refusal cost no reserved leaf")

        # ======== checks added after the independent review (F1-F6) ========
        state["srv"] = R.HighWaterServer(srvdir, secret).start()

        # ---- 13. F4: one write delivered twice is not a conflict
        e, led, hw, k, fp, s = env("remote-dup", "dup")
        L = s.allocate()

        def dup(q, body, real):
            if q["op"] == "cas":
                real(body)                              # first copy reaches the server; its receipt is swallowed
            return real(body)                           # the duplicate's receipt reaches the client
        wrap(hw, dup)
        m = PQ.keccak(b"dup")
        salt, sig, auth = s.sign(L, m)
        unwrap(hw)
        check(PQ.verify(k.pub_seed, k.root, L, m, salt, sig, auth) and PQ.Signer(k, s.path, high_water=hw).next == 1,
              "F4: a compare-and-swap delivered twice is treated as recorded, not as a lost state")

        # ---- 14. F3: a dropped recovery write is re-sent on rerun; it does not cost another reserved leaf
        e, led, hw, k, fp, s = env("remote-recdrop", "recdrop")
        s.sign(s.allocate(), PQ.keccak(b"x"))
        os.rename(s.path, os.path.join(e, "s-lost.json"))
        recp = os.path.join(e, "rec.json")

        def drop_cas(q, body, real):
            if q["op"] == "cas":
                raise R.RemoteUnavailable("simulated: dropped")
            return real(body)
        wrap(hw, drop_cas)
        for i in range(3):
            raises(R.RemoteUnavailable, lambda: PQ.Signer.recover(k, recp, chain_nonce=1, reserve=2, ledger=led,
                                                                  high_water=hw),
                   f"F3: recovery write dropped, attempt {i + 1}: refused")
        check(led.recoveries(k) == 1, "F3: three dropped attempts counted ONE recovery, not three")
        unwrap(hw)
        rec = PQ.Signer.recover(k, recp, chain_nonce=1, reserve=2, ledger=led, high_water=hw)
        check(rec.mode == "recovery" and led.recoveries(k) == 1 and rot(rec, b"root after drops") == 6,
              "F3: the rerun re-sends the same write and finishes on the FIRST reserved leaf")

        # ---- 14b. N1 (second review): recovery onto a NEW path while a write is in flight is refused
        e, led, hw, k, fp, s = env("remote-newpath", "newpath")
        s.sign(s.allocate(), PQ.keccak(b"x"))
        os.rename(s.path, os.path.join(e, "s-lost.json"))
        recp, recp2 = os.path.join(e, "rec.json"), os.path.join(e, "rec-other.json")
        wrap(hw, drop_cas)
        raises(R.RemoteUnavailable, lambda: PQ.Signer.recover(k, recp, chain_nonce=1, reserve=2, ledger=led, high_water=hw),
               "N1: recovery write dropped")
        unwrap(hw)
        n0 = loglen(srvdir, fp)
        raises(R.WriteInFlight, lambda: PQ.Signer.recover(k, recp2, chain_nonce=1, reserve=2, ledger=led, high_water=hw),
               "N1: rerun onto a NEW path while that write is unanswered: refused")
        check(led.recoveries(k) == 1 and loglen(srvdir, fp) == n0 and not os.path.exists(recp2 + ".pending")
              and json.load(open(hw.path))["inflight"].get(fp) is not None,
              "N1: the refusal counted nothing, sent nothing, and kept the note")
        rec = PQ.Signer.recover(k, recp, chain_nonce=1, reserve=2, ledger=led, high_water=hw)
        check(led.recoveries(k) == 1 and rot(rec, b"n1") == 6, "N1: the SAME path finishes on the first reserved leaf")
        # the other way round: the unanswered write is a normal one and its state file is really gone
        e, led, hw, k, fp, s = env("remote-gone", "gone")
        L = s.allocate()
        wrap(hw, drop_cas)
        raises(R.RemoteUnavailable, lambda: s.sign(L, PQ.keccak(b"gone")), "N1: a normal write dropped")
        unwrap(hw)
        os.remove(s.path)
        os.remove(s.path + ".pending")
        recp = os.path.join(e, "rec.json")
        raises(R.WriteInFlight, lambda: PQ.Signer.recover(k, recp, chain_nonce=0, reserve=2, ledger=led, high_water=hw),
               "N1: recover with a normal write still in flight: refused until it is settled")
        check(led.recoveries(k) == 0, "N1: and nothing was counted")
        hw.settle(fp)
        rec = PQ.Signer.recover(k, recp, chain_nonce=0, reserve=2, ledger=led, high_water=hw)
        check(led.recoveries(k) == 1 and rot(rec, b"n1b") == 6, "N1: after an explicit settle() the recovery proceeds, first reserved leaf")

        # ---- 15. F2: a withheld write injected later cannot lock the key out
        e, led, hw, k, fp, s = env("remote-withhold", "withhold")
        L, held = s.allocate(), {}
        port = int(state["srv"].url.rsplit(":", 1)[1])

        def inject(body: bytes) -> int:
            c = http.client.HTTPConnection(R.LOOPBACK, port, timeout=5)
            c.request("POST", "/", body)
            code = c.getresponse().status
            c.close()
            return code

        def hold(q, body, real):                        # no secret needed: withhold one request, replay it later
            if q["op"] == "cas" and "r1" not in held:
                held["r1"] = body
                raise R.RemoteUnavailable("simulated: the attacker withheld the request")
            if q["op"] == "cas" and "done" not in held:
                held["done"] = inject(held["r1"])       # ... just before the client's next write
            return real(body)
        m1, m2 = PQ.keccak(b"one"), PQ.keccak(b"two")
        wrap(hw, hold)
        raises(R.RemoteUnavailable, lambda: s.sign(L, m1), "F2: first write withheld: nothing signed")
        raises(PQ.LeafReuse, lambda: s.sign(L, m2),
               "F2: before any other write the client re-sends the withheld one; the leaf stays bound to its first "
               "digest (LeafReuse), the key is NOT locked out (no StateLost)")
        unwrap(hw)
        check(held.get("done") == 200, "(the attacker's injected copy was accepted by the server)")
        s2 = PQ.Signer(k, s.path, high_water=hw)
        salt, sig, auth = s2.sign(L, m1)
        check(PQ.verify(k.pub_seed, k.root, L, m1, salt, sig, auth) and s2.allocate() == 1,
              "F2: the state reopens, signs the first digest and goes on")

        # ---- 16. F1: after a restart nothing is answered from a log that was not fsynced
        e, led, hw, k, fp, s = env("remote-coldsync", "cold")
        L, m = s.allocate(), PQ.keccak(b"cold")
        real_fsync, main_thread, fault, calls = R._full_fsync, threading.current_thread(), [True], []

        def srv_fsync(fd):
            if threading.current_thread() is not main_thread:
                calls.append(fd)
                if fault[0]:
                    raise OSError(5, "simulated EIO on the server")
            return real_fsync(fd)
        R._full_fsync = srv_fsync
        try:
            n0 = loglen(srvdir, fp)
            raises(R.RemoteUnavailable, lambda: s.sign(L, m), "F1: server fsync fails: no receipt")
            check(loglen(srvdir, fp) == n0 + 1, "(the unacknowledged line is in the file)")
            restart()                                   # the in-memory 'not durable' flag is gone now
            hw = client(hw.path)
            raises(R.RemoteUnavailable, lambda: hw.get(fp),
                   "F1: restarted server, fsync still failing: it answers nothing for that key")
            raises(R.RemoteUnavailable, lambda: PQ.Signer(k, s.path, high_water=hw), "F1: so no roll-forward, no signature")
            fault[0] = False
            restart()
            hw = client(hw.path)
            del calls[:]
            logp = os.path.join(srvdir, fp + ".log")
            ino, body = os.stat(logp).st_ino, open(logp, "rb").read()
            rec1 = hw.get(fp)
            check(len(calls) >= 2 and rec1["gen"] == s.gen + 1,
                  "F1: a cold server fsyncs the log file and its directory before its first receipt")
            ino2 = os.stat(logp).st_ino
            check(ino2 != ino and open(logp, "rb").read() == body and not os.path.exists(logp + ".tmp"),
                  "F1: ... and what it fsyncs is a fresh copy it wrote itself (new file, same bytes), not the old file")
            hw.get(fp)
            check(os.stat(logp).st_ino == ino2, "F1: the copy is made once per start, not per request")
            salt, sig, auth = PQ.Signer(k, s.path, high_water=hw).sign(L, m)
            check(PQ.verify(k.pub_seed, k.root, L, m, salt, sig, auth), "F1: once the line is durable the write rolls forward")
        finally:
            R._full_fsync = real_fsync
        # _full_fsync itself: only "not supported" may fall back to a plain fsync
        import errno
        import types
        real_fcntl, real_sys, tmpfd = R.fcntl, R.sys, os.open(hw.path, os.O_RDONLY)

        def fake(err):
            def f(fd, op):
                raise OSError(err, "simulated")
            return types.SimpleNamespace(F_FULLFSYNC=51, fcntl=f)
        try:
            R.sys = types.SimpleNamespace(platform="darwin")
            R.fcntl = fake(errno.EIO)
            raises(OSError, lambda: R._full_fsync(tmpfd), "F1: an I/O error from the full flush is an error, not a fallback")
            R.fcntl = fake(errno.ENOTSUP)
            R._full_fsync(tmpfd)
            check(True, "F1: 'full flush not supported' still falls back to fsync")
        finally:
            R.fcntl, R.sys = real_fcntl, real_sys
            os.close(tmpfd)

        # ---- 17. F5: hostile receipt bytes always end as ReceiptRejected (never a ValueError Signer would swallow)
        def canned(resp: bytes):
            return lambda q, body, real: resp
        shape = {"seq": 0, "gen": 0, "mac": "", "next": 0, "prev": "", "head": "0" * 64, "chain": [], "tag": "0" * 64}
        for name, resp in (("a lone surrogate as status", json.dumps(dict(shape, status="\ud800")).encode()),
                           ("a non-ASCII state MAC", json.dumps(dict(shape, status="ok", mac="é" * 64)).encode()),
                           ("a non-hex prev", json.dumps(dict(shape, status="ok", prev="\ud800")).encode()),
                           ("an unknown status", json.dumps(dict(shape, status="fine")).encode()),
                           ("200000 nested brackets", b"[" * 200000)):
            wrap(hw, canned(resp))
            raises(R.ReceiptRejected, lambda: hw.get(fp), f"F5: receipt with {name}: ReceiptRejected")
        unwrap(hw)
        check(not issubclass(R.ReceiptRejected, ValueError), "(and that is not a ValueError)")

        # ---- 18. F6: server and transport robustness
        def raw(data: bytes, prt: int, wait: float = 3.0) -> bytes:
            c = socket.create_connection((R.LOOPBACK, prt), timeout=wait)
            c.sendall(data)
            try:
                out = c.recv(65536)
            except socket.timeout:
                out = b"<no answer>"
            c.close()
            return out
        port = int(state["srv"].url.rsplit(":", 1)[1])
        deep = b"[" * 60000
        check(raw(b"POST / HTTP/1.1\r\nContent-Length: %d\r\n\r\n" % len(deep) + deep, port).startswith(b"HTTP/1.0 400"),
              "F6: deeply nested JSON gets a 400, not a crashed handler")
        check(hw.get(fp) == rec1 or hw.get(fp)["gen"] > rec1["gen"], "(the server still serves afterwards)")
        R.HighWaterServer.create(os.path.join(d, "srv-quick"), secret).stop()
        quick = R.HighWaterServer(os.path.join(d, "srv-quick"), secret, request_timeout=0.3).start()
        crashes = []
        quick.httpd.handle_error = lambda request, addr: crashes.append(sys.exc_info()[0].__name__)
        try:
            qport = int(quick.url.rsplit(":", 1)[1])
            for _ in range(20):                         # a peer that sends half a request and hangs up
                c = socket.create_connection((R.LOOPBACK, qport))
                c.sendall(b"POST / HTTP/1.1\r\nContent-Length: 100\r\n\r\n{")
                c.close()
            time.sleep(0.8)
            check(not crashes, "F6: peers that hang up mid-request do not crash a handler thread")
            check(raw(b"POST / HTTP/1.1\r\nContent-Length: 100\r\n\r\n{", qport) != b"<no answer>",
                  "F6: a request whose body never arrives is dropped after the read timeout (no stuck thread)")
        finally:
            quick.stop()
        fp2 = "ab" * 32
        os.chmod(srvdir, 0o500)
        try:
            raises(R.RemoteUnavailable, lambda: client(os.path.join(e, "pin-ro.json"), new=True).cas(fp2, None, 1, 0, "aa" * 32),
                   "F6: log directory not writable: the first write for a key is refused")
        finally:
            os.chmod(srvdir, 0o700)
        check(client(os.path.join(e, "pin-ro2.json"), new=True).get(fp2) is None,
              "F6: once the directory is fixed the key is served again (it is not stuck as 'not durable')")
        drip = socket.socket()
        drip.bind((R.LOOPBACK, 0))
        drip.listen(1)

        def dripper() -> None:
            c, _ = drip.accept()
            try:
                for _ in range(30):                     # one byte every 0.1 s: each read succeeds, the answer never ends
                    c.sendall(b"H")
                    time.sleep(0.1)
            except OSError:
                pass
            c.close()
        t = threading.Thread(target=dripper, daemon=True)
        t.start()
        slow = R.RemoteHighWater(hw.path, f"http://{R.LOOPBACK}:{drip.getsockname()[1]}", secret, timeout=0.4)
        t0 = time.time()
        raises(R.RemoteUnavailable, lambda: slow.get("cd" * 32), "F6: a server that trickles bytes forever: refused")
        check(time.time() - t0 < 1.5, "F6: ... within the overall deadline, not after every byte's own timeout")
        t.join()
        drip.close()
    finally:
        try:
            state["srv"].stop()
        except Exception:  # noqa: BLE001
            pass
        pool.terminate()
        mgr.shutdown()
        shutil.rmtree(d, ignore_errors=True)
    print(f"{ok} checks passed")


if __name__ == "__main__":
    main()
