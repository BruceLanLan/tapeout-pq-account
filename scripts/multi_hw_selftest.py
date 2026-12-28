#!/usr/bin/env python3
"""Checks of the multi-witness high-water prototype (pq/multi_hw.py). TEST keys only; 4 witness servers run in
threads on ephemeral 127.0.0.1 ports, each with its own secret. n = 4, w = 3, r = 3, f = 1.
The centre-piece is section 3: the gap remote_hw_selftest.py shows on purpose for ONE server (rolled-back server +
old state + client without a pin -> one leaf, two messages) must be closed here.
Usage: python3 scripts/multi_hw_selftest.py   (exit 0 = all checks passed)"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import warnings

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pq import multi_hw as M  # noqa: E402
from pq import pqsig as PQ  # noqa: E402
from pq import remote_hw as R  # noqa: E402

ok = 0
N, W, RQ, F = 4, 3, 3, 1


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


def main() -> None:
    warnings.simplefilter("ignore")
    d = tempfile.mkdtemp()
    secrets = [R.new_secret() for _ in range(N)]
    dirs = [os.path.join(d, f"w{i}") for i in range(N)]
    srv = [R.HighWaterServer.create(dirs[i], secrets[i]).start() for i in range(N)]
    ports = [s.url.rsplit(":", 1)[1] for s in srv]

    def start(i, from_copy=None):
        srv[i].stop()
        if from_copy is not None:
            shutil.rmtree(dirs[i])
            shutil.copytree(from_copy, dirs[i])
        srv[i] = R.HighWaterServer(dirs[i], secrets[i], port=int(ports[i])).start()

    def stop(i):
        srv[i].stop()

    def device(sub: str, new: bool = True):
        """One client device: its own multi file and one pin file per witness."""
        e = os.path.join(d, sub)
        os.makedirs(e, exist_ok=True)
        mk = R.RemoteHighWater.create if new else R.RemoteHighWater
        ws = [mk(os.path.join(e, f"pin{i}.json"), f"http://127.0.0.1:{ports[i]}", secrets[i], 1.0) for i in range(N)]
        return (M.MultiHighWater.create if new else M.MultiHighWater)(os.path.join(e, "multi.json"), ws, W, RQ, F)

    try:
        # ---- 0. parameters
        raises(ValueError, lambda: M.MultiHighWater(os.path.join(d, "x"), [], 1, 1, 0), "no witnesses: refused")
        dev = device("p")
        for w_, r_, f_ in [(2, 3, 0), (3, 2, 1), (3, 3, 2), (2, 2, 1)]:
            raises(ValueError, lambda: M.MultiHighWater(dev.path, dev.witnesses, w_, r_, f_),
                   f"n=4 w={w_} r={r_} f={f_}: quorum rule violated, refused")
        raises(ValueError, lambda: M.MultiHighWater(dev.path, [dev.witnesses[0]] * 4, W, RQ, F),
               "the same witness four times: refused")

        # ---- 1. normal flow through an unchanged Signer
        e = os.path.join(d, "a")
        os.makedirs(e)
        hw = device("a")
        led = PQ.KeyLedger.create(os.path.join(e, "keys.jsonl"))
        k = PQ.WotsKey.test("multi-a", 3)
        fp = PQ.KeyLedger.fingerprint(k)
        s = PQ.Signer.new(k, os.path.join(e, "s.json"), reserve=2, ledger=led, high_water=hw)
        leaf, m = s.allocate(), PQ.keccak(b"a")
        sg = s.sign(leaf, m)
        check(PQ.verify(k.pub_seed, k.root, leaf, m, *sg), "normal flow: Signer signs through 4 witnesses")
        heads = [x.get(fp) for x in hw.witnesses]
        check(all(h == heads[0] for h in heads) and heads[0]["gen"] == 3, "all four witnesses hold the same head")

        # ---- 2. availability: one witness down still signs, two down refuses, the write completes later
        stop(3)
        l2, m2 = s.allocate(), PQ.keccak(b"one down")
        check(PQ.verify(k.pub_seed, k.root, l2, m2, *s.sign(l2, m2)), "one of four witnesses down: still signs (w=3)")
        stop(2)
        raises(M.QuorumError, lambda: s.allocate(), "two of four down: no leaf handed out (read quorum 3 missing)")
        start(2)
        start(3)
        l3, m3 = s.allocate(), PQ.keccak(b"back")
        check(PQ.verify(k.pub_seed, k.root, l3, m3, *s.sign(l3, m3)),
              "witnesses back: the lagging witness is caught up and signing continues")
        hs = [x.get(fp) for x in hw.witnesses]
        check(len({(h["gen"], h["mac"]) for h in hs}) == 1, "after catch-up all witnesses agree again")

        # ---- 3. the single-server gap: rolled-back witness + old state + device without pins
        snap = [os.path.join(e, f"snap{i}") for i in range(N)]
        for i in range(N):
            shutil.copytree(dirs[i], snap[i])
        snap_state = os.path.join(e, "s-snap.json")
        shutil.copy(s.path, snap_state)
        lf, mA = s.allocate(), PQ.keccak(b"after the snapshot: A")
        sigA = s.sign(lf, mA)
        start(0, from_copy=snap[0])                     # f = 1: one witness rolled back to the snapshot
        twin_path = os.path.join(e, "twin.json")
        shutil.copy(snap_state, twin_path)
        fresh = device("twin")                          # a new device: no pins, no history
        raises(PQ.StateLost, lambda: PQ.Signer(k, twin_path, high_water=fresh).allocate(),
               "rolled-back witness + old state + device without pins: refused (single server signed twice here)")
        check(PQ.verify(k.pub_seed, k.root, lf, mA, *sigA), "the honest signature A is still the only one for its leaf")
        # f = 1 is the limit: two rolled-back witnesses out of four are beyond the parameters (documented, not tested
        # as safe). Restore witness 0 to the honest log for the rest.
        for i in range(N):
            shutil.rmtree(snap[i])

        # ---- 4. a witness that lies with its own valid MAC key (it can answer anything for its pins)
        start(0)
        liar_dev = device("liar")
        x0 = liar_dev.witnesses[0]
        real = R.RemoteHighWater._post.__get__(x0)

        def lie(body):
            import json as _j
            q = _j.loads(body)
            if q["op"] == "get":                        # pretend the log is empty (a rolled-back / wiped witness)
                r = {"status": "ok", "seq": 0, "gen": 0, "mac": "", "next": 0, "prev": "", "head": R.genesis(q["fp"]),
                     "chain": []}
                r["tag"] = R.receipt_tag(R.mac_key(secrets[0], q["fp"]), q["fp"], q["nonce"], q["op"], r["status"],
                                         0, 0, "", 0, "", r["head"])
                return _j.dumps(r).encode()
            return real(body)
        x0._post = lie
        cur = liar_dev.get(fp)
        check(cur is not None and cur["gen"] == hs[0]["gen"] + 2,
              "one witness claims an empty log: the quorum still returns the real head")
        twin2 = os.path.join(e, "twin2.json")
        shutil.copy(snap_state, twin2)
        raises(PQ.StateLost, lambda: PQ.Signer(k, twin2, high_water=liar_dev).allocate(),
               "lying witness + old state + new device: refused")

        # ---- 5. two copies race; one write reaches only one witness
        e5 = os.path.join(d, "race")
        os.makedirs(e5)
        hA = device("raceA")
        led5 = PQ.KeyLedger.create(os.path.join(e5, "keys.jsonl"))
        k5 = PQ.WotsKey.test("multi-race", 3)
        fp5 = PQ.KeyLedger.fingerprint(k5)
        sA = PQ.Signer.new(k5, os.path.join(e5, "a.json"), reserve=2, ledger=led5, high_water=hA)
        shutil.copy(sA.path, os.path.join(e5, "b.json"))
        hB = device("raceB")
        sB = PQ.Signer(k5, os.path.join(e5, "b.json"), high_water=hB)
        for i in (1, 2, 3):
            stop(i)
        raises(M.QuorumError, lambda: sA.allocate(), "copy A with three witnesses down: refused")
        for i in (1, 2, 3):
            start(i)
        stop(0)                                         # copy B never sees witness 0
        lb, mb = sB.allocate(), PQ.keccak(b"B")
        sigB = sB.sign(lb, mb)
        check(PQ.verify(k5.pub_seed, k5.root, lb, mb, *sigB), "copy B (witnesses 1-3) signs")
        start(0)
        try:
            la = sA.allocate()
            sA.sign(la, PQ.keccak(b"A"))
            check(la != lb, "copy A could only continue on a different leaf")
        except (PQ.StateLost, M.QuorumError, R.RemoteHighWaterError) as ex:
            check(True, f"copy A refused after the race ({type(ex).__name__})")
        check(open(os.path.join(e5, "b.json")).read() != "", "copy B's state is intact")
    finally:
        for s_ in srv:
            try:
                s_.stop()
            except Exception:  # noqa: BLE001
                pass
        shutil.rmtree(d, ignore_errors=True)
    print(f"multi-witness selftest: {ok} checks passed")


if __name__ == "__main__":
    main()
