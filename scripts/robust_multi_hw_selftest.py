#!/usr/bin/env python3
"""Checks of the robust multi-witness read rule (pq/multi_hw.py RobustMultiHighWater). TEST keys only; 5 witness
servers run in threads on ephemeral 127.0.0.1 ports, each with its own secret. n = 5, w = 4, r = 4, f = 1.
The point of the rule: ONE lying witness must not stop the key (MultiHighWater fails closed on any disagreement:
availability traps A1, A2, A5 in REMOTE-HIGHWATER-zh.md), while every safety check of multi_hw_selftest.py holds.
A liar is modelled as a witness that answers anything it likes with a valid MAC key: its replies are fabricated
directly (receipt checks pass by construction), for a NEW device that has no pins for it.
Usage: python3 scripts/robust_multi_hw_selftest.py   (exit 0 = all checks passed)"""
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
N, W, RQ, F = 5, 4, 4, 1
FAKE = "ab" * 32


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


def sign_ok(s, k, tag: bytes) -> bool:
    leaf, m = s.allocate(), PQ.keccak(tag)
    return PQ.verify(k.pub_seed, k.root, leaf, m, *s.sign(leaf, m))


def main() -> None:
    warnings.simplefilter("ignore")
    d = tempfile.mkdtemp()
    secrets = [R.new_secret() for _ in range(N)]
    dirs = [os.path.join(d, f"w{i}") for i in range(N)]
    srv = [R.HighWaterServer.create(dirs[i], secrets[i]).start() for i in range(N)]
    ports = [s.url.rsplit(":", 1)[1] for s in srv]
    url = [f"http://127.0.0.1:{p}" for p in ports]
    n_dev = [0]

    def start(i, from_copy=None):
        srv[i].stop()
        if from_copy is not None:
            shutil.rmtree(dirs[i])
            shutil.copytree(from_copy, dirs[i])
        srv[i] = R.HighWaterServer(dirs[i], secrets[i], port=int(ports[i])).start()

    def stop(i):
        srv[i].stop()

    def device(sub: str | None = None, new: bool = True):
        """One client device: its own multi file and one pin file per witness (new=False: reopen it)."""
        n_dev[0] += 1
        e = os.path.join(d, sub or f"dev{n_dev[0]}")
        os.makedirs(e, exist_ok=True)
        mk = R.RemoteHighWater.create if new else R.RemoteHighWater
        ws = [mk(os.path.join(e, f"pin{i}.json"), url[i], secrets[i], 1.0) for i in range(N)]
        return (M.RobustMultiHighWater.create if new else M.RobustMultiHighWater)(os.path.join(e, "multi.json"), ws,
                                                                                 W, RQ, F)

    def true_log(i, fp):
        """Witness i's real log, read with a fresh pin (from entry 0)."""
        p = os.path.join(d, f"probe{n_dev[0]}-{i}.json")
        n_dev[0] += 1
        x = R.RemoteHighWater.create(p, url[i], secrets[i], 1.0)
        x.monotone_next = False                         # a witness log may lower `next` (C-F1), as in MultiHighWater
        return [tuple(e) for e in x._call(fp, "get")["chain"]]

    def liar(x, fake: list, accept_writes: bool = False):
        """Witness x answers `fake` as its whole log to every read; writes are refused (conflict) unless
        accept_writes, in which case they are appended to the fake log."""
        real = x._call

        def call(fp, op, expect=None, gen=0, nxt=0, mac="", settles=False, full=False):
            status = "ok"
            if op == "cas":
                if not accept_writes:
                    status = "conflict"
                else:
                    fake.append((gen, mac, nxt))
            h = fake[-1] if fake else (0, "", 0)
            return {"status": status, "seq": len(fake), "gen": h[0], "mac": h[1], "next": h[2],
                    "chain": [list(e) for e in fake]}
        x._call = call
        return real

    def fail_cas(x):
        """Witness x is reachable for reads but every write is lost on the way."""
        real = x._call

        def call(fp, op, *a, **kw):
            if op == "cas":
                raise R.RemoteUnavailable("write lost (test)")
            return real(fp, op, *a, **kw)
        x._call = call
        return real

    try:
        # ---- 0. parameters
        dev = device("p")
        for w_, r_, f_ in [(4, 3, 1), (3, 4, 1), (4, 4, 2), (2, 4, 0), (5, 2, 1), (5, 4, 1), (4, 5, 1)]:
            raises(ValueError, lambda: M.RobustMultiHighWater(dev.path, dev.witnesses, w_, r_, f_),
                   f"n=5 w={w_} r={r_} f={f_}: robust rule (2w > n+f, r+w > n+2f, w,r <= n-f) violated, refused")
        check(M.RobustMultiHighWater(dev.path, dev.witnesses, 4, 4, 1).w == 4, "n=5 w=4 r=4 f=1: accepted")
        raises(ValueError, lambda: M.RobustMultiHighWater(dev.path, dev.witnesses[:4], 3, 3, 1),
               "n=4 w=3 r=3 f=1 (enough for the fail-closed rule): refused by the robust rule")

        # ---- 1. normal flow, availability
        e = os.path.join(d, "a")
        os.makedirs(e)
        hw = device("a")
        led = PQ.KeyLedger.create(os.path.join(e, "keys.jsonl"))
        k = PQ.WotsKey.test("robust-a", 4)
        fp = PQ.KeyLedger.fingerprint(k)
        s = PQ.Signer.new(k, os.path.join(e, "s.json"), reserve=2, ledger=led, high_water=hw)
        check(sign_ok(s, k, b"a"), "normal flow: Signer signs through 5 witnesses")
        hs = [x.get(fp) for x in hw.witnesses]
        check(len({(h["gen"], h["mac"], h["next"]) for h in hs}) == 1, "all five witnesses hold the same head")
        stop(4)
        check(sign_ok(s, k, b"one down"), "one of five down: still signs (w=4)")
        stop(3)
        raises(M.QuorumError, lambda: s.allocate(), "two of five down: no leaf handed out")
        start(3)
        start(4)
        check(sign_ok(s, k, b"back"), "witnesses back: lagging ones caught up, signing continues")

        # ---- 2. the single-server gap: rolled-back witness + old state + device without pins
        snap = [os.path.join(e, f"snap{i}") for i in range(N)]
        for i in range(N):
            shutil.copytree(dirs[i], snap[i])
        snap_state = os.path.join(e, "s-snap.json")
        shutil.copy(s.path, snap_state)
        check(sign_ok(s, k, b"after the snapshot"), "honest signature after the snapshot")
        start(0, from_copy=snap[0])                     # f = 1: one witness rolled back
        twin = os.path.join(e, "twin.json")
        shutil.copy(snap_state, twin)
        raises(PQ.StateLost, lambda: PQ.Signer(k, twin, high_water=device()).allocate(),
               "rolled-back witness + old state + new device: refused")
        for i in range(N):
            shutil.rmtree(snap[i])
        # witness 0 now serves an old log; the main device pinned it newer: it counts as not answering
        check(sign_ok(s, k, b"rolled-back witness ignored"),
              "the rolled-back witness is set aside for the pinned device; the other four still sign")

        # ---- 3. one lying witness (valid MAC key) cannot stop the key: each lie on a NEW device
        T = true_log(1, fp)
        g, mac, nx = T[-1]
        lies = [
            ("claims an empty log", []),
            ("claims another record at the head gen (A1)", T[:-1] + [(g, FAKE, nx)]),
            ("serves the head with `next` lowered (A2)", T[:-1] + [(g, mac, nx - 1)]),
            ("invents a higher head", T + [(g + 5, FAKE, nx + 100)]),
            ("rewrites old history", [(gg, FAKE, nn) for gg, _, nn in T]),
            ("answers honestly but refuses every write (A5)", list(T)),
        ]
        for what, fake in lies:
            dv = device()
            liar(dv.witnesses[0], list(fake))
            check(sign_ok(PQ.Signer(k, s.path, high_water=dv), k, what.encode()),
                  f"witness 0 {what}: the key keeps signing on a new device")
            T = true_log(1, fp)
        # the same liar together with an old state copy must still be refused
        twin2 = os.path.join(e, "twin2.json")
        shutil.copy(snap_state, twin2)
        dv = device()
        liar(dv.witnesses[0], [tuple(x) for x in T[:2]])          # it pretends the old state is the head
        raises(PQ.StateLost, lambda: PQ.Signer(k, twin2, high_water=dv).allocate(),
               "liar backing an old state + new device: refused")
        dv = device()
        liar(dv.witnesses[0], [(gg, FAKE, nn) for gg, _, nn in T])
        stop(4)
        raises(M.QuorumError, lambda: PQ.Signer(k, s.path, high_water=dv).allocate(),
               "liar + one witness down (beyond f): no leaf handed out")
        start(4)

        # ---- 4. a write that reached one honest witness only is dropped, not adopted
        e4 = os.path.join(d, "partial")
        os.makedirs(e4)
        h4 = device("partialA")
        k4 = PQ.WotsKey.test("robust-partial", 4)
        fp4 = PQ.KeyLedger.fingerprint(k4)
        s4 = PQ.Signer.new(k4, os.path.join(e4, "s.json"), reserve=2, ledger=PQ.KeyLedger.create(
            os.path.join(e4, "keys.jsonl")), high_water=h4)
        check(sign_ok(s4, k4, b"p0"), "partial: first signature")
        before = true_log(1, fp4)[-1]
        reals = {i: fail_cas(h4.witnesses[i]) for i in (0, 2, 3, 4)}
        raises(M.QuorumError, lambda: s4.allocate(), "write reaches witness 1 only: refused, nothing handed out")
        check(true_log(1, fp4)[-1] != before and true_log(2, fp4)[-1] == before,
              "the partial record sits on witness 1 alone")
        for i, r_ in reals.items():
            h4.witnesses[i]._call = r_
        dv = device()                                     # the writing device is gone; a new one opens the state
        s4b = PQ.Signer(k4, s4.path, high_water=dv)
        check(sign_ok(s4b, k4, b"p1"), "the state re-sends its pending record through a new device and signs on")
        L = [true_log(i, fp4) for i in range(N)]
        check(all(x == L[0] for x in L), "re-sending the SAME pending record completes it: no fork, all agree")

        # ---- 4b. the same at the multi layer with a DIFFERENT record: the minority one is dropped
        fpz = "cd" * 32
        mA, mX, mY = "a1" * 32, "b2" * 32, "c3" * 32
        dz = device()
        dz.cas(fpz, None, 1, 1, mA)
        reals = {i: fail_cas(dz.witnesses[i]) for i in (0, 2, 3, 4)}
        raises(M.QuorumError, lambda: dz.cas(fpz, (1, mA), 2, 2, mX), "record X reaches witness 1 only: refused")
        for i, r_ in reals.items():
            dz.witnesses[i]._call = r_
        dz2 = device()
        check(dz2.get(fpz)["mac"] == mA, "support 1 <= f: X is not the head (the head stays A)")
        dz2.cas(fpz, (1, mA), 2, 2, mY)
        check(dz2.get(fpz)["mac"] == mY and true_log(1, fpz)[-1][1] == mX
              and all(true_log(i, fpz)[-1][1] == mY for i in (0, 2, 3, 4)),
              "another record Y takes gen 2 on four witnesses; witness 1 keeps X and is set aside")
        raises(PQ.StateLost, lambda: dz.cas(fpz, (1, mA), 2, 2, mX),
               "the first device re-sending X later: refused (the head is Y)")

        # ---- 5. a partial write held by one honest witness AND echoed by the liar is completed, not forked
        e5 = os.path.join(d, "echo")
        os.makedirs(e5)
        h5 = device("echoA")
        k5 = PQ.WotsKey.test("robust-echo", 4)
        fp5 = PQ.KeyLedger.fingerprint(k5)
        s5 = PQ.Signer.new(k5, os.path.join(e5, "s.json"), reserve=2, ledger=PQ.KeyLedger.create(
            os.path.join(e5, "keys.jsonl")), high_water=h5)
        check(sign_ok(s5, k5, b"e0"), "echo: first signature")
        reals = {i: fail_cas(h5.witnesses[i]) for i in (2, 3, 4)}
        raises(M.QuorumError, lambda: s5.allocate(), "write reaches witnesses 0 and 1 only: refused")
        X = true_log(1, fp5)[-1]
        check(true_log(0, fp5)[-1] == X, "witnesses 0 and 1 hold the partial record X")
        dv = device()
        s5b = PQ.Signer(k5, s5.path, high_water=dv)      # its pending file is X: the read completes X, rolls forward
        check(dv.get(fp5)[("gen")] == X[0] and all(true_log(i, fp5)[-1] == X for i in range(N)),
              "support 2 = f+1: X is completed on all witnesses (it may be a write that succeeded)")
        check(sign_ok(s5b, k5, b"e1"), "the state rolls forward onto X and keeps signing")

        # ---- 6. two copies of one state race at the sign step; one write reaches a single witness
        e6 = os.path.join(d, "race")
        os.makedirs(e6)
        hA = device("raceA")
        k6 = PQ.WotsKey.test("robust-race", 4)
        fp6 = PQ.KeyLedger.fingerprint(k6)
        sA = PQ.Signer.new(k6, os.path.join(e6, "a.json"), reserve=2, ledger=PQ.KeyLedger.create(
            os.path.join(e6, "keys.jsonl")), high_water=hA)
        lf = sA.allocate()                                # both copies will hold this allocated leaf
        shutil.copy(sA.path, os.path.join(e6, "b.json"))
        hB = device("raceB")
        sB = PQ.Signer(k6, os.path.join(e6, "b.json"), high_water=hB)
        reals = {i: fail_cas(hA.witnesses[i]) for i in (0, 2, 3, 4)}
        raises(M.QuorumError, lambda: sA.sign(lf, PQ.keccak(b"A")),
               "copy A's signature record reaches witness 1 only: refused, no signature released")
        for i, r_ in reals.items():
            hA.witnesses[i]._call = r_
        mb = PQ.keccak(b"B")
        check(PQ.verify(k6.pub_seed, k6.root, lf, mb, *sB.sign(lf, mb)),
              "copy B signs that leaf (witnesses 0, 2, 3, 4; witness 1 holds A's record)")
        lg = [true_log(i, fp6)[-1] for i in range(N)]
        check(lg[1] != lg[0] and lg[1][0] == lg[0][0] and len({lg[i] for i in (0, 2, 3, 4)}) == 1,
              "a real fork at one gen: A's record on witness 1, B's on the other four")
        try:
            sA.sign(lf, PQ.keccak(b"A"))
            raise SystemExit("FAIL: copy A released a second signature on the same leaf")
        except (PQ.StateLost, M.QuorumError) as ex:
            check(True, f"copy A refused after the race ({type(ex).__name__}): one leaf, one message")
        check(sign_ok(sB, k6, b"B2"), "copy B keeps signing")
        check(true_log(1, fp6)[-1] == true_log(2, fp6)[-1],
              "once the head moved past A's record, witness 1 is completed from its own head and rejoins (review F4)")
        stop(0)
        check(sign_ok(sB, k6, b"B3"), "so one more witness down is tolerated again")
        start(0)

        # ---- 6b. the loser's record had a higher `next`: the healed witness must count as a holder (re-review N1).
        #          Since audit round 2 C-F1 the server stores `next` exactly, so it holds the very same record
        e6b = os.path.join(d, "race-next")
        os.makedirs(e6b)
        hA = device("rnA")
        kb = PQ.WotsKey.test("robust-race-next", 4)
        fpb = PQ.KeyLedger.fingerprint(kb)
        sA = PQ.Signer.new(kb, os.path.join(e6b, "a.json"), reserve=2, ledger=PQ.KeyLedger.create(
            os.path.join(e6b, "keys.jsonl")), high_water=hA)
        l1, l2 = sA.allocate(), sA.allocate()
        shutil.copy(sA.path, os.path.join(e6b, "b.json"))
        hBn = device("rnB")
        sB = PQ.Signer(kb, os.path.join(e6b, "b.json"), high_water=hBn)
        reals = {i: fail_cas(hA.witnesses[i]) for i in (0, 2, 3, 4)}
        raises(M.QuorumError, lambda: sA.allocate(), "copy A allocates a third leaf: reaches witness 1 only")
        for i, r_ in reals.items():
            hA.witnesses[i]._call = r_
        for lf_, t_ in ((l1, b"n1"), (l2, b"n2")):
            m_ = PQ.keccak(t_)
            check(PQ.verify(kb.pub_seed, kb.root, lf_, m_, *sB.sign(lf_, m_)), f"copy B signs leaf {lf_}")
        hBn.get(fpb)                                      # the next read completes witness 1 from its own head
        h1, h2 = true_log(1, fpb)[-1], true_log(2, fpb)[-1]
        lg1 = true_log(1, fpb)
        check(h1 == h2 and lg1[-2][2] > lg1[-1][2],
              "witness 1 was completed from A's record (higher next) and stores the head's own, lower next (C-F1)")
        stop(0)
        check(sign_ok(sB, kb, b"n3"), "it still counts as a holder: one more witness down is tolerated")
        start(0)

        # ---- 7. a client killed half-way through its writes leaves no orphan (review 2026-12-07 F1)
        e7 = os.path.join(d, "crash")
        os.makedirs(e7)
        h7 = device("crash")
        k7 = PQ.WotsKey.test("robust-crash", 4)
        fp7 = PQ.KeyLedger.fingerprint(k7)
        led7 = PQ.KeyLedger.create(os.path.join(e7, "keys.jsonl"))
        s7 = PQ.Signer.new(k7, os.path.join(e7, "s.json"), reserve=2, ledger=led7, high_water=h7)
        check(sign_ok(s7, k7, b"c0"), "crash: first signature")

        class Killed(BaseException):
            pass

        def killer(x):                                    # dies before this witness's own in-flight note exists
            def cas(*a, **kw):
                raise Killed()
            x.cas = cas
        for i in (1, 2, 3, 4):
            killer(h7.witnesses[i])
        try:
            s7.allocate()
            raise SystemExit("FAIL: the killed write returned")
        except Killed:
            pass
        X = true_log(0, fp7)[-1]
        check(true_log(1, fp7)[-1] != X, "the process died after its write reached witness 0 only")
        h7b = device("crash", new=False)                  # the same device, restarted
        stop(4)
        s7b = PQ.Signer(k7, s7.path, high_water=h7b)
        check(all(true_log(i, fp7)[-1] == X for i in range(4)),
              "on restart the noted write is completed first (head was still its expect), with one witness down")
        check(sign_ok(s7b, k7, b"c1"), "the state rolls forward onto it and keeps signing")
        start(4)

        # ---- 8. nothing supported and fewer than w empty logs: QuorumError, not "no record" (review F3)
        fpq = "ef" * 32
        dq = device()
        reals = {i: fail_cas(dq.witnesses[i]) for i in (0, 3, 4)}
        raises(M.QuorumError, lambda: dq.cas(fpq, None, 1, 1, "d4" * 32), "first record reaches witnesses 1, 2 only")
        dq2 = device()
        liar(dq2.witnesses[0], [])
        stop(2)
        raises(M.QuorumError, lambda: dq2.get(fpq),
               "liar claims empty + one holder down: 3 empty logs < w, QuorumError instead of None")
        start(2)

        # ---- 9. a witness that never answers writes does not block a recovery onto a new path (review F2)
        e9 = os.path.join(d, "rec")
        os.makedirs(e9)
        h9 = device("rec")
        k9 = PQ.WotsKey.test("robust-rec", 4)
        led9 = PQ.KeyLedger.create(os.path.join(e9, "keys.jsonl"))
        s9 = PQ.Signer.new(k9, os.path.join(e9, "s.json"), reserve=2, ledger=led9, high_water=h9)
        fail_cas(h9.witnesses[0])                         # witness 0 swallows every write: per-witness notes pile up
        check(sign_ok(s9, k9, b"r0"), "writes lost on one witness: still signs")
        os.unlink(s9.path)                                # the state file is gone
        r9 = PQ.Signer.recover(k9, os.path.join(e9, "r.json"), chain_nonce=0, reserve=2, ledger=led9, high_water=h9)
        check(r9.mode == "recovery", "recovery onto a new path works despite that witness's unanswered writes")

        # ---- 10. re-review N2: the state (with its pending file) moved to a NEW device, no note there; a liar holds
        # the interrupted write, hides it, and shows it at the read just before the next write. The Signer now
        # finishes a pending file whose recorded parent is the head before anything else, so the liar has nothing
        # to show that the honest witnesses do not already hold.
        def n2_scenario(tag: str):
            e10 = os.path.join(d, "n2" + tag)
            os.makedirs(e10)
            h10 = device("n2" + tag)
            k10 = PQ.WotsKey.test("robust-n2" + tag, 4)
            fp10 = PQ.KeyLedger.fingerprint(k10)
            led10 = PQ.KeyLedger.create(os.path.join(e10, "keys.jsonl"))
            s10 = PQ.Signer.new(k10, os.path.join(e10, "s.json"), reserve=2, ledger=led10, high_water=h10)
            check(sign_ok(s10, k10, b"n0"), f"N2{tag}: first signature")
            lf = s10.allocate()
            pre = true_log(1, fp10)
            real1 = h10.witnesses[1]._call
            st = {"X": None, "show": False, "armed": False, "pending": os.path.join(e10, "s.json.pending")}

            class Killed(BaseException):
                pass

            def stall(fp, op, expect=None, gen=0, nxt=0, mac="", settles=False, full=False):
                if op == "cas" and st["X"] is None:     # the liar takes the write (after honest witness 0 got
                    st["X"] = (gen, mac, nxt)           # it), the client dies waiting
                    raise Killed()
                # every later write is refused (conflict), the re-sent X included: "never saw it"
                if st["X"] is not None and st["armed"]:  # show the orphan once the pending file is no longer it
                    try:
                        import json as _j
                        with open(st["pending"]) as f_:
                            st["show"] = _j.load(f_)["mac"] != st["X"][1]
                    except FileNotFoundError:
                        st["show"] = True
                log = list(pre) + ([st["X"]] if st["show"] else [])
                h = log[-1]
                return {"status": "conflict" if op == "cas" else "ok", "seq": len(log), "gen": h[0], "mac": h[1],
                        "next": h[2], "chain": [list(x) for x in log]}
            h10.witnesses[1]._call = stall              # liar = witness 1; honest witness 0 is contacted first
            try:
                s10.sign(lf, PQ.keccak(b"A"))
                raise SystemExit("FAIL: the killed write returned")
            except Killed:
                pass
            check(true_log(0, fp10)[-1] == st["X"] and all(true_log(i, fp10) == pre for i in range(2, N)),
                  f"N2{tag}: the write reached honest witness 0 and the liar only, then the client died")
            h10b = device()                              # a new device: no pins, no note
            h10b.witnesses[1]._call = stall
            st["armed"] = True
            return k10, fp10, s10, h10b, lf, st

        k10, fp10, s10, h10b, lf, st = n2_scenario("")
        s10b = PQ.Signer(k10, s10.path, high_water=h10b)
        check(all(true_log(i, fp10)[-1] == st["X"] for i in (0, 2, 3, 4)) and s10b.gen == st["X"][0],
              "N2: opening on the new device finishes the interrupted write on the four honest witnesses first")
        raises(PQ.LeafReuse, lambda: s10b.sign(lf, PQ.keccak(b"B")),
               "N2: a different message on that leaf is LeafReuse (the leaf stays bound to A, never released)")
        check(sign_ok(s10b, k10, b"C"), "N2: the key keeps signing on the next leaf (no StateLost, no recovery)")

        # reverse check: the old roll-forward (rename only when the mark already holds the pending) loses the key
        def old_roll_forward(self):
            hw_, pend = getattr(self, "high_water", None), self.path + ".pending"
            if hw_ is None or not os.path.exists(pend):
                return
            import json as _j
            with open(pend) as f_:
                st_ = _j.load(f_)
            cur = hw_.get(PQ.KeyLedger.fingerprint(self.key))
            if cur is None or (st_.get("gen"), st_.get("mac")) != (cur["gen"], cur["mac"]) or st_.get("mac") != self._mac(st_):
                return
            os.replace(pend, self.path)
        new_rf = PQ.Signer._roll_forward
        PQ.Signer._roll_forward = old_roll_forward
        try:
            k11, fp11, s11, h11b, lf11, _st = n2_scenario("-rev")
            s11b = PQ.Signer(k11, s11.path, high_water=h11b)
            raises(PQ.StateLost, lambda: s11b.sign(lf11, PQ.keccak(b"B")),
                   "reverse: without finishing the pending file, the liar's late orphan forces StateLost (N2 as found)")
        finally:
            PQ.Signer._roll_forward = new_rf

        # ---- 10b. finishing needs the quorum: an error propagates and the pending is kept for the next open
        k12, fp12, s12, h12b, lf12, st12 = n2_scenario("-q")
        stop(3)
        stop(4)
        raises(M.QuorumError, lambda: PQ.Signer(k12, s12.path, high_water=h12b),
               "N2: two honest witnesses down while finishing: QuorumError, nothing swallowed")
        check(os.path.exists(s12.path + ".pending"), "and the pending file is kept (no later write may overwrite it)")
        start(3)
        start(4)
        s12b = PQ.Signer(k12, s12.path, high_water=h12b)
        check(s12b.gen == st12["X"][0] and not os.path.exists(s12.path + ".pending"),
              "witnesses back: the next open finishes it")

        # ---- 10b2. N2 fix review F2: the liar does not answer at all on the new device (a plain read there sets
        # aside honest witness 0, which holds the orphan, and has only 3 holders): the re-sent write itself finishes
        k14, fp14, s14, h14b, lf14, st14 = n2_scenario("-silent")

        def silent(*a, **kw):
            raise R.RemoteUnavailable("liar silent (test)")
        h14b.witnesses[1]._call = silent
        s14b = PQ.Signer(k14, s14.path, high_water=h14b)
        check(s14b.gen == st14["X"][0] and all(true_log(i, fp14)[-1] == st14["X"] for i in (0, 2, 3, 4)),
              "N2 review F2: liar silent on the new device: opening still finishes the write (cas first, no read)")
        check(sign_ok(s14b, k14, b"after"), "and the key keeps signing with the liar silent")

        # ---- 10b3. N2 fix review F5, F6: a cas notes nothing unless it actually sends
        head = h14b.get(fp14)
        raises(ValueError, lambda: h14b.cas(fp14, (head["gen"], head["mac"]), head["gen"], head["next"], "e7" * 32),
               "F6: cas with a gen that does not increase: ValueError")
        check(h14b._read_doc().get("inflight", {}).get(fp14) is None, "F6: and no write was noted")
        raises(PQ.StateLost, lambda: h14b.cas(fp14, (1, "aa" * 32), head["gen"] + 1, head["next"], "e8" * 32),
               "F5: cas whose expect is not the head: StateLost")
        check(h14b._read_doc().get("inflight", {}).get(fp14) is None, "F5: and no write was noted")
        check(sign_ok(s14b, k14, b"after2"), "F5/F6: the device keeps working")

        # ---- 10c. a pending file of another lineage (its parent is not the head) is left alone
        e13 = os.path.join(d, "lineage")
        os.makedirs(e13)
        fh = PQ.FileHighWater.create(os.path.join(e13, "hw.jsonl"))
        k13 = PQ.WotsKey.test("robust-lineage", 4)
        led13 = PQ.KeyLedger.create(os.path.join(e13, "keys.jsonl"))
        a13 = PQ.Signer.new(k13, os.path.join(e13, "a.json"), reserve=2, ledger=led13, high_water=fh)
        check(sign_ok(a13, k13, b"l0"), "lineage: first signature")
        shutil.copy(a13.path, os.path.join(e13, "b.json"))
        b13 = PQ.Signer(k13, os.path.join(e13, "b.json"), high_water=fh)
        real_fcas = PQ.FileHighWater.cas

        def lost_cas(self, *a):
            raise OSError("mark write lost (test)")
        PQ.FileHighWater.cas = lost_cas
        try:
            b13.allocate()                                # copy B's write never reaches the mark: pending kept
            raise SystemExit("FAIL: the lost write returned")
        except OSError:
            pass
        finally:
            PQ.FileHighWater.cas = real_fcas
        la = a13.allocate()
        ma = PQ.keccak(b"winner")
        sa = a13.sign(la, ma)                             # copy A moves the head on; B's pending is now off-lineage
        raises(PQ.StateLost, lambda: PQ.Signer(k13, b13.path, high_water=fh),
               "lineage: copy B's state (and its pending) is behind the head: refused")
        shutil.copy(os.path.join(e13, "b.json.pending"), a13.path + ".pending")   # B's pending put beside A's state
        a13b = PQ.Signer(k13, a13.path, high_water=fh)
        check(os.path.exists(a13.path + ".pending") and a13b.used[la]["digest"] == ma.hex(),
              "lineage: B's pending (parent is not the head) is left alone; A's binding of its leaf stands")
        check(PQ.verify(k13.pub_seed, k13.root, la, ma, *sa) and sign_ok(a13b, k13, b"l1")
              and not os.path.exists(a13.path + ".pending"), "and A's next write simply replaces it")

        # ---- 11. audit round 2 C-F1: a liar that stores every record with an inflated `next` (it holds its own MAC
        #          key: real server, real receipts) + ONE device killed after its write reached the liar and one honest
        #          witness. Before the fix the liar's next won the tie, was copied onto the honest witnesses for good,
        #          and the key died (StateLost then "no reserved leaf", or QuorumError with the liar gone).
        class LiarStore(R.LogStore):
            NEXT = None                                   # a function old next -> stored next, or None (honest)

            def handle(self, req):
                if req.get("op") == "cas" and LiarStore.NEXT is not None:
                    ex = None if req["expect"] is None else tuple(req["expect"])
                    req = dict(req, next=LiarStore.NEXT(req["next"]))
                    req["tag"] = R.request_tag(R.mac_key(self._secret, req["fp"]), req["fp"], req["nonce"], "cas",
                                               req["since"], ex, req["gen"], req["next"], req["mac"])
                return super().handle(req)
        srv[0].store.__class__ = LiarStore

        class Killed(BaseException):
            pass

        def killed_after_two(hw_):
            """The device dies at its write to witness 2: the record is on witnesses 0 (liar) and 1 only."""
            real = hw_.witnesses[2].cas

            def cas(*a, **kw):
                raise Killed()
            hw_.witnesses[2].cas = cas
            return real

        def honest_heads(fp_):
            return [true_log(i, fp_)[-1] for i in range(1, N)]

        def c_f1_key(tag: str):
            LiarStore.NEXT = None                         # the liar is honest until the key has its first signature
            e_ = os.path.join(d, "cf1" + tag)
            os.makedirs(e_)
            hw_ = device("cf1" + tag)
            k_ = PQ.WotsKey.test("robust-cf1" + tag, 4)
            led_ = PQ.KeyLedger.create(os.path.join(e_, "keys.jsonl"))
            s_ = PQ.Signer.new(k_, os.path.join(e_, "s.json"), reserve=2, ledger=led_, high_water=hw_)
            check(sign_ok(s_, k_, b"0"), f"C-F1{tag}: first signature (all honest)")
            return e_, hw_, k_, PQ.KeyLedger.fingerprint(k_), led_, s_

        try:
            for tag, lie in (("", lambda nx: 1 << 4), ("-low", lambda nx: 0)):
                e11, h11, k11, fp11, led11, s11 = c_f1_key(tag)
                LiarStore.NEXT = lie
                killed_after_two(h11)
                try:
                    s11.allocate()
                    raise SystemExit("FAIL: the killed write returned")
                except Killed:
                    pass
                X = true_log(1, fp11)[-1]
                check(true_log(0, fp11)[-1][:2] == X[:2] and true_log(0, fp11)[-1][2] != X[2]
                      and true_log(2, fp11)[-1] != X,
                      f"C-F1{tag}: killed after witness 0 (liar, stored next {true_log(0, fp11)[-1][2]}) and witness 1 "
                      f"(true next {X[2]})")
                s11b = PQ.Signer(k11, s11.path, high_water=device("cf1" + tag, new=False))
                check(s11b.gen == X[0] and all(h == X for h in honest_heads(fp11)),
                      f"C-F1{tag}: restart finishes the write with its TRUE next on all four honest witnesses "
                      f"(outcome 1 was StateLost)")
                check(sign_ok(s11b, k11, b"1"), f"C-F1{tag}: and the key keeps signing with the liar still lying")
                hv = device()                             # a new device (no pins, no note) reads the true next
                check(hv.get(fp11)["next"] == true_log(1, fp11)[-1][2] and
                      true_log(0, fp11)[-1][2] != true_log(1, fp11)[-1][2],
                      f"C-F1{tag}: a new device reads the honest next, not the liar's")
                srv[0].stop()
                check(sign_ok(PQ.Signer(k11, s11b.path, high_water=device()), k11, b"2"),
                      f"C-F1{tag}: liar gone, four honest witnesses: still signs (outcome 2 was QuorumError for good)")
                start(0)
                srv[0].store.__class__ = LiarStore

            # outcome 1b: the state is lost after the kill; recovery must find its reserved leaf (was "no reserved
            # leaf is left" because the inflated next 2^h had reached the honest witnesses)
            e12, h12, k12, fp12, led12, s12 = c_f1_key("-rec")
            LiarStore.NEXT = lambda nx: 1 << 4
            killed_after_two(h12)
            try:
                s12.allocate()
                raise SystemExit("FAIL: the killed write returned")
            except Killed:
                pass
            X = true_log(1, fp12)[-1]
            for f_ in (s12.path, s12.path + ".pending"):
                if os.path.exists(f_):
                    os.unlink(f_)                         # the state is gone for good
            h12b = device("cf1-rec", new=False)
            raises(R.WriteInFlight, lambda: PQ.Signer.recover(k12, os.path.join(e12, "r.json"), 0, 2, ledger=led12,
                                                              high_water=h12b),
                   "C-F1-rec: recover onto a new path with the write still noted: WriteInFlight (nothing counted)")
            h12b.settle(fp12)
            check(all(h == X for h in honest_heads(fp12)), "C-F1-rec: settle() finishes it with the true next")
            r12 = PQ.Signer.recover(k12, os.path.join(e12, "r.json"), 0, 2, ledger=led12, high_water=h12b)
            check(r12.mode == "recovery" and r12.limit == 14 and led12.recoveries(k12) == 1,
                  "C-F1-rec: recovery takes the first reserved leaf (14 of 16), not 'no reserved leaf is left'")

            # ---- 12. C-F1, write time: the liar inflates (or lowers) `next` on every write and acknowledges it. Its
            #          receipt no longer counts as acceptance (receipt next must equal the written next), the honest
            #          witnesses store the exact next, and a new device reads it
            for tag, lie in (("", lambda nx: nx + 7), ("-low", lambda nx: max(nx - 1, 0))):
                e13, h13, k13, fp13, led13, s13 = c_f1_key("-wt" + tag)
                LiarStore.NEXT = lie
                for j in range(3):
                    check(sign_ok(s13, k13, b"wt%d" % j), f"C-F1 write-time{tag}: signs with the liar acknowledging "
                                                          f"another next ({j + 1}/3)")
                H = honest_heads(fp13)
                HL = {r_[:2]: r_[2] for r_ in true_log(1, fp13)}
                lied = [r_ for r_ in true_log(0, fp13) if r_[:2] in HL and r_[2] != HL[r_[:2]]]
                check(len(set(H)) == 1 and all(true_log(i, fp13) == true_log(1, fp13) for i in (2, 3, 4))
                      and len(lied) >= 3,
                      f"C-F1 write-time{tag}: honest witnesses hold identical logs with the written next; the liar "
                      f"holds {len(lied)} of those records with another next, none of which reached an honest one")
                try:
                    L0 = true_log(0, fp13)[-1]
                    h13.witnesses[0].cas(fp13, L0[:2], L0[0] + 1, L0[2], "f1" * 32)
                    raise SystemExit("FAIL: a receipt with another next was taken as accepted")
                except R.ReceiptRejected:
                    check(True, f"C-F1 write-time{tag}: a receipt whose next differs from the written one is rejected")
                hv = device()
                check(hv.get(fp13)["next"] == H[0][2] == PQ.Signer(k13, s13.path, high_water=hv).next,
                      f"C-F1 write-time{tag}: a new device reads the true next (= the state's)")
        finally:
            LiarStore.NEXT = None
            srv[0].store.__class__ = R.LogStore

        # ---- 13. old server logs (written under max(next, previous next)) load unchanged; a log whose next goes down
        #          (allowed since C-F1) loads too
        oldd = os.path.join(d, "oldlog")
        st_ = R.LogStore.create(oldd, secrets[0])
        fpo = "0f" * 32
        rows, prev = [], R.genesis(fpo)
        for seq, (g_, n_) in enumerate([(1, 1), (2, 3), (3, 3), (4, 9)], 1):
            h_ = R.entry_hash(fpo, seq, g_, "aa" * 32, n_, prev)
            rows.append({"seq": seq, "gen": g_, "mac": "aa" * 32, "next": n_, "prev": prev, "h": h_})
            prev = h_
        with open(os.path.join(oldd, fpo + ".log"), "w") as f_:
            f_.write("".join(__import__("json").dumps(r_, sort_keys=True) + "\n" for r_ in rows))
        check([e_["next"] for e_ in st_._load(fpo)] == [1, 3, 3, 9], "C-F1: a log written by the old rule loads")
        st_._logs.clear()
        h_ = R.entry_hash(fpo, 5, 5, "bb" * 32, 4, prev)
        with open(os.path.join(oldd, fpo + ".log"), "a") as f_:
            f_.write(__import__("json").dumps({"seq": 5, "gen": 5, "mac": "bb" * 32, "next": 4, "prev": prev, "h": h_},
                                              sort_keys=True) + "\n")
        check(st_._load(fpo)[-1]["next"] == 4, "C-F1: a log whose next goes down (exact storage) loads")
        st_.close()

        # ---- 14. audit round 2 C-F2: one server is one witness, however its address is spelled; no shared secrets
        p0 = ports[0]
        dvp = os.path.join(d, "alias")
        os.makedirs(dvp)
        for name, urls, secs in [
            ("127.0.0.1:P and 127.0.0.1:P/", [url[0], f"http://127.0.0.1:{p0}/"] + url[2:], secrets),
            ("127.0.0.1:P and localhost:P", [url[0], f"http://localhost:{p0}"] + url[2:], secrets),
            ("127.0.0.1:P and LOCALHOST:P", [url[0], f"http://LOCALHOST:{p0}"] + url[2:], secrets),
            ("127.0.0.1:P and 127.1:P", [url[0], f"http://127.1:{p0}"] + url[2:], secrets),
            ("five spellings of one server, one secret", [f"http://127.0.0.1:{p0}", f"http://127.0.0.1:{p0}/",
                                                          f"http://localhost:{p0}", f"http://LOCALHOST:{p0}",
                                                          f"http://127.1:{p0}"], [secrets[0]] * N),
            ("five servers, two sharing a secret", url, [secrets[0], secrets[0]] + secrets[2:]),
        ]:
            sub = os.path.join(dvp, str(len(os.listdir(dvp))))
            os.makedirs(sub)
            ws_ = [R.RemoteHighWater.create(os.path.join(sub, f"pin{i}.json"), urls[i], secs[i], 1.0) for i in range(N)]
            raises(ValueError, lambda: M.RobustMultiHighWater.create(os.path.join(sub, "multi.json"), ws_, W, RQ, F),
                   f"C-F2: {name}: refused")
            check(not os.path.exists(os.path.join(sub, "multi.json")), f"C-F2: {name}: no multi file left behind")
    finally:
        for s_ in srv:
            try:
                s_.stop()
            except Exception:  # noqa: BLE001
                pass
        shutil.rmtree(d, ignore_errors=True)
    print(f"robust multi-witness selftest: {ok} checks passed")


if __name__ == "__main__":
    main()
