#!/usr/bin/env python3
"""Regression checks for finishing an interrupted write (Signer._roll_forward, N2 fix 2026-12-07) and for the
findings of its adversarial review (Fable 5.2, same day). File high-water mark; TEST keys only.
  F1  a gen-1 pending (null parent) is never pushed into a mark that has no record for the key (leaf 0 twice)
  F4  an allocate() whose write failed gets its leaf back on retry instead of losing it
  -   a pending whose parent is the head is finished; one whose parent is not is left alone
  -   recover() onto a path whose pending was a normal state; a resumed recovery checks the on-chain nonce
The multi-witness side (N2 itself, F2, F5, F6) is in scripts/robust_multi_hw_selftest.py.
Usage: python3 scripts/pending_finish_selftest.py   (exit 0 = all checks passed)"""
import json
import os
import shutil
import sys
import tempfile
import warnings

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pq import pqsig as PQ  # noqa: E402

n = 0


def ok(c, what):
    global n
    if not c:
        raise SystemExit(f"FAIL: {what}")
    n += 1
    print(f"ok  {what}")


def raises(exc, fn, what):
    try:
        fn()
    except exc:
        ok(True, what)
        return
    except Exception as e:  # noqa: BLE001
        raise SystemExit(f"FAIL ({type(e).__name__} instead of {exc.__name__}: {e}): {what}")
    raise SystemExit(f"FAIL (no {exc.__name__}): {what}")


REAL_CAS = PQ.FileHighWater.cas


def lost_cas(self, *a):
    raise OSError("mark write lost (test)")


def failing(fn):
    """Run fn with every mark write failing; the OSError is expected."""
    PQ.FileHighWater.cas = lost_cas
    try:
        fn()
        raise SystemExit("FAIL: a write with a failing mark returned")
    except OSError:
        pass
    finally:
        PQ.FileHighWater.cas = REAL_CAS


warnings.simplefilter("ignore")
d = tempfile.mkdtemp()
try:
    # ---- F1: gen-1 pending + a mark with no record for the key
    e = os.path.join(d, "f1")
    os.makedirs(e)
    hw = PQ.FileHighWater.create(os.path.join(e, "hw.jsonl"))
    led = PQ.KeyLedger.create(os.path.join(e, "keys.jsonl"))
    k = PQ.WotsKey.test("finish-f1", 4)
    failing(lambda: PQ.Signer.new(k, os.path.join(e, "p1.json"), reserve=2, ledger=led, high_water=hw))
    ok(os.path.exists(os.path.join(e, "p1.json.pending")), "F1: new(p1) with the mark write lost leaves p1.pending")
    s2 = PQ.Signer.new(k, os.path.join(e, "p2.json"), reserve=2, ledger=led, high_water=hw)
    l0 = s2.allocate("pop")
    s2.sign(l0, PQ.keccak(b"first"))
    ok(l0 == 0, "F1: new(p2) succeeds and signs leaf 0")
    hw2 = PQ.FileHighWater.create(os.path.join(e, "hw-recreated.jsonl"))   # a lost and recreated mark
    raises(PQ.StateLost, lambda: PQ.Signer(k, os.path.join(e, "p1.json"), high_water=hw2),
           "F1: p1's gen-1 pending is NOT finished into a recreated (empty) mark: StateLost, leaf 0 not offered again")
    raises(PQ.StateLost, lambda: PQ.Signer(k, os.path.join(e, "p1.json"), high_water=hw),
           "F1: nor into the real mark (its head is p2's record)")
    shutil.copy(s2.path, os.path.join(e, "x.json.pending"))
    raises(PQ.StateLost, lambda: PQ.Signer(k, os.path.join(e, "x.json"), high_water=hw2),
           "F1: a copy of a brand-new state renamed to x.json.pending, recreated mark: refused")
    e1b = os.path.join(d, "f1b")
    os.makedirs(e1b)
    hwb = PQ.FileHighWater.create(os.path.join(e1b, "hw.jsonl"))
    ledb = PQ.KeyLedger.create(os.path.join(e1b, "keys.jsonl"))
    kb = PQ.WotsKey.test("finish-f1b", 4)
    failing(lambda: PQ.Signer.new(kb, os.path.join(e1b, "s.json"), reserve=2, ledger=ledb, high_water=hwb))
    sb = PQ.Signer.new(kb, os.path.join(e1b, "s.json"), reserve=2, ledger=ledb, high_water=hwb)
    ok(sb.gen == 1 and not os.path.exists(sb.path + ".pending"), "F1: new() again on the same path still works")

    # ---- a pending whose parent is the head is finished (file mark: the cas never reached it)
    e = os.path.join(d, "fin")
    os.makedirs(e)
    hw = PQ.FileHighWater.create(os.path.join(e, "hw.jsonl"))
    led = PQ.KeyLedger.create(os.path.join(e, "keys.jsonl"))
    k = PQ.WotsKey.test("finish-a", 4)
    fp = PQ.KeyLedger.fingerprint(k)
    s = PQ.Signer.new(k, os.path.join(e, "s.json"), reserve=2, ledger=led, high_water=hw)
    s.sign(s.allocate(), PQ.keccak(b"a0"))
    lf = s.allocate()
    m = PQ.keccak(b"A")
    failing(lambda: s.sign(lf, m))
    with open(s.path + ".pending") as f:
        pend = json.load(f)
    ok(pend["parent"] == [s.gen, s.cur_mac] and hw.get(fp)["gen"] == s.gen,
       "a sign() whose mark write failed leaves a pending that names its parent, the head")
    s_b = PQ.Signer(k, s.path, high_water=hw)
    ok(s_b.gen == pend["gen"] and s_b.used[lf]["digest"] == m.hex() and hw.get(fp)["mac"] == pend["mac"],
       "reopening finishes it: the same compare-and-swap is sent again, then the rename")
    raises(PQ.LeafReuse, lambda: s_b.sign(lf, PQ.keccak(b"B")),
           "the leaf stays bound to A: a different message is LeafReuse (A was never released)")
    lf2, m2 = s_b.allocate(), PQ.keccak(b"C")
    ok(PQ.verify(k.pub_seed, k.root, lf2, m2, *s_b.sign(lf2, m2)), "and the key keeps signing")

    # ---- a damaged pending is left alone: pushed into the mark, it would lock the key out (no file has its MAC)
    head = hw.get(fp)
    failing(lambda: s_b.allocate())
    with open(s.path + ".pending") as f:
        pend = json.load(f)
    pend["next"] += 1
    with open(s.path + ".pending", "w") as f:
        json.dump(pend, f)
    nx = s_b.next
    try:
        s_d = PQ.Signer(k, s.path, high_water=hw)
    except PQ.StateLost:
        s_d = None
    ok(s_d and hw.get(fp) == head and s_d.next == nx, "a pending whose MAC is wrong is not finished; the state still opens")
    ok(s_d.allocate() == nx, "and hands out the next leaf")
    s_b = s_d

    # ---- F4: allocate() retried after a failed write gets the same leaf
    nx = s_b.next
    failing(lambda: s_b.allocate())
    again = s_b.allocate()
    ok(again == nx and s_b.next == nx + 1, "F4: allocate() after a failed write returns the same leaf, none lost")
    ok(s_b.allocate() == nx + 1, "F4: the leaf is handed back once only")
    old = again
    s_b.sign(old, PQ.keccak(b"old op"))
    failing(lambda: s_b.replace(old))
    lr, mn = s_b.replace(old)
    ok(lr == nx + 2 and mn == old, "F4: replace() after a failed write returns the same new leaf and maxNonce")

    # ---- recovery: a failed allocate("rotate") retried keeps the one reserved leaf
    e = os.path.join(d, "rec")
    os.makedirs(e)
    hw = PQ.FileHighWater.create(os.path.join(e, "hw.jsonl"))
    led = PQ.KeyLedger.create(os.path.join(e, "keys.jsonl"))
    k = PQ.WotsKey.test("finish-rec", 4)
    s = PQ.Signer.new(k, os.path.join(e, "s.json"), reserve=2, ledger=led, high_water=hw)
    s.sign(s.allocate(), PQ.keccak(b"r0"))
    os.remove(s.path)
    r = PQ.Signer.recover(k, os.path.join(e, "r.json"), chain_nonce=1, reserve=2, ledger=led, high_water=hw)
    failing(lambda: r.allocate("rotate"))
    ok(r.allocate("rotate") == 14, "F4: recovery's allocate('rotate') retried after a failed write: leaf 14 again, "
                                   "not ReserveOnly")

    # ---- F4 re-review 1: the hand-back does not depend on which call finished the write
    e = os.path.join(d, "rr1")
    os.makedirs(e)
    hw = PQ.FileHighWater.create(os.path.join(e, "hw.jsonl"))
    led = PQ.KeyLedger.create(os.path.join(e, "keys.jsonl"))
    k = PQ.WotsKey.test("finish-rr1", 4)
    s = PQ.Signer.new(k, os.path.join(e, "s.json"), reserve=2, ledger=led, high_water=hw)
    s.sign(s.allocate(), PQ.keccak(b"q0"))
    os.remove(s.path)
    r = PQ.Signer.recover(k, os.path.join(e, "r.json"), chain_nonce=1, reserve=2, ledger=led, high_water=hw)
    failing(lambda: r.allocate("rotate"))
    PQ.Signer(k, r.path, high_water=hw)                 # a restart: this open finishes the write
    ok(PQ.Signer(k, r.path, high_water=hw).allocate("rotate") == 14,
       "re-review 1: failed allocate('rotate'), restart (the open finishes it), retry: leaf 14, not ReserveOnly")
    raises(PQ.ReserveOnly, lambda: PQ.Signer(k, r.path, high_water=hw).allocate("rotate"),
           "re-review 1: handed back once only")
    e = os.path.join(d, "rr1b")
    os.makedirs(e)
    hw = PQ.FileHighWater.create(os.path.join(e, "hw.jsonl"))
    led = PQ.KeyLedger.create(os.path.join(e, "keys.jsonl"))
    k = PQ.WotsKey.test("finish-rr1b", 4)
    s = PQ.Signer.new(k, os.path.join(e, "s.json"), reserve=2, ledger=led, high_water=hw)
    la = s.allocate()
    failing(lambda: s.allocate())
    s.sign(la, PQ.keccak(b"other leaf"))                # another call finishes the failed allocation
    ok(s.allocate() == la + 1, "re-review 1: a sign() in between finished it; the retry still gets that leaf")

    # ---- re-review 2: a main file that is not the pending's parent gives no hand-back (no double hand-out)
    e = os.path.join(d, "rr2")
    os.makedirs(e)
    hw = PQ.FileHighWater.create(os.path.join(e, "hw.jsonl"))
    led = PQ.KeyLedger.create(os.path.join(e, "keys.jsonl"))
    k = PQ.WotsKey.test("finish-rr2", 4)
    s = PQ.Signer.new(k, os.path.join(e, "s.json"), reserve=2, ledger=led, high_water=hw)
    shutil.copy(s.path, os.path.join(e, "backup.json"))
    l1 = s.allocate()
    failing(lambda: s.allocate())
    shutil.copy(os.path.join(e, "backup.json"), s.path)   # an older backup restored under the pending
    s3 = PQ.Signer(k, s.path, high_water=hw)
    nxt = s3.allocate()
    ok(nxt != l1, f"re-review 2: restored older main file: leaf {l1} (already returned) is not handed out again")

    # ---- a mark two writers appended to without excluding each other (audit_fixes_selftest.py has it too, but is slow)
    with open(hw.path) as f:
        lines = f.read().splitlines()
    with open(os.path.join(e, "forked.jsonl"), "w") as f:
        f.write("\n".join(lines + lines[-1:]) + "\n")
    raises(PQ.StateLost, lambda: PQ.FileHighWater(os.path.join(e, "forked.jsonl")).get(PQ.KeyLedger.fingerprint(k)),
           "a forked mark (one gen twice) is not read")

    # ---- the leaf of an earlier recovery is remembered by the ledger alone: the mark has lost its line, and counting
    # recoveries does not lead past it, because the lost state had used the first reserved leaf
    e = os.path.join(d, "floor")
    os.makedirs(e)
    hw = PQ.FileHighWater.create(os.path.join(e, "hw.jsonl"))
    led = PQ.KeyLedger.create(os.path.join(e, "keys.jsonl"))
    k = PQ.WotsKey.test("finish-floor", 4)
    s = PQ.Signer.new(k, os.path.join(e, "s.json"), reserve=4, ledger=led, high_water=hw)
    while s.next < s.first_reserved:
        s.allocate()
    ok(s.allocate("rotate") == 12, "floor: the lost state used the first reserved leaf")
    os.remove(s.path)
    shutil.copy(hw.path, hw.path + ".old")
    r = PQ.Signer.recover(k, os.path.join(e, "r1.json"), chain_nonce=0, reserve=4, ledger=led, high_water=hw)
    ok(r.allocate("rotate") == 13, "floor: the first recovery gets the second one")
    shutil.copy(hw.path + ".old", hw.path)
    r = PQ.Signer.recover(k, os.path.join(e, "r2.json"), chain_nonce=0, reserve=4, ledger=led, high_water=hw)
    ok(r.allocate("rotate") == 14, "floor: the second recovery gets the third, although the mark forgot the first recovery")

    # ---- recover() onto a path whose pending was a NORMAL state; resumed recovery vs on-chain nonce
    e = os.path.join(d, "rp")
    os.makedirs(e)
    hw = PQ.FileHighWater.create(os.path.join(e, "hw.jsonl"))
    led = PQ.KeyLedger.create(os.path.join(e, "keys.jsonl"))
    k = PQ.WotsKey.test("finish-rp", 4)
    s = PQ.Signer.new(k, os.path.join(e, "s.json"), reserve=2, ledger=led, high_water=hw)
    s.sign(s.allocate(), PQ.keccak(b"p0"))
    failing(lambda: s.allocate())
    os.remove(s.path)                                   # the state file is lost, its pending survives
    raises(FileExistsError, lambda: PQ.Signer.recover(k, s.path, chain_nonce=1, reserve=2, ledger=led,
                                                      high_water=hw),
           "recover() onto that path finishes the normal state and says to open it, not to recover")
    ok(led.recoveries(k) == 0 and PQ.Signer(k, s.path, high_water=hw).mode == "normal",
       "no recovery was counted and the normal state opens")
    os.remove(s.path)
    failing(lambda: PQ.Signer.recover(k, os.path.join(e, "r1.json"), chain_nonce=2, reserve=2, ledger=led,
                                      high_water=hw))
    raises(PQ.StateLost, lambda: PQ.Signer.recover(k, os.path.join(e, "r1.json"), chain_nonce=15, reserve=2,
                                                   ledger=led, high_water=hw),
           "a resumed recovery whose leaf (14) the on-chain nonce (15) is past: refused")

    # ---- recovery count order: a counted recovery whose takeover write did not land
    e = os.path.join(d, "order")
    os.makedirs(e)
    hw = PQ.FileHighWater.create(os.path.join(e, "hw.jsonl"))
    led = PQ.KeyLedger.create(os.path.join(e, "keys.jsonl"))
    k = PQ.WotsKey.test("finish-order", 4)
    s = PQ.Signer.new(k, os.path.join(e, "s.json"), reserve=2, ledger=led, high_water=hw)
    s.sign(s.allocate(), PQ.keccak(b"o0"))
    os.remove(s.path)
    p1 = os.path.join(e, "r1.json")
    failing(lambda: PQ.Signer.recover(k, p1, chain_nonce=1, reserve=2, ledger=led, high_water=hw))
    ok(led.recoveries(k) == 1 and led.last_recovery(k).get("path") == os.path.realpath(p1),
       "order: the failed recovery was counted, with its path in the ledger")
    raises(PQ.RecoveryInFlight, lambda: PQ.Signer.recover(k, os.path.join(e, "r2.json"), chain_nonce=1, reserve=2,
                                                          ledger=led, high_water=hw),
           "order: recover() on a NEW path is refused while that one can still be finished")
    ok(led.recoveries(k) == 1, "order: nothing more counted")
    r = PQ.Signer.recover(k, p1, chain_nonce=1, reserve=2, ledger=led, high_water=hw)
    ok(r.limit == 14 and led.recoveries(k) == 1, "order: recover() on the same path finishes it on the counted leaf 14")
    lf = r.allocate("rotate")
    ok(lf == 14, "order: and hands out that leaf")
    # a recorded path whose pending the mark has moved past does not block a new recovery
    e = os.path.join(d, "order2")
    os.makedirs(e)
    hw = PQ.FileHighWater.create(os.path.join(e, "hw.jsonl"))
    led = PQ.KeyLedger.create(os.path.join(e, "keys.jsonl"))
    k = PQ.WotsKey.test("finish-order2", 4)
    s = PQ.Signer.new(k, os.path.join(e, "s.json"), reserve=2, ledger=led, high_water=hw)
    s.sign(s.allocate(), PQ.keccak(b"o0"))
    shutil.copy(s.path, os.path.join(e, "keep.json"))
    os.remove(s.path)
    failing(lambda: PQ.Signer.recover(k, os.path.join(e, "r1.json"), chain_nonce=1, reserve=2, ledger=led,
                                      high_water=hw))
    shutil.copy(os.path.join(e, "keep.json"), s.path)    # the normal state turns up again and moves the mark on
    PQ.Signer(k, s.path, high_water=hw).allocate()
    r2 = PQ.Signer.recover(k, os.path.join(e, "r2.json"), chain_nonce=1, reserve=2, ledger=led, high_water=hw)
    ok(r2.mode == "recovery" and led.recoveries(k) == 2,
       "order: once the mark moved past that pending it cannot be finished, so a new path is allowed")

    # ---- recovery count order, review: takeover landed but not renamed; symlinked path; a bad path field
    e = os.path.join(d, "order3")
    os.makedirs(os.path.join(e, "st"))
    hw = PQ.FileHighWater.create(os.path.join(e, "hw.jsonl"))
    led = PQ.KeyLedger.create(os.path.join(e, "keys.jsonl"))
    k = PQ.WotsKey.test("finish-order3", 4)
    s = PQ.Signer.new(k, os.path.join(e, "s.json"), reserve=2, ledger=led, high_water=hw)
    s.sign(s.allocate(), PQ.keccak(b"o0"))
    os.remove(s.path)
    real_replace = os.replace

    def no_rename(a, b):
        if a.endswith(".pending"):
            raise OSError("crash before rename (test)")
        return real_replace(a, b)
    p1 = os.path.join(e, "st", "r1.json")
    os.replace = no_rename
    try:
        PQ.Signer.recover(k, p1, chain_nonce=1, reserve=2, ledger=led, high_water=hw)
        raise SystemExit("FAIL: the interrupted recovery returned")
    except OSError:
        pass
    finally:
        os.replace = real_replace
    raises(PQ.RecoveryInFlight, lambda: PQ.Signer.recover(k, os.path.join(e, "r2.json"), chain_nonce=1, reserve=2,
                                                          ledger=led, high_water=hw),
           "order review 2: the takeover landed but the rename did not: a new path is refused too")
    os.rename(os.path.join(e, "st"), os.path.join(e, "moved"))
    os.symlink(os.path.join(e, "moved"), os.path.join(e, "st"))
    r = PQ.Signer.recover(k, p1, chain_nonce=1, reserve=2, ledger=led, high_water=hw)
    ok(r.limit == 14 and led.recoveries(k) == 1,
       "order review 1: its directory moved and symlinked: the recorded path still finishes it on leaf 14")
    with open(led.path, "a") as f:                       # a corrupt path field must not crash recover()
        f.write(json.dumps({"recoveryOf": PQ.KeyLedger.fingerprint(k), "k": 9, "leaf": 15, "path": 7}) + "\n")
    ok(PQ.KeyLedger.last_recovery(led, k)["path"] == 7, "order review 4: (a ledger line with a non-string path)")
    raises(PQ.StateLost, lambda: PQ.Signer.recover(k, os.path.join(e, "r3.json"), chain_nonce=1, reserve=2, ledger=led,
                                                   high_water=hw),
           "order review 4: is ignored, no TypeError (and leaf 15 is recorded, so no reserved leaf is left)")
    print(f"pending-finish selftest: {n} checks passed")
finally:
    PQ.FileHighWater.cas = REAL_CAS
    shutil.rmtree(d, ignore_errors=True)
