#!/usr/bin/env python3
"""Regression checks for the 2026-12-06 internal review (self-review, not a third-party audit): signer F-1 (the
WOTS+C target is part of the key, the state and the ledger) and F-5 (no re-grind of an unrecorded salt under a
non-default target). Contract L-1 is covered by scripts/submit4337_selftest.py. TEST keys only.
Usage: python3 scripts/audit_fixes_selftest.py"""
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
    raise SystemExit(f"FAIL (no {exc.__name__}): {what}")


warnings.simplefilter("ignore")
PQ.UNPROTECTED_TEST_MODE = True
d = tempfile.mkdtemp()
try:
    sk, pk = PQ.keccak(b"audit F-1 sk"), PQ.keccak(b"audit F-1 pub")
    k640 = PQ.WotsKey(sk, pk, 3, salt_prf=True, target=640)
    k640._build()
    k560 = PQ.WotsKey(sk, pk, 3, salt_prf=True)                    # the same seeds, default target
    k560._build()
    ok(PQ.TARGET == 560 and k640.target == 640 and k560.target == 560, "target is a key field, module default unchanged")
    raises(ValueError, lambda: PQ.WotsKey(sk, pk, 3, target=0), "target 0 refused")
    raises(ValueError, lambda: PQ.WotsKey(sk, pk, 3, target=960), "target 960 refused")
    m = PQ.keccak(b"msg")
    salt, sig, auth = k640.sign(1, m)
    ok(PQ.digit_sum(PQ.salted(m, salt)) == 640, "a 640 key grinds to digit sum 640")
    ok(PQ.verify(pk, k640.root, 1, m, salt, sig, auth, target=640), "verifies with target 640")
    ok(not PQ.verify(pk, k640.root, 1, m, salt, sig, auth), "does not verify with the 560 default")
    raises(ValueError, lambda: k560.sign_salted(1, m, salt), "a 560 key refuses a 640 salt")

    sp = os.path.join(d, "s640.json")
    s = PQ.Signer.new(k640, sp, reserve=2)
    leaf = s.allocate()
    salt2, _, _ = s.sign(leaf, m)
    ok(PQ.digit_sum(PQ.salted(m, salt2)) == 640, "Signer with a 640 key signs at 640 (no module patching)")
    import json
    ok(json.load(open(sp))["target"] == 640, "the state records the target")
    raises(ValueError, lambda: PQ.Signer(k560, sp), "the 640 state opened by a 560 key object: refused (F-1)")
    st = json.load(open(sp))
    st["target"] = 560
    open(os.path.join(d, "edited.json"), "w").write(json.dumps(st))
    raises((ValueError, PQ.StateLost), lambda: PQ.Signer(k640, os.path.join(d, "edited.json")),
           "target edited in the state file: refused (MAC or target check)")

    led = PQ.KeyLedger.create(os.path.join(d, "keys.jsonl"))
    led.register(k640, "primary")
    ok(led.exact(k640) is not None and led.exact(k560) is None, "the ledger entry is bound to the target")
    raises(PQ.KeyReuse, lambda: led.register(k560, "backup"),
           "the same seeds under another target cannot be registered again (one tree, one account)")
    # F-3: a mark file written by two writers whose locks did not exclude each other is refused
    hp = os.path.join(d, "hw.jsonl")
    hw = PQ.FileHighWater.create(hp)
    hw.cas("ab" * 32, None, 1, 1, "m1")
    with open(hp, "a") as f:                                       # a second writer that never saw gen 1
        f.write(json.dumps({"fp": "ab" * 32, "gen": 1, "next": 1, "mac": "m1-other"}) + "\n")
    raises(PQ.StateLost, lambda: hw.get("ab" * 32), "forked high-water file (same gen twice): refused (F-3)")
finally:
    shutil.rmtree(d, ignore_errors=True)
print(f"audit fixes selftest: {n} checks passed")
