#!/usr/bin/env python3
"""Checks of the chain / account binding (Signer.bind, self-review 2026-12-06 signer F-4). TEST keys only.
Before: a reserved leaf would sign a rotate for any chain id, account or verifier; one for the wrong account cannot
land, and the reserved leaf is spent for nothing. Now a bound key refuses such an operation before anything is
recorded, and a recovery state inherits the binding from the ledger.
Usage: python3 scripts/binding_selftest.py   (exit 0 = all checks passed)"""
import json
import os
import shutil
import sys
import tempfile
import warnings

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pq import account as A5  # noqa: E402
from pq import account_v6 as V  # noqa: E402
from pq import pqsig as PQ  # noqa: E402

n = 0
CID, ACCT, OTHER = 97, "0x" + "ab" * 20, "0x" + "cd" * 20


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


def rotate_op(sg, leaf, cid=CID, acct=ACCT, verifier=V.ZERO):
    nk = V.Key(V.ZERO, PQ.keccak(b"new root"), PQ.keccak(b"new seed"))
    return V.ExecOp(chain_id=cid, account=acct, epoch=1, leaf=leaf, valid_until=2 ** 40, max_nonce=leaf,
                    target=acct, value=0, call_gas=200_000, data=V.rotate_data(nk, b""), verifier=verifier)


def env(d, label):
    e = os.path.join(d, label)
    os.makedirs(e)
    hw = PQ.FileHighWater.create(os.path.join(e, "hw.jsonl"))
    led = PQ.KeyLedger.create(os.path.join(e, "keys.jsonl"))
    k = PQ.WotsKey.test("bind-" + label, 4)
    s = PQ.Signer.new(k, os.path.join(e, "s.json"), reserve=2, ledger=led, high_water=hw)
    return e, hw, led, k, s


warnings.simplefilter("ignore")
d = tempfile.mkdtemp()
try:
    # ---- an unbound key behaves as before (a warning on restricted leaves)
    e, hw, led, k, s = env(d, "unbound")
    lf = s.allocate("rotate")
    op = rotate_op(s, lf, acct=OTHER)
    with warnings.catch_warnings(record=True) as wl:
        warnings.simplefilter("always")
        out = s.sign(lf, op.digest(), op=op)
    ok(PQ.verify(k.pub_seed, k.root, lf, op.digest(), *out) and any(issubclass(w.category, PQ.BindingUnchecked)
                                                                     for w in wl),
       "unbound key: a restricted leaf still signs, with a BindingUnchecked warning")

    # ---- bind: state and ledger
    e, hw, led, k, s = env(d, "bound")
    s.sign(s.allocate(), PQ.keccak(b"before binding"))           # an already-used state can be bound
    s.bind(CID, ACCT.upper().replace("0X", "0x"), ledger=led)
    ok(s.binding == {"chainId": CID, "account": ACCT} and led.binding(k) == {"chainId": CID, "account": ACCT},
       "bind(): recorded in the state (MAC-protected) and in the ledger, address case-folded")
    s.bind(CID, ACCT, ledger=led)
    ok(sum(1 for line in open(led.path) if "bindOf" in line) == 1, "bind() again with the same values: a no-op")
    raises(PQ.BindingMismatch, lambda: s.bind(CID, OTHER, ledger=led), "bind() to another account: refused")
    raises(PQ.BindingMismatch, lambda: s.bind(56, ACCT), "bind() to another chain: refused")
    with open(s.path) as f:
        stf = json.load(f)
    stf["bind"]["account"] = OTHER
    with open(os.path.join(e, "edited.json"), "w") as f:
        json.dump(stf, f)
    raises(PQ.StateLost, lambda: PQ.Signer(k, os.path.join(e, "edited.json"), high_water=hw),
           "a state whose binding was edited fails its MAC: refused")
    s2 = PQ.Signer(k, s.path, high_water=hw)
    ok(s2.binding == {"chainId": CID, "account": ACCT}, "reopened: the binding is read back")

    # ---- wrong chain / account / verifier on a reserved-purpose leaf: refused, leaf stays free
    lf = s2.allocate("rotate")
    for what, bad in (("chain id 56", rotate_op(s2, lf, cid=56)), ("another account", rotate_op(s2, lf, acct=OTHER)),
                      ("an external verifier", rotate_op(s2, lf, verifier="0x" + "11" * 20))):
        raises(PQ.BindingMismatch, lambda: s2.sign(lf, bad.digest(), op=bad), f"rotate for {what}: refused")
    ok(PQ.Signer(k, s.path, high_water=hw).used[lf]["digest"] is None, "the leaf is still unsigned after the refusals")
    good = rotate_op(s2, lf)
    ok(PQ.verify(k.pub_seed, k.root, lf, good.digest(), *s2.sign(lf, good.digest(), op=good)),
       "the right chain and account then sign on that same leaf")
    ok(s2.sign(lf, good.digest(), op=good) == s2.sign(lf, good.digest(), op=good),
       "the recorded rotate re-signs to the same signature (re-broadcast of a rotate that did not land)")

    # ---- a normal leaf with an op: the op must give the digest, and match the binding
    lf2 = s2.allocate()
    op2 = V.ExecOp(chain_id=CID, account=ACCT, epoch=1, leaf=lf2, valid_until=2 ** 40, max_nonce=lf2,
                   target="0x" + "22" * 20, value=1, call_gas=50_000, data=b"")
    raises(PQ.BindingMismatch, lambda: s2.sign(lf2, PQ.keccak(b"something else"), op=op2),
           "normal leaf: an op whose fields do not give the digest is refused")
    op2b = V.ExecOp(chain_id=CID, account=OTHER, epoch=1, leaf=lf2, valid_until=2 ** 40, max_nonce=lf2,
                    target="0x" + "22" * 20, value=1, call_gas=50_000, data=b"")
    raises(PQ.BindingMismatch, lambda: s2.sign(lf2, op2b.digest(), op=op2b),
           "normal leaf: an op for another account is refused")
    ok(PQ.verify(k.pub_seed, k.root, lf2, op2.digest(), *s2.sign(lf2, op2.digest(), op=op2)),
       "normal leaf: the bound account signs")
    lf3 = s2.allocate()
    raises(PQ.BindingMismatch, lambda: s2.sign(lf3, PQ.keccak(b"raw")),
           "2026-12-09: a bound key refuses a bare digest (no op, so nothing could be checked)")
    ok(s2.used[lf3]["digest"] is None, "2026-12-09: and the leaf stays free")

    # ---- a recovery state inherits the binding from the ledger
    os.remove(s.path)
    r = PQ.Signer.recover(k, os.path.join(e, "r.json"), chain_nonce=4, reserve=2, ledger=led, high_water=hw)
    ok(r.binding == {"chainId": CID, "account": ACCT}, "recover(): the recovery state is bound from the ledger")
    rl = r.allocate("rotate")
    raises(PQ.BindingMismatch, lambda: r.sign(rl, rotate_op(r, rl, acct=OTHER).digest(), op=rotate_op(r, rl, acct=OTHER)),
           "recovery: a rotate for another account is refused; the one reserved leaf is not wasted")
    ok(PQ.verify(k.pub_seed, k.root, rl, rotate_op(r, rl).digest(), *r.sign(rl, rotate_op(r, rl).digest(),
                                                                             op=rotate_op(r, rl))),
       "recovery: the right rotate signs on that leaf")

    # ---- a ledger binding line that is malformed is ignored (no TypeError, no binding)
    e, hw, led, k, s = env(d, "badline")
    with open(led.path, "a") as f:
        f.write(json.dumps({"bindOf": PQ.KeyLedger.fingerprint(k), "chainId": "97", "account": 5}) + "\n")
    ok(led.binding(k) is None, "malformed ledger binding line: ignored")
    s.bind(CID, ACCT, ledger=led)
    ok(led.binding(k) == {"chainId": CID, "account": ACCT}, "and a proper bind() still records one")

    # ---- binding review fixes
    e, hw, led, k, s = env(d, "rebind")
    s.bind(CID, OTHER, ledger=led)                        # a typo
    lf = s.allocate("rotate")
    raises(PQ.BindingMismatch, lambda: s.sign(lf, rotate_op(s, lf).digest(), op=rotate_op(s, lf)),
           "review F1: a mistyped binding refuses the real rotate")
    s.bind(CID, ACCT, ledger=led, rebind=True)
    ok(s.binding["account"] == ACCT and led.binding(k)["account"] == ACCT,
       "review F1: bind(rebind=True) corrects it in the state and the ledger (latest ledger line wins)")
    ok(PQ.verify(k.pub_seed, k.root, lf, rotate_op(s, lf).digest(), *s.sign(lf, rotate_op(s, lf).digest(),
                                                                           op=rotate_op(s, lf))),
       "review F1: and the real rotate signs on the same leaf")
    raises(ValueError, lambda: s.bind(2 ** 64, ACCT, ledger=led, rebind=True), "review F4: chain id >= 2^64 refused")
    raises(ValueError, lambda: led.bind(k, 1, 5), "review F4 nit: a non-string account is a ValueError")
    e, hw, led, k, s = env(d, "noledger")
    with warnings.catch_warnings(record=True) as wl:
        warnings.simplefilter("always")
        s.bind(CID, ACCT)
    ok(any(issubclass(w.category, PQ.BindingUnchecked) for w in wl) and led.binding(k) is None,
       "review F2: bind() without the ledger warns that a recovery would not inherit it")
    s.bind(CID, ACCT, ledger=led)
    ok(led.binding(k) == {"chainId": CID, "account": ACCT}, "review F2: bind() again with the ledger completes it")
    # a recovery whose pending was written before the ledger was bound resumes bound
    e, hw, led, k, s = env(d, "resume")
    s.sign(s.allocate(), PQ.keccak(b"r0"))
    os.remove(s.path)
    real_cas = PQ.FileHighWater.cas

    def lost(self, *a):
        raise OSError("mark write lost (test)")
    PQ.FileHighWater.cas = lost
    try:
        PQ.Signer.recover(k, os.path.join(e, "r.json"), chain_nonce=1, reserve=2, ledger=led, high_water=hw)
        raise SystemExit("FAIL: the lost takeover returned")
    except OSError:
        pass
    finally:
        PQ.FileHighWater.cas = real_cas
    led.bind(k, CID, ACCT)
    r = PQ.Signer.recover(k, os.path.join(e, "r.json"), chain_nonce=1, reserve=2, ledger=led, high_water=hw)
    ok(r.binding == {"chainId": CID, "account": ACCT}, "review F2: a resumed recovery takes the ledger's binding")
    # review F5: bind before new() registered the key
    e = os.path.join(d, "unreg")
    os.makedirs(e)
    hw = PQ.FileHighWater.create(os.path.join(e, "hw.jsonl"))
    led = PQ.KeyLedger.create(os.path.join(e, "keys.jsonl"))
    led2 = PQ.KeyLedger.create(os.path.join(e, "other.jsonl"))
    k = PQ.WotsKey.test("bind-unreg", 4)
    s = PQ.Signer.new(k, os.path.join(e, "s.json"), reserve=2, ledger=led2, high_water=hw)
    raises(PQ.KeyReuse, lambda: s.bind(CID, ACCT, ledger=led), "review F5: bind() with a ledger lacking the key: refused")
    ok(s.gen == 1, "review F5: and nothing was written to the state")

    # ---- 2026-12-09: op.leaf / maxNonce on every leaf; epoch and EntryPoint in the binding
    EP, EP2 = "0x" + "e7" * 20, "0x" + "e8" * 20
    caps = V.Caps(2_000_000, 600_000, 100_000, 10**9, 5 * 10**9)

    def xop(lf, leaf=None, mn=None, epoch=1, acct=ACCT):
        return V.ExecOp(chain_id=CID, account=acct, epoch=epoch, leaf=lf if leaf is None else leaf,
                        valid_until=2 ** 40, max_nonce=(lf if leaf is None else leaf) if mn is None else mn,
                        target="0x" + "22" * 20, value=1, call_gas=50_000, data=b"")

    def uop(lf, ep=EP, epoch=1):
        return V.UserOpIntent(chain_id=CID, entry_point=ep, account=ACCT, epoch=epoch, leaf=lf, valid_until=2 ** 40,
                              caps=caps, target="0x" + "22" * 20, value=1, call_gas=50_000, data=b"", max_nonce=lf)

    e, hw, led, k, s = env(d, "leafnonce")
    lf = s.allocate()
    o = xop(lf, leaf=lf + 1, mn=lf)
    raises(PQ.BindingMismatch, lambda: s.sign(lf, o.digest(), op=o),
           "unbound key, normal leaf: an op naming another leaf (same maxNonce) is refused (it could never land)")
    o = xop(lf, mn=lf + 5)
    raises(PQ.BindingMismatch, lambda: s.sign(lf, o.digest(), op=o),
           "unbound key, normal leaf: an op with another maxNonce than the one recorded is refused")
    ok(s.used[lf]["digest"] is None, "and the leaf stays free")
    o = xop(lf)
    ok(PQ.verify(k.pub_seed, k.root, lf, o.digest(), *s.sign(lf, o.digest(), op=o)), "the matching op signs")
    lf = s.allocate()
    ok(PQ.verify(k.pub_seed, k.root, lf, PQ.keccak(b"bare"), *s.sign(lf, PQ.keccak(b"bare"))),
       "unbound key: a bare digest still signs (unchanged)")

    e, hw, led, k, s = env(d, "epoch")
    s.bind(CID, ACCT, ledger=led)
    s.bind(CID, ACCT, ledger=led, epoch=1, entry_point=EP)
    ok(s.binding == {"chainId": CID, "account": ACCT, "epoch": 1, "entryPoint": EP}
       and led.binding(k) == s.binding, "adding epoch and EntryPoint narrows the binding without rebind")
    raises(PQ.BindingMismatch, lambda: s.bind(CID, ACCT, ledger=led, epoch=2),
           "a different epoch needs rebind=True")
    ok(PQ.Signer(k, s.path, high_water=hw).binding == s.binding, "the binding survives reopening the state")
    lf = s.allocate()
    o = xop(lf, epoch=2)
    raises(PQ.BindingMismatch, lambda: s.sign(lf, o.digest(), op=o), "an op for another epoch is refused")
    u = uop(lf, ep=EP2)
    raises(PQ.BindingMismatch, lambda: s.sign(lf, u.digest(), op=u), "a UserOperation for another EntryPoint is refused")
    u = uop(lf, ep=EP.upper().replace("0X", "0x"))
    ok(PQ.verify(k.pub_seed, k.root, lf, u.digest(), *s.sign(lf, u.digest(), op=u)),
       "the right EntryPoint (any letter case) and epoch sign")
    lf = s.allocate()
    o = xop(lf)
    ok(PQ.verify(k.pub_seed, k.root, lf, o.digest(), *s.sign(lf, o.digest(), op=o)),
       "a direct call (no EntryPoint field) with the right epoch signs")
    raises(ValueError, lambda: s.bind(CID, ACCT, ledger=led, epoch=-1, rebind=True), "a negative epoch is refused")
    raises(ValueError, lambda: s.bind(CID, ACCT, ledger=led, entry_point="0x12", rebind=True),
           "a malformed EntryPoint is refused")
    os.remove(s.path)
    r = PQ.Signer.recover(k, os.path.join(e, "r.json"), chain_nonce=0, reserve=2, ledger=led, high_water=hw)
    ok(r.binding == {"chainId": CID, "account": ACCT, "epoch": 1, "entryPoint": EP},
       "recover(): the recovery state inherits epoch and EntryPoint from the ledger")
    rl = r.allocate("rotate")
    bad = V.ExecOp(chain_id=CID, account=ACCT, epoch=2, leaf=rl, valid_until=2 ** 40, max_nonce=rl, target=ACCT,
                   value=0, call_gas=200_000, data=V.rotate_data(V.Key(V.ZERO, PQ.keccak(b"n"), PQ.keccak(b"s")), b""))
    raises(PQ.BindingMismatch, lambda: r.sign(rl, bad.digest(), op=bad),
           "recovery: a rotate for another epoch is refused; the reserved leaf is not wasted")

    e, hw, led, k, s = env(d, "pop")
    s.bind(CID, ACCT, ledger=led, epoch=1)
    l0 = s.allocate("pop")
    pm = PQ.keccak(b"proof of possession")
    ok(l0 == 0 and PQ.verify(k.pub_seed, k.root, 0, pm, *s.sign(0, pm)),
       "a bound key still signs the proof of possession (leaf 0, not an op) without op")

    # ---- review 2026-12-09 fixes
    def benv(label):                                      # a backup tree: reserve 0, signs recoveries on normal leaves
        e_ = os.path.join(d, label)
        os.makedirs(e_)
        hw_ = PQ.FileHighWater.create(os.path.join(e_, "hw.jsonl"))
        led_ = PQ.KeyLedger.create(os.path.join(e_, "keys.jsonl"))
        k_ = PQ.WotsKey.test("bind-" + label, 4)
        return e_, hw_, led_, k_, PQ.Signer.new(k_, os.path.join(e_, "b.json"), reserve=0, ledger=led_,
                                                 role="backup", high_water=hw_)

    NK = V.Key(V.ZERO, PQ.keccak(b"nr"), PQ.keccak(b"ns"))
    e, hw, led, k, b = benv("backup6")
    b.bind(CID, ACCT, ledger=led, backup_epoch=2)
    lf = b.allocate()
    r6 = V.RecoveryOp(chain_id=CID, account=ACCT, backup_epoch=3, leaf=lf, valid_until=2 ** 40, k=NK, nb=NK)
    raises(PQ.BindingMismatch, lambda: b.sign(lf, r6.digest(), op=r6), "#5: v6 recovery for another backup epoch: refused")
    r6 = V.RecoveryOp(chain_id=CID, account=ACCT, backup_epoch=2, leaf=lf, valid_until=2 ** 40, k=NK, nb=NK)
    ok(PQ.verify(k.pub_seed, k.root, lf, r6.digest(), *b.sign(lf, r6.digest(), op=r6)),
       "#5: a bound v6 backup key signs initiateRecovery for its backup epoch")
    lf = b.allocate()
    x = xop(lf, epoch=2)
    raises(PQ.BindingMismatch, lambda: b.sign(lf, x.digest(), op=x),
           "#5: a key bound by backup epoch refuses an exec op (it has no backup_epoch)")
    raises(ValueError, lambda: b.bind(CID, ACCT, ledger=led, epoch=1, backup_epoch=2, rebind=True),
           "#5: epoch and backup_epoch together are refused")
    e, hw, led, k, s = env(d, "primary-vs-recovery")
    s.bind(CID, ACCT, ledger=led, epoch=1)
    lf = s.allocate()
    r6 = V.RecoveryOp(chain_id=CID, account=ACCT, backup_epoch=1, leaf=lf, valid_until=2 ** 40, k=NK, nb=NK)
    raises(PQ.BindingMismatch, lambda: s.sign(lf, r6.digest(), op=r6),
           "#5: a primary key bound by epoch refuses a recovery op with the same number as backup epoch")

    e, hw, led, k, b = benv("backup5")
    b.bind(CID, ACCT, ledger=led, backup_epoch=4)
    lf = b.allocate()
    z = b"\x00" * 32
    r5 = A5.RecoveryOp(CID, ACCT, 4, lf, 2 ** 40, PQ.keccak(b"a"), PQ.keccak(b"b"), z, z)
    ok(r5.digest() == A5.recovery_digest(CID, ACCT, 4, lf, 2 ** 40, PQ.keccak(b"a"), PQ.keccak(b"b"), z, z),
       "#1: v5 RecoveryOp gives the v5 recovery digest")
    raises(PQ.BindingMismatch, lambda: b.sign(lf, r5.digest()), "#1: a bound v5 backup key refuses a bare digest")
    ok(PQ.verify(k.pub_seed, k.root, lf, r5.digest(), *b.sign(lf, r5.digest(), op=r5)),
       "#1: and signs it with the v5 RecoveryOp")

    e, hw, led, k, s = env(d, "v5ops")
    s.bind(CID, ACCT, ledger=led, epoch=7, entry_point=EP)
    lf = s.allocate()
    x5 = A5.ExecOp(CID, ACCT, 7, lf, 2 ** 40, "0x" + "22" * 20, 1, 50_000, b"")
    ok(x5.digest() == A5.digest(CID, ACCT, 7, lf, 2 ** 40, "0x" + "22" * 20, 1, 50_000, b""),
       "#1: v5 ExecOp gives the digest pq/acct.py used to sign bare")
    bad5 = A5.ExecOp(CID, ACCT, 8, lf, 2 ** 40, "0x" + "22" * 20, 1, 50_000, b"")
    raises(PQ.BindingMismatch, lambda: s.sign(lf, bad5.digest(), op=bad5), "v5 exec op for another epoch: refused")
    u5 = A5.UserOpIntent(CID, EP2, ACCT, 7, lf, 2 ** 40, A5.Caps(2_000_000, 600_000, 100_000, 10**9, 5 * 10**9),
                         "0x" + "22" * 20, 1, 50_000, b"")
    raises(PQ.BindingMismatch, lambda: s.sign(lf, u5.digest(), op=u5), "v5 UserOperation for another EntryPoint: refused")
    ok(PQ.verify(k.pub_seed, k.root, lf, x5.digest(), *s.sign(lf, x5.digest(), op=x5)), "the right v5 exec op signs")
    ok(s.sign(lf, x5.digest(), op=x5) == s.sign(lf, x5.digest(), op=x5) and s.sign(lf, x5.digest())[0] is not None,
       "a bound key re-signs a RECORDED digest (with or without op): same signature, nothing new")
    nl, mn = s.replace(lf)
    xr = A5.ExecOp(CID, ACCT, 7, nl, 2 ** 40, "0x" + "22" * 20, 1, 50_000, b"", max_nonce=mn)
    ok(mn == lf and PQ.verify(k.pub_seed, k.root, nl, xr.digest(), *s.sign(nl, xr.digest(), op=xr)),
       "a bound key signs a replace() on a new leaf with maxNonce = the old leaf")
    nl2, _ = s.replace(nl)
    xr2 = A5.ExecOp(CID, ACCT, 7, nl2, 2 ** 40, "0x" + "22" * 20, 2, 50_000, b"")   # maxNonce defaults to the leaf
    raises(PQ.LeafReuse, lambda: s.sign(nl2, xr2.digest(), op=xr2),
           "a replacement whose op drops the recorded maxNonce is refused (the replacement check, before binding)")

    # #2: a later ledger line that omits epoch / EntryPoint does not widen; a rebind line replaces
    e, hw, led, k, s = env(d, "inject")
    s.bind(CID, ACCT, ledger=led, epoch=1, entry_point=EP)
    with open(led.path, "a") as f:
        f.write(json.dumps({"bindOf": PQ.KeyLedger.fingerprint(k), "chainId": CID, "account": ACCT}) + "\n")
    ok(led.binding(k) == {"chainId": CID, "account": ACCT, "epoch": 1, "entryPoint": EP},
       "#2: an appended ledger line without epoch / EntryPoint keeps both checks")
    os.remove(s.path)
    r = PQ.Signer.recover(k, os.path.join(e, "r.json"), chain_nonce=0, reserve=2, ledger=led, high_water=hw)
    rl = r.allocate("rotate")
    bad = V.ExecOp(chain_id=CID, account=ACCT, epoch=2, leaf=rl, valid_until=2 ** 40, max_nonce=rl, target=ACCT,
                   value=0, call_gas=200_000, data=V.rotate_data(NK, b""))
    raises(PQ.BindingMismatch, lambda: r.sign(rl, bad.digest(), op=bad),
           "#2: so the recovery state still refuses a rotate for another epoch")
    led.bind(k, CID, ACCT, rebind=True)
    ok(led.binding(k) == {"chainId": CID, "account": ACCT}, "#2: bind(rebind=True) can drop the fields (rebind line)")

    # #3: a refused narrowing writes nothing to the ledger
    e, hw, led, k, s = env(d, "narrow-order")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        s.bind(CID, ACCT, epoch=1)                        # state only
    led.bind(k, CID, ACCT)
    raises(PQ.BindingMismatch, lambda: s.bind(CID, ACCT, ledger=led, epoch=2), "#3: a conflicting epoch is refused")
    ok(led.binding(k) == {"chainId": CID, "account": ACCT}, "#3: and the ledger was not changed")

    # #4: resuming a recovery picks up a binding narrowed in the ledger after its pending was written
    e, hw, led, k, s = env(d, "resume-narrow")
    s.bind(CID, ACCT, ledger=led)
    os.remove(s.path)
    real_cas = PQ.FileHighWater.cas

    def lost(self, *a):
        raise OSError("mark write lost (test)")
    PQ.FileHighWater.cas = lost
    try:
        PQ.Signer.recover(k, os.path.join(e, "r.json"), chain_nonce=0, reserve=2, ledger=led, high_water=hw)
        raise SystemExit("FAIL: the lost takeover returned")
    except OSError:
        pass
    finally:
        PQ.FileHighWater.cas = real_cas
    led.bind(k, CID, ACCT, epoch=1, entry_point=EP)
    r = PQ.Signer.recover(k, os.path.join(e, "r.json"), chain_nonce=0, reserve=2, ledger=led, high_water=hw)
    ok(r.binding == {"chainId": CID, "account": ACCT, "epoch": 1, "entryPoint": EP},
       "#4: a resumed recovery takes the ledger's narrowed binding")

    # ---- reverse checks (each new refusal is load-bearing)
    real = PQ.Signer._check_binding
    PQ.Signer._check_binding = lambda self, op, m, restricted, leaf, mn: None
    try:
        e, hw, led, k, s = env(d, "rev-epoch")
        s.bind(CID, ACCT, ledger=led, epoch=1, entry_point=EP)
        lf = s.allocate()
        o = xop(lf, epoch=2)
        ok(PQ.verify(k.pub_seed, k.root, lf, o.digest(), *s.sign(lf, o.digest(), op=o)),
           "reverse: with the check removed, an op for another epoch spends the leaf")
        lf = s.allocate()
        o = xop(lf, leaf=lf + 1, mn=lf)
        ok(PQ.verify(k.pub_seed, k.root, lf, o.digest(), *s.sign(lf, o.digest(), op=o)),
           "reverse: with the check removed, an op naming another leaf spends the leaf")
    finally:
        PQ.Signer._check_binding = real

    # ---- reverse check: without the binding check, the wrong account signs on the reserved leaf
    e = os.path.join(d, "unreg")
    hw = PQ.FileHighWater(os.path.join(e, "hw.jsonl"))
    s = PQ.Signer(PQ.WotsKey.test("bind-unreg", 4), os.path.join(e, "s.json"), high_water=hw)
    k = s.key
    real = PQ.Signer._check_binding
    PQ.Signer._check_binding = lambda self, op, m, restricted, leaf, mn: None
    try:
        lf = s.allocate("rotate")
        bad = rotate_op(s, lf, acct=OTHER)
        ok(PQ.verify(k.pub_seed, k.root, lf, bad.digest(), *s.sign(lf, bad.digest(), op=bad)),
           "reverse: with the check removed, a rotate for another account spends the leaf")
    finally:
        PQ.Signer._check_binding = real
    print(f"binding selftest: {n} checks passed")
finally:
    shutil.rmtree(d, ignore_errors=True)
