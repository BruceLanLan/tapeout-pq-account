#!/usr/bin/env python3
"""Regression checks for the audit round 2 fixes on the Python side (2026-12-09; Claude agents, not a third-party
audit). Signer: B-F1 (the mark and the ledger are locked on the file itself, so deleting a `.lock` file breaks no
exclusion), B-F3 (Signer.new never truncates another key's `.pending`), B-F4 (a reserved leaf refuses an operation
that cannot land: expired, zero callGas, call data that does not ABI-decode), B-F5 (recover() writes a probe file
before counting a reserved leaf, so a full disk costs no leaf), B-F7 (a reused pending file gets mode 0600).
The order of the flushes, the flush itself and the locks held meanwhile (2026-12-25, scripts/signer_mutants.py).
Submission: D-5 (UserOpIntent.user_op takes EntryPoint's sequence). D-1 / D-7 are in submit4337_selftest.py.
TEST keys only, protected mode (ledger + mark). Usage: python3 scripts/audit_r2_selftest.py"""
import errno
import fcntl
import os
import shutil
import stat
import sys
import tempfile
import warnings

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from eth_hash.auto import keccak  # noqa: E402

from pq import account as A  # noqa: E402
from pq import account_v6 as V  # noqa: E402
from pq import pqsig as PQ  # noqa: E402

ACCT = "0x" + "11" * 20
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


def env(d, label, h=4, reserve=2):
    led = PQ.KeyLedger.create(os.path.join(d, f"{label}-keys.jsonl"))
    hw = PQ.FileHighWater.create(os.path.join(d, f"{label}-hw.jsonl"))
    k = PQ.WotsKey.test("audit-r2 " + label, h)
    return led, hw, k


def flock_free(path) -> bool:
    """Can ANOTHER process take an exclusive flock on `path` right now?"""
    pid = os.fork()
    if pid == 0:
        fd = os.open(path, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os._exit(0)
        except OSError:
            os._exit(1)
    return os.waitpid(pid, 0)[1] == 0


warnings.simplefilter("ignore")
d = tempfile.mkdtemp()
try:
    # ---- B-F1: the exclusion lives on the mark / ledger file itself
    led, hw, k = env(d, "lock")
    with hw.locked():
        ok(not flock_free(hw.path), "B-F1: while the mark is locked, another process cannot flock the mark file")
        ok(not os.path.exists(hw.path + ".lock"), "B-F1: no side .lock file for the mark (nothing to delete)")
    ok(flock_free(hw.path), "B-F1: released afterwards")
    with led._lock() if hasattr(led, "_lock") else hw.locked():
        pass
    sg = PQ.Signer.new(k, os.path.join(d, "lock.json"), ledger=led, high_water=hw)
    ok(not os.path.exists(led.path + ".lock"), "B-F1: the ledger takes no side .lock file either")

    # ---- B-F3: new() never truncates another key's pending
    led3, hw3, k3 = env(d, "f3")
    other = PQ.WotsKey.test("audit-r2 f3 other", 4)
    p3 = os.path.join(d, "shared.json")
    with open(p3 + ".pending", "w") as f:
        f.write('{"root": "%s", "pubSeed": "%s"}' % (other.root.hex(), other.pub_seed.hex()))
    before = open(p3 + ".pending").read()
    raises(FileExistsError, lambda: PQ.Signer.new(k3, p3, ledger=led3, high_water=hw3),
           "B-F3: Signer.new refuses a path whose .pending belongs to another key")
    ok(open(p3 + ".pending").read() == before, "B-F3: that pending is untouched")

    # ---- B-F4: reserved leaves refuse operations that cannot land; a good rotate / rescue still signs
    def reserved(label):
        led_, hw_, k_ = env(d, label, h=3, reserve=2)
        s_ = PQ.Signer.new(k_, os.path.join(d, label + ".json"), reserve=2, ledger=led_, high_water=hw_)
        while s_.next < s_.first_reserved:
            lf = s_.allocate()
            s_.sign(lf, keccak(b"fill %d" % lf))
        return s_

    import time
    far = int(time.time()) + 7 * 86400
    rot5 = A.rotate_data(keccak(b"r"), keccak(b"s"), (0, [bytes(32)] * 64, [bytes(32)] * 4))
    rot6 = V.rotate_data(V.Key(V.ZERO, keccak(b"r"), keccak(b"s")), b"pop")
    cases = [
        ("expired validUntil", A.ExecOp, rot5, 1, 100_000, "rotate"),
        ("validUntil within 5 minutes", A.ExecOp, rot5, int(time.time()) + 60, 100_000, "rotate"),
        ("zero callGas", A.ExecOp, rot5, far, 0, "rotate"),
        ("callGas above the account's limit", A.ExecOp, rot5, far, PQ.MAX_CALL_GAS + 1, "rotate"),
        ("a rotate that cannot pay for itself", A.ExecOp, rot5, far, PQ.MIN_ROTATE_GAS - 1, "rotate"),
        ("selector-only rotate", A.ExecOp, rot5[:4], far, 100_000, "rotate"),
        ("rotate with a trailing byte", A.ExecOp, rot5 + b"\0", far, 100_000, "rotate"),
        ("v6 rotate data under the v5 ABI", A.ExecOp, PQ.SEL_ROTATE + rot6[4:], far, 100_000, "rotate"),
        ("selector-only multicall", A.ExecOp, PQ.SEL_MULTICALL, far, 100_000, "rescue"),
    ]
    for what, cls, data, vu, cg, purpose in cases:
        s_ = reserved("f4-" + what.replace(" ", "-"))
        lf = s_.allocate(purpose)
        op = cls(1, ACCT, 0, lf, vu, ACCT, 0, cg, data)
        raises(PQ.ReserveOnly, lambda: s_.sign(lf, op.digest(), op=op), f"B-F4: reserved leaf refuses {what}")
        ok(s_.used[lf]["digest"] is None, f"B-F4: nothing recorded on the leaf ({what})")
    s_ = reserved("f4-good5")
    lf = s_.allocate("rotate")
    op = A.ExecOp(1, ACCT, 0, lf, far, ACCT, 0, 100_000, rot5)
    ok(PQ.verify(s_.key.pub_seed, s_.key.root, lf, op.digest(), *s_.sign(lf, op.digest(), op=op)),
       "B-F4: a well-formed v5 rotate still signs on a reserved leaf")
    s_ = reserved("f4-good6")
    lf = s_.allocate("rotate")
    op = V.ExecOp(1, ACCT, 0, lf, far, ACCT, 0, 100_000, rot6)
    ok(PQ.verify(s_.key.pub_seed, s_.key.root, lf, op.digest(), *s_.sign(lf, op.digest(), op=op)),
       "B-F4: a well-formed v6 rotate still signs on a reserved leaf")
    # the 4337 path has two more limits: validUntil is a uint48, and the callGasLimit cap has a floor
    s_ = reserved("f4-4337")
    lf = s_.allocate("rotate")

    def uop(short=0, until=far):
        mk = lambda limit: V.UserOpIntent(1, A.EP07, ACCT, 0, lf, until, V.Caps(2_000_000, limit, 100_000, 10 ** 9, 10 ** 9),  # noqa: E731
                                          ACCT, 0, 100_000, rot6)
        return mk(A.call_gas_floor(100_000, len(mk(1).call_data)) - short)
    for what, op in (("callGasLimit one below the floor", uop(short=1)), ("validUntil beyond uint48", uop(until=1 << 48))):
        raises(PQ.ReserveOnly, lambda: s_.sign(lf, op.digest(), op=op), f"B-F4: reserved leaf refuses {what}")
        ok(s_.used[lf]["digest"] is None, f"B-F4: nothing recorded on the leaf ({what})")
    ok(PQ.verify(s_.key.pub_seed, s_.key.root, lf, uop().digest(), *s_.sign(lf, uop().digest(), op=uop())),
       "B-F4: a 4337 rotate at the floor still signs on a reserved leaf")
    s_ = reserved("f4-rescue")
    lf = s_.allocate("rescue")
    mc = A.multicall_data([(ACCT, 0, b"")])
    op = A.ExecOp(1, ACCT, 0, lf, far, ACCT, 0, 100_000, mc)
    ok(PQ.verify(s_.key.pub_seed, s_.key.root, lf, op.digest(), *s_.sign(lf, op.digest(), op=op)),
       "B-F4: a well-formed multicall rescue still signs on a reserved leaf")

    # ---- B-F5: a full disk during recover() costs no reserved leaf
    led5, hw5, k5 = env(d, "f5")
    p5 = os.path.join(d, "f5.json")
    PQ.Signer.new(k5, p5, reserve=2, ledger=led5, high_water=hw5)
    os.unlink(p5)
    real = PQ._write_all

    def full(fd, b):
        raise OSError(28, "No space left on device (test)")
    for i in range(2):
        PQ._write_all = full
        try:
            raises(OSError, lambda: PQ.Signer.recover(k5, os.path.join(d, "f5r.json"), 0, 2, ledger=led5,
                                                      high_water=hw5), f"B-F5: recover() on a full disk fails ({i + 1})")
        finally:
            PQ._write_all = real
    ok(led5.recoveries(k5) == 0, "B-F5: and no recovery (reserved leaf) was counted")
    ok(not os.path.exists(os.path.join(d, "f5r.json.probe")), "B-F5: the probe file is removed")
    r5 = PQ.Signer.recover(k5, os.path.join(d, "f5r.json"), 0, 2, ledger=led5, high_water=hw5)
    ok(led5.recoveries(k5) == 1 and r5.limit is not None, "B-F5: once the disk is fine, recovery uses the first count")

    # ---- B-F7: a pre-existing pending file does not keep a loose mode
    led7, hw7, k7 = env(d, "f7")
    p7 = os.path.join(d, "f7.json")
    s7 = PQ.Signer.new(k7, p7, ledger=led7, high_water=hw7)
    fd = os.open(p7 + ".pending", os.O_WRONLY | os.O_CREAT, 0o666)
    os.close(fd)
    os.chmod(p7 + ".pending", 0o666)
    lf = s7.allocate()
    s7.sign(lf, keccak(b"f7"))
    ok(stat.S_IMODE(os.stat(p7).st_mode) == 0o600, "B-F7: state is 0600 after a write through a 0666 pending")

    # ---- what is flushed, in which order, and which locks are held meanwhile. A crash cannot be staged here (kill_stress.py
    # and power_cut.py do that); a flush that is missing or comes too late shows in the order of the calls
    os.mkdir(os.path.join(d, "mark"))
    led8, hw8, k8 = env(d, "order")
    hw8 = PQ.FileHighWater.create(os.path.join(d, "mark", "hw.jsonl"))              # in a directory of its own
    p8 = os.path.realpath(os.path.join(d, "order.json"))
    log, locked = [], {}
    sync, append, cas, rename = PQ._full_fsync, PQ._append_jsonl, PQ.FileHighWater.cas, os.replace

    def name(fd):
        for what, p in (("state directory", d), ("mark directory", os.path.join(d, "mark")), ("mark", hw8.path),
                        ("ledger", led8.path), ("pending", p8 + ".pending")):
            if os.path.exists(p) and os.path.samestat(os.fstat(fd), os.stat(p)):
                return what if os.fstat(fd).st_size else "empty " + what
        return "another file"

    def spy_sync(fd):
        log.append("flush " + name(fd))
        sync(fd)

    def spy_append(path, obj):
        if path == led8.path:
            locked["count" if "recoveryOf" in obj else "register"] = (not flock_free(led8.path), not flock_free(hw8.path))
        append(path, obj)

    def spy_cas(self, *a):
        log.append("move mark")
        cas(self, *a)

    def spy_rename(a, b):
        if b == p8:
            log.append("rename")
            locked["write"] = (not flock_free(PQ._lock_path(p8)), not flock_free(hw8.path))
        rename(a, b)
    PQ._full_fsync, PQ._append_jsonl, PQ.FileHighWater.cas, os.replace = spy_sync, spy_append, spy_cas, spy_rename
    try:
        s8 = PQ.Signer.new(k8, p8, ledger=led8, high_water=hw8)
        ok(log[-2:] == ["flush ledger", "flush state directory"], f"order: the ledger line is flushed: {log[-2:]}")
        ok(locked["register"][0], "lock: the ledger is locked while a key is registered")
        want = ["flush pending", "flush state directory", "move mark", "flush mark", "flush mark directory", "rename",
                "flush state directory"]
        lf = s8.allocate()
        for what, act in (("allocate", lambda: None), ("sign", lambda: s8.sign(lf, keccak(b"order")))):
            act()
            ok(log[-7:] == want, f"order of {what}(): new state, its name, mark, rename: {log[-7:]}")
            log.clear()
        ok(locked["write"] == (True, True), "lock: state and mark are both locked while the state is written")
        os.unlink(p8)
        PQ.Signer.recover(k8, os.path.join(d, "order-r.json"), 0, 2, ledger=led8, high_water=hw8)
        ok(locked["count"] == (True, True), "lock: ledger and mark are both locked while a recovery picks its leaf")
    finally:
        PQ._full_fsync, PQ._append_jsonl, PQ.FileHighWater.cas, os.replace = sync, append, cas, rename

    # the flush itself: on macOS through the drive's cache or not at all, never the weaker one in silence
    if sys.platform == "darwin":
        full, plain, calls = fcntl.fcntl, os.fsync, []

        def flush(e):
            def f(fd, cmd, *a):
                calls.append(cmd)
                if e:
                    raise OSError(e, "injected")
                return full(fd, cmd, *a)
            return f
        with open(os.path.join(d, "flush"), "w") as f:
            try:
                os.fsync = lambda fd: calls.append("plain")
                fcntl.fcntl = flush(0)
                PQ._full_fsync(f.fileno())
                ok(calls == [fcntl.F_FULLFSYNC], "flush: F_FULLFSYNC, once")
                for e in (errno.ENOTSUP, errno.EINVAL, errno.EIO):
                    calls.clear()
                    fcntl.fcntl = flush(e)
                    raises(OSError, lambda: PQ._full_fsync(f.fileno()), f"flush: {errno.errorcode[e]} is an error")
                    ok(calls == [fcntl.F_FULLFSYNC], "flush: and the plain fsync does not take its place")
            finally:
                fcntl.fcntl, os.fsync = full, plain

    # ---- D-5: user_op carries EntryPoint's sequence (low 64 bits), unsigned
    caps = A.Caps(verification_gas=300_000, call_gas_limit=300_000, pre_verification_gas=100_000,
                  max_priority_fee=10 ** 9, max_fee=10 ** 9)
    it = V.UserOpIntent(56, A.EP07, ACCT, 1, 3, far, caps, ACCT, 0, 100_000, b"")
    u0 = it.user_op(b"sig", 1, 2, 3, 4, 5)
    u1 = it.user_op(b"sig", 1, 2, 3, 4, 5, sequence=1)
    ok(u0[1] == 3 << 64 and u1[1] == (3 << 64) | 1 and u0[8] == u1[8], "D-5: sequence sets only the low 64 bits")
    raises(ValueError, lambda: it.user_op(b"sig", 1, 2, 3, 4, 5, sequence=2 ** 64), "D-5: sequence must fit 64 bits")
finally:
    shutil.rmtree(d, ignore_errors=True)
print(f"audit round 2 selftest: {n} checks passed")
