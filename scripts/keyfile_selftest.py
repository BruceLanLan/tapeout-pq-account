#!/usr/bin/env python3
"""pq/keyfile.py: a key comes back whole and only with its passphrase; any changed byte is refused; a key read from a file
cannot start as new; nothing is overwritten; a file written in December 2026 still opens; a new file is flushed to the disk
with its name. Usage: python3 scripts/keyfile_selftest.py   (about 15 s: scrypt is slow on purpose)"""
import errno
import fcntl
import json
import os
import stat
import sys
import tempfile
import unicodedata
import warnings

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from pq import keyfile as F, keytree as T, pqsig as P  # noqa: E402

warnings.simplefilter("ignore")
n, PW = 0, "correct horse battery staple"


def ok(c, what):
    global n
    if not c:
        print("FAILED:", what)
        sys.exit(1)
    n += 1


def refused(kind, f, *a, **kw):
    try:
        f(*a, **kw)
    except kind:
        return True
    return False


# Two files made once with the code of 2026-12-25 from the test seeds below, and never again: owners' files look like these.
# If they stop opening, so do the owners': a change of scrypt, cipher or header needs a new FORMAT and must still read this one.
OLD_PW = "test only: K\u00f6nig \ufb01ve \u5bc6\u7801 words"                    # not ASCII: NFKC is part of the format


def old_files():
    fx = lambda x: os.path.join(ROOT, "test/fixtures", x)  # noqa: E731
    sk, pub, seed = (P.keccak(b"keyfile selftest, a test key: " + x) for x in (b"sk", b"pub", b"backup"))
    k = P.WotsKey(sk, pub, 3, salt_prf=True, joint=True)
    T.build(k)
    for pw in (unicodedata.normalize(x, OLD_PW) for x in ("NFC", "NFD")):
        head, secret = F.read_everyday(fx("keyfile-v1-everyday.json"), pw)
        ok(secret == sk + pub, "the stored everyday file opens")
    ok({x: head[x] for x in ("format", "kind", "h", "joint", "root")} == {
        "format": "TAPEOUT-PQ-KEYFILE-v1", "kind": "everyday", "h": 3, "joint": True, "root": k.root.hex()}
       and set(head) == {"format", "kind", "h", "joint", "root", "salt", "nonce"}, "its header")
    o = F.open_key(fx("keyfile-v1-everyday.json"), OLD_PW)
    ok(o == k and o.root == k.root and o.imported, "and gives the key")
    ok(F.open_backup(fx("keyfile-v1-backup.json"), OLD_PW) == seed, "the stored backup file opens")
    ok(refused(F.BadKeyFile, F.read_everyday, fx("keyfile-v1-everyday.json"), OLD_PW + "x")
       and refused(F.BadKeyFile, F.read_everyday, fx("keyfile-v1-backup.json"), OLD_PW), "read_everyday: wrong passphrase or kind")


def durable(p):
    """The file is flushed, then its directory; a file system without the full flush gets the plain one; an I/O error is
    reported and leaves no half-kept file."""
    log, full, plain, seed = [], fcntl.fcntl, os.fsync, os.urandom(32)
    kind = lambda fd: "dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file" if os.fstat(fd).st_size else "empty"  # noqa: E731
    mac = sys.platform == "darwin"

    def flush(name, real, fail):
        def f(fd, *a):
            log.append((name, kind(fd)))
            if fail.get((name, kind(fd))):
                raise OSError(fail[name, kind(fd)], "injected")
            return real(fd, *a)
        return f

    def save(name, fail={}):  # noqa: B006
        log.clear()
        fcntl.fcntl, os.fsync = flush("full", full, fail), flush("plain", plain, fail)
        try:
            F.save_backup(seed, p(name), PW)
        finally:
            fcntl.fcntl, os.fsync = full, plain
        return list(log)
    best = "full" if mac else "plain"
    ok(save("d1") == [(best, "file"), (best, "dir")], f"file, then directory: {log}")
    for e in (errno.ENOTSUP, errno.EINVAL) if mac else ():
        ok(save(f"d{e}", {("full", "file"): e, ("full", "dir"): e})
           == [("full", "file"), ("plain", "file"), ("full", "dir"), ("plain", "dir")], f"no full flush there: the plain one: {log}")
        ok(F.open_backup(p(f"d{e}"), PW) == seed, "and the file is good")
    for what in ("file", "dir"):
        ok(refused(OSError, save, "dx", {(best, what): errno.EIO}) and not os.path.exists(p("dx")), f"an I/O error on the {what} is an error")
        ok(log[-1] == (best, what), "and that flush was the one that failed")
    here = os.getcwd()
    os.chdir(p(""))
    try:
        F.save_backup(seed, "bare", PW)                                # no directory in the name
    finally:
        os.chdir(here)
    ok(F.open_backup(p("bare"), PW) == seed, "a bare file name")


def main():
    old_files()
    with tempfile.TemporaryDirectory() as d:
        p = lambda x: os.path.join(d, x)  # noqa: E731
        k = T.new_key(4, fmt=7)
        f, t = p("key7"), p("tree7")
        T.build(k, t, 1)
        F.save_key(k, f, PW)
        for tree in (None, t):
            o = F.open_key(f, PW, tree)
            ok(o == k and o.fmt == 7 and o.root == k.root and o.levels == k.levels, "a format 7 key comes back as one")
        F.prove_saved(k, f, PW)
        j7 = json.load(open(f))
        ok(j7["fmt"] == 7, "and the file says so")
        for v in (6, 8, "7", None, True):
            open(p("bad"), "w").write(json.dumps({**j7, "fmt": v}))
            ok(refused(F.BadKeyFile, F.open_key, p("bad"), PW), f"fmt changed to {v!r}")
        open(p("bad"), "w").write(json.dumps({x: y for x, y in j7.items() if x != "fmt"}))
        ok(refused(F.BadKeyFile, F.open_key, p("bad"), PW), "fmt taken out")
        # authentic, but the writer forgot the format (or the reader is too old to know it): the root tells
        F._write(p("forgot"), PW, k.sk_seed + k.pub_seed, kind="everyday", h=4, joint=False, root=k.root.hex())
        ok(refused(F.BadKeyFile, F.open_key, p("forgot"), PW) and refused(F.BadKeyFile, F.prove_saved, k, p("forgot"), PW), "a file without its format")
        for joint in (False, True):
            k, f, t = T.new_key(4, joint), p(f"key{joint}"), p(f"tree{joint}")
            T.build(k, t, 1)
            F.save_key(k, f, PW)
            for tree in (None, t):
                o = F.open_key(f, PW, tree)
                ok(o == k and o.root == k.root and o.levels == k.levels, "the same key")
        raw = open(f).read()
        ok("fmt" not in raw, "format 6 files are as they were")
        ok(k.sk_seed.hex() not in raw and k.pub_seed.hex() not in raw, "no seed in the clear")
        ok(os.stat(f).st_mode & 0o77 == 0, "readable by the owner only")
        ok(refused(F.BadKeyFile, F.open_key, f, PW + "r"), "wrong passphrase")
        j = json.loads(raw)
        flip = lambda h: h[:-1] + ("0" if h[-1] != "0" else "1")  # noqa: E731
        for name, v in (("h", 5), ("joint", False), ("root", flip(j["root"])), ("salt", flip(j["salt"])), ("nonce", flip(j["nonce"])),
                        ("secret", flip(j["secret"])), ("secret", flip(j["secret"][:2]) + j["secret"][2:]), ("secret", ""), ("kind", "backup"),
                        ("format", "v0"), ("extra", 1)):
            open(p("bad"), "w").write(json.dumps({**j, name: v}))
            ok(refused(F.BadKeyFile, F.open_key, p("bad"), PW), f"{name} changed")
        for junk in ("", "[]", "{}", raw[:-9]):
            open(p("bad"), "w").write(junk)
            ok(refused(F.BadKeyFile, F.open_key, p("bad"), PW), "not a key file")
        ok(refused(FileExistsError, F.save_key, k, f, PW) and open(f).read() == raw, "never overwritten")
        # somebody makes the file between the look and the write: it is still not overwritten
        exists, os.path.exists = os.path.exists, lambda x: False
        try:
            late = refused(FileExistsError, F.save_key, k, f, PW)
        finally:
            os.path.exists = exists
        ok(late and open(f).read() == raw, "nor when it appears at the last moment")
        F.save_key(k, p("twice"), PW)                                  # one key stream for two files would give the seeds away
        j2 = json.load(open(p("twice")))
        ok(j2["salt"] != j["salt"] and j2["nonce"] != j["nonce"] and j2["secret"] != j["secret"], "a new salt and nonce for every file")
        ok(refused(ValueError, F.save_key, k, p("x"), "short") and not os.path.exists(p("x")), "short passphrase")
        ok(refused(ValueError, F.save_key, P.WotsKey.test("a", 3), p("x"), PW), "a test key")
        other = P.WotsKey(os.urandom(32), os.urandom(32), 3, salt_prf=True, target=640)
        T.build(other)
        ok(refused(ValueError, F.save_key, other, p("x"), PW) and not os.path.exists(p("x")), "a 640 key: the file could not say so")
        ok(refused(T.BadTree, F.open_key, f, PW, p("treeFalse")), "another key's tree")
        # a file that is authentic but names another root (a faulty writer): only the comparison of roots can tell
        F._write(p("root"), PW, k.sk_seed + k.pub_seed, kind="everyday", h=k.h, joint=k.joint, root=flip(k.root.hex()))
        for tree in (None, t):
            try:
                F.open_key(p("root"), PW, tree)
                e = ""
            except F.BadKeyFile as x:
                e = str(x)
            ok("does not have the root" in e, "the root is compared with the tree")
        durable(p)

        # a key from a file cannot start as new, even with a new ledger on a new machine; its state file still opens
        led, hw = P.KeyLedger.create(p("ledger")), P.FileHighWater.create(p("mark"))
        k2 = P.WotsKey.generate(4)
        F.save_key(k2, p("k2"), PW)
        s = P.Signer.new(k2, p("state"), ledger=led, high_water=hw)
        s.sign(s.allocate(), b"\1" * 32)
        o = F.open_key(p("k2"), PW)
        led2, hw2 = P.KeyLedger.create(p("ledger2")), P.FileHighWater.create(p("mark2"))
        ok(refused(P.KeyReuse, P.Signer.new, o, p("state2"), ledger=led2, high_water=hw2) and not os.path.exists(p("state2")), "not as new")
        ok(P.Signer(o, p("state"), high_water=hw).next == 1, "with its own state it goes on")
        # new() cut off before its ledger line, then a restart: the key now comes from the file, and new() finishes
        k3, led3, hw3 = P.WotsKey.generate(4), P.KeyLedger.create(p("ledger3")), P.FileHighWater.create(p("mark3"))
        F.save_key(k3, p("k3"), PW)
        real, led3.register = led3.register, lambda *a, **kw: (_ for _ in ()).throw(OSError("disk full"))
        ok(refused(OSError, P.Signer.new, k3, p("s3"), ledger=led3, high_water=hw3), "cut off")
        led3.register = real
        o3 = F.open_key(p("k3"), PW)
        ok(P.Signer.new(o3, p("s3"), ledger=led3, high_water=hw3).next == 0 and led3.find(k3) is not None, "finished with the key from the file")
        os.remove(p("state"))
        r = P.Signer.recover(o, p("state3"), 0, s.reserve, ledger=led, high_water=hw)
        ok(refused(P.ReserveOnly, r.allocate, "op") and r.allocate("rotate") >= r.first_reserved, "without it: reserved leaves only")

        seed = os.urandom(32)
        F.save_backup(seed, p("b"), PW)
        ok(F.open_backup(p("b"), PW) == seed and seed.hex() not in open(p("b")).read(), "backup seed")
        ok(refused(F.BadKeyFile, F.open_key, p("b"), PW) and refused(F.BadKeyFile, F.open_backup, p("b"), PW + "x"), "backup: wrong kind or passphrase")
        ok(refused(ValueError, F.save_backup, seed[:31], p("x"), PW), "31 bytes")
        ok(not [x for x in os.listdir(d) if x.startswith("tmp")], "nothing left behind")
    print(f"keyfile selftest: {n} checks passed")


if __name__ == "__main__":
    main()
