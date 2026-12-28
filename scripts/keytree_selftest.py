#!/usr/bin/env python3
"""pq/keytree.py: the same tree as WotsKey's own, whatever the number of processes; a damaged, foreign, cut, longer or
missing file is refused; no secret in the file. Usage: python3 scripts/keytree_selftest.py [--time H]   (a few seconds;
--time: how long building and opening a tree of height H takes on this machine)"""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pq import keytree as T  # noqa: E402
from pq import pqsig as P  # noqa: E402

n = 0


def ok(c, what):
    global n
    if not c:
        print("FAILED:", what)
        sys.exit(1)
    n += 1


def bare(k, **kw):
    a = dict(sk_seed=k.sk_seed, pub_seed=k.pub_seed, h=k.h, salt_prf=True, joint=k.joint, fmt=k.fmt)
    return P.WotsKey(**{**a, **kw})


def refused(k, path):
    try:
        T.attach(k, path)
    except T.BadTree:
        return not k.levels
    return False


def main():
    with tempfile.TemporaryDirectory() as d:
        f = os.path.join(d, "tree")
        if "--time" in sys.argv:
            k = T.new_key(int(sys.argv[sys.argv.index("--time") + 1]))
            c, t = sum(os.times()[:4]), time.time()
            T.build(k, f)
            print(f"H={k.h}: built in {time.time() - t:.1f} s, {sum(os.times()[:4]) - c:.1f} s of processor time", end="; ")
            t = time.time()
            T.attach(bare(k), f)
            print(f"opened in {time.time() - t:.2f} s; file {os.path.getsize(f):,} bytes")
            return
        for joint, fmt in ((False, 6), (True, 6), (False, 7)):
            k = P.WotsKey.generate(6, joint=joint, fmt=fmt)
            for w in (1, 3):
                g = T.build(bare(k), f, w)
                ok(g.levels == k.levels, "the same tree")
            o = T.attach(bare(k), f)
            ok(o.levels == k.levels and o.root == k.root and o.auth(37) == k.auth(37), "opened again")
            raw = open(f, "rb").read()
            ok(k.sk_seed not in raw and all(k._sk(i, c) not in raw for i in (0, 63) for c in (0, 63)), "no secret in the file")
            ok(os.stat(f).st_mode & 0o77 == 0, "readable by the owner only")
            ok(raw[17] == (7 if fmt == 7 else joint), "the file says which kind of key")
            for j2, f2 in {(False, 6), (True, 6), (False, 7)} - {(joint, fmt)}:
                ok(refused(bare(k, joint=j2, fmt=f2), f), "the same seeds, another salt mode or format: another key")
            ok(refused(bare(k, sk_seed=os.urandom(32)), f) and refused(bare(k, pub_seed=os.urandom(32)), f), "another key")
            ok(refused(bare(k, h=5), f) and refused(bare(k, h=7), f), "another height")
            for i in (0, 16, 17, 18, 50, 50 + 32 * 63, len(raw) - 1):
                open(f, "wb").write(raw[:i] + bytes([raw[i] ^ 1]) + raw[i + 1:])
                ok(refused(bare(k), f), f"byte {i} changed")
            for bad in (raw[:-1], raw + b"\0", raw[:-32], b"", raw[:40]):
                open(f, "wb").write(bad)
                ok(refused(bare(k), f), f"length {len(bad)}")
            # leaves of somebody else under a MAC that is right (a bug, not an attack): the samples catch it
            other = b"".join(P.WotsKey.generate(6, joint=joint, fmt=fmt).levels[0])
            body = T._body(k, other)
            open(f, "wb").write(body + T._mac(k, body))
            ok(refused(bare(k), f), "leaves that are not this key's")
            body = T._body(k, raw[len(T.MAGIC) + 34:][:32] + other[32:])
            open(f, "wb").write(body + T._mac(k, body))
            ok(refused(bare(k), f), "leaf 0 is right and the others are not")          # missed once in 260,000 runs
            ok(T._mac(bare(k, sk_seed=os.urandom(32)), body) != T._mac(k, body), "the MAC needs the secret")
            os.remove(f)
            ok(refused(bare(k), f), "no file")
    print(f"keytree selftest: {n} checks passed")


if __name__ == "__main__":
    main()
