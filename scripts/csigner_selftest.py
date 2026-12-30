#!/usr/bin/env python3
"""csigner/ (EXPERIMENT, UNREVIEWED, TEST KEYS ONLY): the C signer core against pq/pqsig.py, byte for byte.
Compiles in a temporary directory with $CC (default cc). No compiler: says SKIPPED on its last line and exits 0.
Every question goes to two builds, a plain one and one with the address and undefined-behaviour sanitizers. A third build
(-Os) measures the stack and is searched for secrets left behind; a fourth, with wiping off, shows that the search works.
Usage: python3 scripts/csigner_selftest.py [-v]      # -v: the numbers used in csigner/README-zh.md"""
import json, os, random, shutil, subprocess, sys, tempfile  # noqa: E401
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from eth_hash.auto import keccak  # noqa: E402
from pq import account_v6 as V, hostcheck as HC, pqsig as PQ  # noqa: E402

LABEL = "csigner (experiment, unreviewed, test keys only)"
SRC = os.path.join(ROOT, "csigner")
FLAGS = ["-std=c99", "-pedantic", "-Wall", "-Wextra", "-Werror"]
OK, EKEY, ELEAF, EMODE, ESALT, ETRIES, ETREE, EARG = range(8)
R = random.Random("csigner 2026-12-25")
rb = lambda n=32: bytes(R.getrandbits(8) for _ in range(n))  # noqa: E731
b32 = lambda x: x.to_bytes(32, "big")  # noqa: E731
Z = bytes(32).hex()
VERBOSE = "-v" in sys.argv
cases = []                                                   # (question, expected answer or None, what)


def ask(q, want, what):
    cases.append((q, want, what))


def key(k):
    ask(f"key {k.sk_seed.hex()} {k.pub_seed.hex()} {k.h} {int(k.joint)} {int(k.salt_prf)} {k.target} {k.fmt}", "0", "key")


def chains(k, leaf, m, salt):                                # WotsKey.sign_salted without its tree
    return [PQ._chain(k.pub_seed, leaf, i, k._sk(leaf, i), 0, d) for i, d in enumerate(PQ.digits(PQ.salted(m, salt, PQ._bind(k.fmt, k.pub_seed, leaf))))]


def salt_of(k, leaf, m):
    """The salt search of a plain or a joint key, every step asked of the C code too. Returns the salt."""
    if k.joint:
        d, hs = k.flip_share(leaf, m), rb()
        st = PQ.flip_start(d, hs, k.pub_seed, leaf, m)
        ask(f"share {leaf} {m.hex()}", f"0 {d.hex()}", "flip share")
        ask(f"commit {d.hex()}", f"0 {PQ.flip_commit(d).hex()}", "flip commitment")
        ask(f"flip {d.hex()} {hs.hex()} {k.pub_seed.hex()} {leaf} {m.hex()}", f"0 {b32(st).hex()}", "flip start")
        ask(f"start {m.hex()}", f"{EMODE} {Z}", "a joint key has no salt start of its own")
    else:
        hs, st = None, k.salt_start(m)
        ask(f"start {m.hex()}", f"0 {b32(st).hex()}", "salt start")
        ask(f"share {leaf} {m.hex()}", f"{EMODE} {Z}", "a plain key has no flip share")
    salt, n = PQ.grind(m, st, k.target, PQ._bind(k.fmt, k.pub_seed, leaf))
    b = f"{k.fmt} {k.pub_seed.hex()} {leaf}"
    ask(f"grind {m.hex()} {b32(st).hex()} {k.target} {n} {b}", f"0 {n} {b32(salt).hex()}", "salt search")
    ask(f"grind {m.hex()} {b32(st).hex()} {k.target} {n - 1} {b}", f"{ETRIES} {n - 1} {b32(salt).hex()}",
        "salt search, one try short: the next candidate")
    ask(f"grind {m.hex()} {b32(salt).hex()} {k.target} 1 {b}", f"0 1 {b32(salt).hex()}", "salt search, going on from there")
    return salt, hs


def verify(pub, root, h, leaf, m, target, proof, want, what, fmt=6):
    if len(proof) < 32 and proof:                            # the driver takes short strings for numbers
        proof = proof + bytes(32)
    ask(f"verify {pub.hex()} {root.hex()} {h} {leaf} {m.hex()} {target} {proof.hex() or '-'} {fmt}", str(int(want)), what)


def keccaks():
    for n in [0, 1, 7, 8, 9, 31, 32, 134, 135, 136, 137, 271, 272, 273, 2084] + [R.randrange(3000) for _ in range(40)]:
        x = rb(n)
        cut = R.randrange(n + 1)
        ask(f"keccak {x[:cut].hex() or '-'} {x[cut:].hex() or '-'}", "0 " + keccak(x).hex(), f"keccak of {n} bytes")


def vectors(fmt=6):
    keys = {h: PQ.WotsKey.test(f"wotsc-vector-{h}", h, fmt) for h in ((1, 4, 8) if fmt == 6 else (1, 4, 8, 9))}
    b = lambda v, f: bytes.fromhex(v[f][2:])  # noqa: E731
    vs = json.load(open(os.path.join(ROOT, "test", "fixtures", "wotsc.json" if fmt == 6 else "wotsc7.json")))
    signed = 0
    for v in vs:
        p, m = b(v, "proof"), b(v, "digest")
        verify(b(v, "pubSeed"), b(v, "root"), v["h"], v["leaf"], m, PQ.TARGET, p, v["valid"], "vector: " + v["note"], fmt)
        if v["valid"]:
            verify(b(v, "pubSeed"), b(v, "root"), v["h"], v["leaf"], m, PQ.TARGET, p, False, "a valid vector of the other format", 13 - fmt)
        if v["valid"]:                                       # sign it: the same salt, chain values, path and root
            k = keys[v["h"]]
            key(k)
            assert b(v, "root") == k.root
            ask(f"grind {m.hex()} {Z} {PQ.TARGET} 1000000 {fmt} {k.pub_seed.hex()} {v['leaf']}",
                f"0 {int.from_bytes(p[:32], 'big') + 1} {p[:32].hex()}", "vector: salt")
            ask(f"sign {v['leaf']} {m.hex()} {p[:32].hex()}", "0 " + p[32:32 * 65].hex(), "vector: signature")
            ask(f"build {v['leaf']}", f"0 {k.root.hex()} {p[32 * 65:].hex()}", "vector: root and path")
            signed += 1
    if fmt == 6:                                             # one published key with the production salt start: docs/WOTSC-FORMAT-zh.md 3a
        v = json.load(open(os.path.join(ROOT, "test", "fixtures", "wotsc-sign.json")))
        k, m, p, leaf = PQ.WotsKey(b(v, "skSeed"), b(v, "pubSeed"), v["h"], salt_prf=True), b(v, "digest"), b(v, "proof"), v["leaf"]
        k._build()
        salt, sig, auth = k.sign(leaf, m)
        assert (k.root, k.salt_start(m).to_bytes(32, "big"), k._sk(leaf, 0), b32(salt)) == tuple(b(v, f) for f in ("root", "saltStart", "chainStart0", "salt"))
        assert b32(salt) + b"".join(sig) + b"".join(auth) == p
        verify(k.pub_seed, k.root, v["h"], leaf, m, PQ.TARGET, p, True, "the published signing vector")
        key(k)
        ask(f"sign {leaf} {m.hex()} {p[:32].hex()}", "0 " + p[32:32 * 65].hex(), "the published signing vector: signature")
        ask(f"build {leaf}", f"0 {k.root.hex()} {p[32 * 65:].hex()}", "the published signing vector: root and path")
        signed += 1
    return len(vs), signed


def random_keys(n):
    for i in range(n):
        h, joint = R.randrange(1, 21), i % 2 == 1
        # another digit sum now and then: 520, because a search for 640 takes about a million tries
        if i % 3 == 2:                                       # format 7: plain keys, digit sum 560
            k = PQ.WotsKey(rb(), rb(), h, salt_prf=i % 2 == 0, fmt=7)
        else:
            k = PQ.WotsKey(rb(), rb(), h, salt_prf=joint or i % 4 == 0, joint=joint, target=520 if i % 5 == 4 else 560)
        leaf, m = R.choice([0, (1 << h) - 1, R.randrange(1 << h), R.randrange(1 << h)]), rb()
        key(k)
        salt, _ = salt_of(k, leaf, m)
        sig, pk = chains(k, leaf, m, salt), k.leaf_pk(leaf)
        assert PQ.verify_leaf(k.pub_seed, leaf, m, salt, sig, k.target, k.fmt) == pk
        ask(f"sign {leaf} {m.hex()} {b32(salt).hex()}", "0 " + b"".join(sig).hex(), "signature")
        ask(f"leaf {leaf}", "0 " + pk.hex(), "leaf public key")


def trees():
    for h in range(1, 9):
        for joint, fmt in ((False, 6), (True, 6), (False, 7)):
            k = PQ.WotsKey(rb(), rb(), h, salt_prf=True, joint=joint, fmt=fmt)
            k._build()
            key(k)
            for leaf in sorted({0, (1 << h) - 1, R.randrange(1 << h)})[:3 if h < 7 else 2]:
                m = rb()
                salt, hs = salt_of(k, leaf, m)
                salt, sig, auth = k.sign_salted(leaf, m, salt)
                ask(f"sign {leaf} {m.hex()} {b32(salt).hex()}", "0 " + b"".join(sig).hex(), "tree: signature")
                ask(f"build {leaf}", f"0 {k.root.hex()} {b''.join(auth).hex()}", f"tree: root and path, h={h}")
                p = V.wots_proof(salt, sig, auth)
                verify(k.pub_seed, k.root, h, leaf, m, k.target, p, True, "tree: C verifies", fmt)
                verify(k.pub_seed, k.root, h, leaf, m, k.target, p, False, "the other format", 13 - fmt)
                i = R.randrange(len(p))
                verify(k.pub_seed, k.root, h, leaf, m, k.target, p[:i] + bytes([p[i] ^ 1]) + p[i + 1:], False,
                       "tree: damaged proof", fmt)
                if joint:                                    # what the C code must answer is also what the host accepts
                    d = k.flip_share(leaf, m)
                    assert HC.check(PQ.flip_commit(d), d, hs, k.pub_seed, k.root, h, leaf, leaf, m, salt, sig, auth)
                if h == 4 and leaf == 0:                     # the whole root counts: one random bit of every byte
                    for i in range(32):
                        bad = bytearray(k.root)
                        bad[i] ^= 1 << R.randrange(8)
                        verify(k.pub_seed, bytes(bad), h, leaf, m, k.target, p, False, f"root, byte {i} changed", fmt)
    # a stored state that was damaged: refused, and the 128 bytes of the path stay as they were
    for h, count, leaf in ((25, 1 << 25, 3), (21, 1 << 21, 3), (255, 1 << 31, 3), (32, 0, 3), (0, 0, 0), (4, 17, 3),
                           (4, 1 << 31, 3), (4, 16, 16), (4, 3, 16), (4, 3, (1 << 32) - 2)):
        ask(f"state {h} {count} {leaf}", f"{ETREE} {ETREE} {Z} {'ee' * 128}", f"damaged state {h} {count} {leaf}")
    # high trees over made-up leaves: only the tree code
    for h in (9, 17):
        pub, seed, n = rb(), rb(), 1 << h
        lvls = [[keccak(seed + i.to_bytes(4, "big")) for i in range(n)]]
        while len(lvls[-1]) > 1:
            x = lvls[-1]
            lvls.append([PQ.node(pub, len(lvls), j, x[2 * j], x[2 * j + 1]) for j in range(len(x) // 2)])
        root = lvls[-1][0].hex()
        for leaf in (0, n - 1, R.randrange(n)):
            path = b"".join(lvls[i][(leaf >> i) ^ 1] for i in range(h)).hex()
            ask(f"tree {pub.hex()} {h} {leaf} {n} {seed.hex()}", f"0 0 0 {root} {path}", f"made-up tree, h={h}")
    e = "ee" * 32
    ask(f"tree {pub.hex()} {h} -1 {n} {seed.hex()}", f"0 0 0 {root} {e * h}", "root only")
    ask(f"tree {pub.hex()} {h} 5 {n + 1} {seed.hex()}", f"0 {ETREE} 0 {root} "
        + b"".join(lvls[i][(5 >> i) ^ 1] for i in range(h)).hex(), "one leaf too many is refused and changes nothing")
    ask(f"tree {pub.hex()} {h} 5 {n - 1} {seed.hex()}", f"0 0 {ETREE} {Z} {Z * h}", "one leaf too few")
    ask(f"tree {pub.hex()} 3 8 8 {seed.hex()}", f"{ELEAF} {ETREE} {ETREE} {Z} {e * 3}", "path of a leaf outside the tree")
    ask(f"tree {pub.hex()} 0 0 1 {seed.hex()}", f"{EARG} {ETREE} {ETREE} {Z} ", "h = 0")
    ask(f"tree {pub.hex()} 21 0 1 {seed.hex()}", f"{EARG} {ETREE} {ETREE} {Z} ", "h = 21")


def invalid():
    sk, pub, m = rb(), rb(), rb()
    good = PQ.WotsKey(sk, pub, 4)
    salt, _ = good.grind(m)
    sg = f"{m.hex()} {b32(salt).hex()}"
    S0 = bytes(2048).hex()
    for what, a in (("h = 0", (sk, pub, 0, 0, 0, 560, 6)), ("h = 21", (sk, pub, 21, 0, 0, 560, 6)),
                    ("target 0", (sk, pub, 4, 0, 0, 0, 6)), ("target 960", (sk, pub, 4, 0, 0, 960, 6)),
                    ("equal seeds", (sk, sk, 4, 0, 0, 560, 6)), ("joint = 2", (sk, pub, 4, 2, 0, 560, 6)),
                    ("salt_prf = 2", (sk, pub, 4, 0, 2, 560, 6)), ("no format", (sk, pub, 4, 0, 0, 560, 0)),
                    ("format 5", (sk, pub, 4, 0, 0, 560, 5)), ("format 8", (sk, pub, 4, 0, 0, 560, 8)),
                    ("format 7, joint", (sk, pub, 4, 1, 1, 560, 7)), ("format 7, digit sum 640", (sk, pub, 4, 0, 0, 640, 7)),
                    ("format 7, digit sum 559", (sk, pub, 4, 0, 0, 559, 7))):
        ask("key " + " ".join(x.hex() if isinstance(x, bytes) else str(x) for x in a), str(EKEY), what)
        ask("leaf 0", f"{EKEY} {Z}", what + ": leaf")
        ask(f"sign 0 {sg}", f"{EKEY} {S0}", what + ": sign")
        ask(f"start {m.hex()}", f"{EKEY} {Z}", what + ": start")
        ask(f"share 0 {m.hex()}", f"{EKEY} {Z}", what + ": share")
    key(good)
    for leaf in (16, 17, 1 << 31, (1 << 32) - 1):
        ask(f"leaf {leaf}", f"{ELEAF} {Z}", "leaf outside the tree")
        ask(f"sign {leaf} {sg}", f"{ELEAF} {S0}", "sign outside the tree")
    for s in (salt + 1, 0):                                  # 0: whatever it is, the sum is checked here, not assumed
        if PQ.digit_sum(PQ.salted(m, s)) != 560:
            ask(f"sign 3 {m.hex()} {b32(s).hex()}", f"{ESALT} {S0}", "salt that does not fit")
    for d in (559, 561):
        s = PQ.grind(m, 0, d)[0]
        ask(f"sign 3 {m.hex()} {b32(s).hex()}", f"{ESALT} {S0}", f"digit sum {d}")
    for t in (0, 960):
        ask(f"grind {m.hex()} {Z} {t} 5 6 {Z} 0", f"{EARG} 0 {Z}", f"search for sum {t}")
    ask(f"grind {m.hex()} {Z} 560 0 6 {Z} 0", f"{ETRIES} 0 {Z}", "no tries allowed")
    for f in (0, 5, 8, 255):
        ask(f"grind {m.hex()} {Z} 560 5 {f} {Z} 0", f"{EARG} 0 {Z}", f"search under format {f}")
        gs, gg, ga = PQ.WotsKey.test("wotsc-vector-1", 1).sign(0, m)
        gk = PQ.WotsKey.test("wotsc-vector-1", 1)
        verify(gk.pub_seed, gk.root, 1, 0, m, 560, V.wots_proof(gs, gg, ga), False, f"verify under format {f}", f)
    # the salt is a 256-bit counter: carries, and the wrap to 0. Digests whose search really passes the carry
    for st in (2 ** 8 - 2, 2 ** 32 - 2, 2 ** 64 - 2, 2 ** 128 - 2, 2 ** 256 - 2):
        s, n = PQ.grind(m, st)
        assert n > 2, "pick another digest: this search ends before the carry"
        ask(f"grind {m.hex()} {b32(st).hex()} 560 {n} 6 {Z} 0", f"0 {n} {b32(s).hex()}", f"carry at {st:#x}")
    # digit sum 640 (PqAccountT640). The whole search takes about 1.4 million tries, so it starts 5 before a known salt
    t = PQ.WotsKey(sk, pub, 4, target=640)
    m640, s = keccak(b"csigner digit sum 640"), 0x28b170
    assert PQ.grind(m640, s - 5, 640) == (s, 6)
    key(t)
    ask(f"grind {m640.hex()} {b32(s - 5).hex()} 640 9 6 {Z} 0", f"0 6 {b32(s).hex()}", "digit sum 640: salt")
    ask(f"sign 9 {m640.hex()} {b32(s).hex()}", "0 " + b"".join(chains(t, 9, m640, s)).hex(), "digit sum 640: signature")
    # the flag makes another key out of the same seed
    j = PQ.WotsKey(sk, pub, 4, joint=True)
    assert j.leaf_pk(3) != good.leaf_pk(3)
    ask("leaf 3", "0 " + good.leaf_pk(3).hex(), "same seed, plain")
    f7 = PQ.WotsKey(sk, pub, 4, fmt=7)
    key(f7)
    ask("leaf 3", "0 " + f7.leaf_pk(3).hex(), "same seed, format 7")
    assert len({x.leaf_pk(3) for x in (good, j, f7)}) == 3
    ask(f"sign 3 {m.hex()} {b32(salt).hex()}", f"{ESALT} {S0}", "a format 6 salt under format 7")
    s7 = {PQ.grind(m, 0, 560, PQ.bind7(pub, x))[0] for x in range(4)}
    assert len(s7) == 4
    for s in s7 - {PQ.grind(m, 0, 560, PQ.bind7(pub, 3))[0]}:
        ask(f"sign 3 {m.hex()} {b32(s).hex()}", f"{ESALT} {S0}", "the salt of another leaf")
    key(j)
    ask("leaf 3", "0 " + j.leaf_pk(3).hex(), "same seed, joint")
    ask(f"share 16 {m.hex()}", f"{ELEAF} {Z}", "share outside the tree")


def run(cc, d, name, extra, qs):
    exe = os.path.join(d, name)
    r = subprocess.run([cc, *FLAGS, *extra, "-o", exe, os.path.join(SRC, "wotsc.c"), os.path.join(SRC, "driver.c"),
                        "-lpthread"], capture_output=True, text=True)
    assert r.returncode == 0, f"{name}: does not compile\n{r.stderr[-3000:]}"
    r = subprocess.run([exe], input="\n".join(qs) + "\n", capture_output=True, text=True)
    assert r.returncode == 0, f"{name}: exit {r.returncode}\n{r.stderr[-3000:]}"
    out = r.stdout.split("\n")[:-1]
    assert len(out) == len(qs), f"{name}: {len(out)} answers to {len(qs)} questions\n{r.stderr[-2000:]}"
    return out


def compare(name, out):
    bad = [(w, q[:90], e[:90], a[:90]) for (q, e, w), a in zip(cases, out) if a != e]
    assert not bad, f"{name}: {len(bad)} wrong answers, first: {bad[0]}"


def costs(cc, d):
    """Permutations per operation, from the counter in the C code."""
    qs, m = [], rb()
    for joint, fmt in ((0, 6), (1, 6), (0, 7)):
        k = PQ.WotsKey(rb(), rb(), 8, salt_prf=True, joint=bool(joint), fmt=fmt)
        salt, _ = PQ.grind(m, 7, 560, PQ._bind(fmt, k.pub_seed, 1))
        s = b32(salt).hex()
        proof = salt.to_bytes(32, "big") + b"".join(chains(k, 1, m, salt)) + bytes(32 * 8)
        qs += [f"key {k.sk_seed.hex()} {k.pub_seed.hex()} 8 {joint} 1 560 {fmt}", "count", "leaf 1", "count",
               f"sign 1 {m.hex()} {s}", "count",
               f"verify {k.pub_seed.hex()} {k.pub_seed.hex()} 8 1 {m.hex()} 560 {proof.hex()} {fmt}", "count",
               "build 0", "count"]
    a = [int(x) for x, q in zip(run(cc, d, "count", ["-O2", "-DWC_COUNT"], qs), qs) if q == "count"]
    p, j = a[1:5], a[6:10]
    assert a[11:15] == j, a                                  # format 7: as a joint key, one hash more per leaf
    # leaf: 64 secrets + 64 * 15 steps + 16 blocks of the leaf hash; sign: salted digest + 64 + 560. A joint key: + 1
    assert p[0] == 1040 and j[0] == 1041 and p[1] == 625 and j[1] == 626, (p, j)
    assert p[2] == j[2] == 1 + 400 + 16 + 8 and p[3] == 256 * 1040 + 255 and j[3] == 256 * 1041 + 255, (p, j)
    return p


def stack(cc, d, leak, opt="-Os"):
    """Per call: peak stack, 8-byte pieces of a secret found on it afterwards, and bytes not zero in its deepest 512."""
    k = PQ.WotsKey(rb(), rb(), 8, salt_prf=True)
    j = PQ.WotsKey(k.sk_seed, k.pub_seed, 8, joint=True)
    f = PQ.WotsKey(k.sk_seed, k.pub_seed, 8, salt_prf=True, fmt=7)
    m, leaf = rb(), 77
    salt, _ = PQ.grind(m)
    salt7, _ = f.grind(m, leaf)
    root = rb()
    proof = b32(salt) + b"".join(chains(k, leaf, m, salt)) + rb(32 * 8)

    def secrets(x, all_steps):                               # the seed, and the chain values that stay secret
        out = [x.sk_seed, keccak((b"TAPEOUT-PQ-JOINT-SK-v1" if x.joint else b"TAPEOUT-PQ-FMT7-SK-v1") + x.sk_seed)]
        for i, dg in enumerate(PQ.digits(PQ.salted(m, salt7 if x.fmt == 7 else salt, PQ._bind(x.fmt, x.pub_seed, leaf)))):
            v = x._sk(leaf, i)
            for s in range(PQ.W - 1 if all_steps else dg):
                out.append(v)
                v = PQ._f(x.pub_seed, leaf, i, s, v)
        return {v[i:i + 8] for v in out for i in range(25)}
    kq = lambda x: f"key {x.sk_seed.hex()} {x.pub_seed.hex()} 8 {int(x.joint)} {int(x.salt_prf)} 560 {x.fmt}"  # noqa: E731
    sign, seed = f"T sign {leaf} {m.hex()} {b32(salt).hex()}", {k.sk_seed[i:i + 8] for i in range(25)}
    share = j.flip_share(leaf, m)
    qs = [("nop", "T nop", None), ("", kq(k), None), ("leaf", f"T leaf {leaf}", secrets(k, True)),
          ("sign", sign, secrets(k, False)), ("salt start", f"T start {m.hex()}", seed),
          ("salt search", f"T grind {m.hex()} {b32(salt).hex()} 560 9 6 {k.pub_seed.hex()} {leaf}", None),
          ("verify", f"T verify {k.pub_seed.hex()} {root.hex()} 8 {leaf} {m.hex()} 560 {proof.hex()} 6", None),
          ("", kq(f), None), ("leaf, format 7", f"T leaf {leaf}", secrets(f, True)),
          ("sign, format 7", f"T sign {leaf} {m.hex()} {b32(salt7).hex()}", secrets(f, False)),
          ("salt search, format 7", f"T grind {m.hex()} {b32(salt7).hex()} 560 9 7 {f.pub_seed.hex()} {leaf}", None),
          ("", kq(j), None), ("leaf, joint", f"T leaf {leaf}", secrets(j, True)),
          ("sign, joint", sign, secrets(j, False)),
          ("flip share", f"T share {leaf} {m.hex()}", seed | {share[i:i + 8] for i in range(25)}),
          ("flip commit", f"T commit {share.hex()}", {share[i:i + 8] for i in range(25)}),
          ("flip start", f"T flip {share.hex()} {root.hex()} {k.pub_seed.hex()} {leaf} {m.hex()}",
           {share[i:i + 8] for i in range(25)}),
          ("", f"tree {k.pub_seed.hex()} 8 3 127 {root.hex()}", None), ("tree push", f"T push {root.hex()}", None)]
    out = run(cc, d, "leak" if leak else "small", [opt] + (["-DWC_NO_WIPE"] if leak else []), [q for _, q, _ in qs])
    size, found, dirty, base = {}, {}, {}, int(out[0].split()[0])
    for (what, q, sec), a in zip(qs, out):
        if q.startswith("T ") and what != "nop":
            size[what] = int(a.split()[0]) - base
            dump = bytes.fromhex(a.split()[1])
            if sec:
                found[what] = sum(dump[i:i + 8] in sec for i in range(len(dump) - 7))
                dirty[what] = sum(b not in (0, 0xA5) for b in dump[:512])           # 0xA5: never written
    return size, found, dirty


def main():
    cc = shutil.which(os.environ.get("CC", "cc"))
    with tempfile.TemporaryDirectory() as d:
        def builds(*flags):
            c = os.path.join(d, "t.c")
            with open(c, "w") as f:
                f.write("int main(void) { return 0; }\n")
            return cc and subprocess.run([cc, *flags, "-o", c + ".out", c], capture_output=True).returncode == 0 \
                and subprocess.run([c + ".out"], capture_output=True).returncode == 0
        if not builds():
            print(f"{LABEL}: SKIPPED, no working C compiler ($CC or cc). Nothing was checked")
            return
        san = ["-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
        keccaks()
        nv, ns = (x + y for x, y in zip(vectors(), vectors(7)))
        random_keys(N)
        trees()
        invalid()
        qs = [q for q, _, _ in cases]
        compare("plain build", run(cc, d, "plain", ["-O2"], qs))
        has_san = builds(*san)
        if has_san:
            compare("sanitizer build", run(cc, d, "san", san, qs))
        cost = costs(cc, d)
        # no heap, no system calls, no writable static data: what the object file asks for and holds
        o = os.path.join(d, "wotsc.o")
        subprocess.run([cc, *FLAGS, "-Os", "-c", "-o", o, os.path.join(SRC, "wotsc.c")], check=True)
        # a compiler without the noinline attribute must be refused, not get a burn_stack that may be inlined
        r = subprocess.run([cc, "-std=c99", "-U__GNUC__", "-ffreestanding", "-c", "-o", o + "x", os.path.join(SRC, "wotsc.c")],
                           capture_output=True, text=True)
        assert r.returncode and "NOINLINE" in r.stderr, "a compiler without noinline is accepted"
        if shutil.which("nm"):
            syms = [x.split()[-2:] for x in subprocess.run(["nm", o], capture_output=True, text=True,
                                                           check=True).stdout.splitlines() if x.strip()]
            need = {n.lstrip("_") for t, n in syms if t == "U"} - {"memcpy", "memset", "memmove", "bzero", "stack_chk_fail",
                                                                  "stack_chk_guard"}
            assert not need, f"wotsc.c needs {need}"
            assert not [n for t, n in syms if t in "bBdDC"], f"writable static data: {syms}"
        sizes = {}
        for opt in ("-Os", "-O2"):
            size, found, dirty = stack(cc, d, False, opt)
            assert not any(found.values()), f"{opt}: secrets left on the stack: {found}"
            _, leaks, bare = stack(cc, d, True, opt)
            assert leaks["leaf"] and leaks["sign"] and leaks["flip share"], \
                f"{opt}: the stack search finds nothing even without wiping: {leaks}"
            # Keccak spills MIXED words, which that search cannot recognise. So: the deepest 512 bytes a call wrote must be
            # zero afterwards (32 bytes of grace for a return address), or burn_stack is too small for this compiler
            assert max(dirty.values()) <= 32 < min(bare.values()), f"{opt}: burn_stack is too small: {dirty}, without: {bare}"
            sizes[opt] = size
        if VERBOSE:
            print("permutations: leaf {}, sign {}, verify {} (h=8), tree h=8 {}".format(*cost))
            print("stack, this host:", sizes)
            print("secret pieces on the stack with wiping off:", leaks)
            print("bytes not zero in the deepest 512, with wiping:", dirty, "without:", bare)
        print(f"{LABEL}: {len(cases)} questions, C and pq/pqsig.py agree: {nv} published vectors ({ns} signed again), "
              f"{N} random keys (formats 6 and 7, plain and joint-salt), trees of height 1-8, invalid inputs; "
              + ("address and undefined-behaviour sanitizers clean" if has_san else "sanitizer run SKIPPED (not available)")
              + f"; at most {max(max(s.values()) for s in sizes.values())} bytes of stack here, no 8-byte piece of a secret found on it afterwards")


N = 300
if __name__ == "__main__":
    main()
