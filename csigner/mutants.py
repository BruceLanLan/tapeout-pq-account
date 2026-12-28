#!/usr/bin/env python3
"""EXPERIMENT, UNREVIEWED, TEST KEYS ONLY. Broken copies of wotsc.c (in a temporary directory), each must be caught by the
questions of scripts/csigner_selftest.py. Not run by the self-test. Usage: python3 csigner/mutants.py [part of a name ...]   (four at a time)"""
import multiprocessing, os, shutil, sys, tempfile  # noqa: E401
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
import csigner_selftest as T  # noqa: E402
src = T.SRC
code = open(os.path.join(src, "wotsc.c")).read()
M = [
    ("leaf high bytes","(uint8_t)(x >> 16)","0"),
    ("carry stops after 8 bytes","for (unsigned i = 32, c = 1; i-- > 0;)","for (unsigned i = 32, c = 1; i-- > 24;)"),
    ("joint flag ignored","if (!k->joint && k->fmt == 6) { copy32(base","if (k->fmt == 6) { copy32(base"),
    ("path node","((t->leaf >> l) ^ 1u)","(t->leaf >> l)"),
    ("digit sum unchecked in sign","if (!e && salted(k->fmt, k->pub_seed, leaf, m, salt, mm) != k->target) e = WC_ESALT;","if (!e) salted(k->fmt, k->pub_seed, leaf, m, salt, mm);"),
    ("sig not cleared","if (e) { zero(sig, WC_SIG_BYTES); return e; }","if (e) return e;"),
    ("one step too many","walk(k->pub_seed, leaf, i, 0, digit(mm, i), x);","walk(k->pub_seed, leaf, i, 0, digit(mm, i) + 1, x);"),
    ("equal seeds allowed","return equal32(k->sk_seed, k->pub_seed) ? WC_EKEY : WC_OK;","return WC_OK;"),
    ("shares swapped","wc_update(&s, share, 32);\n    wc_update(&s, host_share, 32);","wc_update(&s, host_share, 32);\n    wc_update(&s, share, 32);"),
    ("sha3 padding","s->a[s->pos >> 3] ^= (uint64_t)1 <<","s->a[s->pos >> 3] ^= (uint64_t)6 <<"),
    ("one try too many","n < max_tries","n <= max_tries"),
    ("full tree accepts more","if (!tree_ok(t) || pos >> t->h) return","if (!tree_ok(t)) return"),
    ("missing leaves accepted","if (t->count >> t->h) { e","if (t->h) { e"),
    ("verify skips the sum","if (salted(fmt, pub_seed, leaf, m, proof, mm) != target) return 0;","if (salted(fmt, pub_seed, leaf, m, proof, mm) > target + 5000u) return 0;"),
    ("verify skips the length"," || proof_len != 32u * (1 + WC_LEN + h)"," || proof_len < 32"),
    ("leaf range","leaf >> k->h ? WC_ELEAF : WC_OK","leaf >> k->h > 0xfffffffeu ? WC_ELEAF : WC_OK"),
    ("burn area too small","uint8_t b[640];","uint8_t b[64];"),
    ("stored h unchecked","t->h >= 1 && t->h <= WC_MAX_H &&","t->h >= 1 && t->h < 32 &&"),
    ("stored count unchecked","t->count <= (uint32_t)1 << t->h","1"),
    ("stored leaf unchecked","(t->leaf == WC_NO_LEAF || !(t->leaf >> t->h))","1"),
    ("next candidate lost","if (e == WC_EARG) zero(salt, 32);","if (e) zero(salt, 32);"),
    ("root: byte 0 not compared","for (unsigned i = 0; i < 32; i++) d |=","for (unsigned i = 1; i < 32; i++) d |="),
    ("root: last byte not compared","for (unsigned i = 0; i < 32; i++) d |=","for (unsigned i = 0; i < 31; i++) d |="),
    ("no burn in flip start","    wc_final(&s, start);\n    burn_stack();\n}","    wc_final(&s, start);\n}"),
    ("format 7: secrets of format 6","if (!k->joint && k->fmt == 6) {","if (!k->joint) {"),
    ("format 7: seed not bound","        wc_update(&s, pub_seed, 32);\n        wc_update(&s, b, 4);\n    }","        (void)pub_seed; wc_update(&s, m, 32);\n        wc_update(&s, b, 4);\n    }"),
    ("format 7: leaf not bound","        u32be(b, leaf);\n        wc_update(&s, pub_seed, 32);","        (void)leaf; u32be(b, 0);\n        wc_update(&s, pub_seed, 32);"),
    ("format 7: leaf cut to a byte","        u32be(b, leaf);\n        wc_update(&s, pub_seed, 32);","        u32be(b, leaf & 255);\n        wc_update(&s, pub_seed, 32);"),
    ("format 7: joint allowed","(k->fmt != 7 || k->joint || k->target != 560)","(k->fmt != 7 || k->target != 560)"),
    ("format 7: other sums allowed","(k->fmt != 7 || k->joint || k->target != 560)","(k->fmt != 7 || k->joint)"),
    ("unknown format signs","if (k->fmt != 6 && (k->fmt != 7 ||","if (k->fmt == 7 && (0 ||"),
    ("unknown format searched","int e = (fmt != 6 && fmt != 7) ||","int e ="),
    ("unknown format verified","if ((fmt != 6 && fmt != 7) || h < 1","if (h < 1"),
    ("base not wiped (leaf and sign)","    wc_wipe(base, sizeof base);\n",""),
]
T.keccaks(); T.vectors(); T.vectors(7); T.random_keys(60); T.trees(); T.invalid()  # noqa: E702
qs = [q for q, _, _ in T.cases]


def one(m):
    """Its own process, so its own copy of the source."""
    name, a, b = m
    with tempfile.TemporaryDirectory() as d:
        T.SRC = d
        for f in ("wotsc.h", "driver.c"):
            shutil.copy(os.path.join(src, f), d)
        with open(os.path.join(d, "wotsc.c"), "w") as f:
            f.write(code.replace(a, b))
        try:
            T.compare(name, T.run("cc", d, "mut", ["-O2"], qs))
            _, found, dirty = T.stack("cc", d, False)
            assert not any(found.values()) and max(dirty.values()) <= 32, "stack"
            return "MISSED " + name
        except AssertionError as e:
            return ("BROKEN " if "does not compile" in str(e) else "caught ") + name


M = [m for m in M if not sys.argv[1:] or any(x in m[0] for x in sys.argv[1:])]
gone = [n for n, a, _ in M if a not in code]
if gone:
    sys.exit(f"these do not apply: {gone}")
with multiprocessing.get_context("fork").Pool(4) as pool:
    said = []
    for x in pool.imap(one, [("unchanged", "", "")] + M):
        print(x, flush=True)
        said.append(x)
missed = sum(not x.startswith("caught ") for x in said[1:]) + (said[0] != "MISSED unchanged")
print(f"{len(M)} broken versions, {missed} missed" + ("" if said[0] == "MISSED unchanged" else "; the UNCHANGED source fails"))
sys.exit(bool(missed))
