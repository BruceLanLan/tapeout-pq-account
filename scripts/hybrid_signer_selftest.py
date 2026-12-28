#!/usr/bin/env python3
"""pq/hybrid.py HybridSigner (combined WOTS+C AND ML-DSA-65 primary key): the wallet-side rule the verifier cannot
check on chain. Every refusal is checked to leave the leaf unsigned in the state file. Local only (OpenSSL >= 3.5
for ML-DSA-65); the node-side check of the bytes is part 7 of scripts/xlayer_pqc_testnet.py.
Usage: python3 scripts/hybrid_signer_selftest.py   (exit 0 = passed)
"""
import os
import sys
import tempfile
import time
import warnings

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
from pq import account_v6 as V  # noqa: E402
from pq import hybrid as HY  # noqa: E402
from pq import pqsig as PQ  # noqa: E402
from xlayer_pqc_testnet import MlDsa65, flip  # noqa: E402

warnings.simplefilter("ignore")
ok = 0
CID, ACCT, VER, OTHER = 1952, "0x" + "ab" * 20, "0x" + "11" * 20, "0x" + "22" * 20
VU = int(time.time()) + 86400


def check(cond, what):
    global ok
    if not cond:
        raise SystemExit(f"FAIL: {what}")
    ok += 1
    print(f"ok  {what}")


def refused(fn, exc, what):
    try:
        fn()
    except exc as e:
        check(True, f"{what} ({type(e).__name__})")
        return
    check(False, what)


def unsigned(hs, leaf):
    st = PQ.Signer(hs.s.key, hs.s.path, high_water=hs.s.high_water)       # re-read the file from disk
    return st.used.get(leaf, {}).get("digest") is None


def op(leaf, **kw):
    a = dict(target=ACCT if kw.get("rotate") else "0x" + "cd" * 20, value=0, call_gas=100_000, data=b"",
             verifier=VER)
    a.update({k: v for k, v in kw.items() if k != "rotate"})
    return V.ExecOp(CID, ACCT, 0, leaf, VU, a["target"], a["value"], a["call_gas"], a["data"],
                    max_nonce=a.get("max_nonce"), verifier=a["verifier"])


def parse(proof, h):
    n = int.from_bytes(proof[:2], "big")
    pk, sig = proof[2:2 + n], proof[2 + n:]
    leaf, salt = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big")
    ch = [sig[64 + 32 * i:96 + 32 * i] for i in range(64)]
    au = [sig[64 + 32 * 64 + 32 * i:96 + 32 * 64 + 32 * i] for i in range(h)]
    return pk, leaf, salt, ch, au, sig[64 + 32 * (64 + h):]


def main():
    d = tempfile.mkdtemp(prefix="hyb-signer-")
    ledger = PQ.KeyLedger.create(os.path.join(d, "keys.jsonl"))
    hw = PQ.FileHighWater.create(os.path.join(d, "high-water.jsonl"))
    w = PQ.WotsKey(PQ.keccak(b"sk hybrid signer"), PQ.keccak(b"pub hybrid signer"), 4, salt_prf=True)
    w._build()
    ml = MlDsa65("hybrid-signer-selftest")
    hs = HY.HybridSigner.new(w, ml, VER, os.path.join(d, "s.json"), ledger, hw, reserve=2)
    check(hs.pk == w.pub_seed + w.root + ml.pk and hs.key.root == PQ.keccak(bytes.fromhex(VER[2:]) + hs.pk),
          "pk = pubSeed ‖ wotsRoot ‖ mlPk and the on-chain root is keccak(verifier ‖ pk)")

    refused(lambda: hs.pop(CID, ACCT, V.POP_NEW_BACKUP, 1), PQ.BindingMismatch,
            "a backup PoP (POP_NEW_BACKUP) is refused: primary keys only")
    check(0 not in PQ.Signer(w, hs.s.path, high_water=hw).used, "... leaf 0 still unallocated on disk")
    # PoP at leaf 0, built here
    pop = hs.pop(CID, ACCT, V.POP_ROTATE, 1)
    pk, leaf, salt, ch, au, ms = parse(pop, w.h)
    m0 = V.pop_digest(CID, ACCT, V.POP_ROTATE, 1, hs.key)
    check(pk == hs.pk and leaf == 0 and PQ.verify(w.pub_seed, w.root, 0, m0, salt, ch, au) and ml.verify(m0, ms),
          "pop(): leaf 0, WOTS+C half and ML-DSA-65 half both verify over the PoP digest")
    pop2 = hs.pop(CID, ACCT, V.POP_ROTATE, 1)
    check(pop2[:-HY.ML_SIG] == pop[:-HY.ML_SIG] and hs.s.next == 1,
          "the same PoP again: same WOTS half, no new leaf")
    check(pop2[-HY.ML_SIG:] != pop[-HY.ML_SIG:] and ml.verify(m0, pop2[-HY.ML_SIG:]),
          "... its ML-DSA-65 half is new and verifies: the OpenSSL test key signs hedged (FIPS 204 3.4 default), "
          "not deterministic (a property of the ML signer passed in, not checked by HybridSigner)")
    refused(lambda: hs.pop(CID, ACCT, V.POP_ROTATE, 2), PQ.LeafReuse,
            "a second, different PoP on leaf 0 is refused")
    refused(lambda: hs.allocate("pop"), ValueError, "allocate('pop') is refused: PoP only through pop()")

    # operations
    l1 = hs.allocate()
    check(l1 == 1, "next operation leaf = 1 (= the sequence number after the PoP)")
    refused(lambda: hs.sign(l1, None), PQ.BindingMismatch, "a bare digest (no operation fields) is refused")
    check(unsigned(hs, l1), "... leaf 1 still unsigned on disk")
    refused(lambda: hs.sign(l1, op(2)), PQ.BindingMismatch, "an operation naming leaf 2, signed on leaf 1: refused")
    check(unsigned(hs, l1), "... leaf 1 still unsigned on disk")
    refused(lambda: hs.sign(l1, op(l1, verifier=V.ZERO)), PQ.BindingMismatch,
            "an operation naming verifier ZERO (inline WOTS+C) is refused")
    refused(lambda: hs.sign(l1, op(l1, verifier=OTHER)), PQ.BindingMismatch,
            "an operation naming another verifier is refused")
    check(unsigned(hs, l1), "... leaf 1 still unsigned on disk")
    o2 = op(l1, max_nonce=0)
    refused(lambda: hs.sign(l1, o2), (PQ.LeafReuse, PQ.BindingMismatch, PQ.ReserveOnly),
            "an operation whose maxNonce differs from the one recorded for the leaf is refused")
    # the pqsig hook alone, under the wrapper's own checks
    refused(lambda: hs.s.sign(l1, op(l1, verifier=OTHER).digest(), op=op(l1, verifier=OTHER)), PQ.BindingMismatch,
            "pqsig's own check (ext_verifier) refuses another verifier even without the wrapper")
    check(unsigned(hs, l1), "... leaf 1 still unsigned on disk")
    ro = V.RecoveryOp(CID, ACCT, 0, l1, VU, hs.key, hs.key, backup_verifier=VER) \
        if "backup_verifier" in V.RecoveryOp.__dataclass_fields__ else None
    if ro is not None:
        refused(lambda: hs.sign(l1, ro), PQ.BindingMismatch, "a recovery operation is refused (primary keys only)")

    good = op(l1)
    p1 = hs.sign(l1, good)
    pk, leaf, salt, ch, au, ms = parse(p1, w.h)
    m1 = good.digest()
    check(leaf == l1 == good.leaf and PQ.verify(w.pub_seed, w.root, l1, m1, salt, ch, au) and ml.verify(m1, ms)
          and len(p1) == 2 + 2016 + 32 * (2 + 64 + w.h) + 3309,
          "sign(): WOTS leaf = the operation's leaf; both halves verify; exact verifier layout")
    refused(lambda: hs.sign(l1, op(l1, value=1)), PQ.LeafReuse, "a second, different operation on leaf 1 is refused")
    # stripping (RFC 10073 9.3): the ML half alone is a plain empty-context ML-DSA-65 signature over m. If the same
    # ML key were also registered as a plain ML-DSA key (XLayerMlDsa65Wrapper), the lifted half must not pass there:
    # the digest names the verifier (op) or keccak(verifier ‖ pk) (PoP), so it differs. Rule: never reuse the key.
    WRAP = "0x" + "33" * 20
    plain = V.Key(WRAP, PQ.keccak(bytes.fromhex(WRAP[2:]) + ml.pk), b"\0" * 32)
    check(not ml.verify(op(l1, verifier=WRAP).digest(), ms) and not ml.verify(
          V.pop_digest(CID, ACCT, V.POP_ROTATE, 1, plain), parse(pop, w.h)[5]),
          "the ML-DSA half lifted from an operation / the PoP does not verify for the same fields under a plain "
          "ML-DSA key with the same ML key (stripping)")

    # ML-DSA fault after the WOTS record: nothing released, same WOTS half on retry, no new leaf
    class Bad:
        pk, verify = ml.pk, ml.verify

        @staticmethod
        def sign(m):
            return flip(ml.sign(m), 50)
    l2 = hs.allocate()
    o3 = op(l2)
    hb = HY.HybridSigner.open(w, Bad, VER, hs.s.path, hw)
    refused(lambda: hb.sign(l2, o3), PQ.SignatureFault, "ML-DSA-65 half fails its self-check: nothing released")
    check(not unsigned(hs, l2), "... the WOTS record stays (digest + salt on disk)")
    h2 = HY.HybridSigner.open(w, ml, VER, hs.s.path, hw)
    p3 = h2.sign(l2, o3)
    w1 = parse(p3, w.h)
    check(PQ.verify(w.pub_seed, w.root, l2, o3.digest(), w1[2], w1[3], w1[4]) and h2.s.next == l2 + 1,
          "retry with the real ML-DSA key: valid proof, same leaf, no new leaf")

    # reserved leaves: only a rotate self-call naming the combined verifier
    while h2.s.next < h2.s.first_reserved:
        lx = h2.allocate()
        h2.sign(lx, op(lx))
    refused(lambda: h2.allocate("op"), PQ.ReserveOnly, "normal leaves used up: an ordinary operation is refused")
    lr = h2.allocate("rotate")
    nk = V.Key.ext(VER, b"\x01" * 4048)
    rot = op(lr, rotate=True, data=V.rotate_data(nk, b"\x02" * 10), call_gas=500_000)
    refused(lambda: h2.sign(lr, op(lr, rotate=True, data=V.rotate_data(nk, b"\x02" * 10), call_gas=500_000,
                                   verifier=V.ZERO)),
            PQ.BindingMismatch, "reserved leaf: a rotate naming verifier ZERO is refused")
    refused(lambda: h2.sign(lr, op(lr, data=b"\x00" * 4)), PQ.ReserveOnly,
            "reserved leaf: a call that is not a rotate self-call is refused")
    check(unsigned(h2, lr), "... reserved leaf still unsigned on disk")
    pr = h2.sign(lr, rot)
    check(parse(pr, w.h)[1] == lr >= h2.s.first_reserved, "reserved leaf signs the rotate self-call")

    # lost state: recover() on the inner tree, reserved leaves only, rotate self-call naming the combined verifier
    w3 = PQ.WotsKey(PQ.keccak(b"sk hybrid recover"), PQ.keccak(b"pub hybrid recover"), 4, salt_prf=True)
    w3._build()
    p3 = os.path.join(d, "r.json")
    h3 = HY.HybridSigner.new(w3, ml, VER, p3, ledger, hw, reserve=2)
    h3.pop(CID, ACCT, V.POP_ROTATE, 1)
    for _ in range(2):
        lx = h3.allocate()
        h3.sign(lx, op(lx))
    os.remove(p3)                                              # the state file is lost; chain nonce is 3
    refused(lambda: HY.HybridSigner.new(w3, ml, VER, p3, ledger, hw, reserve=2), (PQ.KeyReuse, PQ.StateLost),
            "lost state: starting the tree again at leaf 0 is refused")
    h4 = HY.HybridSigner.recover(w3, ml, VER, os.path.join(d, "r2.json"), 3, 2, ledger, hw)
    refused(lambda: h4.allocate("op"), PQ.ReserveOnly, "recovered state: an ordinary operation is refused")
    lr4 = h4.allocate("rotate")
    check(lr4 >= h4.s.first_reserved and lr4 >= 3, f"recovered state hands out reserved leaf {lr4} (>= chain nonce 3)")
    rot4 = op(lr4, rotate=True, data=V.rotate_data(nk, b"\x02" * 10), call_gas=500_000)
    refused(lambda: h4.sign(lr4, op(lr4, rotate=True, data=V.rotate_data(nk, b"\x02" * 10), call_gas=500_000,
                                    verifier=OTHER)),
            PQ.BindingMismatch, "recovered state: a rotate naming another verifier is refused")
    check(unsigned(h4, lr4), "... reserved leaf still unsigned on disk")
    pr4 = parse(h4.sign(lr4, rot4), w3.h)
    check(pr4[1] == lr4 and PQ.verify(w3.pub_seed, w3.root, lr4, rot4.digest(), pr4[2], pr4[3], pr4[4])
          and ml.verify(rot4.digest(), pr4[5]), "recovered state signs the rotate self-call; both halves verify")

    # backup role: signs initiateRecovery (RecoveryOp naming this verifier as backup_verifier) and its own PoP only
    w5 = PQ.WotsKey(PQ.keccak(b"sk hybrid backup"), PQ.keccak(b"pub hybrid backup"), 4, salt_prf=True)
    w5._build()
    hb5 = HY.HybridSigner.new(w5, ml, VER, os.path.join(d, "b.json"), ledger, hw, reserve=2, role="backup")
    check(hb5.s.reserve == 0 and hb5.role == "backup", "backup role: created with reserve 0 whatever was passed")
    refused(lambda: hb5.pop(CID, ACCT, V.POP_ROTATE, 1), PQ.BindingMismatch, "backup role: a rotate PoP is refused")
    refused(lambda: hb5.pop(CID, ACCT, V.POP_RECOVER, 1), PQ.BindingMismatch,
            "backup role: a new-primary PoP is refused")
    check(0 not in PQ.Signer(w5, hb5.s.path, high_water=hw).used, "... leaf 0 still unallocated on disk")
    bpop = parse(hb5.pop(CID, ACCT, V.POP_NEW_BACKUP, 1), w5.h)
    mb = V.pop_digest(CID, ACCT, V.POP_NEW_BACKUP, 1, hb5.key)
    check(bpop[1] == 0 and PQ.verify(w5.pub_seed, w5.root, 0, mb, bpop[2], bpop[3], bpop[4]) and ml.verify(mb, bpop[5]),
          "backup role: POP_NEW_BACKUP at leaf 0, both halves verify")
    lb5 = hb5.allocate()
    k_new, nb_new = V.Key.ext(VER, b"\x05" * 2016), V.Key.ext(VER, b"\x06" * 2016)
    refused(lambda: hb5.sign(lb5, op(lb5)), PQ.BindingMismatch, "backup role: an execute is refused")
    refused(lambda: hb5.sign(lb5, V.RecoveryOp(CID, ACCT, 0, lb5, VU, k_new, nb_new)), PQ.BindingMismatch,
            "backup role: a recovery naming backup_verifier ZERO is refused")
    refused(lambda: hb5.sign(lb5, V.RecoveryOp(CID, ACCT, 0, lb5, VU, k_new, nb_new, backup_verifier=OTHER)),
            PQ.BindingMismatch, "backup role: a recovery naming another backup_verifier is refused")
    refused(lambda: hb5.sign(lb5, V.RecoveryOp(CID, ACCT, 0, lb5 + 1, VU, k_new, nb_new, backup_verifier=VER)),
            PQ.BindingMismatch, "backup role: a recovery naming another leaf is refused")
    check(unsigned(hb5, lb5), "... backup leaf still unsigned on disk")
    rop5 = V.RecoveryOp(CID, ACCT, 0, lb5, VU, k_new, nb_new, backup_verifier=VER)
    pr5 = parse(hb5.sign(lb5, rop5), w5.h)
    check(pr5[1] == lb5 and PQ.verify(w5.pub_seed, w5.root, lb5, rop5.digest(), pr5[2], pr5[3], pr5[4])
          and ml.verify(rop5.digest(), pr5[5]), "backup role: initiateRecovery signed on its leaf, both halves verify")
    refused(lambda: hb5.sign(lb5, V.RecoveryOp(CID, ACCT, 0, lb5, VU, nb_new, k_new, backup_verifier=VER)),
            PQ.LeafReuse, "backup role: a second, different recovery on the same leaf is refused")
    refused(lambda: hs.sign(1, rop5), PQ.BindingMismatch, "primary role still refuses a recovery operation")

    # 2026-12-17 (review F8): replace() on a backup tree would allocate a leaf with maxNonce < leaf that no
    # RecoveryOp can ever sign; it is refused and nothing is allocated
    nxt5 = PQ.Signer(w5, hb5.s.path, high_water=hw).next
    refused(lambda: hb5.replace(lb5), PQ.BindingMismatch, "backup role: replace() is refused")
    check(PQ.Signer(w5, hb5.s.path, high_water=hw).next == nxt5, "... no leaf allocated on disk")

    # 2026-12-17 (review F7): open() checks the role against the ledger entry, or the state's reserve without one
    refused(lambda: HY.HybridSigner.open(w5, ml, VER, hb5.s.path, hw), ValueError,
            "open(): a backup tree (reserve 0) opened as a primary is refused without a ledger")
    refused(lambda: HY.HybridSigner.open(w5, ml, VER, hb5.s.path, hw, ledger=ledger), ValueError,
            "open(): a backup tree opened as a primary is refused by the ledger entry")
    refused(lambda: HY.HybridSigner.open(w, ml, VER, hs.s.path, hw, role="backup"), ValueError,
            "open(): a primary tree opened as a backup is refused without a ledger (reserve 2)")
    refused(lambda: HY.HybridSigner.open(w, ml, VER, hs.s.path, hw, role="backup", ledger=ledger), ValueError,
            "open(): a primary tree opened as a backup is refused by the ledger entry")
    check(PQ.Signer(w5, hb5.s.path, high_water=hw).next == nxt5, "... the refused opens allocated nothing")
    ob5 = HY.HybridSigner.open(w5, ml, VER, hb5.s.path, hw, role="backup", ledger=ledger)
    check(ob5.role == "backup" and HY.HybridSigner.open(w5, ml, VER, hb5.s.path, hw, role="backup").role == "backup"
          and HY.HybridSigner.open(w, ml, VER, hs.s.path, hw, ledger=ledger).role == "primary",
          "open(): the recorded role opens, with and without the ledger")
    w7 = PQ.WotsKey(PQ.keccak(b"sk hybrid primary r0"), PQ.keccak(b"pub hybrid primary r0"), 4, salt_prf=True)
    w7._build()
    p7 = os.path.join(d, "s7.json")
    HY.HybridSigner.new(w7, ml, VER, p7, ledger, hw, reserve=0)
    refused(lambda: HY.HybridSigner.open(w7, ml, VER, p7, hw, role="backup", ledger=ledger), ValueError,
            "open(): a PRIMARY tree created with reserve 0 is refused as a backup by the ledger entry")
    refused(lambda: HY.HybridSigner.open(w7, ml, VER, p7, hw), ValueError,
            "open(): ... and needs the ledger to open as a primary (reserve 0 alone reads as a backup)")
    h7 = HY.HybridSigner.open(w7, ml, VER, p7, hw, ledger=ledger)
    check(h7.role == "primary", "open(): ... with the ledger it opens as a primary")
    l7 = h7.allocate()
    h7.sign(l7, op(l7))
    lr7, mn7 = h7.replace(l7)
    o7 = op(lr7, max_nonce=mn7, value=1)
    check(lr7 == l7 + 1 and mn7 == l7 and parse(h7.sign(lr7, o7), w7.h)[1] == lr7,
          "primary role: replace() still works (new leaf, maxNonce = the old leaf, signs the replacement)")
    other = PQ.KeyLedger.create(os.path.join(d, "other-keys.jsonl"))
    refused(lambda: HY.HybridSigner.open(w, ml, VER, hs.s.path, hw, ledger=other), ValueError,
            "open(): a ledger with no entry for the key is refused (role cannot be checked)")

    # 2026-12-15 (found by hybrid_kill_stress.py): a second signer open on the same state, which has not seen leaf 0
    # taken, re-reads the file in pop() and signs the same PoP on leaf 0 instead of allocating leaf 1 and failing
    w6 = PQ.WotsKey(PQ.keccak(b"sk hybrid pop race"), PQ.keccak(b"pub hybrid pop race"), 4, salt_prf=True)
    w6._build()
    p6 = os.path.join(d, "s6.json")
    h6a = HY.HybridSigner.new(w6, ml, VER, p6, ledger, hw, reserve=2)
    h6b = HY.HybridSigner.open(w6, ml, VER, p6, hw)
    pa = h6a.pop(CID, ACCT, V.POP_ROTATE, 1)
    pb = h6b.pop(CID, ACCT, V.POP_ROTATE, 1)
    check(pa[:-HY.ML_SIG] == pb[:-HY.ML_SIG] and PQ.Signer(w6, p6, high_water=hw).next == 1,
          "pop() from a second signer opened before leaf 0 was taken: same WOTS half on leaf 0, no leaf 1 spent")

    # 2026-12-22, gaps of the 2026-12-17 stress review, as fixed sequences (no kills, no timers)
    def tree(tag, reserve=2):
        k = PQ.WotsKey(PQ.keccak(b"sk " + tag), PQ.keccak(b"pub " + tag), 4, salt_prf=True)
        k._build()
        path = os.path.join(d, tag.decode() + ".json")
        return k, path, HY.HybridSigner.new(k, ml, VER, path, ledger, hw, reserve=reserve)

    def rot(leaf, tag):
        return op(leaf, rotate=True, data=V.rotate_data(V.Key.ext(VER, tag * 100), b"\x02" * 10), call_gas=500_000)

    def uop(leaf, **kw):
        a = dict(max_nonce=None, verifier=VER, call_data=b"\x01")
        a.update(kw)
        return V.UserOpIntent(CID, "0x" + "ee" * 20, ACCT, 0, leaf, VU, V.Caps(300_000, 200_000, 60_000, 10**9, 10**11),
                              "0x" + "cd" * 20, 0, 100_000, a["call_data"], max_nonce=a["max_nonce"],
                              verifier=a["verifier"])

    # (a) the ORIGINAL state spends a reserved leaf (rotation fallback), then the device is lost: recover() must
    # skip that leaf. Tree of 16 leaves, reserved 14 and 15
    w8, p8, h8 = tree(b"hybrid spent")
    h8.pop(CID, ACCT, V.POP_ROTATE, 1)
    burned8 = [h8.allocate() for _ in range(h8.s.first_reserved - h8.s.next)]   # handed out, never signed
    check(burned8 == list(range(1, 14)), "normal leaves 1..13 handed out and never signed (burned)")
    l8 = h8.allocate("rotate")
    pa8 = parse(h8.sign(l8, rot(l8, b"a")), 4)
    check(l8 == 14 and pa8[1] == 14, "original state: its first reserved leaf (14) signs a rotate that does not land")
    os.remove(p8)
    r8 = HY.HybridSigner.recover(w8, ml, VER, os.path.join(d, "spent-r1.json"), 0, 2, ledger, hw)
    l8r = r8.allocate("rotate")
    check(l8r == 15 == r8.s.limit, "recover() after that: reserved leaf 15, not the 14 the original state spent")
    refused(lambda: r8.sign(14, rot(14, b"b")), PQ.LeafReuse,
            "recovered state: another rotate on leaf 14 (spent by the original state) is refused")
    refused(lambda: r8.sign(burned8[-1], op(burned8[-1])), PQ.LeafReuse,
            "recovered state: a burned normal leaf (13) is refused")
    pb8 = parse(r8.sign(l8r, rot(l8r, b"b")), 4)
    check(pb8[1] == 15 and PQ.verify(w8.pub_seed, w8.root, 15, rot(15, b"b").digest(), pb8[2], pb8[3], pb8[4]),
          "recovered state signs its rotate on leaf 15: leaves 14 and 15 carry one message each")
    refused(lambda: r8.sign(l8r, rot(l8r, b"c")), PQ.LeafReuse, "... and a second rotate on leaf 15 is refused")
    os.remove(r8.s.path)
    n8 = ledger.recoveries(w8)
    refused(lambda: HY.HybridSigner.recover(w8, ml, VER, os.path.join(d, "spent-r2.json"), 0, 2, ledger, hw),
            PQ.StateLost, "a second recover(): refused, no reserved leaf is left (use the backup root)")
    check(ledger.recoveries(w8) == n8 == 1 and not os.path.exists(os.path.join(d, "spent-r2.json")),
          "... nothing counted in the ledger, no state file written")
    w9, p9, h9 = tree(b"hybrid spent both")
    h9.pop(CID, ACCT, V.POP_ROTATE, 1)
    for _ in range(h9.s.first_reserved - h9.s.next):
        h9.allocate()
    for t_ in (b"a", b"b"):
        lx = h9.allocate("rotate")
        h9.sign(lx, rot(lx, t_))
    refused(lambda: h9.allocate("rotate"), PQ.LeafReuse, "original state with both reserved leaves spent: used up")
    os.remove(p9)
    refused(lambda: HY.HybridSigner.recover(w9, ml, VER, os.path.join(d, "both-r.json"), 0, 2, ledger, hw),
            PQ.StateLost, "original state spent BOTH reserved leaves, then lost: recover() is refused")
    check(ledger.recoveries(w9) == 0, "... and no recovery is counted")

    # (b) burned leaves. Handed out and never signed: never handed out again, across reopen, until the tree is
    # used up. Burned by a failed WOTS self-check: refused for ever, for the same and for another operation
    w10, p10, h10 = tree(b"hybrid burned")
    h10.pop(CID, ACCT, V.POP_ROTATE, 1)
    dropped = h10.allocate()
    got = []
    hx = HY.HybridSigner.open(w10, ml, VER, p10, hw, ledger=ledger)
    for i in range(3):
        got.append(hx.allocate())
        hx = HY.HybridSigner.open(w10, ml, VER, p10, hw, ledger=ledger)
    check(dropped == 1 and got == [2, 3, 4], "a leaf handed out and never signed (1) is not handed out again")
    lf10 = got[0]
    real_verify = PQ.verify
    PQ.verify = lambda *a, **kw: False                                    # a faulty WOTS computation
    try:
        refused(lambda: hx.sign(lf10, op(lf10)), PQ.SignatureFault, "WOTS half fails its self-check: not released")
    finally:
        PQ.verify = real_verify
    hx = HY.HybridSigner.open(w10, ml, VER, p10, hw, ledger=ledger)
    check(PQ.Signer(w10, p10, high_water=hw).used[lf10].get("burned") is True, "... the leaf is burned on disk")
    refused(lambda: hx.sign(lf10, op(lf10)), PQ.SignatureFault, "burned leaf: the same operation again is refused")
    refused(lambda: hx.sign(lf10, op(lf10, value=5)), PQ.SignatureFault, "burned leaf: another operation is refused")
    refused(lambda: hx.sign(lf10, uop(lf10)), PQ.SignatureFault, "burned leaf: a UserOpIntent is refused")
    lr10, mn10 = hx.replace(lf10)
    check(lr10 == 5 and mn10 == lf10 and parse(hx.sign(lr10, op(lr10, max_nonce=mn10)), 4)[1] == lr10,
          "burned leaf: replace() gives a new leaf (5) with maxNonce = the burned leaf, and that signs")
    rest = []
    while True:
        try:
            rest.append(hx.allocate())
        except PQ.ReserveOnly:
            break
    check(rest == list(range(6, 14)) and not set(rest) & {dropped, lf10},
          "until the normal leaves are used up, neither burned leaf (1, 2) is handed out again")
    check(unsigned(hx, dropped), "... and leaf 1 is still an unsigned record on disk")

    # (c) replace(): the replacement must carry maxNonce = min(old leaf, old maxNonce), exactly
    w11, p11, h11 = tree(b"hybrid replace")
    h11.pop(CID, ACCT, V.POP_ROTATE, 1)
    for _ in range(3):
        h11.allocate()                                                    # so old leaf and new leaf are not neighbours
    lo = h11.allocate()
    h11.sign(lo, op(lo))
    refused(lambda: h11.replace(lo - 1), PQ.LeafReuse, "replace() of a leaf that never signed is refused")
    ln, mn = h11.replace(lo)
    check((lo, ln, mn) == (4, 5, 4), "replace(4): new leaf 5, maxNonce 4 = the old leaf")
    h11.allocate()
    ln2, mn2 = h11.replace(lo)
    check((ln2, mn2) == (7, 4), "replace(4) again: new leaf 7, maxNonce 4")
    for bad_mn, what in ((mn2 + 1, "one above (5)"), (mn2 - 1, "one below (3)"), (None, "the leaf itself (default)")):
        refused(lambda: h11.sign(ln2, op(ln2, max_nonce=bad_mn)), PQ.LeafReuse,
                f"replacement leaf 7: an operation with maxNonce {what} is refused")
        refused(lambda: h11.sign(ln2, uop(ln2, max_nonce=bad_mn)), PQ.LeafReuse,
                f"replacement leaf 7: a UserOpIntent with maxNonce {what} is refused")
    check(unsigned(h11, ln2), "... leaf 7 still unsigned on disk")
    check(parse(h11.sign(ln2, op(ln2, max_nonce=mn2)), 4)[1] == ln2, "... and with maxNonce 4 it signs")
    ln3, mn3 = h11.replace(ln2)                                           # a replacement of a replacement
    check((ln3, mn3) == (8, 4), "replace(7), itself a replacement with maxNonce 4: new leaf 8, maxNonce 4 = "
                                "min(7, 4), not 7")
    refused(lambda: h11.sign(ln3, uop(ln3, max_nonce=ln2)), PQ.LeafReuse,
            "replacement of a replacement: a UserOpIntent with maxNonce = the old leaf (7) is refused")
    pu = parse(h11.sign(ln3, uop(ln3, max_nonce=mn3)), 4)
    check(pu[1] == ln3 and PQ.verify(w11.pub_seed, w11.root, ln3, uop(ln3, max_nonce=mn3).digest(), pu[2], pu[3],
                                     pu[4]) and ml.verify(uop(ln3, max_nonce=mn3).digest(), pu[5]),
          "... with maxNonce 4 the UserOpIntent signs; both halves verify")
    # UserOpIntent: same wallet-side rule as ExecOp
    lu = h11.allocate()
    refused(lambda: h11.sign(lu, uop(lu + 1)), PQ.BindingMismatch, "UserOpIntent naming another leaf is refused")
    refused(lambda: h11.sign(lu, uop(lu, verifier=OTHER)), PQ.BindingMismatch,
            "UserOpIntent naming another verifier is refused")
    refused(lambda: h11.sign(lu, uop(lu, verifier=V.ZERO)), PQ.BindingMismatch,
            "UserOpIntent naming verifier ZERO is refused")
    check(unsigned(h11, lu), "... leaf still unsigned on disk")
    h11.sign(lu, uop(lu))
    refused(lambda: h11.sign(lu, uop(lu, call_data=b"\x02")), PQ.LeafReuse,
            "a second UserOpIntent on a signed leaf is refused")
    refused(lambda: h11.sign(lu, op(lu)), PQ.LeafReuse, "an ExecOp on a leaf that signed a UserOpIntent is refused")
    refused(lambda: h11.sign(lo, uop(lo)), PQ.LeafReuse, "a UserOpIntent on a leaf that signed an ExecOp is refused")

    # the plain signer is unchanged: a non-zero verifier is refused
    w2 = PQ.WotsKey(PQ.keccak(b"sk plain"), PQ.keccak(b"pub plain"), 4, salt_prf=True)
    w2._build()
    sp = PQ.Signer.new(w2, os.path.join(d, "p.json"), reserve=2, ledger=ledger, high_water=hw)
    lp = sp.allocate()
    o4 = op(lp)
    refused(lambda: sp.sign(lp, o4.digest(), op=o4), PQ.BindingMismatch,
            "plain Signer (no ext_verifier) still refuses an operation naming a non-zero verifier")
    o5 = op(lp, verifier=V.ZERO)
    sp.sign(lp, o5.digest(), op=o5)
    check(True, "... and still signs an inline WOTS+C operation (verifier ZERO)")
    refused(lambda: HY.HybridSigner.new(w, ml, VER, os.path.join(d, "again.json"), ledger, hw, reserve=2),
            (PQ.KeyReuse, PQ.StateLost), "the same WOTS tree started again for another combined key is refused")
    print(f"hybrid signer selftest: {ok} checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
