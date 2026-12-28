#!/usr/bin/env python3
"""Self-test of joint-salt keys: Signer.joint_commit / joint_sign against pq/hostcheck.py, with crashes, copies, rollback,
six processes, recovery, and the host's book. Most of it by a Fable 5.2 agent, 2026-12-23. Test keys, no network.
Usage: python3 scripts/joint_signer_selftest.py        (scripts/joint_mutants.py checks that it catches broken signers)"""
import copy, json, os, shutil, subprocess, sys, tempfile, warnings  # noqa: E401
ROOT = os.environ.get("PQ_TREE") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT]
warnings.simplefilter("ignore")
from pq import account as A, hostcheck as HC, hybrid as HY, pqsig as PQ  # noqa: E402
from eth_hash.auto import keccak  # noqa: E402

n = 0
def ok(c, what):
    global n
    if not c:
        print("FAILED:", what); sys.exit(1)
    n += 1
def raises(f, exc):
    try: f()
    except exc: return True
    except Exception as e: print("  (other exception:", type(e).__name__, str(e)[:100], ")"); return False
    return False
ACCT = "0x" + "11" * 20
m, m2 = keccak(b"op one"), keccak(b"op two")
hs1, hs2 = keccak(b"host 1"), keccak(b"host 2")
def jkey(label, h=4, joint=True):
    k = PQ.WotsKey(keccak(b"sk " + label.encode()), keccak(b"pub " + label.encode()), h, salt_prf=True, joint=joint); k._build(); return k
def rot(leaf, tag=b"t", mn=None):
    return A.ExecOp(1, ACCT, 0, leaf, 2**32, ACCT, 0, 100000, A.rotate_data(keccak(tag), keccak(b"s" + tag), (0, [bytes(32)] * 64, [bytes(32)] * 4)), mn)
def raw(p): return open(p, "rb").read()

tmp = tempfile.TemporaryDirectory()
t = tmp.name
led, hw = PQ.KeyLedger.create(t + "/l"), PQ.FileHighWater.create(t + "/hw")
k = jkey("one")
sg = PQ.Signer.new(k, t + "/st", ledger=led, high_water=hw)
opn = lambda: PQ.Signer(k, t + "/st", high_water=hw)                      # as after a restart
st = lambda p=t + "/st": json.load(open(p))
ok(st()["version"] == 7 and st()["saltMode"] == "joint" and led.exact(k)["salt"] == "joint", "mode in state (v7, MAC'd) and ledger")

# 1 honest flow against the host half
H = HC.Host.create(k.pub_seed, k.root, k.h, t + "/hostbook")
leaf = sg.allocate(); g0 = sg.gen; before = raw(t + "/st")
H.ask(leaf, m)
c = sg.joint_commit(leaf, m)
ok(sg.gen == g0 and raw(t + "/st") == before and opn().joint_commit(leaf, m) == c, "commit writes nothing and repeats after a restart")
ok(sg.joint_commit(leaf, m2) != c and sg.gen == g0, "commit for another digest before the flip: allowed, still nothing written")
hs = H.share(leaf, m, c)
r = sg.joint_sign(leaf, m, hs)
ok(sg.gen == g0 + 1, "one state write per joint signature (as sign())")
ok(H.accept(leaf, m, *r) and PQ.verify(k.pub_seed, k.root, leaf, m, r[1], r[2], r[3]), "host accepts; signature verifies")
ok(st()["used"][str(leaf)]["host"] == hs.hex() and st()["used"][str(leaf)]["salt"] == r[1], "digest, host share and salt recorded")
ok("share" not in json.dumps(st()) and r[0].hex() not in raw(t + "/st").decode(), "the device share is not in the state file")

# 2 the two paths never cross
g = sg.gen
lf2 = sg.allocate(); g = sg.gen
ok(raises(lambda: sg.sign(lf2, m), PQ.ModeMismatch) and raises(lambda: sg.sign(leaf, m), PQ.ModeMismatch) and opn().gen == g,
   "sign() on a joint key refused, on a fresh and on a signed leaf, nothing written")
ok(raises(lambda: k.sign(lf2, m), PQ.ModeMismatch) and raises(lambda: k.grind(m), PQ.ModeMismatch), "the raw key never grinds alone")
kp = jkey("plain", joint=False)
sp = PQ.Signer.new(kp, t + "/plain", ledger=led, high_water=hw); lp = sp.allocate()
ok(raises(lambda: sp.joint_commit(lp, m), PQ.ModeMismatch) and raises(lambda: sp.joint_sign(lp, m, hs1), PQ.ModeMismatch)
   and st(t + "/plain")["version"] == 6 and "saltMode" not in st(t + "/plain") and "salt" not in led.exact(kp),
   "ordinary key: no joint path, version 6, no new fields")

# 3 one flip per leaf, across retries and restarts
ok(sg.joint_sign(leaf, m, hs) == r and opn().joint_sign(leaf, m, hs) == r and opn().gen == g, "retry: the same four values, no write")
ok(raises(lambda: opn().joint_sign(leaf, m, hs2), PQ.FlipReuse), "another host share on a flipped leaf refused")
ok(raises(lambda: opn().joint_sign(leaf, m2, hs), PQ.LeafReuse) and raises(lambda: opn().joint_commit(leaf, m2), PQ.LeafReuse),
   "another digest on a flipped leaf refused, at commit already")
ok(raises(lambda: sg.joint_sign(lf2, m, b"short"), ValueError) and raises(lambda: sg.joint_commit(99, m), PQ.LeafReuse)
   and raises(lambda: sg.joint_sign(99, m, hs1), PQ.LeafReuse) and opn().gen == g, "bad share / unallocated leaf: refused, nothing written")
sg.allocate()                                                                # a later write must keep the host share
ok(st()["used"][str(leaf)].get("host") == hs.hex() and raises(lambda: opn().joint_sign(leaf, m, hs2), PQ.FlipReuse)
   and opn().joint_sign(leaf, m, hs) == r, "the host share survives later writes (reload keeps it)")
ok(len({k.flip_share(a, b) for a, b in ((1, m), (2, m), (1, m2))}) == 3 and k.flip_share(1, m) != jkey("two").flip_share(1, m),
   "the device share depends on key, leaf and digest")

# 4 crash between the mark and the rename; crash before the mark
real = os.replace
def boom(a, b, **kw):
    if a.endswith(".pending"): raise OSError("killed before rename")
    return real(a, b, **kw)
os.replace = boom
ok(raises(lambda: sg.joint_sign(lf2, m, hs1), OSError), "crash after the mark moved, before the rename: nothing returned")
os.replace = real
ok(raises(lambda: opn().joint_sign(lf2, m, hs2), PQ.FlipReuse) and raises(lambda: opn().joint_sign(lf2, m2, hs2), PQ.LeafReuse),
   "... the leaf is bound to the first host share and digest (rolled forward)")
r2 = opn().joint_sign(lf2, m, hs1)
ok(PQ.grind(m, PQ.flip_start(r2[0], hs1, k.pub_seed, lf2, m))[0] == r2[1], "... and the retry with the first share gives its salt")
sg = opn(); lf3 = sg.allocate()
realcas = PQ.FileHighWater.cas
def nocas(self, *a, **kw): raise OSError("killed before the mark")
PQ.FileHighWater.cas = nocas
ok(raises(lambda: sg.joint_sign(lf3, m, hs1), OSError), "crash before the mark: nothing returned")
PQ.FileHighWater.cas = realcas
try: os.unlink(t + "/st.pending")       # the reference keeps it after a failed cas; a dead process leaves it too
except FileNotFoundError: pass
r3 = opn().joint_sign(lf3, m, hs2)
ok(st()["used"][str(lf3)]["host"] == hs2.hex() and raises(lambda: opn().joint_sign(lf3, m, hs1), PQ.FlipReuse),
   "... nothing was released, so the first RECORDED share is the leaf's only one")

# 4b the same, with the pending left in place (mark never moved): next open must not adopt hs1 silently and also sign hs2
sg = opn(); lf4 = sg.allocate()
PQ.FileHighWater.cas = nocas
raises(lambda: sg.joint_sign(lf4, m, hs1), OSError)
PQ.FileHighWater.cas = realcas
ok(os.path.exists(t + "/st.pending"), "(pending kept after a cas that raised)")
a_ = None
try: a_ = opn().joint_sign(lf4, m, hs2)
except PQ.FlipReuse: pass
b_ = None
try: b_ = opn().joint_sign(lf4, m, hs1)
except PQ.FlipReuse: pass
ok((a_ is None) != (b_ is None), "pending left behind: exactly one of the two host shares ever signs")

# 5 copies, rollback, two processes
sg = opn(); lf5 = sg.allocate()
shutil.copy(t + "/st", t + "/copy")
ra = sg.joint_sign(lf5, m, hs1)
ok(raises(lambda: PQ.Signer(k, t + "/copy", high_water=hw), PQ.StateLost), "a copy taken before the flip cannot open after it")
shutil.copy(t + "/st", t + "/keep"); shutil.copy(t + "/copy", t + "/st")
ok(raises(opn, PQ.StateLost), "the state restored to before the flip cannot open")
shutil.copy(t + "/keep", t + "/st")
sg = opn(); lf6 = sg.allocate()
code = ("import sys, warnings; warnings.simplefilter('ignore'); sys.path[:0] = [sys.argv[1]]\nfrom pq import pqsig as P\nfrom eth_hash.auto import keccak\n"
        "k = P.WotsKey(keccak(b'sk one'), keccak(b'pub one'), 4, salt_prf=True, joint=True); k._build()\n"
        "try: print(P.Signer(k, sys.argv[2], high_water=P.FileHighWater(sys.argv[3])).joint_sign(int(sys.argv[4]), bytes.fromhex(sys.argv[5]), bytes([int(sys.argv[6])]) * 32)[1])\n"
        "except P.LeafReuse: pass")
ps = [subprocess.Popen([sys.executable, "-c", code, ROOT, t + "/st", t + "/hw", str(lf6), m.hex(), str(i)], stdout=subprocess.PIPE, text=True) for i in range(6)]
outs = [p.communicate()[0].strip() for p in ps]
ok(all(p.returncode == 0 for p in ps) and len([o for o in outs if o]) == 1, f"six processes, six host shares, one salt: {outs}")

# 6 the mode is part of the key
kq = jkey("one", joint=False)
ok(kq.root != k.root, "the same seeds without the flag: another root (another key on chain)")
ok(raises(lambda: PQ.Signer(kq, t + "/st", high_water=hw), (ValueError, PQ.ModeMismatch, PQ.StateLost)), "... cannot open the joint state")
ok(raises(lambda: PQ.Signer.new(kq, t + "/q", ledger=led, high_water=hw), (PQ.KeyReuse, PQ.StateLost)), "... cannot be created beside it (ledger)")
forged = copy.copy(k); forged.joint = False                                 # the SAME tree with the flag cleared (a bug, or edited code)
ok(forged.root == k.root and raises(lambda: PQ.Signer(forged, t + "/st", high_water=hw), PQ.ModeMismatch), "same root, flag cleared: the state refuses it")
ok(raises(lambda: PQ.Signer.recover(forged, t + "/fr", 0, PQ.RESERVE, ledger=led, high_water=hw), PQ.KeyReuse) and not os.path.exists(t + "/fr"),
   "same root, flag cleared: recover() refuses it (ledger entry names the mode), nothing counted")
ok(led.recoveries(k) == 0, "... no recovery counted")
# 7 reserved leaves, replace, recovery
kr = jkey("res", h=3)
sr = PQ.Signer.new(kr, t + "/r", ledger=led, high_water=hw); sr.bind(1, ACCT, ledger=led)
l0 = sr.allocate(); o0 = A.ExecOp(1, ACCT, 0, l0, 2**32, ACCT, 0, 100000, b"\x01\x02\x03\x04")
ok(raises(lambda: sr.joint_commit(l0, o0.digest()), PQ.BindingMismatch) and raises(lambda: sr.joint_sign(l0, o0.digest(), hs1), PQ.BindingMismatch),
   "a bound key needs the operation, at commit and at sign")
bad = A.ExecOp(2, ACCT, 0, l0, 2**32, ACCT, 0, 100000, b"\x01\x02\x03\x04")
ok(raises(lambda: sr.joint_commit(l0, bad.digest(), op=bad), PQ.BindingMismatch), "an operation for another chain: no commitment leaves the device")
x0 = sr.joint_sign(l0, o0.digest(), hs1, op=o0)
nl, mn = sr.replace(l0)
o1 = A.ExecOp(1, ACCT, 0, nl, 2**32, ACCT, 0, 100000, b"\x01\x02\x03\x04", mn)
ok(raises(lambda: sr.joint_sign(nl, o1.digest(), hs1), PQ.ReserveOnly) and bool(sr.joint_sign(nl, o1.digest(), hs1, op=o1)), "a replacement leaf: joint, with its maxNonce")
os.unlink(t + "/r")
rc = PQ.Signer.recover(kr, t + "/r2", 0, PQ.RESERVE, ledger=led, high_water=hw)
rl = rc.allocate("rotate"); ro = rot(rl)
ok(st(t + "/r2")["version"] == 7 and st(t + "/r2")["saltMode"] == "joint" and raises(lambda: rc.sign(rl, ro.digest(), op=ro), PQ.ModeMismatch),
   "a recovery state of a joint key is joint: sign() refused on the reserved leaf")
ok(raises(lambda: rc.joint_commit(rl, o0.digest(), op=o0), PQ.LeafReuse) or raises(lambda: rc.joint_commit(rl, o0.digest(), op=o0), PQ.ReserveOnly), "reserved leaf: only rotate / rescue, at commit already")
rr = rc.joint_sign(rl, ro.digest(), hs2, op=ro)
ok(PQ.verify(kr.pub_seed, kr.root, rl, ro.digest(), rr[1], rr[2], rr[3]) and raises(lambda: rc.joint_sign(rl, ro.digest(), hs1, op=ro), PQ.FlipReuse),
   "reserved leaf signs the rotate once, one flip")

# 8 self-check failure: nothing released, leaf burned
sg = opn(); lf7 = sg.allocate()
realv = PQ.verify; PQ.verify = lambda *a, **kw: False
ok(raises(lambda: sg.joint_sign(lf7, m, hs1), PQ.SignatureFault), "self-check failure: no device share, no salt, no signature")
PQ.verify = realv
ok(st()["used"][str(lf7)].get("burned") and raises(lambda: opn().joint_sign(lf7, m, hs1), PQ.SignatureFault)
   and raises(lambda: opn().joint_commit(lf7, m), PQ.SignatureFault), "the leaf is burned for both steps")
ok(opn().replace(lf7)[1] == lf7, "replace() gives the operation a new leaf")

# 8b a faulted share: the device runs the host's test on itself
sg = opn(); lf8 = sg.allocate(); c8 = sg.joint_commit(lf8, m)
realfs, calls = PQ.WotsKey.flip_share, []
def faulty(self, leaf_, m_):
    calls.append(1)
    return keccak(b"glitch") if len(calls) == 1 else realfs(self, leaf_, m_)
PQ.WotsKey.flip_share = faulty
ok(raises(lambda: sg.joint_sign(lf8, m, hs1), PQ.SignatureFault), "a faulted device share: nothing released")
PQ.WotsKey.flip_share = realfs
ok(st()["used"][str(lf8)].get("burned") and raises(lambda: opn().joint_sign(lf8, m, hs1), PQ.SignatureFault), "... and the leaf is burned")

# 8c what the device releases is what the host's test wants, for every release above
for lf_, m_, hs_, r_ in ((leaf, m, hs, r), (lf2, m, hs1, r2), (lf3, m, hs2, r3), (lf5, m, hs1, ra)):
    ok(HC.check(opn().joint_commit(lf_, m_), r_[0], hs_, k.pub_seed, k.root, k.h, lf_, lf_, m_, r_[1], r_[2], r_[3]), "released values pass the host's check")
ok(not HC.check(c, r[0], hs2, k.pub_seed, k.root, k.h, leaf, leaf, m, r[1], r[2], r[3]), "(the check has teeth: another host share fails)")

# 8d the proof of possession on leaf 0 is a signature with a salt too
for bound in (False, True):
    kp_ = jkey("pop" + str(bound), h=3)
    s0 = PQ.Signer.new(kp_, t + "/pop" + str(bound), ledger=led, high_water=hw)
    if bound: s0.bind(1, ACCT, ledger=led)
    ok(s0.allocate("pop") == 0, "leaf 0 for the PoP")
    pm = keccak(b"pop digest")
    ok(raises(lambda: s0.sign(0, pm), PQ.ModeMismatch), "PoP: sign() refused on a joint key")
    cp = s0.joint_commit(0, pm); rp = s0.joint_sign(0, pm, hs1)
    ok(HC.check(cp, rp[0], hs1, kp_.pub_seed, kp_.root, 3, 0, 0, pm, rp[1], rp[2], rp[3])
       and raises(lambda: s0.joint_sign(0, pm, hs2), PQ.FlipReuse) and raises(lambda: s0.joint_sign(0, m, hs1), PQ.LeafReuse),
       f"PoP on leaf 0 (bound={bound}): joint, passes the host's check, one flip, one digest")
ok(not hasattr(HC, "Device"), "the prototype's stateless Device is gone (it signed any leaf, with any salt)")

# 9 an edited record
s_ = st(); s_["used"][str(leaf)].pop("host"); json.dump(s_, open(t + "/edit", "w"))
ok(raises(lambda: PQ.Signer(k, t + "/edit", high_water=hw), PQ.StateLost), "a record with the host share removed: MAC refuses")

# 10 combined keys
class ML:
    pk = bytes(1952)
    def verify(self, m_, s__): return True
ok(raises(lambda: HY.HybridSigner(opn(), ML(), "0x" + "22" * 20), PQ.ModeMismatch), "a joint key behind a combined verifier is refused")

# ---- interrupted recover() and new(), combined keys
m = keccak(b"m")
# interrupted recover() of a joint key
k = jkey("rec", h=3); sg = PQ.Signer.new(k, t + "/ra", ledger=led, high_water=hw); lf = sg.allocate(); sg.joint_sign(lf, m, keccak(b"h"))
os.unlink(t + "/ra")
realcas = PQ.FileHighWater.cas
def nocas(self, *a, **kw): raise OSError("witness unreachable")
PQ.FileHighWater.cas = nocas
ok(raises(lambda: PQ.Signer.recover(k, t + "/rr1", 0, PQ.RESERVE, ledger=led, high_water=hw), OSError), "recover: counted, takeover write failed")
PQ.FileHighWater.cas = realcas
ok(led.recoveries(k) == 1 and os.path.exists(t + "/rr1.pending") and json.load(open(t + "/rr1.pending"))["version"] == 7, "one recovery counted, a version-7 pending left")
ok(raises(lambda: PQ.Signer.recover(k, t + "/rr2", 0, PQ.RESERVE, ledger=led, high_water=hw), PQ.RecoveryInFlight) and led.recoveries(k) == 1,
   "another path: RecoveryInFlight, nothing counted")
r = PQ.Signer.recover(k, t + "/rr1", 0, PQ.RESERVE, ledger=led, high_water=hw)
st_ = json.load(open(t + "/rr1"))
ok(led.recoveries(k) == 1 and r.limit == led.last_recovery(k)["leaf"] and st_["version"] == 7 and st_["saltMode"] == "joint", "the same path finishes on the same leaf, joint")
# new() cut off before the ledger line
k2 = jkey("new", h=3)
realreg = PQ.KeyLedger.register
def noreg(self, *a, **kw): raise OSError("disk full")
PQ.KeyLedger.register = noreg
ok(raises(lambda: PQ.Signer.new(k2, t + "/nn", ledger=led, high_water=hw), OSError) and led.find(k2) is None, "new(): state written, ledger line missing")
PQ.KeyLedger.register = realreg
s2 = PQ.Signer.new(k2, t + "/nn", ledger=led, high_water=hw)
ok(led.exact(k2) is not None and led.exact(k2).get("salt") == "joint" and s2.gen == 1, "rerun registers the key with its salt mode")
# combined keys: refused before anything is written or counted
class ML:
    pk = bytes(1952)
    def verify(self, m_, s__): return True
k3 = jkey("hyb", h=3); V = "0x" + "22" * 20
ok(raises(lambda: HY.HybridSigner.new(k3, ML(), V, t + "/hyb", led, hw), PQ.ModeMismatch) and not os.path.exists(t + "/hyb") and led.find(k3) is None
   and hw.get(PQ.KeyLedger.fingerprint(k3)) is None, "HybridSigner.new on a joint key: refused, no state, no ledger line, no mark")
before = led.recoveries(k)
ok(raises(lambda: HY.HybridSigner.recover(k, ML(), V, t + "/hr", 0, PQ.RESERVE, led, hw), PQ.ModeMismatch) and led.recoveries(k) == before,
   "HybridSigner.recover on a joint key: refused, no reserved leaf counted")
ok(raises(lambda: HY.HybridSigner.open(k, ML(), V, t + "/rr1", hw), PQ.ModeMismatch), "HybridSigner.open on a joint key: refused")

# 11 fixed values, computed with another keccak (foundry `cast keccak`, first hit by the contract's rule): host and device
# share this code, so a mistake common to both would otherwise pass
kk = PQ.WotsKey(b"\x01" * 32, b"\x02" * 32, 3, salt_prf=True, joint=True)
d0 = kk.flip_share(5, b"\x03" * 32)
ok(d0.hex() == "22ece16aeb579e89f2e295b4d94f8a0a91bc3e30cce7003811fde8d7ea543343", "vector: device share")
ok(PQ.flip_commit(d0).hex() == "2010071aa77498d6eb29fcfc7fe1c278f8c72276fa43f6635e7421c38290671e", "vector: commitment")
ok(PQ.flip_start(d0, b"\x04" * 32, b"\x02" * 32, 5, b"\x03" * 32) == 0x9c0619878137c9bf42a4f0e6504f67bf79095ed738431c5f3d599ee8e2da9df0, "vector: start of the search")
ok(kk._sk(5, 7).hex() == "8b7b502499c812a785dc75452b92b6f6d5b2ac444c3647ef89951df1be5d0b5d", "vector: chain secret of a joint key")
s0_, tries = PQ.grind(b"\x03" * 32, 0x9c0619878137c9bf42a4f0e6504f67bf79095ed738431c5f3d599ee8e2da9df0)
ok(all(sum(x >> 4 for x in z) + sum(x & 15 for x in z) != 560 for z in (keccak(b"\x03" * 32 + ((0x9c0619878137c9bf42a4f0e6504f67bf79095ed738431c5f3d599ee8e2da9df0 + i) % 2**256).to_bytes(32, "big")) for i in range(tries - 1)))
   and sum((x >> 4) + (x & 15) for x in keccak(b"\x03" * 32 + s0_.to_bytes(32, "big"))) == 560, "the salt is the FIRST hit")

# 12 a joint key always needs its mark, test mode or not
PQ.UNPROTECTED_TEST_MODE = True
km = jkey("nomark", h=3)
ok(raises(lambda: PQ.Signer.new(km, t + "/nm", ledger=led), PQ.Unprotected) and not os.path.exists(t + "/nm") and led.find(km) is None
   and raises(lambda: PQ.Signer(k, t + "/st"), PQ.Unprotected)
   and raises(lambda: PQ.Signer.recover(k, t + "/nm2", 0, PQ.RESERVE, ledger=led), PQ.Unprotected), "no mark: refused in test mode too")
PQ.UNPROTECTED_TEST_MODE = False

# 13 recover() with another salt rule than the key was made with (all keys; the ledger names it since 2026-12-23)
ks = jkey("rule", h=4, joint=False)
PQ.Signer.new(ks, t + "/rule", ledger=led, high_water=hw)
kz = PQ.WotsKey(ks.sk_seed, ks.pub_seed, 4, salt_prf=False); kz._build()
os.unlink(t + "/rule")
ok(raises(lambda: PQ.Signer.recover(kz, t + "/rule2", 0, PQ.RESERVE, ledger=led, high_water=hw), PQ.KeyReuse) and led.recoveries(ks) == 0,
   "another salt rule: refused, nothing counted")
ok(PQ.Signer.recover(ks, t + "/rule3", 0, PQ.RESERVE, ledger=led, high_water=hw).mode == "recovery", "the right rule recovers")
lines = [json.loads(x) for x in open(t + "/l")]
with open(t + "/oldledger", "w") as f:
    for e in lines:
        e.pop("saltPrf", None); f.write(json.dumps(e) + "\n")  # noqa: E702
ok(PQ.KeyLedger(t + "/oldledger").exact(ks) is not None, "a ledger line from before that date still matches")

# 14 the host's book
kh = jkey("book", h=3)
hb = t + "/hb"
mk = lambda p=hb: HC.Host(kh.pub_seed, kh.root, 3, p)  # noqa: E731
ok(raises(mk, PQ.StateLost) and not os.path.exists(hb), "a missing book is an error, never made anew")
HC.Host.create(kh.pub_seed, kh.root, 3, hb)
ok(raises(lambda: HC.Host.create(kh.pub_seed, kh.root, 3, hb), OSError), "create() replaces nothing")
ok(raises(lambda: HC.Host(k.pub_seed, k.root, 3, hb), HC.FlipReuse), "a book of another key refused")
sh = PQ.Signer.new(kh, t + "/bs", ledger=led, high_water=hw)
o = A.ExecOp(1, ACCT, 0, sh.allocate(), 2**32, ACCT, 0, 100000, b"\x01\x02\x03\x04")
ok(raises(lambda: mk().ask(3, o), ValueError) and raises(lambda: mk().ask(9, m), ValueError), "the operation must use the asked leaf; no leaf outside the tree")
ok(mk().ask(0, o) == o.digest(), "the host computes the digest itself")
c = sh.joint_commit(0, o.digest(), op=o)
ok(raises(lambda: mk().share(0, m, c), HC.FlipReuse) and raises(lambda: mk().share(1, o.digest(), c), HC.FlipReuse), "no share for what was not asked")
s1 = mk().share(0, o.digest(), c)
ok(mk().share(0, o.digest(), c) == s1 and raises(lambda: mk().share(0, o.digest(), keccak(b"other")), HC.FlipReuse), "one commitment, one share")
os.symlink(hb, t + "/alias")
ok(PQ._lock_path(t + "/alias") == PQ._lock_path(hb), "one lock through a symlink")
code = ("import sys; sys.path[:0] = [sys.argv[1]]\nfrom pq import hostcheck as H\n"
        "print(H.Host(bytes.fromhex(sys.argv[2]), bytes.fromhex(sys.argv[3]), 3, sys.argv[4]).share(1, bytes.fromhex(sys.argv[5]), b'c' * 32).hex())")
ok(raises(lambda: mk().ask(1, m), HC.FlipReuse) and mk().refusals() == 0, "one request at a time; an open one is not a refusal")
g_ = sh.joint_sign(0, o.digest(), s1, op=o)
ok(not mk().accept(0, m, *g_) and not mk().accept(1, o.digest(), *g_) and mk().refusals() == 0, "the caller's own mistake is not the device's")
ok(not mk().accept(0, o.digest(), g_[0], g_[1] + 1, g_[2], g_[3]) and mk().refusals() == 1, "a bad answer is refused and counted")
ok(mk().accept(0, o.digest(), *g_) and mk().refusals() == 1, "a good one later does not erase it")
ok(not any(mk().accept(0, o.digest(), g_[0], g_[1] + 1, g_[2], g_[3]) for _ in range(3)) and mk().refusals() == 1,
   "the same bad answer fetched again is still one refusal: one fault does not retire an honest device")
ok(raises(lambda: mk().ask(2, m), HC.FlipReuse) and mk().book.get("ask", 2) is None, "a skipped leaf is refused unless the host says why")
mk().ask(1, m)
ps = [subprocess.Popen([sys.executable, "-W", "ignore", "-c", code, ROOT, kh.pub_seed.hex(), kh.root.hex(), x, m.hex()], stdout=subprocess.PIPE, text=True)
      for x in (hb, t + "/alias") * 3]
outs = {p.communicate()[0].strip() for p in ps}
ok(len(outs) == 1 and len(outs.pop()) == 64 and sum(e["k"] == "share" and e["leaf"] == 1 for e in PQ._read_jsonl(hb)) == 1,
   "six processes, two names of the file: one host share")
mk().give_up(1)
ok(mk().refusals() == 2 and mk().ask(2, m) == m, "giving up counts, and frees the next request")
kh2 = jkey("book2", h=3); HC.Host.create(kh2.pub_seed, kh2.root, 3, t + "/hb2")  # noqa: E702
mk().give_up(2)
h2 = HC.Host(kh2.pub_seed, kh2.root, 3, t + "/hb2")
ok(raises(lambda: mk().ask(3, m), PQ.SignatureFault), "three refusals: retire the device")
ok(raises(lambda: h2.ask(0, m, (hb,)), PQ.SignatureFault) and raises(lambda: h2.ask(0, m, (hb + "x",)), PQ.StateLost), "also with a new key, if its other books are given; a missing one is an error")
ok(h2.refusals(t + "/hb2") == 0 and h2.refusals(hb, t + "/alias") == 3, "each book counts once")
kh3 = jkey("book3", h=3); h3 = HC.Host.create(kh3.pub_seed, kh3.root, 3, t + "/hb3")  # noqa: E702
h3.ask(6, m, skip=True); h3.give_up(6); h3.give_up(6)  # noqa: E702
ok(h3.refusals() == 1 and raises(lambda: h3.ask(2, m, skip=True), HC.FlipReuse) and h3.ask(7, m) == m, "never backwards, skip or not")
open(t + "/hb4", "w").close()                              # create() killed between the file and its first line
mk4 = lambda **kw: HC.Host(kh3.pub_seed, kh3.root, 3, t + "/hb4", **kw)  # noqa: E731
ok(raises(mk4, PQ.StateLost), "an empty book does not open")
ok(HC.Host.create(kh3.pub_seed, kh3.root, 3, t + "/hb4").ask(0, m) == m and mk4().refusals() == 0, "create() run again finishes it")
tmp.cleanup()
print(f"joint signer selftest: {n} checks passed")
