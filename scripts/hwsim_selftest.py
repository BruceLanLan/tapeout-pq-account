#!/usr/bin/env python3
"""Self-test of hwsim/, the software model of a hardware signer. EXPERIMENT, UNREVIEWED, TEST KEYS ONLY. No network.
Usage: python3 scripts/hwsim_selftest.py [--deep]        (--deep: larger bounds, many minutes)"""
import io, os, shutil, sys, tempfile, time, warnings  # noqa: E401
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT]
warnings.simplefilter("ignore")
from eth_hash.auto import keccak  # noqa: E402
from hwsim import chip as C, device as D, explore as X, host as H, store as S, wire as W  # noqa: E402
from pq import account_v6 as V6, hostcheck as HC, pqsig as PQ  # noqa: E402

n = 0
def ok(c, what):
    global n
    if not c:
        print("FAILED:", what); sys.exit(1)
    n += 1
def code(f):
    """The device's error code, or None if it answered."""
    try: f()
    except W.Refused as e: return e.code
    return None

A, B, LATER = "0x" + "11" * 20, "0x" + "22" * 20, int(time.time()) + 86400
POP = ("pop", 97, A, 0, 0)
def pay(leaf, value=5, **k):
    return V6.ExecOp(97, A, 0, leaf, LATER, k.pop("target", B), value, k.pop("gas", 50000), k.pop("data", b""), **k)

tmp = tempfile.TemporaryDirectory()
def folder(name):
    os.mkdir(os.path.join(tmp.name, name))
    return os.path.join(tmp.name, name)
def nv(d):
    return {f: open(os.path.join(d, f), "rb").read() for f in ("chip.json", "flash.json")}
def put(d, files):
    for f, b in files.items():
        with open(os.path.join(d, f), "wb") as o:
            o.write(b)

# 1 the message format
f = W.frame(W.SIGN, 7, b"body")
ok(W.read_frame(io.BytesIO(f)) == (W.SIGN, 7, b"body") and W.read_frame(io.BytesIO(b"")) is None, "frame round trip")
def bad(b):
    try: W.read_frame(io.BytesIO(b))
    except W.BadFrame: return True
    return False
ok(all(bad(f[:i]) for i in range(1, len(f))), "a frame cut at any byte is refused")
ok(all(bad(f[:i] + bytes([f[i] ^ 1]) + f[i + 1:]) for i in range(len(f))), "one changed bit in any byte is refused")
op = pay(3, 2 ** 200, data=b"\1\2\3\4\5", max_nonce=2)
r = W.Reader(W.pack_op(op)); ok(W.read_op(r, 3) == op and r.end() is None, "operation round trip")

# 2 the honest flow over the pipe
d = folder("one")
log = open(os.path.join(tmp.name, "screen"), "w+")
link = H.Link(["--dir", d], log)
h = H.Host(link, d + "/book")
h.setup(3, chunk=3)
i = h.info()
ok(i["root"] == h.tree.root and i["locked"] and i["next"] == 0, "setup: the device's root is the root of its leaves, counter locked")
ok(code(lambda: link.ask(W.SETUP, bytes([3]))) == W.E_STATE, "a used chip never gets a second key")
ok(link.ask(W.LEAVES, bytes(5) + b"\x08") == b"".join(h.tree.levels[0]), "the leaves can be fetched again")
salt, sig, path = h.sign(0, POP)
digest = V6.pop_digest(97, A, 0, 0, V6.Key(V6.ZERO, h.tree.root, h.pub_seed))
ok(PQ.verify(h.pub_seed, h.tree.root, 0, digest, salt, sig, path), "proof of possession verifies")
o = pay(1, 123456789)
salt, sig, path = h.sign(1, o)
ok(PQ.verify(h.pub_seed, h.tree.root, 1, o.digest(), salt, sig, path), "operation verifies with the library's verify()")
log.seek(0); screen = log.read()
ok(all(x in screen for x in (B, "123456789 wei", time.strftime("%Y-%m-%d %H:%M", time.gmtime(LATER)), "leaf 1")),
   "the screen shows target, amount, deadline and leaf")

# 3 refusals; none of them writes anything
at = lambda x: x.to_bytes(4, "big")
def req(leaf, op, hs=b"\7" * 32, path=None, typ=W.SIGN):
    p = h.tree.path(leaf) if path is None else path
    b = op if isinstance(op, bytes) else W.pack_op(op)
    return lambda: link.ask(typ, at(leaf) + (hs if typ == W.SIGN else b"") + b + W.pack_path(p))
before, wrong = nv(d), h.tree.path(2)
wrong[1] = bytes(32)
ok(code(req(2, pay(2), path=wrong)) == code(req(2, pay(2), path=wrong, typ=W.COMMIT)) == W.E_PATH, "a wrong path is refused")
ok(code(req(2, pay(2), path=h.tree.path(2)[:2])) == code(req(2, pay(2), path=h.tree.path(3))) == W.E_PATH, "short path, other leaf's path")
ok(code(req(1, pay(1, 6))) == W.E_SPENT and code(req(0, W.pack_pop(97, B, 0, 0))) == W.E_SPENT, "another message on a spent leaf")
ok(code(req(1, o)) == W.E_FLIP, "the same message with another host share")
ok(code(req(2, W.pack_pop(97, A, 0, 0))) == W.E_LEAF and code(req(2, pay(2, max_nonce=3))) == W.E_REQUEST, "PoP off leaf 0; maxNonce too high")
ok(code(req(6, pay(6))) == code(req(7, pay(7, 0, target=A, data=PQ.RESTRICTED_BY_ABI["v6"]["rotate"]))) == W.E_LEAF,
   "reserved leaves: no payment, no rotate that cannot decode")
ok(code(lambda: link.ask(W.SIGN, at(2) + bytes(32) + W.pack_op(pay(2)) + W.pack_path(h.tree.path(2)) + b"\0")) == W.E_REQUEST, "bytes left over")
ok(code(lambda: link.ask(9)) == code(lambda: link.ask(W.SIGN, b"")) == W.E_REQUEST, "unknown and empty requests")
link.start("--button", "no")
ok(code(req(2, pay(2))) == W.E_USER, "button not pressed")
link.start()
ok(nv(d) == before, "no refusal changed a byte of chip or flash")
rk = V6.rotate_data(V6.Key(V6.ZERO, b"\5" * 32, b"\6" * 32), b"\0" * 2208)
rot = pay(6, 0, target=A, gas=2_000_000, data=rk)
s6 = h.sign(6, rot, skip=True)
ok(PQ.verify(h.pub_seed, h.tree.root, 6, rot.digest(), *s6) and h.info()["next"] == 7, "a reserved leaf signs a rotate")

# 4 other chip, other flash, missing flash, unlocked counter
d2, d3 = folder("two"), folder("three")
h2 = H.Host(H.Link(["--dir", d2]), d2 + "/book"); h2.setup(2); h2.link.stop(); link.stop()
one, two = nv(d), nv(d2)
def state_code(files, *extra):
    put(d3, files)
    l = H.Link(["--dir", d3, *extra])
    try: return code(lambda: l.ask(W.INFO))
    finally: l.stop()
ok(state_code(one) is None and state_code(dict(one, **{"chip.json": two["chip.json"]})) == W.E_STALE, "seed on another chip: refused")
ok(state_code(dict(one, **{"chip.json": one["chip.json"].replace(b'"locked": true', b'"locked": false')})) == W.E_UNLOCKED,
   "an unlocked counter is refused at every start")

# 5 power cut at every step of setup and of a signature, with every outcome of that step; then the host only repeats
#   itself. Same frames, same device code, chip and flash kept in memory; a sample again with a real process below.
class LocalLink(H.Link):
    """A device in this process. start() = power-up: RAM is gone, chip and flash stay."""
    def __init__(self, files=None, store="chip"):
        self.store = store
        self.chip, self.flash, self.seq, self.dev = C.CounterChip(chip_id=b"c" * 16), C.Flash(), 0, None
        if files:
            self.chip.value, self.chip.locked, self.chip.slots, self.flash.areas, self.chip.zone = files[0], files[1], list(files[2]), dict(files[3]), files[4]
        self.left = []                                     # every signature that got out of the device
    def files(self): return self.chip.value, self.chip.locked, list(self.chip.slots), dict(self.flash.areas), self.chip.zone
    def start(self, plan=()):
        self.faults = self.chip.faults = self.flash.faults = C.Faults(plan)
        self.dev = D.Device(self.chip, self.flash, self.store)
    def stop(self): self.dev = None
    def ask(self, typ, body=b""):
        if self.dev is None: raise H.LinkDown("off")
        self.seq += 1
        try:
            rep = self.dev.handle(*W.read_frame(io.BytesIO(W.frame(typ, self.seq, body))))
            cut = self.faults.hit("reply")
            t, _, b = W.read_frame(io.BytesIO(rep))
            if typ == W.SIGN and t != W.ERROR: self.left.append((body[:4], b[32:64]))
            self.faults.after(cut)
        except C.PowerCut as e:
            self.dev = None
            raise H.LinkDown(str(e))
        if t == W.ERROR: raise W.Refused(b[0], b[1:].decode())
        return b
    def one_flip(self): return len({x[0] for x in self.left}) == len(set(self.left))

count = 0
def book():
    global count
    count += 1
    return os.path.join(tmp.name, f"book{count}")
def every_cut(files, prepare, run, store="chip"):
    """run() without a fault gives the steps; then once per step and outcome."""
    l = LocalLink(files, store); l.start(); first = l.faults; run(prepare(l)); steps, done = first.trace, 0
    for i, kind in enumerate(steps):
        for out in C.CUTS[kind] + C.ERRS.get(kind, ()):
            l = LocalLink(files, store); l.start([(i, out)]); first = l.faults
            run(prepare(l))
            ok(l.one_flip() and first.trace[:i + 1] == steps[:i + 1], f"one flip per leaf after {out} at {i} ({kind})")
            done += 1
    return len(steps), done
def run_setup(hh):
    hh.setup(1)
    ok(len(hh.sign(0, POP)[1]) == 64, "key works after a fault in setup")
for store in ("chip", "atomic"):
    print("setup and first signature, %s: %d steps, %d faults, each followed by the same requests again"
          % ((store,) + every_cut(None, lambda l: H.Host(l, book()), run_setup, store)))
def prepared(l):
    hh = H.Host(l, book()); hh.pub_seed, hh.tree = base.pub_seed, base.tree
    shutil.copy(base.book, hh.book)
    hh.hc = HC.Host(base.pub_seed, base.tree.root, 2, hh.book)
    return hh
def run_sign(hh):
    first = hh.sign(1, pay(1))
    hh.link.start()
    hs = bytes.fromhex(hh.hc.book.get("share", 1)["share"])
    r = hh.link.ask(W.SIGN, at(1) + hs + W.pack_op(pay(1)) + W.pack_path(hh.tree.path(1)))
    ok(int.from_bytes(r[32:64], "big") == first[0] and hh.info()["next"] == 2, "same flip after the fault, one leaf used")
    ok(code(lambda: hh.link.ask(W.SIGN, at(1) + hs + W.pack_op(pay(1, 6)) + W.pack_path(hh.tree.path(1)))) == W.E_SPENT,
       "another message refused after the fault")
    hh.sign(2, pay(2, 0, target=A, gas=2_000_000, data=rk))
for store in ("atomic", "chip"):
    base = H.Host(LocalLink(None, store), book()); base.link.start(); base.setup(2); base.sign(0, POP)
    print("a signature, then the next, %s: %d steps, %d faults" % ((store,) + every_cut(base.link.files(), prepared, run_sign, store)))
d5 = folder("five"); h5 = H.Host(H.Link(["--dir", d5, "--store", "atomic"]), d5 + "/book"); h5.setup(2); h5.sign(0, POP); h5.link.start()
s5 = h5.sign(1, pay(1)); h5.link.stop()
ok(PQ.verify(h5.pub_seed, h5.tree.root, 1, pay(1).digest(), *s5), "the atomic order in a real process, across a restart")
# a real process that really dies: one cut in each kind of step of a signature
d4 = folder("four"); h4 = H.Host(H.Link(["--dir", d4]), d4 + "/book"); h4.setup(4)
died = 0
for leaf, fault in enumerate(("", "0:cut_before", "9:cut_after", "10:cut_torn", "11:cut_before", "12:cut_during_new", "15:cut_before")):
    h4.link.start(*(["--fault", fault] if fault else []))
    first = h4.link.proc
    h4.sign(leaf, POP if leaf == 0 else pay(leaf))
    h4.link.stop(); died += first.returncode == D.DEAD_EXIT
ok(died == 6, f"six power cuts of a real process, {died} seen")

# 6 self-check: a wrong signature never leaves, the leaf is burned
class Glitch(X.Walk):
    @staticmethod
    def verify(key, st, leaf, m, sig, path): return False
def lab(dev=X.Walk, store=S.ChipStore, locked=True):
    ch, fl = C.CounterChip(), C.Flash()
    ch.value, ch.locked = X.BASE, locked
    st = store(ch, fl, X.KEY.sk_seed); st.base = X.BASE
    st.commit(None, S.State(1, 0, bytes(32), 2, X.BASE))
    return dev(ch, fl), st
g, st = lab(Glitch)
flip = lambda dv, leaf=0, mi=0: dv.flip(X.KEY, st, st.load(), leaf, X.M[mi], X.HS[0])
ok(code(lambda: flip(g)) == W.E_BURNED and st.load().burned and code(lambda: flip(X.Walk(g.chip, g.flash))) == W.E_BURNED,
   "failed self-check: nothing released, leaf burned for good")
ok(code(lambda: flip(X.Walk(g.chip, g.flash), 1)) is None, "the next leaf works")
g, st = lab(); st.base = g.COUNTER = X.BASE
g.chip.value = 0
ok(code(lambda: g.flip(X.KEY, st, S.State(X.BASE, 0, bytes(32), 2, X.BASE), 0, X.M[0], X.HS[0])) == W.E_USED_UP, "counter used up: refused before writing")

# 7 every sequence of requests, cuts, chip errors, copies and restores up to a bound (hwsim/explore.py).
#   Expected: s = signed twice, d = dead without any restore, r = refuses for good after a restore, - = none.
deep = "--deep" in sys.argv
K, WEAK, WIRE, HALF = (C.CUTS, C.STUCK), (C.CUTS, C.WEAK), (C.CUTS, C.MITM), (C.CUTS, C.SPLIT, C.SPLIT_WEAK)
FS, ALL = ("flash", "slots"), ("flash", "slots", "zone", "counter")
q = lambda small, large: large if deep else small
RUNS = [  # name, bounds, expected per store: chip, two-slot, sketch, spec-5.4c, one-slot-loose, one-slot-strict, atomic
    ("cuts", dict(cuts=q(2, 3), ops=q(3, 4)), "- - - d - d -"),
    ("cuts, one chip error", dict(cuts=q(1, 2), errs=1, ops=q(2, 3)), "- - - d - d -"),
    ("two chip errors", dict(cuts=0, errs=2, ops=2), "d d d d d d d"),
    ("flash put back", dict(cuts=1, ops=3, copies=1, restores=1), "- r r dr r dr -"),
    ("flash put back, 2 cuts", dict(cuts=2, ops=4, copies=1, restores=1), q("- x x x s x x", "- r r dr s dr -")),
    ("flash lost", dict(cuts=1, ops=3, restores=1, what=("flash lost",)), "- r r dr r dr -"),
    ("slots put back", dict(cuts=q(1, 2), ops=q(3, 4), copies=1, restores=1, what=("slots",)), "r r r dr r dr -"),
    ("flash and slots put back", dict(cuts=q(1, 2), ops=q(3, 4), copies=1, restores=1, what=FS), "r s s dr s dr -"),
    ("the same, one chip error", dict(cuts=1, errs=1, ops=3, copies=1, restores=1, what=FS), "r x x x x x -"),
    ("unlocked, flash+counter back", dict(cuts=0, ops=3, copies=1, restores=1, what=("flash", "counter")), "r s s s s r r"),
    ("unlocked, all put back", dict(cuts=0, ops=3, copies=1, restores=1, what=ALL), "s s s s s s s"),
    ("counter read stays wrong", dict(cuts=1, errs=1, ops=3, kinds=K), "d s s s s d -"),
    # two copies, a wipe, or a bad counter together with a restore: "s" for chip = KNOWN counterexamples, not passes
    ("two slot copies", dict(cuts=1, ops=3, copies=2, restores=2, what=("slots",)), "s r r dr r dr -"),
    ("one slot copy and a wipe", dict(cuts=1, ops=3, copies=1, restores=2, what=("slots", "wipe")), "s r r dr r dr -"),
    ("a wipe alone", dict(cuts=1, ops=3, restores=1, what=("wipe",)), "r r r dr - dr -"),
    ("two copies of both", dict(cuts=1, ops=3, copies=2, restores=2, what=FS), "s s s dr s s -"),
    ("two flash copies", dict(cuts=1, ops=3, copies=2, restores=2), "- r r dr r dr -"),
    ("slots back, counter wrong", dict(cuts=0, errs=1, ops=3, copies=1, restores=1, what=("slots",), kinds=K), "s s s s s s -"),
    ("slots back, half-written bit", dict(cuts=1, ops=3, copies=1, restores=1, what=("slots",), kinds=WEAK), "s s s dr s s -"),
    ("flash back, counter wrong", dict(cuts=1, errs=1, ops=3, copies=1, restores=1, kinds=K), "dr s s s s dr -"),
    ("flash back, half-written bit", dict(cuts=1, ops=3, copies=1, restores=1, kinds=WEAK), "- s s dr s dr s"),
    ("half-written counter bit", dict(cuts=q(1, 2), ops=q(3, 4), kinds=WEAK), "- s s d s d -"),
    # somebody on the wires: commands kept back, copied, delivered later (a chip that does not refuse them)
    ("kept commands", dict(cuts=0, errs=2, ops=3, restores=2, what=(), kinds=WIRE), q("s x x x x x dr", "s dr dr dr dr dr dr")),
    ("kept command, flash back", dict(cuts=0, errs=1, ops=3, copies=1, restores=2, kinds=WIRE), q("r x x x s x r", "r r r r s dr r")),
    # only the chip that ties data to the counter
    ("kept, flash lost, count wrong", dict(cuts=0, errs=2, ops=3, restores=2, what=("flash lost",), kinds=WIRE + (C.STUCK,)), "s x x x x x s"),
    ("flash lost, unsteady step", dict(cuts=1, ops=3, restores=1, what=("flash lost",), kinds=WEAK), "- x x x x x s"),
    ("data writable without a count", dict(cuts=0, errs=1, ops=3, copies=1, restores=2, what=("flash", "zone"), kinds=WIRE), "x x x x x x s"),
    ("old answers replayed", dict(cuts=1, errs=1, ops=3, kinds=(C.CUTS, C.REPLAY)), "x x x x x x d"),
    ("the same, flash back", dict(cuts=1, errs=1, ops=3, copies=q(1, 2), restores=q(1, 2), kinds=(C.CUTS, C.REPLAY)), "x x x x x x dr"),
    ("NOT one step", dict(cuts=q(1, 2), ops=3, kinds=HALF[:2]), "x x x x x x d"),
    ("NOT one step, flash back", dict(cuts=1, ops=3, copies=q(1, 2), restores=q(1, 2), kinds=HALF), "x x x x x x dr"),
    ("NOT one step, flash lost", dict(cuts=q(1, 2), ops=3, restores=1, what=("flash lost",), kinds=HALF), "x x x x x x dr"),
]
for name, kw, want in RUNS:
    for (sn, cls), w in zip(S.STORES.items(), want.split()):
        if w == "x" or not deep and sn == "atomic" and "slots" in kw.get("what", ()) and "zone" not in kw["what"]:
            continue                                       # atomic has no slots: those rows are its flash rows again
        r = X.explore(cls, **kw)
        got = "s" if r.signed_twice else ("d" if r.dead else "") + ("r" if r.stops else "") or "-"    # the walk ends at s
        print(f"{name:32}{sn:17}{r.states:8} states  {got}")
        if os.environ.get("HWSIM_SHOW"): print("   ", r[1:], got == w)
        else: ok(got == w, f"{name}, {sn}: expected {w}, got {got}: {r}")

# 7b the counterexamples of the independent review, step by step on the chosen order, counter locked. They must go on
#    "working" until the order changes: if one of these fails, README-zh.md section 4 is out of date.
def shot(dv, leaf, mi, hi=0, plan=()):
    """What left the device, or None. A new power-up."""
    dv.chip.faults = C.Faults(plan)
    s = S.ChipStore(dv.chip, dv.flash, X.KEY.sk_seed); s.base = X.BASE
    try: return dv.flip(X.KEY, s, s.load(), leaf, X.M[mi], X.HS[hi])[32:64]
    except (C.PowerCut, W.Refused, S.Again, S.Stale): return None
CUT = [(7, "cut_before")]                                  # step 7 = the increment
for wipe in (False, True):
    for mi, hi in ((1, 0), (0, 1)):                        # another message; the same message with another host share
        g, _ = lab(); shot(g, 0, 0); c1 = list(g.chip.slots)
        ok(shot(g, 1, 0, 0, CUT) is None and g.chip.faults.trace[7] == "update", "cut before the increment")
        c2 = list(g.chip.slots)
        if wipe: g.chip.slots[(X.BASE - g.chip.value + 1) % 2] = b""
        else: g.chip.slots = list(c1)
        one = shot(g, 1, mi, hi); g.chip.slots = list(c2); two = shot(g, 1, 0, 0)
        ok(g.chip.locked and one and two and one != two, "KNOWN counterexample F1: two flips on one leaf by slot restores")
g, _ = lab(); c1 = list(g.chip.slots); one = shot(g, 0, 0); g.chip.slots = c1
ok(one and shot(g, 0, 1) is None, "slots put back, counter read right: refused")
g, _ = lab(); c1 = list(g.chip.slots); one = shot(g, 0, 0); g.chip.slots = c1; two = shot(g, 0, 1, 0, [(0, "stuck-1")])
ok(one and two and one != two, "KNOWN counterexample F2: slots put back and the counter read wrong")
print("known counterexamples F1 (4 forms) and F2 still sign one leaf twice, as README section 4 says")

# 7c a half-written counter bit in setup (review F3): whatever each later power-up reads, the first key stays
l = LocalLink(); l.start(); l.ask(W.SETUP, b"\1"); l.ask(W.LEAVES, at(0) + b"\0\2"); up = l.faults.trace.index("update")
for a in (True, False):
    for b in (True, False):
        l = LocalLink(); l.start([(up, "cut_weak")]); pub = l.ask(W.SETUP, b"\1")
        try: l.ask(W.LEAVES, at(0) + b"\0\2"); ok(False, "no cut")
        except H.LinkDown: ok(l.chip.weak, "weak bit")
        for sees in (a, b):
            l.chip.sees_new = sees; l.start()
            ok(code(lambda: l.ask(W.SETUP, b"\1")) == W.E_STATE and l.ask(W.INFO)[35:67] == pub, "setup never replaces a complete first record")

# 7d what a pending record changes (review F4), and the screen
seen = []
h = H.Host(LocalLink(), book()); l = h.link; l.start(); h.setup(2); h.sign(0, POP)
rq = at(1) + bytes(32) + W.pack_op(pay(1)) + W.pack_path(h.tree.path(1))
l.start(); st0 = l.files(); l.ask(W.COMMIT, at(1) + rq[36:]); l.ask(W.INFO)
ok(l.files() == st0, "nothing pending: COMMIT and INFO write nothing")
l.start([(7, "cut_before")])
try: l.ask(W.SIGN, rq); ok(False, "no cut")
except H.LinkDown: pass
l.start(); v = l.chip.value
ok(code(lambda: l.ask(W.COMMIT, at(2) + W.pack_op(pay(2)) + b"\0")) == W.E_PATH and l.chip.value == v - 1,
   "a pending record is finished even by a request that is then refused")
l.dev.show = seen.append; l.ask(W.SIGN, rq)
ok(len(seen) == 1 and "AGAIN" in seen[0] and B in seen[0] and "5 wei" in seen[0], "a repeated release shows its content")
del seen[:]; far = 2 ** 64 - 1
l.ask(W.SIGN, at(2) + bytes(32) + W.pack_op(V6.ExecOp(97, A, 0, 2, far, A, 0, 2_000_000, rk)) + W.pack_path(h.tree.path(2)))
ok(str(far) in seen[0], "a far deadline is shown as signed, not clamped")
h = H.Host(LocalLink(), book()); h.link.start(); h.setup(1); h.link.dev.show = seen.append; h.sign(0, ("pop", 97, A, 0, 12345))
ok("epoch 12345" in seen[-1], "the proof of possession shows its epoch")

# 8 broken versions of the chosen order and of the device: the walk must catch every one
class Replaces(S.ChipStore):                               # drops an unfinished record instead of finishing it
    def load(self):
        g = self.count(self.base); cur = self._rec(g % 2)
        if cur is None or cur.gen != g: raise S.Stale("")
        return cur
class CountsFirst(S.ChipStore):
    def commit(self, old, new):
        if old: self.step(self.base, new.gen); self.put(new.gen % 2, self.seal(new))
        else: super().commit(old, new)
class NoReadBack(S.ChipStore):
    def put(self, i, b):
        try: self.chip.slot_erase(i); self.chip.slot_write(i, b)
        except C.ChipError as e: raise S.Again("") from e
class OneReading(S.ChipStore):
    def count(self, base):
        try: return base - self.chip.get()
        except C.ChipError as e: raise S.Again("") from e
class OwnSlot(S.ChipStore):                                # overwrites the record in force
    def commit(self, old, new): self.put(old.gen % 2 if old else 1, self.seal(new)); self.step(self.base, new.gen)
class EarlyWalk(X.Walk):                                   # answers, then records
    def flip(self, key, store, st, leaf, m, host, text=(), path=()):
        class Later:
            def commit(self, old, new): pass
        return super().flip(key, Later(), st, leaf, m, host)
class AnyHost(X.Walk):                                     # a second host share gives a second flip
    @staticmethod
    def _bound(st, leaf, m, host=None): return False if leaf == st.leaf and host != st.host else X.Walk._bound(st, leaf, m, host)
class AnyMessage(X.Walk):
    @staticmethod
    def _bound(st, leaf, m, host=None): return False if leaf == st.leaf and m != st.digest else X.Walk._bound(st, leaf, m, host)
with_dev = lambda dev: type("S_" + dev.__name__, (S.ChipStore,), {"DEVICE": dev})
back = dict(cuts=1, ops=3, copies=1, restores=1, what=FS)
for name, cls, kw, field in (
        ("unfinished record replaced", Replaces, back, "signed_twice"),
        ("increment before the record", CountsFirst, dict(cuts=1, ops=2), "dead"),
        ("record not read back", NoReadBack, dict(cuts=0, errs=1, ops=2), "dead"),
        ("counter read once", OneReading, dict(cuts=0, errs=1, ops=2), "dead"),
        ("record in force overwritten", OwnSlot, dict(cuts=1, ops=2), "dead"),
        ("answer without a record", with_dev(EarlyWalk), dict(cuts=0, ops=2), "signed_twice"),
        ("second host share accepted", with_dev(AnyHost), dict(cuts=0, ops=2), "signed_twice"),
        ("second message accepted", with_dev(AnyMessage), dict(cuts=0, ops=2), "signed_twice")):
    r = X.explore(cls, **kw)
    ok(getattr(r, field), f"broken version not caught: {name}: {r}")
    ok(not getattr(X.explore(S.ChipStore, **kw), field), f"the real one passes where the broken one fails: {name}")
# the same for the order over a counter with data
class AnyRecord(S.AtomicStore):                            # takes any record of the right gen from flash
    def load(self):
        st = super().load()
        return self.bank(st.gen) or st
class Drops(S.AtomicStore):                                # does not finish a complete record
    skip = None
    def pair(self):
        got = super().pair(); self.skip = got[0] + 1; return got
    def load(self):
        try: return super().load()
        finally: self.skip = None
    def bank(self, g): return None if g == self.skip else super().bank(g)
class NoCheck(S.AtomicStore):                              # believes "done" without reading back
    def turn(self, st):
        try: self.chip.decrement(self.zone_of(st))
        except C.ChipError as e: raise S.Again("") from e
for name, cls, kw, field in (
        ("any record of the right gen", AnyRecord, dict(cuts=1, ops=3, copies=2, restores=2), "signed_twice"),
        ("unfinished record dropped", Drops, dict(cuts=1, ops=3, kinds=WEAK), "signed_twice"),
        ("answer not checked", NoCheck, dict(cuts=0, errs=1, ops=3, copies=1, restores=1), "signed_twice")):
    r = X.explore(cls, **kw)
    ok(getattr(r, field), f"broken version not caught: {name}: {r}")
    ok(not getattr(X.explore(S.AtomicStore, **kw), field), f"the real one passes where the broken one fails: {name}")
print("8 broken versions of chip and 3 of atomic caught")

print(f"hwsim: {n} checks passed ({'deep' if deep else 'quick'} bounds). {D.LABEL}")
