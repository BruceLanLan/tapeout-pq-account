#!/usr/bin/env python3
"""Lying witness, clone races, retire / replace / bind and killed clients under network faults (2026-12-23).

Follows scripts/net_fault_selftest.py (which stays as it is) and reuses its proxy, devices and uniqueness oracle.
AI-agent review, no third-party audit. Everything runs on 127.0.0.1; witnesses are real processes behind real sockets.

Parts:
  race     two copies of one state race at the sign write, split made exact by per-device proxies: copy B is paused
           between its read and its first write while copy A's whole write runs and reaches only chosen witnesses.
           Every split of the same-gen records on MultiHighWater (n=4 w=3 r=3 f=1) and RobustMultiHighWater (n=5 w=4
           r=4 f=1). Then: which copy can go on, Signer.recover() from a new device and from both copies, how many
           reserved leaves were counted, and what the operator can do (empty one witness's log of that key).
           Also with a recover() as one side of the race (its reserved leaf is counted before its write).
  liar     RobustMultiHighWater n=5 w=4 r=4 f=1 with witness 0 a LIAR process that holds the real shared secret: it
           keeps several logs of one key and answers each client port from the one the lie needs (lower next, higher
           next, an older record, an empty log, another record for another client). Told only to devices without
           pins (a stale copy, a new device) it stays honest towards the signing device and keeps receiving its
           writes; told to everyone, the signing device's pins catch it. With no network fault, with random faults
           on every link, and with one honest witness unreachable (that is two faults: beyond f = 1, so only safety
           is expected there). A stale copy helped by the liar must be refused; a lost state recovers, twice.
  ablate   one client rule removed at a time (LYING_VARIANT=...), each with a directed schedule that must end in two
           released signatures on one leaf, and must NOT on the unchanged code:
             no_w            a record is adopted although fewer than w witnesses hold it after repair
             no_next         witnesses that agree on (gen, mac) count as agreeing; `next` from the first holder
             next_plurality  same, `next` by plurality, ties to the higher (the rule before 2026-12-09): expected to
                             survive the lowered-next schedule (the liar is outvoted), reported either way
  admin    KeyLedger.retire(), Signer.replace() and Signer.bind() with their write hit by a network fault, on one
           witness (the call must succeed on a multi-witness mark) and on enough witnesses to lose the quorum;
           and a recover() that finishes an interrupted recovery and then fails its next read
  kill     a client PROCESS is SIGKILLed while its write is lost, held back, or recorded but unanswered; then the
           device is reopened: new, allocate, sign, recover, retire, replace, bind
  latency  median time of allocate + sign with a local file, one witness, five witnesses, five with the liar; real
           fsync (NETFAULT_REAL_FSYNC=1 is set for this part), loopback, no proxies
Not here: power loss, more than one lying witness, witnesses on other machines, a liar that also delays its answers.
Usage: python3 scripts/lying_witness_selftest.py            (exit 0 = no violation, both removed rules gave a reuse)
       python3 scripts/lying_witness_selftest.py --part race [-v] [--only substr]
At most 4 processes of this test work at once (LYING_JOBS).
"""
from __future__ import annotations

import inspect
import json
import os
import random
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import types
import warnings

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from pq import remote_hw as R  # noqa: E402

VARIANT = os.environ.get("LYING_VARIANT", "")
os.environ.pop("NETFAULT_MUTANT", None)                 # the older test's broken variants are not used here


# ---------------------------------------------------------------- the lying witness (its own process)
def liar_main(d: str, secret_hex: str, ctl_path: str, ports: list) -> None:
    """A witness with the real secret and several logs ("views") of every key. The control file says which views
    take a write (frozen / only from some ports), how a view alters `next`, and which view answers a port's reads
    and writes. Every answer is a genuine receipt under the real secret."""
    secret = bytes.fromhex(secret_hex)
    if not os.environ.get("NETFAULT_REAL_FSYNC"):
        R._full_fsync = lambda fd: None
    lock, stores = threading.Lock(), {}
    alter = {"low": lambda nx: max(0, nx - 1), "high": lambda nx: nx + 1}

    def store(name: str):
        if name not in stores:
            p = os.path.join(d, name)
            if not os.path.isdir(p):
                R.LogStore.create(p, secret).close()
            stores[name] = R.LogStore(p, secret)
        return stores[name]

    class Shim:
        def __init__(self, port):
            self.port = port

        def handle(self, req):
            try:
                with open(ctl_path) as f:
                    c = json.load(f)
            except (OSError, ValueError):
                c = {}
            views = c.get("views") or {"T": {}}
            op = req.get("op")
            ans = (c.get("route", {}).get(str(self.port)) or {}).get(op, "T")
            out = None
            with lock:
                for name in sorted(views):
                    v, mine = views[name], name == ans
                    if op != "cas" and not mine:
                        continue
                    if op == "cas" and not mine and (v.get("frozen") or ("ports" in v and self.port not in v["ports"])):
                        continue
                    q = req
                    try:
                        if op == "cas" and v.get("next"):
                            q = dict(req, next=alter[v["next"]](req["next"]))
                            ex = None if q["expect"] is None else tuple(q["expect"])
                            q["tag"] = R.request_tag(R.mac_key(secret, q["fp"]), q["fp"], q["nonce"], "cas",
                                                     q["since"], ex, q["gen"], q["next"], q["mac"])
                    except (KeyError, TypeError):
                        q = req
                    try:
                        r = store(name).handle(q)
                    except R._Refuse:
                        if mine:
                            raise
                        continue
                    if mine:
                        out = r
            if out is None:
                raise R._Refuse(503, "no view answers")
            return out

    for p in ports:
        handler = type("Handler", (R._Handler,), {"store": Shim(p), "timeout": 10.0, "deadline": 30.0})
        listener = type("Listener", (R._CappedServer,), {"request_queue_size": 128, "daemon_threads": True,
                                                         "max_connections": 512})
        httpd = listener((R.LOOPBACK, p), handler)
        threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    while True:
        time.sleep(3600)


if len(sys.argv) > 1 and sys.argv[1] == "--liar":
    liar_main(sys.argv[2], sys.argv[3], sys.argv[4], [int(x) for x in sys.argv[5:]])
    raise SystemExit(0)

import net_fault_selftest as N  # noqa: E402
from pq import account as A  # noqa: E402
from pq import multi_hw as M  # noqa: E402
from pq import pqsig as PQ  # noqa: E402

N.T_OK = 30.0                                           # a healthy request never times out on a busy machine
TWICE = N.TWICE
ST = {"ops": 0, "ops_ok": 0, "fault_fail": 0, "beyond_ops": 0, "beyond_fail": 0, "burnt": 0, "stops": 0, "dead": 0,
      "recoveries": 0, "recover_fail": 0, "stale_refused": 0, "kills": 0, "races": 0, "race_dead": 0,
      "in_place": 0}
NOTES: list = []


def note(s: str) -> None:
    NOTES.append(s)
    if N.VERBOSE:
        print("  .. " + s, flush=True)


# ---------------------------------------------------------------- test-only variants (one client rule removed)
def _variants() -> None:
    if VARIANT == "no_w":                               # adopt the head although < w witnesses hold it after repair
        src = inspect.getsource(M)
        head, sep, tail = src.partition("class RobustMultiHighWater")
        old = "        if holders < self.w:\n"
        if not sep or tail.count(old) != 1:
            raise SystemExit("FAIL: variant no_w: the rule was not found in pq/multi_hw.py")
        exec(compile(head + sep + tail.replace(old, "        if False:\n"), M.__file__, "exec"), M.__dict__)
        N.KINDS["multi"] = (M.MultiHighWater, 4, 3, 3, 1)
        N.KINDS["robust"] = (M.RobustMultiHighWater, 5, 4, 4, 1)
    elif VARIANT in ("no_next", "next_plurality"):      # `next` is no part of a record's identity
        real = M.RobustMultiHighWater._ask

        def _ask(self, fp):
            heads, logs, fails = real(self, fp)
            seen: dict = {}
            for i in sorted(logs):
                for g, m, nx in logs[i]:
                    seen.setdefault((g, m), []).append(nx)
            if VARIANT == "no_next":
                pick = {gm: v[0] for gm, v in seen.items()}
            else:
                pick = {gm: max(set(v), key=lambda x: (v.count(x), x)) for gm, v in seen.items()}
            logs = {i: [(g, m, pick[(g, m)]) for g, m, _ in log] for i, log in logs.items()}
            return {i: (logs[i][-1] if logs[i] else None) for i in heads}, logs, fails
        M.RobustMultiHighWater._ask = _ask
    elif VARIANT:
        raise SystemExit(f"FAIL: unknown LYING_VARIANT {VARIANT}")


_variants()


# ---------------------------------------------------------------- witnesses, devices
class Liar:
    """The lying witness process, with the same handles as N.Srv. `ports`: one per client it tells apart."""

    def __init__(self, root: str, name: str, nports: int = 2):
        self.dir, self.secret = os.path.join(root, name), N.secret_of(name)
        os.makedirs(self.dir)
        self.ctl = os.path.join(self.dir, "ctl.json")
        self.ports = [N.free_port() for _ in range(nports)]
        self.port, self.p = self.ports[0], None
        self.set()
        self.start()

    def set(self, views: dict | None = None, route: dict | None = None) -> None:
        views = {k: dict(v) for k, v in (views or {"T": {}}).items()}
        for v in views.values():
            if "ports" in v:
                v["ports"] = [self.ports[i] for i in v["ports"]]
        doc = {"views": views, "route": {str(self.ports[i]): r for i, r in (route or {}).items()}}
        with open(self.ctl + ".tmp", "w") as f:
            json.dump(doc, f)
        os.replace(self.ctl + ".tmp", self.ctl)

    def start(self) -> None:
        self.p = subprocess.Popen([sys.executable, "-W", "ignore", os.path.abspath(__file__), "--liar", self.dir,
                                   self.secret.hex(), self.ctl] + [str(p) for p in self.ports])
        end = time.time() + 20
        for port in self.ports:
            while True:
                try:
                    socket.create_connection((N.LOOP, port), timeout=0.2).close()
                    break
                except OSError:
                    if self.p.poll() is not None or time.time() > end:
                        raise RuntimeError("liar process did not start")
                    time.sleep(0.01)

    def kill(self) -> None:                             # SIGKILL: only ever a process this script started
        if self.p is not None:
            if self.p.poll() is None:
                self.p.send_signal(signal.SIGKILL)
            self.p.wait()
            self.p = None

    stop = kill

    def log(self, fp: str, view: str = "T") -> list:
        p = os.path.join(self.dir, view, fp + ".log")
        if not os.path.exists(p):
            return []
        with open(p) as f:
            return [json.loads(x) for x in f.read().splitlines() if x.strip()]


class LNet:
    """n witness processes; witness 0 is the liar when liar=True. Proxies as in N.Net (or none: direct links)."""

    def __init__(self, root: str, kind: str, liar: bool = False, proxied: bool = True):
        os.makedirs(root, exist_ok=True)
        self.root, self.kind, self.n = root, kind, N.KINDS[kind][1]
        self.srv = [Liar(root, "w0") if liar and i == 0 else N.Srv(root, f"w{i}", True) for i in range(self.n)]
        self.liar = self.srv[0] if liar else None
        if proxied:
            self.px = [N.Proxy(s.port) for s in self.srv]
        else:
            self.px = [types.SimpleNamespace(url=f"http://{N.LOOP}:{s.port}", heal=lambda wait=True: None,
                                             close=lambda: None) for s in self.srv]
        self.devs, self.extra = 0, []

    def heal(self) -> None:
        for p in self.px + self.extra:
            p.heal()

    def trim(self) -> None:                             # the per-device proxies of a finished scenario
        for p in self.extra:
            p.heal(False)
            p.close()
        self.extra = []

    def close(self) -> None:
        self.trim()
        for p in self.px:
            p.close()
        for s in self.srv:
            s.stop()


class KProxy(N.Proxy):
    """A proxy whose "blackhole" and "hold_request" rules may carry a hook, run before the request is dropped or
    held (N.Proxy runs hooks only for requests it delivers)."""

    def _pick(self, q: dict) -> dict:
        r = super()._pick(q)
        if r.get("a") in ("blackhole", "hold_request") and r.get("hook"):
            r["hook"]()
        return r


def own(net: LNet, dev, liar_port: int = 0, cls=N.Proxy) -> list:
    """Give this device its own link to every witness (so its requests can be told from another device's)."""
    px = [cls(s.ports[liar_port] if isinstance(s, Liar) else s.port) for s in net.srv]
    net.extra += px
    for i, p in enumerate(px):
        dev.ws[i]._port = dev.ports[i] = p.port
    dev.px = px
    return px


def fresh(net: LNet, name: str, src, liar_port: int = 1):
    """A new device that has the wallet's ledger and nothing else: no state file, no pins, no note."""
    d = N.Dev(net, name, clone_of=src)
    for ext in ("", ".pending", ".unclaimed"):
        if os.path.exists(d.sp + ext):
            os.remove(d.sp + ext)
    own(net, d, liar_port)
    return d


def cls_of(g) -> str:
    return "ok" if g[0] == "ok" else type(g[1]).__name__


def retry(fn, tries: int = 40):
    """Call again while the error is a network one (unavailable, rejected receipt, no quorum)."""
    g = ("err", None)
    for _ in range(tries):
        g = N.attempt(fn)
        if g[0] == "ok" or not isinstance(g[1], R.RemoteHighWaterError):
            return g
        time.sleep(0.01)
    return g


def do_op(who: str, d, k, tag, tries: int = 40):
    """One operation: allocate a leaf and sign one new message with it; the signature is released to the oracle.
    A leaf that was handed out but could not be signed is kept and signed by this device's next operation."""
    g = retry(lambda: PQ.Signer(k, d.sp, high_water=d.hw), tries)
    if g[0] != "ok":
        return g
    s = g[1]
    owed = getattr(d, "owed", None)
    if owed is None:
        g = retry(lambda: s.allocate(), tries)
        if g[0] != "ok":
            return g
        owed = d.owed = (g[1], N.msg(who, tag, g[1]))
    leaf, m = owed
    g = retry(lambda: s.sign(leaf, m), tries)
    if g[0] != "ok":
        return g
    d.owed = None
    N.release(who, k, leaf, m, g[1])
    return "ok", leaf


def recover(d, k, path: str = "rec.json"):
    return PQ.Signer.recover(k, os.path.join(d.dir, path), 0, 2, ledger=d.led, high_water=d.hw)


def recover_again(name: str, d, k, tries: int = 40):
    """recover() onto the same path until it returns, as its own messages say to do. One case is not a rerun: an
    attempt can fail with a network error AFTER it put the recovery state in place (it finished an interrupted
    recovery, then the read that follows failed). recover() then refuses the path (FileExistsError); that message
    must say to open the file with Signer(). Counted, never silent."""
    path = os.path.join(d.dir, "rec.json")
    g = ("err", None)
    for _ in range(tries):
        g = N.attempt(lambda: recover(d, k))
        if g[0] == "err" and isinstance(g[1], FileExistsError) and os.path.exists(path):
            ST["in_place"] += 1
            N.check("Signer()" in str(g[1]), f"E: {name}: recover() after a recovery that is already in place does "
                                             f"not say what to do: {str(g[1])[:200]}")
            g = retry(lambda: PQ.Signer(k, path, high_water=d.hw), tries)
        if g[0] == "ok" or not isinstance(g[1], R.RemoteHighWaterError):
            return g
        time.sleep(0.01)
    return g


def rot_release(who: str, sg, k, tag: bytes) -> int:
    leaf, dg, sig = N.rot_sign(sg, tag)
    N.release(who, k, leaf, dg, sig)
    return leaf


def heads_of(net: LNet, fp: str) -> list:
    out = []
    for s in net.srv:
        lg = s.log(fp)
        out.append((lg[-1]["gen"], lg[-1]["mac"], lg[-1]["next"]) if lg else None)
    return out


def empty_log(srv, fp: str) -> None:
    """What an operator can do to one witness: stop it, remove its log of this key, start it again."""
    srv.kill()
    os.remove(os.path.join(srv.dir, fp + ".log"))
    srv.start()


# ---------------------------------------------------------------- part: race (two copies, exact splits)
RACE = {"multi": [(1, 1), (2, 1), (2, 2), (3, 1)],
        "robust": [(1, 1), (2, 1), (2, 2), (3, 1), (3, 2), (4, 1)]}
# what must come out, per kind and split (a, b = witnesses holding copy A's / copy B's record of the raced gen):
#   who can go on once the network is whole | recover() from a new device | witnesses emptied until a copy goes on
AS_IS, REPIN = "the copy as it is", "the copy, once its pin of the emptied witness is rebuilt"
RACE_EXPECT = {                                         # (kind, a, b, who retries first): alive, split then, remedy
    ("multi", 1, 1, "a"): ("-", "3-1", 1, AS_IS), ("multi", 1, 1, "b"): ("-", "1-3", 1, AS_IS),
    ("multi", 2, 1, "a"): ("-", "3-1", 1, AS_IS), ("multi", 2, 1, "b"): ("-", "2-2", 2, AS_IS),
    ("multi", 2, 2, "a"): ("-", "2-2", 2, AS_IS), ("multi", 2, 2, "b"): ("-", "2-2", 2, AS_IS),
    ("multi", 3, 1, "a"): ("-", "3-1", 1, AS_IS), ("multi", 3, 1, "b"): ("-", "3-1", 1, AS_IS),
    ("robust", 1, 1, "a"): ("a",), ("robust", 1, 1, "b"): ("b",),
    ("robust", 2, 1, "a"): ("a",), ("robust", 2, 1, "b"): ("-", "2-3", 1, REPIN),
    ("robust", 2, 2, "a"): ("-", "3-2", 1, REPIN), ("robust", 2, 2, "b"): ("-", "2-3", 1, REPIN),
    ("robust", 3, 1, "a"): ("a",), ("robust", 3, 1, "b"): ("-", "3-2", 1, REPIN),
    ("robust", 3, 2, "a"): ("-", "3-2", 1, REPIN), ("robust", 3, 2, "b"): ("-", "3-2", 1, REPIN),
    ("robust", 4, 1, "a"): ("a",), ("robust", 4, 1, "b"): ("a",),
}
RACE_DEAD = {"multi": ("StateLost", "new=StateLost+0 a=StateLost+0 b=StateLost+0"),
             "robust": ("QuorumError", "new=QuorumError+0 a=WriteInFlight+0 b=WriteInFlight+0")}


def race_case(net: LNet, name: str, ka: int, kb: int, first: str) -> None:
    n, w = net.n, N.KINDS[net.kind][2]
    k = N.key(name)
    fp = PQ.KeyLedger.fingerprint(k)
    a = N.Dev(net, name + "-a")
    sa = PQ.Signer.new(k, a.sp, reserve=2, ledger=a.led, high_water=a.hw)
    N.sign_new(name + "/before", sa, k, 0)
    leaf = sa.allocate()
    b = N.Dev(net, name + "-b", clone_of=a)             # the copy: same state, same ledger, its own pins
    pa, pb = own(net, a), own(net, b)
    SA, SB = set(range(ka)), set(range(n - kb, n))
    ma, mb = N.msg(name, "a"), N.msg(name, "b")
    res = {}

    def a_goes():                                       # runs while B's first write waits in B's proxy
        for i in range(n):                              # (copy A is its own process: one process runs one Signer
            if i not in SA:                             # call at a time)
                pa[i].rule("close_request", "cas", fp, n=999)
        res["a"] = run_client(net, a, pa, name, "sign", leaf, ma)

    pb[0].rule("pre_hook", "cas", fp, hook=a_goes)
    for i in range(1, n):
        if i not in SB:
            pb[i].rule("close_request", "cas", fp, n=999)
    res["b"] = N.attempt(lambda: PQ.Signer(k, b.sp, high_water=b.hw).sign(leaf, mb))
    if "a" not in res:
        raise RuntimeError("copy B made no write: the schedule did not run")
    for who, m in (("a", ma), ("b", mb)):
        if res[who][0] == "ok":
            N.release(f"{name}/{who}", k, leaf, m, res[who][1])
    for p in pa + pb:
        p.heal()
    hd = heads_of(net, fp)
    top = max(h[0] for h in hd)
    N.check(len({hd[i] for i in SA}) == 1 and len({hd[i] for i in SB}) == 1 and hd[0][:2] != hd[n - 1][:2]
            and all(hd[i][0] == top for i in SA | SB) and all(hd[i][0] == top - 1 for i in set(range(n)) - SA - SB),
            f"{name}: the split is not {ka}-{kb}: heads {[(h[0], h[1][:6]) for h in hd]}")
    N.check((res["a"][0] == "ok") == (ka >= w) and res["b"][0] == "err",
            f"{name}: during the race A {cls_of(res['a'])}, B {cls_of(res['b'])}")
    ST["races"] += 1
    devs = {"a": (a, ma), "b": (b, mb)}

    def try_sign(who, d=None):
        d = d or devs[who][0]
        g = N.attempt(lambda: PQ.Signer(k, d.sp, high_water=d.hw).sign(leaf, devs[who][1]))
        if g[0] == "ok":
            N.release(f"{name}/{who}", k, leaf, devs[who][1], g[1])
        return g

    def goes_on(who, d=None):                           # sign the raced leaf, then one more operation
        g = try_sign(who, d)
        if g[0] == "ok":
            g = N.attempt(lambda: N.sign_new(f"{name}/{who}/on", PQ.Signer(k, (d or devs[who][0]).sp,
                                                                           high_water=(d or devs[who][0]).hw), k, 1))
        return g

    order = ["a", "b"] if first == "a" else ["b", "a"]
    out = {}
    for _ in range(2):
        for who in order:
            out[who] = goes_on(who)
    alive = [x for x in order if out[x][0] == "ok"]
    N.check(len(alive) <= 1, f"{name}: both copies go on")
    for who in order:
        if out[who][0] == "err":
            N.check(isinstance(out[who][1], (PQ.StateLost, M.QuorumError)),
                    f"E: {name}: copy {who}: {type(out[who][1]).__name__}: {str(out[who][1])[:160]}")
    got = {"alive": "".join(alive) or "-", "a": cls_of(out["a"]), "b": cls_of(out["b"])}
    rec, wiped, how = {}, 0, ""
    if not alive:
        ST["race_dead"] += 1
        for who in ("new", "a", "b"):                   # a new device with the ledger, then each copy's own device
            d = fresh(net, name + "-new", a, 0) if who == "new" else devs[who][0]
            before = d.led.recoveries(k)
            g = N.attempt(lambda: recover(d, k))
            rec[who] = f"{cls_of(g)}+{d.led.recoveries(k) - before}"
            if g[0] == "ok":
                rot_release(f"{name}/rec-{who}", g[1], k, b"race")
                break
        got["recover"] = " ".join(f"{x}={v}" for x, v in rec.items())
        if not any(v.startswith("ok") for v in rec.values()):
            hd2 = heads_of(net, fp)                     # (a retry re-sends a copy's unanswered writes: the split
            ha = [i for i in range(n) if hd2[i] == hd[0]]          # may have grown since the race)
            hb = [i for i in range(n) if hd2[i] == hd[n - 1]]
            got["split"] = f"{len(ha)}-{len(hb)}"
            maj = "a" if len(ha) >= len(hb) else "b"
            d0 = devs[maj][0]
            for i in (hb if maj == "a" else ha):        # the operator empties the minority's witnesses, one by one
                empty_log(net.srv[i], fp)
                wiped += 1
                g = goes_on(maj)
                how = "the copy as it is"
                if g[0] != "ok":                        # the device forgets what it saw of that witness (C-F4)
                    x = d0.ws[i]
                    os.remove(x.path)
                    R.RemoteHighWater.create(x.path, x.url, net.srv[i].secret, N.T_OK)
                    g = goes_on(maj)
                    how = "the copy, once its pin of the emptied witness is rebuilt"
                if g[0] != "ok":
                    g = goes_on(maj, N.Dev(net, name + f"-moved{wiped}", clone_of=d0))
                    how = "the copy's files on a new device"
                if g[0] != "ok":
                    d = fresh(net, name + f"-new{wiped}", a, 0)
                    before = d.led.recoveries(k)
                    g = N.attempt(lambda: recover(d, k))
                    how = f"recover() on a new device (+{d.led.recoveries(k) - before} reserved leaf)"
                    if g[0] == "ok":
                        rot_release(f"{name}/rec-after", g[1], k, b"race")
                if g[0] == "ok":
                    break
                how = f"nothing ({cls_of(g)})"
            got["remedy"] = f"{wiped} emptied, then {how}"
    note(f"{name}: " + "; ".join(f"{x} {v}" for x, v in got.items()))
    want = RACE_EXPECT[(net.kind, ka, kb, first)]
    if len(want) == 1:
        exp = {"alive": want[0], "a": "ok" if want[0] == "a" else "StateLost",
               "b": "ok" if want[0] == "b" else "StateLost"}
    else:
        err, rec_ = RACE_DEAD[net.kind]
        exp = {"alive": "-", "a": err, "b": err, "recover": rec_, "split": want[1],
               "remedy": f"{want[2]} emptied, then {want[3]}"}
    N.check(got == exp, f"{name}: outcome {got}, expected {exp}")


RACE_REC_EXPECT = {
    (3, 2): {"a": "QuorumError", "recovery": "QuorumError", "counted": 1, "split": "3-2",
             "remedy": "1 emptied, pin rebuilt: the live copy goes on", "later recovery": "leaf 7"},
    (2, 3): {"a": "QuorumError", "recovery": "QuorumError", "counted": 1, "split": "2-3",
             "remedy": "1 emptied, pin rebuilt: the recovery goes on on leaf 6", "a after": "StateLost"},
}


def race_recover_case(net: LNet, name: str, ka: int, kb: int) -> None:
    """One side of the race is a recovery: a new device with the ledger calls recover() while copy A is still
    signing (which the signer's rules forbid; this is what it costs). recover() counts its reserved leaf in the
    ledger BEFORE its takeover write, so here a leaf is counted."""
    n = net.n
    k = N.key(name)
    fp = PQ.KeyLedger.fingerprint(k)
    a = N.Dev(net, name + "-a")
    sa = PQ.Signer.new(k, a.sp, reserve=2, ledger=a.led, high_water=a.hw)
    N.sign_new(name + "/before", sa, k, 0)
    leaf = sa.allocate()
    b = fresh(net, name + "-b", a, 0)
    pa, pb = own(net, a), b.px
    SA, SB = set(range(ka)), set(range(n - kb, n))
    ma = N.msg(name, "a")
    res = {}

    def a_goes():
        for i in range(n):
            if i not in SA:
                pa[i].rule("close_request", "cas", fp, n=999)
        res["a"] = run_client(net, a, pa, name, "sign", leaf, ma)

    pb[0].rule("pre_hook", "cas", fp, hook=a_goes)
    for i in range(1, n):
        if i not in SB:
            pb[i].rule("close_request", "cas", fp, n=999)
    res["b"] = N.attempt(lambda: recover(b, k))
    if "a" not in res:
        raise RuntimeError("the recovery made no write: the schedule did not run")
    for p in pa + pb:
        p.heal()
    hd = heads_of(net, fp)
    top = max(h[0] for h in hd)
    N.check(len({hd[i] for i in SA}) == 1 and len({hd[i] for i in SB}) == 1 and hd[0][:2] != hd[n - 1][:2]
            and all(hd[i][0] == top for i in SA | SB) and all(hd[i][0] == top - 1 for i in set(range(n)) - SA - SB),
            f"{name}: the split is not {ka}-{kb}: heads {[(h[0], h[1][:6]) for h in hd]}")
    N.check(res["a"][0] == "err" and res["b"][0] == "err" and b.led.recoveries(k) == 1,
            f"{name}: during the race A {cls_of(res['a'])}, recovery {cls_of(res['b'])}, "
            f"{b.led.recoveries(k)} recoveries counted")
    ST["races"] += 1

    def a_on():
        g = N.attempt(lambda: PQ.Signer(k, a.sp, high_water=a.hw).sign(leaf, ma))
        if g[0] == "ok":
            N.release(f"{name}/a", k, leaf, ma, g[1])
            g = N.attempt(lambda: N.sign_new(f"{name}/a/on", PQ.Signer(k, a.sp, high_water=a.hw), k, 1))
        return g

    def b_on():                                         # the same path again, as recover()'s messages say
        g = recover_again(name, b, k, 2)
        if g[0] == "ok":
            g = N.attempt(lambda: rot_release(f"{name}/recovery", g[1], k, b"race"))
        return g

    out = {}
    for _ in range(2):
        out["a"], out["b"] = a_on(), b_on()
    got = {"a": cls_of(out["a"]), "recovery": cls_of(out["b"]), "counted": b.led.recoveries(k)}
    if out["a"][0] == "err" and out["b"][0] == "err":
        ST["race_dead"] += 1
        hd2 = heads_of(net, fp)
        ha = [i for i in range(n) if hd2[i] == hd[0]]
        hb = [i for i in range(n) if hd2[i] == hd[n - 1]]
        got["split"] = f"{len(ha)}-{len(hb)}"
        maj = "a" if len(ha) >= len(hb) else "recovery"
        wiped, g = 0, ("err", None)
        for i in (hb if maj == "a" else ha):
            empty_log(net.srv[i], fp)
            wiped += 1
            x = (a if maj == "a" else b).ws[i]
            os.remove(x.path)
            R.RemoteHighWater.create(x.path, x.url, net.srv[i].secret, N.T_OK)
            g = a_on() if maj == "a" else b_on()
            if g[0] == "ok":
                break
        got["remedy"] = f"{wiped} emptied, pin rebuilt: the {'live copy' if maj == 'a' else 'recovery'} " \
                        f"{'goes on' if g[0] == 'ok' else cls_of(g)}" + (f" on leaf {g[1]}" if maj != "a" else "")
        if maj == "a":                                  # the state is lost later: what is left for a recovery?
            c = fresh(net, name + "-c", b, 0)
            g = N.attempt(lambda: recover(c, k))
            if g[0] == "ok":
                g = N.attempt(lambda: rot_release(f"{name}/later", g[1], k, b"later"))
            got["later recovery"] = f"leaf {g[1]}" if g[0] == "ok" else cls_of(g)
        else:
            got["a after"] = cls_of(a_on())
    note(f"{name}: " + "; ".join(f"{x} {v}" for x, v in got.items()))
    want = RACE_REC_EXPECT.get((ka, kb))
    if want is not None:
        N.check(got == want, f"{name}: outcome {got}, expected {want}")


def part_race(root: str) -> None:
    for kind, splits in RACE.items():
        net = None
        try:
            for ka, kb in splits:
                for first in ("a", "b") if kind == "robust" or (ka, kb) == (2, 1) else ("a",):
                    def run(name, ka=ka, kb=kb, first=first):
                        nonlocal net
                        if net is None:
                            net = LNet(os.path.join(root, kind), kind)
                        try:
                            race_case(net, name, ka, kb, first)
                        finally:
                            net.trim()
                    N.scenario(f"race/{kind}/{ka}-{kb}/{first}-first", run)
            for ka, kb in ((3, 2), (2, 3)) if kind == "robust" else ():
                def run2(name, ka=ka, kb=kb):
                    nonlocal net
                    if net is None:
                        net = LNet(os.path.join(root, kind), kind)
                    try:
                        race_recover_case(net, name, ka, kb)
                    finally:
                        net.trim()
                N.scenario(f"race/robust/recovery-races/{ka}-{kb}", run2)
        finally:
            if net is not None:
                net.close()


# ---------------------------------------------------------------- part: liar (within the fault bound)
MODES = ("none", "net", "down")
# (lie, told to every client?, network). Told only to client port 1 (devices without pins: a stale copy, a new
# device), the liar stays honest towards the signing device and so keeps receiving its writes: the stronger liar.
# Told to everyone, the signing device's pins catch it and it counts as a witness that does not answer.
LIAR_CASES = [("honest", False, m) for m in MODES] + \
             [(x, False, m) for x in ("low_next", "stale", "equiv") for m in MODES] + \
             [(x, False, "net") for x in ("high_next", "empty")] + \
             [(x, True, "net") for x in ("low_next", "low_all", "stale", "empty")] + [("stale", True, "down")]


def lie_set(L: Liar, lie: str, phase: int, everyone: bool = False) -> None:
    V, r = {"T": {}}, None
    if lie in ("low_next", "low_all"):                  # reads show every record with next - 1; writes are acked
        V["L"] = {"next": "low"}                        # (low_all: its write receipts carry the lower next too)
        r = {"get": "L"} if lie == "low_next" else {"get": "L", "cas": "L"}
    elif lie == "high_next":
        V["H"] = {"next": "high"}
        r = {"get": "H"}
    elif lie == "stale":                                # from phase 1: reads show the record of phase 0 (an older
        V["O"] = {"frozen": phase > 0}                  # entry), writes are still acked
        r = {"get": "O"} if phase else None
    elif lie == "empty":                                # from phase 1: "I have no record of this key"
        V["E"] = {"ports": []}
        r = {"get": "E"} if phase else None
    elif lie == "equiv":                                # from phase 1: client 1 sees the phase-0 record and gets its
        V["F"] = {"ports": [1]} if phase else {}        # own writes acked on top of it; client 0 sees the truth
        r = {"get": "F", "cas": "F"} if phase else None
    L.set(V, {p: r for p in ((0, 1) if everyone and lie != "equiv" else (1,))} if r else {})


def liar_case(net: LNet, name: str, lie: str, everyone: bool, mode: str, seed: int) -> None:
    L = net.liar
    lie_set(L, lie, 0, everyone)
    k = N.key(name)
    fp = PQ.KeyLedger.fingerprint(k)
    a = N.Dev(net, name + "-a")
    pa = own(net, a, 0)
    PQ.Signer.new(k, a.sp, reserve=2, ledger=a.led, high_water=a.hw)
    bound = mode != "down"

    def ops(count, tries, during_fault):
        for i in range(count):
            ST["ops" if bound or not during_fault else "beyond_ops"] += 1
            g = do_op(name + "/a", a, k, f"{ST['ops']}-{ST['beyond_ops']}", tries)
            if g[0] == "ok":
                if bound or not during_fault:
                    ST["ops_ok"] += 1
            elif during_fault:
                ST["fault_fail" if bound else "beyond_fail"] += 1
                N.check(isinstance(g[1], R.RemoteHighWaterError),
                        f"E: {name}: {type(g[1]).__name__} under faults: {str(g[1])[:200]}")
            else:
                return g
        return "ok", None

    g = ops(1, 5, False)
    N.check(g[0] == "ok", f"{name}: the device could not sign before any fault: {g[1]}")
    old = N.Dev(net, name + "-old", clone_of=a)         # a copy of the state as it is now: stale after the next op
    own(net, old, 1)
    lie_set(L, lie, 1, everyone)
    g = ops(1, 5, False)
    N.check(g[0] == "ok", f"{name}: the device could not sign with the liar lying: {g[1]}")
    if mode == "net":                                   # random faults on every link of the device
        for i, p in enumerate(pa):
            p.chaos = (random.Random(seed * 100 + i), 0.08, N.CHAOS)
        for x in a.ws:
            x.fault_op = "*"
    elif mode == "down":                                # one honest witness unreachable: with the liar, two faults
        pa[2].rule("close_request", None, None, n=10 ** 6)
    g = ops(3, 40 if mode == "net" else 2, True)
    f0 = sum(len(p.fired) for p in pa)
    N.STAT["faults"] += f0
    g = do_op(name + "/old", old, k, "stale", 3)        # the stale copy, on the port the liar lies to
    N.check(g[0] == "err" and isinstance(g[1], (PQ.StateLost, M.QuorumError)),
            f"{name}: the stale copy was not refused: {cls_of(g)} {g[1]}")
    ST["stale_refused"] += g[0] == "err"
    for p in pa:
        p.heal()
    a.calm()
    g = ops(1, 5, False)                                # network whole again, the liar still lying
    if g[0] != "ok":
        ST["stops"] += 1
        N.check(False, f"L: {name}: the device cannot sign after the network healed: {cls_of(g)}: {str(g[1])[:200]}")
    else:
        s = PQ.Signer(k, a.sp, high_water=a.hw)
        lost = sorted(set(range(s.next)) - N.signed_leaves(k))
        ST["burnt"] += len(lost)
        N.check(not lost, f"L: {name}: leaves {lost} were used up without a released signature")
    hd = heads_of(net, fp)[1:]
    N.check(len(set(hd)) == 1, f"{name}: the honest witnesses do not agree afterwards: {hd}")
    probe = fresh(net, name + "-probe", a)              # what the liar tells a device that has no pins
    said = N.attempt(lambda: probe.ws[0].get(fp))
    true, tl = hd[0], heads_of(net, fp)[0]              # tl: the liar's own complete log (it may lag behind)
    told = None if said[0] != "ok" or said[1] is None else (said[1]["gen"], said[1]["mac"], said[1]["next"])
    lying = {"honest": told == true, "low_next": told == (tl[0], tl[1], tl[2] - 1),
             "low_all": told == (tl[0], tl[1], tl[2] - 1), "high_next": told == (tl[0], tl[1], tl[2] + 1),
             "stale": told is not None and told[0] < true[0], "empty": said[0] == "ok" and told is None,
             "equiv": told is not None and told[0] < true[0]}[lie]
    N.check(everyone or tl == true, f"{name}: the liar did not receive the device's writes ({tl} / {true})")
    N.check(lying, f"{name}: the liar did not tell the lie: it said {told}, the honest witnesses hold {true}")
    note(f"{name}: {f0} link faults; the liar tells a new device {told and (told[0], told[2])}, the truth is "
         f"{(true[0], true[2])}")
    # the state is lost: two new devices, each with the wallet's ledger as it was, recover one after the other
    c, d2 = fresh(net, name + "-c", a), fresh(net, name + "-d", a)
    got = []
    for wi, (who, d) in enumerate((("c", c), ("d", d2))):
        if mode == "net":                               # both recoveries run under link faults too
            for i, p in enumerate(d.px):
                p.chaos = (random.Random(seed * 100 + 50 + 10 * wi + i), 0.08, N.CHAOS)
            for x in d.ws:
                x.fault_op = "*"
        g = recover_again(name, d, k)
        N.check(d.led.recoveries(k) == 1, f"L: {name}: device {who} counted {d.led.recoveries(k)} recoveries")
        N.STAT["faults"] += sum(len(p.fired) for p in d.px)
        for p in d.px:
            p.heal()
        d.calm()
        if g[0] == "ok":
            g = N.attempt(lambda: rot_release(f"{name}/rec-{who}", g[1], k, who.encode()))
        got.append(g[1] if g[0] == "ok" else cls_of(g))
        ST["recoveries" if g[0] == "ok" else "recover_fail"] += 1
        if g[0] != "ok" and g is not None:
            N.check(False, f"L: {name}: recover() on new device {who}: {cls_of(g)}: {str(g[1])[:200]}")
    if all(isinstance(x, str) for x in got):            # no recovery either: only the cold backup is left
        ST["dead"] += 1
    N.check(got == [6, 7], f"{name}: two recoveries used reserved leaves {got}, expected [6, 7]")
    g = do_op(name + "/a", a, k, "after recovery", 2)
    N.check(g[0] == "err", f"{name}: the old state still signs after a recovery took over")


def part_liar(root: str) -> None:
    net = None
    try:
        for ci, (lie, everyone, mode) in enumerate(LIAR_CASES):
            def run(name, lie=lie, everyone=everyone, mode=mode, seed=ci):
                nonlocal net
                if net is None:
                    net = LNet(root, "robust", liar=True)
                try:
                    liar_case(net, name, lie, everyone, mode, seed)
                finally:
                    net.trim()
                    net.liar.set()
            N.scenario(f"liar/{lie}{'-all' if everyone else ''}/{mode}", run)
    finally:
        if net is not None:
            net.close()


# ---------------------------------------------------------------- part: ablate (directed schedules)
def ablate_a(net: LNet, name: str) -> None:
    """Rule: a record is adopted only once w witnesses hold it. Schedule: copy A's sign write reaches the liar
    alone; the liar shows copy B the record before it and acks B's write, so B has all five."""
    L = net.liar
    L.set({"T": {}, "F": {}}, {})
    k = N.key(name)
    fp = PQ.KeyLedger.fingerprint(k)
    a = N.Dev(net, name + "-a")
    pa = own(net, a, 0)
    sa = PQ.Signer.new(k, a.sp, reserve=2, ledger=a.led, high_water=a.hw)
    N.sign_new(name + "/before", sa, k, 0)
    leaf = sa.allocate()
    b = N.Dev(net, name + "-b", clone_of=a)
    own(net, b, 1)
    L.set({"T": {}, "F": {"ports": [1]}}, {1: {"get": "F", "cas": "F"}})
    ma, mb = N.msg(name, "a"), N.msg(name, "b")
    for i in range(1, net.n):
        pa[i].rule("close_request", "cas", fp, n=999)
    ga = N.attempt(lambda: PQ.Signer(k, a.sp, high_water=a.hw).sign(leaf, ma))
    if ga[0] == "ok":
        N.release(name + "/a", k, leaf, ma, ga[1])
    for p in pa:
        p.heal()
    gb = N.attempt(lambda: PQ.Signer(k, b.sp, high_water=b.hw).sign(leaf, mb))
    if gb[0] == "ok":
        N.release(name + "/b", k, leaf, mb, gb[1])
    hh = heads_of(net, fp)[1:]
    hold = sum(1 for h in hh if h == max(hh)) if gb[0] == "ok" else 0
    note(f"{name} [{VARIANT or 'unchanged'}]: A (write on the liar only) {cls_of(ga)}, B {cls_of(gb)}; "
         f"{hold} honest witnesses hold B's record")
    if not VARIANT:
        N.check(isinstance(ga[1], M.QuorumError) and gb[0] == "ok", f"{name}: A {cls_of(ga)}, B {cls_of(gb)}")
        g = N.attempt(lambda: PQ.Signer(k, a.sp, high_water=a.hw).sign(leaf, ma))
        N.check(g[0] == "err" and isinstance(g[1], PQ.StateLost), f"{name}: A afterwards: {cls_of(g)}")


def ablate_b(net: LNet, name: str) -> None:
    """Rule: `next` is part of the record that is compared. Schedule: the normal state signs a rotation on reserved
    leaf 6 (its normal leaves are used up), the state is lost, the liar shows every record with next - 1, and a new
    device recovers."""
    L = net.liar
    lie_set(L, "low_next", 0)                         # told to the new device only: the liar keeps up with the writes
    k = N.key(name)
    a = N.Dev(net, name + "-a")
    own(net, a, 0)
    s = PQ.Signer.new(k, a.sp, reserve=2, ledger=a.led, high_water=a.hw)
    for i in range(6):
        N.sign_new(name + "/a", s, k, i)
    l1 = rot_release(name + "/a-rotate", s, k, b"first")
    c = fresh(net, name + "-c", a)
    fp = PQ.KeyLedger.fingerprint(k)
    said, true = fresh(net, name + "-probe", a).ws[0].get(fp), heads_of(net, fp)[1]
    N.check((said["gen"], said["mac"], said["next"]) == (true[0], true[1], true[2] - 1) and true[2] == 7,
            f"{name}: the liar says next {said['next']}, the honest witnesses hold {true[2]}")
    g = N.attempt(lambda: recover(c, k))
    l2 = None
    if g[0] == "ok":
        g = N.attempt(lambda: rot_release(name + "/recovery", g[1], k, b"second"))
        l2 = g[1] if g[0] == "ok" else None
    note(f"{name} [{VARIANT or 'unchanged'}]: the lost state signed a rotation on reserved leaf {l1}; recovery "
         f"with the liar under-reporting next: {'leaf ' + str(l2) if l2 is not None else cls_of(g)}")
    if VARIANT != "no_next":
        N.check((l1, l2) == (6, 7), f"{name}: leaves {l1}, {l2}: expected 6 then 7")


def part_ablate(root: str) -> None:
    net = None
    try:
        for what, fn in (("a", ablate_a), ("b", ablate_b)):
            def run(name, fn=fn):
                nonlocal net
                if net is None:
                    net = LNet(root, "robust", liar=True)
                try:
                    fn(net, name)
                finally:
                    net.trim()
                    net.liar.set()
            N.scenario(f"ablate/{what}", run)
    finally:
        if net is not None:
            net.close()


# ---------------------------------------------------------------- part: admin (retire, replace, bind)
ADMIN_FAULTS = ("close_request", "drop_receipt", "hold_request", "dup_request", "replay_receipt")
ADMIN_WHERE = {"single": ("one",), "robust": ("one", "quorum")}
OTHER = "0x" + "22" * 20


def exec_op(leaf: int, acct: str = N.ACCT, max_nonce=None):
    return A.ExecOp(1, acct, 0, leaf, 2 ** 40, OTHER, 0, 50_000, b"", max_nonce=max_nonce)


def sign_more(who: str, k, d, bound: bool = False) -> None:
    """One more operation (a bound key signs only with the operation's fields)."""
    s = PQ.Signer(k, d.sp, high_water=d.hw)
    if not bound:
        N.sign_new(who, s, k, "more")
        return
    lf = s.allocate()
    x = exec_op(lf)
    N.release(who, k, lf, x.digest(), s.sign(lf, x.digest(), op=x))


def after_retire(net: LNet, name: str, k, a, b, c, w: int) -> None:
    """Once retire() has returned: nothing signs, nothing recovers, the mark is sealed."""
    fp = PQ.KeyLedger.fingerprint(k)
    N.check(a.led.retired(k) is not None, f"{name}: the ledger does not say retired")
    for who, d in (("a", a), ("copy", b)):
        g = N.attempt(lambda: N.sign_new(f"{name}/{who}", PQ.Signer(k, d.sp, high_water=d.hw), k, "after retire"))
        N.check(g[0] == "err" and isinstance(g[1], (PQ.StateLost, PQ.KeyReuse)),
                f"{name}: state {who} after retire: {cls_of(g)}")
    g = N.attempt(lambda: recover(a, k))
    N.check(g[0] == "err" and isinstance(g[1], PQ.KeyReuse), f"{name}: recover() with the ledger: {cls_of(g)}")
    g = N.attempt(lambda: recover(c, k))                # a device whose ledger copy has no retire line
    N.check(g[0] == "err" and isinstance(g[1], PQ.StateLost) and c.led.recoveries(k) == 0,
            f"{name}: recover() with an older ledger copy: {cls_of(g)}, {c.led.recoveries(k)} leaves counted")
    g = N.attempt(lambda: PQ.Signer.new(k, os.path.join(c.dir, "again.json"), reserve=2, ledger=c.led,
                                        high_water=c.hw))
    N.check(g[0] == "err", f"{name}: Signer.new() for the retired key: {cls_of(g)}")
    sealed = sum(1 for h in heads_of(net, fp) if h is not None and h[1] == PQ.RETIRED_MAC and h[2] == 1 << k.h)
    N.check(sealed >= w, f"{name}: {sealed} witnesses hold the seal, {w} needed")


def admin_case(net: LNet, name: str, what: str, fault: str, where: str) -> None:
    cls, n, w, r, f = N.KINDS[net.kind]
    k = N.key(name)
    fp = PQ.KeyLedger.fingerprint(k)
    a = N.Dev(net, name)
    s = PQ.Signer.new(k, a.sp, reserve=2, ledger=a.led, high_water=a.hw)
    leaf = s.allocate()
    m = N.msg(name, 0)
    N.release(name, k, leaf, m, s.sign(leaf, m))
    idxs = [0] if (where == "one" or cls is None) else list(range(n - w + 1))
    want = N.FAULTS[fault][1]
    if cls is not None:
        want = "ok" if (where == "one" or want == "ok") else "quorum"
    b = c = None
    if what == "retire":
        b = N.Dev(net, name + "-copy", clone_of=a)
        c = fresh(net, name + "-c", a, 0)
        fn = lambda: a.led.retire(k, "selftest", high_water=a.hw)  # noqa: E731
    elif what == "replace":
        fn = lambda: PQ.Signer(k, a.sp, high_water=a.hw).replace(leaf)  # noqa: E731
    else:
        fn = lambda: PQ.Signer(k, a.sp, high_water=a.hw).bind(1, N.ACCT, ledger=a.led)  # noqa: E731
    for i in idxs:
        net.px[i].rule(fault, "cas", fp)
        if fault in ("hold_request", "hang_receipt"):
            a.ws[i].fault_op = "cas"
    g = N.attempt(fn)
    a.calm()
    fired = sum(net.px[i].count(fault, fp) for i in idxs)
    N.STAT["faults"] += fired
    N.check(fired == len(idxs), f"{name}: {fired} of {len(idxs)} faults met a write")
    net.heal()
    if want == "ok":
        N.check(g[0] == "ok", f"{name}: {what}() failed although the write had its quorum: {cls_of(g)}: {g[1]}")
    else:
        N.expect_error(name, g, want)
    if what == "retire" and g[0] == "err":
        N.check(a.led.retired(k) is None, f"{name}: the ledger says retired before the mark is sealed")
    if g[0] == "err":                                   # run it again: it must complete
        g = N.attempt(fn)
        N.check(g[0] == "ok", f"L: {name}: {what}() again after the fault: {cls_of(g)}: {g[1]}")
    late = [x for i in idxs for x in net.px[i].release(fp)]        # held-back writes arrive now
    if fault == "hold_request":
        N.check(len(late) == len(idxs) and all(x in ("ok", "conflict", "badgen") for x in late),
                f"{name}: late deliveries answered {late}")
    if what == "retire":
        after_retire(net, name, k, a, b, c, w)
        return
    s = PQ.Signer(k, a.sp, high_water=a.hw)
    if what == "replace":
        nl, mn = g[1] if g[0] == "ok" else (None, None)
        N.check((nl, mn) == (leaf + 1, leaf), f"L: {name}: replace() gave leaf {nl}, maxNonce {mn}; expected "
                                              f"{leaf + 1}, {leaf}")
        if nl is not None:
            x = exec_op(nl, max_nonce=mn)
            N.release(name + "/replacement", k, nl, x.digest(), s.sign(nl, x.digest(), op=x))
    else:
        want_b = a.led.binding(k)
        N.check(want_b is not None and s.binding == want_b, f"{name}: ledger binding {want_b}, state {s.binding}")
        lf = s.allocate()
        bad, good = exec_op(lf, OTHER), exec_op(lf)
        gb = N.attempt(lambda: s.sign(lf, bad.digest(), op=bad))
        N.check(gb[0] == "err" and isinstance(gb[1], PQ.BindingMismatch),
                f"{name}: an operation of another account: {cls_of(gb)}")
        N.release(name + "/bound", k, lf, good.digest(), s.sign(lf, good.digest(), op=good))
    sign_more(name + "/after", k, a, what == "bind")
    N.burnt_check(name, PQ.Signer(k, a.sp, high_water=a.hw), k)
    hd = heads_of(net, fp)
    N.check(sum(1 for h in hd if h == max(hd)) >= w, f"{name}: heads afterwards {[(h[0], h[2]) for h in hd]}")


def finish_then_fail(net: LNet, name: str) -> None:
    """recover() loses its takeover write (no quorum); the rerun on the same path finishes it and then the read
    that follows fails. The recovery is in place although the call raised: the next recover() must say so."""
    n, w = net.n, N.KINDS[net.kind][2]
    hit = None
    for skip in range(8):                               # which read of the rerun fails: the first that comes after
        k = N.key(f"{name}/{skip}")                     # the takeover write landed
        fp = PQ.KeyLedger.fingerprint(k)
        a = N.Dev(net, f"{name}-{skip}")
        s = PQ.Signer.new(k, a.sp, reserve=2, ledger=a.led, high_water=a.hw)
        N.sign_new(name, s, k, 0)
        c = fresh(net, f"{name}-{skip}-c", a, 0)
        path = os.path.join(c.dir, "rec.json")
        for i in range(n - w + 1):
            c.px[i].rule("close_request", "cas", fp)
        g = N.attempt(lambda: recover(c, k))
        N.check(g[0] == "err" and isinstance(g[1], M.QuorumError) and os.path.exists(path + ".pending")
                and c.led.recoveries(k) == 1, f"{name}: the interrupted recovery: {cls_of(g)}")
        for i in range(n - w + 1):
            c.px[i].rule("close_request", "get", fp, skip=skip, n=999)
        g = N.attempt(lambda: recover(c, k))
        for p in c.px:
            p.heal()
        if g[0] == "err" and os.path.exists(path):
            hit = skip
            N.check(isinstance(g[1], M.QuorumError), f"E: {name}: {cls_of(g)}: {str(g[1])[:200]}")
            before = ST["in_place"]
            g = recover_again(name, c, k)
            N.check(g[0] == "ok" and ST["in_place"] == before + 1 and c.led.recoveries(k) == 1,
                    f"L: {name}: after the recovery was in place: {cls_of(g)}, {c.led.recoveries(k)} counted")
            if g[0] == "ok":
                N.check(rot_release(name + "/rec", g[1], k, b"in place") == 6, f"{name}: not reserved leaf 6")
            break
        g = recover_again(name, c, k)                   # (the fault met an earlier or a later read: finish and go on)
        N.check(g[0] == "ok" and c.led.recoveries(k) == 1, f"L: {name}: rerun of the recovery: {cls_of(g)}")
        net.trim()
    N.check(hit is not None, f"{name}: no read failed right after the takeover write landed")
    note(f"{name}: recover() finished an interrupted recovery, then raised QuorumError (read {hit} of the rerun "
         f"failed); the state file was in place and the next recover() said to open it with Signer()")


def part_admin(root: str) -> None:
    for kind in ADMIN_WHERE:
        net = None
        try:
            for what in ("retire", "replace", "bind"):
                for fault in ADMIN_FAULTS:
                    for where in ADMIN_WHERE[kind]:
                        def run(name, what=what, fault=fault, where=where):
                            nonlocal net
                            if net is None:
                                net = LNet(os.path.join(root, kind), kind)
                            try:
                                admin_case(net, name, what, fault, where)
                            finally:
                                net.heal()
                                net.trim()
                        N.scenario(f"admin/{kind}/{what}/{fault}/{where}", run)
            if kind == "robust":
                def run2(name):
                    nonlocal net
                    if net is None:
                        net = LNet(os.path.join(root, kind), kind)
                    try:
                        finish_then_fail(net, name)
                    finally:
                        net.heal()
                        net.trim()
                N.scenario("admin/robust/recover-finish-then-fail", run2)
        finally:
            if net is not None:
                net.close()


# ---------------------------------------------------------------- part: kill (a client process dies in a fault)
KILL_OPS = ("new", "alloc", "sign", "recover", "retire", "replace", "bind")
KILL_AT = {"lost": "blackhole", "held": "hold_request", "applied": "hook_drop"}


def run_client(net: LNet, d, px: list, label: str, op: str, leaf=None, m: bytes | None = None, h: int = 3):
    """Run one Signer call of device d in its own process, to the end. ("ok", signature or None) or ("err", e)."""
    cfg = {"label": label, "h": h, "kind": net.kind, "dir": d.dir, "urls": [p.url for p in px], "op": op,
           "secrets": [x.secret.hex() for x in net.srv], "leaf": leaf, "m": m.hex() if m else None,
           "out": os.path.join(d.dir, f"client-out-{time.time_ns()}.json")}
    with open(cfg["out"] + ".cfg", "w") as fh:
        json.dump(cfg, fh)
    subprocess.run([sys.executable, "-W", "ignore", os.path.abspath(__file__), "--client", cfg["out"] + ".cfg"],
                   timeout=120)
    with open(cfg["out"]) as fh:
        o = json.load(fh)
    if "err" in o:
        e = {"StateLost": PQ.StateLost, "QuorumError": M.QuorumError, "RemoteUnavailable": R.RemoteUnavailable,
             "LeafReuse": PQ.LeafReuse}.get(o["err"], RuntimeError)(o["err"] + ": " + o["msg"])
        return "err", e
    sig = o.get("sig")
    return "ok", (sig[0], [bytes.fromhex(x) for x in sig[1]], [bytes.fromhex(x) for x in sig[2]]) if sig else None


def client_main(cfg_path: str) -> None:
    with open(cfg_path) as f:
        cfg = json.load(f)
    try:
        client_op(cfg)
    except Exception as e:  # noqa: BLE001
        with open(cfg["out"], "w") as f:
            json.dump({"err": type(e).__name__, "msg": str(e)[:300]}, f)


def client_op(cfg: dict) -> None:
    warnings.simplefilter("ignore")
    k = N.key(cfg["label"], cfg["h"])
    d = cfg["dir"]
    hw = N.open_marks(cfg["kind"], d, cfg["urls"], cfg["secrets"], 60.0)
    led, sp, op, out = PQ.KeyLedger(os.path.join(d, "keys.jsonl")), os.path.join(d, "s.json"), cfg["op"], {}
    if op == "new":
        PQ.Signer.new(k, sp, reserve=2, ledger=led, high_water=hw)
    elif op == "alloc":
        out["leaf"] = PQ.Signer(k, sp, high_water=hw).allocate()
    elif op == "sign":
        sig = PQ.Signer(k, sp, high_water=hw).sign(cfg["leaf"], bytes.fromhex(cfg["m"]))
        out["sig"] = [sig[0], [x.hex() for x in sig[1]], [x.hex() for x in sig[2]]]
    elif op == "recover":
        PQ.Signer.recover(k, os.path.join(d, "rec.json"), 0, 2, ledger=led, high_water=hw)
    elif op == "retire":
        led.retire(k, "selftest", high_water=hw)
    elif op == "replace":
        out["new"] = PQ.Signer(k, sp, high_water=hw).replace(cfg["leaf"])
    elif op == "bind":
        PQ.Signer(k, sp, high_water=hw).bind(1, N.ACCT, ledger=led)
    with open(cfg["out"], "w") as f:
        json.dump(dict(out, done=op), f)


def kill_case(net: LNet, name: str, op: str, at: str, j: int) -> None:
    cls, n, w, r, f = N.KINDS[net.kind]
    k = N.key(name)
    fp = PQ.KeyLedger.fingerprint(k)
    a = N.Dev(net, name)
    px = own(net, a, 0, KProxy)
    leaf = m = None
    b = c = None
    if op != "new":
        s = PQ.Signer.new(k, a.sp, reserve=2, ledger=a.led, high_water=a.hw)
        N.sign_new(name + "/before", s, k, 0)
        if op in ("sign", "replace"):
            leaf = s.allocate()
            m = N.msg(name, "m")
            if op == "replace":
                N.release(name, k, leaf, m, s.sign(leaf, m))
        if op == "retire":
            b = N.Dev(net, name + "-copy", clone_of=a)
            c = fresh(net, name + "-c", a, 0)
        if op == "recover":                             # the state is lost; this device recovers
            for ext in ("", ".pending", ".unclaimed"):
                if os.path.exists(a.sp + ext):
                    os.remove(a.sp + ext)
    cfg = {"label": name, "h": 3, "kind": net.kind, "dir": a.dir, "urls": [p.url for p in px], "op": op,
           "secrets": [x.secret.hex() for x in net.srv], "leaf": leaf, "m": m.hex() if m else None,
           "out": os.path.join(a.dir, "client-out.json")}
    cfg_path = os.path.join(a.dir, "client.json")
    with open(cfg_path, "w") as fh:
        json.dump(cfg, fh)
    proc = subprocess.Popen([sys.executable, "-W", "ignore", os.path.abspath(__file__), "--client", cfg_path])
    killed = threading.Event()

    def kill():                                         # runs in the proxy while the client waits for this answer
        proc.send_signal(signal.SIGKILL)                # only ever a process this script started
        proc.wait()
        killed.set()
    px[j].rule(KILL_AT[at], "cas", fp, hook=kill)
    try:
        proc.wait(timeout=90)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        N.check(False, f"{name}: the client process hung and was stopped")
    N.check(killed.is_set() and not os.path.exists(cfg["out"]), f"{name}: the client was not killed in the fault "
                                                                 f"(exit {proc.returncode})")
    ST["kills"] += killed.is_set()
    N.STAT["faults"] += 1
    for p in px:
        p.heal()
    sp, hw, led = a.sp, a.hw, a.led
    sign_after = True
    if op == "new":
        g = N.attempt(lambda: PQ.Signer.new(k, sp, reserve=2, ledger=led, high_water=hw))
        N.check(g[0] == "ok", f"L: {name}: Signer.new() again after the kill: {cls_of(g)}: {g[1]}")
    elif op == "alloc":
        s = PQ.Signer(k, sp, high_water=hw)
        lf = s.allocate()
        N.check(lf == 1, f"L: {name}: allocate() after the kill gave leaf {lf}, expected 1 (handed back, not burnt)")
        mm = N.msg(name, "x")
        N.release(name, k, lf, mm, s.sign(lf, mm))
    elif op == "sign":
        s = PQ.Signer(k, sp, high_water=hw)
        g = N.attempt(lambda: s.sign(leaf, N.msg(name, "another")))
        if g[0] == "ok":                                # (allowed only if the killed write left no trace)
            N.release(name + "/other", k, leaf, N.msg(name, "another"), g[1])
        N.check(g[0] == "err" and isinstance(g[1], PQ.LeafReuse),
                f"{name}: another message on the leaf of the killed sign: {cls_of(g)}")
        N.release(name, k, leaf, m, PQ.Signer(k, sp, high_water=hw).sign(leaf, m))
    elif op == "recover":
        g = N.attempt(lambda: recover(a, k, "elsewhere.json"))
        N.check(g[0] == "err" and isinstance(g[1], R.WriteInFlight) and led.recoveries(k) == 1,
                f"{name}: recover() onto another path after the kill: {cls_of(g)}, {led.recoveries(k)} counted")
        g = N.attempt(lambda: recover(a, k))
        N.check(g[0] == "ok" and led.recoveries(k) == 1,
                f"L: {name}: recover() again on the same path: {cls_of(g)}: {g[1]}; {led.recoveries(k)} counted")
        if g[0] == "ok":
            lf = rot_release(name + "/rec", g[1], k, b"kill")
            N.check(lf == 6, f"L: {name}: the finished recovery signs on leaf {lf}, expected 6")
        sign_after = False
    elif op == "retire":
        N.check(led.retired(k) is None, f"{name}: the ledger says retired although the client died in the write")
        g = N.attempt(lambda: led.retire(k, "selftest", high_water=hw))
        N.check(g[0] == "ok", f"L: {name}: retire() again after the kill: {cls_of(g)}: {g[1]}")
        late = px[j].release(fp)
        after_retire(net, name, k, a, b, c, w)
        return
    elif op == "replace":
        g = N.attempt(lambda: PQ.Signer(k, sp, high_water=hw).replace(leaf))
        N.check(g[0] == "ok" and tuple(g[1]) == (leaf + 1, leaf),
                f"L: {name}: replace() after the kill: {g[1]}, expected ({leaf + 1}, {leaf})")
        if g[0] == "ok":
            x = exec_op(g[1][0], max_nonce=g[1][1])
            N.release(name + "/replacement", k, g[1][0], x.digest(),
                      PQ.Signer(k, sp, high_water=hw).sign(g[1][0], x.digest(), op=x))
    elif op == "bind":
        g = N.attempt(lambda: PQ.Signer(k, sp, high_water=hw).bind(1, N.ACCT, ledger=led))
        s = PQ.Signer(k, sp, high_water=hw)
        N.check(g[0] == "ok" and s.binding is not None and s.binding == led.binding(k),
                f"L: {name}: bind() again after the kill: {cls_of(g)}; state {s.binding}, ledger {led.binding(k)}")
    late = px[j].release(fp)                            # the dead client's held-back write arrives now
    if at == "held":
        N.check(len(late) == 1 and late[0] in ("ok", "conflict", "badgen"), f"{name}: late delivery: {late}")
    if sign_after:
        sign_more(name + "/after", k, a, op == "bind")
        N.burnt_check(name, PQ.Signer(k, sp, high_water=hw), k)
        if at == "held":
            sign_more(name + "/after-late", k, a, op == "bind")


def part_kill(root: str) -> None:
    for kind in ("single", "robust"):
        n = N.KINDS[kind][1]
        net = None
        try:
            for op in KILL_OPS:
                for at, j in [("lost", 0), ("held", 0), ("applied", 0)] if n == 1 else \
                        [("held", 0), ("applied", 0), ("applied", n - 1)]:
                    def run(name, op=op, at=at, j=j):
                        nonlocal net
                        if net is None:
                            net = LNet(os.path.join(root, kind), kind)
                        try:
                            kill_case(net, name, op, at, j)
                        finally:
                            net.trim()
                    N.scenario(f"kill/{kind}/{op}/{at}/w{j}", run)
        finally:
            if net is not None:
                net.close()


# ---------------------------------------------------------------- part: latency
def part_latency(root: str) -> None:
    def run(name):
        count = int(os.environ.get("LYING_LAT_OPS", "7"))
        res, nets = {}, []

        def measure(tag, mk):
            k = N.key(name + tag, 4)
            s = mk(k)
            ts = []
            for i in range(count + 1):
                t = time.perf_counter()
                N.sign_new(name + tag, s, k, i)
                ts.append(time.perf_counter() - t)
            res[tag] = round(statistics.median(ts[1:]) * 1000, 1)   # the first one warms the connections up

        def remote(kind, liar=False):
            def mk(k):
                net = LNet(os.path.join(root, kind + ("-liar" if liar else "")), kind, liar=liar, proxied=False)
                nets.append(net)
                if liar:
                    lie_set(net.liar, "low_next", 0)
                d = N.Dev(net, "lat")
                return PQ.Signer.new(k, d.sp, reserve=2, ledger=d.led, high_water=d.hw)
            return mk

        def local(k):
            d = os.path.join(root, "file")
            os.makedirs(d)
            led = PQ.KeyLedger.create(os.path.join(d, "keys.jsonl"))
            return PQ.Signer.new(k, os.path.join(d, "s.json"), reserve=2, ledger=led,
                                 high_water=PQ.FileHighWater.create(os.path.join(d, "hw.jsonl")))
        try:
            measure("file", local)
            measure("one", remote("single"))
            measure("five", remote("robust"))
            measure("five_liar", remote("robust", True))
        finally:
            for net in nets:
                net.close()
        res.update(ops=count, fsync=bool(os.environ.get("NETFAULT_REAL_FSYNC")))
        print("LAT " + json.dumps(res), flush=True)
    N.scenario("latency", run)


# ---------------------------------------------------------------- driver
PARTS = {"race": part_race, "liar": part_liar, "ablate": part_ablate, "admin": part_admin, "kill": part_kill,
         "latency": part_latency}
SHARDS = {"race": 2, "liar": 3, "ablate": 1, "admin": 4, "kill": 4, "latency": 1}
#           variant            schedule   must it end in a reuse?
VARIANTS = [("no_w", "ablate/a", True), ("no_next", "ablate/b", True), ("next_plurality", "ablate/b", False)]


def run_part(name: str) -> int:
    warnings.simplefilter("ignore")
    root = tempfile.mkdtemp(prefix="lyingwit-")
    t0 = time.time()
    try:
        PARTS[name](root)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    for x in NOTES:
        print("note " + x, flush=True)
    print("STAT " + json.dumps(dict(N.STAT, **ST, part=name, violations=len(N.VIOL),
                                    seconds=round(time.time() - t0, 1))), flush=True)
    return 1 if N.VIOL else 0


def main() -> int:
    if len(sys.argv) > 2 and sys.argv[1] == "--client":
        client_main(sys.argv[2])
        return 0
    if len(sys.argv) > 2 and sys.argv[1] == "--part":
        if "--shard" in sys.argv:
            N.SHARD[0], N.SHARD[1] = (int(x) for x in sys.argv[sys.argv.index("--shard") + 1].split("/"))
        return run_part(sys.argv[2])
    t0 = time.time()
    me = [sys.executable, "-W", "ignore", os.path.abspath(__file__), "--part"]
    env = {k: v for k, v in os.environ.items() if k not in ("LYING_VARIANT", "NETFAULT_REAL_FSYNC")}
    todo = [(p, None, me + [p, "--shard", f"{i}/{SHARDS[p]}"],
             dict(env, NETFAULT_REAL_FSYNC="1") if p == "latency" else env) for p in PARTS for i in range(SHARDS[p])]
    todo += [("ablate", (v, reuse), me + ["ablate", "--only", only], dict(env, LYING_VARIANT=v))
             for v, only, reuse in VARIANTS]
    todo.sort(key=lambda j: -SHARDS[j[0]] if j[1] is None else 0)
    slots = threading.Semaphore(min(4, int(os.environ.get("LYING_JOBS", "4")) or 4))
    jobs, done = [], {}

    def one(part, var, cmd, env_, i):
        with slots:
            pr = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env_)
            jobs.append(pr)
            try:
                out = pr.communicate(timeout=400)[0]
            except subprocess.TimeoutExpired:
                pr.kill()                               # only ever a process this script started
                out = pr.communicate()[0] + "\n(timed out)"
            done[i] = (part, var, pr, out)
    ts = [threading.Thread(target=one, args=(*j, i), daemon=True) for i, j in enumerate(todo)]
    bad, tot, per, seen, notes, lat, broke = 0, {}, {}, {}, [], None, 0
    try:
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        for i in sorted(done, key=lambda i: (done[i][1] is not None, list(PARTS).index(done[i][0]))):
            part, var, pr, out = done[i]
            lines = out.splitlines()
            stat = [json.loads(x[5:]) for x in lines if x.startswith("STAT ")]
            if var is None:
                if pr.returncode or not stat:
                    bad += 1
                    print(f"FAIL part {part} (exit {pr.returncode}):\n{out[-6000:]}")
                    continue
                for key_, v in stat[0].items():
                    if isinstance(v, (int, float)) and key_ != "seconds":
                        tot[key_] = tot.get(key_, 0) + v
                        per.setdefault(part, {})[key_] = per.get(part, {}).get(key_, 0) + v
                per[part]["max_s"] = max(per[part].get("max_s", 0), stat[0]["seconds"])
                seen[part] = seen.get(part, 0) + 1
                notes += [x for x in lines if x.startswith("note ")]
                lat = next((json.loads(x[4:]) for x in lines if x.startswith("LAT ")), lat)
                if seen[part] == SHARDS[part]:
                    st = per[part]
                    print(f"ok  part {part}: {st['scenarios']} scenarios, {st['checks']} checks, {st['released']} "
                          f"signatures released, 0 violations (slowest of {SHARDS[part]} processes: {st['max_s']} s)")
            else:
                hits = [x for x in lines if x.startswith("VIOLATION") and TWICE in x]
                info = next((x[5:] for x in lines if x.startswith("note ")), "")
                if var[1] and (pr.returncode != 1 or not hits):
                    bad += 1
                    print(f"FAIL removing rule {var[0]} did NOT end in a reuse (exit {pr.returncode}):\n{out[-3000:]}")
                elif not var[1] and (pr.returncode != 0 or hits):
                    bad += 1
                    print(f"FAIL variant {var[0]} was expected to survive this schedule (exit {pr.returncode}):\n"
                          f"{out[-3000:]}")
                elif var[1]:
                    broke += 1
                    print(f"ok  rule removed ({var[0]}): one leaf signed two messages, as it must: {hits[0][11:200]}")
                    print(f"      {info}")
                else:
                    print(f"ok  variant {var[0]}: no reuse on this schedule: {info}")
    finally:
        for pr in jobs:
            if pr.poll() is None:
                pr.kill()
    for x in notes:
        if N.VERBOSE or not x.startswith("note liar/"):
            print("    " + x[5:])
    if bad:
        print(f"lying witness selftest: FAILED ({bad} parts)")
        return 1
    ops = max(1, tot["ops"])
    if lat:
        print(f"    latency, median of {lat['ops']} x (allocate + sign), real fsync, loopback: local file "
              f"{lat['file']} ms, one witness {lat['one']} ms (+{lat['one'] - lat['file']:.1f}), five witnesses "
              f"{lat['five']} ms (+{lat['five'] - lat['file']:.1f} vs file, +{lat['five'] - lat['one']:.1f} vs one), "
              f"five with the liar {lat['five_liar']} ms")
    print(f"    lying witness, n=5 w=4 r=4 f=1, within the bound: {tot['ops']} operations, {tot['ops_ok']} signed, "
          f"{tot['fault_fail']} refused while a fault lasted and signed after; per 100 operations "
          f"{100 * tot['burnt'] / ops:.1f} leaves burnt, {100 * tot['stops'] / ops:.1f} permanent stops. Beyond the "
          f"bound (liar + one witness down): {tot['beyond_fail']} of {tot['beyond_ops']} operations refused. "
          f"{tot['recoveries']} recoveries, {tot['recover_fail']} failed; {tot['stale_refused']} stale copies "
          f"refused")
    print(f"lying witness selftest: {tot['scenarios']} scenarios, {tot['checks']} checks passed, {tot['released']} "
          f"signatures released, 0 leaves signed twice, with the lying witness {tot['burnt']} leaves burnt and "
          f"{tot['stops']} permanent stops, "
          f"{tot['race_dead']} of {tot['races']} directed clone races left no copy alive (a recover() started "
          f"after the race is refused, 0 reserved leaves counted), {tot['in_place']} recoveries in place although "
          f"the call raised, {tot['kills']} clients killed in a fault, {broke} of 2 removed rules gave a reuse "
          f"({time.time() - t0:.0f} s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
