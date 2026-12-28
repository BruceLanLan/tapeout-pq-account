#!/usr/bin/env python3
"""Network-fault checks of the remote high-water mark (pq/remote_hw.py, pq/multi_hw.py) under an unchanged Signer.
TEST keys only; everything runs on 127.0.0.1 in temporary directories. AI-agent review work, no third-party audit.

Between every client and every server sits a fault-injecting TCP proxy (class Proxy below). It reads one whole HTTP
request, looks at its `op` and key id, and then does what the scenario asked for THAT request: forward it or not,
answer or not, cut, delay, duplicate, replay, drip, reset. Unlike remote_hw_selftest.py (which replaces the client's
_post with a stub for most faults) the client's real socket code, its timeouts and the server's real handler run.

Properties checked after every fault, once the network is healed:
  U  no leaf ever releases signatures for two different messages (every signature a caller actually received is
     recorded as (key id, leaf, digest); Signer.sign() verifies each before returning it, the harness verifies the
     first one of every key again);
  L  a pure network fault on ONE device never ends in StateLost, never costs a leaf (every leaf below `next` has a
     released signature, the interrupted allocate() hands the same leaf back, a recovery costs one reserved leaf),
     and the same call succeeds after the heal;
  E  the error raised during the fault is what it is: RemoteUnavailable / QuorumError for loss, delay, cut and
     reset; ReceiptRejected for a replayed or garbled receipt; StateLost only for a copy that really lost a race.
Each scenario also checks that its fault fired and that the server log grew, or did not, as that fault implies.

Parts (run in parallel as subprocesses by default; `--part NAME` runs one in this process):
  single   one server, one device: every fault x {new, allocate, sign, open (get), recover}; and the fault on
           request number k of each call, for every k
  restart  server SIGKILLed between its durable append and the receipt, and right after the receipt (own process)
  clones   two devices holding a copy of the same state (own pins), directed interleavings of every fault
  procs    two OS processes on one state file, and two processes on cloned states, under random seeded faults
           (one server, and both multi-witness marks)
  chaos    one device, many faults in a row on reads, writes and retries, late copies at random moments
  multi    MultiHighWater n=4 w=3 r=3 f=1: faults on 1..n witnesses at once (quorum kept / lost by one / majority /
           all), witnesses that lag and return, the catch-up write lost as well
  robust   RobustMultiHighWater n=5 w=4 r=4 f=1: the same
  split    two cloned devices on the multi-witness marks: partial writes, withheld writes and network splits
Not here: power loss (scripts/multi_hw_power_loss.py), client processes killed during a fault, a lying witness
together with network faults, real wide-area links. Seeds are fixed; which request a random fault meets still
depends on timing in the parts with several processes (procs) and with delayed deliveries (chaos).
The harness is checked against itself: four deliberately broken variants (NETFAULT_MUTANT=...) must each be
reported as a VIOLATION by the part named with it:
  timeout_ok     client treats "no answer" to a write as success                       (clones)
  conflict_ok    client ignores an authenticated "conflict" answer to a write          (clones)
  early_receipt  server sends the receipt before the log line is written               (restart)
  small_quorum   multi-witness quorum forced to w = r = 2 of 4                         (split)
Usage: python3 scripts/net_fault_selftest.py            (exit 0 = no violation and every broken variant caught)
       python3 scripts/net_fault_selftest.py --part single [-v]
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import warnings

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from pq import remote_hw as R  # noqa: E402

MUT = os.environ.get("NETFAULT_MUTANT", "")
LOOP = R.LOOPBACK
T_FAULT, T_OK = 0.3, 5.0            # client timeout while a fault is armed / once the network is healed


def _fast_fsync(*mods) -> None:
    """No fsync in any process of this test, the SIGKILLed server included (F_FULLFSYNC costs tens of ms each on
    macOS, and every request makes several): nothing here cuts power, and a SIGKILLed process keeps what it wrote to
    the page cache. So the ORDER of fsync and receipt is not checked here, only append before receipt; power loss
    is scripts/multi_hw_power_loss.py. NETFAULT_REAL_FSYNC=1 keeps the real one."""
    if os.environ.get("NETFAULT_REAL_FSYNC"):
        return
    for m in mods:
        m._full_fsync = lambda fd: None


def _server_mutants() -> None:
    if MUT == "early_receipt":                          # receipt first, log line 0.4 s later
        real = R.LogStore._append

        def lazy(self, fp, e):
            threading.Timer(0.4, real, (self, fp, e)).start()
        R.LogStore._append = lazy


if len(sys.argv) > 1 and sys.argv[1] == "--server":     # a witness in its own process: no signer code is imported
    _fast_fsync(R)
    _server_mutants()
    _srv = R.HighWaterServer(sys.argv[2], bytes.fromhex(sys.argv[3]), port=int(sys.argv[4]))
    _srv.httpd.serve_forever(poll_interval=0.05)
    raise SystemExit(0)

from pq import account as A  # noqa: E402
from pq import multi_hw as M  # noqa: E402
from pq import pqsig as PQ  # noqa: E402

_fast_fsync(R, M, PQ)
_server_mutants()
if MUT == "timeout_ok":                                 # "no answer" to a write counts as written
    _real_cas = R.RemoteHighWater.cas

    def _cas(self, fp, expect, gen, nxt, mac):
        try:
            _real_cas(self, fp, expect, gen, nxt, mac)
        except R.RemoteUnavailable:
            pass
    R.RemoteHighWater.cas = _cas
if MUT == "conflict_ok":                                # "another copy wrote first" is ignored on a write
    _real_cas2 = R.RemoteHighWater.cas

    def _cas2(self, fp, expect, gen, nxt, mac):
        try:
            _real_cas2(self, fp, expect, gen, nxt, mac)
        except PQ.StateLost:
            pass
    R.RemoteHighWater.cas = _cas2

ACCT = "0x" + "11" * 20
VERBOSE = "-v" in sys.argv
VIOL: list = []
STAT = {"scenarios": 0, "checks": 0, "released": 0, "burnt": 0, "locks": 0, "known_locks": 0, "faults": 0}
REL: dict = {}                                          # (fp, leaf) -> {digest hex: who}


def viol(msg: str) -> None:
    VIOL.append(msg)
    print("VIOLATION: " + msg, flush=True)


def check(cond, what: str) -> bool:
    STAT["checks"] += 1
    if not cond:
        viol(what)
    return bool(cond)


def release(who: str, k, leaf: int, m: bytes, out) -> None:
    """A signature that reached a caller. The only place the uniqueness oracle is fed. Signer.sign() verifies every
    signature itself before it returns it; here the first one of each key is verified again (NETFAULT_VERIFY=1: all)."""
    fp = PQ.KeyLedger.fingerprint(k)
    if (os.environ.get("NETFAULT_VERIFY") or not any(f == fp for f, _ in REL)) and \
            not PQ.verify(k.pub_seed, k.root, leaf, m, out[0], out[1], out[2], target=k.target):
        viol(f"{who}: a released signature on leaf {leaf} does not verify")
    ds = REL.setdefault((fp, leaf), {})
    if m.hex() not in ds:
        ds[m.hex()] = who
        STAT["released"] += 1
    if len(ds) > 1:
        viol(f"U: leaf {leaf} of key {fp[:12]} released signatures for {len(ds)} different messages "
             f"({', '.join(sorted(ds.values()))})")


def signed_leaves(k) -> set:
    fp = PQ.KeyLedger.fingerprint(k)
    return {lf for (f, lf) in REL if f == fp}


def attempt(fn):
    try:
        return "ok", fn()
    except BaseException as e:  # noqa: BLE001
        if isinstance(e, (KeyboardInterrupt, SystemExit)):
            raise
        return "err", e


def rst(s: socket.socket) -> None:
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    s.close()


def free_port() -> int:
    s = socket.socket()
    s.bind((LOOP, 0))
    p = s.getsockname()[1]
    s.close()
    return p


class SynDrop:
    """A port whose connection attempts time out (macOS: a listener with a full backlog drops further SYNs). Checked
    when built; where the system answers or refuses instead, `real` is False and the scenario says so."""

    def __init__(self):
        self.l = socket.socket()
        self.l.bind((LOOP, 0))
        self.l.listen(1)
        self.port, self.fill = self.l.getsockname()[1], []
        self.real = False
        for _ in range(64):
            s = socket.socket()
            s.settimeout(0.15)
            try:
                s.connect((LOOP, self.port))
                self.fill.append(s)
            except socket.timeout:
                self.real = True
                s.close()
                break
            except OSError:
                s.close()
                break

    def close(self):
        for s in self.fill:
            s.close()
        self.l.close()


# ---------------------------------------------------------------- the proxy
class Proxy:
    """One listener in front of one server. Rules are consumed in order: rule(action, op, fp, skip, n) applies
    `action` to the next n requests that match, after letting `skip` matching ones pass."""

    def __init__(self, upstream_port: int):
        self.up = upstream_port
        self.l = socket.socket()
        self.l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.l.bind((LOOP, 0))
        self.l.listen(128)
        self.port = self.l.getsockname()[1]
        self.url = f"http://{LOOP}:{self.port}"
        self.lock = threading.Lock()
        self.rules, self.fired, self.held, self.last, self.any_last = [], [], [], {}, None
        self.chaos = None
        self.active: set = set()
        self.closed = False
        threading.Thread(target=self._accept, daemon=True).start()

    def rule(self, action: str, op: str | None = "cas", fp: str | None = None, skip: int = 0, n: int = 1,
             hook=None) -> None:
        with self.lock:
            self.rules.append({"a": action, "op": op, "fp": fp, "skip": skip, "n": n, "hook": hook})

    def count(self, action: str, fp: str | None = None) -> int:
        with self.lock:
            return sum(1 for a, f in self.fired if a == action and (fp is None or f == fp))

    def wait_idle(self, timeout: float = 8.0) -> bool:
        end = time.time() + timeout
        while time.time() < end:
            with self.lock:
                ts = list(self.active)
            if not ts:
                return True
            for t in ts:
                t.join(max(0.0, min(0.2, end - time.time())))
        return False

    def heal(self, wait: bool = True) -> None:
        with self.lock:
            self.rules, self.chaos = [], None
        if wait:
            self.wait_idle()

    def release(self, fp: str | None = None) -> list:
        """Deliver held-back requests now (late delivery). Returns the server's status for each."""
        with self.lock:
            now = [h for h in self.held if fp is None or h[0] == fp]
            self.held = [h for h in self.held if h not in now]
        out = []
        for _, raw in now:
            resp = self._up(raw)
            try:
                out.append(json.loads(resp.split(b"\r\n\r\n", 1)[1]).get("status", "http-error"))
            except (ValueError, IndexError):
                out.append("no-answer")
        return out

    def close(self) -> None:
        self.closed = True
        self.l.close()

    # -- internals
    def _accept(self) -> None:
        while not self.closed:
            try:
                c, _ = self.l.accept()
            except OSError:
                return
            t = threading.Thread(target=self._serve, args=(c,), daemon=True)
            with self.lock:
                self.active.add(t)
            t.start()

    def _pick(self, q: dict) -> dict:
        with self.lock:
            for r in self.rules:
                if (r["op"] is None or r["op"] == q.get("op")) and (r["fp"] is None or r["fp"] == q.get("fp")):
                    if r["skip"] > 0:
                        r["skip"] -= 1
                        break
                    if r["n"] > 0:
                        r["n"] -= 1
                        self.fired.append((r["a"], q.get("fp")))
                        return r
            if self.chaos is not None:
                rnd, p, acts = self.chaos
                if rnd.random() < p:
                    a = rnd.choice(acts)
                    self.fired.append((a, q.get("fp")))
                    return {"a": a, "hook": None}
        return {"a": "pass", "hook": None}

    @staticmethod
    def _read(c: socket.socket):
        buf = b""
        while b"\r\n\r\n" not in buf:
            x = c.recv(65536)
            if not x:
                return None, None
            buf += x
        head, rest = buf.split(b"\r\n\r\n", 1)
        n = int(re.search(rb"(?i)content-length:\s*(\d+)", head).group(1))
        while len(rest) < n:
            x = c.recv(65536)
            if not x:
                return None, None
            rest += x
        return head + b"\r\n\r\n" + rest, json.loads(rest[:n])

    def _up(self, raw: bytes, cut: int | None = None, drip: float = 0.0, fin: bool = False) -> bytes:
        """Send one request to the server and read its whole answer (b"" if the server is not there)."""
        try:
            u = socket.create_connection((LOOP, self.up), timeout=5)
        except OSError:
            return b""
        try:
            if cut is not None:
                u.sendall(raw[:cut])
                if not fin:
                    time.sleep(0.02)
                    rst(u)
                    return b""
                u.shutdown(socket.SHUT_WR)
            elif drip:
                step = max(1, len(raw) // 12)
                for i in range(0, len(raw), step):
                    u.sendall(raw[i:i + step])
                    time.sleep(drip / 12)
            else:
                u.sendall(raw)
            out = b""
            while True:
                x = u.recv(65536)
                if not x:
                    break
                out += x
            return out
        except OSError:
            return b""
        finally:
            try:
                u.close()
            except OSError:
                pass

    @staticmethod
    def _hang(c: socket.socket, limit: float = 3.0) -> None:
        """Say nothing until the client gives up (it closes) or `limit` passes."""
        c.settimeout(limit)
        try:
            while c.recv(4096):
                pass
        except OSError:
            pass

    def _serve(self, c: socket.socket) -> None:
        try:
            c.settimeout(5)
            raw, q = self._read(c)
            if raw is None:
                return
            r = self._pick(q)
            a, key = r["a"], (q.get("fp"), q.get("op"))
            body_at = raw.index(b"\r\n\r\n") + 4
            if a == "pass":
                resp = self._up(raw)
                if resp.startswith(b"HTTP/1.0 200"):
                    with self.lock:
                        self.last.setdefault(key, resp)     # the FIRST receipt of this kind: an old one to replay
                        self.any_last = self.any_last or resp
                c.sendall(resp)
            elif a == "pre_hook":                           # something else happens just before this is delivered
                r["hook"]()
                c.sendall(self._up(raw))
            elif a == "blackhole":
                self._hang(c)
            elif a == "close_request":
                pass
            elif a == "reset_mid_request":
                self._up(raw, cut=body_at + (len(raw) - body_at) // 2)
                rst(c)
                c = None
            elif a == "trunc_request":
                c.sendall(self._up(raw, cut=body_at + (len(raw) - body_at) // 2, fin=True))
            elif a == "hold_request":
                with self.lock:
                    self.held.append((q.get("fp"), raw))
                self._hang(c)
            elif a == "delay_request":                      # reaches the server after the client has given up
                self._hang(c)
                time.sleep(0.15)
                self._up(raw)
            elif a == "drip_request":
                self._up(raw, drip=2 * T_FAULT)
            elif a == "drop_receipt":
                self._up(raw)
            elif a == "hang_receipt":
                self._up(raw)
                self._hang(c)
            elif a == "trunc_head":
                c.sendall(self._up(raw)[:11])
            elif a == "trunc_body":
                resp = self._up(raw)
                c.sendall(resp[:len(resp) - 40])
            elif a == "reset_mid_receipt":
                resp = self._up(raw)
                c.sendall(resp[:len(resp) - 40])
                time.sleep(0.02)
                rst(c)
                c = None
            elif a == "delay_receipt":
                resp = self._up(raw)
                self._hang(c)
                try:
                    c.sendall(resp)
                except OSError:
                    pass
            elif a == "drip_receipt":
                resp = self._up(raw)
                try:
                    for i in range(len(resp)):
                        c.sendall(resp[i:i + 1])
                        time.sleep(0.004)
                except OSError:
                    pass
            elif a in ("dup_request", "dup_request_first"):
                r1 = self._up(raw)
                r2 = self._up(raw)
                c.sendall(r2 if a == "dup_request" else r1)
            elif a == "replay_receipt":                     # the request is delivered; an OLD genuine receipt returns
                self._up(raw)
                with self.lock:
                    old = self.last.get(key) or self.any_last
                c.sendall(old or b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n{}")
            elif a == "garbage_receipt":
                self._up(raw)
                junk = b'{"status": "ok", "seq": 1, "tag": "00"}'
                c.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                          + str(len(junk)).encode() + b"\r\n\r\n" + junk)
            elif a == "http500":
                self._up(raw)
                c.sendall(b"HTTP/1.0 500 Internal Server Error\r\nContent-Length: 2\r\n\r\n{}")
            elif a == "hook_drop":                          # delivered and recorded; then the hook; no receipt
                self._up(raw)
                r["hook"]()
            elif a == "pass_hook":                          # the receipt reaches the client; then the hook
                c.sendall(self._up(raw))
                c.close()
                c = None
                r["hook"]()
            else:
                raise AssertionError(a)
        except (OSError, ValueError, AttributeError):
            pass
        finally:
            if c is not None:
                try:
                    c.close()
                except OSError:
                    pass
            with self.lock:
                self.active.discard(threading.current_thread())


#   fault             recorded by the server?   what the client must report
FAULTS = {
    "syn_drop":          (False, "unavail"),    # connect timeout (no proxy: a port that drops SYNs)
    "refused":           (False, "unavail"),    # nothing listens
    "blackhole":         (False, "unavail"),    # request read, never forwarded, never answered
    "close_request":     (False, "unavail"),    # request read, connection closed
    "reset_mid_request": (False, "unavail"),    # half the body reaches the server, then RST both ways
    "trunc_request":     (False, "unavail"),    # half the body, then end of stream; the server's HTTP 400 returns
    "hold_request":      ("held", "unavail"),   # withheld; delivered later by the scenario
    "delay_request":     ("late", "unavail"),   # delivered by itself after the client gave up
    "drip_request":      ("late", "unavail"),   # reaches the server slowly, complete only after the client gave up
    "drop_receipt":      (True, "unavail"),     # recorded; connection closed with no answer
    "hang_receipt":      (True, "unavail"),     # recorded; no answer until the client times out
    "trunc_head":        (True, "unavail"),     # recorded; 11 bytes of the status line, then closed
    "trunc_body":        (True, "unavail"),     # recorded; receipt cut 40 bytes short, then closed
    "reset_mid_receipt": (True, "unavail"),     # recorded; receipt cut short, then RST
    "delay_receipt":     (True, "unavail"),     # recorded; receipt sent after the client timed out
    "drip_receipt":      (True, "unavail"),     # recorded; receipt one byte per 4 ms
    "http500":           (True, "unavail"),     # recorded; the answer is replaced by an HTTP 500
    "dup_request":       (True, "ok"),          # delivered twice; the SECOND receipt ("conflict", own head) returns
    "dup_request_first": (True, "ok"),          # delivered twice; the first receipt returns
    "replay_receipt":    (True, "reject"),      # recorded; an older genuine receipt is returned instead
    "garbage_receipt":   (True, "reject"),      # recorded; HTTP 200 with a body that is no receipt
}


# ---------------------------------------------------------------- servers, devices
def secret_of(name: str) -> bytes:
    return hashlib.sha256(b"net-fault-selftest/" + name.encode()).digest()


class Srv:
    """One witness: in a thread of this process, or (sub=True) in its own process so it can be SIGKILLed."""

    def __init__(self, root: str, name: str, sub: bool = False):
        self.dir, self.secret, self.sub = os.path.join(root, name), secret_of(name), sub
        R.LogStore.create(self.dir, self.secret).close()
        self.port, self.h, self.p = free_port(), None, None
        self.start()

    def start(self) -> None:
        if not self.sub:
            self.h = R.HighWaterServer(self.dir, self.secret, port=self.port).start()
            return
        self.p = subprocess.Popen([sys.executable, "-W", "ignore", os.path.abspath(__file__), "--server", self.dir,
                                   self.secret.hex(), str(self.port)])
        end = time.time() + 10
        while time.time() < end:
            try:
                socket.create_connection((LOOP, self.port), timeout=0.2).close()
                return
            except OSError:
                if self.p.poll() is not None:
                    raise RuntimeError("witness process exited")
                time.sleep(0.01)
        raise RuntimeError("witness process did not start")

    def stop(self) -> None:
        if self.h is not None:
            self.h.stop()
            self.h = None
        if self.p is not None:
            self.kill()

    def kill(self) -> None:                             # SIGKILL: only ever a process this script started
        if self.p is not None and self.p.poll() is None:
            self.p.send_signal(signal.SIGKILL)
        if self.p is not None:
            self.p.wait()
            self.p = None

    def restart(self) -> None:
        self.kill() if self.sub else self.stop()
        self.start()

    def log(self, fp: str) -> list:
        p = os.path.join(self.dir, fp + ".log")
        if not os.path.exists(p):
            return []
        with open(p) as f:
            return [json.loads(x) for x in f.read().splitlines() if x.strip()]

    def loglen(self, fp: str) -> int:
        return len(self.log(fp))


KINDS = {"single": (None, 1, 1, 1, 0), "multi": (M.MultiHighWater, 4, 3, 3, 1),
         "robust": (M.RobustMultiHighWater, 5, 4, 4, 1)}


class Net:
    """n servers, each behind its own proxy."""

    def __init__(self, root: str, kind: str, sub: bool = False):
        self.root, self.kind = root, kind
        self.n = KINDS[kind][1]
        self.srv = [Srv(root, f"w{i}", sub) for i in range(self.n)]
        self.px = [Proxy(s.port) for s in self.srv]
        self.devs = 0

    def heal(self, wait: bool = True) -> None:
        for p in self.px:
            p.heal(wait)

    def close(self) -> None:
        for p in self.px:
            p.close()
        for s in self.srv:
            s.stop()


class Dev:
    """One client device: ledger, state file, one pin per witness (and the multi file)."""

    def __init__(self, net: Net, name: str, clone_of: "Dev | None" = None):
        net.devs += 1
        self.net, self.dir = net, os.path.join(net.root, f"d{net.devs}-" + re.sub(r"[^a-z0-9_]+", "-", name)[:60])
        os.makedirs(self.dir)
        self.sp = os.path.join(self.dir, "s.json")
        if clone_of is None:
            self.led = PQ.KeyLedger.create(os.path.join(self.dir, "keys.jsonl"))
        else:                                           # the state as it is now; pins are this device's own (new)
            shutil.copy(clone_of.led.path, os.path.join(self.dir, "keys.jsonl"))
            self.led = PQ.KeyLedger(os.path.join(self.dir, "keys.jsonl"))
            for ext in ("", ".pending", ".unclaimed"):
                if os.path.exists(clone_of.sp + ext):
                    shutil.copy(clone_of.sp + ext, self.sp + ext)
        cls, n, w, r, f = KINDS[net.kind]
        ws = [R.RemoteHighWater.create(os.path.join(self.dir, f"pin{i}.json"), net.px[i].url, net.srv[i].secret, T_OK)
              for i in range(n)]
        self.ws = ws
        self.ports = [x._port for x in ws]
        if cls is None:
            self.hw = ws[0]
        else:
            self.hw = cls.create(os.path.join(self.dir, "multi.json"), ws, w, r, f)
            if MUT == "small_quorum":
                self.hw.w = self.hw.r = 2
        for x in ws:                                    # the short timeout only for requests a fault is armed on:
            x.fault_op = None                           # a healthy request must not time out on a busy machine

            def post(body, x=x, real=R.RemoteHighWater._post.__get__(x)):
                fo = x.fault_op
                x.timeout = T_FAULT if fo == "*" or (fo and json.loads(body).get("op") == fo) else T_OK
                return real(body)                       # the client's own socket code, unchanged
            x._post = post

    def calm(self) -> None:
        for x in self.ws:
            x.fault_op = None

    def cut(self, i: int, port: int) -> None:
        """This device's requests to witness i go to `port` (a dead or SYN-dropping one) until mend()."""
        self.ws[i]._port = port

    def mend(self) -> None:
        for i, x in enumerate(self.ws):
            x._port = self.ports[i]

    def inflight(self) -> list:
        out = []
        for x in self.ws:
            with open(x.path) as f:
                out.append(json.load(f).get("inflight", {}))
        return out


def key(name: str, h: int = 3):
    return PQ.WotsKey.test("net-fault/" + name, h)


def msg(*parts) -> bytes:
    return PQ.keccak("/".join(str(p) for p in parts).encode())


def rot_sign(sg, tag: bytes):
    """Allocate and sign a rotation (what a reserved leaf may sign). Returns (leaf, digest, signature)."""
    leaf = sg.allocate("rotate")
    op = A.ExecOp(1, ACCT, 0, leaf, 2**32, ACCT, 0, 100000,
                  A.rotate_data(PQ.keccak(tag), PQ.keccak(b"seed/" + PQ.keccak(tag)), (0, [bytes(32)] * 64, [bytes(32)] * 4)))
    return leaf, op.digest(), sg.sign(leaf, op.digest(), op=op)


def sign_new(who: str, s, k, tag) -> int:
    """allocate + sign + release one fresh message."""
    leaf = s.allocate()
    m = msg(who, tag, leaf)
    release(who, k, leaf, m, s.sign(leaf, m))
    return leaf


ONLY = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else ""   # run scenarios whose name has this
SHARD = [0, 1, 0]                                       # this process runs scenario number i when i % N == k


def scenario(name: str, fn) -> None:
    if ONLY and ONLY not in name:
        return
    SHARD[2] += 1
    if (SHARD[2] - 1) % SHARD[1] != SHARD[0]:
        return
    STAT["scenarios"] += 1
    before = len(VIOL)
    t0 = time.time()
    try:
        fn(name)
    except BaseException as e:  # noqa: BLE001
        if isinstance(e, (KeyboardInterrupt, SystemExit)):
            raise
        tb = traceback.extract_tb(e.__traceback__)
        where = "; ".join(f"{os.path.basename(x.filename)}:{x.lineno}" for x in tb[-4:])
        if isinstance(e, PQ.StateLost):
            STAT["locks"] += 1
        viol(f"{name}: unexpected {type(e).__name__}: {str(e)[:260]} [{where}]")
    if VERBOSE or len(VIOL) != before:
        print(f"{'ok ' if len(VIOL) == before else 'BAD'} {name}  ({time.time() - t0:.2f} s)", flush=True)


def expect_error(name: str, got, want: str) -> bool:
    """E: the error class under the fault. want: unavail | reject | quorum."""
    kind, val = got
    if kind == "ok":
        return check(False, f"{name}: the call succeeded although no valid receipt (or quorum) was there")
    if isinstance(val, PQ.StateLost):
        STAT["locks"] += 1
        return check(False, f"E: {name}: a network fault was reported as StateLost ({str(val)[:160]})")
    cls = {"unavail": R.RemoteUnavailable, "reject": R.ReceiptRejected, "quorum": M.QuorumError}[want]
    return check(isinstance(val, cls), f"E: {name}: {type(val).__name__} instead of {cls.__name__}: {str(val)[:200]}")


def burnt_check(name: str, s, k) -> None:
    """L: every leaf below `next` reached a caller as a signature."""
    lost = sorted(set(range(s.next)) - signed_leaves(k))
    STAT["burnt"] += len(lost)
    check(not lost, f"L: {name}: leaves {lost} were used up without a released signature")


# ---------------------------------------------------------------- one device, one interrupted call
def case(net: Net, dead, stage: str, faults: dict, late: str, idx: int, lag: bool = False, catchup: bool = False,
         hook=None, sweep: int | None = None):
    """One device. `faults` = {witness index: fault} hits the write (stage get: the read) of ONE call:
      new      Signer.new()            (the gen-1 write)
      alloc    allocate()
      sign     sign(leaf, m)
      get      Signer() open           (the fault is on the read)
      recover  Signer.recover() after the state file was lost (the takeover write)
    late: for withheld / delayed requests, when the old copy reaches the server: "before" the device tries again,
    "after" it has moved on, or "race" (it is in the air while the device retries).
    lag: the faulted witnesses stay unreachable while the device signs once more (needs a quorum without them).
    catchup: once they are back, the write that catches them up is lost or its receipt is.
    sweep = j: the fault hits request number j of the call on each named witness, whatever that request is (a read,
    a re-sent write, the write): the network goes away at every point of the call in turn. A call with fewer
    requests simply succeeds.
    With one server the call must fail as FAULTS says; with witnesses it must succeed while w of them are fine and
    be QuorumError below that. Then the network heals and the same call must go through."""
    def run(name):
        _, n, w, r, _f = KINDS[net.kind]
        single = net.kind == "single"
        k = key(name)
        fp = PQ.KeyLedger.fingerprint(k)
        dev = Dev(net, name)
        hw, led, sp = dev.hw, dev.led, dev.sp
        rp = os.path.join(dev.dir, "rec.json")
        s = leaf = None
        m = msg(name, "the message in flight")
        if stage != "new":
            s = PQ.Signer.new(k, sp, reserve=2, ledger=led, high_water=hw)
        if stage == "sign":
            leaf = s.allocate()
        if stage == "recover":
            sign_new(name, s, k, "before the loss")
            os.unlink(sp)                               # the state file is lost: recovery is the right step
        call = {"new": lambda: PQ.Signer.new(k, sp, reserve=2, ledger=led, high_water=hw),
                "get": lambda: PQ.Signer(k, sp, high_water=hw),
                "alloc": lambda: s.allocate(),
                "sign": lambda: s.sign(leaf, m),
                "recover": lambda: PQ.Signer.recover(k, rp, 0, 2, ledger=led, high_water=hw)}[stage]
        op = "get" if stage == "get" else "cas"
        spec = {i: FAULTS.get(f, (True, "unavail")) for i, f in faults.items()}
        down = [i for i, f in faults.items() if f in ("syn_drop", "refused")]
        n0 = [x.loglen(fp) for x in net.srv]
        for i, f in faults.items():
            if sweep is not None:
                net.px[i].rule(f, op=None, fp=fp, skip=sweep)
                continue
            dev.ws[i].fault_op = "*" if i in down else op   # short timeout for the faulted requests only
            if f == "syn_drop":
                dev.cut(i, dead["syn"].port)
                if not dead["syn"].real:
                    print(f"note {name}: this system does not drop SYNs on a full backlog; ran as accept-and-hold")
            elif f == "refused":
                dev.cut(i, dead["closed"])
            else:
                net.px[i].rule(f, op=op, fp=fp, hook=hook)
        got = attempt(call)
        STAT["faults"] += len(faults)
        fired = [i for i, f in faults.items() if i not in down and net.px[i].count(f, fp) == 1]
        if sweep is None:
            check(len(fired) + len(down) == len(faults), f"{name}: only the faults on witnesses {fired} fired")
        else:
            STAT["faults"] += len(fired) - len(faults)
            STAT["swept"] = STAT.get("swept", 0) + bool(fired)
            if VERBOSE and not fired:
                print(f"unfired {name}")
        good = n - sum(1 for i in faults if spec[i][1] != "ok" and (sweep is None or i in fired))
        want = (spec[0][1] if fired or sweep is None else "ok") if single else "ok" if good >= w else "quorum"
        if want == "ok":
            check(got[0] == "ok", f"L: {name}: {good} of {n} witnesses accepted (w = {w}) and the call failed: "
                                  f"{got[1]!r}")
        else:
            expect_error(name, got, want)
        counted = led.recoveries(k) if stage == "recover" else 0
        # ---- did each server record it, or not, as its fault implies?
        for i in range(n):
            f, px, srv = faults.get(i), net.px[i], net.srv[i]
            if sweep is not None:                       # (which request was hit differs from step to step)
                continue
            if op != "cas":
                exp = 0
            elif f is None:
                exp = 1 if not down or n - len(down) >= r else 0
            elif spec[i][0] in ("late", "held"):
                if spec[i][0] == "held" or single:      # (with witnesses the call outlasts one witness's delay)
                    check(srv.loglen(fp) == n0[i], f"{name}: the withheld write reached witness {i} too early")
                if late == "before":                    # delivered late, BEFORE the device tries again
                    if spec[i][0] == "held":
                        check(px.release(fp) == ["ok"], f"{name}: witness {i} did not accept the late delivery")
                    else:
                        px.wait_idle()
                    check(srv.loglen(fp) == n0[i] + 1, f"{name}: the late delivery is not in witness {i}'s log")
                continue
            else:
                exp = 1 if spec[i][0] else 0
            px.wait_idle()
            check(srv.loglen(fp) - n0[i] == exp, f"{name}: witness {i} ({f or 'no fault'}) has "
                                                 f"{srv.loglen(fp) - n0[i]} new lines, expected {exp}")
        if lag and got[0] == "ok":                      # the witnesses stay away while the device goes on
            release(name, k, leaf, m, got[1])
            for i in faults:
                dev.cut(i, dead["closed"])
                dev.ws[i].fault_op = "*"
            sign_new(name, s, k, "while witnesses are away")
            for i in faults:                            # a withheld write reaches a witness that is still away
                if spec[i][0] == "held":
                    check(net.px[i].release(fp) == ["ok"], f"{name}: witness {i} did not accept the late delivery")
            sign_new(name, s, k, "still away")
        # ---- heal
        dev.mend()
        net.heal(wait=late != "race")
        dev.calm()
        if catchup:
            for j, i in enumerate(sorted(faults)):
                net.px[i].rule("drop_receipt" if j % 2 == 0 else "close_request", op="cas", fp=fp)
        if stage == "recover" and got[0] == "err" and counted == 1:
            # the recovery was counted and its write is unresolved: another path must be refused, at no cost
            g2 = attempt(lambda: PQ.Signer.recover(k, rp + "-other", 0, 2, ledger=led, high_water=hw))
            check(g2[0] == "err" and isinstance(g2[1], (R.WriteInFlight, PQ.RecoveryInFlight)),
                  f"L: {name}: a second recovery on another path was not refused: {g2[1]!r}")
            check(led.recoveries(k) == 1, f"L: {name}: {led.recoveries(k)} recoveries counted")
        # ---- the same call again: on the same Signer object (even idx) or after a reopen (odd idx)
        if stage in ("alloc", "sign") and idx % 2:
            s = PQ.Signer(k, sp, high_water=hw)
            call = (lambda: s.allocate()) if stage == "alloc" else (lambda: s.sign(leaf, m))
        val = got[1] if got[0] == "ok" else call()
        if stage in ("new", "get", "recover"):
            s = val
        if stage == "new":
            check(led.find(k) is not None, f"{name}: the key is not in the ledger after new() was finished")
        if stage == "alloc":
            leaf = val
            check(leaf == 0, f"L: {name}: the interrupted allocate() handed out leaf {leaf}, not leaf 0 again")
            release(name, k, leaf, m, s.sign(leaf, m))
        if stage == "sign":
            release(name, k, leaf, m, val)
            other = attempt(lambda: s.sign(leaf, msg(name, "another message")))
            check(other[0] == "err" and isinstance(other[1], PQ.LeafReuse),
                  f"U: {name}: the leaf bound by the write in flight accepted another message ({other[1]!r})")
        if stage == "recover":
            check(s.mode == "recovery" and led.recoveries(k) == 1,
                  f"L: {name}: {led.recoveries(k)} recoveries counted for one lost state")
            lf, dg, out = rot_sign(s, name.encode())
            release(name, k, lf, dg, out)
            check(lf == 6, f"L: {name}: the recovery signed on reserved leaf {lf}, not the first one (6)")
        else:
            sign_new(name, s, k, "after the heal")
        net.heal()
        if late == "after":                             # the withheld copies arrive after the device moved on
            for i, f in faults.items():
                if spec[i][0] == "held":
                    st = net.px[i].release(fp)
                    check(st == ["conflict"], f"{name}: the late copy got {st} from witness {i}, expected a conflict")
        for px in net.px:
            px.wait_idle()                              # every delayed copy has been delivered by now
        # ---- still alive, nothing burnt, nothing left in flight, every server at the device's record
        s = PQ.Signer(k, rp if stage == "recover" else sp, high_water=hw)
        if stage == "recover":
            check(s.limit == 6 and led.recoveries(k) == 1, f"L: {name}: recovery state changed after the heal")
        else:
            if late == "after" or lag or catchup:       # (otherwise "after the heal" above was the same check)
                sign_new(name, s, k, "at the end")
                s = PQ.Signer(k, sp, high_water=hw)     # one more read: every witness is asked and caught up
            burnt_check(name, s, k)
        check(all(not x for x in dev.inflight()), f"{name}: writes still noted as in flight: {dev.inflight()}")
        if hasattr(hw, "_note"):
            with open(hw.path) as f:
                check(not json.load(f).get("inflight"), f"{name}: the multi file still notes a write in flight")
        heads = [(x.log(fp) or [{}])[-1].get("gen") for x in net.srv]
        check(heads == [s.gen] * n, f"{name}: server heads {heads} at the end, the state is at gen {s.gen}")
    return run


# requests one call sends to each witness, plus one (measured 2026-12-23: single 3/2/2/4, witnesses 4/3/3/5)
SWEEP = {"single": {"new": 4, "alloc": 3, "sign": 3, "recover": 5},
         "multi": {"new": 5, "alloc": 4, "sign": 4, "recover": 6},
         "robust": {"new": 5, "alloc": 4, "sign": 4, "recover": 6}}


def lates(fault: str) -> list:
    applied = FAULTS[fault][0]
    return ["before", "after"] if applied == "held" else ["before", "race"] if applied == "late" else [""]


def part_single(root: str) -> None:
    net = Net(root, "single")
    dead = {"syn": SynDrop(), "closed": free_port()}
    try:
        idx = 0
        for stage in ("new", "alloc", "sign", "get", "recover"):
            for fault in FAULTS:
                for late in lates(fault):
                    if stage == "get" and late in ("after", "race"):
                        continue                        # a read has no late copy worth a second run
                    idx += 1
                    scenario(f"single/{stage}/{fault}" + (f"/{late}" if late else ""),
                             case(net, dead, stage, {0: fault}, late, idx))
        for stage in ("new", "alloc", "sign", "recover"):   # the network goes away at every request of the call
            for fault in ("close_request", "drop_receipt"):
                for j in range(SWEEP["single"][stage]):
                    idx += 1
                    scenario(f"single/{stage}/request{j}-{fault}", case(net, dead, stage, {0: fault}, "", idx, sweep=j))
    finally:
        dead["syn"].close()
        net.close()


# ---------------------------------------------------------------- parts: multi, robust (one device, n witnesses)
MIX = ("drop_receipt", "close_request", "hold_request", "reset_mid_receipt", "delay_request", "replay_receipt",
       "trunc_body")
MKINDS = {"lost": ("close_request",), "applied": ("drop_receipt",), "timeout": ("hang_receipt",),
          "held": ("hold_request",), "delayed": ("delay_request",), "mixed": MIX, "down": ("refused", "syn_drop")}


def part_multi(root: str, kind: str) -> None:
    """kfault of the n witnesses fail at once: 1 .. n - w keeps a quorum, n - w + 1 loses it by one, then a majority,
    then all of them."""
    net = Net(root, kind)
    dead = {"syn": SynDrop(), "closed": free_port()}
    n, w = net.n, KINDS[kind][2]
    try:
        idx = 0
        for kfault in range(1, n + 1):
            for mkind, cyc in MKINDS.items():
                edge = kfault in (1, n - w + 1, n)       # quorum kept / lost by one / nobody answers
                if mkind in ("timeout", "delayed", "lost") and not edge:
                    continue                            # (in between: applied, held, mixed and down only)
                stages = ["sign"] + (["alloc", "new", "recover"] if mkind == "mixed" or (mkind == "applied" and edge)
                                     else []) + (["get"] if mkind in ("lost", "down") else [])
                for stage in stages:
                    for late in (["before", "after"] if mkind in ("held", "mixed") else
                                 ["race"] if mkind == "delayed" else [""]):
                        if (stage == "get" and late) or (stage != "sign" and late == "after"):
                            continue
                        idx += 1
                        faults = {(idx + j) % n: cyc[j % len(cyc)] for j in range(kfault)}
                        if stage == "get":
                            faults = {i: "close_request" if f != "syn_drop" and mkind != "down" else f
                                      for i, f in faults.items()}
                        scenario(f"{kind}/{stage}/{kfault}of{n}-{mkind}" + (f"/{late}" if late else ""),
                                 case(net, dead, stage, faults, late, idx))
            if kfault == n - w + 1:                     # the quorum goes away at every request of the call in turn
                for stage in ("new", "alloc", "sign", "recover"):
                    for j in range(SWEEP[kind][stage]):
                        idx += 1
                        faults = {(idx + i) % n: ("drop_receipt", "close_request")[i % 2] for i in range(kfault)}
                        scenario(f"{kind}/{stage}/{kfault}of{n}-request{j}",
                                 case(net, dead, stage, faults, "", idx, sweep=j))
            if n - kfault >= w:                         # a quorum without them: they lag, then come back
                for catchup in (False, True):
                    idx += 1
                    faults = {(idx + j) % n: ("refused", "syn_drop")[j % 2] for j in range(kfault)}
                    scenario(f"{kind}/sign/{kfault}of{n}-down-lagging" + ("-catchup-lost" if catchup else ""),
                             case(net, dead, "sign", faults, "", idx, lag=True, catchup=catchup))
                    idx += 1                            # its write withheld, then unreachable, then the late copy
                    faults = {(idx + j) % n: "hold_request" for j in range(kfault)}
                    scenario(f"{kind}/sign/{kfault}of{n}-held-then-away" + ("-catchup-lost" if catchup else ""),
                             case(net, dead, "sign", faults, "", idx, lag=True, catchup=catchup))
    finally:
        dead["syn"].close()
        net.close()


# ---------------------------------------------------------------- part: restart (witness in its own process)
def part_restart(root: str) -> None:
    net = Net(root, "single", sub=True)
    srv, px = net.srv[0], net.px[0]
    try:
        idx = 0
        for stage in ("new", "alloc", "sign", "recover"):   # SIGKILL after the durable append, before the receipt
            idx += 1
            scenario(f"restart/kill9-before-receipt/{stage}",
                     case(net, None, stage, {0: "hook_drop"}, "", idx, hook=srv.restart))
            idx += 1
            scenario(f"restart/kill9-before-receipt/{stage}/reopen",
                     case(net, None, stage, {0: "hook_drop"}, "", idx, hook=srv.restart))

        def after_receipt(name):
            # the receipt reaches the client and the server dies at once: what was acknowledged must still be there,
            # or a stale copy of the state (device B, no pin of its own yet) signs the same leaf again
            k = key(name)
            fp = PQ.KeyLedger.fingerprint(k)
            a = Dev(net, name + "-a")
            s = PQ.Signer.new(k, a.sp, reserve=2, ledger=a.led, high_water=a.hw)
            leaf = s.allocate()
            b = Dev(net, name + "-b", clone_of=a)       # a copy of the state taken BEFORE the signature
            ma, mb = msg(name, "a"), msg(name, "b")
            time.sleep(0.5)                             # (a server that writes late has caught up to here)
            n0 = srv.loglen(fp)
            px.rule("pass_hook", op="cas", fp=fp, hook=srv.kill)
            got = attempt(lambda: s.sign(leaf, ma))
            px.wait_idle()
            check(px.count("pass_hook", fp) == 1 and got[0] == "ok", f"{name}: the acknowledged write failed: {got[1]!r}")
            if got[0] == "ok":
                release(name + "/A", k, leaf, ma, got[1])
            srv.start()
            px.heal()
            check(srv.loglen(fp) == n0 + 1, f"{name}: an acknowledged write is not in the log after the restart "
                                           f"({srv.loglen(fp) - n0} new lines)")
            gb = attempt(lambda: PQ.Signer(k, b.sp, high_water=b.hw).sign(leaf, mb))
            if gb[0] == "ok":
                release(name + "/B (stale copy)", k, leaf, mb, gb[1])
            check(gb[0] == "err" and isinstance(gb[1], PQ.StateLost),
                  f"{name}: the stale copy was not refused as StateLost: {gb[1]!r}")
            ga = attempt(lambda: sign_new(name + "/A", PQ.Signer(k, a.sp, high_water=a.hw), k, "after the restart"))
            if ga[0] == "err":
                STAT["locks"] += 1
            check(ga[0] == "ok", f"L: {name}: the device that got the receipt cannot go on after the server "
                                 f"restart: {ga[1]!r}")
        for i in range(2):
            scenario(f"restart/kill9-after-receipt/{i}", after_receipt)
    finally:
        net.close()


# ---------------------------------------------------------------- part: clones (two devices, one copied state)
def clone_case(net: Net, dead, fault: str, order: str):
    """Device A's signing write meets `fault`. Device B holds a copy of the same state (leaf allocated, not signed)
    with pins of its own and signs ANOTHER message on that leaf. order:
      b-first   B tries while A's write is still unresolved, then the network heals and A tries again
      a-first   the network heals and A finishes first, then B tries
      late-mid  (held only) A's withheld write is delivered between B's read and B's write
      late-end  (held only) A's withheld write is delivered after B finished
    Exactly one of the two may ever release a signature for that leaf, and exactly one may go on afterwards."""
    def run(name):
        applied, want = FAULTS[fault]
        k = key(name)
        fp = PQ.KeyLedger.fingerprint(k)
        a = Dev(net, name + "-a")
        px = net.px[0]
        sa = PQ.Signer.new(k, a.sp, reserve=2, ledger=a.led, high_water=a.hw)
        leaf = sa.allocate()
        b = Dev(net, name + "-b", clone_of=a)
        ma, mb = msg(name, "a"), msg(name, "b")
        a.ws[0].fault_op = "cas"
        if fault in ("syn_drop", "refused"):
            a.ws[0].fault_op = "*"
            a.cut(0, dead["syn"].port if fault == "syn_drop" else dead["closed"])
        else:
            px.rule(fault, op="cas", fp=fp)
        ga = attempt(lambda: sa.sign(leaf, ma))
        STAT["faults"] += 1
        a.mend()
        a.calm()
        if ga[0] == "ok":
            release(name + "/A", k, leaf, ma, ga[1])
            if want != "ok" and not MUT:
                check(False, f"{name}: A's write succeeded under the fault")
        elif want != "ok":
            expect_error(name + "/A", ga, want)

        def b_tries():
            g = attempt(lambda: PQ.Signer(k, b.sp, high_water=b.hw).sign(leaf, mb))
            if g[0] == "ok":
                release(name + "/B", k, leaf, mb, g[1])
            else:
                check(isinstance(g[1], PQ.StateLost), f"E: {name}/B: {type(g[1]).__name__} instead of StateLost "
                                                      f"for a copy that lost the race: {str(g[1])[:160]}")

        def a_again():
            if ga[0] == "ok":
                return
            g = attempt(lambda: PQ.Signer(k, a.sp, high_water=a.hw).sign(leaf, ma))
            if g[0] == "ok":
                release(name + "/A", k, leaf, ma, g[1])
            else:
                check(isinstance(g[1], PQ.StateLost), f"E: {name}/A: {type(g[1]).__name__} instead of StateLost "
                                                      f"after the other copy wrote first: {str(g[1])[:160]}")
        if order == "b-first":
            if applied == "late":
                px.wait_idle()
            b_tries()
            net.heal()
            a_again()
        elif order == "a-first":
            net.heal()
            a_again()
            b_tries()
        elif order == "late-mid":
            px.rule("pre_hook", op="cas", fp=fp, hook=lambda: px.release(fp))
            b_tries()
            net.heal()
            a_again()
        else:                                           # late-end
            b_tries()
            px.release(fp)
            net.heal()
            a_again()
        px.release(fp)                                  # whatever is still withheld arrives now
        px.wait_idle()
        alive = []
        for who, d in (("A", a), ("B", b)):
            g = attempt(lambda: sign_new(f"{name}/{who}", PQ.Signer(k, d.sp, high_water=d.hw), k, "afterwards"))
            if g[0] == "ok":
                alive.append(who)
            else:
                check(isinstance(g[1], PQ.StateLost), f"E: {name}/{who}: {type(g[1]).__name__} afterwards")
        if not alive:
            STAT["locks"] += 1
        check(len(alive) == 1, f"{name}: {alive or 'neither copy'} can go on afterwards (exactly one should)")
        check(len(REL.get((fp, leaf), {})) == 1, f"{name}: the contested leaf has {len(REL.get((fp, leaf), {}))} "
                                                f"released messages (one expected)")
    return run


def part_clones(root: str) -> None:
    net = Net(root, "single")
    dead = {"syn": SynDrop(), "closed": free_port()}
    try:
        for fault, (applied, _) in FAULTS.items():
            orders = ["b-first", "a-first"] + (["late-mid", "late-end"] if applied == "held" else [])
            for order in orders:
                scenario(f"clones/{fault}/{order}", clone_case(net, dead, fault, order))
    finally:
        dead["syn"].close()
        net.close()


# ---------------------------------------------------------------- part: procs (real client processes)
CHAOS = ["close_request", "drop_receipt", "trunc_body", "reset_mid_receipt", "reset_mid_request", "dup_request",
         "http500", "garbage_receipt", "replay_receipt", "hang_receipt", "delay_request", "trunc_head"]


def open_marks(kind: str, d: str, urls: list, secrets: list, timeout: float):
    """The high-water client of an EXISTING device directory (pins, multi file)."""
    cls, n, w, r, f = KINDS[kind]
    ws = [R.RemoteHighWater(os.path.join(d, f"pin{i}.json"), urls[i], bytes.fromhex(secrets[i]), timeout)
          for i in range(n)]
    return ws[0] if cls is None else cls(os.path.join(d, "multi.json"), ws, w, r, f)


def worker(cfg_path: str, wid: str) -> None:
    warnings.simplefilter("ignore")
    with open(cfg_path) as f:
        cfg = json.load(f)
    me = cfg["workers"][wid]
    k = key(cfg["label"], cfg["h"])
    hw = open_marks(cfg["kind"], me["dir"], cfg["urls"], cfg["secrets"], 0.4)
    out = os.open(me["log"], os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)

    def log(o):
        os.write(out, (json.dumps(o) + "\n").encode())

    def retry(fn):
        for _ in range(cfg["tries"]):
            try:
                return fn()
            except R.RemoteHighWaterError:              # unavailable, rejected receipt, no quorum: try again
                time.sleep(0.005)
        raise RuntimeError(f"gave up after {cfg['tries']} network failures")
    try:
        s = retry(lambda: PQ.Signer(k, os.path.join(me["dir"], "s.json"), high_water=hw))
        for i in range(me["count"]):
            leaf = retry(lambda: s.allocate())
            m = msg(cfg["label"], wid, i)
            sig = retry(lambda: s.sign(leaf, m))
            if not PQ.verify(k.pub_seed, k.root, leaf, m, sig[0], sig[1], sig[2], target=k.target):
                log({"err": "bad signature", "leaf": leaf})
                return
            log({"leaf": leaf, "m": m.hex()})
    except Exception as e:  # noqa: BLE001
        log({"err": type(e).__name__, "msg": str(e)[:300]})


def run_workers(net: Net, name: str, k, devs: dict, count: int, seed: int, p: float, h: int = 3) -> dict:
    """One worker process per entry of devs {wid: Dev}, under random seeded faults on every proxy; then heal.
    Returns {wid: [log lines]}; every signature a worker received is fed to the uniqueness oracle."""
    cfg = {"label": name, "h": h, "kind": net.kind, "urls": [x.url for x in net.px], "tries": 150,
           "secrets": [x.secret.hex() for x in net.srv],
           "workers": {w: {"dir": d.dir, "count": count, "log": os.path.join(d.dir, f"log-{w}.jsonl")}
                       for w, d in devs.items()}}
    cfg_path = os.path.join(net.root, re.sub(r"[^a-z0-9]+", "-", name) + ".json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)
    f0 = [len(px.fired) for px in net.px]
    for i, px in enumerate(net.px):
        px.chaos = (random.Random(seed * 1000 + i), p, CHAOS)
    ps = [subprocess.Popen([sys.executable, "-W", "ignore", os.path.abspath(__file__), "--worker", cfg_path, w])
          for w in cfg["workers"]]
    try:
        for pr in ps:
            pr.wait(timeout=60)
    except subprocess.TimeoutExpired:
        viol(f"{name}: a worker process hung and was stopped")
    finally:
        for pr in ps:
            if pr.poll() is None:
                pr.kill()                               # only ever a process this script started
    net.heal()
    fired = sum(len(px.fired) - f0[i] for i, px in enumerate(net.px))
    STAT["faults"] += fired
    check(fired >= 1, f"{name}: no fault was injected")
    logs, fp = {}, PQ.KeyLedger.fingerprint(k)
    for w, me in cfg["workers"].items():
        logs[w] = []
        if os.path.exists(me["log"]):
            with open(me["log"]) as f:
                logs[w] = [json.loads(x) for x in f.read().splitlines()]
        for o in logs[w]:
            if "m" in o:                                # verified in the worker; recorded here for the oracle
                ds = REL.setdefault((fp, o["leaf"]), {})
                if o["m"] not in ds:
                    ds[o["m"]] = f"{name}/{w}"
                    STAT["released"] += 1
                if len(ds) > 1:
                    viol(f"U: leaf {o['leaf']} of key {fp[:12]} released signatures for {len(ds)} different messages "
                         f"({', '.join(sorted(ds.values()))})")
    return logs


def part_procs(root: str) -> None:
    def shared(net, name, seed, p, count=4):
        # two processes, ONE state file, pins and locks: the ordinary way to share a signer on one machine
        k = key(name, 4)
        fp = PQ.KeyLedger.fingerprint(k)
        d = Dev(net, name)
        PQ.Signer.new(k, d.sp, reserve=2, ledger=d.led, high_water=d.hw)
        logs = run_workers(net, name, k, {"p": d, "q": d}, count, seed, p, h=4)
        errs = [(w, o) for w, ls in logs.items() for o in ls if "err" in o]
        if any(o["err"] == "StateLost" for _, o in errs):
            STAT["locks"] += 1
        check(not errs, f"L: {name}: a process sharing the state failed under network faults: {errs[:2]}")
        done = sum(1 for ls in logs.values() for o in ls if "m" in o)
        check(done == 2 * count, f"{name}: {done} of {2 * count} signatures were released")
        s = PQ.Signer(k, d.sp, high_water=d.hw)
        sign_new(name, s, k, "parent, afterwards")
        s = PQ.Signer(k, d.sp, high_water=d.hw)
        burnt_check(name, s, k)
        heads = [(x.log(fp) or [{}])[-1].get("gen") for x in net.srv]
        check(all(not x for x in d.inflight()) and heads == [s.gen] * net.n,
              f"{name}: server heads {heads}, state at gen {s.gen}, in flight {d.inflight()}")

    def cloned(net, name, seed, p, count=2):
        # two processes on COPIES of one state (own pins): never two messages on a leaf. With one server exactly
        # one copy goes on; with witnesses a race may leave none (counted, design note section 5)
        k = key(name)
        a = Dev(net, name + "-a")
        sa = PQ.Signer.new(k, a.sp, reserve=2, ledger=a.led, high_water=a.hw)
        sign_new(name + "/before", sa, k, 0)
        b = Dev(net, name + "-b", clone_of=a)
        logs = run_workers(net, name, k, {"a": a, "b": b}, count, seed, p)
        allowed = ("StateLost",) if net.kind == "single" else ("StateLost", "RuntimeError")
        for w, ls in logs.items():
            for o in ls:
                if "err" in o:
                    check(o["err"] in allowed, f"E: {name}/{w}: {o['err']} ({o.get('msg', '')[:160]}) for the copy "
                                               f"that lost")
        alive = []
        for who, d in (("a", a), ("b", b)):
            g = attempt(lambda: sign_new(f"{name}/{who}", PQ.Signer(k, d.sp, high_water=d.hw), k, "afterwards"))
            if g[0] == "ok":
                alive.append(who)
            else:
                check(isinstance(g[1], (PQ.StateLost,) if net.kind == "single" else (PQ.StateLost, M.QuorumError)),
                      f"E: {name}/{who}: {type(g[1]).__name__} afterwards: {str(g[1])[:160]}")
        check(len(alive) <= 1, f"{name}: both copies can go on afterwards")
        if not alive and net.kind == "single":
            STAT["locks"] += 1
            check(False, f"{name}: neither copy can go on afterwards (exactly one should)")
        elif not alive:
            STAT["known_locks"] += 1
            print(f"note {name}: neither copy can go on: two live copies raced")
    for kind, p in (("single", 0.3), ("multi", 0.06), ("robust", 0.06)):
        sub = os.path.join(root, kind)
        os.mkdir(sub)
        net = None
        try:
            for seed in (1, 2, 3) if kind == "single" else (1, 2):
                for what, fn in (("shared", shared), ("cloned", cloned)):
                    def run(name, fn=fn, seed=seed, p=p):
                        nonlocal net
                        if net is None:                 # (built only in the shard that runs a scenario here)
                            net = Net(sub, kind)
                        fn(net, name, seed, p)
                    scenario(f"procs/{kind}/{what}/seed{seed}", run)
        finally:
            if net is not None:
                net.close()


# ---------------------------------------------------------------- part: chaos (one device, many faults in a row)
CHAOS1 = CHAOS + ["hold_request", "blackhole", "trunc_request"]


def chaos_case(net: Net, seed: int, p: float, ops: int):
    """One device signs `ops` messages while every request (read or write, first try or retry) meets a random fault
    with probability p on every proxy, withheld requests are delivered at random later moments, and the Signer is
    reopened at random. Every failure is retried: a network fault alone must never end in StateLost or any other
    error, the interrupted allocate() must hand its leaf back, and every leaf must end with exactly one message."""
    def run(name):
        rnd = random.Random(seed)
        k = key(name, 4)
        fp = PQ.KeyLedger.fingerprint(k)
        dev = Dev(net, name)
        for x in dev.ws:
            x.fault_op, x.timeout = None, 0.2
            del x._post                                 # every request with the short timeout
        f0 = sum(len(px.fired) for px in net.px)
        for i, px in enumerate(net.px):
            px.chaos = (random.Random(seed * 100 + i), p, CHAOS1)
        fails = [0]

        def retry(fn):
            for _ in range(400):
                try:
                    return fn()
                except R.RemoteHighWaterError:          # RemoteUnavailable, ReceiptRejected, QuorumError
                    fails[0] += 1
                    if rnd.random() < 0.3:              # an old withheld request arrives now
                        rnd.choice(net.px).release(fp)
            raise RuntimeError("no success in 400 tries")
        box = {"s": retry(lambda: PQ.Signer.new(k, dev.sp, reserve=2, ledger=dev.led, high_water=dev.hw))}

        def op(f):
            def g():
                if box["s"] is None:
                    box["s"] = PQ.Signer(k, dev.sp, high_water=dev.hw)
                try:
                    return f(box["s"])
                except R.RemoteHighWaterError:
                    if rnd.random() < 0.4:              # the next try starts from a reopened state file
                        box["s"] = None
                    raise
            return retry(g)
        for i in range(ops):
            leaf = op(lambda s: s.allocate())
            m = msg(name, i)
            release(name, k, leaf, m, op(lambda s: s.sign(leaf, m)))
            if rnd.random() < 0.5:
                rnd.choice(net.px).release(fp)
        net.heal()
        for px in net.px:
            px.release(fp)
            px.wait_idle()
        fired = sum(len(px.fired) for px in net.px) - f0
        STAT["faults"] += fired
        check(fired >= 8, f"{name}: only {fired} faults were injected ({fails[0]} calls failed)")
        for x in dev.ws:
            x.timeout = T_OK
        s = PQ.Signer(k, dev.sp, high_water=dev.hw)
        check(s.next == ops, f"L: {name}: {ops} messages used {s.next} leaves")
        sign_new(name, s, k, "at the end")
        s = PQ.Signer(k, dev.sp, high_water=dev.hw)
        burnt_check(name, s, k)
        heads = [(x.log(fp) or [{}])[-1].get("gen") for x in net.srv]
        check(all(not x for x in dev.inflight()) and heads == [s.gen] * net.n,
              f"{name}: server heads {heads}, state at gen {s.gen}, in flight {dev.inflight()}")
    return run


def part_chaos(root: str) -> None:
    for kind, p in (("single", 0.35), ("multi", 0.2), ("robust", 0.2)):   # (0.3 on the witnesses: also clean, 3 min)
        sub = os.path.join(root, kind)
        os.mkdir(sub)
        net = None
        try:
            for seed in range(1, 4):
                def run(name, seed=seed, p=p):
                    nonlocal net
                    if net is None:
                        net = Net(sub, kind)
                    chaos_case(net, seed, p, 8 if kind == "single" else 5)(name)
                scenario(f"chaos/{kind}/seed{seed}", run)
        finally:
            if net is not None:
                net.close()


# ---------------------------------------------------------------- part: split (two cloned devices, multi-witness)
def split_case(net: Net, dead, mode: str, j: int):
    """Two devices hold a copy of one state. mode:
      partial  A's signing write is recorded by witnesses 0..j-1 (receipts lost) and lost on the others; then B
               (all witnesses reachable) signs another message on the same leaf; heal; A tries again
      held     as partial, but the other witnesses' copies are withheld and arrive after B has tried
      split    A reaches witnesses 0..j-1 only, B the others only; both try; heal; both try again
    Never two messages on the leaf. Whether a copy survives is counted, not required: two live copies of one
    state are outside what the mark promises to keep available (design note section 5)."""
    def run(name):
        _, n, w, r, _f = KINDS[net.kind]
        k = key(name)
        fp = PQ.KeyLedger.fingerprint(k)
        a = Dev(net, name + "-a")
        sa = PQ.Signer.new(k, a.sp, reserve=2, ledger=a.led, high_water=a.hw)
        leaf = sa.allocate()
        b = Dev(net, name + "-b", clone_of=a)
        ma, mb = msg(name, "a"), msg(name, "b")

        def tries(who, d, m_):
            g = attempt(lambda: PQ.Signer(k, d.sp, high_water=d.hw).sign(leaf, m_))
            if g[0] == "ok":
                release(f"{name}/{who}", k, leaf, m_, g[1])
            else:
                check(isinstance(g[1], (PQ.StateLost, M.QuorumError)),
                      f"E: {name}/{who}: {type(g[1]).__name__}: {str(g[1])[:200]}")
            return g
        if mode in ("partial", "held"):
            for i in range(n):
                net.px[i].rule("drop_receipt" if i < j else "close_request" if mode == "partial" else "hold_request",
                               op="cas", fp=fp)
                a.ws[i].fault_op = "cas"
            tries("A", a, ma)
            a.calm()
            tries("B", b, mb)
            for px in net.px:
                px.release(fp)
            net.heal()
        else:
            for i in range(n):
                (b if i < j else a).cut(i, dead["closed"])
            tries("A", a, ma)
            tries("B", b, mb)
            a.mend()
            b.mend()
        STAT["faults"] += n
        ga = tries("A", a, ma)
        gb = tries("B", b, mb)
        alive = []
        for who, d in (("A", a), ("B", b)):
            g = attempt(lambda: sign_new(f"{name}/{who}", PQ.Signer(k, d.sp, high_water=d.hw), k, "afterwards"))
            if g[0] == "ok":
                alive.append(who)
        check(len(alive) <= 1, f"{name}: both copies can go on afterwards")
        if not alive:
            STAT["known_locks"] += 1
            print(f"note {name}: neither copy can go on (A: {type(ga[1]).__name__ if ga[0] == 'err' else 'signed'}, "
                  f"B: {type(gb[1]).__name__ if gb[0] == 'err' else 'signed'}): two live copies raced")
        check(len(REL.get((fp, leaf), {})) <= 1, f"{name}: the contested leaf has {len(REL.get((fp, leaf), {}))} "
                                                 f"released messages")
    return run


def part_split(root: str) -> None:
    for kind in ("multi", "robust"):
        sub = os.path.join(root, kind)
        os.mkdir(sub)
        net = Net(sub, kind)
        dead = {"closed": free_port()}
        try:
            for j in range(0, net.n + 1):
                scenario(f"split/{kind}/partial-{j}of{net.n}", split_case(net, dead, "partial", j))
            for j in range(0, net.n):
                scenario(f"split/{kind}/held-{j}of{net.n}", split_case(net, dead, "held", j))
            for j in range(1, net.n):
                scenario(f"split/{kind}/split-{j}+{net.n - j}", split_case(net, dead, "split", j))
        finally:
            net.close()


# ---------------------------------------------------------------- driver
PARTS = {"single": part_single, "restart": part_restart, "clones": part_clones, "procs": part_procs,
         "chaos": part_chaos,
         "multi": lambda d: part_multi(d, "multi"), "robust": lambda d: part_multi(d, "robust"), "split": part_split}
# processes per part: client, proxies and servers of one part share an interpreter, so one process is one core
SHARDS = {"single": 6, "restart": 1, "clones": 3, "procs": 7, "chaos": 9, "multi": 8, "robust": 12, "split": 4}
TWICE = "released signatures for 2 different messages"
#          variant          part       scenarios        what must be reported
MUTANTS = [("timeout_ok", "clones", "close_request", TWICE),
           ("conflict_ok", "clones", "hold_request/late-mid", TWICE),
           ("early_receipt", "restart", "kill9-after-receipt", TWICE),
           ("small_quorum", "split", "/split-", TWICE)]


def run_part(name: str) -> int:
    warnings.simplefilter("ignore")
    root = tempfile.mkdtemp(prefix="netfault-")
    t0 = time.time()
    try:
        PARTS[name](root)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    for (fp, leaf), ds in REL.items():                  # U, once more over everything this part released
        if len(ds) > 1 and not any(f"leaf {leaf} of key {fp[:12]}" in v for v in VIOL):
            viol(f"U: leaf {leaf} of key {fp[:12]} released {len(ds)} different messages")
    print("STAT " + json.dumps(dict(STAT, part=name, violations=len(VIOL), seconds=round(time.time() - t0, 1))),
          flush=True)
    return 1 if VIOL else 0


def main() -> int:
    if len(sys.argv) > 2 and sys.argv[1] == "--worker":
        worker(sys.argv[2], sys.argv[3])
        return 0
    if len(sys.argv) > 2 and sys.argv[1] == "--part":
        if "--shard" in sys.argv:
            SHARD[0], SHARD[1] = (int(x) for x in sys.argv[sys.argv.index("--shard") + 1].split("/"))
        return run_part(sys.argv[2])
    t0 = time.time()
    me = [sys.executable, "-W", "ignore", os.path.abspath(__file__), "--part"]
    env = {k: v for k, v in os.environ.items() if k != "NETFAULT_MUTANT"}
    todo = [(p, None, me + [p, "--shard", f"{i}/{SHARDS[p]}"], env) for p in PARTS for i in range(SHARDS[p])]
    todo += [(p, (mut, text), me + [p, "--only", only], dict(env, NETFAULT_MUTANT=mut))
             for mut, p, only, text in MUTANTS]
    todo.sort(key=lambda j: -SHARDS[j[0]] if j[1] is None else 0)       # the longest parts first
    slots = threading.Semaphore(int(os.environ.get("NETFAULT_JOBS", "0")) or 2 * (os.cpu_count() or 4))
    jobs, done = [], {}

    def one(part, mut, cmd, env_, i):
        with slots:
            pr = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env_)
            jobs.append(pr)
            try:
                out = pr.communicate(timeout=400)[0]
            except subprocess.TimeoutExpired:
                pr.kill()                               # only ever a process this script started
                out = pr.communicate()[0] + "\n(timed out)"
            done[i] = (part, mut, pr, out)
    ts = [threading.Thread(target=one, args=(*j, i), daemon=True) for i, j in enumerate(todo)]
    bad, total, caught, per, seen, allnotes = 0, {}, 0, {}, {}, []
    try:
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        for i in sorted(done, key=lambda i: (done[i][1] is not None, list(PARTS).index(done[i][0]))):
            part, mut, pr, out = done[i]
            stat = [json.loads(x[5:]) for x in out.splitlines() if x.startswith("STAT ")]
            notes = [x for x in out.splitlines() if x.startswith("note ")]
            if mut is None:
                if pr.returncode or not stat:
                    bad += 1
                    print(f"FAIL part {part} (exit {pr.returncode}):\n{out[-6000:]}")
                    continue
                st = stat[0]
                for key_ in STAT:
                    total[key_] = total.get(key_, 0) + st[key_]
                    per.setdefault(part, {})[key_] = per.get(part, {}).get(key_, 0) + st[key_]
                seen[part] = seen.get(part, 0) + 1
                per[part]["max_s"] = max(per[part].get("max_s", 0), st["seconds"])
                allnotes += notes
                if seen[part] == SHARDS[part]:
                    st = per[part]
                    print(f"ok  part {part}: {st['scenarios']} scenarios, {st['faults']} faults injected, "
                          f"{st['checks']} checks, {st['released']} signatures released, 0 violations, "
                          f"{st['burnt']} leaves burnt, {st['locks']} locks (slowest of {SHARDS[part]} "
                          f"processes: {st['max_s']} s)")
            else:
                hits = [x for x in out.splitlines() if x.startswith("VIOLATION") and mut[1] in x]
                if pr.returncode != 1 or not hits or not stat:
                    bad += 1
                    print(f"FAIL broken variant {mut[0]} was NOT caught by part {part} (exit {pr.returncode}):\n"
                          f"{out[-3000:]}")
                    continue
                caught += 1
                print(f"ok  broken variant {mut[0]}: caught by part {part} ({stat[0]['violations']} violations), "
                      f"e.g. {hits[0][:230]}")
    finally:
        for pr in jobs:
            if pr.poll() is None:
                pr.kill()
    for x in sorted(set(allnotes)):
        print("    " + x)
    if bad:
        print(f"net fault selftest: FAILED ({bad} parts)")
        return 1
    print(f"net fault selftest: {total['scenarios']} scenarios, {total['faults']} faults injected, {total['checks']} "
          f"checks passed, {total['released']} signatures released, 0 leaves signed twice, {total['burnt']} leaves "
          f"burnt, {total['locks']} locks after a pure network fault, {total['known_locks']} clone races that left "
          f"no copy alive (multi-witness), {caught} of {len(MUTANTS)} broken variants caught ({time.time() - t0:.0f} s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
