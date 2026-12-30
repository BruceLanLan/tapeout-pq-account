"""Remote high-water mark with hash-MAC receipts (docs/SIGNER-SPEC-zh.md 5.4, 5.4b item 3; docs/REMOTE-HIGHWATER-zh.md).

RESEARCH PROTOTYPE. No third-party review. The server binds 127.0.0.1 only and serves one deployment
secret; it is a reference for the protocol, not a service to run for real funds.

Two halves in one file:
  * `HighWaterServer` / `LogStore`: standard library only (no import of pq.pqsig, no keccak). One append-only,
    hash-chained log per key id (`<dir>/<fp>.log`). Compare-and-swap runs under the server's lock; the new line is
    written and fsynced BEFORE the receipt is sent. After a restart or a failed append the log is rewritten and
    fsynced before it is served again.
  * `RemoteHighWater`: the client. Same five members `Signer` uses on `FileHighWater` (`get`, `cas`, `sync`,
    `locked`, `.path`), so `Signer(high_water=RemoteHighWater(...))` works with no change to pq/pqsig.py.

Receipt = HMAC-SHA256(key, domain tag ‖ key id ‖ request nonce ‖ operation ‖ status ‖ seq ‖ gen ‖ mac ‖ next ‖
prev ‖ head). HMAC-SHA256 rather than a keccak MAC: it is in the standard library on both sides (hashlib.sha3_256
is NOT the keccak256 the contracts use, so a keccak MAC would pull eth_hash into the server), it is a standard
keyed-hash construction, and its security rests on the hash only (no elliptic curve; 5.4b item 3).
The client computes the expected MAC from ITS OWN nonce, operation and key id, never from echoed fields, so a
receipt for another request (a replay) does not verify.

Rollback seen by this client: the client keeps a local pin per key id (seq, head hash, gen, next). Every request
says which seq it pinned; the server returns the log entries after it; the client hashes them forward from the
pinned head and must land exactly on the MAC'd head. A log that was rolled back, or rolled back and then extended
differently (a fork), cannot do that. The pin is only as old as this client: a client with no pin (a new device,
a wiped pin file) trusts the first authenticated answer. Stopping a server that rolls back or shows different
logs to different clients needs several independent witnesses (not built; see the design note).

MAC key: a separate random 32-byte deployment secret (`new_secret()`), from which each key id gets its own
subkey (`mac_key`). Never pass the WOTS sk_seed itself: the server must hold the MAC key, and it must never hold
anything that signs. `secret_from_seed` is the one-way, domain-tagged alternative for a wallet that wants a
single backup; the trade-off is in the design note.

Writes in flight: a compare-and-swap is noted in the pin file before it is sent and stays there until an
authenticated answer arrives. Until then the client re-sends exactly that write before anything else for the key,
and a "conflict" whose head IS that write counts as recorded. So a request that was held back on the network and
delivered later (or twice) can only collide with itself, and a recovery whose write was dropped is finished by
rerunning it on the same path, on the same reserved leaf.

Failure rule: any timeout, connection error, HTTP error, malformed answer, bad MAC or failed chain check raises
(RemoteUnavailable / ReceiptRejected). Neither is a StateLost: the caller must not spend a reserved leaf on a
network fault. StateLost is raised only on an authenticated "conflict" receipt (another copy wrote first).
"""
from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import hmac
import http.client
import json
import os
import secrets
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List
from urllib.parse import urlsplit

TAG_KEY = b"TAPEOUT-PQ-REMOTE-HW-KEY-v1"
TAG_SEED = b"TAPEOUT-PQ-REMOTE-HW-SECRET-FROM-SEED-v1"
TAG_REQUEST = b"TAPEOUT-PQ-REMOTE-HW-REQUEST-v1"
TAG_RECEIPT = b"TAPEOUT-PQ-REMOTE-HW-RECEIPT-v1"
TAG_ENTRY = b"TAPEOUT-PQ-REMOTE-HW-ENTRY-v1"
TAG_GENESIS = b"TAPEOUT-PQ-REMOTE-HW-GENESIS-v1"
LOOPBACK = "127.0.0.1"
MAX_REQUEST = 1 << 16
MAX_RESPONSE = 1 << 26
LIMIT = 1 << 62
STATUSES = ("ok", "conflict", "badgen")


class RemoteHighWaterError(Exception):
    """Base class. Deliberately not a StateLost, ValueError or OSError: Signer treats those specially."""


class RemoteUnavailable(RemoteHighWaterError):
    """No authenticated answer (offline, timeout, HTTP error). Nothing was signed. Try again later; do NOT run
    Signer.recover() because of this."""


class ReceiptRejected(RemoteHighWaterError):
    """An answer arrived but it is forged, altered, replayed, or its log does not extend what this client saw
    (server rolled back or forked). Nothing was signed. Do not retry blindly: find out which."""


class PinError(RemoteHighWaterError):
    """The client's local pin file is unreadable."""


class WriteInFlight(RemoteHighWaterError):
    """Signer.recover() was started on a path whose pending file is not the write this client still has in flight
    for the key. Nothing was counted, sent or signed."""


class LogCorrupt(Exception):
    """Server side: a log file does not verify. The server refuses to answer for that key id."""


# ---- encoding and hashes (shared by both halves; standard library only)
def _enc(*parts) -> bytes:
    """Unambiguous encoding: every part carries its type and length."""
    out = []
    for p in parts:
        if type(p) is int:
            out.append(b"i" + p.to_bytes(8, "big"))
        else:
            b = p if isinstance(p, bytes) else p.encode()
            out.append(b"s" + len(b).to_bytes(4, "big") + b)
    return b"".join(out)


def new_secret() -> bytes:
    """A fresh deployment secret. Give the same bytes to the server and to the signer, over a channel you trust."""
    return secrets.token_bytes(32)


def secret_from_seed(seed: bytes) -> bytes:
    """Optional: derive the deployment secret one-way from a wallet secret, with its own domain tag. The server
    then holds a value that cannot be turned back into the seed and that no other part of the signer uses.
    Prefer new_secret(): a derived secret cannot be replaced without replacing the seed."""
    return hmac.new(seed, TAG_SEED, hashlib.sha256).digest()


def mac_key(secret: bytes, fp: str) -> bytes:
    """Per-key-id MAC key."""
    return hmac.new(secret, _enc(TAG_KEY, fp), hashlib.sha256).digest()


def genesis(fp: str) -> str:
    return hashlib.sha256(_enc(TAG_GENESIS, fp)).hexdigest()


def entry_hash(fp: str, seq: int, gen: int, mac: str, nxt: int, prev: str) -> str:
    return hashlib.sha256(_enc(TAG_ENTRY, fp, seq, gen, mac, nxt, prev)).hexdigest()


def request_tag(key: bytes, fp: str, nonce: str, op: str, since: int, expect, gen: int, nxt: int, mac: str) -> str:
    eg, em = (0, "") if expect is None else expect
    return hmac.new(key, _enc(TAG_REQUEST, fp, nonce, op, since, eg, em, gen, nxt, mac), hashlib.sha256).hexdigest()


def receipt_tag(key: bytes, fp: str, nonce: str, op: str, status: str, seq: int, gen: int, mac: str, nxt: int,
                prev: str, head: str) -> str:
    return hmac.new(key, _enc(TAG_RECEIPT, fp, nonce, op, status, seq, gen, mac, nxt, prev, head),
                    hashlib.sha256).hexdigest()


def _is_hex(s, n: int | None = None) -> bool:
    return isinstance(s, str) and (len(s) == n if n else 0 < len(s) <= 128) and all(c in "0123456789abcdef" for c in s)


def _is_num(x, low: int = 0) -> bool:
    return type(x) is int and low <= x < LIMIT


def _check_secret(secret) -> None:
    if not isinstance(secret, (bytes, bytearray)) or len(secret) < 32:
        raise ValueError("the deployment secret must be at least 32 bytes (use remote_hw.new_secret())")


def _full_fsync(fd: int) -> None:
    """fsync that also flushes the drive cache on macOS (plain fsync does not)."""
    if sys.platform == "darwin" and hasattr(fcntl, "F_FULLFSYNC"):
        try:
            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            return
        except OSError as e:
            if e.errno not in (errno.ENOTSUP, errno.EINVAL):    # a real I/O error is an error, not "use plain fsync"
                raise
    os.fsync(fd)


def _fsync_dir(d: str) -> None:
    fd = os.open(d, os.O_RDONLY)
    try:
        _full_fsync(fd)
    finally:
        os.close(fd)


def _write_all(fd: int, b: bytes) -> None:
    while b:
        n = os.write(fd, b)
        if n <= 0:
            raise OSError("short write")
        b = b[n:]


# ---- server
class _Refuse(Exception):
    def __init__(self, code: int, msg: str):
        super().__init__(msg)
        self.code = code


class LogStore:
    """The server's state: one hash-chained, append-only file per key id.

    Line i (1-based) is {"seq": i, "gen", "mac", "next", "prev", "h"} with h = entry_hash(fp, i, gen, mac, next,
    prev) and prev = h of line i-1 (genesis(fp) for the first). `gen` always increases. `next` is stored EXACTLY as
    the client wrote it (audit round 2 C-F1): it used to be max(next, previous next), which let a lying witness's
    inflated `next` be copied onto honest witnesses for good. A Signer never writes a lower `next` on its own chain;
    a witness completed from an orphan head of a higher `next` (multi_hw) legitimately goes down. Logs written by the
    old rule are a special case of this one and load unchanged.
    One process per directory: flock on the DIRECTORY itself (review round 3, R3-1), so deleting the side file cannot
    let a second server in; `<dir>/.lock` is still locked too, which keeps servers older than 2026-12-22 out. Every
    request runs under one lock."""

    def __init__(self, directory: str, secret: bytes):
        _check_secret(secret)
        if not os.path.isdir(directory):
            raise FileNotFoundError(f"log directory {directory} does not exist: create it once with LogStore.create(); "
                                    f"if it was lost, every key it served must go to its backup root")
        self.dir, self._secret = os.path.abspath(directory), bytes(secret)
        self._lock, self._logs = threading.Lock(), {}
        self._lockfd, self._dirfd = None, os.open(self.dir, os.O_RDONLY)
        try:
            fcntl.flock(self._dirfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._lockfd = os.open(os.path.join(self.dir, ".lock"), os.O_RDWR | os.O_CREAT, 0o600)
            fcntl.flock(self._lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            for fd in (self._lockfd, self._dirfd):
                if fd is not None:
                    os.close(fd)
            raise RuntimeError(f"another server already uses {self.dir}: two servers on one log break compare-and-swap")

    @classmethod
    def create(cls, directory: str, secret: bytes) -> "LogStore":
        os.makedirs(directory, mode=0o700)
        _fsync_dir(os.path.dirname(os.path.abspath(directory)))
        return cls(directory, secret)

    def close(self) -> None:
        with self._lock:
            if self._lockfd is not None:
                fcntl.flock(self._lockfd, fcntl.LOCK_UN)
                os.close(self._lockfd)
                self._lockfd = None
                fcntl.flock(self._dirfd, fcntl.LOCK_UN)     # explicit: a forked child may hold a copy of this fd
                os.close(self._dirfd)

    def _same_dir(self) -> None:
        """The lock is on the directory this process opened; the files are reached by path. If the directory was moved
        away and restored from a copy, a second server can lock the copy: refuse instead of answering for it (review
        round 3, R3-8: both servers acknowledged a compare-and-swap on the same head)."""
        a, b = os.fstat(self._dirfd), os.stat(self.dir)
        if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino):
            raise OSError(f"{self.dir} was replaced while this server was running: stop it and check the logs")

    def _file(self, fp: str) -> str:
        return os.path.join(self.dir, fp + ".log")      # fp is checked to be 64 hex characters: no path tricks

    def _load(self, fp: str) -> List[dict]:
        if fp in self._logs:
            return self._logs[fp]
        path, log, data = self._file(fp), [], None
        # Not in the cache: first read in this process, or the last append for this key failed. Either way the file
        # may hold a line that was never made durable (also one written before a restart), and a second fsync of
        # the same file is not proof either: after a failed fsync some systems report the next one as fine. So the
        # rule is: a receipt is only ever built from bytes THIS process wrote and fsynced. The verified log is
        # written to a new file, fsynced, renamed over the old one, and the directory fsynced, BEFORE anything is
        # cached or answered; any failure refuses the request (review F1).
        if os.path.exists(path):
            with open(path, "rb") as f:
                data = f.read()
            data = data[:data.rfind(b"\n") + 1]         # an append that never completed: no receipt was sent for it
            h, gen = genesis(fp), 0
            for i, line in enumerate(data.split(b"\n")[:-1], 1):
                try:
                    e = json.loads(line)
                    good = (type(e) is dict and e.get("seq") == i and e.get("prev") == h and _is_num(e.get("gen"))
                            and _is_num(e.get("next")) and _is_hex(e.get("mac")) and e["gen"] > gen
                            and e.get("h") == entry_hash(fp, i, e["gen"], e["mac"], e["next"], h))
                except ValueError:
                    good = False
                if not good:
                    raise LogCorrupt(f"{path}: line {i} does not verify (edited, reordered or damaged)")
                h, gen = e["h"], e["gen"]
                log.append(e)
            fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                _write_all(fd, data)
                _full_fsync(fd)
            finally:
                os.close(fd)
            os.replace(path + ".tmp", path)
        _fsync_dir(self.dir)
        self._logs[fp] = log
        return log

    def _append(self, fp: str, e: dict) -> None:
        path = self._file(fp)
        # Forget the cached log first: if anything below fails, the line may be in the file without being durable,
        # and the next request for this key goes through _load again, which fsyncs before it answers.
        self._logs.pop(fp, None)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            _write_all(fd, (json.dumps(e, sort_keys=True) + "\n").encode())
            _full_fsync(fd)
        finally:
            os.close(fd)
        _fsync_dir(self.dir)

    def handle(self, req) -> dict:
        """One request -> one receipt. Raises _Refuse (no receipt) for anything malformed or unauthenticated."""
        try:
            fp, nonce, op, since, tag = req["fp"], req["nonce"], req["op"], req["since"], req["tag"]
            good = _is_hex(fp, 64) and _is_hex(nonce, 64) and op in ("get", "cas") and _is_num(since) \
                and _is_hex(tag, 64)
            expect, gen, nxt, mac = None, 0, 0, ""
            if good and op == "cas":
                expect, gen, nxt, mac = req["expect"], req["gen"], req["next"], req["mac"]
                if expect is not None:
                    good = type(expect) is list and len(expect) == 2 and _is_num(expect[0], 1) and _is_hex(expect[1])
                    expect = tuple(expect) if good else None
                good = good and _is_num(gen, 1) and _is_num(nxt) and _is_hex(mac)
        except (KeyError, TypeError):
            good = False
        if not good:
            raise _Refuse(400, "malformed request")
        key = mac_key(self._secret, fp)
        if not hmac.compare_digest(request_tag(key, fp, nonce, op, since, expect, gen, nxt, mac), tag):
            raise _Refuse(403, "request MAC does not verify (wrong secret?)")
        with self._lock:
            if self._lockfd is None:
                raise _Refuse(503, "server is closed")
            try:
                self._same_dir()
                log = self._load(fp)
                cur = log[-1] if log else None
                status = "ok"
                if op == "cas":                         # compare-and-swap, mirrors FileHighWater.cas
                    have = (cur["gen"], cur["mac"]) if cur else None
                    if have != expect:
                        status = "conflict"
                    elif cur is not None and gen <= cur["gen"]:
                        status = "badgen"
                    else:
                        prev = cur["h"] if cur else genesis(fp)
                        seq = len(log) + 1                 # `next` exactly as written (C-F1), no max
                        cur = {"seq": seq, "gen": gen, "mac": mac, "next": nxt, "prev": prev,
                               "h": entry_hash(fp, seq, gen, mac, nxt, prev)}
                        self._append(fp, cur)           # durable before the receipt exists
                        log.append(cur)
                        self._logs[fp] = log
                try:
                    self._same_dir()                    # again before the receipt: replaced during this request?
                except OSError:
                    self._logs.pop(fp, None)
                    raise
            except (OSError, LogCorrupt) as e:
                raise _Refuse(500, f"log failure, nothing acknowledged: {e}")
            r = {"v": 1, "fp": fp, "nonce": nonce, "op": op, "status": status, "seq": len(log),
                 "gen": cur["gen"] if cur else 0, "mac": cur["mac"] if cur else "", "next": cur["next"] if cur else 0,
                 "prev": cur["prev"] if cur else "", "head": cur["h"] if cur else genesis(fp),
                 "chain": [[e["gen"], e["mac"], e["next"]] for e in log[since:]]}
        r["tag"] = receipt_tag(key, fp, nonce, op, r["status"], r["seq"], r["gen"], r["mac"], r["next"], r["prev"],
                               r["head"])
        return r


class _Handler(BaseHTTPRequestHandler):
    store: LogStore = None  # type: ignore[assignment]
    timeout = 10.0                                      # per socket read; a silent peer does not hold a thread (F6)
    deadline = 30.0                                     # whole request, read to answer (flood selftest)

    def handle(self):
        # The per-read timeout alone lets a peer that sends one byte every few seconds hold this thread for as long
        # as it likes. Cut the connection once the whole exchange has taken longer than `deadline`. A cut never
        # leaves a half-applied request: the store is only touched after the full body has been read.
        def cut():
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        t = threading.Timer(self.deadline, cut)
        t.daemon = True
        t.start()
        try:
            super().handle()
        except OSError:
            self.close_connection = True
        finally:
            t.cancel()

    def log_message(self, fmt, *args):                  # quiet
        pass

    def _send(self, code: int, obj: dict) -> None:
        body = json.dumps(obj).encode()
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:                                 # the peer is gone: nothing to tell it (F6)
            self.close_connection = True

    def do_POST(self):  # noqa: N802
        try:
            n = int(self.headers.get("Content-Length", ""))
            if not 0 < n <= MAX_REQUEST:
                raise ValueError
            req = json.loads(self.rfile.read(n))
            if type(req) is not dict:
                raise ValueError
        except (ValueError, RecursionError):            # deeply nested JSON raises RecursionError (F6)
            return self._send(400, {"error": "malformed request"})
        except OSError:                                 # read timed out or the peer went away: nothing to answer
            self.close_connection = True
            return
        try:
            self._send(200, self.store.handle(req))
        except _Refuse as e:
            self._send(e.code, {"error": str(e)})


class _CappedServer(ThreadingHTTPServer):
    """At most `max_connections` handler threads at once. A connection beyond the cap is closed at once, before any
    thread is made for it: a flood of peers costs a bounded number of threads, not one each. An honest client that
    hits the cap sees the witness as unavailable and the signer refuses to sign (fail closed); it is not a way to
    get a wrong answer, only a delay, and every held slot is freed by the whole-request deadline."""
    max_connections = 512

    def server_activate(self):
        self._slots = threading.BoundedSemaphore(self.max_connections)
        super().server_activate()

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class HighWaterServer:
    """Reference server: HTTP POST of one JSON request, one JSON receipt back. 127.0.0.1 only. No TLS: the receipt
    MAC is what the signer trusts (a TLS certificate alone would not count under SIGNER-SPEC 5.4b item 3)."""

    def __init__(self, directory: str, secret: bytes, host: str = LOOPBACK, port: int = 0,
                 request_timeout: float = 10.0, request_deadline: float = 30.0, max_connections: int = 512,
                 allow_remote: bool = False):
        if host != LOOPBACK and not allow_remote:
            raise ValueError("this server binds 127.0.0.1 only, unless allow_remote is given (scripts/witness.py --listen)")
        self.store = LogStore(directory, secret)
        handler = type("Handler", (_Handler,), {"store": self.store, "timeout": request_timeout,
                                              "deadline": request_deadline})
        listener = type("Listener", (_CappedServer,), {"request_queue_size": 128, "daemon_threads": True,
                                                       "max_connections": max_connections})
        try:
            self.httpd = listener((host, port), handler)
        except BaseException:
            self.store.close()
            raise
        self._thread = None

    @classmethod
    def create(cls, directory: str, secret: bytes, port: int = 0) -> "HighWaterServer":
        LogStore.create(directory, secret).close()
        return cls(directory, secret, port=port)

    @property
    def url(self) -> str:
        return "http://%s:%d" % self.httpd.server_address[:2]

    def start(self) -> "HighWaterServer":
        self._thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._thread is not None:
            self.httpd.shutdown()
            self._thread.join()
            self._thread = None
        self.httpd.server_close()
        self.store.close()


# ---- client
class RemoteHighWater:
    """Client for HighWaterServer with the interface Signer expects from FileHighWater.

    `path` is this client's local PIN file. It holds, per key id, the last log position this client verified
    {seq, head, gen, next}, and the one write that was sent without an authenticated answer yet ("in flight"). It must already exist (create it once with RemoteHighWater.create()). It is not secret and it is in
    the same rollback domain as the state file, which is fine: against a rolled-back LOCAL machine the server's
    compare-and-swap is the guard; the pin is the guard against a rolled-back SERVER, as seen by this client.
    `locked()` is local only (it serialises this machine's users of the pin); the server's compare-and-swap decides
    between machines.

    `monotone_next` (default True): a log whose `next` goes down is rejected. Right for one server used on its own (a
    Signer never writes a lower `next`). MultiHighWater turns it off for its witnesses: there a witness completed from
    an orphan head of a higher `next` holds a lower one next, and the read rule checks `next` on the chosen records."""

    monotone_next = True

    def __init__(self, path: str, url: str, secret: bytes, timeout: float = 5.0):
        _check_secret(secret)
        if not os.path.isfile(path):
            raise FileNotFoundError(f"pin file {path} does not exist: create it once with RemoteHighWater.create(); "
                                    f"a recreated pin trusts whatever the server says first")
        u = urlsplit(url)
        if u.scheme != "http" or not u.hostname or not u.port or u.path not in ("", "/"):
            raise ValueError("url must look like http://host:port")
        self.path, self.url, self.timeout = os.path.abspath(path), url, timeout
        self._host, self._port, self._secret = u.hostname, u.port, bytes(secret)
        if os.stat(self.path).st_mode & 0o077:
            os.chmod(self.path, 0o600)

    @classmethod
    def create(cls, path: str, url: str, secret: bytes, timeout: float = 5.0) -> "RemoteHighWater":
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            _write_all(fd, json.dumps({"v": 1, "pins": {}, "inflight": {}}).encode())
            _full_fsync(fd)
        finally:
            os.close(fd)
        _fsync_dir(os.path.dirname(os.path.abspath(path)))
        return cls(path, url, secret, timeout)

    # -- local pin file: {"v": 1, "pins": {fp: {seq, head, gen, next}}, "inflight": {fp: {expect, gen, next, mac}}}
    def _read_doc(self) -> dict:
        if not os.path.isfile(self.path):
            raise FileNotFoundError(f"pin file {self.path} disappeared")
        try:
            with open(self.path) as f:
                doc = json.load(f)
            pins, inflight = doc["pins"], doc.get("inflight", {})
            for fp, p in pins.items():
                if not (_is_hex(fp, 64) and _is_num(p["seq"], 1) and _is_hex(p["head"], 64) and _is_num(p["gen"], 1)
                        and _is_num(p["next"])):
                    raise ValueError
            for fp, w in inflight.items():
                e = w["expect"]
                if not (_is_hex(fp, 64) and _is_num(w["gen"], 1) and _is_num(w["next"]) and _is_hex(w["mac"])
                        and (e is None or (type(e) is list and len(e) == 2 and _is_num(e[0], 1) and _is_hex(e[1])))):
                    raise ValueError
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as e:
            raise PinError(f"pin file {self.path} is unreadable: do not sign") from e
        return {"v": 1, "pins": pins, "inflight": inflight}

    def _write_doc(self, doc: dict) -> None:
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            _write_all(fd, json.dumps(doc, sort_keys=True).encode())
            _full_fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.path)
        _fsync_dir(os.path.dirname(self.path))

    def sync(self) -> None:
        """Make the pin durable, or raise (Signer calls this before it trusts the mark)."""
        fd = os.open(self.path, os.O_RDONLY)
        try:
            _full_fsync(fd)
        finally:
            os.close(fd)
        _fsync_dir(os.path.dirname(self.path))

    _tlock = threading.RLock()
    _held: Dict[str, int] = {}

    @contextlib.contextmanager
    def locked(self):
        lp = self.path + ".lock"
        with RemoteHighWater._tlock:
            if RemoteHighWater._held.get(lp):           # re-entrant: a second flock on another fd would deadlock
                RemoteHighWater._held[lp] += 1
                try:
                    yield
                finally:
                    RemoteHighWater._held[lp] -= 1
                return
            fd = os.open(lp, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                RemoteHighWater._held[lp] = 1
                yield
            finally:
                RemoteHighWater._held[lp] = 0
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

    # -- transport
    def _post(self, body: bytes) -> bytes:
        """One HTTP POST. http.client, not urllib: no proxy from the environment is ever used. `timeout` bounds the
        connect, and then the WHOLE exchange: a peer that trickles bytes cannot hold the signer longer (F6)."""
        late = []

        def cut() -> None:
            late.append(1)
            try:
                c.sock.shutdown(socket.SHUT_RDWR)       # wakes the blocked read; it then fails below
            except (OSError, AttributeError):
                pass
        try:
            c = http.client.HTTPConnection(self._host, self._port, timeout=self.timeout)
            timer = None
            try:
                c.connect()
                timer = threading.Timer(self.timeout, cut)
                timer.daemon = True
                timer.start()
                c.request("POST", "/", body, {"Content-Type": "application/json"})
                resp = c.getresponse()
                data = resp.read(MAX_RESPONSE + 1)
                code = resp.status
                short = bool(resp.length)               # bytes still owed under Content-Length (read(n) does not raise)
            finally:
                if timer is not None:
                    timer.cancel()
                c.close()
        except (OSError, http.client.HTTPException) as e:
            raise RemoteUnavailable(f"high-water server {self.url} did not answer ({e!r}): nothing was signed; retry "
                                    f"when it is reachable (this is not a lost state)") from e
        if late:
            raise RemoteUnavailable(f"high-water server {self.url} did not finish its answer within {self.timeout} s: "
                                    f"nothing was signed")
        if code != 200 or len(data) > MAX_RESPONSE:
            raise RemoteUnavailable(f"high-water server {self.url} refused (HTTP {code}: {data[:200]!r}): nothing was "
                                    f"signed")
        if short:
            # The connection ended before the whole answer arrived. That is a transport fault, not a forged or altered
            # receipt: until 2026-12-23 the cut-off body went on to the receipt check and came back as ReceiptRejected
            # ("malformed receipt"), which tells the caller to distrust the server (scripts/net_fault_selftest.py).
            raise RemoteUnavailable(f"high-water server {self.url}: the answer was cut off after {len(data)} bytes: "
                                    f"nothing was signed; retry when it is reachable (this is not a lost state)")
        return data

    # -- receipts
    def _verify(self, raw: bytes, fp: str, nonce: str, op: str, pin: dict, full: bool = False) -> dict:
        """Check one receipt against this request and this client's pin. Returns the receipt, or raises
        ReceiptRejected (never another exception: Signer treats ValueError specially; review F5).
        full: the request asked for the whole log (since 0); it must still pass through the pinned head."""
        try:
            r = json.loads(raw)
            status, seq, gen, mac, nxt, prev, head, chain, tag = (r[k] for k in (
                "status", "seq", "gen", "mac", "next", "prev", "head", "chain", "tag"))
            # every string that goes into the MAC is checked to be one of a fixed set or plain hex first
            shaped = (status in STATUSES and type(status) is str and _is_num(seq) and _is_num(gen) and _is_num(nxt)
                      and (mac == "" or _is_hex(mac)) and (prev == "" or _is_hex(prev, 64)) and _is_hex(head, 64)
                      and _is_hex(tag, 64) and type(chain) is list
                      and all(type(e) is list and len(e) == 3 and _is_num(e[0]) and _is_hex(e[1]) and _is_num(e[2])
                              for e in chain))
        except (ValueError, KeyError, TypeError, RecursionError):
            shaped = False
        if not shaped:
            raise ReceiptRejected("malformed receipt: nothing was signed")
        # the MAC is recomputed from THIS request's nonce, operation and key id (never the echoed ones)
        want = receipt_tag(mac_key(self._secret, fp), fp, nonce, op, status, seq, gen, mac, nxt, prev, head)
        if not hmac.compare_digest(want, tag):
            raise ReceiptRejected("receipt MAC does not verify for this request (forged, altered, wrong secret, or a "
                                  "receipt replayed from another request): nothing was signed")
        # the log must extend the head this client pinned: hash the returned entries forward from the pin
        base = 0 if full else pin["seq"]
        h, g, n = (genesis(fp), 0, 0) if full else (pin["head"], pin["gen"], pin["next"])
        for i, (cg, cm, cn) in enumerate(chain):
            if cg <= g or (self.monotone_next and cn < n):
                raise ReceiptRejected("the server's log is not monotonic (gen must rise, next must not fall): "
                                      "nothing was signed")
            h, g, n = entry_hash(fp, base + i + 1, cg, cm, cn, h), cg, cn
            if full and base + i + 1 == pin["seq"] and (h, g, n) != (pin["head"], pin["gen"], pin["next"]):
                raise ReceiptRejected("the server's log does not pass through the head this client pinned: the "
                                      "server was rolled back or forked. Nothing was signed")
        if full and len(chain) < pin["seq"]:
            raise ReceiptRejected(f"the server's log is shorter than what this client saw (pinned seq {pin['seq']}, "
                                  f"server seq {len(chain)}): rolled back. Nothing was signed")
        if seq != base + len(chain) or h != head:
            raise ReceiptRejected(f"the server's log does not extend what this client saw (pinned seq {pin['seq']}, "
                                  f"server seq {seq}): the server was rolled back or forked. Nothing was signed; "
                                  f"do not trust this server for this key (backup root)")
        # the record in the receipt must be the head entry itself (seq 0 can only mean "nothing pinned, nothing
        # logged": the line above already forced seq == pinned seq + entries proven)
        if (seq == 0 and (gen, mac, nxt, prev) != (0, "", 0, "")) or \
                (seq != 0 and entry_hash(fp, seq, gen, mac, nxt, prev) != head):
            raise ReceiptRejected("the record in the receipt is not the head of the log: nothing was signed")
        return r

    def _call(self, fp: str, op: str, expect=None, gen: int = 0, nxt: int = 0, mac: str = "",
              settles: bool = False, full: bool = False) -> dict:
        with self.locked():
            doc = self._read_doc()
            pins, inflight = doc["pins"], doc["inflight"]
            pin = pins.get(fp) or {"seq": 0, "head": genesis(fp), "gen": 0, "next": 0}
            nonce = secrets.token_hex(32)
            since = 0 if full else pin["seq"]
            req = {"v": 1, "fp": fp, "nonce": nonce, "op": op, "since": since}
            if op == "cas":
                req.update(expect=None if expect is None else list(expect), gen=gen, next=nxt, mac=mac)
            req["tag"] = request_tag(mac_key(self._secret, fp), fp, nonce, op, since, expect, gen, nxt, mac)
            r = self._verify(self._post(json.dumps(req).encode()), fp, nonce, op, pin, full)
            if r["seq"] != pin["seq"] or (settles and fp in inflight):
                if r["seq"] != pin["seq"]:              # pinned durably before the caller acts on the answer
                    pins[fp] = {"seq": r["seq"], "head": r["head"], "gen": r["gen"], "next": r["next"]}
                if settles:                             # an authenticated answer settles the write in flight
                    inflight.pop(fp, None)
                self._write_doc(doc)
            return r

    # -- writes in flight (review F2, F3, F4)
    def _write(self, fp: str, expect: tuple | None, gen: int, nxt: int, mac: str) -> dict:
        """Send one compare-and-swap. It is noted in the pin file BEFORE it is sent and stays there until an
        authenticated answer arrives. Until then this client re-sends exactly this write before it does anything
        else for the key (_settle), so a request that was held back on the network and delivered later can only
        ever collide with itself."""
        want = {"expect": None if expect is None else list(expect), "gen": gen, "next": nxt, "mac": mac}
        doc = self._read_doc()
        if doc["inflight"].get(fp) != want:
            doc["inflight"][fp] = want
            self._write_doc(doc)
        return self._call(fp, "cas", expect, gen, nxt, mac, settles=True)

    def _settle(self, fp: str) -> None:
        """Re-send the write in flight for this key, if there is one. Whatever the authenticated answer (recorded
        now, recorded earlier, or a real conflict), the question is closed and the caller's next `get` shows the
        result. No answer: raises, and nothing else is done for this key."""
        w = self._read_doc()["inflight"].get(fp)
        if w is not None:
            self._write(fp, None if w["expect"] is None else tuple(w["expect"]), w["gen"], w["next"], w["mac"])

    def settle(self, fp: str) -> None:
        """Re-send the write in flight for this key now (no-op if there is none). Signer does this by itself when
        the state file that wrote it is opened; call it by hand only when that state file is gone for good."""
        with self.locked():
            self._settle(fp)

    def unsettled(self, fp: str, pending_path: str) -> None:
        """Called first thing by Signer.recover(key, path, ...) with `<path>.pending`. If this client still has a
        write in flight for the key and that pending file is not it, refuse: re-sending the write here and then
        recovering onto a new path would, when the write in flight is an earlier recovery's, record that recovery
        and then take the NEXT reserved leaf: one reserved leaf spent with no signature (re-review N1)."""
        with self.locked():
            w = self._read_doc()["inflight"].get(fp)
        if w is None:
            return
        try:
            with open(pending_path) as f:
                st = json.load(f)
            same = (st.get("gen"), st.get("mac")) == (w["gen"], w["mac"])
        except (OSError, ValueError, AttributeError, RecursionError):
            same = False
        if not same:
            raise WriteInFlight(
                f"a write for this key (gen {w['gen']}) was sent and never answered, and {pending_path} is not the "
                f"state it belongs to. Nothing was counted or signed. If an earlier Signer.recover() failed, run it "
                f"again with the SAME path it used (that finishes it on the same reserved leaf; a new path would "
                f"cost another one). If the write came from a normal state file, open that file with Signer() "
                f"first. Only if that state file is gone for good: call high_water.settle(fp), then recover")

    # -- the interface Signer uses
    def get(self, fp: str) -> dict | None:
        """The latest record for this key id, or None if the server has none. Raises if no authenticated,
        log-extending answer was obtained. A write of this client that never got its answer is re-sent first."""
        with self.locked():
            self._settle(fp)
            r = self._call(fp, "get")
        return None if r["seq"] == 0 else {"fp": fp, "gen": r["gen"], "next": r["next"], "mac": r["mac"]}

    def cas(self, fp: str, expect: tuple | None, gen: int, nxt: int, mac: str) -> None:
        """Record (gen, next, mac) if the server's latest record is still `expect`. StateLost if another copy wrote
        first (authenticated conflict). No blind retry on a lost answer: the pending state file stays, the write
        stays noted as in flight, and the next open re-sends exactly it and rolls the state forward."""
        expect = None if expect is None else tuple(expect)
        with self.locked():
            self._settle(fp)                            # a no-op through Signer (it always calls get() first)
            r = self._write(fp, expect, gen, nxt, mac)
        mine = (r["gen"], r["mac"], r["next"]) == (gen, mac, nxt)   # exactly this record (C-F1: was next >= nxt)
        if r["status"] == "conflict" and not mine:      # head == this write: delivered twice, not a conflict (F4)
            from .pqsig import StateLost
            have = (r["gen"], r["mac"]) if r["seq"] else None
            raise StateLost(f"remote high-water mark moved (have {have}, this state expects {expect}): another copy "
                            f"of this state wrote first, or this file is old; do not sign; use Signer.recover()")
        if r["status"] == "badgen":
            raise ValueError("high-water gen must increase")
        if not mine:
            raise ReceiptRejected("the server acknowledged a write it did not record: nothing was signed")


def main(argv: List[str]) -> int:
    """python3 -m pq.remote_hw init  <log-dir> <secret-file>          create an empty log directory, once
    python3 -m pq.remote_hw serve <log-dir> <secret-file> [port]   (secret file: 64+ hex characters, mode 0600)"""
    if len(argv) not in (3, 4) or argv[0] not in ("init", "serve") or (argv[0] == "init" and len(argv) != 3):
        print(main.__doc__)
        return 2
    if os.stat(argv[2]).st_mode & 0o077:
        print(f"{argv[2]} is readable by others: chmod 600 it first")
        return 2
    with open(argv[2]) as f:
        secret = bytes.fromhex(f.read().strip())
    if argv[0] == "init":
        LogStore.create(argv[1], secret).close()
        print(f"created empty log directory {argv[1]}")
        return 0
    srv = HighWaterServer(argv[1], secret, port=int(argv[3]) if len(argv) == 4 else 0)
    print(f"remote high-water prototype (research code, no third-party review) listening on {srv.url}")
    try:
        srv.httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.httpd.server_close()
        srv.store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
