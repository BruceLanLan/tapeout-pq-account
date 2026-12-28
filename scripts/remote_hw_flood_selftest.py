"""Server-side exhaustion checks for the remote high-water prototype (pq/remote_hw.py). TEST keys, 127.0.0.1 only.

Gap closed here (docs/audit/REVIEW-ROUND2-2026-12-09-zh.md, "witness thread exhaustion untested"): a peer that
trickles its request one byte at a time, each byte inside the per-read timeout, used to hold a server thread for as
long as it liked. Checks:
  1. many trickling peers at once do not stop an honest client from getting its authenticated answer in time;
  2. a trickling peer is cut by the server's whole-request deadline, not kept forever;
  3. many peers that connect and send nothing are all dropped, and the server keeps answering;
  4. the server's thread count goes back down once the flood stops (no leaked handler threads);
  5. a connection cap bounds the handler threads; peers over it are closed at once, and the honest client is
     answered again once slots free up (while full it sees "unavailable", so the signer refuses to sign).
Usage: python3 scripts/remote_hw_flood_selftest.py   (exit 0 = all checks passed)
"""
from __future__ import annotations

import os
import select
import shutil
import socket
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pq import remote_hw as R  # noqa: E402

ok = 0
DEADLINE = 1.5          # server whole-request deadline used in this test (production default: R.REQUEST_DEADLINE)
READ_TIMEOUT = 1.0      # per-read timeout used in this test


def check(cond: bool, what: str) -> None:
    global ok
    if not cond:
        raise SystemExit(f"FAIL: {what}")
    ok += 1
    print(f"ok  {what}")


def trickle(port: int, stop: threading.Event, out: dict, i: int) -> None:
    """Send a valid-looking POST one byte every READ_TIMEOUT/2 s, forever, until stopped or cut."""
    req = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\n" + b"{" * 100000
    s = socket.create_connection((R.LOOPBACK, port))
    t0 = time.time()
    try:
        for b in req:
            if stop.is_set():
                out[i] = ("stopped", time.time() - t0)
                return
            s.sendall(bytes([b]))
            time.sleep(READ_TIMEOUT / 2)
    except OSError:
        out[i] = ("cut", time.time() - t0)
        return
    finally:
        s.close()
    out[i] = ("finished", time.time() - t0)


def main() -> int:
    d = tempfile.mkdtemp(prefix="pq-flood-")
    secret = os.urandom(32)
    try:
        R.HighWaterServer.create(os.path.join(d, "srv"), secret).stop()
        srv = R.HighWaterServer(os.path.join(d, "srv"), secret, request_timeout=READ_TIMEOUT,
                                request_deadline=DEADLINE).start()
        port = srv.httpd.server_address[1]
        cli = R.RemoteHighWater.create(os.path.join(d, "pin.json"), srv.url, secret, timeout=2.0)
        base_threads = threading.active_count()

        # 1 + 2: 200 trickling peers
        stop, out = threading.Event(), {}
        ts = [threading.Thread(target=trickle, args=(port, stop, out, i), daemon=True) for i in range(200)]
        for t in ts:
            t.start()
        time.sleep(0.5)
        t0 = time.time()
        got = cli.get("ab" * 32)
        dt = time.time() - t0
        check(got is None and dt < 2.0, f"1: honest client answered in {dt:.2f} s while 200 peers trickle")
        time.sleep(DEADLINE + 3 * READ_TIMEOUT)
        cut = sum(1 for v in out.values() if v[0] == "cut")
        check(cut == 200, f"2: all 200 trickling peers cut by the {DEADLINE} s request deadline ({cut} cut)")
        check(all(v[1] < DEADLINE + 3 * READ_TIMEOUT for v in out.values()), "2: ... each within deadline + slack")
        stop.set()

        # 3: 300 peers that connect and say nothing
        socks = [socket.create_connection((R.LOOPBACK, port)) for _ in range(300)]
        t0 = time.time()
        got = cli.get("cd" * 32)
        check(got is None and time.time() - t0 < 2.0, "3: honest client answered while 300 silent peers are open")
        time.sleep(READ_TIMEOUT + 1.0)
        dropped = 0
        for s in socks:
            s.settimeout(0.5)
            try:
                if s.recv(1) == b"":
                    dropped += 1
            except OSError:
                dropped += 1
            s.close()
        check(dropped == 300, f"3: all 300 silent peers dropped after the read timeout ({dropped})")

        # 4: no leaked handler threads
        time.sleep(1.0)
        now = threading.active_count()
        check(now <= base_threads + 2, f"4: server threads back to baseline ({base_threads} -> {now})")
        srv.stop()

        # 5: connection cap. 100 silent peers against a cap of 20: at most 20 handler threads, the rest closed at
        # once; when the slots free up, the honest client is answered again.
        CAP = 20
        srv = R.HighWaterServer(os.path.join(d, "srv"), secret, request_timeout=READ_TIMEOUT,
                                request_deadline=DEADLINE, max_connections=CAP).start()
        port = srv.httpd.server_address[1]
        cli = R.RemoteHighWater.create(os.path.join(d, "pin2.json"), srv.url, secret, timeout=2.0)
        def handlers() -> int:                          # each handler also runs one deadline Timer: count handlers only
            return sum(1 for t in threading.enumerate() if not isinstance(t, threading.Timer))
        base_threads = handlers()
        socks = [socket.create_connection((R.LOOPBACK, port)) for _ in range(100)]
        time.sleep(0.3)
        peak = handlers() - base_threads
        check(peak <= CAP, f"5: 100 peers against cap {CAP} made {peak} handler threads")
        try:
            cli.get("ef" * 32)
            full_ok = False
        except R.RemoteHighWaterError:
            full_ok = True
        check(full_ok, "5: honest client at the cap gets 'unavailable' (signer fails closed), not a wrong answer")
        readable, _, _ = select.select(socks, [], [], 0)   # closed sockets are readable (EOF or reset)
        closed = 0
        for s in readable:
            try:
                if s.recv(1) == b"":
                    closed += 1
            except OSError:
                closed += 1
        check(closed == 100 - CAP, f"5: the {100 - CAP} peers over the cap were closed at once ({closed})")
        for s in socks:
            s.close()
        time.sleep(READ_TIMEOUT + 1.0)
        t0 = time.time()
        got = cli.get("ef" * 32)
        check(got is None and time.time() - t0 < 2.0, "5: slots freed, honest client answered again")
        srv.stop()
    finally:
        shutil.rmtree(d, ignore_errors=True)
    print(f"remote high-water flood selftest: {ok} checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
