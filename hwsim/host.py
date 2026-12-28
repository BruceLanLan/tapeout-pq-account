"""The host side: keeps the tree and the host's book, speaks to the device over a pipe. EXPERIMENT, UNREVIEWED, TEST
KEYS ONLY. The joint-salt half is pq/hostcheck.py unchanged."""
from __future__ import annotations

import os
import subprocess
import sys

from pq import account_v6 as V6, hostcheck as HC, pqsig as PQ

from . import wire as W


class LinkDown(Exception):
    """No answer: the device lost power or the link broke. The same request may be sent again after a restart."""


class Link:
    def __init__(self, args, log=None):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.args = [sys.executable, "-W", "ignore", "-m", "hwsim.device", *args]
        self.env, self.log, self.proc, self.seq = dict(os.environ, PYTHONPATH=root), log, None, 0

    def start(self, *extra) -> None:
        self.stop()
        self.proc = subprocess.Popen(self.args + list(extra), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=self.log or subprocess.DEVNULL, env=self.env)

    def stop(self) -> None:
        """Ends only the process this link started."""
        if self.proc is not None:
            for f in (self.proc.stdin, self.proc.stdout):
                try:
                    f.close()
                except OSError:
                    pass
            self.proc.wait()
            self.proc = None

    def ask(self, typ: int, body: bytes = b"") -> bytes:
        if self.proc is None:
            self.start()
        self.seq += 1
        try:
            self.proc.stdin.write(W.frame(typ, self.seq, body))
            self.proc.stdin.flush()
            got = W.read_frame(self.proc.stdout)
        except (OSError, W.BadFrame) as e:
            raise LinkDown(str(e)) from e
        if got is None:
            raise LinkDown("no answer")
        t, seq, b = got
        if seq != self.seq or t not in (typ | W.REPLY, W.ERROR):
            raise LinkDown("answer to something else")
        if t == W.ERROR:
            raise W.Refused(b[0] if b else 0, b[1:].decode(errors="replace"))
        return b


class Tree:
    """Public: leaves and nodes. The device keeps only the root."""
    def __init__(self, pub_seed: bytes, leaves):
        self.levels = [list(leaves)]
        while len(self.levels[-1]) > 1:
            p, l = self.levels[-1], len(self.levels)
            self.levels.append([PQ.node(pub_seed, l, j, p[2 * j], p[2 * j + 1]) for j in range(len(p) // 2)])
        self.root, self.h = self.levels[-1][0], len(self.levels) - 1

    def path(self, leaf: int) -> list:
        return [self.levels[l][(leaf >> l) ^ 1] for l in range(self.h)]


class Host:
    TRIES = 6

    def __init__(self, link: Link, book: str):
        self.link, self.book, self.tree, self.hc, self.pub_seed = link, book, None, None, None

    def again(self, typ: int, body: bytes) -> bytes:
        """The same bytes until there is an answer. Only a lost link and E_AGAIN are retried."""
        for i in range(self.TRIES):
            try:
                return self.link.ask(typ, body)
            except LinkDown:
                self.link.start()                          # the board comes up again
            except W.Refused as e:
                if e.code != W.E_AGAIN or i == self.TRIES - 1:
                    raise
        raise LinkDown("no answer after retries")

    def setup(self, h: int, chunk: int = 256) -> None:
        """A cut before the device's first record starts over with new seeds. A cut after it (only the last answer is
        lost) must not: the chip serves one key, so the leaves of that key are fetched again."""
        pub, out = None, b""
        for _ in range(self.TRIES):
            try:
                i = self.link.ask(W.INFO)
                pub = i[35:67] if i[0] else self.link.ask(W.SETUP, bytes([h]))
                out = b""
                for at in range(0, 1 << h, chunk):
                    n = min(chunk, (1 << h) - at)
                    out += self.link.ask(W.LEAVES, at.to_bytes(4, "big") + n.to_bytes(2, "big"))
                break
            except LinkDown:
                self.link.start()
            except W.Refused as e:
                if e.code != W.E_AGAIN:
                    raise
        else:
            raise LinkDown("setup did not finish")
        self.pub_seed, self.tree = pub, Tree(pub, [out[i:i + 32] for i in range(0, len(out), 32)])
        i = self.info()
        if not i["key"] or i["root"] != self.tree.root or i["pub_seed"] != pub or i["h"] != h or i["next"]:
            raise ValueError("the device's root is not the root of its leaves, or the key was used before")
        self.hc = HC.Host.create(pub, self.tree.root, h, self.book)

    def info(self) -> dict:
        b = self.again(W.INFO, b"")
        if b == b"\0":
            return {"key": False}
        return {"key": True, "h": b[1], "locked": bool(b[2]), "root": b[3:35], "pub_seed": b[35:67],
                "next": int.from_bytes(b[67:71], "big"), "left": int.from_bytes(b[71:75], "big"), "chip": b[75:91]}

    def sign(self, leaf: int, op, skip: bool = False):
        """op: an ExecOp, or ("pop", chain, account, kind, epoch). Returns (salt, sig, path), checked."""
        if isinstance(op, tuple):
            packed = W.pack_pop(*op[1:])
            m = V6.pop_digest(*op[1:], V6.Key(V6.ZERO, self.tree.root, self.pub_seed))
        else:
            packed, m = W.pack_op(op), op
        m, path, at = self.hc.ask(leaf, m, skip=skip), self.tree.path(leaf), leaf.to_bytes(4, "big")
        c = self.again(W.COMMIT, at + packed + W.pack_path(path))
        hs = self.hc.share(leaf, m, c)
        r = self.again(W.SIGN, at + hs + packed + W.pack_path(path))
        share, salt, sig = r[:32], int.from_bytes(r[32:64], "big"), [r[i:i + 32] for i in range(64, len(r), 32)]
        if not self.hc.accept(leaf, m, share, salt, sig, path):
            raise PQ.SignatureFault("the device's answer does not check: publish nothing")
        return salt, sig, path
