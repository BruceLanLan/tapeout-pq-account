"""The simulated signing device. EXPERIMENT, UNREVIEWED, TEST KEYS ONLY.

Holds the seed; keeps no tree: the host sends the path of a leaf with each request and the device checks it against
the root in its own record before it writes anything. Every request carries everything (operation, path, host share),
so a power cut loses nothing in RAM: the host sends the same request again and gets the same answer.
Run: python3 -m hwsim.device --dir D [--store chip] [--button yes|no] [--allow-unlocked] [--fault STEP:OUTCOME ...]"""
from __future__ import annotations

import argparse
import os
import sys
import time
from dataclasses import replace

from eth_hash.auto import keccak

from pq import account_v6 as V6, pqsig as PQ

from . import LABEL, chip as C, store as S, wire as W
from .wire import Refused

DEAD_EXIT = 75                                              # exit status of a simulated power cut


class Key(PQ.WotsKey):
    """The library's joint-salt key without its tree."""
    def __init__(self, sk_seed: bytes, pub_seed: bytes, h: int):
        super().__init__(sk_seed, pub_seed, h, salt_prf=True, joint=True)

    def auth(self, leaf: int) -> list:
        return []

    def salt(self, leaf: int, m: bytes, host: bytes) -> int:
        return PQ.grind(m, PQ.flip_start(self.flip_share(leaf, m), host, self.pub_seed, leaf, m), self.target)[0]

    def climb(self, leaf: int, nd: bytes, path) -> bytes:
        for l, sib in enumerate(path):
            a, b = (nd, sib) if not (leaf >> l) & 1 else (sib, nd)
            nd = PQ.node(self.pub_seed, l + 1, leaf >> (l + 1), a, b)
        return nd


class Device:
    COUNTER = (1 << 21) - 1                                 # updates asked for; far more than 2^h + 2 for h <= 20
    MAX_H = 20

    def __init__(self, chip, flash, store="chip", show=lambda s: None, button=lambda: True, allow_unlocked=False):
        self.chip, self.flash, self.show, self.button = chip, flash, show, button
        self.store_cls, self.allow_unlocked, self.build = S.STORES[store], allow_unlocked, None

    # ---- seed: one flash area, tag | h | sk_seed | pub_seed | keccak of these. Written once per setup.
    def _key(self):
        b = self.flash.read("seed")
        if len(b) != 101 or keccak(b[:69]) != b[69:]:
            return None
        return Key(b[5:37], b[37:69], b[4])

    def _store(self, key):
        st = self.store_cls(self.chip, self.flash, key.sk_seed)
        st.base = self.COUNTER
        return st

    def _open(self):
        """(key, store, state), or refuse. The lock is checked at EVERY start: an unlocked counter can be set back."""
        key = self._key()
        if key is None:
            raise Refused(W.E_STATE, "no key: run setup")
        if not self.chip.locked:
            if not self.allow_unlocked:
                raise Refused(W.E_UNLOCKED, "the counter can still be reset: refused")
            self.show("WARNING: counter not locked, NO protection against rollback")
        store = self._store(key)
        st = store.load()
        if st.h != key.h:
            raise S.Stale("record is for another tree")
        return key, store, st

    # ---- setup: seeds, leaves streamed to the host, root kept
    def setup(self, h: int) -> bytes:
        if not 1 <= h <= self.MAX_H:
            raise Refused(W.E_REQUEST, "height")
        # A setup cut short before its first record is complete starts over with NEW seeds. A complete first record is
        # finished, never replaced, also when the counter reads gen 0: a half-written bit may have read gen 1 before,
        # and the key may be in use. From gen 1 on a locked chip never serves another key.
        used = self.chip.value is not None and self._key() is not None and self._in_force()
        if self.chip.locked:
            used = used or self._gen() != 0
        if used:
            raise Refused(W.E_STATE, "this chip already served a key")
        self.show(f"NEW KEY, height {h} ({LABEL})")
        if not self.button():
            raise Refused(W.E_USER, "not confirmed")
        if not self.chip.locked:
            self.chip.init(self.COUNTER)
            if self._gen() != 0:                            # never lock a half-written start value
                raise S.Again("counter start value does not read back")
            if not self.allow_unlocked:
                self.chip.lock()
        b = b"HWS0" + bytes([h]) + os.urandom(32) + os.urandom(32)
        self.flash.write("seed", b + keccak(b))
        key = self._key()
        self.build = (key, 0, [])
        return key.pub_seed

    def _gen(self) -> int:
        return S.Store(self.chip, self.flash, b"").count(self.COUNTER)

    def _in_force(self) -> bool:
        try:
            self._store(self._key()).load()
            return True
        except S.Stale:
            return False

    def leaves(self, start: int, count: int) -> bytes:
        if self.build is None:                              # leaves are public; a host whose last answer was lost in a
            key, _, _ = self._open()                        # power cut must be able to fetch them again
            if not 1 <= count <= 1024 or start + count > 1 << key.h:
                raise Refused(W.E_REQUEST, "count")
            return b"".join(key.leaf_pk(i) for i in range(start, start + count))
        if start != self.build[1]:
            raise Refused(W.E_STATE, "leaves come in order, after setup")
        key, at, stack = self.build
        if not 1 <= count <= 1024 or at + count > 1 << key.h:
            raise Refused(W.E_REQUEST, "count")
        out = []
        for i in range(at, at + count):
            nd, l = key.leaf_pk(i), 0
            out.append(nd)
            while (i >> l) & 1:                             # one waiting node per level: h * 32 bytes of RAM
                nd = PQ.node(key.pub_seed, l + 1, i >> (l + 1), stack.pop(), nd)
                l += 1
            stack.append(nd)
        self.build = (key, at + count, stack)
        if at + count == 1 << key.h:
            store, self.build = self._store(key), None
            store.commit(None, S.State(1, 0, stack[0], key.h, self.COUNTER))
        return b"".join(out)

    # ---- signing
    def _request(self, leaf: int, opb, path):
        """All checks that need no writing. Returns (key, store, state, digest, text for the screen)."""
        key, store, st = self._open()
        if leaf >> key.h:
            raise Refused(W.E_LEAF, "no such leaf")
        if len(path) != key.h or key.climb(leaf, key.leaf_pk(leaf), path) != st.root:
            raise Refused(W.E_PATH, "the path does not lead to this key's root")
        if isinstance(opb, tuple):
            _, chain, account, kind, epoch = opb
            m = V6.pop_digest(chain, account, kind, epoch, V6.Key(V6.ZERO, st.root, key.pub_seed))
            if leaf != 0:
                raise Refused(W.E_LEAF, "a proof of possession uses leaf 0")
            text = [f"PROVE THIS KEY (kind {kind})", f"account {account} chain {chain} epoch {epoch}"]
        else:
            m = opb.digest()
            if leaf == 0:
                raise Refused(W.E_LEAF, "leaf 0 is for the proof of possession")
            if opb.max_nonce > leaf:
                raise Refused(W.E_REQUEST, "maxNonce above the leaf")
            self_call = opb.target == opb.account
            if leaf >= (1 << key.h) - PQ.RESERVE and st.leaf != leaf:
                sels = {v: k for k, v in PQ.RESTRICTED_BY_ABI["v6"].items()}
                what, no = sels.get(opb.data[:4]), PQ.ReserveOnly("reserved leaf: rotate or multicall on itself only")
                if not self_call or opb.value or what is None:
                    raise Refused(W.E_LEAF, str(no))
                try:
                    PQ._restricted_live(opb, what, "v6", no)
                except PQ.ReserveOnly as e:
                    raise Refused(W.E_LEAF, str(e)) from e
            u = opb.valid_until                             # never show another number than the one signed
            until = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(u)) if u < 253402300800 else f"AFTER YEAR 9999 ({u})"
            text = ["SIGN", f"to {opb.target}" + (" (THIS ACCOUNT ITSELF)" if self_call else ""),
                    f"amount {opb.value} wei", f"valid until {until}", f"call {opb.data[:4].hex() or 'none'}, "
                    f"{len(opb.data)} bytes, gas {opb.call_gas}, data hash {keccak(opb.data).hex()}",
                    f"account {opb.account} chain {opb.chain_id} epoch {opb.epoch}", f"maxNonce {opb.max_nonce}"]
        text.append(f"leaf {leaf}" + (f", SKIPS {leaf - st.next} leaves" if leaf > st.next else ""))
        return key, store, st, m, text

    @staticmethod
    def _bound(st, leaf: int, m: bytes, host=None) -> bool:
        """True: this leaf already has exactly this flip. False: the leaf is free. Else refuse."""
        if leaf == st.leaf:
            if st.burned:
                raise Refused(W.E_BURNED, "leaf burned: its signature failed the self-check")
            if m != st.digest:
                raise Refused(W.E_SPENT, "leaf already bound to another message")
            if host is not None and host != st.host:
                raise Refused(W.E_FLIP, "leaf already has its flip with another host share")
            return True
        if leaf < st.next:
            raise Refused(W.E_SPENT, f"leaf spent; the next one is {st.next}")
        return False

    def commit(self, leaf: int, opb, path) -> bytes:
        key, _, st, m, _ = self._request(leaf, opb, path)
        self._bound(st, leaf, m)
        return PQ.flip_commit(key.flip_share(leaf, m))

    def sign(self, leaf: int, host: bytes, opb, path) -> bytes:
        key, store, st, m, text = self._request(leaf, opb, path)
        return self.flip(key, store, st, leaf, m, host, text, path)

    def flip(self, key, store, st, leaf: int, m: bytes, host: bytes, text=(), path=()) -> bytes:
        if not self._bound(st, leaf, m, host):
            if st.gen >= st.base:
                raise Refused(W.E_USED_UP, "the counter is used up")
            self.show("\n  ".join(text))
            if not self.button():
                raise Refused(W.E_USER, "not confirmed")
            new = replace(st, gen=st.gen + 1, next=leaf + 1, leaf=leaf, burned=False, digest=m, host=host,
                          salt=key.salt(leaf, m, host))
            store.commit(st, new)                           # returns only when `new` is in force
            st = new
        else:
            self.show("\n  ".join(["RELEASED AGAIN, already confirmed and recorded:", *text]))
        share, sig = key.flip_share(leaf, m), key.sign_salted(leaf, m, st.salt)[1]
        # SIGNER-SPEC 3.6 and the host's own test, before anything leaves
        if key.salt(leaf, m, host) != st.salt or not self.verify(key, st, leaf, m, sig, path):
            store.commit(st, replace(st, gen=st.gen + 1, burned=True))
            raise Refused(W.E_BURNED, "self-check failed: nothing released, leaf burned")
        return share + st.salt.to_bytes(32, "big") + b"".join(sig)

    @staticmethod
    def verify(key, st, leaf, m, sig, path) -> bool:
        return PQ.verify(key.pub_seed, st.root, leaf, m, st.salt, sig, path, key.target)

    def info(self) -> bytes:
        key = self._key()
        if key is None or self._gen() == 0 and not self._in_force():    # a setup that never finished
            return bytes([0])
        _, _, st = self._open()
        left = st.base - st.gen
        return (bytes([1, st.h, self.chip.locked]) + st.root + key.pub_seed + st.next.to_bytes(4, "big")
                + left.to_bytes(4, "big") + self.chip.chip_id)

    # ---- one request
    def answer(self, typ: int, body: bytes) -> bytes:
        r = W.Reader(body)
        if typ == W.INFO:
            f = self.info
        elif typ == W.SETUP:
            h = r.num(1); f = lambda: self.setup(h)
        elif typ == W.LEAVES:
            a, n = r.num(4), r.num(2); f = lambda: self.leaves(a, n)
        elif typ == W.COMMIT:
            leaf = r.num(4); op = W.read_op(r, leaf); p = W.read_path(r); f = lambda: self.commit(leaf, op, p)
        elif typ == W.SIGN:
            leaf, hs = r.num(4), r.take(32); op = W.read_op(r, leaf); p = W.read_path(r)
            f = lambda: self.sign(leaf, hs, op, p)
        else:
            raise Refused(W.E_REQUEST, "unknown request")
        r.end()
        return f()

    def handle(self, typ: int, seq: int, body: bytes) -> bytes:
        try:
            return W.frame(typ | W.REPLY, seq, self.answer(typ, body))
        except Refused as e:
            code, text = e.code, e.text
        except S.Stale as e:
            code, text = W.E_STALE, f"records and counter do not fit: this key must not sign ({e})"
        except (S.Again, C.ChipError) as e:
            code, text = W.E_AGAIN, f"chip error, send the same request again ({e})"
        return W.frame(W.ERROR, seq, bytes([code]) + text.encode())


def main() -> None:
    ap = argparse.ArgumentParser(description=LABEL)
    ap.add_argument("--dir", required=True)
    ap.add_argument("--store", default="chip", choices=sorted(S.STORES))
    ap.add_argument("--button", default="yes", choices=("yes", "no"))
    ap.add_argument("--allow-unlocked", action="store_true")
    ap.add_argument("--fault", action="append", default=[], help="STEP:OUTCOME, see hwsim/chip.py")
    a = ap.parse_args()
    show = lambda s: print("[screen] " + s, file=sys.stderr, flush=True)
    show(LABEL)
    faults = C.Faults((int(s.split(":")[0]), s.split(":")[1]) for s in a.fault)
    chip = C.CounterChip(os.path.join(a.dir, "chip.json"), faults, os.urandom(16))
    dev = Device(chip, C.Flash(os.path.join(a.dir, "flash.json"), faults), a.store, show, lambda: a.button == "yes",
                 a.allow_unlocked)
    out = sys.stdout.buffer
    try:
        while True:
            try:
                got = W.read_frame(sys.stdin.buffer)
            except W.BadFrame as e:
                show(f"bad frame ({e}): link closed")
                return
            if got is None:
                return
            rep = dev.handle(*got)
            if faults.hit("reply") == "cut_after":
                out.write(rep); out.flush()
                raise C.PowerCut("after the reply")
            out.write(rep); out.flush()
    except C.PowerCut as e:
        print(f"[power cut at step {len(faults.trace) - 1}: {e}]", file=sys.stderr, flush=True)
        os._exit(DEAD_EXIT)


if __name__ == "__main__":
    main()
