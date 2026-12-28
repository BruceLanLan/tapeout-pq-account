"""The HOST's half of the joint salt: how a host stops a WOTS+C signing DEVICE from leaking its seed in a signature.
2026-12-23, after anthropics/crypto-notes 000011 chapter 13 (the coin flip is Connoravila1's, for SHRINCS).

The gap: the contract takes ANY salt whose digits sum to the target (1 in ~970), so a backdoored device can put 30
bytes of (encrypted) seed in one valid signature; the last two are found by trying. salt_prf does not help: only the
device can check that PRF. The rest of our signature is fixed by the root: leaf, chain values and path leave no choice.

The fix needs no contract change. Both sides choose the start of the salt search. The device's half is in the Signer,
for keys made with WotsKey.generate(h, joint=True):
  1. host: m = Host.ask(leaf, op)                       -> leaf and message, recorded
  2. device: c = Signer.joint_commit(leaf, m, op)       -> commitment to its share; writes nothing
  3. host: hs = Host.share(leaf, m, c)                  -> its share, recorded with c first
  4. device: Signer.joint_sign(leaf, m, hs, op)         -> its share, the ONE salt this leaf will ever have, sig, auth;
                                                           digest, hs and salt recorded first
  5. host: Host.accept(...)                             -> else publish nothing; a refusal is counted
ONE FLIP PER LEAF. Two flips on one leaf are two signatures of one leaf (about 2^79 to forge, 2^50 after three, 2^37
after four), so the Signer keeps it in its state, under its lock, MAC and high-water mark. (The first version of this
file had a Device class with a book of its own, beside the Signer: one leaf could be signed twice. It is gone.)
Still open to the device: refusing (a few bits each: retire it after MAX_REFUSALS), timing, which reserved leaf a
recovery uses (about 2 bits), and the public key itself. Host and device on ONE machine protect nothing: this is a
tested reference for a hardware signer.
"""
from __future__ import annotations

import contextlib
import fcntl
import os

from . import pqsig as PQ

MAX_REFUSALS = 3
commit, start, FlipReuse = PQ.flip_commit, PQ.flip_start, PQ.FlipReuse


def check(commitment: bytes, device_share: bytes, host_share: bytes, pub_seed: bytes, root: bytes, h: int,
          expect_leaf: int, leaf: int, m: bytes, salt: int, sig, auth, target: int = PQ.TARGET) -> bool:
    """The host's test before it publishes. expect_leaf: the leaf the host asked for (a device could also leak by
    choosing leaves)."""
    try:
        return (leaf == expect_leaf and 0 <= leaf < 1 << h and len(sig) == PQ.LEN and len(auth) == h
                and commit(device_share) == commitment
                and salt == PQ.grind(m, start(device_share, host_share, pub_seed, leaf, m), target)[0]
                and bool(PQ.verify(pub_seed, root, leaf, m, salt, sig, auth, target)))
    except (ValueError, TypeError):
        return False


class _Book:
    """Append-only file of one key: the first record of (kind, leaf) counts, and is on disk before it is used. A lock
    covers looking and adding, so two processes on one file agree, also through a symlink. Made once, by create():
    a book that is missing later has forgotten its flips and refusals, so it is an error and never made again."""
    def __init__(self, path: str, key_id: str, create: bool = False):
        self.path = path
        with self._locked():
            if create:
                if not os.path.exists(path) or PQ._read_jsonl(path):
                    PQ._create_empty(path)               # refuses to replace a book; finishes one cut off while empty
                PQ._append_jsonl(path, {"k": "key", "leaf": -1, "id": key_id})
            if not os.path.exists(path):
                raise PQ.StateLost(f"{path}: this host's book is missing. Restore it; if it is gone, retire the key")
            e = self.get("key", -1)
            if e is None:
                raise PQ.StateLost(f"{path}: no key in this book. If create() was cut off, run it again; if the book "
                                   f"was ever used, its records are gone: retire the key")
            if e["id"] != key_id:
                raise FlipReuse("this file belongs to another key")

    @contextlib.contextmanager
    def _locked(self):
        with open(PQ._lock_path(self.path), "a") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            yield

    def entries(self) -> list:
        return PQ._read_jsonl(self.path)

    def get(self, kind: str, leaf: int):
        return next((e for e in self.entries() if e["k"] == kind and e["leaf"] == leaf), None)

    def add(self, kind: str, leaf: int) -> None:
        with self._locked():
            PQ._append_jsonl(self.path, {"k": kind, "leaf": leaf})

    def once(self, kind: str, leaf: int, fresh, guard=None, **must) -> dict:
        """The record of this leaf: made now with `fresh` (a dict or a function), or the old one if `must` agrees.
        guard(entries) runs under the same lock and may refuse."""
        with self._locked():
            if guard is not None:
                guard(self.entries())
            e = self.get(kind, leaf)
            if e is None:
                e = {"k": kind, "leaf": leaf, **must, **(fresh() if callable(fresh) else fresh)}
                PQ._append_jsonl(self.path, e)
        if any(e.get(k) != v for k, v in must.items()):
            raise FlipReuse(f"leaf {leaf} already has a flip for something else")
        return e


class Host:
    """The host's half, one book per key. Give the books of the device's other keys to ask(): refusals are counted
    per DEVICE, or a bad one starts afresh with every key."""
    def __init__(self, pub_seed: bytes, root: bytes, h: int, path: str, target: int = PQ.TARGET, _create: bool = False):
        self.pub_seed, self.root, self.h, self.target = pub_seed, root, h, target
        self.book = _Book(path, (pub_seed + root).hex(), _create)

    @classmethod
    def create(cls, pub_seed: bytes, root: bytes, h: int, path: str, target: int = PQ.TARGET) -> "Host":
        """Once, when the key is made."""
        return cls(pub_seed, root, h, path, target, _create=True)

    def ask(self, leaf: int, op, other_books: tuple = (), skip: bool = False) -> bytes:
        """op: the operation, built by this host (its digest is computed here), or 32 bytes for a proof of possession.
        `leaf` is the host's own prediction, never the device's wish: a device can also leak by choosing leaves.
        So leaves are asked for in order, from 0. skip=True: this host itself knows why leaves are left out (a
        reserved leaf, or one the device handed out before a crash). Never set it because the device says so."""
        m = bytes(op) if isinstance(op, (bytes, bytearray)) else op.digest()
        if len(m) != 32 or getattr(op, "leaf", leaf) != leaf or not 0 <= leaf < 1 << self.h:
            raise ValueError("the operation must have a 32-byte digest and use this leaf")

        def guard(es):
            if self.refusals(*other_books) >= MAX_REFUSALS:
                raise PQ.SignatureFault("this device failed too often: retire it")
            closed = {e["leaf"] for e in es if e["k"] in ("done", "bad")}
            left = {e["leaf"] for e in es if e["k"] == "ask"} - closed - {leaf}
            if left:
                raise FlipReuse(f"leaf {min(left)} is still open: finish it, or give_up() if the device will not answer")
            asked = {e["leaf"] for e in es if e["k"] == "ask"}
            nxt = max(asked, default=-1) + 1
            if leaf not in asked and (leaf < nxt or (leaf > nxt and not skip)):
                raise FlipReuse(f"leaf {leaf} is out of order: the next one is {nxt} (see skip)")
        self.book.once("ask", leaf, {}, guard, m=m.hex())
        return m

    def share(self, leaf: int, m: bytes, commitment: bytes) -> bytes:
        e = self.book.get("ask", leaf)
        if e is None or e["m"] != m.hex():
            raise FlipReuse(f"leaf {leaf} was not asked for with this message")
        if len(commitment) != 32:
            raise ValueError("commitment is 32 bytes")
        e = self.book.once("share", leaf, lambda: {"share": os.urandom(32).hex()}, m=m.hex(), c=commitment.hex())
        return bytes.fromhex(e["share"])

    def give_up(self, leaf: int) -> None:
        """The device did not answer, or burned the leaf: counts as a refusal."""
        if self.book.get("ask", leaf) is None:
            raise ValueError(f"leaf {leaf} was never asked for")
        self.book.add("bad", leaf)

    def refusals(self, *other_books: str) -> int:
        """Leaves with a bad answer or none, in this book and the given ones. Never forgotten. Per leaf, not per try:
        one garbled answer that is fetched again is one refusal, and the retries can only ever give the same salt."""
        for p in other_books:
            if not os.path.exists(p):
                raise PQ.StateLost(f"{p}: book missing, refusals cannot be counted")
        paths = {os.path.realpath(p) for p in (self.book.path, *other_books)}
        return len({(p, e["leaf"]) for p in paths for e in PQ._read_jsonl(p) if e["k"] == "bad"})

    def accept(self, leaf: int, m: bytes, device_share: bytes, salt: int, sig, auth) -> bool:
        """True: publish the operation with (salt, sig, auth). Never publish or log the device's share: a bad device
        can put 32 bytes of anything there."""
        e = self.book.get("share", leaf)
        if e is None or e["m"] != m.hex():
            return False                                 # the caller's mistake, not the device's
        ok = check(bytes.fromhex(e["c"]), device_share, bytes.fromhex(e["share"]), self.pub_seed, self.root, self.h,
                   leaf, leaf, m, salt, sig, auth, self.target)
        if ok:
            self.book.once("done", leaf, {})
        else:
            self.book.add("bad", leaf)
        return ok
