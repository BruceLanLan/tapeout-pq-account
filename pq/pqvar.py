"""Generalised WOTS+ signer for the gas-variant experiments (src/variants/).

Parameters: Winternitz w = 2^logw, hash output n bytes (32 or 24), optional WOTS+C target digit sum (drops the
checksum chains), Merkle tree of height h (or no tree: the "next-key" account keeps the current leaf key in storage).
With logw=4, n=32, target 560 its leaf keys, salts and signatures equal those of pq/pqsig.py (checked in __main__).
Merkle roots and paths do not: pqsig changed its node format in v3, this file keeps the old one.
TEST keys only (fixed seed, public by construction).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from eth_hash.auto import keccak


def lengths(logw: int, n: int, target: Optional[int]) -> Tuple[int, int]:
    w = 1 << logw
    len1 = 8 * n // logw
    if target is not None:
        return len1, 0
    len2, cap = 1, w
    while len1 * (w - 1) >= cap:
        len2, cap = len2 + 1, cap * w
    return len1, len2


@dataclass
class Params:
    logw: int = 4
    n: int = 32
    target: Optional[int] = None    # WOTS+C fixed digit sum
    h: int = 8

    @property
    def w(self) -> int:
        return 1 << self.logw

    @property
    def len1(self) -> int:
        return lengths(self.logw, self.n, self.target)[0]

    @property
    def len2(self) -> int:
        return lengths(self.logw, self.n, self.target)[1]

    @property
    def len(self) -> int:
        return self.len1 + self.len2


def wotsc_msg(m: bytes, salt: int) -> bytes:
    return keccak(m + salt.to_bytes(32, "big"))


def raw_digits(p: Params, m: bytes) -> List[int]:
    v = int.from_bytes(m[:p.n], "big")
    bits = 8 * p.n
    return [(v >> (bits - p.logw * (i + 1))) & (p.w - 1) for i in range(p.len1)]


def digits(p: Params, m: bytes) -> List[int]:
    d = raw_digits(p, m)
    if p.target is not None:
        assert sum(d) == p.target
        return d
    csum = sum(p.w - 1 - x for x in d)
    return d + [(csum >> (p.logw * (p.len - 1 - i))) & (p.w - 1) for i in range(p.len1, p.len)]


def grind(p: Params, m: bytes, start: int = 0) -> Tuple[int, int]:
    """WOTS+C: first salt >= start whose digits sum to the target. Returns (salt, tries)."""
    s = start
    while sum(raw_digits(p, wotsc_msg(m, s))) != p.target:
        s += 1
    return s, s - start + 1


class Key:
    def __init__(self, p: Params, label: str, tree: bool = True):
        self.p = p
        self.sk_seed = keccak(b"TAPEOUT-PQ test sk " + label.encode())
        self.pub_seed = keccak(b"TAPEOUT-PQ test pub " + label.encode())
        self.levels: List[List[bytes]] = []
        self._pk = {}
        if tree:
            lvl = [self.leaf_pk(i) for i in range(1 << p.h)]
            self.levels = [lvl]
            for l in range(p.h):
                lvl = [self.node(l, lvl[2 * j], lvl[2 * j + 1]) for j in range(len(lvl) // 2)]
                self.levels.append(lvl)

    def H(self, b: bytes) -> bytes:
        return keccak(b)[:self.p.n]

    def f(self, leaf: int, chain: int, step: int, x: bytes) -> bytes:
        return self.H(self.pub_seed + leaf.to_bytes(4, "big") + bytes([chain, step]) + x)

    def chain(self, leaf: int, chain: int, x: bytes, start: int, steps: int) -> bytes:
        for s in range(start, start + steps):
            x = self.f(leaf, chain, s, x)
        return x

    def node(self, level: int, a: bytes, b: bytes) -> bytes:
        return self.H(bytes([level]) + a + b)

    def sk(self, leaf: int, chain: int) -> bytes:
        return keccak(self.sk_seed + leaf.to_bytes(4, "big") + bytes([chain]))[:self.p.n]

    def leaf_pk(self, leaf: int) -> bytes:
        if leaf not in self._pk:
            w = self.p.w
            ends = b"".join(self.chain(leaf, i, self.sk(leaf, i), 0, w - 1) for i in range(self.p.len))
            self._pk[leaf] = self.H(self.pub_seed + leaf.to_bytes(4, "big") + ends)
        return self._pk[leaf]

    @property
    def root(self) -> bytes:
        return self.levels[-1][0]

    def auth(self, leaf: int) -> List[bytes]:
        return [self.levels[l][(leaf >> l) ^ 1] for l in range(self.p.h)] if self.levels else []

    def sign_digits(self, leaf: int, d: List[int]) -> List[bytes]:
        return [self.chain(leaf, i, self.sk(leaf, i), 0, x) for i, x in enumerate(d)]

    def sign(self, leaf: int, m: bytes) -> List[bytes]:
        """m is the (salted, for WOTS+C) message hash."""
        return self.sign_digits(leaf, digits(self.p, m))

    def verify_leaf(self, leaf: int, m: bytes, sig: List[bytes]) -> bytes:
        w = self.p.w
        d = raw_digits(self.p, m)
        if self.p.target is not None and sum(d) != self.p.target:
            return b""
        d = digits(self.p, m)
        ends = b"".join(self.chain(leaf, i, s, x, w - 1 - x) for i, (s, x) in enumerate(zip(sig, d)))
        return self.H(self.pub_seed + leaf.to_bytes(4, "big") + ends)

    def verify(self, leaf: int, m: bytes, sig: List[bytes], auth: List[bytes]) -> bool:
        node = self.verify_leaf(leaf, m, sig)
        for l, sib in enumerate(auth):
            node = self.node(l, node, sib) if (leaf >> l) & 1 == 0 else self.node(l, sib, node)
        return node == self.root


def verify_steps(p: Params, m: bytes) -> int:
    """Hash evaluations the verifier spends on the chains (excluding leaf compression and the Merkle path)."""
    return sum(p.w - 1 - x for x in digits(p, m))


if __name__ == "__main__":
    import os
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from pq import pqsig as PQ
    now = PQ.WotsKey.test("crosscheck", 4)
    var = Key(Params(4, 32, PQ.TARGET, 4), "crosscheck")
    assert all(now.leaf_pk(i) == var.leaf_pk(i) for i in range(16)), "leaf keys"
    m = keccak(b"x")
    salt, sig, _ = now.sign(3, m)
    mc = wotsc_msg(m, salt)
    assert grind(var.p, m)[0] == salt and var.sign(3, mc) == sig, "salt and signature"
    assert var.verify(3, mc, sig, var.auth(3)), "own tree"
    assert not var.verify(2, mc, sig, var.auth(2)) and not var.verify(3, mc, sig[::-1], var.auth(3)), "wrong leaf, wrong signature"
    for lw, n, want in ((2, 32, (128, 5)), (4, 32, (64, 3)), (8, 32, (32, 2)), (4, 24, (48, 3))):
        assert lengths(lw, n, None) == want, (lw, n, lengths(lw, n, None))
    print("pqvar: leaf keys, salt and signature match pqsig; lengths ok")
