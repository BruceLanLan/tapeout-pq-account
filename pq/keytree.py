"""Tall key trees: build one on several processor cores, and keep its public leaves in a file so that opening the key
again takes seconds instead of minutes or an hour.

The file holds the leaf public keys only, never a secret: whoever reads it learns which signatures belong to one key, and
nothing that helps to forge. Whoever could WRITE it unnoticed could make the owner install a root of theirs, so it
carries a MAC keyed by the secret seed (as the signer's state does), every inner node is computed again on opening, and
some leaves are derived again. It is a cache: delete it at any time, attach() then says so and build() makes it again.
It holds NO signing state. Opening a key this way says nothing about which leaves were used: that is Signer's file.
"""
from __future__ import annotations

import os
import secrets
import tempfile
from concurrent.futures import ProcessPoolExecutor
from hmac import compare_digest

from .pqsig import FMT, WotsKey, keccak, node

MAGIC = b"TAPEOUT-PQ-TREE1"
SAMPLE = 4                                                # leaves derived again on opening


class BadTree(ValueError):
    """The file is missing, damaged, or of another key. Nothing was opened; build() makes a new one."""


def _part(a: tuple) -> bytes:
    sk, pub, h, joint, fmt, lo, hi = a
    k = WotsKey(sk, pub, h, joint=joint, fmt=fmt)
    return b"".join(k.leaf_pk(i) for i in range(lo, hi))


def _raise(key: WotsKey, leaves: bytes) -> WotsKey:
    lvl = [leaves[i:i + 32] for i in range(0, len(leaves), 32)]
    levels = [lvl]
    for x in range(1, key.h + 1):
        lvl = [node(key.pub_seed, x, j, lvl[2 * j], lvl[2 * j + 1]) for j in range(len(lvl) // 2)]
        levels.append(lvl)
    key.levels = levels
    return key


def _body(key: WotsKey, leaves: bytes) -> bytes:
    return MAGIC + bytes([key.h, key.joint if key.fmt == FMT else key.fmt]) + key.pub_seed + leaves    # 0, 1, or 7


def _mac(key: WotsKey, body: bytes) -> bytes:
    return keccak(keccak(b"TAPEOUT-PQ-TREE-MAC-v1" + key.sk_seed) + body)


def new_key(h: int, joint: bool = False, fmt: int = FMT) -> WotsKey:
    """As WotsKey.generate(), without the tree: call build() on it."""
    return WotsKey(secrets.token_bytes(32), secrets.token_bytes(32), h, salt_prf=True, joint=joint, fmt=fmt)


def build(key: WotsKey, path: str = None, workers: int = None) -> WotsKey:
    """Computes the whole tree of `key`, on `workers` processes (default: all cores but one), and writes the leaves to
    `path` if given. The secret seed goes to child processes of this one and nowhere else."""
    workers = workers or max(1, (os.cpu_count() or 2) - 1)
    n = 1 << key.h
    step = max(16, n // (workers * 8))
    parts = [(key.sk_seed, key.pub_seed, key.h, key.joint, key.fmt, a, min(n, a + step)) for a in range(0, n, step)]
    if workers == 1 or len(parts) == 1:
        leaves = b"".join(map(_part, parts))
    else:
        with ProcessPoolExecutor(workers) as ex:
            leaves = b"".join(ex.map(_part, parts))
    _raise(key, leaves)
    if path:
        body = _body(key, leaves)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)))   # mode 600
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(body + _mac(key, body))
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except BaseException:
            os.unlink(tmp)
            raise
    return key


def attach(key: WotsKey, path: str) -> WotsKey:
    """Gives `key` (made from its seeds, without a tree) the tree in `path`, or raises BadTree and leaves it as it was."""
    n = 32 << key.h
    try:
        with open(path, "rb") as f:
            raw = f.read(len(MAGIC) + 34 + n + 33)        # one byte more than allowed: a longer file is refused
    except OSError as e:
        raise BadTree(f"{path}: {e.strerror}") from e
    body, mac = raw[:-32], raw[-32:]
    leaves = body[len(MAGIC) + 34:]
    if len(leaves) != n or body != _body(key, leaves) or not compare_digest(mac, _mac(key, body)):
        raise BadTree(f"{path} is damaged, or it is not the tree of this key")
    for i in {0, *(secrets.randbelow(1 << key.h) for _ in range(SAMPLE - 1))}:
        if key.leaf_pk(i) != leaves[32 * i:32 * i + 32]:
            raise BadTree(f"{path}: leaf {i} does not belong to this key")
    return _raise(key, leaves)
