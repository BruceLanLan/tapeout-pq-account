"""SLH-DSA-SHA2-128s (FIPS 205), pure Python: key generation, signing, verification.

Reference / test implementation for the EVM verifier (src/SlhDsaVerifier.sol) and for the stateless backup key
(P2-1). Checked byte-for-byte against OpenSSL's implementation (scripts/slhdsa_crosscheck.py). NOT constant-time
and NOT hardened: use it to generate test vectors, not to hold real keys.

Parameter set SLH-DSA-SHA2-128s: n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14, lg_w = 4, m = 30 (category 1).
Public key 32 bytes (PK.seed ‖ PK.root), signature 7,856 bytes.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from typing import List, Tuple

N, H, D, HP, A, K, LGW, M = 16, 63, 7, 9, 12, 14, 4, 30
W = 1 << LGW
LEN1 = 8 * N // LGW            # 32
LEN2 = 3                       # floor(log2(LEN1 * (W - 1)) / LGW) + 1
LEN = LEN1 + LEN2              # 35
SIG_BYTES = N + K * (1 + A) * N + (H + D * LEN) * N
assert SIG_BYTES == 7856

WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)


class Adrs:
    """32-byte address: layer (4) ‖ tree (12) ‖ type (4) ‖ word1 (4) ‖ word2 (4) ‖ word3 (4)."""

    def __init__(self, b: bytes = b"\0" * 32):
        self.b = bytearray(b)

    def copy(self) -> "Adrs":
        return Adrs(bytes(self.b))

    def _w(self, off: int, n: int, v: int):
        self.b[off:off + n] = v.to_bytes(n, "big")

    def layer(self, v):
        self._w(0, 4, v)

    def tree(self, v):
        self._w(4, 12, v)

    def type_clear(self, t):
        self._w(16, 4, t)
        self.b[20:32] = b"\0" * 12

    def keypair(self, v):
        self._w(20, 4, v)

    def get_keypair(self) -> int:
        return int.from_bytes(self.b[20:24], "big")

    def chain(self, v):
        self._w(24, 4, v)

    def tree_height(self, v):
        self._w(24, 4, v)

    def hash_addr(self, v):
        self._w(28, 4, v)

    def tree_index(self, v):
        self._w(28, 4, v)

    def get_tree_index(self) -> int:
        return int.from_bytes(self.b[28:32], "big")

    def compressed(self) -> bytes:
        """ADRSc (22 bytes): layer byte ‖ low 8 bytes of tree ‖ type byte ‖ last 12 bytes."""
        b = self.b
        return bytes(b[3:4] + b[8:16] + b[19:20] + b[20:32])


def sha256(x: bytes) -> bytes:
    return hashlib.sha256(x).digest()


def _th(pk_seed: bytes, adrs: Adrs, msg: bytes) -> bytes:
    """F / H / T_l for category 1: Trunc_n(SHA-256(PK.seed ‖ toByte(0, 64 - n) ‖ ADRSc ‖ msg))."""
    return sha256(pk_seed + b"\0" * (64 - N) + adrs.compressed() + msg)[:N]


def prf(pk_seed: bytes, sk_seed: bytes, adrs: Adrs) -> bytes:
    return _th(pk_seed, adrs, sk_seed)


def prf_msg(sk_prf: bytes, opt_rand: bytes, msg: bytes) -> bytes:
    return hmac.new(sk_prf, opt_rand + msg, hashlib.sha256).digest()[:N]


def mgf1(seed: bytes, length: int) -> bytes:
    out, c = b"", 0
    while len(out) < length:
        out += sha256(seed + c.to_bytes(4, "big"))
        c += 1
    return out[:length]


def h_msg(r: bytes, pk_seed: bytes, pk_root: bytes, msg: bytes) -> bytes:
    return mgf1(r + pk_seed + sha256(r + pk_seed + pk_root + msg), M)


def base_2b(x: bytes, b: int, out_len: int) -> List[int]:
    i, bits, total, out = 0, 0, 0, []
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) + x[i]
            i += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & ((1 << b) - 1))
    return out


# ---------------------------------------------------------------- WOTS+

def chain(x: bytes, i: int, s: int, pk_seed: bytes, adrs: Adrs) -> bytes:
    for j in range(i, i + s):
        adrs.hash_addr(j)
        x = _th(pk_seed, adrs, x)
    return x


def _wots_digits(msg: bytes) -> List[int]:
    d = base_2b(msg, LGW, LEN1)
    csum = sum(W - 1 - x for x in d)
    csum <<= (8 - ((LEN2 * LGW) % 8)) % 8
    return d + base_2b(csum.to_bytes((LEN2 * LGW + 7) // 8, "big"), LGW, LEN2)


def _wots_sk(sk_seed, pk_seed, adrs, i) -> bytes:
    sk_adrs = adrs.copy()
    sk_adrs.type_clear(WOTS_PRF)
    sk_adrs.keypair(adrs.get_keypair())
    sk_adrs.chain(i)
    return prf(pk_seed, sk_seed, sk_adrs)


def _wots_pk_compress(tmp: List[bytes], pk_seed: bytes, adrs: Adrs) -> bytes:
    pk_adrs = adrs.copy()
    pk_adrs.type_clear(WOTS_PK)
    pk_adrs.keypair(adrs.get_keypair())
    return _th(pk_seed, pk_adrs, b"".join(tmp))


def wots_pkgen(sk_seed, pk_seed, adrs) -> bytes:
    tmp = []
    for i in range(LEN):
        sk = _wots_sk(sk_seed, pk_seed, adrs, i)
        adrs.chain(i)
        tmp.append(chain(sk, 0, W - 1, pk_seed, adrs))
    return _wots_pk_compress(tmp, pk_seed, adrs)


def wots_sign(msg, sk_seed, pk_seed, adrs) -> List[bytes]:
    sig = []
    for i, d in enumerate(_wots_digits(msg)):
        sk = _wots_sk(sk_seed, pk_seed, adrs, i)
        adrs.chain(i)
        sig.append(chain(sk, 0, d, pk_seed, adrs))
    return sig


def wots_pk_from_sig(sig: List[bytes], msg: bytes, pk_seed: bytes, adrs: Adrs) -> bytes:
    tmp = []
    for i, d in enumerate(_wots_digits(msg)):
        adrs.chain(i)
        tmp.append(chain(sig[i], d, W - 1 - d, pk_seed, adrs))
    return _wots_pk_compress(tmp, pk_seed, adrs)


# ---------------------------------------------------------------- XMSS / hypertree

def xmss_node(sk_seed, i, z, pk_seed, adrs) -> bytes:
    if z == 0:
        adrs.type_clear(WOTS_HASH)
        adrs.keypair(i)
        return wots_pkgen(sk_seed, pk_seed, adrs)
    l = xmss_node(sk_seed, 2 * i, z - 1, pk_seed, adrs)
    r = xmss_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs)
    adrs.type_clear(TREE)
    adrs.tree_height(z)
    adrs.tree_index(i)
    return _th(pk_seed, adrs, l + r)


def xmss_sign(msg, sk_seed, idx, pk_seed, adrs) -> bytes:
    auth = [xmss_node(sk_seed, (idx >> j) ^ 1, j, pk_seed, adrs) for j in range(HP)]
    adrs.type_clear(WOTS_HASH)
    adrs.keypair(idx)
    return b"".join(wots_sign(msg, sk_seed, pk_seed, adrs)) + b"".join(auth)


def xmss_pk_from_sig(idx, sig_xmss: bytes, msg, pk_seed, adrs) -> bytes:
    adrs.type_clear(WOTS_HASH)
    adrs.keypair(idx)
    sig = [sig_xmss[i * N:(i + 1) * N] for i in range(LEN)]
    auth = [sig_xmss[(LEN + j) * N:(LEN + j + 1) * N] for j in range(HP)]
    node = wots_pk_from_sig(sig, msg, pk_seed, adrs)
    adrs.type_clear(TREE)
    adrs.tree_index(idx)
    for k in range(HP):
        adrs.tree_height(k + 1)
        if (idx >> k) & 1 == 0:
            adrs.tree_index(adrs.get_tree_index() // 2)
            node = _th(pk_seed, adrs, node + auth[k])
        else:
            adrs.tree_index((adrs.get_tree_index() - 1) // 2)
            node = _th(pk_seed, adrs, auth[k] + node)
    return node


XMSS_BYTES = (LEN + HP) * N


def ht_sign(msg, sk_seed, pk_seed, idx_tree, idx_leaf) -> bytes:
    adrs = Adrs()
    adrs.tree(idx_tree)
    s = xmss_sign(msg, sk_seed, idx_leaf, pk_seed, adrs)
    out = s
    root = xmss_pk_from_sig(idx_leaf, s, msg, pk_seed, adrs)
    for j in range(1, D):
        idx_leaf = idx_tree % (1 << HP)
        idx_tree >>= HP
        adrs.layer(j)
        adrs.tree(idx_tree)
        s = xmss_sign(root, sk_seed, idx_leaf, pk_seed, adrs)
        out += s
        if j < D - 1:
            root = xmss_pk_from_sig(idx_leaf, s, root, pk_seed, adrs)
    return out


def ht_verify(msg, sig_ht: bytes, pk_seed, idx_tree, idx_leaf, pk_root) -> bool:
    adrs = Adrs()
    adrs.tree(idx_tree)
    node = xmss_pk_from_sig(idx_leaf, sig_ht[:XMSS_BYTES], msg, pk_seed, adrs)
    for j in range(1, D):
        idx_leaf = idx_tree % (1 << HP)
        idx_tree >>= HP
        adrs.layer(j)
        adrs.tree(idx_tree)
        node = xmss_pk_from_sig(idx_leaf, sig_ht[j * XMSS_BYTES:(j + 1) * XMSS_BYTES], node, pk_seed, adrs)
    return node == pk_root


# ---------------------------------------------------------------- FORS

def fors_sk(sk_seed, pk_seed, adrs, idx) -> bytes:
    sk_adrs = adrs.copy()
    sk_adrs.type_clear(FORS_PRF)
    sk_adrs.keypair(adrs.get_keypair())
    sk_adrs.tree_index(idx)
    return prf(pk_seed, sk_seed, sk_adrs)


def fors_node(sk_seed, i, z, pk_seed, adrs) -> bytes:
    if z == 0:
        sk = fors_sk(sk_seed, pk_seed, adrs, i)
        adrs.tree_height(0)
        adrs.tree_index(i)
        return _th(pk_seed, adrs, sk)
    l = fors_node(sk_seed, 2 * i, z - 1, pk_seed, adrs)
    r = fors_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs)
    adrs.tree_height(z)
    adrs.tree_index(i)
    return _th(pk_seed, adrs, l + r)


def fors_sign(md, sk_seed, pk_seed, adrs) -> bytes:
    out = b""
    for i, x in enumerate(base_2b(md, A, K)):
        out += fors_sk(sk_seed, pk_seed, adrs, (i << A) + x)
        for j in range(A):
            s = (x >> j) ^ 1
            out += fors_node(sk_seed, (i << (A - j)) + s, j, pk_seed, adrs)
    return out


def fors_pk_from_sig(sig_fors: bytes, md, pk_seed, adrs) -> bytes:
    roots = []
    for i, x in enumerate(base_2b(md, A, K)):
        base = i * (A + 1) * N
        sk = sig_fors[base:base + N]
        adrs.tree_height(0)
        adrs.tree_index((i << A) + x)
        node = _th(pk_seed, adrs, sk)
        for j in range(A):
            auth = sig_fors[base + (1 + j) * N:base + (2 + j) * N]
            adrs.tree_height(j + 1)
            if (x >> j) & 1 == 0:
                adrs.tree_index(adrs.get_tree_index() // 2)
                node = _th(pk_seed, adrs, node + auth)
            else:
                adrs.tree_index((adrs.get_tree_index() - 1) // 2)
                node = _th(pk_seed, adrs, auth + node)
        roots.append(node)
    pk_adrs = adrs.copy()
    pk_adrs.type_clear(FORS_ROOTS)
    pk_adrs.keypair(adrs.get_keypair())
    return _th(pk_seed, pk_adrs, b"".join(roots))


FORS_BYTES = K * (1 + A) * N


# ---------------------------------------------------------------- top level

def _split_digest(dg: bytes) -> Tuple[bytes, int, int]:
    md = dg[:(K * A + 7) // 8]                                       # 21 bytes
    t = dg[21:21 + (H - H // D + 7) // 8]                            # 7 bytes
    l = dg[28:28 + (H // D + 7) // 8]                                # 2 bytes
    return md, int.from_bytes(t, "big") % (1 << (H - H // D)), int.from_bytes(l, "big") % (1 << (H // D))


def keygen_internal(sk_seed: bytes, sk_prf: bytes, pk_seed: bytes) -> Tuple[bytes, bytes]:
    adrs = Adrs()
    adrs.layer(D - 1)
    pk_root = xmss_node(sk_seed, 0, HP, pk_seed, adrs)
    return sk_seed + sk_prf + pk_seed + pk_root, pk_seed + pk_root


def keygen(seed: bytes = None) -> Tuple[bytes, bytes]:
    """(sk 64 bytes, pk 32 bytes). seed (48 bytes) only for tests; default os.urandom."""
    s = os.urandom(3 * N) if seed is None else seed
    if len(s) != 3 * N:          # a 32-byte seed used to give an empty pk_seed and keys that never verify
        raise ValueError(f"SLH-DSA seed must be {3 * N} bytes, got {len(s)}")
    return keygen_internal(s[:N], s[N:2 * N], s[2 * N:3 * N])


def sign_internal(msg: bytes, sk: bytes, addrnd: bytes = None) -> bytes:
    sk_seed, sk_prf, pk_seed, pk_root = sk[:N], sk[N:2 * N], sk[2 * N:3 * N], sk[3 * N:]
    r = prf_msg(sk_prf, pk_seed if addrnd is None else addrnd, msg)
    md, idx_tree, idx_leaf = _split_digest(h_msg(r, pk_seed, pk_root, msg))
    adrs = Adrs()
    adrs.tree(idx_tree)
    adrs.type_clear(FORS_TREE)
    adrs.keypair(idx_leaf)
    sig_fors = fors_sign(md, sk_seed, pk_seed, adrs)
    pk_fors = fors_pk_from_sig(sig_fors, md, pk_seed, adrs)
    return r + sig_fors + ht_sign(pk_fors, sk_seed, pk_seed, idx_tree, idx_leaf)


def verify_internal(msg: bytes, sig: bytes, pk: bytes) -> bool:
    if len(sig) != SIG_BYTES or len(pk) != 2 * N:
        return False
    pk_seed, pk_root = pk[:N], pk[N:]
    r, sig_fors, sig_ht = sig[:N], sig[N:N + FORS_BYTES], sig[N + FORS_BYTES:]
    md, idx_tree, idx_leaf = _split_digest(h_msg(r, pk_seed, pk_root, msg))
    adrs = Adrs()
    adrs.tree(idx_tree)
    adrs.type_clear(FORS_TREE)
    adrs.keypair(idx_leaf)
    pk_fors = fors_pk_from_sig(sig_fors, md, pk_seed, adrs)
    return ht_verify(pk_fors, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root)


def pure_message(msg: bytes, ctx: bytes = b"") -> bytes:
    """FIPS 205 'pure' SLH-DSA: M' = 0x00 ‖ len(ctx) ‖ ctx ‖ M."""
    assert len(ctx) < 256
    return bytes([0, len(ctx)]) + ctx + msg


def sign(msg: bytes, sk: bytes, ctx: bytes = b"", addrnd: bytes = None) -> bytes:
    """Deterministic by default (opt_rand = PK.seed); pass addrnd (16 bytes) for the hedged variant."""
    return sign_internal(pure_message(msg, ctx), sk, addrnd)


def verify(msg: bytes, sig: bytes, pk: bytes, ctx: bytes = b"") -> bool:
    return verify_internal(pure_message(msg, ctx), sig, pk)
