#!/usr/bin/env python3
"""Backup seed (32 bytes) and index -> the SLH-DSA-SHA2-128s key pair, by the derivation TAPEOUT-PQ-BACKUP-v1.
It stands alone: copy this one file anywhere; Python 3.8 or later, nothing else. The specification is docs/BACKUP-SEED-zh.md.
Usage: python3 seed_to_key.py INDEX [--seed-file FILE] [--secret-out FILE]
The seed is 64 hex digits; spaces do not matter. Without --seed-file it is asked for and not shown. FILE holds those digits, or it
is the seed.json of owner.py: then its passphrase is asked for (10 minutes or more where Python has neither hashlib.scrypt nor pycryptodome). It is never an argument:
those stay in the shell's history. Prints the index and the PUBLIC key. --secret-out writes the secret key (PKCS#8 PEM, which
OpenSSL >= 3.5 reads) to a new file that only you can read. Use an offline machine you trust. Not constant-time."""
import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import re
import struct
import sys
import unicodedata
import warnings

LABEL = b"TAPEOUT-PQ-BACKUP-v1/SLH-DSA-SHA2-128s/FIPS205-pure/empty-context/full-trees"


def rol(x, n):
    return (x << n | x >> 64 - n) & (1 << 64) - 1


def keccak256(m):
    """Ethereum's Keccak-256. NOT hashlib.sha3_256: the padding differs (0x01 here, 0x06 there)."""
    m += b"\x01" + bytes(135 - len(m) % 136)
    m = m[:-1] + bytes([m[-1] | 0x80])
    a = [[0] * 5 for _ in range(5)]                        # a[x][y]
    for o in range(0, len(m), 136):
        for i in range(17):
            a[i % 5][i // 5] ^= int.from_bytes(m[o + 8 * i:o + 8 * i + 8], "little")
        lfsr = 1
        for _ in range(24):
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            a = [[a[x][y] ^ c[x - 1] ^ rol(c[(x + 1) % 5], 1) for y in range(5)] for x in range(5)]
            x, y, t = 1, 0, a[1][0]
            for n in range(24):
                x, y = y, (2 * x + 3 * y) % 5
                t, a[x][y] = a[x][y], rol(t, (n + 1) * (n + 2) // 2 % 64)
            a = [[a[x][y] ^ (~a[(x + 1) % 5][y] & a[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            for j in range(7):                             # the round constant, bit by bit
                lfsr = (lfsr << 1 ^ (lfsr >> 7) * 0x171) & 255
                if lfsr & 2:
                    a[0][0] ^= 1 << (1 << j) - 1
    return b"".join(a[i][0].to_bytes(8, "little") for i in range(4))


def inputs(seed, index):
    """The three inputs of FIPS 205 key generation, 16 bytes each: SK.seed, SK.prf, PK.seed."""
    m = bytes([len(LABEL)]) + LABEL + seed + index.to_bytes(4, "big")
    return [keccak256(m + bytes([part]))[:16] for part in range(3)]


def pk_root(sk_seed, pk_seed):
    """FIPS 205, Algorithm 18: the root of the top tree. 512 leaves; each is a WOTS+ key of 35 chains of 16 values."""
    base = hashlib.sha256(pk_seed + bytes(48))

    def h(kind, w1, w2, w3, m):                            # compressed address: layer 6, tree 0, kind, three words
        s = base.copy()
        s.update(b"\x06" + bytes(8) + bytes([kind]) + b"".join(w.to_bytes(4, "big") for w in (w1, w2, w3)) + m)
        return s.digest()[:16]

    def chain_end(leaf, i):
        x = h(5, leaf, i, 0, sk_seed)                      # 5: WOTS_PRF
        for j in range(15):
            x = h(0, leaf, i, j, x)                        # 0: WOTS_HASH
        return x

    row = [h(1, leaf, 0, 0, b"".join(chain_end(leaf, i) for i in range(35))) for leaf in range(512)]    # 1: WOTS_PK
    for z in range(1, 10):
        row = [h(2, 0, z, i, row[2 * i] + row[2 * i + 1]) for i in range(len(row) // 2)]                 # 2: TREE
    return row[0]


def derive(seed, index):
    """(secret key 64 bytes, public key 32 bytes), as FIPS 205 lays them out."""
    if len(seed) != 32 or len(set(seed)) < 8:
        raise ValueError("the seed is 32 random bytes")
    if not 0 <= index < 1 << 32:
        raise ValueError("the index is 0..2^32-1")
    sk_seed, sk_prf, pk_seed = inputs(seed, index)
    pk = pk_seed + pk_root(sk_seed, pk_seed)
    return sk_seed + sk_prf + pk, pk


# ---- seed.json: AES-256-GCM under a scrypt-stretched passphrase, by hand, because the packages may be gone too

def scrypt_slow(word, salt, n=1 << 17):
    """RFC 7914 with N=2^17, r=8, p=1. In plain Python: minutes, and about 300 MB."""
    def salsa8(b):
        x = list(b)

        def quarter(a, b, c, d):
            for to, u, v, k in ((b, a, d, 7), (c, b, a, 9), (d, c, b, 13), (a, d, c, 18)):
                t = x[u] + x[v] & 0xffffffff
                x[to] ^= (t << k | t >> 32 - k) & 0xffffffff
        for _ in range(4):
            for q in ((0, 4, 8, 12), (5, 9, 13, 1), (10, 14, 2, 6), (15, 3, 7, 11), (0, 1, 2, 3), (5, 6, 7, 4), (10, 11, 8, 9), (15, 12, 13, 14)):
                quarter(*q)
        return [u + v & 0xffffffff for u, v in zip(x, b)]

    def mix(big):
        x, even, odd = big[-16:], [], []
        for i in range(0, 256, 16):
            x = salsa8([u ^ v for u, v in zip(x, big[i:i + 16])])
            (odd if i & 16 else even).extend(x)
        return even + odd
    x, seen = list(struct.unpack("<256I", hashlib.pbkdf2_hmac("sha256", word, salt, 1, 1024))), []
    for _ in range(n):
        seen.append(struct.pack("<256I", *x))
        x = mix(x)
    for _ in range(n):
        x = mix([u ^ v for u, v in zip(x, struct.unpack("<256I", seen[x[-16] % n]))])
    return hashlib.pbkdf2_hmac("sha256", word, struct.pack("<256I", *x), 1, 32)


def scrypt(word, salt):
    if hasattr(hashlib, "scrypt"):
        return hashlib.scrypt(word, salt=salt, n=1 << 17, r=8, p=1, dklen=32, maxmem=1 << 28)
    try:
        from Crypto.Protocol.KDF import scrypt as fast
    except ImportError:
        print("no fast scrypt in this Python: this takes 10 minutes or more, let it run", file=sys.stderr)
        return scrypt_slow(word, salt)
    return fast(word, salt, 32, N=1 << 17, r=8, p=1)


def aes256(key, block):
    """One block, FIPS 197."""
    def twice(a):
        return (a << 1 ^ (0x11b if a & 128 else 0)) & 255
    box, p, q = [0x63] * 256, 1, 1
    while True:
        p ^= twice(p)
        for n in (1, 2, 4):
            q ^= q << n & 255
        q ^= 9 if q & 128 else 0
        box[p] = q ^ (q << 1 | q >> 7) & 255 ^ (q << 2 | q >> 6) & 255 ^ (q << 3 | q >> 5) & 255 ^ (q << 4 | q >> 4) & 255 ^ 0x63
        if p == 1:
            break
    w, rc = [list(key[i:i + 4]) for i in range(0, 32, 4)], 1
    for i in range(8, 60):
        t = w[-1]
        if i % 8 == 0:
            t = [box[b] for b in t[1:] + t[:1]]
            t[0] ^= rc
            rc = twice(rc)
        elif i % 8 == 4:
            t = [box[b] for b in t]
        w.append([a ^ b for a, b in zip(w[-8], t)])
    rounds = [sum(w[i:i + 4], []) for i in range(0, 60, 4)]
    s = [a ^ b for a, b in zip(block, rounds[0])]
    for r in range(1, 15):
        s = [box[s[(i + 4 * (i % 4)) % 16]] for i in range(16)]
        if r < 14:
            s = [twice(c[i]) ^ twice(c[(i + 1) % 4]) ^ c[(i + 1) % 4] ^ c[(i + 2) % 4] ^ c[(i + 3) % 4]
                 for c in (s[j:j + 4] for j in range(0, 16, 4)) for i in range(4)]
        s = [a ^ b for a, b in zip(s, rounds[r])]
    return bytes(s)


def gcm_open(key, nonce, about, sealed):
    """AES-256-GCM (SP 800-38D): the text, or ValueError."""
    text, tag = sealed[:-16], sealed[-16:]
    h, y = int.from_bytes(aes256(key, bytes(16)), "big"), 0
    pad = lambda b: b + bytes(-len(b) % 16)  # noqa: E731
    d = pad(about) + pad(text) + (8 * len(about)).to_bytes(8, "big") + (8 * len(text)).to_bytes(8, "big")
    for i in range(0, len(d), 16):
        x, y, v = y ^ int.from_bytes(d[i:i + 16], "big"), 0, h
        for bit in range(127, -1, -1):
            y ^= v if x >> bit & 1 else 0
            v = v >> 1 ^ (0xe1 << 120 if v & 1 else 0)
    stream = b"".join(aes256(key, nonce + n.to_bytes(4, "big")) for n in range(1, 2 + -(-len(text) // 16)))
    if len(sealed) < 16 or not hmac.compare_digest(bytes(a ^ b for a, b in zip(y.to_bytes(16, "big"), stream)), tag):
        raise ValueError("wrong passphrase, or the file is damaged")
    return bytes(a ^ b for a, b in zip(text, stream[16:]))


def open_sealed(d, word):
    """The seed in a seed.json, as docs/BACKUP-SEED-zh.md, section 3a, describes it."""
    d = dict(d)
    if d.get("format") != "TAPEOUT-PQ-KEYFILE-v1" or d.get("kind") != "backup":
        raise ValueError("this is not a backup seed file of the format TAPEOUT-PQ-KEYFILE-v1")
    try:
        sealed, salt, nonce = (bytes.fromhex(x) for x in (d.pop("secret"), d["salt"], d["nonce"]))
    except (KeyError, TypeError, ValueError):
        raise ValueError("the file is damaged") from None
    if (len(sealed), len(salt), len(nonce)) != (48, 32, 12):
        raise ValueError("the file is damaged")
    key = scrypt(unicodedata.normalize("NFKC", word).encode(), salt)
    return gcm_open(key, nonce, json.dumps(d, sort_keys=True, separators=(",", ":")).encode(), sealed)


def read_seed(path):
    if path:
        with open(path) as f:
            text = f.read()
        if text.lstrip().startswith("{"):
            warnings.simplefilter("error", getpass.GetPassWarning)
            return open_sealed(json.loads(text), getpass.getpass("passphrase of the seed file (not shown): "))
    else:
        warnings.simplefilter("error", getpass.GetPassWarning)       # no terminal: stop, do not show the seed
        text = getpass.getpass("backup seed, 64 hex digits (not shown): ")
    text = "".join(text.split())
    if not re.fullmatch("[0-9a-fA-F]{64}", text):
        raise ValueError(f"the seed is 64 hex digits; this has {len(text)} characters, or some that are not hex")
    return bytes.fromhex(text)


def write_secret(path, sk):
    der = bytes.fromhex("3052020100300b06096086480165030403140440") + sk
    b = base64.b64encode(der).decode()
    pem = "\n".join(["-----BEGIN PRIVATE KEY-----"] + [b[i:i + 64] for i in range(0, len(b), 64)] + ["-----END PRIVATE KEY-----", ""])
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # never over a file that is there, nor through a link
    try:
        with os.fdopen(fd, "w") as f:
            f.write(pem)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        os.unlink(path)                                    # half a key is no key
        raise


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    p.add_argument("index", metavar="INDEX", help="number of the backup key, 0 for the first")
    p.add_argument("--seed-file", metavar="FILE")
    p.add_argument("--secret-out", metavar="FILE")
    a = p.parse_args()
    try:
        if not re.fullmatch("[0-9]{1,10}", a.index):       # not repeated: somebody may have typed the seed here
            raise ValueError("INDEX is a small number. If you typed the seed there, clear this shell's history")
        sk, pk = derive(read_seed(a.seed_file), int(a.index))
        if a.secret_out:
            write_secret(a.secret_out, sk)
    except (ValueError, OSError, EOFError, getpass.GetPassWarning) as e:
        sys.exit(f"nothing was derived or written: {e}")
    print("derivation  TAPEOUT-PQ-BACKUP-v1")
    print("index      ", int(a.index))
    print("public key ", pk.hex())
    if a.secret_out:
        print("The secret key is in", a.secret_out)
    print("Not the public key on your recovery sheet? Then the seed, the index or the derivation is another one. Keep the seed.")


if __name__ == "__main__":
    main()
