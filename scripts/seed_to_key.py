#!/usr/bin/env python3
"""Backup seed (32 bytes) and index -> the SLH-DSA-SHA2-128s key pair, by the derivation TAPEOUT-PQ-BACKUP-v1.
It stands alone: copy this one file anywhere; Python 3.8 or later, nothing else. The specification is docs/BACKUP-SEED-zh.md.
Usage: python3 seed_to_key.py INDEX [--seed-file FILE] [--secret-out FILE]
The seed is 64 hex digits; spaces do not matter. Without --seed-file it is asked for and not shown. It is never an argument:
those stay in the shell's history. Prints the index and the PUBLIC key. --secret-out writes the secret key (PKCS#8 PEM, which
OpenSSL >= 3.5 reads) to a new file that only you can read. Use an offline machine you trust. Not constant-time."""
import argparse
import base64
import getpass
import hashlib
import os
import re
import sys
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


def read_seed(path):
    if path:
        with open(path) as f:
            text = f.read()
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
