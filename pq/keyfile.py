"""Seeds at rest (SIGNER-SPEC 2.6a): one small file per secret, AES-256-GCM under a scrypt-stretched passphrase.

For signers on an ordinary computer. A secure chip that never lets the seed out is better. The file holds NO signing
state, and a key read from it never starts as new: Signer.new() refuses it. Open the signer's own state file with it, or,
if that is gone, Signer.recover(). So restoring an old copy of this file cannot roll a one-time key back.

Whoever has the file can try passphrases for ever: use six or more random words. A lost passphrase is a lost key.
"""
from __future__ import annotations

import errno
import fcntl
import hmac
import json
import os
import sys
import unicodedata

from Crypto.Cipher import AES
from Crypto.Protocol.KDF import scrypt

from . import keytree as T
from .pqsig import FMT, TARGET, WotsKey

FORMAT = "TAPEOUT-PQ-KEYFILE-v1"                          # fixes the parameters: scrypt N=2^17 r=8 p=1 (128 MB), AES-256-GCM
MIN_PASSPHRASE = 16
THROWAWAY = "THROWAWAY KEY"                             # instead of a proof: this key may be lost (tests). As in owner_v6.py


class BadKeyFile(ValueError):
    """Wrong passphrase, or a damaged or foreign file. Nothing was opened."""


def _key(passphrase: str, salt: bytes) -> bytes:
    return scrypt(unicodedata.normalize("NFKC", passphrase).encode(), salt, 32, N=1 << 17, r=8, p=1)


def _head(d: dict) -> bytes:
    return json.dumps(d, sort_keys=True, separators=(",", ":")).encode()


def _full_fsync(fd: int) -> None:
    """As in pq/remote_hw.py: also flushes the drive's cache on macOS. Plain fsync where the file system has no such call:
    a key file belongs on another medium, and that can be any (pqsig's own version raises there)."""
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


def _write(path: str, passphrase: str, secret: bytes, **about) -> None:
    if len(passphrase) < MIN_PASSPHRASE:
        raise ValueError(f"the passphrase needs at least {MIN_PASSPHRASE} characters; six random words are good")
    if os.path.exists(path):
        raise FileExistsError(f"{path} exists: it may be the only copy of another key")
    salt, nonce = os.urandom(32), os.urandom(12)
    head = {"format": FORMAT, "salt": salt.hex(), "nonce": nonce.hex(), **about}
    c = AES.new(_key(passphrase, salt), AES.MODE_GCM, nonce=nonce, mac_len=16)
    c.update(_head(head))
    ct, tag = c.encrypt_and_digest(secret)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)      # fails if somebody made `path` meanwhile
    try:
        with os.fdopen(fd, "w") as f:
            json.dump({**head, "secret": (ct + tag).hex()}, f)
            f.flush()
            _full_fsync(f.fileno())
        _fsync_dir(os.path.dirname(os.path.abspath(path)))               # the name too: it may be the only copy
    except BaseException:
        os.unlink(path)
        raise


def _read(path: str, passphrase: str, kind: str, size: int):
    try:
        with open(path) as f:
            d = json.load(f)
        if not isinstance(d, dict) or d.get("format") != FORMAT or d.get("kind") != kind:
            raise BadKeyFile(f"{path} is not a {kind} file of this format")
        ct = bytes.fromhex(d.pop("secret"))
        c = AES.new(_key(passphrase, bytes.fromhex(d["salt"])), AES.MODE_GCM, nonce=bytes.fromhex(d["nonce"]), mac_len=16)
        c.update(_head(d))
        secret = c.decrypt_and_verify(ct[:-16], ct[-16:])
    except BadKeyFile:
        raise
    except OSError:
        raise
    except Exception as e:  # noqa: BLE001
        raise BadKeyFile(f"{path}: wrong passphrase, or the file is damaged") from e
    if len(secret) != size:
        raise BadKeyFile(f"{path}: unexpected length")
    return d, secret


def save_key(key: WotsKey, path: str, passphrase: str) -> None:
    """An everyday key with its tree built. Never overwrites a file."""
    if key.target != TARGET or not key.salt_prf:
        raise ValueError("only keys made with WotsKey.generate() or keytree.new_key()")
    _write(path, passphrase, key.sk_seed + key.pub_seed, kind="everyday", h=key.h, joint=key.joint, root=key.root.hex(),
           **_fmt(key))


def _fmt(key: WotsKey) -> dict:
    """Named only if it is not format 6, so files of format 6 stay as they were. A program that does not know the field
    computes the tree of the format 6 key of the same seeds, whose root is another one, and refuses the file."""
    return {} if key.fmt == FMT else {"fmt": key.fmt}


def read_everyday(path: str, passphrase: str):
    """(head, sk_seed + pub_seed) of an everyday key file, without building the tree: to compare a saved file with a key."""
    return _read(path, passphrase, "everyday", 64)


def prove_saved(key: WotsKey, path: str, passphrase: str) -> None:
    """Raises BadKeyFile or OSError unless the file, read from disk now, opens under this passphrase to exactly `key`
    (SIGNER-SPEC 2.6c): the header is not secret, so the secret itself is compared too. Ask before the key is installed.
    It does not show that the owner will still know the passphrase later. scripts/owner_v6.py has its own copy, _saved."""
    head, secret = read_everyday(path, passphrase)
    if not hmac.compare_digest(secret, key.sk_seed + key.pub_seed) or \
            (head.get("h"), head.get("joint"), head.get("root"), head.get("fmt", FMT)) != (key.h, key.joint, key.root.hex(), key.fmt):
        raise BadKeyFile(f"{path} holds another key, not the one to be installed")


def open_key(path: str, passphrase: str, tree: str = None) -> WotsKey:
    """The key with its tree, from the cache `tree` (keytree.attach) or computed again; its root is compared. The key is
    marked as imported: Signer.new() refuses it."""
    d, s = _read(path, passphrase, "everyday", 64)
    k = WotsKey(s[:32], s[32:], d["h"], salt_prf=True, joint=d["joint"], fmt=d.get("fmt", FMT))
    k.imported = True
    T.attach(k, tree) if tree else T.build(k)
    if k.root.hex() != d["root"]:
        raise BadKeyFile(f"{path}: the tree does not have the root in the file")
    return k


def save_backup(seed: bytes, path: str, passphrase: str) -> None:
    """The 32-byte seed of backup keys (pq/backup_key.py). Keep it on another medium than the everyday key, under
    another passphrase: together they are everything."""
    if len(seed) != 32:
        raise ValueError("a backup seed is 32 bytes")
    _write(path, passphrase, seed, kind="backup")


def open_backup(path: str, passphrase: str) -> bytes:
    return _read(path, passphrase, "backup", 32)[1]
