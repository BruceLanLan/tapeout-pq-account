#!/usr/bin/env python3
"""ROOT and BACKUPROOT for recovery_watch.py --accept (and watch_notify.py --expect), from the owner's own files. 2026-12-25.

Usage: python3 scripts/account_roots.py --verifier ADDRESS  --key FILE | --root ROOT
                                        --backup FILE --index N | --pk PK | --no-backup   [--check ROOT BACKUPROOT]
  --key FILE     everyday key file (pq/keyfile.py); its root counts only after the passphrase opened the file
  --root ROOT    or the root itself, from your own signer or note
  --backup FILE  backup seed file, with the --index of the backup key in use; --pk PK: or its public key, 32 bytes
  --verifier     the SLH-DSA verifier the account was deployed with, from your own deployment record
  --check        compare two values you were about to use
BACKUPROOT is keccak(verifier + pk), NOT pk. Both look alike (64 hex digits), and with pk the watch answers "the chain does
not show the keys you gave", which reads like a theft. This never asks the chain: a value copied from there would agree
with the chain whoever owns the account. Passphrases are asked for, never taken from the command line.
Exit 0 printed, 2 refused.
"""
from __future__ import annotations

import getpass
import os
import re
import sys

sys.path[:0] = [os.path.dirname(os.path.dirname(os.path.abspath(__file__)))]


class Refused(ValueError):
    pass


def h32(x: str, what: str) -> bytes:
    x = x[2:] if x[:2] in ("0x", "0X") else x
    if re.fullmatch(r"[0-9a-fA-F]{128}", x):
        raise Refused(f"{what} is 32 bytes and this is 64: it may be a SECRET key. Do not type it anywhere, and clear this terminal's history")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", x):
        raise Refused(f"{what} is 32 bytes, 64 hex digits; this is not")
    return bytes.fromhex(x)


def backup_root(verifier: str, pk: bytes) -> bytes:
    """As V.Key.ext and backup_key.find_index compute it."""
    from pq.backup_key import keccak
    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", verifier) or int(verifier, 16) == 0:
        raise Refused("--verifier is the address of the SLH-DSA verifier contract: 0x and 40 hex digits, not a key and not zero")
    if len(pk) != 32:
        raise Refused("the backup public key is 32 bytes")
    return keccak(bytes.fromhex(verifier[2:]) + pk)


def not_pk(value: bytes, where: str, verifier: str, pk: bytes) -> None:
    if value == pk:
        raise Refused(f"{where} is your backup PUBLIC KEY, not a root. The account stores keccak(verifier + pk): BACKUPROOT is "
                      f"0x{backup_root(verifier, pk).hex()}")


def key_root(path: str, passphrase: str) -> bytes:
    """The root in an everyday key file. AES-GCM covers it, so who has no passphrase cannot have changed it."""
    from pq import keyfile as KF
    head, _ = getattr(KF, "read_everyday", lambda p, w: KF._read(p, w, "everyday", 64))(path, passphrase)
    return h32(head["root"], "the root in the file")


def main(argv: list) -> int:
    opts, i = {}, 0
    size = {"--verifier": 1, "--key": 1, "--root": 1, "--backup": 1, "--index": 1, "--pk": 1, "--no-backup": 0, "--check": 2}
    while i < len(argv):
        f = argv[i]
        a = argv[i + 1:i + 1 + size.get(f, 0)]
        if f not in size or f in opts or len(a) != size[f] or any(x.startswith("--") for x in a):
            print(__doc__)
            return 2
        opts[f], i = a, i + 1 + size[f]
    one = lambda f: opts[f][0]  # noqa: E731
    if (("--key" in opts) == ("--root" in opts) or sum(f in opts for f in ("--backup", "--pk", "--no-backup")) != 1
            or ("--backup" in opts) != ("--index" in opts)):
        print(__doc__)
        return 2
    try:
        if "--no-backup" in opts:
            pk, br = None, bytes(32)
        else:
            if "--verifier" not in opts:
                raise Refused("a backup public key alone is not BACKUPROOT: give --verifier as well")
            backup_root(one("--verifier"), bytes(32))    # a bad address is refused before any passphrase is asked
            if "--pk" in opts:
                pk = h32(one("--pk"), "--pk")
            else:
                from pq import backup_key as B, keyfile as KF
                if not re.fullmatch(r"\d{1,10}", one("--index")):
                    raise Refused("--index is the number of the backup key: 0 for the first")
                pk = B.derive(KF.open_backup(one("--backup"), getpass.getpass("passphrase of the backup seed file: ")), int(one("--index")))[1]
            br = backup_root(one("--verifier"), pk)
        root = (h32(one("--root"), "--root") if "--root" in opts else
                key_root(one("--key"), getpass.getpass("passphrase of the everyday key file: ")))
        if pk is not None:
            not_pk(root, "--root", one("--verifier"), pk)
        if root in (br, bytes(32)):
            raise Refused("ROOT is zero or the same as BACKUPROOT: it must be the root of your everyday key")
        for got, right, name in zip(opts.get("--check", ()), (root, br), ("ROOT", "BACKUPROOT")):
            got = bytes(32) if name == "BACKUPROOT" and got in ("0", "0x0") else h32(got, name)
            if pk is not None:
                not_pk(got, name, one("--verifier"), pk)
            if got != right:
                raise Refused(f"{name} is not what your files give: 0x{right.hex()}")
    except (OSError, ValueError) as e:                   # Refused and BadKeyFile are ValueErrors
        print("REFUSED:", e)
        return 2
    print(f"ROOT        0x{root.hex()}\nBACKUPROOT  0x{br.hex()}\nfrom your own files, the chain was not asked. By hand, never in a scheduled command:")
    print(f"  --accept 0x{root.hex()} 0x{br.hex()}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
