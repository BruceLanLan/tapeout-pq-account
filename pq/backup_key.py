"""One fixed way to make the cold backup key (SLH-DSA-SHA2-128s) from a 32-byte seed, and a rehearsal that costs
nothing. 2026-12-23, after anthropics/crypto-notes 000011 chapters 4 and 13 (a review of the Bitcoin upgrade proposal).

Why: slhdsa.keygen() draws 48 random bytes, so the owner had to back those up in a format of our own, and two
programs restoring from one seed could disagree. Worse, one seed used with two derivations or tree shapes makes one
one-time key sign two values, which lets an observer forge. So the label names everything the derivation depends on;
any change of parameters, pruning or encoding needs a NEW label, which gives unrelated keys.

Only a STATELESS key may be restored from a seed. Never derive the WOTS+C primary key from this seed: a restored
primary does not know which leaves it used (SIGNER-SPEC 2.6). The seed must be its own: not the seed of an ECDSA
wallet, nor derived from one. 32 bytes (24 words), because one guess is tested against every wallet at once.

index: 0 for the first account; every further account and every later backup key takes the next unused one. If a
recovery happened because the SEED may have leaked, the next index does not help: take a new seed. A restore from the
seed alone finds its index with find_index() against the account's backupRoot.

A backup signature can hide the seed (a backdoored device, and no coin flip stops it), so none leaves the owner's
machines before a second, independent implementation gave the same bytes; signing is deterministic (SIGNER-SPEC 2.8).
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile

from typing import Tuple

from eth_hash.auto import keccak

from . import slhdsa as S

LABEL = b"TAPEOUT-PQ-BACKUP-v1/SLH-DSA-SHA2-128s/FIPS205-pure/empty-context/full-trees"
REHEARSAL = b"TAPEOUT-PQ-REHEARSAL-v1"


def slh_seed(seed: bytes, index: int) -> bytes:
    """48 bytes: SK.seed ‖ SK.prf ‖ PK.seed for backup key number `index` (one per account; the next one after a
    recovery replaced it)."""
    if not isinstance(seed, bytes) or len(seed) != 32:
        raise ValueError("the backup seed is exactly 32 bytes (24 words); a 12-word seed is refused")
    if len(set(seed)) < 8:
        raise ValueError("this seed is a placeholder, not random")
    if type(index) is not int or not 0 <= index < 1 << 32:
        raise ValueError("index must be 0..2^32-1")
    msg = len(LABEL).to_bytes(1, "big") + LABEL + seed + index.to_bytes(4, "big")
    return b"".join(keccak(msg + bytes([part]))[:16] for part in range(3))


def derive(seed: bytes, index: int) -> Tuple[bytes, bytes]:
    """(sk 64 bytes, pk 32 bytes). Always recomputed in full: do not cache the top tree across a restore."""
    return S.keygen(slh_seed(seed, index))


def find_index(seed: bytes, verifier: str, backup_root: bytes, limit: int = 32) -> int | None:
    """Which index of this seed is the account's current backup key (about 1 s per index)."""
    v = bytes.fromhex(verifier.removeprefix("0x"))
    return next((i for i in range(limit) if keccak(v + derive(seed, i)[1]) == backup_root), None)


def rehearse(sk: bytes, chain_id: int, account: str, challenge: bytes) -> bytes:
    """What a backup DEVICE offers for a rehearsal: it takes the fields and builds the digest itself. A device that
    signed 32 bytes handed to it could be given a recovery to sign."""
    return S.sign(rehearsal_digest(chain_id, account, challenge), sk)


def rehearsal_digest(chain_id: int, account: str, challenge: bytes) -> bytes:
    """What the owner signs to show the backup works, without a transaction. It is no operation of the account:
    those are keccak(abi.encode("TAPEOUT-PQ-…", …)) of other lengths and labels."""
    a = bytes.fromhex(account.removeprefix("0x"))
    if len(a) != 20 or len(challenge) != 32:
        raise ValueError("account is 20 bytes, challenge 32")
    return keccak(REHEARSAL + chain_id.to_bytes(32, "big") + a + challenge)


class OpenSSLMissing(RuntimeError):
    """No OpenSSL that can sign with SLH-DSA. Nothing was signed."""


def need_openssl() -> str:
    """The path of an OpenSSL (>= 3.5) that knows SLH-DSA-SHA2-128s. $OPENSSL, if set, is the only one tried: another
    program than the owner named must not take its place in silence."""
    named, tried = os.environ.get("OPENSSL"), []
    for o in [named] if named else ["/opt/homebrew/bin/openssl", shutil.which("openssl")]:
        if not o:
            continue
        try:                                               # ask for the algorithm: LibreSSL has version numbers of its own
            r = subprocess.run([o, "list", "-signature-algorithms"], stdin=subprocess.DEVNULL, capture_output=True)
            if r.returncode == 0 and b"SLH-DSA-SHA2-128s" in r.stdout:
                return o
            v = subprocess.run([o, "version"], stdin=subprocess.DEVNULL, capture_output=True).stdout
            why = (v + r.stderr).decode(errors="replace").strip()[:300] or "no SLH-DSA-SHA2-128s"
        except OSError as e:
            why = str(e)
        tried.append(f"{o}: {why}")
    raise OpenSSLMissing("signing with the backup key needs OpenSSL >= 3.5 as a second implementation. Install it, or set "
                         "$OPENSSL to its path. Tried: " + ("; ".join(tried) or "no openssl found"))


def openssl_sign(sk: bytes, msg: bytes) -> bytes:
    """The second, independent implementation (OpenSSL >= 3.5): the same secret key signs, deterministically."""
    openssl = need_openssl()
    # PKCS#8: SEQUENCE { 0, { id-slh-dsa-sha2-128s }, OCTET STRING sk }
    der = bytes.fromhex("3052020100300b0609608648016503040314" + "0440") + sk
    with tempfile.TemporaryDirectory() as t:
        def run(key, **kw):
            return subprocess.run([openssl, "pkeyutl", "-sign", "-keyform", "DER", "-inkey", key, "-in", f"{t}/m",
                                   "-pkeyopt", "deterministic:1"], capture_output=True, **kw)
        with open(f"{t}/m", "wb") as f:                    # the message is no secret, and OpenSSL wants its size
            f.write(msg)
        r = run("/dev/stdin", input=der)                   # a killed process leaves no key on the disk
        if r.returncode:                                   # a system where that does not work: a file, for a moment
            with open(f"{t}/k", "wb") as f:
                f.write(der)
            r = run(f"{t}/k", stdin=subprocess.DEVNULL)
        if r.returncode:
            raise RuntimeError(f"{openssl} could not sign: {r.stderr.decode(errors='replace').strip()[:300]}")
        return r.stdout


def sign_checked(sk: bytes, msg: bytes) -> bytes:
    """A backup signature that may leave the owner's machines: both implementations gave the same bytes."""
    sig = S.sign(msg, sk)
    if sig != openssl_sign(sk, msg):
        raise RuntimeError("the two implementations disagree: publish nothing, one of them may be leaking the seed")
    return sig
