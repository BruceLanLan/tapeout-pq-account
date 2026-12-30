"""Hash-based (post-quantum) signer for src/WotsAccount.sol (v5) and the WOTS keys of src/PqAccount.sol (v6).

WOTS+C (w=16, n=32, keccak256 tweakable hash, 64 chains, no checksum chains, fixed digit sum TARGET=560) leaves
under a Merkle tree of height H (XMSS-style, stateful). The signer grinds a salt so that the 64 base-16 digits of
m' = keccak(digest ‖ salt) sum to TARGET. The grind is deterministic (from a fixed start, first hit), so a given
digest always yields the same salt and the same signature: re-signing a leaf for the same digest is safe, and the
Signer's "one digest per leaf" rule covers the salt too. Never change the grind start or order for keys in use.
`WotsKey.test` keys are TEST keys derived from a public label: never use them for real funds. Production keys
come from `WotsKey.generate(h)`: independent CSPRNG skSeed and pubSeed (a pubSeed is never reused across accounts),
and the salt search starts at PRF(skSeed, digest) instead of 0 (`salt_prf`), so salts are unpredictable but still
deterministic per digest. The contract accepts any salt; only the signer's search start differs.

Use `Signer` for every real operation: it allocates a fresh leaf, writes the leaf, the message digest and the
WOTS+C salt to its state file (fsync) BEFORE returning a signature, and refuses to sign a different message with a
used leaf. Re-signing a recorded (leaf, digest) uses the recorded salt, never a fresh grind, so a future change of
the grind rule cannot make one leaf sign two different m'. State files written before the salt was recorded
(format 1: {"used": {leaf: digest_hex | null}}) are read as "salt unknown"; the salt is ground once with the
current rule and recorded on the next sign. Files older than format 6 open only with legacy=True.
Re-broadcasting the same signed data is always safe (WOTS signing is deterministic). To replace an operation
that was signed but has not landed, use Signer.replace (it inherits maxNonce, so at most one of the two can land).
A plain new operation retires the old one only if the new one lands first; if the old one lands first, both execute.
`WotsKey.sign` is the raw primitive (no state) and exists for tests only.
v5 (docs/v5-4337.md): a missing state file is never a new tree (Signer.new creates one,
Signer.recover opens reserved leaves after a loss); reserved leaves sign only an account self-call to rotate or
multicall; Signer.replace re-signs an unlanded operation with the inherited maxNonce; LeafWarning at 50 % / 80 %.
State format 6 (2026-12-05, docs/SIGNER-SPEC-zh.md): bound to its key, locked, MAC over the file (3.4a), a write
counter `gen` matched against the high-water mark by compare-and-swap (5.4); every
signature verified before release, a failed one burns its leaf (3.6); KeyLedger refuses reused secret material
(2.2a) and counts recoveries (5.2a); FileHighWater keeps `next` outside the file's rollback domain (5.4).
"""
from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import secrets
import sys
import tempfile
import threading
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from eth_hash.auto import keccak

LOGW, W = 4, 16
LEN = 64                 # message chains; WOTS+C needs no checksum chains
TARGET = 560             # fixed digit sum; the verifier walks 64*15 - 560 = 400 chain steps


def _f(seed: bytes, leaf: int, chain: int, step: int, x: bytes) -> bytes:
    return keccak(seed + leaf.to_bytes(4, "big") + bytes([chain, step]) + x)


def salted(m: bytes, salt: int, bind: bytes = b"") -> bytes:
    """m' = keccak(digest ‖ salt:32 ‖ bind) — the value whose digits are signed. bind is empty in format 6 (accounts
    v3-v6) and bind7(pub_seed, leaf) in format 7 (docs/V7-SPEC-zh.md 1)."""
    return keccak(m + salt.to_bytes(32, "big") + bind)


FMT, FMT7 = 6, 7         # signature format of a key: what m' binds. Fixed for the life of a key, and part of its root


def bind7(pub_seed: bytes, leaf: int) -> bytes:
    return pub_seed + leaf.to_bytes(4, "big")


def _bind(fmt: int, pub_seed: bytes, leaf: int) -> bytes:
    if fmt not in (FMT, FMT7):
        raise ValueError(f"unknown signature format {fmt!r}")
    return bind7(pub_seed, leaf) if fmt == FMT7 else b""


def digits(mm: bytes) -> List[int]:
    """64 base-16 digits of m', most significant first."""
    v = int.from_bytes(mm, "big")
    return [(v >> (256 - LOGW * (i + 1))) & (W - 1) for i in range(LEN)]


def digit_sum(mm: bytes) -> int:
    return sum(b >> 4 for b in mm) + sum(b & 15 for b in mm)


SALT_MOD = 1 << 256


def grind(m: bytes, start: int = 0, target: int = TARGET, bind: bytes = b"") -> Tuple[int, int]:
    """Deterministic WOTS+C salt search: the first salt in start, start+1, … (mod 2^256) with
    digit_sum(m') == target. Returns (salt, tries). Keys use WotsKey.grind, which picks the start and passes the
    key's own target (never the module default for a non-default key: audit 2026-12-06 signer F-1)."""
    salt, tries = start % SALT_MOD, 1
    while digit_sum(salted(m, salt, bind)) != target:
        salt = (salt + 1) % SALT_MOD
        tries += 1
    return salt, tries


def flip_commit(device_share: bytes) -> bytes:
    if len(device_share) != 32:
        raise ValueError("share is 32 bytes")
    return keccak(b"TAPEOUT-PQ-FLIP-COMMIT-v1" + device_share)


def flip_start(device_share: bytes, host_share: bytes, pub_seed: bytes, leaf: int, m: bytes) -> int:
    if not len(device_share) == len(host_share) == len(pub_seed) == len(m) == 32:
        raise ValueError("shares, pub_seed and digest are 32 bytes")
    return int.from_bytes(keccak(b"TAPEOUT-PQ-FLIP-SALT-v1" + device_share + host_share + pub_seed
                                 + leaf.to_bytes(4, "big") + m), "big")


def _chain(seed: bytes, leaf: int, chain: int, x: bytes, start: int, steps: int) -> bytes:
    for s in range(start, start + steps):
        x = _f(seed, leaf, chain, s, x)
    return x


def node(seed: bytes, level: int, pos: int, a: bytes, b: bytes) -> bytes:
    """Merkle node at `level` (1 = parent of leaves), position `pos` in that level."""
    return keccak(seed + b"\x4e" + bytes([level]) + pos.to_bytes(4, "big") + a + b)


@dataclass
class WotsKey:
    sk_seed: bytes = field(repr=False)
    pub_seed: bytes
    h: int
    levels: List[List[bytes]] = field(default_factory=list, repr=False)
    salt_prf: bool = False    # True: the grind starts at PRF(sk_seed, digest) (secret, still deterministic).
                              # False: starts at 0 (legacy / test keys). Fixed for the life of a key.
    target: int = TARGET      # WOTS+C digit sum the account's contract checks (PqAccount 560, PqAccountT640 640).
                              # Part of the key: recorded in the state (under its MAC) and in the ledger.
    joint: bool = False       # True: the salt start is agreed with a host (Signer.joint_commit / joint_sign) and the
                              # key never grinds a salt alone. Part of the key AND of its root (see _sk).
    fmt: int = FMT            # FMT7: m' binds pub_seed and leaf (account v7). Part of the key AND of its root, so no
                              # leaf can ever sign under both formats.

    def __post_init__(self):
        if len(self.sk_seed) != 32 or len(self.pub_seed) != 32 or self.sk_seed == self.pub_seed:
            raise ValueError("sk_seed and pub_seed must be distinct 32-byte values")
        if not 1 <= self.h <= 20:
            raise ValueError("h must be 1..20")
        if type(self.target) is not int or not 0 < self.target < LEN * (W - 1):
            raise ValueError("target must be an int in 1..959")
        if type(self.fmt) is not int or self.fmt not in (FMT, FMT7):
            raise ValueError(f"unknown signature format {self.fmt!r}")
        if self.fmt == FMT7 and (self.joint or self.target != TARGET):
            raise ValueError("format 7 keys: joint salt and other digit sums are not supported yet")

    @classmethod
    def generate(cls, h: int, joint: bool = False, fmt: int = FMT) -> "WotsKey":
        """A production key: independent CSPRNG seeds. Keep sk_seed secret; never reuse pub_seed."""
        k = cls(secrets.token_bytes(32), secrets.token_bytes(32), h, salt_prf=True, joint=joint, fmt=fmt)
        k._build()
        return k

    def salt_start(self, m: bytes) -> int:
        """Where the salt search starts for digest m. With salt_prf the start is a keyed PRF of the digest, so an
        attacker cannot predict the salt (chosen-message security needs only target collision resistance of
        m' = keccak(m ‖ salt); the digest m itself still needs collision resistance); the same digest still gives the same salt."""
        if self.joint:
            raise ModeMismatch("joint-salt key: the salt start comes from the flip with the host "
                               "(Signer.joint_commit / joint_sign), never from the key alone")
        if not self.salt_prf:
            return 0
        return int.from_bytes(keccak(b"TAPEOUT-PQ-SALT-v1" + self.sk_seed + m), "big")

    def grind(self, m: bytes, leaf: int | None = None) -> Tuple[int, int]:
        if self.fmt != FMT and leaf is None:
            raise ValueError("a format 7 salt belongs to one leaf: give it")
        return grind(m, self.salt_start(m), self.target, _bind(self.fmt, self.pub_seed, leaf or 0))

    @classmethod
    def test(cls, label: str, h: int, fmt: int = FMT) -> "WotsKey":
        k = cls(keccak(b"TAPEOUT-PQ test sk " + label.encode()), keccak(b"TAPEOUT-PQ test pub " + label.encode()), h,
                fmt=fmt)
        k._build()
        return k

    def _sk(self, leaf: int, chain: int) -> bytes:
        if self.joint and self.fmt != FMT:           # the constructor refuses it; a copied object could still get here
            raise ModeMismatch("joint salt is not defined for signature format 7")
        if self.joint:      # other chain secrets, so another root: the same seed without the flag is another key
            return keccak(keccak(b"TAPEOUT-PQ-JOINT-SK-v1" + self.sk_seed) + leaf.to_bytes(4, "big") + bytes([chain]))
        if self.fmt == FMT7:
            return keccak(keccak(b"TAPEOUT-PQ-FMT7-SK-v1" + self.sk_seed) + leaf.to_bytes(4, "big") + bytes([chain]))
        return keccak(self.sk_seed + leaf.to_bytes(4, "big") + bytes([chain]))

    def flip_share(self, leaf: int, m: bytes) -> bytes:
        """The device's share for (leaf, digest): secret until opened, the same on every retry, nothing to store."""
        if not self.joint or len(m) != 32:
            raise ModeMismatch("flip_share: joint-salt keys and 32-byte digests only")
        return keccak(b"TAPEOUT-PQ-FLIP-SHARE-v1" + self.sk_seed + leaf.to_bytes(4, "big") + m)

    def leaf_pk(self, leaf: int) -> bytes:
        ends = b"".join(_chain(self.pub_seed, leaf, i, self._sk(leaf, i), 0, W - 1) for i in range(LEN))
        return keccak(self.pub_seed + leaf.to_bytes(4, "big") + ends)

    def _build(self) -> None:
        lvl = [self.leaf_pk(i) for i in range(1 << self.h)]
        self.levels = [lvl]
        for l in range(self.h):
            lvl = [node(self.pub_seed, l + 1, j, lvl[2 * j], lvl[2 * j + 1]) for j in range(len(lvl) // 2)]
            self.levels.append(lvl)

    @property
    def root(self) -> bytes:
        return self.levels[-1][0]

    def auth(self, leaf: int) -> List[bytes]:
        return [self.levels[l][(leaf >> l) ^ 1] for l in range(self.h)]

    def sign(self, leaf: int, m: bytes) -> Tuple[int, List[bytes], List[bytes]]:
        """Raw one-time signature with NO state: tests only. Use Signer for real operations.
        Returns (salt, sig, auth); deterministic in (leaf, m)."""
        salt, _ = self.grind(m, leaf)
        return self.sign_salted(leaf, m, salt)

    def sign_salted(self, leaf: int, m: bytes, salt: int) -> Tuple[int, List[bytes], List[bytes]]:
        """Raw one-time signature for a given salt (NO state). The salted digits must sum to this key's target."""
        mm = salted(m, salt, _bind(self.fmt, self.pub_seed, leaf))
        if digit_sum(mm) != self.target:
            raise ValueError("salt does not hit the target digit sum")
        sig = [_chain(self.pub_seed, leaf, i, self._sk(leaf, i), 0, d) for i, d in enumerate(digits(mm))]
        return salt, sig, self.auth(leaf)


class LeafReuse(Exception):
    pass


class BindingMismatch(Exception):
    """The operation is for another chain or account than the one this key is bound to (Signer.bind), or names an
    external verifier a WOTS key cannot sign for. Nothing was recorded or signed: the leaf is still free."""


class BindingUnchecked(UserWarning):
    """A restricted (rotate / rescue / reserved) leaf is signed by a key that is not bound to a chain and account:
    an operation for the wrong chain or account would spend the leaf for nothing (self-review 2026-12-06 F-4)."""


class RecoveryInFlight(Exception):
    """An earlier recover() of this key counted its reserved leaf and stopped before its takeover write landed,
    on another path, and that write can still be finished. Run recover() again with THAT path: a new path would
    count (and lose) another reserved leaf. Nothing was counted or signed."""


class StateLost(Exception):
    """The state file is missing, or behind the on-chain nonce (rolled back). Never sign from leaf 0 again: open
    the tree with Signer.recover() (reserved leaves, rotate / rescue only) or use the backup root."""


class ReserveOnly(LeafReuse):
    """Only reserved leaves are left (or the signer is in recovery mode): they sign rotate / multicall rescue only."""


class LeafWarning(UserWarning):
    pass


RESERVE = 2                 # default reserved leaves per tree (top of the tree), never used for normal operations
# What a restricted leaf may sign (SIGNER-SPEC 4.2 / 6.1): one self-call per purpose, per account ABI. The ABI is
# the op object's class constant `ABI`, which sits next to the digest that class recomputes ("TAPEOUT-PQ-WOTS-v5"
# / "-4337-v1" for v5, "TAPEOUT-PQ-EXEC-v6" / "-4337-v6" for v6), so a v6 digest is only ever paired with the v6
# selectors and the other way round. Selectors are derived from the Solidity signatures, never written as literals.
ROTATE_SIG_V5 = "rotate(bytes32,bytes32,(uint256,bytes32[],bytes32[]))"      # src/WotsAccount.sol
ROTATE_SIG_V6 = "rotate((address,bytes32,bytes32),bytes)"                    # src/PqAccount.sol
MULTICALL_SIG = "multicall((address,uint256,bytes)[])"                       # same in both


def selector(sig: str) -> bytes:
    return keccak(sig.encode())[:4]


SEL_ROTATE = selector(ROTATE_SIG_V5)        # v5 names, kept for callers
SEL_MULTICALL = selector(MULTICALL_SIG)
RESTRICTED = {"rotate": SEL_ROTATE, "rescue": SEL_MULTICALL}
RESTRICTED_BY_ABI = {"v5": RESTRICTED,
                     "v6": {"rotate": selector(ROTATE_SIG_V6), "rescue": selector(MULTICALL_SIG)},
                     "v7": {"rotate": selector(ROTATE_SIG_V6), "rescue": selector(MULTICALL_SIG)}}   # same signatures


MAX_CALL_GAS = 30_000_000   # PqAccount / WotsAccount MAX_CALL_GAS
MIN_ROTATE_GAS = 30_000     # below any possible rotate (each one verifies a proof of possession); NOT a safe value to
                            # use: estimate the real cost. A rescue (multicall) has no such floor: its cost depends
                            # on the targets, so the caller must estimate it


def _restricted_live(op, purpose: str, abi: str, refuse: Exception) -> None:
    """A reserved leaf may be the only one a lost state has left: do not spend it on an operation that cannot land
    (audit round 2, B-F4). callGas must be > 0, validUntil in the future (local clock, 5 minutes of slack), and the
    rotate / multicall arguments must ABI-decode strictly (re-encoding gives the same bytes)."""
    import time
    from eth_abi import decode as _dec, encode as _enc
    if getattr(op, "call_gas", 1) <= 0 or getattr(op, "valid_until", 2 ** 63) <= time.time() + 300:
        raise refuse.__class__(f"{refuse} (expired or zero callGas: it could not land and would waste the leaf)")
    # review round 3, R3-2: the account's own limits (MAX_CALL_GAS; uint48 validUntil and the callGasLimit floor on
    # the 4337 path). An operation outside them reverts on chain while this leaf is spent for good.
    cg, caps = getattr(op, "call_gas", None), getattr(op, "caps", None)     # None: an op type without the field
    if cg is not None and cg > MAX_CALL_GAS:
        raise refuse.__class__(f"{refuse} (callGas {cg} is above the account's limit {MAX_CALL_GAS}: GasCap)")
    if purpose == "rotate" and cg is not None and cg < MIN_ROTATE_GAS:
        raise refuse.__class__(f"{refuse} (callGas {cg} cannot pay for a rotate: it would land, spend the leaf and "
                               f"change nothing)")
    if caps is not None:
        from .account import call_gas_floor
        if op.valid_until >= 1 << 48:
            raise refuse.__class__(f"{refuse} (validUntil {op.valid_until} does not fit uint48: Expired on the 4337 path)")
        floor = call_gas_floor(cg, len(op.call_data))
        if caps.call_gas_limit < floor:
            raise refuse.__class__(f"{refuse} (callGasLimit cap {caps.call_gas_limit} is below the account's floor "
                                   f"{floor}: LowGas)")
    sig = (ROTATE_SIG_V6 if abi in ("v6", "v7") else ROTATE_SIG_V5) if purpose == "rotate" else MULTICALL_SIG
    inner, tt, depth, cur = sig[sig.index("(") + 1:-1], [], 0, ""
    for c in inner:                                   # split the argument list at top-level commas
        depth += (c == "(") - (c == ")")
        if c == "," and depth == 0:
            tt.append(cur)
            cur = ""
        else:
            cur += c
    tt.append(cur)
    try:
        args = _dec(tt, bytes(op.data[4:]))
        ok = _enc(tt, args) == bytes(op.data[4:])
    except Exception:  # noqa: BLE001
        ok = False
    if not ok:
        raise refuse.__class__(f"{refuse} (the call data does not decode as {sig})")


def _is_addr(a) -> bool:
    return isinstance(a, str) and len(a) == 42 and a[:2] in ("0x", "0X") and all(c in "0123456789abcdefABCDEF"
                                                                                for c in a[2:])


def _lock_path(path: str) -> str:
    """One lock per file, whatever path alias (symlink, relative path) reaches it (review rev3 L7)."""
    return os.path.realpath(path) + ".lock"


def _read_jsonl(path: str) -> List[dict]:
    """Lines of an append-only JSON-lines file. An unterminated last line is an append that never completed (its
    caller never got a return), so it is ignored (rev3 L6)."""
    with open(path) as f:
        data = f.read()
    lines = data.split("\n")
    if lines and lines[-1].strip():
        try:
            json.loads(lines[-1])
        except ValueError:
            lines = lines[:-1]                    # torn fragment
    return [json.loads(line) for line in lines if line.strip()]


def _append_jsonl(path: str, obj: dict) -> None:
    """Append one line durably (0600). A last line without its newline is completed first if it is whole JSON, or
    cut off if it is a torn fragment, so the new line never glues onto it (rev3 L5, L6, L8)."""
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        size = os.fstat(fd).st_size
        if size:
            os.lseek(fd, max(0, size - 65536), os.SEEK_SET)
            tail = os.read(fd, 65536)
            if not tail.endswith(b"\n"):
                cut = tail.rfind(b"\n")
                frag = tail[cut + 1:]
                try:
                    json.loads(frag)
                    _write_all(fd, b"\n")
                except ValueError:
                    os.ftruncate(fd, size - len(frag))
        _write_all(fd, (json.dumps(obj) + "\n").encode())
        _full_fsync(fd)
    finally:
        os.close(fd)
    _fsync_dir(os.path.dirname(os.path.abspath(path)))


def _write_all(fd: int, b: bytes) -> None:
    """Every byte or an exception: a short write (disk or quota full) must never look like success (rev4 N1)."""
    while b:
        n = os.write(fd, b)
        if n <= 0:
            raise OSError("short write")
        b = b[n:]


def _tighten(path: str) -> None:
    if os.stat(path).st_mode & 0o077:
        os.chmod(path, 0o600)


def _create_empty(path: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    _full_fsync(fd)
    os.close(fd)
    _fsync_dir(os.path.dirname(os.path.abspath(path)))


class KeyReuse(ValueError):
    """The key's secret material (sk_seed) or pub_seed was already registered for another key (SIGNER-SPEC 2.2a)."""


class LedgerUnchecked(UserWarning):
    pass


RETIRED_MAC = keccak(b"TAPEOUT-PQ-RETIRED-v1").hex()
"""The mac a retired key's high-water record carries (KeyLedger.retire): no state file has it, so none opens."""


class KeyLedger:
    """Append-only record of every key this machine / wallet ever created a signer for (SIGNER-SPEC 2.2a).

    The chain identifies a key by its root only, so it cannot see the same secret material installed under a
    different root: e.g. a subtree of a used tree (the level-BH node of a height-H tree is a valid height-BH root
    over the same leaves; review 2026-12-05, R3-1), the same sk_seed with another height, or a re-ordered tree. The
    ledger stores a fingerprint of sk_seed (a keyed hash, not the seed) and the pub_seed, and Signer.new refuses a
    key whose fingerprint or pub_seed is already there, whatever its root or height. One JSON line per key, written
    under an exclusive lock with fsync; lines are never rewritten or removed. Keep it with the wallet's backups:
    restoring an OLDER copy of it weakens this check (it is a guard, not the only line of defence)."""

    def __init__(self, path: str):
        """Open an EXISTING ledger. A missing file is an error, never an empty ledger (rev3 L2): a deleted or
        mistyped ledger must not silently accept every key. Use KeyLedger.create() once per wallet."""
        if not os.path.isfile(path):
            raise FileNotFoundError(f"key ledger {path} does not exist: if this wallet never had one, create it with "
                                    f"KeyLedger.create(); if it was lost, restore it before creating keys")
        self.path = os.path.abspath(path)          # a bare filename has dirname '' (final review F2)
        _tighten(path)

    @classmethod
    def create(cls, path: str) -> "KeyLedger":
        _create_empty(path)
        return cls(path)

    @staticmethod
    def fingerprint(key: "WotsKey") -> str:
        return keccak(b"TAPEOUT-PQ-KEYFP-v1" + key.sk_seed).hex()

    def _entries(self) -> List[dict]:
        if not os.path.isfile(self.path):
            raise FileNotFoundError(f"key ledger {self.path} disappeared")
        return [e for e in _read_jsonl(self.path) if isinstance(e, dict)]

    def exact(self, key: "WotsKey") -> dict | None:
        """The entry registered for exactly this key (same secret material, pub_seed, root and height)."""
        want = {"fp": self.fingerprint(key), "pubSeed": key.pub_seed.hex(), "root": key.root.hex(), "h": key.h}
        for e in self._entries():
            if all(e.get(k_) == v for k_, v in want.items()) and e.get("target", TARGET) == key.target \
                    and e.get("fmt", FMT) == key.fmt \
                    and e.get("salt") == ("joint" if key.joint else None) \
                    and e.get("saltPrf", key.salt_prf) == key.salt_prf:      # lines before 2026-12-23 do not name it
                return e
        return None

    def find(self, key: "WotsKey") -> dict | None:
        fp, ps = self.fingerprint(key), key.pub_seed.hex()
        for e in self._entries():
            if "fp" in e and (e["fp"] == fp or e["pubSeed"] == ps):
                return e
        return None

    def recoveries(self, key: "WotsKey") -> int:
        """How many recoveries this key has ever started (SIGNER-SPEC 5.2a)."""
        return self.recovery_floor(key)[0]

    def recovery_floor(self, key: "WotsKey") -> Tuple[int, int]:
        """(number of recoveries started, 1 + the highest leaf any of them was given; 0 if none recorded)."""
        fp = self.fingerprint(key)
        rs = [e for e in self._entries() if e.get("recoveryOf") == fp]
        return len(rs), max([e["leaf"] + 1 for e in rs if isinstance(e.get("leaf"), int)], default=0)

    @staticmethod
    def _bind_ok(e) -> bool:
        return isinstance(e, dict) and type(e.get("chainId")) is int and 0 < e["chainId"] < 2 ** 64 \
            and isinstance(e.get("account"), str) and _is_addr(e["account"]) \
            and all(e.get(f) is None or (type(e[f]) is int and 0 <= e[f] < 2 ** 64) for f in ("epoch", "backupEpoch")) \
            and (e.get("epoch") is None or e.get("backupEpoch") is None) \
            and (e.get("entryPoint") is None or (isinstance(e["entryPoint"], str) and _is_addr(e["entryPoint"])))

    @staticmethod
    def _bind_norm(e: dict) -> dict:
        """The binding as stored: chainId, account (lower case), and epoch (a primary key) or backupEpoch (a
        backup key), and entryPoint, only when given."""
        out = {"chainId": e["chainId"], "account": e["account"].lower()}
        for f in ("epoch", "backupEpoch"):
            if e.get(f) is not None:
                out[f] = e[f]
        if e.get("entryPoint") is not None:
            out["entryPoint"] = e["entryPoint"].lower()
        return out

    @staticmethod
    def _bind_narrows(have: dict | None, want: dict) -> bool:
        """want = have plus fields have does not set (an epoch or EntryPoint added later). That only refuses
        more operations, so it needs no rebind (2026-12-09)."""
        return have is not None and all(want.get(k_) == v for k_, v in have.items())

    def binding(self, key: "WotsKey") -> dict | None:
        """The binding of this key, or None. Lines are read in order: a line with the same chain and account
        only ADDS fields (review 2026-12-09 #2: a later line that omits the epoch must not drop that check); a line
        for another chain or account, or one marked "rebind" (written by bind(rebind=True)), replaces it.
        Malformed lines are ignored (no MAC on the ledger: a binding only refuses operations, never signs one; a
        forged rebind line can still drop the epoch / EntryPoint checks, which only guard against wasted leaves)."""
        fp, out = self.fingerprint(key), None
        for e in self._entries():
            if e.get("bindOf") == fp and self._bind_ok(e):
                new = self._bind_norm(e)
                if out is not None and not e.get("rebind") and (out["chainId"], out["account"]) == \
                        (new["chainId"], new["account"]):
                    new = {**out, **new}
                out = new
        return out

    def bind(self, key: "WotsKey", chain_id: int, account: str, rebind: bool = False, epoch: int | None = None,
             entry_point: str | None = None, backup_epoch: int | None = None) -> None:
        """Record the key's (chainId, account). The same again is a no-op; a different one is refused unless
        rebind=True (a mistyped binding: it only refuses operations, so replacing it cannot make anything sign
        twice). The key must be registered (exact entry): a binding for an unfinished new() is refused."""
        raw = {"chainId": chain_id, "account": account, "epoch": epoch, "backupEpoch": backup_epoch,
               "entryPoint": entry_point}
        if not self._bind_ok(raw):
            raise ValueError(f"bad binding {raw!r} (epoch and backup_epoch are exclusive)")
        want = self._bind_norm(raw)
        if self.retired(key) is not None:
            raise KeyReuse("this key was retired: binding it to an account makes no sense")
        if self.exact(key) is None:
            raise KeyReuse("this exact key is not registered in the ledger (Signer.new did not finish?): run "
                           "Signer.new again with the same arguments first, then bind")
        with Signer._tlock:
            fd = os.open(os.path.realpath(self.path), os.O_RDONLY)   # flock the ledger itself (audit r2 B-F1)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                have = self.binding(key)
                if have == want:
                    return
                narrows = self._bind_narrows(have, want)
                if have is not None and not rebind and not narrows:
                    raise BindingMismatch(f"this key is bound to {have} in the ledger, not {want}. If that binding "
                                          f"is wrong, bind again with rebind=True")
                _append_jsonl(self.path, {"bindOf": self.fingerprint(key), **want,
                                          **({"rebind": True} if have is not None and not narrows else {})})
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

    def last_recovery(self, key: "WotsKey") -> dict | None:
        """The latest recovery recorded for this key (with the state path it was started on, if recorded)."""
        fp = self.fingerprint(key)
        rs = [e for e in self._entries() if e.get("recoveryOf") == fp]
        return rs[-1] if rs else None

    def start_recovery(self, key: "WotsKey", reserve: int, pick, path: str | None = None) -> int:
        """Under the ledger lock: k = recoveries so far, floor = above every leaf an earlier recovery was given;
        leaf = pick(k, floor); record {k, leaf} durably and return the leaf. The leaf is recorded, not implied by k,
        because the high-water mark may have moved a recovery above 2^h - reserve + k (review rev4 round 2, M1b)."""
        with Signer._tlock:
            fd = os.open(os.path.realpath(self.path), os.O_RDONLY)   # flock the ledger itself (audit r2 B-F1)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                fp = self.fingerprint(key)
                if self.retired(key) is not None:
                    raise KeyReuse("this key was retired: it must never sign, not even a recovery")
                if self.exact(key) is None:     # same seed under another root / height is NOT this key (rev3 L1)
                    raise KeyReuse("this exact key (secret material, pub_seed, root, height) is not in the ledger: "
                                   "cannot tell how many recoveries it already had, or it is another key over the "
                                   "same leaves; use the backup root")
                k, floor = self.recovery_floor(key)
                if k >= reserve:
                    raise StateLost(f"all {reserve} reserved leaves already served a recovery: use the backup root")
                leaf = pick(k, floor)
                _append_jsonl(self.path, {"recoveryOf": fp, "k": k, "leaf": leaf, **({"path": path} if path else {})})
                return leaf
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

    def retired(self, key: "WotsKey") -> dict | None:
        """The retirement record of this key's secret material (any root, any height), or None."""
        fp, ps = self.fingerprint(key), key.pub_seed.hex()
        for e in self._entries():
            if e.get("retireOf") == fp or (e.get("role") == "retired" and (e.get("fp") == fp or e.get("pubSeed") == ps)):
                return e
        return None

    def retire(self, key: "WotsKey", reason: str, high_water=None) -> None:
        """Record that this tree must never sign again (e.g. one backup tree installed on two accounts, self-review
        2026-12-06 F-2). Two steps, the mark first:
          1. seal the key's record in the high-water mark: gen + 1, next = 2^h (every leaf counts as handed out),
             mac = RETIRED_MAC. Any state file of this key then fails its (gen, mac) check and never opens again,
             recovery has no leaf left, and Signer.new() sees an existing record (review 2026-12-08 H1: the ledger
             alone did not stop an EXISTING state file from signing);
          2. the ledger: a key not yet registered gets a "retired" entry, a registered one a retireOf line; then
             Signer.new(), Signer.recover(), start_recovery() and bind() refuse it.
        A crash between the two leaves the key sealed but not yet marked in the ledger: still refused; run again.
        Give the mark that protects every state file of this key (call again for each mark). Idempotent."""
        if not isinstance(reason, str) or not reason:
            raise ValueError("give a reason")
        _require("KeyLedger.retire", False, self, high_water)
        if high_water is not None:
            fp = self.fingerprint(key)
            with high_water.locked():
                cur = high_water.get(fp)
                if cur is None or cur.get("mac") != RETIRED_MAC:
                    expect = None if cur is None or not cur["gen"] else (cur["gen"], cur["mac"])
                    high_water.cas(fp, expect, (cur["gen"] if cur else 0) + 1, 1 << key.h, RETIRED_MAC)
        with Signer._tlock:
            fd = os.open(os.path.realpath(self.path), os.O_RDONLY)   # flock the ledger itself (audit r2 B-F1)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                if self.retired(key) is not None:
                    return
                if self.find(key) is None:
                    _append_jsonl(self.path, {"fp": self.fingerprint(key), "pubSeed": key.pub_seed.hex(),
                                              "root": key.root.hex(), "h": key.h, "role": "retired", "reserve": None,
                                              "marked": high_water is not None, "target": key.target,
                                              "reason": reason})
                else:
                    _append_jsonl(self.path, {"retireOf": self.fingerprint(key), "reason": reason})
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

    def register(self, key: "WotsKey", role: str, reserve: int | None = None, marked: bool = False) -> None:
        """Record a NEW key; raises KeyReuse if its sk_seed or pub_seed is already recorded (any root, any h)."""
        with Signer._tlock:
            fd = os.open(os.path.realpath(self.path), os.O_RDONLY)   # flock the ledger itself (audit r2 B-F1)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                e = self.find(key)
                if e is not None:
                    raise KeyReuse(f"this key's secret material or pub_seed is already used by key {e['root']} "
                                   f"(h {e['h']}, {e['role']}): never install the same leaves under another root "
                                   f"(SIGNER-SPEC 2.2a). Generate a fresh key with WotsKey.generate()")
                _append_jsonl(self.path, {"fp": self.fingerprint(key), "pubSeed": key.pub_seed.hex(),
                                          "root": key.root.hex(), "h": key.h, "role": role, "reserve": reserve,
                                          "marked": marked, "target": key.target, "saltPrf": key.salt_prf,
                                          **({"salt": "joint"} if key.joint else {}),
                                          **({"fmt": key.fmt} if key.fmt != FMT else {})})
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)


class FlipReuse(LeafReuse):
    """A second flip on a leaf (another host share), or another message on it: refused."""


class SignatureFault(LeafReuse):
    """A freshly computed signature did not verify (fault / glitch / bug). It was NOT released; the leaf is burned."""


class FileHighWater:
    """Monotonic record per key, kept OUTSIDE the state file's rollback domain (SIGNER-SPEC 5.4).

    Each entry is {fp, gen, next, mac}: `gen` counts state writes (the state file carries the same number under its
    MAC), `mac` is the MAC of the state written at that gen, and `next` is the highest leaf bound ever handed out
    for the key, in any mode, by any state file. A state file opens only if its (gen, mac) equals the latest entry,
    and every write is a compare-and-swap (gen, mac) -> (gen + 1, mac') under this file's own lock. So of two copies
    of one state (snapshot, backup, clone, a second process) only the first to write can go on; the other is refused
    at its next open or write, whatever its `next` (review rev4 F2-F5). Recovery hands out leaves at or above
    `next`, so a leaf the lost state had already allocated is never handed out again (rev4 F1, F6, F7).
    This reference version is an append-only file: it helps only if it lives in a different rollback domain from
    the state (another device, a write-once log, a hardware monotonic counter). The compare-and-swap is only atomic
    if flock() really excludes every writer: keep the file on a LOCAL filesystem of the one machine that writes it.
    Never on a synced folder (iCloud, Dropbox) or a network mount, where locks may not reach other machines; for
    another machine use pq/remote_hw.py. get() refuses a forked file (two entries with non-increasing gen). A bare counter holds only `gen`:
    pair it with a MAC'd record of (gen, mac, next) as SIGNER-SPEC 5.4c describes; this file has no such adapter."""

    def __init__(self, path: str):
        """Open an EXISTING mark file; a missing one is an error. Use FileHighWater.create() once."""
        if not os.path.isfile(path):
            raise FileNotFoundError(f"high-water file {path} does not exist: create it once with "
                                    f"FileHighWater.create(); if it was lost, treat every state file as suspect")
        self.path = os.path.abspath(path)          # a bare filename has dirname '' (final review F2)
        _tighten(path)

    @classmethod
    def create(cls, path: str) -> "FileHighWater":
        _create_empty(path)
        return cls(path)

    def get(self, fp: str) -> dict | None:
        """The latest entry for this key, or None if the key never wrote with this mark."""
        if not os.path.isfile(self.path):
            raise FileNotFoundError(f"high-water file {self.path} disappeared")
        cur, floor = None, 0
        for e in _read_jsonl(self.path):
            if isinstance(e, dict) and e.get("fp") == fp:
                floor = max(floor, int(e.get("next", 0)))
                if "gen" in e:
                    if cur is not None and int(e["gen"]) <= int(cur["gen"]):
                        # two writers appended without excluding each other (the lock did not reach both: a synced
                        # folder or network mount; audit 2026-12-06 signer F-3). Fail closed.
                        raise StateLost(f"high-water file {self.path} forked for this key (gen {e['gen']} after "
                                        f"{cur['gen']}): its lock does not exclude every writer. Do not sign; keep "
                                        f"the mark on a local filesystem; use the backup root")
                    cur = e
        if cur is None and floor:              # only old-format {fp, next} entries: kept as a floor (rev4 r2 M3)
            return {"fp": fp, "gen": 0, "mac": None, "next": floor}
        return None if cur is None else dict(cur, next=floor)

    def sync(self) -> None:
        """Make every line already in the mark durable, or raise. A line whose own fsync failed is otherwise
        visible but not durable: acting on it and then losing it to a power cut rolls the mark back one entry
        (second review S2, third review F1-B). Signer._load calls this before it trusts the latest line."""
        fd = os.open(self.path, os.O_RDONLY)
        try:
            _full_fsync(fd)
        finally:
            os.close(fd)
        _fsync_dir(os.path.dirname(self.path))

    _held: Dict[str, int] = {}                          # lock path -> depth held by this process (reentrant)

    @contextlib.contextmanager
    def locked(self):
        """flock on the MARK FILE ITSELF, not on a side `.lock` file (audit round 2, B-F1): the mark is append-only
        and never replaced, so deleting a lock file (`rm *.lock`, a cleanup tool) can no longer let two copies both
        pass cas() on the same head. Deleting the mark itself is a lost mark (StateLost), as before."""
        lp = os.path.realpath(self.path)
        with Signer._tlock:
            if FileHighWater._held.get(lp):              # a second flock on another fd would deadlock
                FileHighWater._held[lp] += 1
                try:
                    yield
                finally:
                    FileHighWater._held[lp] -= 1
                return
            fd = os.open(lp, os.O_RDONLY)                # the mark exists (create()); never create it here
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                FileHighWater._held[lp] = 1
                yield
            finally:
                FileHighWater._held[lp] = 0
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

    def cas(self, fp: str, expect: tuple | None, gen: int, nxt: int, mac: str) -> None:
        """Record (gen, next, mac) if the latest entry is still `expect` = (gen, mac), or absent if expect is None.
        Raises StateLost otherwise (another copy of the state wrote first). Caller may already hold locked()."""
        with self.locked():
            cur = self.get(fp)
            have = None if cur is None or not cur["gen"] else (cur["gen"], cur["mac"])
            if have != expect:
                raise StateLost(f"high-water mark moved (have {have}, this state expects {expect}): another copy of "
                                f"this state wrote first, or this file is old; do not sign; use Signer.recover()")
            if gen <= (0 if cur is None else cur["gen"]):
                raise ValueError("high-water gen must increase")
            _append_jsonl(self.path, {"fp": fp, "gen": gen, "next": max(nxt, 0 if cur is None else cur["next"]),
                                      "mac": mac})


UNPROTECTED_TEST_MODE = False
"""Tests only. Production signers MUST pass a KeyLedger and a FileHighWater to Signer.new / Signer.recover and the
mark to Signer(); without both, losing or copying a state file can make one leaf sign two messages (fresh review
2026-12-05, F3 / F4). With this flag False (the default) a missing ledger or mark is an error, not a warning."""


class Unprotected(Exception):
    """A ledger or high-water mark was not given (SIGNER-SPEC 2.2a, 5.4). Not a lost state."""


def _require(what: str, ledger_needed: bool, ledger, high_water, key=None) -> None:
    if key is not None and key.joint and (high_water is None or high_water is False or high_water == 0):
        # an ordinary key signs one digest the same way from any copy of its state; a joint key does not (the salt
        # depends on the host's share too), so without a mark a copy could sign one leaf twice. No test mode either
        raise Unprotected(f"{what}: a joint-salt key always needs its high-water mark")
    missing = [n for n, v in (("ledger", ledger if ledger_needed else True), ("high_water", high_water))
               if v is None or v is False or (type(v) is int and v == 0)]
    if missing and not UNPROTECTED_TEST_MODE:
        raise Unprotected(f"{what} needs {' and '.join(missing)}: production signing requires the wallet's KeyLedger "
                          f"and FileHighWater (SIGNER-SPEC 2.2a, 5.4). Tests may set pqsig.UNPROTECTED_TEST_MODE")


class ModeMismatch(Exception):
    """A state file written without a high-water mark, opened with one (or the reverse is StateLost). Not a lost
    state: do not answer it with Signer.recover()."""


class LegacyFormat(Exception):
    """A state file older than the current format, opened without legacy=True. NOT a lost state: do not answer it
    with Signer.recover() (that would spend a reserved leaf); reopen with legacy=True if the file is this key's."""


class RollbackUnchecked(UserWarning):
    """The signer was opened without the on-chain nonce, so a rolled-back state file cannot be detected."""


def _fsync_dir(d: str) -> None:
    fd = os.open(d, os.O_RDONLY)
    try:
        _full_fsync(fd)
    finally:
        os.close(fd)


def _dir_usable(d: str) -> bool:
    """The directory can take a new file AND be opened for the fsync that follows (final review F1: mode 0300
    passed an access(W_OK) check, then the dir fsync failed after a recovery had been counted)."""
    if not (os.path.isdir(d) and os.access(d, os.W_OK | os.X_OK)):
        return False
    try:
        os.close(os.open(d, os.O_RDONLY))
    except OSError:
        return False
    return True


def _full_fsync(fd: int) -> None:
    """fsync that also flushes the drive cache on macOS (plain fsync does not)."""
    if sys.platform == "darwin" and hasattr(fcntl, "F_FULLFSYNC"):
        try:
            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            return
        except OSError as e:
            # No fallback to plain fsync: on macOS it may return before the drive cache is flushed (man 2 fsync), so
            # a filesystem without F_FULLFSYNC (exFAT, SMB, ...) cannot hold signer state. Any other error (EIO,
            # ENOSPC) must not be papered over either (remote high-water review F1). APFS supports it for files and
            # directories (checked 2026-12-09). Raising here makes the caller refuse to sign.
            if e.errno in (errno.ENOTSUP, errno.EINVAL, getattr(errno, "EOPNOTSUPP", errno.ENOTSUP)):
                raise OSError(e.errno, "F_FULLFSYNC not supported here: keep signer state on APFS or HFS+") from e
            raise
    os.fsync(fd)


class Signer:
    """Stateful signer. State file (format 6):
        {"version": 6, "root": hex, "pubSeed": hex, "h": int, "saltPrf": bool, "mode": "normal" | "recovery",
         "reserve": R, "next": int, "limit": int | null, "gen": int, "marked": bool,
         "used": {leaf: {"digest": hex | null, "salt": int | null, "maxNonce": int, "purpose": str}}, "mac": hex}
    digest null = allocated, nothing signed yet; salt null = read from a format-1 file, salt not recorded yet.
    Formats 1-3 are read transparently (maxNonce = leaf, purpose "op", no key binding) and rewritten as format 4.
    The file is bound to its key (root, pubSeed, h): opening it with another key is refused.

    Concurrency: every allocate / sign / replace holds an exclusive lock (flock on `<state>.lock`, plus a thread
    lock) and re-reads the file under it, so two processes or two Signer objects on one file never hand out the
    same leaf. Every change is written (fsync, F_FULLFSYNC on macOS, then the directory) BEFORE it is applied in
    memory or a signature is returned; a failed write changes nothing.

    Leaves [2^h - R, 2^h) are RESERVED: never handed out for normal operations, so after a lost state they are
    known to be unused. They sign only an account-self call to rotate or multicall with value 0 (checked against
    the operation's fields, see `sign(op=...)`), when the normal leaves are used up or in recovery mode.
    A missing state file is never treated as a new tree: create one with Signer.new(); after a loss use
    Signer.recover().

    Rollback: opening with chain_nonce refuses a state that is behind the chain. This detects LANDED leaves only:
    a leaf signed after the backup but not landed (mempool, pending UserOperation, replaced op) is invisible to
    it. After restoring a state file from any backup or snapshot, do not resume normal signing: go to
    Signer.recover() or the backup root.
    Progress warnings (LeafWarning): >= 50 % of normal leaves -> pre-generate the next tree; >= 80 % -> rotate."""

    VERSION = 6                 # ordinary keys: unchanged
    VERSION_JOINT = 7           # joint-salt keys only: code that does not know the mode refuses the file
    VERSION_FMT7 = 8            # format 7 keys only: likewise

    @property
    def _ver(self) -> int:
        if self.key.fmt == FMT7:
            return self.VERSION_FMT7
        return self.VERSION_JOINT if self.key.joint else self.VERSION
    WARN_PREPARE, WARN_ROTATE = 0.5, 0.8
    _tlock = threading.RLock()

    def __init__(self, key: WotsKey, state_path: str, chain_nonce: int | None = None,
                 high_water: "FileHighWater | None" = None, legacy: bool = False):
        """legacy=True is needed to open a state file older than format 6: formats 1-3 are not bound to a key,
        format 4 has no MAC and format 5 no write counter, so a file of another key, or an edited file relabelled as
        an old format, would
        otherwise open silently (review rev3 L10). Opening upgrades it to format 6 on the next write; only pass
        legacy=True for a file known to belong to this key."""
        # one real path for the file and its lock, even if state_path is a symlink (rev4 N2)
        _require("Signer()", False, None, high_water, key)
        self.key, self.path, self.high_water, self.legacy = key, os.path.realpath(state_path), high_water, legacy
        if high_water is None:
            import warnings
            warnings.warn(RollbackUnchecked(f"{state_path} opened without a high-water mark: a copied, snapshotted "
                                            f"or restored state file would not be detected (SIGNER-SPEC 5.4)"))
        with self._locked():
            pass                                           # _locked loads and validates the file
        if chain_nonce is None:
            import warnings
            warnings.warn(RollbackUnchecked(f"{state_path} opened without chain_nonce: a rolled-back state file "
                                            f"would not be detected"))
        elif self.mode == "normal" and self.next < chain_nonce:
            raise StateLost(f"state is behind the chain (next {self.next} < on-chain nonce {chain_nonce}): rolled "
                            f"back; use Signer.recover() or the backup root")

    # ---- loading, locking, writing
    def _roll_forward(self) -> None:
        """Finish an interrupted write found as `<state>.pending` (its MAC must be valid for this key):
        - the pending file names its parent (the (gen, MAC) it was written on top of; recorded and MAC-protected
          since 2026-12-07) and the parent is not null: send its compare-and-swap (parent -> pending) again, then
          rename. If the mark already holds the pending record the cas is a no-op (or StateLost, then the mark is
          read and compared); if the mark holds anything else the file is left alone. So a write is never left
          half-done for another device or witness to trip over (robust multi-witness re-review N2), and the leaf
          it bound stays bound: a different message on that leaf is LeafReuse, even if the first signature was
          never released. The cas is sent without reading the mark first: a plain read can set aside the very
          witness that holds the half-done record (N2 fix review F2);
        - no parent (written before 2026-12-07) or a null parent (gen 1: `new()` or a recovery onto an empty mark):
          finish the rename only if the mark already records exactly this file (fresh review F6, F7). A gen-1 file
          is never pushed into a mark that has no record for the key: a lost or recreated mark must fail closed
          (SIGNER-SPEC 5.2a; N2 fix review F1, leaf 0 signed twice otherwise).
        Only "the mark holds something else" (StateLost) is swallowed: an unreachable mark or a missing quorum
        propagates, so no later write can overwrite the pending file while its record may still be out there.
        A finished pending never reached its caller (_persist returns only after the rename), so the leaves it
        allocated and left unsigned are written to `<state>.unclaimed`: the next allocate()/replace() with the same
        purpose and maxNonce gets such a leaf back, from whichever call finished the write, even after a restart
        (review F4, re-review 1). Only when the main file is exactly the pending's parent: otherwise the leaves the
        parent already handed out are unknown (re-review 2). The file only saves leaves; safety rests on sign()."""
        hw, pend = getattr(self, "high_water", None), self.path + ".pending"
        if hw is None or not os.path.exists(pend):
            return
        with hw.locked():                               # as _persist: read, compare-and-swap, rename as one (R3-4)
            self._roll_forward_locked(hw, pend)

    def _roll_forward_locked(self, hw, pend: str) -> None:
        try:
            with open(pend) as f:
                st = json.load(f)
        except (FileNotFoundError, ValueError):         # any other I/O error propagates (review round 3, R3-6): it
            return                                      # is not a lost state, and must not send anyone to recover()
        if not isinstance(st, dict) or st.get("version") != self._ver or st.get("mac") != self._mac(st) \
                or not st.get("marked") or type(st.get("gen")) is not int or st["gen"] < 1 \
                or not isinstance(st.get("used"), dict):
            return
        fp = KeyLedger.fingerprint(self.key)
        par = st.get("parent")
        if isinstance(par, list) and len(par) == 2 and type(par[0]) is int and par[0] + 1 == st["gen"]:
            lim = st.get("limit")
            try:
                hw.cas(fp, (par[0], par[1]), st["gen"], max(st["next"], lim + 1 if lim is not None else 0),
                       st["mac"])
            except StateLost:
                cur = hw.get(fp)                        # a mark without an "already recorded" answer (file mark)
                if cur is None or (cur["gen"], cur["mac"]) != (st["gen"], st["mac"]):
                    return                              # the mark moved on: not this file's to finish
        else:
            cur = hw.get(fp)
            if cur is None or not cur["gen"] or (st["gen"], st["mac"]) != (cur["gen"], cur["mac"]):
                return
        before = None
        try:
            with open(self.path) as f:
                main = json.load(f)
            if isinstance(par, list) and [main.get("gen"), main.get("mac")] == par and main.get("mac") == self._mac(main):
                before = main.get("used", {})
        except (OSError, ValueError, AttributeError):
            pass
        os.replace(pend, self.path)
        _fsync_dir(os.path.dirname(self.path))
        if before is not None:
            new = {k: [v.get("purpose", "op"), v.get("maxNonce")] for k, v in st["used"].items()
                   if isinstance(v, dict) and v.get("digest") is None and not v.get("burned") and k not in before}
            if new:
                self._unclaimed_write({**self._unclaimed_read(), **new})

    def _unclaimed_read(self) -> dict:
        try:
            with open(self.path + ".unclaimed") as f:
                u = json.load(f)
            return u if isinstance(u, dict) else {}
        except (OSError, ValueError):
            return {}

    def _unclaimed_write(self, u: dict) -> None:
        p = self.path + ".unclaimed"
        if not u:
            try:
                os.unlink(p)
            except FileNotFoundError:
                pass
            return
        tmp = p + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            _write_all(fd, json.dumps(u).encode())
            _full_fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, p)
        _fsync_dir(os.path.dirname(p))

    def _load(self) -> None:
        if getattr(self, "high_water", None) is not None:
            self.high_water.sync()                      # trust only a durable mark (S2)
        self._roll_forward()
        if not os.path.exists(self.path):
            raise StateLost(f"signer state {self.path} is missing: this tree may have been used. Do not sign from "
                            f"leaf 0; use Signer.recover() (reserved leaves) or the backup root, or Signer.new() "
                            f"only for a tree that has never signed")
        with open(self.path) as f:
            st = json.load(f)
        ver = st.get("version", 1)
        if ver not in (1, 2, 3, 4, 5, 6, 7, 8):
            raise ValueError(f"unknown signer state version {ver}")
        if (ver == self.VERSION_JOINT) != self.key.joint or (st.get("saltMode") == "joint") != self.key.joint:
            raise ModeMismatch(f"{self.path}: salt mode of the file (version {ver}, saltMode {st.get('saltMode')!r}) "
                               f"and of the key (joint={self.key.joint}) differ: refusing to use it")
        if (ver == self.VERSION_FMT7) != (self.key.fmt == FMT7) or st.get("fmt", FMT) != self.key.fmt:
            raise ModeMismatch(f"{self.path}: signature format of the file (version {ver}, fmt {st.get('fmt', FMT)!r}) "
                               f"and of the key ({self.key.fmt}) differ: refusing to use it")
        hw = getattr(self, "high_water", None)
        if hw is not None and (ver < 6 or not st.get("marked")) and hw.get(KeyLedger.fingerprint(self.key)) is not None:
            # the mark knows this key, so this unmarked / old-format file is not its current state (fresh review F1)
            raise StateLost(f"{self.path} is not the current state of this key (the high-water mark has a record for "
                            f"it and this file is unmarked or in an old format): do not sign. Use Signer.recover() "
                            f"with a NEW state path, or the backup root")
        if ver < 6 and not getattr(self, "legacy", False):
            raise LegacyFormat(f"{self.path}: state format {ver} ({'no write counter' if ver == 5 else 'no MAC' if ver == 4 else 'no MAC, no key binding'}); "
                               f"old formats are not migrated: rotate to a new key (tests may pass legacy=True)")
        if ver >= 5 and st.get("mac") != self._mac(st):
            raise StateLost(f"{self.path}: state MAC does not match (edited or corrupted): do not sign; use "
                            f"Signer.recover() or the backup root")
        k = self.key
        for fld, want in (("root", k.root.hex()), ("pubSeed", k.pub_seed.hex()), ("h", k.h),
                          ("saltPrf", k.salt_prf), ("target", k.target)):
            if fld in st and st[fld] != want:
                raise ValueError(f"{self.path} belongs to another key ({fld} differs): refusing to use it")
        if st.get("target", TARGET) != k.target:        # states written before the target was recorded are 560
            raise ValueError(f"{self.path} was written for WOTS+C target {st.get('target', TARGET)}, this key's target "
                             f"is {k.target}: refusing to use it (audit 2026-12-06 signer F-1)")
        nxt, mode, reserve = st["next"], st.get("mode", "normal"), st.get("reserve", RESERVE)
        cap = 1 << k.h
        if mode not in ("normal", "recovery"):
            raise ValueError(f"bad signer mode {mode!r}")
        if type(reserve) is not int or not (reserve == 0 or 2 <= reserve <= 4) or reserve >= cap // 2:
            raise ValueError(f"bad reserve {reserve!r}")
        if type(nxt) is not int or not 0 <= nxt <= cap:
            raise ValueError(f"bad next {nxt!r}")
        if mode == "recovery" and nxt < cap - reserve:
            raise ValueError("recovery state below the reserved leaves")
        used = {}
        for key_, v in st["used"].items():
            lf = int(key_)
            if not 0 <= lf < nxt:
                raise ValueError(f"used leaf {lf} is not below next {nxt}: corrupt state")
            if v is None:                                  # format 1/2: allocated, unsigned
                v = {"digest": None, "salt": None}
            elif isinstance(v, str):                       # format 1: digest only
                v = {"digest": v, "salt": None}
            used[lf] = {"digest": v.get("digest"), "salt": v.get("salt"), "maxNonce": v.get("maxNonce", lf),
                        "purpose": v.get("purpose", "op")}
            if v.get("burned"):
                used[lf]["burned"] = True
            if self.key.joint:
                if used[lf]["digest"] is not None and (type(used[lf]["salt"]) is not int or not isinstance(v.get("host"), str)):
                    raise ValueError(f"leaf {lf}: a joint-salt record without its salt or host share: corrupt state")
                if v.get("host") is not None:
                    used[lf]["host"] = v["host"]
        gen, marked = st.get("gen", 0), bool(st.get("marked", False))
        if type(gen) is not int or gen < 0 or (marked and gen < 1):
            raise ValueError(f"bad gen {gen!r}")
        if marked and hw is None:
            raise StateLost(f"{self.path} was written with a high-water mark: open it with the same mark "
                            f"(without it a copy or a rolled-back file cannot be told apart)")
        if hw is not None and not marked:                  # rev4 round 3 A1, B1
            raise ModeMismatch(f"{self.path} was written without a high-water mark (unprotected test key): whether a "
                               f"key is protected by a mark is fixed when the key is created. Rotate to a new key "
                               f"created with a ledger and a mark")
        if hw is not None:                                 # both modes (rev4 F4)
            cur = hw.get(KeyLedger.fingerprint(k))
            have = None if cur is None or not cur["gen"] else (cur["gen"], cur["mac"])
            want = (gen, st.get("mac"))                  # marked here (an unmarked file was refused above)
            if cur is not None and cur.get("mac") == RETIRED_MAC:
                raise StateLost(f"{self.path}: this key was retired (KeyLedger.retire sealed its high-water record): "
                                f"it must never sign again. Do not recover it; use the backup root or a new key")
            if have != want or (cur is not None and nxt < cur["next"] and mode == "normal"):
                raise StateLost(f"{self.path}: does not match the high-water mark (file {want}, mark {have}): an old "
                                f"copy, a snapshot, a clone that lost the race, or a rolled-back file; do not sign. "
                                f"If the mark is intact use Signer.recover() with a NEW state path; if the mark itself was lost or "
                                f"recreated, use the backup root (recovery cannot be trusted without it)")
        limit = st.get("limit")
        if limit is not None and (type(limit) is not int or mode != "recovery" or not cap - reserve <= limit < cap):
            raise ValueError(f"bad recovery limit {limit!r}")
        self.next, self.mode, self.reserve, self.used, self.limit = nxt, mode, reserve, used, limit
        self.gen, self.marked, self.cur_mac = gen, marked, st.get("mac")
        b = st.get("bind")
        if b is not None and not KeyLedger._bind_ok(b):
            raise ValueError(f"{self.path}: bad chain / account binding {b!r}")
        self.binding = None if b is None else KeyLedger._bind_norm(b)

    @contextlib.contextmanager
    def _locked(self):
        with Signer._tlock:
            fd = os.open(_lock_path(self.path), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                self._load()
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

    def _persist(self, nxt: int, used: dict) -> None:
        """_persist_locked under the mark's own lock. Two processes can both think they hold the state lock if its side
        file was deleted (review round 3, R3-4); sharing one `.pending`, the winner of the compare-and-swap could
        then rename the loser's bytes into place and leave a state no mark matches. With a file mark this lock is on
        the mark itself and closes that; remote marks lock a side file of their own."""
        hw = getattr(self, "high_water", None)
        with (hw.locked() if hw is not None else contextlib.nullcontext()):
            self._persist_locked(nxt, used)

    def _persist_locked(self, nxt: int, used: dict) -> None:
        """Write (nxt, used) durably, then apply it in memory. Order (SIGNER-SPEC 5.4): write and fsync
        `<state>.pending`; compare-and-swap the high-water mark to the new (gen, mac); rename. A failure before
        the compare-and-swap is attempted changes nothing. Once it was attempted the pending file is kept and the
        next open finishes it (_roll_forward: re-sends the same compare-and-swap if the mark still holds its parent,
        then renames); a pending the mark has moved past is left alone and the next write overwrites it."""
        hw = getattr(self, "high_water", None)
        marked = self.marked or hw is not None
        gen = self.gen + 1
        d = os.path.dirname(self.path)
        tmp = self.path + ".pending"
        cas_tried = False
        try:
            st = {"version": self._ver, "root": self.key.root.hex(), "pubSeed": self.key.pub_seed.hex(),
                  "h": self.key.h, "saltPrf": self.key.salt_prf, "target": self.key.target, "mode": self.mode, "reserve": self.reserve, "next": nxt,
                  "limit": self.limit, "gen": gen, "marked": marked, "used": {str(k): v for k, v in used.items()},
                  "parent": [self.gen, self.cur_mac] if self.marked and self.gen else None}
            if getattr(self, "binding", None) is not None:
                st["bind"] = dict(self.binding)
            if self.key.joint:
                st["saltMode"] = "joint"
            if self.key.fmt != FMT:
                st["fmt"] = self.key.fmt
            st["mac"] = self._mac(st)
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.fchmod(fd, 0o600)                    # a pre-existing pending keeps its mode otherwise (B-F7)
                _write_all(fd, json.dumps(st).encode())
                _full_fsync(fd)
            finally:
                os.close(fd)
            _fsync_dir(d)                       # the pending file exists durably before the mark moves (re-review S1)
            if hw is not None:
                cas_tried = True
                hw.cas(KeyLedger.fingerprint(self.key), tuple(st["parent"]) if st["parent"] else None, gen,
                       max(nxt, self.limit + 1 if self.limit is not None else 0), st["mac"])
            os.replace(tmp, self.path)
        except BaseException:
            if not cas_tried:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
            raise
        _fsync_dir(d)
        self.next, self.used, self.gen, self.marked, self.cur_mac = nxt, used, gen, marked, st["mac"]

    def _mac(self, st: dict) -> str:
        """Integrity of the state file (SIGNER-SPEC 3.4a): keyed by the sk_seed, over every field but "mac".
        Catches edits and corruption; not rollback (a whole old file has a valid MAC: see high_water)."""
        body = json.dumps({k: v for k, v in st.items() if k != "mac"}, sort_keys=True, separators=(",", ":"))
        return keccak(keccak(b"TAPEOUT-PQ-STATE-MAC-v1" + self.key.sk_seed) + body.encode()).hex()

    # ---- construction
    @staticmethod
    @contextlib.contextmanager
    def _path_lock(path: str):
        with Signer._tlock:
            fd = os.open(_lock_path(path), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

    @classmethod
    def _create(cls, key: WotsKey, path: str, st: dict, high_water: "FileHighWater | None" = None,
                takeover: tuple | None = None, held: bool = False) -> "Signer":
        """New state file. Without takeover the key must have no high-water entry yet (a key that ever wrote
        cannot start again at leaf 0); recover() passes takeover = the entry it read, so its write supersedes
        every older state file of the key, normal or recovery (rev4 F5)."""
        _require("Signer._create", False, None, high_water, key)
        s = cls.__new__(cls)
        path = os.path.realpath(path)
        s.key, s.path, s.high_water, s.legacy = key, path, high_water, False
        s.gen, s.marked, s.cur_mac = (takeover[0], True, takeover[1]) if takeover else (0, False, None)
        with (contextlib.nullcontext() if held else cls._path_lock(path)):
            if os.path.exists(path):
                raise FileExistsError(f"{path} exists; refusing to overwrite signer state")
            if os.path.exists(path + ".pending"):        # audit round 2, B-F3: never truncate another key's state
                try:
                    with open(path + ".pending") as f:
                        other = json.load(f)
                    mine = other.get("root") == key.root.hex() and other.get("pubSeed") == key.pub_seed.hex()
                except (OSError, ValueError, AttributeError):
                    mine = False
                if not mine:
                    raise FileExistsError(f"{path}.pending belongs to another key (or is unreadable): it may be that "
                                          f"key's newest state; choose another path and leave that file alone")
            if high_water is not None and takeover is None and \
                    high_water.get(KeyLedger.fingerprint(key)) is not None:
                raise StateLost("this key already has a high-water record: it has signed before and must not "
                                "start again at leaf 0; use Signer.recover() or the backup root")
            s.mode, s.reserve, s.limit = st["mode"], st["reserve"], st.get("limit")
            s.binding = st.get("bind")
            s._persist(st["next"], {})
        return s

    @staticmethod
    def _check_reserve(key: WotsKey, reserve: int) -> None:
        if type(reserve) is not int or not (reserve == 0 or 2 <= reserve <= 4) or reserve >= (1 << key.h) // 2:
            raise ValueError("reserve must be 0 or 2..4 and below half the tree")

    @classmethod
    def new(cls, key: WotsKey, path: str, reserve: int = RESERVE, ledger: "KeyLedger | None" = None,
            role: str = "primary", high_water: "FileHighWater | None" = None) -> "Signer":
        """State for a tree that has NEVER signed. reserve = 2..4 for a primary tree, 0 for a backup tree (it
        signs recoveries only). Record the reserve with the key: Signer.recover() needs the same value.
        ledger: the wallet's KeyLedger; the key is registered there first and refused (KeyReuse) if its secret
        material or pub_seed was ever registered before (SIGNER-SPEC 2.2a). Without a ledger a warning is issued."""
        _require("Signer.new", True, ledger, high_water, key)
        cls._check_reserve(key, reserve)
        if not key.salt_prf:
            import warnings
            warnings.warn(LedgerUnchecked("key without salt_prf (predictable salt start): test keys only; production "
                                          "keys must use WotsKey.generate() (SIGNER-SPEC 2.3)"))
        if ledger is None:
            import warnings
            warnings.warn(LedgerUnchecked("Signer.new without a KeyLedger: reuse of this key's secret material under "
                                          "another root (e.g. a subtree of a used tree) would not be detected"))
        elif (r_ := ledger.retired(key)) is not None:
            raise KeyReuse(f"this key was retired ({r_.get('reason', 'no reason recorded')}): it must never sign. "
                           f"Generate a fresh key with WotsKey.generate()")
        elif high_water is not None and (sg := cls._resume_new(key, path, reserve, ledger, role, high_water)):
            return sg
        elif os.path.exists(path):
            raise FileExistsError(f"{path} exists; refusing to overwrite signer state")
        elif high_water is not None and high_water.get(KeyLedger.fingerprint(key)) is not None:
            raise StateLost("this key already has a high-water record: it has written state before and must not "
                            "start again at leaf 0. If a state file for it exists, open it with Signer(); otherwise "
                            "use Signer.recover() with a NEW state path, or the backup root")
        elif ledger.find(key) is not None:
            ledger.register(key, role, reserve, marked=high_water is not None)   # raises KeyReuse with details
        # after _resume_new above, which only finishes an interrupted new() of a key that never signed (pq/keyfile.py)
        if getattr(key, "imported", False):
            raise KeyReuse("this key was read from a file, so it may have signed: open its state file with Signer(), or use "
                           "Signer.recover() if that is lost. For a new account generate a new key")
        # the state (and its mark record) first, then the ledger line: a crash in between leaves a usable state
        # whose ledger entry is missing (recover() then refuses: fail-closed), never a ledger entry for a key that
        # cannot be opened (fresh review F8)
        sg = cls._create(key, path, {"next": 0, "mode": "normal", "reserve": reserve}, high_water)
        if ledger is not None:
            try:
                ledger.register(key, role, reserve, marked=high_water is not None)
            except OSError as e:
                raise OSError(f"state {path} was created but the ledger entry could not be written ({e}); fix the "
                              f"ledger and run Signer.new again with the same arguments to finish (do not sign "
                              f"with this key before that: it could not be recovered)") from e
        return sg

    @classmethod
    def _resume_new(cls, key, path, reserve, ledger, role, high_water):
        """new() was cut off after the state and its mark record were written but before the ledger line
        (re-review N3). If the state at `path` (or its pending file) is exactly the never-used state new() writes
        (gen 1, next 0, nothing allocated) and the ledger lacks the key, finish the registration.
        Audit round 2, B-F2 (accepted, fail-closed): if that half-created key is opened with Signer() and signs
        before new() is re-run, it can no longer be registered here, and recover() refuses it (not in the ledger),
        so its reserved leaves are lost and only the backup root is left. Registering a USED state is not done on
        purpose: a ledger that lacks the key may be a lost or rolled-back ledger, and a fresh entry would restart the
        recovery count over reserved leaves earlier recoveries already used. Re-run new() before signing."""
        if ledger is None or ledger.find(key) is not None:
            return None
        if not (os.path.exists(path) or os.path.exists(path + ".pending")):
            return None
        try:
            sg = cls(key, path, high_water=high_water)
        except (StateLost, ModeMismatch, LegacyFormat, ValueError):
            return None
        if sg.gen != 1 or sg.next != 0 or sg.used or sg.mode != "normal" or sg.reserve != reserve:
            return None
        ledger.register(key, role, reserve, marked=True)
        return sg

    @classmethod
    def recover(cls, key: WotsKey, path: str, chain_nonce: int, reserve: int,
                ledger: "KeyLedger | None" = None, high_water: "FileHighWater | None" = None) -> "Signer":
        """Recovery mode after a lost state: a NEW state file that hands out reserved leaves only, for an account
        self-call to rotate or multicall. chain_nonce is the account's on-chain nonce for this tree; reserve MUST
        be the value the tree was created with (a larger one would hand out normal leaves that may have signed).
        Each reserved leaf may serve one recovery, ever, over the life of the key: never run recover() twice for
        one tree, and never while another state file for this tree may still be in use. The safe next step is
        a rotation to a new tree."""
        _require("Signer.recover", True, ledger, high_water, key)
        cls._check_reserve(key, reserve)
        if reserve < 2:
            raise ValueError("this tree has no reserved leaves; use the backup root")
        import warnings
        cap = 1 << key.h
        first = cap - reserve
        if os.path.exists(path):                        # cheap checks BEFORE a recovery is counted (rev4 L1)
            # 2026-12-23 (scripts/lying_witness_selftest.py): a rerun that finished an interrupted recovery can
            # still raise a network error from the read that follows; the state is then in place, and the caller,
            # told earlier to "run recover() again with the same path", lands here. Say what to do (message only)
            raise FileExistsError(f"{path} exists; refusing to overwrite signer state. Nothing was counted now. If "
                                  f"it is this key's recovery state (an earlier Signer.recover() onto this path put "
                                  f"it in place, even if that call then reported a network error), open it with "
                                  f"Signer()")
        d = os.path.dirname(os.path.realpath(path))
        if not _dir_usable(d):                                    # rev4 r2 M2, final review F1
            raise FileNotFoundError(f"cannot create {path}: directory missing or not writable")
        fp = KeyLedger.fingerprint(key)
        unsettled = getattr(high_water, "unsettled", None)     # remote marks only (pq/remote_hw.py, re-review N1):
        if unsettled is not None:                               # an unanswered write of ANOTHER state file is not
            unsettled(fp, os.path.realpath(path) + ".pending")  # silently re-sent by a recovery onto a new path
        if high_water is not None and not (os.access(high_water.path, os.W_OK)
                                           and _dir_usable(os.path.dirname(high_water.path))):
            raise PermissionError(f"high-water file {high_water.path} is not writable: fix that before recovering "
                                  f"(a recovery that fails after it is counted costs a reserved leaf)")
        if ledger is not None and not (os.access(ledger.path, os.W_OK) and _dir_usable(os.path.dirname(ledger.path))):
            raise PermissionError(f"ledger {ledger.path} is not writable: fix that before recovering")
        if ledger is not None and (r_ := ledger.retired(key)) is not None:
            raise KeyReuse(f"this key was retired ({r_.get('reason', 'no reason recorded')}): it must never sign, "
                           f"not even a recovery; use the backup root")
        if ledger is not None:
            e = ledger.exact(key)
            if e is None:
                raise KeyReuse("this exact key (secret material, pub_seed, root, height) is not in the ledger: "
                               "cannot tell how many recoveries it already had; use the backup root")
            if e.get("reserve") is None:                         # rev4 r2 M5
                raise ValueError("the ledger entry has no recorded reserve: cannot tell which leaves are reserved; "
                                 "use the backup root")
            if e["reserve"] != reserve:
                raise ValueError(f"reserve {reserve} differs from the {e['reserve']} this key was created with "
                                 f"(rev4 F7): a larger one would hand out normal leaves that may have signed")
            known = high_water is not None and high_water.get(fp) is not None   # fresh review F2: the mark wins
            if not e.get("marked") and high_water is not None and not known:   # rev4 round 4 R1, R2
                raise ModeMismatch("this key was created without a high-water mark; a mark given only to recover() "
                                   "would protect the recovery file but not the old normal file. Recover without "
                                   "the mark, or use the backup root")
            if e.get("marked") and (high_water is None or high_water.get(fp) is None):
                raise StateLost("this key was protected by a high-water mark and its record is missing (mark lost or "
                                "not given): the leaves the lost state used are unknown, so no reserved leaf can be "
                                "trusted (rev4 r2 M1). Use the backup root")
        else:
            warnings.warn(LedgerUnchecked("Signer.recover without a KeyLedger: a second recovery of this key (e.g. "
                                          "after the first one's rotate did not land) could sign a second digest on "
                                          "the same reserved leaf (SIGNER-SPEC 5.2a)"))
        if high_water is None:
            warnings.warn(RollbackUnchecked("Signer.recover without the high-water mark: a reserved leaf the lost "
                                            "state already used (e.g. a rotate fallback) would be handed out again "
                                            "(rev4 F1); SIGNER-SPEC 5.4 requires the mark"))

        if ledger is not None and high_water is not None:
            # an earlier recovery that was counted but whose takeover write did not land (quorum lost between the
            # count and the write, a crash, a disk error) left `<its path>.pending`, a child of the mark's head:
            # recover() on THAT path finishes it with the leaf already counted. A different path would count the
            # next reserved leaf and orphan the first, so refuse it (2026-12-07, recovery count order)
            last = ledger.last_recovery(key)
            lp = last.get("path") if last else None
            lp = os.path.realpath(lp) if isinstance(lp, str) and lp else None   # resolved now, like `path` (review 1, 4)
            if lp and lp != os.path.realpath(path) and not os.path.exists(lp) and os.path.exists(lp + ".pending") \
                    and cls._finishable_recovery(key, lp + ".pending", high_water.get(fp), last.get("leaf")):
                raise RecoveryInFlight(f"recovery of this key on {lp} (reserved leaf {last.get('leaf')}) was counted "
                                       f"and its takeover write did not land; run Signer.recover() again with path "
                                       f"{lp} to finish it. Nothing was counted or signed now. Only if that path can "
                                       f"never be written again: delete {lp}.pending to give that leaf up; the next "
                                       f"recovery then takes the next reserved leaf")

        def pick(k: int, floor: int, cur: dict | None) -> int:
            # never hand a recorded recovery leaf out again, even if the mark says no state reached it: the ledger
            # floor must hold on its own when the mark loses a line (third review F1: a mark rolled back, or a mark
            # line whose fsync failed and was then lost, let a re-issued leaf sign twice). A failed recover() costs a
            # reserved leaf; the checks below run first so the common failures cost nothing.
            leaf = max(first + k, floor, cur["next"] if cur else 0)   # never below anything ever handed out
            if leaf >= cap:
                raise StateLost("no reserved leaf is left that was never handed out: use the backup root")
            if chain_nonce > leaf:
                raise StateLost(f"on-chain nonce {chain_nonce} is past reserved leaf {leaf}: a reserved leaf was "
                                f"already used (an earlier recovery). Use the backup root")
            return leaf

        path = os.path.realpath(path)                   # _persist names the pending after the real path
        if not os.path.exists(path) and os.path.exists(path + ".pending"):
            # an earlier recover() onto this path got past the mark but not the rename (re-review N2): finish it
            # (Signer() takes the path lock itself and rolls forward, or raises StateLost)
            try:
                sg = cls(key, path, chain_nonce, high_water=high_water)
            except StateLost:
                if os.path.exists(path):
                    raise
                # not the mark's current state, so it can never be rolled forward: clear it (third review F3)
                with cls._path_lock(path):
                    probe = cls.__new__(cls)
                    probe.key, probe.path, probe.high_water = key, os.path.realpath(path), high_water
                    probe._roll_forward()               # re-checked under the lock: a matching pending is kept
                    if os.path.exists(path):
                        raise FileExistsError(f"{path} now holds this key's current state: open it with Signer()")
                    try:
                        with open(path + ".pending") as f:
                            other = json.load(f)
                        mine = other.get("root") == key.root.hex() and other.get("pubSeed") == key.pub_seed.hex()
                    except (OSError, ValueError, AttributeError):
                        mine = False
                    if not mine:                        # final review F3: never delete another key's state
                        raise FileExistsError(f"{path}.pending belongs to another key (or is unreadable): choose "
                                              f"a new path for this recovery and leave that file alone")
                    try:
                        os.unlink(path + ".pending")
                    except FileNotFoundError:
                        pass
            else:
                if sg.mode != "recovery":
                    raise FileExistsError(f"{path}.pending was this key's interrupted NORMAL state and is now "
                                          f"finished at {path}: open it with Signer() instead of recovering (a "
                                          f"recovery would cost a reserved leaf and retire that state)")
                lb = ledger.binding(key) if ledger is not None else None
                # pending written before the ledger was bound (F2), or before the ledger binding was narrowed
                # (review 2026-12-09 #4)
                if lb is not None and sg.binding != lb and (sg.binding is None or KeyLedger._bind_narrows(sg.binding, lb)):
                    sg.bind(lb["chainId"], lb["account"], epoch=lb.get("epoch"), entry_point=lb.get("entryPoint"),
                            backup_epoch=lb.get("backupEpoch"))
                if sg.limit is not None and chain_nonce > sg.limit:
                    raise StateLost(f"on-chain nonce {chain_nonce} is past this resumed recovery's leaf {sg.limit}: "
                                    f"that leaf was used; run recover() with a NEW path, or use the backup root")
                return sg
        # lock order everywhere: state file, then mark (rev4 r2 M6); _create is told the state lock is held
        with cls._path_lock(path):
            if os.path.exists(path) or os.path.exists(path + ".pending"):
                # review round 3, R3-3: a concurrent recover() onto this path got here first (the checks above ran
                # before the lock). Refuse BEFORE a reserved leaf is counted
                raise FileExistsError(f"{path}: another recovery is using this path; open it with Signer(), or call "
                                      f"recover() with the same path again to finish an interrupted one")
            cls._probe_write(path)                      # fallible local I/O before a reserved leaf is counted
            if high_water is None:
                cur = None
                if ledger is not None:
                    pick(*ledger.recovery_floor(key), None)
                    leaf = ledger.start_recovery(key, reserve, lambda k, f: pick(k, f, None), path)
                else:
                    leaf = pick(0, 0, None)
                return cls._create(key, path, {"next": leaf, "mode": "recovery", "reserve": reserve,
                                               "limit": leaf if ledger is not None else None,
                                               "bind": ledger.binding(key) if ledger is not None else None}, held=True)
            with high_water.locked():                   # the mark cannot move between reading it and the takeover
                cur = high_water.get(fp)
                if ledger is not None:
                    pick(*ledger.recovery_floor(key), cur)
                    leaf = ledger.start_recovery(key, reserve, lambda k, f: pick(k, f, cur), path)
                else:
                    leaf = pick(0, 0, cur)
                return cls._create(key, path, {"next": leaf, "mode": "recovery", "reserve": reserve, "limit": leaf,
                                               "bind": ledger.binding(key) if ledger is not None else None},
                                   high_water, takeover=(cur["gen"], cur["mac"]) if cur and cur["gen"] else (0, None),
                                   held=True)

    @staticmethod
    def _probe_write(path: str) -> None:
        """Audit round 2, B-F5: recover() counts a reserved leaf in the ledger BEFORE it writes the new state, so a
        transient write error (full disk, I/O error) used to cost a leaf each time. Write, full-fsync and remove a
        state-sized file in the same directory first: most such errors now surface here, before anything is counted.
        (A failure after the count still costs the leaf, by design: better a lost leaf than a reused one.)"""
        probe = path + ".probe"
        fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            _write_all(fd, b"\0" * 65536)
            _full_fsync(fd)
        finally:
            os.close(fd)
            try:
                os.unlink(probe)
            except FileNotFoundError:
                pass
        _fsync_dir(os.path.dirname(path))

    def bind(self, chain_id: int, account: str, ledger: "KeyLedger | None" = None, rebind: bool = False,
             epoch: int | None = None, entry_point: str | None = None, backup_epoch: int | None = None) -> None:
        """Bind this key to one account on one chain (self-review 2026-12-06 F-4). From then on every operation
        given to sign(op=...) for a new digest must name this chain id and account, or BindingMismatch is raised
        before anything is recorded. Pass the wallet's ledger: the binding is recorded there FIRST, and recover()
        copies it into the recovery state (whose reserved leaf is what F-4 is about). Idempotent: running it again
        completes whichever half is missing. A different binding is refused unless rebind=True: a binding only
        refuses operations, so correcting a mistyped one cannot make a leaf sign twice (binding review F1).
        epoch / backup_epoch / entry_point (2026-12-09, optional): the account epoch a primary key serves, or the
        backup epoch a backup key serves (exclusive: a root serves one of them), and the EntryPoint the account
        trusts; once set, an operation naming another one is refused (a direct call names no EntryPoint). Adding
        them to a binding that lacks them only narrows it, so it needs no rebind."""
        raw = {"chainId": chain_id, "account": account, "epoch": epoch, "backupEpoch": backup_epoch,
               "entryPoint": entry_point}
        if not KeyLedger._bind_ok(raw):
            raise ValueError(f"bad binding {raw!r} (epoch and backup_epoch are exclusive)")
        want = KeyLedger._bind_norm(raw)
        with self._locked():                             # review #3: the state's verdict first, then ledger, state
            if self.binding is not None and self.binding != want and not rebind \
                    and not KeyLedger._bind_narrows(self.binding, want):
                raise BindingMismatch(f"this state is bound to {self.binding}, not {want}. If that binding is "
                                      f"wrong, bind again with rebind=True")
        if ledger is not None:
            ledger.bind(self.key, chain_id, account, rebind=rebind, epoch=epoch, entry_point=entry_point,
                        backup_epoch=backup_epoch)     # first: a recovery inherits it (review F2)
        elif self.reserve:
            import warnings
            warnings.warn(BindingUnchecked("bind() without the ledger: a recovery state of this key will not be "
                                           "bound (pass ledger=)"))
        with self._locked():
            if self.binding == want:
                return
            if self.binding is not None and not rebind and not KeyLedger._bind_narrows(self.binding, want):
                raise BindingMismatch(f"this state is bound to {self.binding}, not {want}. If that binding is "
                                      f"wrong, bind again with rebind=True")
            old, self.binding = self.binding, want
            try:
                self._persist(self.next, self.used)
            except BaseException:
                self.binding = old
                raise

    def _check_binding(self, op, m: bytes, restricted: bool, leaf: int, max_nonce: int) -> None:
        if op.digest() != m:
            raise BindingMismatch("the operation's fields do not give this digest: nothing signed")
        # 2026-12-09: on every leaf, not only reserved ones and replacements. The account verifies the proof at
        # the leaf the operation names, so an operation naming another leaf fails on chain: a dead signature that
        # still spends this leaf
        if getattr(op, "leaf", None) != leaf:
            raise BindingMismatch(f"the operation names leaf {getattr(op, 'leaf', None)}, but it is signed on leaf "
                                  f"{leaf}: nothing recorded or signed")
        if hasattr(op, "max_nonce") and op.max_nonce != max_nonce:
            raise BindingMismatch(f"the operation's maxNonce {op.max_nonce} differs from the {max_nonce} recorded "
                                  f"for leaf {leaf}: nothing recorded or signed")
        if getattr(op, "ABI", "v5") in ("v6", "v7"):
            # ext_verifier (2026-12-14): set only by pq.hybrid.HybridSigner, whose WOTS tree is the inner half of a
            # combined key behind that verifier; the plain signer keeps it None, so only ZERO is accepted
            want = getattr(self, "ext_verifier", None)
            want = 0 if want is None else int(want, 16)
            for f_ in ("verifier", "backup_verifier"):
                v = getattr(op, f_, None)
                if v is not None and (not _is_addr(v) or int(v, 16) != want):
                    raise BindingMismatch(f"the operation names verifier {v}, but this key signs for verifier "
                                          f"{want:#042x}: the account would reject it (nothing signed)")
        b = self.binding
        if b is None:
            if restricted:
                import warnings
                warnings.warn(BindingUnchecked("signing a restricted leaf with a key that is not bound to a chain and "
                                               "account (Signer.bind): a wrong chain id or account would waste it"))
            return
        cid, acct = getattr(op, "chain_id", None), getattr(op, "account", None)
        if cid != b["chainId"] or not isinstance(acct, str) or acct.lower() != b["account"]:
            raise BindingMismatch(f"operation for chain {cid} account {acct}, but this key is bound to chain "
                                  f"{b['chainId']} account {b['account']}: nothing recorded or signed")
        for f, attr in (("epoch", "epoch"), ("backupEpoch", "backup_epoch")):   # review #5: kept apart
            if f in b and getattr(op, attr, None) != b[f]:
                raise BindingMismatch(f"operation with {attr} {getattr(op, attr, None)}, but this key is bound to "
                                      f"{f} {b[f]}: nothing recorded or signed")
        if "entryPoint" in b and hasattr(op, "entry_point"):   # a direct call names no EntryPoint
            ep_ = op.entry_point
            if not isinstance(ep_, str) or ep_.lower() != b["entryPoint"]:
                raise BindingMismatch(f"UserOperation for EntryPoint {ep_}, but this key is bound to "
                                      f"{b['entryPoint']}: nothing recorded or signed")

    @classmethod
    def _finishable_recovery(cls, key: WotsKey, pend: str, cur: dict | None, leaf) -> bool:
        """`pend` is this key's recovery state for `leaf` (valid MAC), and either written on top of the mark's head
        `cur` or already recorded by it (the takeover landed but the rename did not; review 2)."""
        try:
            with open(pend) as f:
                st = json.load(f)
            probe = cls.__new__(cls)
            probe.key = key
            par = st.get("parent")
            return (isinstance(st, dict) and st.get("version") == probe._ver and st.get("mac") == probe._mac(st)
                    and st.get("mode") == "recovery" and st.get("limit") == leaf and cur is not None
                    and ((isinstance(par, list) and par == [cur["gen"], cur["mac"]])
                         or [st.get("gen"), st.get("mac")] == [cur["gen"], cur["mac"]]))
        except (FileNotFoundError, ValueError, AttributeError, TypeError, KeyError):
            return False                                # other I/O errors propagate: "unreadable now" is not "nothing to
                                                        # finish" (it cost a second reserved leaf; review round 3, R3-6)

    # ---- bookkeeping
    @property
    def first_reserved(self) -> int:
        return (1 << self.key.h) - self.reserve

    def status(self) -> dict:
        cap = self.first_reserved
        frac = min(self.next, cap) / cap
        if self.mode == "recovery":
            level = "recovery"
        elif self.next >= cap:
            level = "reserve-only"
        elif frac >= self.WARN_ROTATE:
            level = "rotate"
        elif frac >= self.WARN_PREPARE:
            level = "prepare-next-tree"
        else:
            level = "ok"
        return {"level": level, "next": self.next, "normalLeaves": cap, "reserved": self.reserve,
                "usedFraction": round(frac, 3)}

    def _take(self, leaf: int, purpose: str, max_nonce: int) -> int:
        if leaf in self.used or leaf < self.next:
            raise LeafReuse(f"leaf {leaf} is already allocated")
        used = dict(self.used)
        used[leaf] = {"digest": None, "salt": None, "maxNonce": max_nonce, "purpose": purpose}
        self._persist(leaf + 1, used)
        return leaf

    def allocate(self, purpose: str = "op") -> int:
        """Reserve the next fresh leaf (persisted). purpose: "op" (any operation, normal leaves only), "pop" (leaf
        0 of a new tree, proof of possession), "rotate" / "rescue" (may fall back to a reserved leaf).
        The digest that uses it must be built with this leaf index and maxNonce = leaf."""
        with self._locked():
            again = self._again(purpose, None)
            return again if again is not None else self._allocate(purpose, None)

    def _again(self, purpose: str, max_nonce: int | None) -> int | None:
        """A leaf that an interrupted allocate() / replace() wrote and that _roll_forward finished (any call, any process):
        its caller never got the number, so the retry gets it back instead of a new leaf (N2 fix review F4).
        Only an unsigned leaf with the same purpose and maxNonce; each is handed back once (`<state>.unclaimed`)."""
        u = self._unclaimed_read()
        if not u:
            return None
        live = {}
        for k, v in u.items():
            try:
                lf = int(k)
            except ValueError:
                continue
            rec = self.used.get(lf)
            if rec is not None and rec["digest"] is None and not rec.get("burned") and isinstance(v, list) \
                    and len(v) == 2:
                live[k] = v
        hit = None
        for k in sorted(live, key=int):
            pur, mn = live[k]
            if pur == purpose and mn == (int(k) if max_nonce is None else max_nonce):
                hit = int(k)
                del live[k]
                break
        if live != u:
            self._unclaimed_write(live)
        return hit

    def _allocate(self, purpose: str, max_nonce: int | None) -> int:
        import warnings
        leaf, cap = self.next, self.first_reserved
        if leaf >> self.key.h:
            raise LeafReuse("tree exhausted: rotate to a new key")
        if self.limit is not None and leaf > self.limit:
            raise ReserveOnly(f"this recovery may use reserved leaf {self.limit} only (SIGNER-SPEC 5.2a); if its "
                              f"rotate did not land, re-broadcast the same signed operation, or use the backup root")
        if purpose == "pop":
            if leaf != 0 or self.mode != "normal":
                raise LeafReuse("the proof of possession must be leaf 0 of a new tree")
            return self._take(0, "pop", 0)
        if purpose not in ("op", "rotate", "rescue"):
            raise ValueError(f"unknown purpose {purpose}")
        if self.mode == "recovery" or leaf >= cap:
            if purpose == "op":
                raise ReserveOnly(f"only reserved leaves are left ({self.status()['level']}): they sign rotate or "
                                  f"multicall rescue only")
        st = self.status()
        if st["level"] == "prepare-next-tree":
            warnings.warn(LeafWarning(f"{st['next']}/{st['normalLeaves']} leaves used: pre-generate the next tree"))
        elif st["level"] == "rotate":
            warnings.warn(LeafWarning(f"{st['next']}/{st['normalLeaves']} leaves used: rotate to the next tree now"))
        elif st["level"] in ("reserve-only", "recovery"):
            warnings.warn(LeafWarning(f"signing with reserved leaf {leaf} ({purpose}); rotate now"))
        return self._take(leaf, purpose, leaf if max_nonce is None else max_nonce)

    def replace(self, old_leaf: int, purpose: str = "op") -> Tuple[int, int]:
        """Re-sign an operation that was signed on old_leaf but never landed: a new leaf whose operation must use
        maxNonce = min(old_leaf, old maxNonce), so at most one of the chain old -> ... -> new can land.
        Returns (leaf, maxNonce). One write: the new leaf is recorded with its maxNonce."""
        with self._locked():
            old = self.used.get(old_leaf)
            if old is None or old["digest"] is None:
                raise LeafReuse(f"leaf {old_leaf} has not signed anything; nothing to replace")
            mn = min(old_leaf, old["maxNonce"])
            again = self._again(purpose, mn)
            return (again if again is not None else self._allocate(purpose, mn)), mn

    def sign(self, leaf: int, m: bytes, op=None) -> Tuple[int, List[bytes], List[bytes]]:
        """Returns (salt, sig, auth). Digest and salt are recorded (fsync) before the signature exists. Re-signing
        the same leaf and digest returns the recorded salt (and so the same signature) without grinding again.
        `op` (an object with .digest(), .leaf, .account, .target, .value, .data, .max_nonce and the class constant
        ABI: pq.account.ExecOp / UserOpIntent for v5, pq.account_v6.ExecOp / UserOpIntent for v6) is required for a
        reserved leaf, a rotate / rescue purpose and a replacement: the signer recomputes the digest from the fields
        and checks the call is what the leaf may sign under that ABI (RESTRICTED_BY_ABI). An op with no ABI
        constant is read as v5; an unknown ABI, or an op that is not a call (a recovery or PoP digest), is refused."""
        with self._locked():
            if self.key.joint:
                raise ModeMismatch("joint-salt key: use joint_commit() and joint_sign(); nothing recorded or signed")
            rec = self._sign_checks(leaf, m, op)
            if rec["digest"] is not None and rec["salt"] is not None:
                salt = rec["salt"]
            elif rec["digest"] is not None and self.key.target != TARGET:
                # format-1 record (legacy files, test mode only): its salt was never recorded, so it is ground again.
                # That is the same salt only under the rule it was signed with, which was the 560 default
                # (audit 2026-12-06 signer F-5): any other target is refused.
                raise LeafReuse(f"leaf {leaf} was signed under an old state format that did not record the salt: "
                                f"re-grinding under target {self.key.target} could publish a second message")
            else:
                salt, _ = self.key.grind(m, leaf)      # first signature, or a format-1 record with no salt yet
                used = dict(self.used)
                used[leaf] = dict(rec, digest=m.hex(), salt=salt)
                self._persist(self.next, used)   # recorded before the signature leaves this function
            return self._release(leaf, m, salt)

    def _sign_checks(self, leaf: int, m: bytes, op) -> dict:
        """Everything sign() checks before it records anything. Caller holds the lock. Returns the leaf's record."""
        if leaf not in self.used:
            raise LeafReuse(f"leaf {leaf} was not allocated by this signer")
        rec = self.used[leaf]
        if rec.get("burned"):
            raise SignatureFault(f"leaf {leaf} is burned (an earlier signature on it failed its self-check)")
        if rec["digest"] is not None and rec["digest"] != m.hex():
            raise LeafReuse(f"leaf {leaf} already signed a different message; sign a new operation instead")
        if op is not None and (getattr(op, "ABI", "v5") == "v7") != (self.key.fmt == FMT7):
            raise ModeMismatch(f"an operation for a {getattr(op, 'ABI', 'v5')} account and a key of signature format "
                               f"{self.key.fmt}: the account would refuse it (nothing recorded or signed)")
        if self.key.fmt == FMT7 and hasattr(op, "nb_pop_kind") and op.nb_pop_kind == 2 and leaf == (1 << self.key.h) - 1:
            raise ReserveOnly(f"leaf {leaf} is the last of this backup key: the account takes it for a swap of the backup "
                              f"only, never for a recovery (V7-SPEC 2)")
        restricted = rec["purpose"] in RESTRICTED or leaf >= self.first_reserved
        if restricted or rec["maxNonce"] != leaf:
            if op is None or op.digest() != m:
                raise ReserveOnly(f"leaf {leaf} ({rec['purpose']}) needs the operation fields, matching the "
                                  f"digest")
            refuse = ReserveOnly(f"reserved leaf {leaf} signs only an account self-call to rotate or "
                                 f"multicall, with value 0")
            sels = RESTRICTED_BY_ABI.get(getattr(op, "ABI", "v5"))
            if restricted and (sels is None or not all(hasattr(op, a) for a in ("account", "target", "data"))):
                raise refuse                 # unknown account ABI, or not a call at all (recovery / PoP digest)
            if getattr(op, "leaf", None) != leaf or getattr(op, "max_nonce", None) != rec["maxNonce"]:
                raise LeafReuse(f"leaf {leaf}: operation must use leaf {leaf} and maxNonce {rec['maxNonce']}")
            if restricted:
                sel = sels.get(rec["purpose"])
                if (op.target.lower() != op.account.lower() or sel is None or op.data[:4] != sel
                        or getattr(op, "value", 0) != 0):
                    raise refuse
                if rec["digest"] is None:
                    _restricted_live(op, rec["purpose"], getattr(op, "ABI", "v5"), refuse)
        if op is not None and rec["digest"] is None:
            self._check_binding(op, m, restricted, leaf, rec["maxNonce"])   # before anything is recorded
        elif op is None and rec["digest"] is None and getattr(self, "binding", None) is not None \
                and rec["purpose"] != "pop":
            # 2026-12-09: a bound key checks chain, account, epoch and EntryPoint from the operation's fields;
            # a bare digest would skip all of that, so it is refused (the proof of possession is not an op)
            raise BindingMismatch(f"this key is bound to {self.binding}: give the operation (sign(..., op=)) "
                                  f"so the binding can be checked; nothing recorded or signed")
        return rec

    def _release(self, leaf: int, m: bytes, salt: int):
        out = self.key.sign_salted(leaf, m, salt)
        # SIGNER-SPEC 3.6: verify before release. A faulty computation would publish chain values for other
        # digits; a later correct re-sign of the same digest would then be a second set on the same leaf.
        if not verify(self.key.pub_seed, self.key.root, leaf, m, out[0], out[1], out[2], target=self.key.target,
                      fmt=self.key.fmt):
            used = dict(self.used)
            used[leaf] = dict(self.used[leaf], burned=True)
            self._persist(self.next, used)
            raise SignatureFault(f"signature on leaf {leaf} failed its self-check: NOT released, leaf burned; "
                                 f"sign the operation again on a new leaf (replace())")
        return out

    def joint_commit(self, leaf: int, m: bytes, op=None) -> bytes:
        """Step 2 of the flip: the commitment to this device's share for (leaf, digest). Runs every check sign()
        runs; writes nothing; the same answer on every retry (the share is a PRF of the seed, leaf and digest)."""
        with self._locked():
            if not self.key.joint:
                raise ModeMismatch("not a joint-salt key: use sign()")
            rec = self._sign_checks(leaf, m, op)
            if rec["digest"] is None and len(m) != 32:
                raise ValueError("digest is 32 bytes")
            return flip_commit(self.key.flip_share(leaf, m))

    def joint_sign(self, leaf: int, m: bytes, host_share: bytes, op=None):
        """Step 4: (device_share, salt, sig, auth). Digest, host share and the ONE salt of this leaf are recorded
        (pending, mark, rename) before any of the four exists outside this function. A retry with the same host
        share returns the same four; another host share, or another digest, is refused."""
        with self._locked():
            if not self.key.joint:
                raise ModeMismatch("not a joint-salt key: use sign()")
            if not isinstance(host_share, (bytes, bytearray)) or len(host_share) != 32:
                raise ValueError("host share is 32 bytes")
            rec = self._sign_checks(leaf, m, op)
            d = self.key.flip_share(leaf, m)
            if rec["digest"] is not None:
                if rec.get("host") != bytes(host_share).hex():
                    raise FlipReuse(f"leaf {leaf} already has its flip, with another host share: nothing signed")
                salt = rec["salt"]
            else:
                salt, _ = grind(m, flip_start(d, bytes(host_share), self.key.pub_seed, leaf, m), self.key.target)
                used = dict(self.used)
                used[leaf] = dict(rec, digest=m.hex(), salt=salt, host=bytes(host_share).hex())
                self._persist(self.next, used)
            out = self._release(leaf, m, salt)
            # the host's own test, run here first (as 3.6): a faulted share or start would otherwise release a pair
            # the host must refuse, on a leaf that can then never give a good one
            if self.key.flip_share(leaf, m) != d or \
                    grind(m, flip_start(d, bytes(host_share), self.key.pub_seed, leaf, m), self.key.target)[0] != salt:
                used = dict(self.used)
                used[leaf] = dict(self.used[leaf], burned=True)
                self._persist(self.next, used)
                raise SignatureFault(f"flip on leaf {leaf} failed its self-check: NOT released, leaf burned; sign "
                                     f"the operation again on a new leaf (replace())")
            return (d,) + tuple(out)


def verify_leaf(pub_seed: bytes, leaf: int, m: bytes, salt: int, sig: List[bytes], target: int = TARGET,
                fmt: int = FMT) -> bytes:
    """Leaf public key implied by the signature, or b"" if the salted digits do not sum to `target`."""
    mm = salted(m, salt, _bind(fmt, pub_seed, leaf))
    if digit_sum(mm) != target or len(sig) != LEN or any(len(x) != 32 for x in sig):
        return b""
    ends = b"".join(_chain(pub_seed, leaf, i, s, d, W - 1 - d) for i, (s, d) in enumerate(zip(sig, digits(mm))))
    return keccak(pub_seed + leaf.to_bytes(4, "big") + ends)


def verify(pub_seed: bytes, root: bytes, leaf: int, m: bytes, salt: int, sig: List[bytes], auth: List[bytes],
           target: int = TARGET, fmt: int = FMT) -> bool:
    if any(len(x) != 32 for x in auth) or (1 << len(auth)) <= leaf:
        return False
    nd = verify_leaf(pub_seed, leaf, m, salt, sig, target, fmt)
    if not nd:
        return False
    for l, sib in enumerate(auth):
        pos = leaf >> (l + 1)
        nd = node(pub_seed, l + 1, pos, nd, sib) if (leaf >> l) & 1 == 0 else node(pub_seed, l + 1, pos, sib, nd)
    return nd == root


def grind_stats(n: int = 300, label: bytes = b"TAPEOUT-PQ grind sample ") -> dict:
    """Salt-search tries over n pseudo-random digests (deterministic sample), plus the analytic expectation."""
    tries = [grind(keccak(label + i.to_bytes(4, "big")))[1] for i in range(n)]
    # P(sum of 64 uniform base-16 digits == TARGET), by convolution
    dist = [1]
    for _ in range(LEN):
        nd = [0] * (len(dist) + W - 1)
        for s_, c in enumerate(dist):
            for d in range(W):
                nd[s_ + d] += c
        dist = nd
    p = dist[TARGET] / W ** LEN
    tries.sort()
    return {"n": n, "mean": sum(tries) / n, "median": tries[n // 2], "p95": tries[int(n * 0.95)], "max": tries[-1],
            "analyticMean": 1 / p}


if __name__ == "__main__":
    UNPROTECTED_TEST_MODE = True   # this self-test exercises unprotected test keys too
    import shutil
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from pq import pqvar as PV
    k = WotsKey.test("selftest", 6)
    m = keccak(b"hello")
    salt, s, a = k.sign(5, m)
    assert digit_sum(salted(m, salt)) == TARGET and len(s) == LEN
    assert k.sign(5, m) == (salt, s, a)                                   # deterministic: same (salt, sig)
    assert verify(k.pub_seed, k.root, 5, m, salt, s, a)
    assert not verify(k.pub_seed, k.root, 5, keccak(b"hellp"), salt, s, a)
    assert not verify(k.pub_seed, k.root, 4, m, salt, s, k.auth(4))
    assert not verify(k.pub_seed, k.root, 5, m, salt + 1, s, a)
    nxt = salt + 1
    while digit_sum(salted(m, nxt)) != TARGET:
        nxt += 1
    assert not verify(k.pub_seed, k.root, 5, m, nxt, s, a)               # another salt with the same digit sum
    bad = list(a); bad[2] = bytes([bad[2][0] ^ 1]) + bad[2][1:]
    assert not verify(k.pub_seed, k.root, 5, m, salt, s, bad)
    # leaf level matches src/variants/WotsC.sol's signer (pq/pqvar.py, target 560); Merkle format differs by design
    pv = PV.Key(PV.Params(4, 32, 560, 2), "selftest", tree=False)
    for lf in (0, 5, 63):
        assert pv.leaf_pk(lf) == k.leaf_pk(lf)
    assert pv.sign(5, salted(m, salt)) == s and PV.grind(pv.p, m)[0] == salt
    d = tempfile.mkdtemp()
    try:
        sg = Signer.new(k, os.path.join(d, "st.json"))
        l0 = sg.allocate()
        first = sg.sign(l0, m)
        assert sg.sign(l0, m) == first                   # same message again: same salt and signature
        try:
            sg.sign(l0, keccak(b"other"))
            raise SystemExit("reuse not refused")
        except LeafReuse:
            pass
        sg2 = Signer(k, os.path.join(d, "st.json"))      # state survives a restart
        assert sg2.allocate() == 1
        assert sg2.sign(l0, m) == first                  # after a restart too
        try:
            sg2.sign(l0, keccak(b"other"))
            raise SystemExit("reuse not refused after restart")
        except LeafReuse:
            pass
        st = json.load(open(os.path.join(d, "st.json")))
        assert st["version"] == Signer.VERSION and st["used"][str(l0)] == {"digest": m.hex(), "salt": first[0], "maxNonce": l0,
                                                              "purpose": "op"}
        # re-signing uses the RECORDED salt: with the grind rule swapped out it still returns the same signature
        g = globals()
        real_grind = g["grind"]
        g["grind"] = lambda _m: (_ for _ in ()).throw(AssertionError("grind called on a recorded leaf"))
        try:
            sg3 = Signer(k, os.path.join(d, "st.json"))
            assert sg3.sign(l0, m) == first
        finally:
            g["grind"] = real_grind
        # a recorded salt that does not hit the target is refused, never "fixed" by a new grind
        st["used"][str(l0)]["salt"] = first[0] + 1
        json.dump(st, open(os.path.join(d, "bad.json"), "w"))
        try:                                               # format 6: the edit is caught by the MAC first
            Signer(k, os.path.join(d, "bad.json")).sign(l0, m)
            raise SystemExit("edited salt accepted")
        except StateLost:
            pass
        st["mac"] = sg3._mac(st)                           # even with a valid MAC the salt check refuses it
        json.dump(st, open(os.path.join(d, "bad.json"), "w"))
        try:
            Signer(k, os.path.join(d, "bad.json")).sign(l0, m)
            raise SystemExit("bad recorded salt accepted")
        except ValueError:
            pass
        # format 1 (no salt, no version) is read; salt is ground once, recorded, and the file upgraded
        m2 = keccak(b"second")
        json.dump({"next": 3, "used": {"0": m.hex(), "1": m2.hex(), "2": None}}, open(os.path.join(d, "v1.json"), "w"))
        try:                                               # an old format opens only on explicit request
            Signer(k, os.path.join(d, "v1.json"))
            raise SystemExit("format 1 opened without legacy=True")
        except LegacyFormat:
            pass
        sg4 = Signer(k, os.path.join(d, "v1.json"), legacy=True)
        assert sg4.sign(0, m) == first and sg4.allocate() == 3
        try:
            sg4.sign(1, m)
            raise SystemExit("format-1 reuse not refused")
        except LeafReuse:
            pass
        assert sg4.sign(1, m2) == k.sign(1, m2)
        up = json.load(open(os.path.join(d, "v1.json")))
        assert up["version"] == Signer.VERSION and up["used"]["0"]["salt"] == first[0] and up["used"]["2"]["digest"] is None
        assert up["used"]["1"]["digest"] == m2.hex() and up["used"]["1"]["salt"] == grind(m2)[0]

        # ---- v5: a missing state file is never a new tree; rollback detected against the chain
        try:
            Signer(k, os.path.join(d, "gone.json"))
            raise SystemExit("missing state accepted")
        except StateLost:
            pass
        try:
            Signer.new(k, os.path.join(d, "st.json"))
            raise SystemExit("new() overwrote a state file")
        except FileExistsError:
            pass
        Signer(k, os.path.join(d, "st.json"), chain_nonce=2)            # next = 2 >= chain nonce 2: fine
        try:
            Signer(k, os.path.join(d, "st.json"), chain_nonce=3)        # chain is ahead: rolled-back state
            raise SystemExit("rollback not detected")
        except StateLost:
            pass

        # ---- v5: reserved leaves, tiered warnings, restricted purposes (H = 3: 8 leaves, 6 normal + 2 reserved)
        import warnings
        from pq import account as AC
        k3 = WotsKey.test("selftest-small", 3)
        acct, other = "0x" + "aa" * 20, "0x" + "bb" * 20
        rot = AC.rotate_data(keccak(b"r"), keccak(b"s"), (0, [bytes(32)] * LEN, [bytes(32)] * 3))
        resc = AC.multicall_data([(other, 1, b"")])
        mk = lambda lf, tgt, data, mn=None: AC.ExecOp(1, acct, 0, lf, 1 << 40, tgt, 0, 100_000, data, mn)
        sg = Signer.new(k3, os.path.join(d, "small.json"))
        assert sg.allocate("pop") == 0                                   # proof of possession = leaf 0
        try:
            sg.allocate("pop")
            raise SystemExit("second pop leaf")
        except LeafReuse:
            pass
        levels = []
        with warnings.catch_warnings(record=True) as wl:
            warnings.simplefilter("always")
            for _ in range(5):                                           # leaves 1..5
                sg.allocate()
                levels.append(sg.status()["level"])
            n_warn = len([w for w in wl if issubclass(w.category, LeafWarning)])
        assert levels == ["ok", "prepare-next-tree", "prepare-next-tree", "rotate", "reserve-only"], levels
        assert n_warn == 3, n_warn                                       # at 3/6 and 4/6 (prepare), 5/6 (rotate)
        try:
            sg.allocate()                                                # only reserved leaves left
            raise SystemExit("normal op got a reserved leaf")
        except ReserveOnly:
            pass
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            lr = sg.allocate("rotate")
        assert lr == 6 and lr >= sg.first_reserved
        for bad_op in (mk(lr, other, b""), mk(lr, acct, resc), mk(lr, other, rot)):
            try:
                sg.sign(lr, bad_op.digest(), op=bad_op)
                raise SystemExit("reserved leaf signed a non-rotate call")
            except ReserveOnly:
                pass
        try:
            sg.sign(lr, mk(lr, acct, rot).digest())                     # no fields given
            raise SystemExit("reserved leaf signed without fields")
        except ReserveOnly:
            pass
        good = mk(lr, acct, rot)
        assert verify(k3.pub_seed, k3.root, lr, good.digest(), *sg.sign(lr, good.digest(), op=good))

        # ---- v5: lost state -> recovery mode (reserved leaves only, rotate / rescue only)
        sgA = Signer.new(k3, os.path.join(d, "lost.json"))
        for _ in range(3):
            sgA.sign(sgA.allocate(), keccak(b"x" + bytes([sgA.next])))
        os.remove(os.path.join(d, "lost.json"))
        try:
            Signer(k3, os.path.join(d, "lost.json"))
            raise SystemExit("lost state reopened from leaf 0")
        except StateLost:
            pass
        try:
            Signer.recover(k3, os.path.join(d, "lost.json"), chain_nonce=7, reserve=RESERVE)   # a reserved leaf already landed
            raise SystemExit("recovery past the reserve")
        except StateLost:
            pass
        rec = Signer.recover(k3, os.path.join(d, "lost.json"), chain_nonce=3, reserve=RESERVE)
        assert rec.status()["level"] == "recovery" and rec.next == 6
        try:
            rec.allocate()
            raise SystemExit("recovery mode handed out a normal op")
        except ReserveOnly:
            pass
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            lq = rec.allocate("rescue")
        ok_op = mk(lq, acct, resc)
        rec.sign(lq, ok_op.digest(), op=ok_op)
        assert Signer(k3, os.path.join(d, "lost.json")).mode == "recovery"

        # ---- v5: replacement chain A -> B -> C inherits maxNonce = A's leaf
        sgR = Signer.new(k, os.path.join(d, "repl.json"))
        la = sgR.allocate()
        opA = mk(la, other, b"A")
        sgR.sign(la, opA.digest(), op=opA)
        lb, mnb = sgR.replace(la)
        assert mnb == la
        try:
            sgR.sign(lb, mk(lb, other, b"B").digest(), op=mk(lb, other, b"B"))   # forgot maxNonce
            raise SystemExit("replacement without maxNonce")
        except LeafReuse:
            pass
        opB = mk(lb, other, b"B", mnb)
        sgR.sign(lb, opB.digest(), op=opB)
        lc, mnc = sgR.replace(lb)
        assert mnc == la, (mnc, la)                                       # min(B's leaf, B's maxNonce) = A's leaf
        try:
            sgR.replace(sgR.allocate())                                   # unsigned leaf: nothing to replace
            raise SystemExit("replaced an unsigned leaf")
        except LeafReuse:
            pass
    finally:
        shutil.rmtree(d)
    if "--stats" in sys.argv:
        import json as _j
        print(_j.dumps(grind_stats()))
    # ---- P0-1: PRF-derived salt start (production keys)
    kp = WotsKey(keccak(b"prf sk"), keccak(b"prf pub"), 3, salt_prf=True)
    kp._build()
    mp = keccak(b"prf digest")
    sp, _ = kp.grind(mp)
    assert sp == kp.grind(mp)[0]                                                   # deterministic per digest
    assert sp > 1 << 200 or sp < 10_000                                            # starts far from 0 (whp)
    assert sp != grind(mp)[0]                                                      # not the legacy zero-start salt
    _s, sig, au = kp.sign(2, mp)
    assert _s == sp and verify(kp.pub_seed, kp.root, 2, mp, sp, sig, au)
    with tempfile.TemporaryDirectory() as d:
        Signer.new(kp, os.path.join(d, "p.json"))
        kq = WotsKey(kp.sk_seed, kp.pub_seed, 3, salt_prf=False)
        kq._build()
        try:
            Signer(kq, os.path.join(d, "p.json"))
            raise SystemExit("salt mode mismatch accepted")
        except ValueError:
            pass
        g = WotsKey.generate(2)
        assert g.salt_prf and len(g.sk_seed) == 32 and g.sk_seed != g.pub_seed
    print("ok")
