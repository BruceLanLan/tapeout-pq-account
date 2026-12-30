#!/usr/bin/env python3
"""Is this machine ready for the tools in this repository? Looks, changes nothing, and says what is missing. 2026-12-25

Usage: python3 scripts/doctor.py [--recover] [--state DIR] [--json]
--recover:   only what a recovery on a new computer needs: no compiler, no build, but `cast` to send.
--state DIR: the folder that holds (or will hold) the signer's state file. Without it your home folder is looked at.
             No file is created there and none is read: only the folder itself is opened, locked and synced.
Checks: Python, the packages of requirements.lock, OpenSSL >= 3.5 with SLH-DSA, forge, solc (its hash is compared with a
recorded one: a warning, not a failure), whether out/ was built from src/ as it is now, and the state folder.
Needs only Python's standard library, so that it can say that the packages are missing. No network, no key.
Exit 0 ready (warnings may be printed), 1 something needed is missing or wrong, 2 a check could not be finished.
"""
from __future__ import annotations

import errno
import glob
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FORGE = "1.9.0"                                          # last used here (scripts/check_all.sh)
SLH = "SLH-DSA-SHA2-128s"
# sha256 of solc 0.8.24, (system, machine) -> hash. Darwin arm64 is the binary this repository was built with. The other
# two are only copied from https://binaries.soliditylang.org/<platform>/list.json (read 2026-12-25), never run here.
SOLC = {("Darwin", "arm64"): "1cb1bfc4cdf6873ebf36dc65317a8a0614096b9c2bcca5bb1f70d57d319c50a6",
        ("Darwin", "x86_64"): "cc2d44c706905ccc382f484625dff61d741e0c24232d226f139a6835fc644f3f",
        ("Linux", "x86_64"): "fb03a29a517452b9f12bcf459ef37d0a543765bb3bbc911e70a87d6a37c30d5f"}
OK, WARN, BAD, UNKNOWN = "ok", "warning", "missing", "unknown"


# ---- keccak-256: hashlib's sha3_256 pads differently, and the package that has it may be what is missing
def _tables():
    rc, r, x, y = [], 1, 1, 0
    for _ in range(24):
        c = 0
        for j in range(7):
            if r & 1:
                c |= 1 << ((1 << j) - 1)
            r = (r << 1) ^ (0x171 if r & 0x80 else 0)
        rc.append(c)
    steps = []
    for t in range(24):
        x, y = y, (2 * x + 3 * y) % 5
        steps.append((x + 5 * y, (t + 1) * (t + 2) // 2 % 64))
    return rc, steps


_RC, _STEPS = _tables()
_M = (1 << 64) - 1


def keccak(data: bytes) -> bytes:
    p = bytearray(data) + bytes(136 - len(data) % 136)
    p[len(data)] ^= 1
    p[-1] ^= 0x80
    a = [0] * 25
    for off in range(0, len(p), 136):
        for i in range(17):
            a[i] ^= int.from_bytes(p[off + 8 * i:off + 8 * i + 8], "little")
        for rc in _RC:
            c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
            d = [c[x - 1] ^ ((c[(x + 1) % 5] << 1 | c[(x + 1) % 5] >> 63) & _M) for x in range(5)]
            a = [v ^ d[i % 5] for i, v in enumerate(a)]
            cur = a[1]
            for i, n in _STEPS:
                a[i], cur = (cur << n | cur >> (64 - n)) & _M, a[i]
            a = [a[i] ^ (~a[i - i % 5 + (i + 1) % 5] & a[i - i % 5 + (i + 2) % 5]) for i in range(25)]
            a[0] ^= rc
    return b"".join(v.to_bytes(8, "little") for v in a[:4])


# ---- does a build artifact belong to these sources? (also used by verify_deployed.py)
def stale(meta: dict, read) -> list:
    """What differs between an artifact's metadata and the tree that read(path) -> bytes or None gives: source files, and
    the compiler settings in foundry.toml that change the bytecode."""
    bad = [f for f, v in meta["sources"].items()
           if (b := read(f)) is None or "0x" + keccak(b).hex() != v["keccak256"]]
    toml = (read("foundry.toml") or b"").decode()
    m = re.search(r"^\[profile\.default\]$(.*?)(?=^\[|\Z)", toml, re.M | re.S)
    want = dict(re.findall(r'^(\w+)\s*=\s*"?([^"\s#]+)', m.group(1) if m else "", re.M))
    s = meta["settings"]
    have = {"solc_version": meta["compiler"]["version"].split("+")[0], "evm_version": s["evmVersion"],
            "optimizer": str(s["optimizer"]["enabled"]).lower(), "optimizer_runs": str(s["optimizer"]["runs"]),
            "via_ir": str(s.get("viaIR", False)).lower()}
    return bad + [f"foundry.toml: {k}" for k, v in have.items() if want.get(k) != v]


# ---- the checks: each returns (status, text)
def run(cmd: list):
    """(exit code, output), or (None, why) if it cannot be started."""
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, str(e)
    return r.returncode, r.stdout.decode(errors="replace").strip()


def lock() -> tuple:
    """(Python version the lock was made with, {package: version})"""
    with open(os.path.join(ROOT, "requirements.lock")) as f:
        t = f.read()
    return re.search(r"^# Python: (\S+)", t, re.M).group(1), \
        dict(re.findall(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?==([^\s\\;]+)", t, re.M))


def python_version():
    have, tested = platform.python_version(), lock()[0]
    if sys.version_info < (3, 9):
        return BAD, f"Python {have} is too old: 3.9 or later is needed"
    if have.split(".")[:2] != tested.split(".")[:2]:
        return WARN, f"Python {have}. The tests were only ever run on {tested}"
    return OK, f"Python {have}"


def packages():
    from importlib import metadata
    absent, other = [], []
    want = lock()[1]
    for n, v in want.items():
        try:
            have = metadata.version(n)
        except metadata.PackageNotFoundError:
            absent.append(n)
            continue
        if have != v:
            other.append(f"{n} {have} (lock: {v})")
    fix = f". Install: {os.path.basename(sys.executable)} -m pip install --require-hashes -r requirements.lock"
    if absent or other:
        return BAD, "; ".join([f"not installed: {', '.join(absent)}"] * bool(absent)
                              + [f"other version: {', '.join(other)}"] * bool(other)) + fix
    # installed for another processor or Python, they are listed but do not load; -B: write no .pyc files
    code, out = run([sys.executable, "-B", "-W", "ignore", "-c", "import ckzg, eth_abi, eth_account, eth_utils, rlp, Crypto.Cipher.AES; "
                     "from eth_hash.auto import keccak; keccak(b'')"])
    if code != 0:
        return BAD, f"installed, but they do not load: {(out.splitlines() or ['no output'])[-1]}"
    return OK, f"{len(want)} packages, all as in requirements.lock"


def openssl():
    said = []
    for p in dict.fromkeys([os.environ.get("OPENSSL"), "/opt/homebrew/bin/openssl", shutil.which("openssl")]):
        if not p:
            continue
        code, v = run([p, "version"])
        m = re.match(r"OpenSSL (\d+)\.(\d+)", v)
        if code == 0 and m and (int(m.group(1)), int(m.group(2))) >= (3, 5):
            if SLH.lower() in run([p, "list", "-signature-algorithms"])[1].lower():
                return OK, f"{p}: {' '.join(v.split()[:2])}, with SLH-DSA"
            v += " but without SLH-DSA"
        if p == os.environ.get("OPENSSL"):               # it was asked for by name: do not quietly take another one
            return BAD, f"$OPENSSL is {p}: {v}. OpenSSL 3.5 or later with SLH-DSA is needed"
        said.append(f"{p}: {v}")
    return BAD, "OpenSSL 3.5 or later with SLH-DSA is needed (a recovery signs with it). Set OPENSSL to its path. Found: " \
        + ("; ".join(said) or "none")


def forge():
    p = shutil.which("forge")
    if not p:
        return BAD, "forge not found: install Foundry, https://book.getfoundry.sh/"
    code, out = run([p, "--version"])
    m = re.search(r"(\d+\.\d+\.\d+)", out)
    if code != 0 or not m:
        return BAD, f"{p} does not run: {out[:200]}"
    if m.group(1) != FORGE:
        return WARN, f"forge {m.group(1)}. The tests were last run with {FORGE}"
    lack = [x for x in ("anvil", "cast") if not shutil.which(x)]
    if lack:
        return WARN, f"forge {FORGE}, but no {' and no '.join(lack)}: part of Foundry too, needed by the local tests and to send"
    return OK, f"forge {FORGE}"


def cast():
    p = shutil.which("cast")
    if not p:
        return BAD, "cast not found: part of Foundry, https://book.getfoundry.sh/. It sends the transaction"
    code, out = run([p, "--version"])
    return (OK, out.splitlines()[0] if out else p) if code == 0 else (BAD, f"{p} does not run: {out[:200]}")


def solc():
    home = os.path.expanduser("~")
    data = os.environ.get("XDG_DATA_HOME") or os.path.join(home, ".local/share")
    tail = "0.8.24/solc-0.8.24"
    p = next((p for p in (os.environ.get("SOLC"), os.path.join(home, "Library/Application Support/svm", tail),
                          os.path.join(home, ".svm", tail), os.path.join(data, "svm", tail)) if p and os.path.isfile(p)), None)
    if not p:
        return BAD, "solc 0.8.24 not found: run `forge build` once while online (it fetches it), or set SOLC to its path"
    with open(p, "rb") as f:
        h = hashlib.sha256(f.read()).hexdigest()
    want = SOLC.get((platform.system(), platform.machine()))
    if want is None:
        return WARN, f"{p}: no hash is recorded for {platform.system()} {platform.machine()}. This one has sha256 {h}"
    if h != want:
        return WARN, f"{p} is not the recorded compiler: sha256 {h}, recorded {want}"
    return OK, "solc 0.8.24, the recorded binary"


def build():
    def read(f):
        if f not in seen:
            try:
                with open(os.path.join(ROOT, f), "rb") as g:
                    seen[f] = g.read()
            except FileNotFoundError:
                seen[f] = None
        return seen[f]
    seen, built, bad = {}, set(), set()
    for p in glob.glob(os.path.join(ROOT, "out", "*.sol", "*.json")):
        with open(p) as f:
            meta = json.load(f).get("metadata") or {}
        target = list(meta.get("settings", {}).get("compilationTarget", {}))
        if target and target[0].startswith("src/"):
            built.add(target[0])
            bad.update(stale(meta, read))
    if not built:
        return BAD, "out/ has no contracts of src/: run `forge build`"
    src = {os.path.relpath(p, ROOT) for p in glob.glob(os.path.join(ROOT, "src", "**", "*.sol"), recursive=True)}
    bad |= src - built
    if bad:
        return BAD, f"out/ was not built from src/ as it is now ({', '.join(sorted(bad))}): run `forge build`"
    return OK, f"out/ matches src/ ({len(built)} files) and foundry.toml"


def state_dir(d: str):
    """The signer locks its state and syncs file and folder before every signature. The same two calls, on the folder
    alone, so that nothing is written: a strong hint, not a proof for the files in it."""
    try:
        import fcntl
    except ImportError:
        return BAD, "this system has no flock: the signer needs macOS or Linux"
    d = os.path.realpath(os.path.expanduser(d))
    if not os.path.isdir(d):
        return BAD, f"{d} is not a folder"
    if not os.access(d, os.R_OK | os.W_OK | os.X_OK):
        return BAD, f"{d}: you may not read and write this folder"
    fd = os.open(d, os.O_RDONLY)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return UNKNOWN, f"{d}: another program holds a lock on it right now, try again"
        except OSError as e:
            return BAD, f"{d}: cannot be locked ({e.strerror}). Keep signer state on this machine's own disk"
        try:
            if sys.platform == "darwin":                 # plain fsync may leave the data in the drive's cache
                fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            else:
                os.fsync(fd)
        except OSError as e:
            if e.errno not in (errno.ENOTSUP, errno.EOPNOTSUPP, errno.EINVAL, errno.ENOTTY):
                raise
            return BAD, f"{d}: cannot be synced ({e.strerror}). Keep signer state on this machine's own disk"
    finally:
        os.close(fd)                                     # also gives the lock back
    return OK, f"{d}: can be locked and synced"


def main(argv: list) -> int:
    args, as_json, d, recover = list(argv), False, None, False
    while args:
        a = args.pop(0)
        if a == "--json":
            as_json = True
        elif a == "--recover":
            recover = True
        elif a == "--state" and args:
            d = args.pop(0)
        else:
            print(__doc__)
            return 0 if a in ("-h", "--help") else 2
    checks = [("Python", python_version), ("packages", packages), ("OpenSSL", openssl), ("forge", forge), ("solc", solc),
              ("build", build), ("state folder" if d else "home folder", lambda: state_dir(d or "~"))]
    if recover:
        checks = checks[:3] + [("cast", cast), checks[-1]]
    out = []
    for name, f in checks:
        try:
            status, text = f()
        except Exception as e:  # noqa: BLE001           a check that broke is not a pass, and must not hide the others
            status, text = UNKNOWN, f"could not be checked: {type(e).__name__}: {e}"
        out.append({"name": name, "status": status, "text": text})
    got = {c["status"] for c in out}
    code = 1 if BAD in got else 2 if UNKNOWN in got else 0
    if as_json:
        print(json.dumps({"exit": code, "checks": out}, indent=1))
        return code
    for c in out:
        print(f"{c['status']:8} {c['name']}: {c['text']}")
    if not d:
        print("Signer state kept somewhere else than your home disk? Check that folder too: --state DIR")
    print(["Ready.", "Not ready: see the lines marked `missing`.", "Not decided: see the lines marked `unknown`."][code])
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
