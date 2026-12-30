#!/usr/bin/env python3
"""pq/backup_key.py and the OpenSSL it signs with: which program is taken and what is said when none fits; the secret goes
in on standard input, by a file only where that fails, and no file stays; a signature the two implementations do not agree
on is not released; key generation gives a published key; scripts/seed_to_key.py, which stands alone, gives the same keys and
shows no secret; the vectors in docs/BACKUP-SEED-zh.md are the ones tested. The derivation itself: scripts/owner_checks_selftest.py.
Usage: python3 scripts/backup_key_selftest.py   (about 40 s; no network, no build; OpenSSL >= 3.5, $OPENSSL to pick it)"""
import hashlib
import json
import os
import pty
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import seed_to_key as K  # noqa: E402
from pq import backup_key as B, slhdsa as S  # noqa: E402

n = 0


def ok(c, what):
    global n
    if not c:
        print("FAILED:", what)
        sys.exit(1)
    n += 1


def error(f, *a):
    try:
        f(*a)
    except Exception as e:  # noqa: BLE001
        return e
    return None


# SLIP-0027 (Draft), the one SLH-DSA-SHA2-128s entry; public_key_hash is SHA-256 of the public key.
# https://github.com/satoshilabs/slips/blob/059d2025c2ca1f6b67d3ba37e189f3588ae040fe/slip-0027/vectors.json
# It checks key generation from the three inputs. How WE get those inputs from a seed (slh_seed) is not SLIP-0027.
SLIP27 = ("ccaa996e23ef0903a04474b2dcfec5df", "827064c9d387d5ca68d22749829cd97d", "8c19174b0ef1414901430fcc09bd5cc6")
SLIP27_HASH = "493c38c93427aa04de51d392bba021100602bf851c54e7a6d9d2f7ea3b328815"


def stand_alone():
    """scripts/seed_to_key.py and docs/BACKUP-SEED-zh.md, against pq/backup_key.py and the stored vectors."""
    with open(os.path.join(ROOT, "test/fixtures/backup-key-vectors.json")) as f:
        vec = json.load(f)
    keys = [(bytes.fromhex(v["seed"]), v["index"], bytes.fromhex(v["pk"])) for v in vec]
    for seed, i, pk in keys:
        ok(K.derive(seed, i) == B.derive(seed, i) and K.derive(seed, i)[1] == pk, f"seed_to_key: vector {i}")
    for i in (0, int.from_bytes(os.urandom(4), "big")):
        seed = os.urandom(32)
        ok(K.derive(seed, i) == B.derive(seed, i), f"seed_to_key: a random seed, index {i}")
    for m in (b"", b"a" * 135, b"a" * 136, b"a" * 300):               # around the block length
        ok(K.keccak256(m) == B.keccak(m), "seed_to_key: keccak")
    for a in ((bytes(32), 0), (seed[:16], 0), (seed, -1), (seed, 1 << 32)):
        ok(isinstance(error(K.derive, *a), ValueError) and isinstance(error(B.derive, *a), ValueError), "both refuse")

    # ---- seed.json without our tools: section 3a of the document
    from Crypto.Cipher import AES
    from Crypto.Protocol.KDF import scrypt
    for n, size in ((2, 0), (16, 7), (1024, 40)):
        word, salt = os.urandom(size), os.urandom(32)
        ok(K.scrypt_slow(word, salt, n) == scrypt(word, salt, 32, N=n, r=8, p=1), f"scrypt by hand, N={n}")
    for size in (0, 1, 16, 32, 45):
        key, nonce, about, text = os.urandom(32), os.urandom(12), os.urandom(size * 3), os.urandom(size)
        c = AES.new(key, AES.MODE_GCM, nonce=nonce)
        c.update(about)
        sealed = b"".join(c.encrypt_and_digest(text))
        ok(K.gcm_open(key, nonce, about, sealed) == text, f"AES-256-GCM by hand, {size} bytes")
        for x in {0, len(sealed) - 1}:
            ok(isinstance(error(K.gcm_open, key, nonce, about, sealed[:x] + bytes([sealed[x] ^ 1]) + sealed[x + 1:]), ValueError), "a changed bit")
        ok(isinstance(error(K.gcm_open, key, nonce, about + b"x", sealed), ValueError), "other associated data")
    with open(os.path.join(ROOT, "test/fixtures/keyfile-v1-backup.json")) as f:
        sealed = json.load(f)
    word = "test only: König \ufb01ve 密码 words"
    ok(K.open_sealed(sealed, word) == B.keccak(b"keyfile selftest, a test key: backup"), "the published seed file")
    ok(isinstance(error(K.open_sealed, sealed, word + " "), ValueError) and isinstance(error(K.open_sealed, {**sealed, "kind": "everyday"}, word), ValueError)
       and isinstance(error(K.open_sealed, {**sealed, "salt": 7}, word), ValueError), "a wrong passphrase, another kind, a damaged file")

    # ---- the document says what is tested
    with open(os.path.join(ROOT, "docs/BACKUP-SEED-zh.md")) as f:
        doc = f.read()
    ok(word in doc and "`TAPEOUT-PQ-KEYFILE-v1`" in doc and f"N={1 << 17}, r=8, p=1" in doc and B.keccak(b"").hex() in doc, "the document's seed file")
    ok(f"`{B.LABEL.decode()}`" in doc and f"{len(B.LABEL)} 字节" in doc, "the document's label")
    ok(set(re.findall(r"种子 = `([0-9a-f]{64})`", doc)) == {v["seed"] for v in vec}, "the document's seed")
    rows = re.findall(r"^\| (\d+) \| `(\w+)` \| `(\w+)` \| `(\w+)` \| `(\w+)` \|$", doc, re.M)
    ok(rows == [(str(i), *(B.slh_seed(s, i)[x:x + 16].hex() for x in (0, 16, 32)), pk.hex()) for s, i, pk in keys], "the document's vectors")
    ok(re.findall(r"^\| (\d+) \| `(\w{64})` \|$", doc, re.M) == [(str(v["index"]), v["sigKeccak"]) for v in vec], "the document's signatures")

    # ---- the program: copied away from here, and what it shows
    seed, i, pk = keys[1]
    sk = B.derive(seed, i)[0]
    with tempfile.TemporaryDirectory() as d:
        prog, sf, out = (os.path.join(d, x) for x in ("seed_to_key.py", "seed", "key.pem"))
        shutil.copy(os.path.join(ROOT, "scripts/seed_to_key.py"), prog)
        with open(sf, "w") as f:
            f.write(" ".join(re.findall("....", seed.hex())) + "\n")

        def call(*a, **kw):
            r = subprocess.run([sys.executable, "-I", prog, *a], cwd=d, capture_output=True, text=True, stdin=subprocess.DEVNULL, **kw)
            ok(not any(x in r.stdout + r.stderr for x in (seed.hex(), sk[:16].hex(), sk[16:32].hex())), "no secret is shown")
            return r

        r = call("1", "--seed-file", sf)
        ok(r.returncode == 0 and re.search(rf"^index +1\npublic key +{pk.hex()}$", r.stdout, re.M), f"index and public key: {r.stderr[-300:]}")
        ok(os.listdir(d).count("key.pem") == 0, "no secret file unasked")
        r = call("1", "--seed-file", sf, "--secret-out", out, umask=0)
        ok(r.returncode == 0 and os.stat(out).st_mode & 0o777 == 0o600, "the secret file is 0600")
        with open(out) as f:
            pem = f.read()
        msg = os.path.join(d, "m")
        with open(msg, "wb") as f:
            f.write(b"seed_to_key selftest")
        s = subprocess.run([B.need_openssl(), "pkeyutl", "-sign", "-inkey", out, "-in", msg, "-pkeyopt", "deterministic:1"], capture_output=True)
        ok(s.stdout == S.sign(b"seed_to_key selftest", sk), "OpenSSL signs with the secret file as we do")
        r = call("1", "--seed-file", sf, "--secret-out", out)
        with open(out) as f:
            ok(r.returncode != 0 and f.read() == pem, "a file that is there stays")
        ok(call(seed.hex()).returncode != 0, "the seed as an argument is refused, and not repeated")
        with open(sf, "w") as f:
            f.write(seed.hex()[:-1])
        ok(call("1", "--seed-file", sf).returncode != 0, "a digit is missing")

        # ---- asked for on a terminal: nothing typed comes back. (Child of a terminal of its own.)
        pid, fd = pty.fork()
        if pid == 0:
            os.execv(sys.executable, [sys.executable, "-I", prog, "1"])
        seen = b""
        while b"not shown" not in seen:
            seen += os.read(fd, 1024)
        os.write(fd, seed.hex().encode() + b"\n")
        try:
            while True:
                x = os.read(fd, 1024)
                if not x:
                    break
                seen += x
        except OSError:                                                # Linux says so at the end
            pass
        ok(os.waitpid(pid, 0)[1] == 0 and pk.hex().encode() in seen and seed.hex().encode() not in seen, "typed, not echoed")


def main():
    stand_alone()
    sk, pk = S.keygen(b"".join(map(bytes.fromhex, SLIP27)))
    ok(hashlib.sha256(pk).hexdigest() == SLIP27_HASH, "the public key published with SLIP-0027")
    msg = hashlib.sha256(b"backup key selftest").digest()
    want = S.sign(msg, sk)
    real = B.need_openssl()
    env, brew = dict(os.environ), "/opt/homebrew/bin/openssl"
    with tempfile.TemporaryDirectory() as d:
        tmp, log, seen = (os.path.join(d, x) for x in ("tmp", "log", "seen"))
        os.mkdir(tmp)
        tempfile.tempdir = tmp                                         # where openssl_sign makes its directory

        def stub(name, body):
            """A program in the place of OpenSSL. It notes its arguments, and all that lies in the temporary directory."""
            p = os.path.join(d, name)
            with open(p, "w") as f:
                f.write(f'#!/bin/sh\necho "$*" >> "{log}"\ncat "{tmp}"/*/* >> "{seen}" 2>/dev/null\n{body}\n')
            os.chmod(p, 0o700)
            return p

        def run(f, *a, openssl):
            """(result or exception, calls of pkeyutl, bytes seen in the temporary directory)"""
            for x in (log, seen):
                open(x, "w").close()
            os.environ["OPENSSL"] = openssl
            try:
                r = f(*a)
            except Exception as e:  # noqa: BLE001
                r = e
            ok(os.listdir(tmp) == [], "no temporary file is left")
            return r, [x for x in open(log).read().splitlines() if x.startswith("pkeyutl")], open(seen, "rb").read()

        # ---- the two ways in
        r, calls, saw = run(B.openssl_sign, sk, msg, openssl=stub("good", f'exec "{real}" "$@"'))
        ok(r == want, "OpenSSL gives the same signature, the key on standard input")
        ok(len(calls) == 1 and "-inkey /dev/stdin" in calls[0] and msg in saw and sk[:32] not in saw, "and the key is in no file")
        r, calls, saw = run(B.openssl_sign, sk, msg, openssl=stub(
            "nostdin", f'case "$*" in *"-inkey /dev/stdin"*) exit 1;; esac\nexec "{real}" "$@"'))
        ok(r == want and len(calls) == 2 and "/dev/stdin" not in calls[1] and sk in saw, "standard input fails: by a file")
        lists = f'[ "$1" = list ] && exec "{real}" "$@"\n'
        r, calls, _ = run(B.openssl_sign, sk, msg, openssl=stub("broken", lists + "echo no such luck >&2; exit 1"))
        ok(type(r) is RuntimeError and "no such luck" in str(r) and len(calls) == 2, "both fail: OpenSSL's own words")

        # ---- the two implementations disagree (SIGNER-SPEC 2.8)
        ok(run(B.sign_checked, sk, msg, openssl=real)[0] == want, "both agree: released")
        bad = os.path.join(d, "badsig")
        with open(bad, "wb") as f:
            f.write(want[:-1] + bytes([want[-1] ^ 1]))
        r, calls, _ = run(B.sign_checked, sk, msg, openssl=stub("other", lists + f'cat "{bad}"'))
        ok(type(r) is RuntimeError and "the two implementations disagree" in str(r) and len(calls) == 1, "one bit differs: not released")

        # ---- which OpenSSL
        def missing(openssl, *words):
            r, calls, _ = run(B.sign_checked, sk, msg, openssl=openssl)
            return isinstance(r, B.OpenSSLMissing) and not calls and all(w in str(r) for w in (">= 3.5", "$OPENSSL", openssl) + words)
        ok(issubclass(B.OpenSSLMissing, RuntimeError), "a RuntimeError")
        ok(missing(os.path.join(d, "nothing here"), "No such file"), "$OPENSSL names nothing: said so, and no other is taken")
        ok(missing(stub("libre", '[ "$1" = version ] && echo LibreSSL 4.0.0 && exit\necho invalid command >&2; exit 1'),
                   "LibreSSL 4.0.0", "invalid command"), "LibreSSL, whatever its number")
        ok(missing(stub("old", '[ "$1" = version ] && echo OpenSSL 3.4.0 || echo "  RSA @ default"'), "OpenSSL 3.4.0"), "an old OpenSSL")

        # without $OPENSSL: Homebrew's, then the one on PATH
        good, which, run_ = stub("good", f'exec "{real}" "$@"'), B.shutil.which, B.subprocess.run
        asked = []

        def no_brew(a, **kw):
            asked.append(a[0])
            if a[0] == brew:
                raise FileNotFoundError(2, "No such file or directory", brew)
            return run_(a, **kw)
        os.environ.pop("OPENSSL")
        try:
            B.shutil.which, B.subprocess.run = lambda x: good, no_brew
            ok(B.need_openssl() == good and asked == [brew, good], "no Homebrew: the one on PATH")
            os.environ["OPENSSL"] = ""
            ok(B.need_openssl() == good, "an empty $OPENSSL is none")
            B.shutil.which = lambda x: None
            e = error(B.need_openssl)
            ok(isinstance(e, B.OpenSSLMissing) and brew in str(e), "none at all")
            B.subprocess.run = lambda a, **kw: run_([good] + a[1:], **kw)
            ok(B.need_openssl() == brew, "Homebrew's first")
        finally:
            B.shutil.which, B.subprocess.run, tempfile.tempdir = which, run_, None
            os.environ.clear()
            os.environ.update(env)

    # ---- importing, deriving and finding an index need no OpenSSL and start no program
    code = ("import subprocess, sys\nfrom eth_hash.auto import keccak\nkeccak(b'')\n"      # without cffi, pycryptodome runs `file` once as it loads
            "def no(*a, **kw): sys.exit('a program was started')\nsubprocess.Popen = subprocess.run = no\n"
            "from pq import backup_key as B\ns = B.keccak(b'owner checks: test backup seed')\npk = B.derive(s, 1)[1]\n"
            "print(pk.hex(), B.find_index(s, '0x' + '11' * 20, B.keccak(b'\\x11' * 20 + pk)))")
    r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env={**env, "OPENSSL": "/nonexistent", "PATH": ""}, capture_output=True, text=True)
    with open(os.path.join(ROOT, "test/fixtures/backup-key-vectors.json")) as f:
        pub = next(v["pk"] for v in json.load(f) if v["index"] == 1)
    ok(r.stdout.split() == [pub, "1"], f"derive and find_index without OpenSSL: {r.stderr[-300:]}")
    print(f"backup key selftest: {n} checks passed")


if __name__ == "__main__":
    main()
