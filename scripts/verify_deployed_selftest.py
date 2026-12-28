#!/usr/bin/env python3
"""scripts/verify_deployed.py: an out/ that is not of the commit is refused, a failed build shows the compiler's words and
leaves nothing behind, the chapel accounts are all checked. A small git repository with made-up contracts and a made-up
chain: no network, no forge, no keys. A few seconds. Usage: python3 scripts/verify_deployed_selftest.py"""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile

REAL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [REAL, os.path.join(REAL, "scripts")]
from eth_abi import encode  # noqa: E402
from eth_hash.auto import keccak  # noqa: E402

import verify_deployed as V  # noqa: E402

n = 0
TOML = '[profile.default]\nsolc_version = "0.8.24"\noptimizer = true\noptimizer_runs = 200\nvia_ir = true\nevm_version = "cancun"\n'
CONTRACTS = {"PqAccount": "src/PqAccount.sol", "SlhDsaSha2_128sVerifier": "src/SlhDsaVerifier.sol",
             "PqAccountT640": "src/variants/PqAccountT640.sol"}
SENDER = "0x" + "11" * 20
ARGS = [("0x" + "00" * 20, b"\1" * 32, b"\2" * 32), 8, ("0x" + "22" * 20, b"\3" * 32, bytes(32)), 4, 259200, "0x" + "33" * 20]
KEY = "(address,bytes32,bytes32)"


def ok(c, what):
    global n
    if not c:
        print("FAILED:", what)
        sys.exit(1)
    n += 1


def put(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def main():
    with tempfile.TemporaryDirectory() as t:
        d = os.path.realpath(t)
        repo, bin_, temp = (os.path.join(d, x) for x in ("repo", "bin", "temp"))
        os.makedirs(temp)
        V.ROOT = V.BUILD = repo
        tempfile.tempdir = temp                          # where build_ref puts its worktree
        at = lambda *x: os.path.join(repo, *x)  # noqa: E731

        def git(*a):
            return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=repo, check=True,
                                  capture_output=True, text=True).stdout

        def fake_build():
            """What forge leaves in out/: made-up code, true source hashes."""
            for i, (name, f) in enumerate(CONTRACTS.items()):
                with open(at(f), "rb") as g:
                    h = "0x" + keccak(g.read()).hex()
                refs = {} if "Slh" in name else {str(k): [{"start": 32 * k, "length": 32}] for k in range(4)}
                run = bytes(128) + bytes([0x60 + i]) * 40 + b"\xa1\0\2"
                put(at("out", os.path.basename(f), name + ".json"), json.dumps({
                    "bytecode": {"object": "0x" + (bytes([0x50 + i]) * 50 + b"\xa1\0\2").hex()},
                    "deployedBytecode": {"object": "0x" + run.hex(), "immutableReferences": refs},
                    "metadata": {"compiler": {"version": "0.8.24+commit.x"}, "sources": {f: {"keccak256": h}},
                                 "settings": {"optimizer": {"enabled": True, "runs": 200}, "evmVersion": "cancun", "viaIR": True}}}))

        txs, codes = {}, {}

        def deploy(name, nonce):
            """A deployment on the made-up chain: (tx, address)."""
            f = os.path.basename(CONTRACTS[name])
            with open(at("out", f, name + ".json")) as g:
                a = json.load(g)
            tx, addr = "0x%064x" % nonce, V.create_address(SENDER, nonce)
            run = bytearray(bytes.fromhex(a["deployedBytecode"]["object"][2:]))
            tail = b""
            if a["deployedBytecode"]["immutableReferences"]:
                tail = encode([KEY, "uint256", KEY, "uint256", "uint256", "address"], ARGS)
                run[:128] = b"".join(int(v).to_bytes(32, "big") for v in (8, 4, 259200, int(ARGS[5], 16)))
            txs[tx] = {"input": a["bytecode"]["object"] + tail.hex(), "to": None, "from": SENDER, "nonce": hex(nonce)}
            codes[addr] = "0x" + run.hex()
            return {"tx": tx, "address": addr}

        asked = []

        def rpc(method, params):
            asked.append(params[0])
            return txs[params[0]] if method == "eth_getTransactionByHash" else codes[params[0]]
        V.rpc = rpc

        def run(*argv):
            """(exit code, everything printed)"""
            sys.argv, asked[:] = ["verify_deployed.py", *argv], []
            V.BUILD = repo
            with contextlib.redirect_stdout(io.StringIO()) as o, contextlib.redirect_stderr(o):
                try:
                    code = V.main()
                except Exception as e:  # noqa: BLE001
                    code = f"{type(e).__name__}: {e}"
            return code, o.getvalue()

        for f in CONTRACTS.values():
            put(at(f), "contract A {}\n")
        put(at("foundry.toml"), TOML)
        put(at(".gitignore"), "out/\n")
        git("init", "-q")
        fake_build()
        ver, p, q, own = [deploy(c, i) for i, c in enumerate(["SlhDsaSha2_128sVerifier"] + ["PqAccount"] * 3, 1)]
        r2 = {k: deploy(c, 9 + i) for i, (k, c) in enumerate([("deploy_wots", "PqAccount"), ("deploy_slh", "PqAccount"),
                                                             ("deploy_t640", "PqAccountT640")])}
        put(at("reports/testnet.json"), json.dumps({"chainId": 97, "steps": {"deploy_verifier": ver}}))
        put(at("reports/testnet-r2.json"), json.dumps({"chainId": 97, "steps": r2}))
        put(at("reports/chapel-final.json"), json.dumps({"chainId": 97, "verifier": ver["address"],
                                                         "steps": {"P_deploy": p, "Q_deploy": q}}))
        put(at("reports/chapel-owner.json"), json.dumps({"account": own["address"], "verifier": ver["address"],
                                                         "steps": {"deploy, accept": {"tx": own["tx"]}}}))
        git("add", "-A")
        git("commit", "-qm", "one")

        # a fresh out/ passes, and an edit made after the build does not matter: the commit is what is named
        code, said = run("--set", "r2", "--ref", "HEAD")
        ok(code == 0 and said.count("OK ") == 3, f"fresh out/ passes: {code} {said}")
        code, said = run("--set", "chapel")
        ok(code == 0 and said.count("OK ") == 4, f"chapel: four deployments: {code} {said}")
        ok(all(x["address"] in said for x in (ver, p, q, own)), "chapel: P, Q, the owner's account and the verifier")
        for x in (p, q, own):                            # each one counts
            good = codes[x["address"]]
            codes[x["address"]] = good[:-10] + "ff" + good[-8:]
            code, said = run("--set", "chapel")
            ok(code == 1 and "BAD" in said and "DIFFERENT" in said, f"other code on chain is found: {code} {said}")
            codes[x["address"]] = good
        code, said = run("--set", "chapl")
        ok(code == 2 and not asked, "a misspelt set is refused, not taken for the oldest one")

        # stale out/, three ways: a newer commit, an edit that was built but not committed, other compiler settings
        def refused(what, name):
            code, said = run("--set", "r2", "--ref", "HEAD", "--write")
            ok(code == 2 and name in said and "not built from" in said, f"{what}: {code} {said}")
            ok(not asked and not os.path.exists(at("reports/deployed-bytecode-r2.json")), f"{what}: nothing is written")
        put(at("src/PqAccount.sol"), "contract A { uint x; }\n")
        git("commit", "-qam", "two")
        refused("source committed after the build", "src/PqAccount.sol")
        fake_build()
        ok(run("--set", "r2", "--ref", "HEAD")[0] == 0, "passes again after a build")
        put(at("src/PqAccount.sol"), "contract A { uint y; }\n")
        fake_build()
        refused("built from an edit that is not committed", "src/PqAccount.sol")
        git("checkout", "-q", "src")
        fake_build()
        put(at("foundry.toml"), TOML.replace("200", "999"))
        git("commit", "-qam", "three")
        refused("compiler settings changed after the build", "optimizer_runs")
        put(at("foundry.toml"), TOML)
        git("commit", "-qam", "four")
        shutil.rmtree(at("out"))
        code, said = run("--set", "chapel")
        ok(code == 2 and "forge build" in said, f"no out/: {code} {said}")

        # a build that fails: the compiler's words, and no worktree left behind
        put(os.path.join(bin_, "forge"), "#!/bin/sh\necho 'Compiling 3 files'\necho 'Error (7576): Undeclared identifier.' >&2\nexit 1\n")
        os.chmod(os.path.join(bin_, "forge"), 0o755)
        git("tag", "old")
        path, os.environ["PATH"] = os.environ["PATH"], bin_ + os.pathsep + os.environ["PATH"]
        code, said = run("--set", "r2", "--ref", "old")
        os.environ["PATH"] = path
        ok("Undeclared identifier" in f"{code} {said}", f"the compiler's error is shown: {code} {said}")
        ok(code == 2, "a failed build is no verdict")
        ok(git("worktree", "list").count("\n") == 1 and not os.listdir(temp), "a failed build leaves nothing behind")
        code, said = run("--set", "r2", "--ref", "no-such-tag")
        ok(code == 2 and "no-such-tag" in said, "an unknown ref is named")
    print(f"verify_deployed self-test passed ({n} checks)")


if __name__ == "__main__":
    main()
