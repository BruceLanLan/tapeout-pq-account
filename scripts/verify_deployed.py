#!/usr/bin/env python3
"""Do the contracts deployed on BSC testnet match this source? (self-review "not covered" item 5; 2026-12-09)

Usage: python3 scripts/verify_deployed.py [--write] [--ref REF] [--set r2|chapel]
--set r2: check the round-2 redeploy (reports/testnet-r2.json) instead, default ref testnet-r2-deployed;
          --write then saves reports/deployed-bytecode-r2.json.
--set chapel: the three accounts of 2026-12-24 (P and Q in reports/chapel-final.json, the owner tool's in
          reports/chapel-owner.json) and their backup verifier, default ref HEAD; --write saves
          reports/deployed-bytecode-chapel.json. Q's own key verifiers and wrappers are not covered.
The deployments are compared with the source at git REF (default: tag testnet-v6-deployed = c37adf4), checked
out into a temporary worktree and built there with forge. The working tree's source has moved on since (audit round
2, R2-1: the deployed accounts carry that finding); pass --ref HEAD to compare the current source instead.
--ref HEAD builds nothing: it uses the out/ that is there, and refuses unless out/ was built from the files and compiler
settings committed at HEAD (otherwise the report would name a commit that was not tested).
Reads the deployments recorded in reports/testnet.json and reports/testnet-t640.json, and for each one:
  1. creation: the deployment transaction's input must equal this build's creation bytecode followed by the
     ABI-encoded constructor arguments (decoded and printed: public roots, seeds, heights, delay, EntryPoint);
  2. runtime: eth_getCode at the address must equal this build's runtime bytecode once the immutable slots are
     blanked on both sides; the immutables read from chain must equal the constructor arguments (H, BH, delay,
     EntryPoint).
A difference only in the trailing CBOR metadata (which hashes the source files, comments included) is reported as
"code equal, metadata differs". Public RPCs only, no key. --write saves reports/deployed-bytecode.json.
Exit 0 only if every deployment matches (metadata included), 1 if one does not, 2 if it could not be checked (stale
out/, failed build, no answer from the RPCs): then nothing is written.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from doctor import stale  # noqa: E402
RPCS = [os.environ["PQ_RPC"]] if os.environ.get("PQ_RPC") else [
    "https://bsc-testnet-rpc.publicnode.com", "https://data-seed-prebsc-1-s1.bnbchain.org:8545"]
PQ_ARGS = ["(address,bytes32,bytes32)", "uint256", "(address,bytes32,bytes32)", "uint256", "uint256", "address"]
PQ_IMMUTABLES = ["H", "BH", "recoveryDelay", "entryPoint"]


class CannotCheck(Exception):
    """No verdict: neither a match nor a difference."""


def rpc(method, params):
    last = None
    for u in RPCS:
        for _ in range(3):
            try:
                req = urllib.request.Request(u, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                                                            "params": params}).encode(),
                                             {"Content-Type": "application/json", "User-Agent": "pq-verify/1"})
                r = json.load(urllib.request.urlopen(req, timeout=30))
                if "error" in r:
                    raise RuntimeError(r["error"])
                if r["result"] is None:                  # a pruned or lagging node: another one may know it
                    raise RuntimeError(f"{u} does not know {params[0]}")
                return r["result"]
            except Exception as e:  # noqa: BLE001
                last = e
                time.sleep(1)
    raise CannotCheck(f"all RPCs failed: {last}")


BUILD = ROOT                                             # set by main(): the tree whose out/ is compared


def artifact(path, name):
    try:
        with open(os.path.join(BUILD, "out", path, name + ".json")) as f:
            return json.load(f)
    except FileNotFoundError as e:
        raise CannotCheck(f"{e.filename} is missing: run `forge build`") from e


def git(*args) -> bytes:
    r = subprocess.run(["git", *args], cwd=ROOT, capture_output=True)
    if r.returncode:
        raise CannotCheck(f"git {' '.join(args)}: {r.stderr.decode(errors='replace').strip()}")
    return r.stdout


def commit_of(ref: str) -> str:
    return git("rev-parse", "--verify", ref + "^{commit}").decode().strip()


def drop_tree(d: str) -> None:
    subprocess.run(["git", "worktree", "remove", "--force", d], cwd=ROOT, capture_output=True)
    shutil.rmtree(os.path.dirname(d), ignore_errors=True)


def build_ref(commit: str) -> str:
    """git worktree for the commit in a temp dir, forge build there. Returns its directory; the caller drops it."""
    d = os.path.join(tempfile.mkdtemp(prefix="pq-verify-"), "src-tree")
    try:
        git("worktree", "add", "--detach", d, commit)
        try:
            r = subprocess.run(["forge", "build", "--offline"], cwd=d, capture_output=True, text=True)
        except OSError as e:
            raise CannotCheck(f"forge does not start: {e}") from e
        if r.returncode:
            said = (r.stdout + r.stderr).strip()
            raise CannotCheck(f"forge build of {commit[:7]} failed:\n{said[max(said.find('Error'), 0):][:6000]}")
        return d
    except BaseException:                                # Ctrl-C too: a build takes minutes
        drop_tree(d)
        raise


def require_fresh(commit: str, arts: list) -> None:
    """The artifacts must come from exactly this commit: not from an older one, nor from edits that are not committed."""
    def read(f):
        r = subprocess.run(["git", "show", f"{commit}:{f}"], cwd=ROOT, capture_output=True)
        return None if r.returncode else r.stdout
    bad = sorted({f for a in arts for f in stale(a["metadata"], read)})
    if bad:
        raise CannotCheck(f"out/ was not built from commit {commit[:7]}; different: {', '.join(bad)}. "
                          "Commit or undo your edits, run `forge build`, then try again")


def strip_meta(code: bytes) -> tuple[bytes, bytes]:
    """(code without the CBOR metadata, metadata). The last two bytes give the metadata length."""
    n = int.from_bytes(code[-2:], "big")
    if n + 2 > len(code):
        return code, b""
    return code[:-(n + 2)], code[-(n + 2):]


def blank(code: bytes, refs: dict) -> bytes:
    b = bytearray(code)
    for spans in refs.values():
        for s in spans:
            b[s["start"]:s["start"] + s["length"]] = bytes(s["length"])
    return bytes(b)


def immutables(code: bytes, refs: dict, ast_ids: dict) -> dict:
    out = {}
    for aid, spans in refs.items():
        vals = {code[s["start"]:s["start"] + s["length"]].hex() for s in spans}
        out[ast_ids.get(aid, aid)] = vals.pop() if len(vals) == 1 else sorted(vals)
    return out


def decode_args(blob: bytes):
    from eth_abi import decode
    types = ["(address,bytes32,bytes32)", "uint256", "(address,bytes32,bytes32)", "uint256", "uint256", "address"]
    p, h, b, bh, delay, ep = decode(types, blob)
    k = lambda t: {"verifier": t[0], "root": "0x" + t[1].hex(), "pubSeed": "0x" + t[2].hex()}  # noqa: E731
    return {"primary": k(p), "H": h, "backup": k(b), "BH": bh, "recoveryDelay": delay, "entryPoint": ep}


def ast_names(art) -> dict:
    """AST id -> name of each immutable. The artifact carries no AST; ids grow in declaration order, and PqAccount
    declares H, BH, recoveryDelay, entryPoint in that order (checked: exactly four references)."""
    ids = sorted(art["deployedBytecode"].get("immutableReferences", {}), key=int)
    if len(ids) != len(PQ_IMMUTABLES):
        return {}
    return dict(zip(ids, PQ_IMMUTABLES))


def _rlp_bytes(b: bytes) -> bytes:
    if len(b) == 1 and b[0] < 0x80:
        return b
    return bytes([0x80 + len(b)]) + b                    # short strings only (address, nonce)


def create_address(sender: str, nonce: int) -> str:
    from eth_hash.auto import keccak
    n = nonce.to_bytes((nonce.bit_length() + 7) // 8, "big") if nonce else b""
    body = _rlp_bytes(bytes.fromhex(sender.removeprefix("0x"))) + _rlp_bytes(n)
    return "0x" + keccak(bytes([0xc0 + len(body)]) + body)[12:].hex()


def check(name, tx, address, art, has_args):
    res = {"name": name, "address": address, "tx": tx}
    creation = bytes.fromhex(art["bytecode"]["object"].removeprefix("0x"))
    runtime = bytes.fromhex(art["deployedBytecode"]["object"].removeprefix("0x"))
    refs = art["deployedBytecode"].get("immutableReferences", {})
    t = rpc("eth_getTransactionByHash", [tx])
    inp = bytes.fromhex(t["input"].removeprefix("0x"))
    res["txTo"] = t.get("to")
    # CREATE address from (sender, nonce): public nodes may have pruned the receipt
    res["createAddress"] = create_address(t["from"], int(t["nonce"], 16))
    res["addressMatchesCreate"] = t.get("to") is None and res["createAddress"] == address.lower()
    # creation
    if inp[:len(creation)] == creation:
        res["creation"] = "equal"
        args = inp[len(creation):]
    else:
        c0, _ = strip_meta(creation)
        res["creation"] = "code equal, metadata differs" if inp[:len(c0)] == c0 else "DIFFERENT"
        args = inp[len(creation):] if res["creation"] != "DIFFERENT" else b""
    if has_args and args:
        res["constructorArgs"] = decode_args(args)
    elif not has_args:
        res["constructorArgsEmpty"] = len(inp) == len(creation)
    # runtime
    onchain = bytes.fromhex(rpc("eth_getCode", [address, "latest"]).removeprefix("0x"))
    if blank(onchain, refs) == blank(runtime, refs):
        res["runtime"] = "equal (immutables blanked)"
    else:
        a0, _ = strip_meta(blank(onchain, refs))
        b0, _ = strip_meta(blank(runtime, refs))
        res["runtime"] = "code equal, metadata differs" if a0 == b0 else "DIFFERENT"
    if refs:
        imm = immutables(onchain, refs, ast_names(art))
        res["immutables"] = imm
        ca = res.get("constructorArgs")
        if ca:
            want = {"H": ca["H"], "BH": ca["BH"], "recoveryDelay": ca["recoveryDelay"],
                    "entryPoint": int(ca["entryPoint"], 16)}
            res["immutablesMatchArgs"] = all(int(imm[k], 16) == v for k, v in want.items() if k in imm) \
                and set(want) <= set(imm)
    ok = res["creation"] == "equal" and res["runtime"].startswith("equal") and res["addressMatchesCreate"] \
        and res.get("immutablesMatchArgs", True) and res.get("constructorArgsEmpty", True)
    res["ok"] = ok
    return res


def main():
    global BUILD
    which = sys.argv[sys.argv.index("--set") + 1] if "--set" in sys.argv else "v6"
    default = {"v6": "testnet-v6-deployed", "r2": "testnet-r2-deployed", "chapel": "HEAD"}
    if which not in default:
        print(f"unknown --set {which}: r2 or chapel, or leave it out", file=sys.stderr)
        return 2
    ref = sys.argv[sys.argv.index("--ref") + 1] if "--ref" in sys.argv else default[which]
    wt = None
    try:
        commit = commit_of(ref)
        if ref != "HEAD":
            wt = build_ref(commit)
        BUILD = wt or ROOT
        return _main(ref, commit, which)
    except CannotCheck as e:
        print(f"NOT CHECKED: {e}", file=sys.stderr)
        return 2
    finally:
        if wt:
            drop_tree(wt)


def _main(ref, commit, which):
    pq = artifact("PqAccount.sol", "PqAccount")
    slh = artifact("SlhDsaVerifier.sol", "SlhDsaSha2_128sVerifier")
    t640 = artifact("PqAccountT640.sol", "PqAccountT640")          # src/variants: WOTS+C target sum 640
    if which == "chapel":
        with open(os.path.join(ROOT, "reports/chapel-final.json")) as f:
            tn = json.load(f)
        with open(os.path.join(ROOT, "reports/chapel-owner.json")) as f:
            ow = json.load(f)
        with open(os.path.join(ROOT, "reports/testnet.json")) as f:
            ver = json.load(f)["steps"]["deploy_verifier"]         # deployed once and used again
        if {tn["verifier"].lower(), ow["verifier"].lower()} != {ver["address"].lower()}:
            raise CannotCheck("the chapel reports name a verifier whose deployment is not in reports/testnet.json")
        s = tn["steps"]
        jobs = [("SlhDsaSha2_128sVerifier (their backup verifier)", ver, slh, False),
                ("PqAccount chapel P", s["P_deploy"], pq, True),
                ("PqAccount chapel Q", s["Q_deploy"], pq, True),
                ("PqAccount chapel owner", {"tx": ow["steps"]["deploy, accept"]["tx"], "address": ow["account"]}, pq, True)]
        return _report(ref, commit, tn, jobs, "reports/deployed-bytecode-chapel.json")
    if which == "r2":
        with open(os.path.join(ROOT, "reports/testnet-r2.json")) as f:
            tn = json.load(f)
        s = tn["steps"]
        jobs = [("PqAccount r2 (WOTS primary)", s["deploy_wots"], pq, True),
                ("PqAccount r2 (SLH-DSA primary)", s["deploy_slh"], pq, True),
                ("PqAccountT640 r2 (src/variants)", s["deploy_t640"], t640, True)]
        return _report(ref, commit, tn, jobs, "reports/deployed-bytecode-r2.json")
    with open(os.path.join(ROOT, "reports/testnet.json")) as f:
        tn = json.load(f)
    with open(os.path.join(ROOT, "reports/testnet-t640.json")) as f:
        t6 = json.load(f)
    s = tn["steps"]
    jobs = [("SlhDsaSha2_128sVerifier", s["deploy_verifier"], slh, False),
            ("PqAccount (WOTS primary)", s["deploy_wots"], pq, True),
            ("PqAccount (SLH-DSA primary)", s["deploy_slh"], pq, True),
            ("PqAccountT640 (src/variants)", t6["steps"]["deploy"], t640, True)]
    return _report(ref, commit, tn, jobs, "reports/deployed-bytecode.json")


def _report(ref, commit, tn, jobs, path):
    require_fresh(commit, [j[2] for j in jobs])
    out = []
    for name, st, art, has_args in jobs:
        r = check(name, st["tx"], st["address"], art, has_args)
        out.append(r)
        print(f"{'OK ' if r['ok'] else 'BAD'} {name} {r['address']}: creation {r['creation']}, runtime {r['runtime']}"
              + (f", immutables match args: {r['immutablesMatchArgs']}" if "immutablesMatchArgs" in r else ""))
    solc = json.load(open(os.path.join(BUILD, "out/PqAccount.sol/PqAccount.json")))["metadata"]["compiler"]["version"]
    rep = {"chainId": tn["chainId"], "sourceRef": ref, "sourceCommit": commit[:7], "solc": solc,
           "settings": "foundry.toml: optimizer 200 runs, via_ir, evm cancun", "deployments": out}
    if "--write" in sys.argv:
        with open(os.path.join(ROOT, path), "w") as f:
            json.dump(rep, f, indent=1)
        print("wrote " + path)
    return 0 if all(r["ok"] for r in out) else 1


if __name__ == "__main__":
    sys.exit(main())
