#!/usr/bin/env python3
"""Owner's acceptance check: is this freshly deployed PqAccount really MINE, backup key included? Run it BEFORE any
asset moves in. Read-only. 2026-12-23 (after anthropics/crypto-notes 000011 chapter 4: a test spend with the everyday
key passes even when the host slipped its own backup key in; only rebuilding from the owner's keys finds that).

Usage: python3 scripts/accept_account.py expected.json --rpc URL --rpc URL2     (needs `forge build` of this source)
expected.json:
  {"chainId": 56, "address": "0x…", "tx": "0x… (deployment)",
   "primary": {"verifier": "0x0", "root": "0x…", "pubSeed": "0x…"}, "H": 10,
   "backup":  {"artifact": "SlhDsaVerifier.sol/SlhDsaSha2_128sVerifier", "verifier": "0x…", "pk": "0x…"}, "BH": 3,
   "recoveryDelay": 604800, "entryPoint": "0x0000000071727De22E5E9d8BAf0edAc6f37da032",
   "rehearsal": {"challenge": "0x…", "sig": "0x…"}}
For PqAccount8141 (EIP-8141 frame transactions) add "account": "8141": the same checks against this machine's native
build (scripts/p8141_native_build.py); ACCEPT then also prints the code hash that preflight_8141.sign() asks for.
For the DRAFT account v7 add "account": "v7", and "fmt": 7 to each WOTS key: the owner's word that the key was made with
signature format 7. The chain cannot show it, and a key of the other format could never sign for that account.
From the OWNER's own devices, never from the deployer: root, pubSeed, pk, H, BH, recoveryDelay, the challenge and sig.
From the deployer (each is checked here): address, tx, verifier addresses. The EntryPoint is fixed in this file: the
account pays it before it knows whether a signature is good, so a false one takes the coins with no signature at all.
The rehearsal signature is checked on this machine and never sent anywhere (it could hide the seed; SIGNER-SPEC 2.8).
Direct deployments only: one made through a factory is refused. PRECOMPILE below lists the hybrid verifiers it knows.
Run again just before each large transfer in, with --again once the everyday key has signed: only `nonce` may then
have moved, and on v7 the stored veto code (after a rotation or a recovery this script no longer applies).
Whether the two RPCs really have different operators is for you to know; it only sees different host names or ports.
Exit 0 ACCEPT, 1 REFUSE, 2 not decided: could not finish, not final yet, fewer than two RPCs, or no rehearsal.
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from eth_abi import encode  # noqa: E402
from eth_hash.auto import keccak  # noqa: E402

from pq import backup_key as B, slhdsa as S  # noqa: E402

KEY_T = "(address,bytes32,bytes32)"
ARGS = [KEY_T, "uint256", KEY_T, "uint256", "uint256", "address"]
# ERC-4337 v0.7, same address and code on every chain (read on 56, 97 and 1952 on 2026-12-23)
ENTRYPOINT = 0x0000000071727De22E5E9d8BAf0edAc6f37da032
ENTRYPOINT_CODE = "8db5ff695839d655407cc8490bb7a5d82337a86a6b39c3f0258aa6c3b582fc58"
# A verifier that takes its precompile's address as a constructor value: the only right address, per chain.
PRECOMPILE = {("WotsMlDsa65VerifierBep736.sol/WotsMlDsa65VerifierBep736", 97): 0x71}
FRESH = ["nonce", "epoch", "backupNonce", "backupEpoch", "pendingRoot", "pendingPubSeed", "pendingVerifier",
         "pendingVerifierHash", "pendingBackupRoot", "pendingBackupPubSeed", "pendingBackupVerifier",
         "pendingBackupVerifierHash", "readyAt", "escalated", "vetoes"]


def hx(s) -> bytes:
    s = s.removeprefix("0x")
    return bytes.fromhex(s if len(s) % 2 == 0 else "0" + s)


def word(s) -> int:
    return int.from_bytes(hx(s), "big")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a 3xx: another server would answer in the name of this one. It is an error."""
    def http_error_302(self, req, fp, code, msg, headers):
        raise urllib.error.URLError(f"{urllib.parse.urlsplit(req.full_url).hostname} sends us to another address (HTTP {code}); not followed")

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302       # Python 3.9 knows no 308


OPENER = urllib.request.build_opener(_NoRedirect)


def rpc(url, method, params):
    req = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
                                 {"Content-Type": "application/json", "User-Agent": "pq-accept/1"})
    end, got = time.monotonic() + 60, b""                  # timeout= is per read: a server that drips would hold us for ever
    with OPENER.open(req, timeout=30) as f:
        while part := f.read1(1 << 16):
            got += part
            if time.monotonic() > end or len(got) > 1 << 26:
                raise TimeoutError("answer too slow or too long")
    r = json.loads(got)
    if "error" in r:
        raise RuntimeError(f"{method}: {r['error']}")
    return r["result"]


def artifact(name):
    a = json.load(open(os.path.join(ROOT, "out", name + ".json")))
    d = a["deployedBytecode"]
    return hx(a["bytecode"]["object"]), hx(d["object"]), d.get("immutableReferences", {})


def stale_sources(name) -> list:
    """Source files that changed since `forge build` made this artifact."""
    src = json.load(open(os.path.join(ROOT, "out", name + ".json")))["metadata"]["sources"]
    return [f for f, v in src.items() if keccak(open(os.path.join(ROOT, f), "rb").read()) != hx(v["keccak256"])]


def distinct(urls: list) -> int:
    """How many different servers these URLs name (host and port; this machine has one name)."""
    ps = [urllib.parse.urlsplit(u) for u in urls]
    return len({("127.0.0.1" if p.hostname in ("localhost", "::1") else p.hostname,
                 p.port or {"https": 443}.get(p.scheme, 80)) for p in ps})


class NotYet(Exception):
    """No verdict yet: not a refusal."""


def split_code(code: bytes, refs: dict):
    """(code with the immutables zeroed, their values in declaration order)"""
    b, vals = bytearray(code), []
    for aid in sorted(refs, key=int):
        got = {bytes(code[s["start"]:s["start"] + s["length"]]) for s in refs[aid]}
        vals.append(int.from_bytes(got.pop(), "big") if len(got) == 1 else None)
        for s in refs[aid]:
            b[s["start"]:s["start"] + s["length"]] = bytes(s["length"])
    return bytes(b), vals


def key_words(k: dict):
    """(verifier, root, pubSeed) the account must hold for the owner's key."""
    v = word(k.get("verifier", "0x0"))
    if v == 0:
        return 0, word(k["root"]), word(k["pubSeed"])
    return v, int.from_bytes(keccak(v.to_bytes(20, "big") + hx(k["pk"])), "big"), 0


CONTRACT = {"v6": "PqAccount.sol/PqAccount", "v7": "PqAccountV7.sol/PqAccountV7"}


def kind_of(exp: dict) -> str:
    kind = exp.get("account", "v6")
    if kind not in ("v6", "8141", "v7"):
        raise ValueError(f"unknown account type {kind!r}: leave it out, or say \"8141\" or \"v7\"")
    return kind


def is_8141(exp: dict) -> bool:
    return kind_of(exp) == "8141"


def accept(exp: dict, url: str, again: bool = False, rpc=None, seen: set = None) -> list:
    """The list of reasons to refuse (empty = accept). Raises NotYet while the deployment can still be reorganized.
    `seen` collects the hash of the account's code."""
    rpc = rpc or globals()["rpc"]
    bad, addr, frame = [], exp["address"], is_8141(exp)
    need = lambda ok, why: None if ok else bad.append(why)  # noqa: E731

    need(word(rpc(url, "eth_chainId", [])) == exp["chainId"], "wrong chain")
    # Until the block is final, the same address can come back with other keys. Everything is read at a final block.
    rc = rpc(url, "eth_getTransactionReceipt", [exp["tx"]])
    tx = rpc(url, "eth_getTransactionByHash", [exp["tx"]])
    if rc is None or tx is None:
        raise NotYet("this RPC does not have the deployment transaction (wrong hash, not mined, or pruned)")
    fin = rpc(url, "eth_getBlockByNumber", ["finalized", False])
    if fin is None or word(fin["number"]) < word(rc["blockNumber"]):
        raise NotYet("the deployment is not final yet: wait and run again")
    blk = rpc(url, "eth_getBlockByNumber", [rc["blockNumber"], False])
    need(blk is not None and blk["hash"] == rc["blockHash"], "the receipt's block is not in the chain")
    at = fin["number"]
    call = lambda to, data: rpc(url, "eth_call", [{"to": to, "data": "0x" + data.hex()}, at])  # noqa: E731
    get = lambda sig: word(call(addr, keccak((sig + "()").encode())[:4]))  # noqa: E731
    code_at = lambda a: hx(rpc(url, "eth_getCode", [a, at]))  # noqa: E731

    code = code_at(addr)
    want_imm = [exp["H"], exp["BH"], exp["recoveryDelay"], word(exp["entryPoint"])]
    if frame:                                                          # its proof is the deployment itself, at the end
        import p8141_native_build as NB
        creation = NB.build()
        if not code:
            return bad + ["there is no code at the account"]
        imm = [get(n) for n in ("H", "BH", "recoveryDelay", "entryPoint")]
    else:
        creation, runtime, refs = artifact(CONTRACT[kind_of(exp)])
        same = len(code) == len(runtime) and split_code(code, refs)[0] == split_code(runtime, refs)[0]
        need(same, f"the account's code is not this build of {CONTRACT[kind_of(exp)].split('/')[1]}")
        if not same:
            return bad                                                 # its getters mean nothing then
        imm = split_code(code, refs)[1]
    if seen is not None:
        seen.add(keccak(code).hex())
    need(imm == want_imm, "tree heights, recovery delay or EntryPoint differ")
    need(word(exp["entryPoint"]) == ENTRYPOINT and keccak(code_at(f"0x{ENTRYPOINT:040x}")).hex() == ENTRYPOINT_CODE,
         "the EntryPoint is not the genuine ERC-4337 v0.7 one: it could take the coins with no signature")

    keys = {}
    for role, names in (("primary", ("verifier", "root", "pubSeed", "verifierHash")),
                        ("backup", ("backupVerifier", "backupRoot", "backupPubSeed", "backupVerifierHash"))):
        k = exp[role]
        need(kind_of(exp) != "v7" or not k.get("artifact", "").startswith("WotsMlDsa65Verifier"),        # none of them knows format 7 yet
             f"the {role} key's combined verifier checks the older signature format: it does not belong on a v7 account")
        v, root, seed = keys[role] = key_words(k)
        need([get(n) for n in names[:3]] == [v, root, seed], f"the {role} key is NOT the owner's")
        if v == 0:
            need(k.get("fmt", 6) == (7 if kind_of(exp) == "v7" else 6), f"the {role} key was made for the other signature format: it could never sign here")
            need(get(names[3]) == 0, f"the {role} key has a verifier hash")
            continue
        vcode = code_at(k["verifier"])
        _, vrun, vrefs = artifact(k["artifact"])
        got, imm = split_code(vcode, vrefs) if len(vcode) == len(vrun) else (b"", None)
        need(got == split_code(vrun, vrefs)[0], f"the {role} key's verifier is not this build of {k['artifact']}")
        need(imm == k.get("immutables", []), f"the {role} key's verifier was built with other settings: {imm}")
        if imm and len(imm) == 4:                                      # H, input length, gas cap, precompile
            need(imm[3] == PRECOMPILE.get((k["artifact"], exp["chainId"])),
                 f"the {role} key's verifier asks {imm[3]:#x}, not a precompile known for this chain")
        need(get(names[3]) == int.from_bytes(keccak(vcode), "big"), f"the {role} verifier's pinned code hash differs")
    for n in [x for x in FRESH + ["vetoCommit"] * (kind_of(exp) == "v7") if not (again and x in ("nonce", "vetoCommit"))]:
        need(get(n) == (1 if frame and n == "nonce" else 0), f"not a fresh account: {n} is set")

    # The code alone does not show what else a custom constructor wrote: the deployment must be exactly ours.
    abi = lambda t: ("0x" + t[0].to_bytes(20, "big").hex(), t[1].to_bytes(32, "big"), t[2].to_bytes(32, "big"))  # noqa: E731
    args = encode(ARGS, [abi(keys["primary"]), exp["H"], abi(keys["backup"]), exp["BH"], exp["recoveryDelay"],
                         "0x" + word(exp["entryPoint"]).to_bytes(20, "big").hex()])
    if rc.get("contractAddress") is None:
        bad.append("not a direct deployment (a factory's is not supported): have it deployed directly")
        return bad
    need(rc["contractAddress"].lower() == addr.lower() and word(rc["status"]) == 1,
         "the deployment transaction did not create this account")
    need(hx(tx["input"]) == creation + args, "the deployment is not this build with the owner's keys")
    return bad


def rehearsal_ok(exp: dict) -> bool:
    """Checked here, with no network: a backup signature is not sent anywhere before a recovery."""
    r, k = exp["rehearsal"], exp["backup"]
    return "pk" in k and k["artifact"] == "SlhDsaVerifier.sol/SlhDsaSha2_128sVerifier" and \
        S.verify(B.rehearsal_digest(exp["chainId"], exp["address"], hx(r["challenge"])), hx(r["sig"]), hx(k["pk"]))


def verdict(exp: dict, urls: list, again: bool = False, rpc=None):
    """(reasons to refuse, reasons for no verdict yet, code hashes seen). Accepted only if both lists are empty."""
    refuse, undecided, seen = [], [], set()
    for n in (set() if is_8141(exp) else {CONTRACT[kind_of(exp)]}) | {exp[r]["artifact"] for r in ("primary", "backup") if "artifact" in exp[r]}:
        if stale_sources(n):
            undecided.append(f"out/{n} is older than its source: run forge build")
    if distinct(urls) < 2:
        undecided.append("only one RPC: it could show you anything. Give two from different operators")
    if "rehearsal" not in exp:
        undecided.append("no backup rehearsal: nobody has shown yet that the backup key can sign")
    elif not rehearsal_ok(exp):
        refuse.append("the backup key's rehearsal signature does not verify (SLH-DSA backups only)")
    for u in urls:
        try:
            refuse += [f"{u}: {b}" for b in accept(exp, u, again, rpc, seen)]
        except NotYet as e:
            undecided.append(f"{u}: {e}")
        except Exception as e:  # noqa: BLE001
            undecided.append(f"{u}: could not finish: {type(e).__name__}: {e}")
    if len(seen) > 1:
        refuse.append("the RPCs show different code at the account")
    return refuse, undecided, seen


def main(a: list) -> int:
    urls = [a[i + 1] for i, x in enumerate(a[:-1]) if x == "--rpc"]
    if not a or a[0].startswith("--") or not urls:
        print(__doc__)
        return 2
    exp = json.load(open(a[0]))
    refuse, undecided, seen = verdict(exp, urls, "--again" in a)
    for t, xs in (("REFUSE", refuse), ("not decided", undecided)):
        for x in xs:
            print(f"  {t}: {x}")
    print("REFUSE: do not move anything in" if refuse else "NOT DECIDED: do not move anything in" if undecided else "ACCEPT")
    if not refuse and not undecided and is_8141(exp):
        print("code hash for signing: " + seen.pop())
    return 1 if refuse else 2 if undecided else 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as e:  # noqa: BLE001
        print(f"NOT DECIDED: {type(e).__name__}: {e}")
        sys.exit(2)
