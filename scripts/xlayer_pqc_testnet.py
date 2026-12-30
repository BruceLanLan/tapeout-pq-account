#!/usr/bin/env python3
"""X Layer TESTNET (chain 1952): our SLH-DSA key verified by X Layer's NATIVE SLH-DSA precompile. 2026-12-13.

X Layer testnet serves two post-quantum verification precompiles (okx/xlayer-sdk, pqc/rust/slh-dsa/README.md):
SLH-DSA-SHA2-128s at 0x786C617965720000000000000000000000000101, input pk(32) ‖ msg(32) ‖ sig(7856) = 7,920 bytes,
pure mode with an empty context, 30,000 gas flat, output one word 1 / 0. That is exactly the BEP-736 interface our
PqAccount v6 already speaks to external verifiers (src/SlhDsaVerifier.sol, src/Bep736Wrapper.sol). So nothing in the
account changes: its SLH-DSA key points at a Bep736Wrapper(0x786C…0101, 7920, gas cap) instead of the 790k-gas EVM
verifier.

Read-only against the REAL testnet node (keyless eth_call / eth_estimateGas, https://testrpc.xlayer.tech by default,
PQ_XLAYER_TESTNET to override): nothing is deployed there and no transaction is sent. The wrapper and the account
are built on a plain local anvil (no fork), and their runtime code and storage are then handed to the testnet node
as eth_call STATE OVERRIDES, so the account's own verification path runs on X Layer's node against its precompile.
Checks:
  1. the precompile accepts signatures from pq/slhdsa.py (byte-identical to OpenSSL, scripts/slhdsa_crosscheck.py)
     and rejects a flipped bit in the public key, the message and the signature;
  2. a direct execute() of the account, signed with the SLH-DSA key behind the wrapper, succeeds on the node; the same
     calldata with one flipped signature bit reverts (BadSig);
  3. ERC-4337: handleOps on the node's EntryPoint v0.7 with the signed UserOperation succeeds; tampered, it reverts;
  4. gas: eth_estimateGas is a gas LIMIT, not gas used. Gas used is derived as max(estimate - gap, EIP-7623 calldata
     floor), with the estimate-vs-used gap measured on the X Layer mainnet fork (reports/xlayer-fork.json, run that
     first); compared with the same account on the EVM verifier there.
  5. ML-DSA-65 (0x786C…0100) through src/XLayerMlDsa65Wrapper.sol: precompile, wrapper, direct execute, 4337;
  6. key lifecycle: WOTS+C primary rotated to ML-DSA-65, then recovered by the WOTS+C backup onto a second
     ML-DSA-65 key with an SLH-DSA backup; finalize refused at readyAt - 1, accepted at readyAt (block time override);
     the same rotate refused on X Layer MAINNET (written before mainnet activated the precompiles on
     2026-12-23; since then that refusal no longer holds). See lifecycle() for how the steps chain;
  7. a combined key, WOTS+C AND ML-DSA-65 (src/WotsMlDsa65Verifier.sol): verifier, direct execute, 4337, rotate onto it;
     each half alone refused. Signed through pq/hybrid.py HybridSigner; the rotated-in key's first execute, and after a
     lost state HybridSigner.recover()'s reserved leaf rotating to a fresh combined key (chained as in part 6); a
     combined key as the BACKUP signing initiateRecovery (HybridSigner role="backup"), then finalize and the recovered
     combined primary's first execute (local replay through a multi-input stand-in).
Writes reports/xlayer-pqc-testnet.json. Usage: python3 scripts/xlayer_pqc_testnet.py   (exit 0 = all passed)

The same checks run on BSC Chapel (chain 97, precompiles 0x71 / 0x72 live since Hooke, 2026-12-21 06:30 UTC) through
scripts/bsc_pqc_testnet.py: only the CHAIN PROFILE below differs (addresses, the ML-DSA-65 input order, which wrapper
and combined verifier). What a MAINNET node must answer follows from a probe of its ML-DSA-65 precompile with a valid
signature: refused while it is not live, accepted once it is.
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
import warnings

PORT = int(os.environ.get("PQ_XLAYER_LOCAL_PORT", "8595"))
PROFILES = {
    "xlayer": dict(name="X Layer", chain=1952, main_chain=196, testnet="https://testrpc.xlayer.tech",
                   mainnet="https://rpc.xlayer.tech", slh="0x786C617965720000000000000000000000000101",
                   mldsa="0x786C617965720000000000000000000000000100", report="xlayer-pqc-testnet.json",
                   env="PQ_XLAYER"),
    "bsc": dict(name="BSC", chain=97, main_chain=56, testnet="https://data-seed-prebsc-1-s1.bnbchain.org:8545",
                mainnet="https://bsc-dataseed.bnbchain.org", slh="0x" + "72".zfill(40), mldsa="0x" + "71".zfill(40),
                report="bsc-pqc-testnet.json", env="PQ_BSC"),
}
PROFILE = os.environ.get("PQ_PQC_PROFILE", "xlayer")
C = PROFILES[PROFILE]
BSC = PROFILE == "bsc"
NAME = C["name"]
TESTNET = os.environ.get(C["env"] + "_TESTNET", C["testnet"])
os.environ["PQ_RPC"] = f"http://127.0.0.1:{PORT}"           # testnet_run helpers: the LOCAL anvil only
RUN = tempfile.mkdtemp(prefix="pq-xlpqc-")
os.environ["PQ_RUN_DIR"] = RUN

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from eth_abi import encode  # noqa: E402

import testnet_run as T  # noqa: E402
from pq import account as A  # noqa: E402
from pq import account_v6 as V  # noqa: E402
from pq import fork as F  # noqa: E402
from pq import hybrid as HY  # noqa: E402
from pq import pqsig as PQ  # noqa: E402
from pq import slhdsa as S  # noqa: E402

CHAIN_ID = C["chain"]
T.CHAIN_ID = CHAIN_ID
XL_SLH, XL_MLDSA = C["slh"], C["mldsa"]
SLH_AT, ML_AT = ("0x72", "0x71") if BSC else ("0x786C…0101", "0x786C…0100")
OPENSSL = os.environ.get("OPENSSL", "/opt/homebrew/bin/openssl")       # needs OpenSSL >= 3.5 (ML-DSA)
GAS_CAP = 100_000                                             # forwarded to the precompile (30,000 flat)
# LOCAL deployer, never funded on any real chain. Not anvil's well-known key 0: the addresses that key deploys to
# already carry other people's contracts and storage on public testnets, and a stateDiff override keeps every slot it
# does not name (2026-12-22: on Chapel our account inherited a foreign epoch and refused a valid signature).
DEPLOYER = "0x" + PQ.keccak(b"TAPEOUT-PQ local-only deployer for node overrides v1").hex()
RELAYER = "0x000000000000000000000000000000000000dEaF"
SLH_SEED, BACKUP_SEED = "77" * 48, "88" * 32
ok = 0


def check(cond, what):
    global ok
    if not cond:
        raise SystemExit(f"FAIL: {what}")
    ok += 1
    print(f"ok  {what}")


def node(method, params):
    """The real X Layer testnet node. Returns (result, error)."""
    return node_at(TESTNET, method, params)


def ml_in(pk: bytes, m: bytes, sig: bytes) -> bytes:
    """The ML-DSA-65 precompile's input in THIS chain's order: X Layer pk ‖ sig ‖ m, BSC (BEP-736) pk ‖ m ‖ sig."""
    return pk + m + sig if BSC else pk + sig + m


def floor_gas(data: bytes) -> int:
    """EIP-7623 calldata floor (X Layer is at Prague): 21000 + 10 * tokens, tokens = zero bytes + 4 * nonzero."""
    z = data.count(0)
    return 21000 + 10 * (z + 4 * (len(data) - z))


class MlDsa65:
    """One ML-DSA-65 TEST key (fixed public seed) driven through the OpenSSL CLI; FIPS 204 pure, empty context."""
    PK, SIG = 1952, 3309

    def __init__(self, label: str):
        self.tmp = tempfile.mkdtemp(prefix="mldsa65-", dir=RUN)
        self.priv = os.path.join(self.tmp, "k.pem")
        seed = PQ.keccak(b"TAPEOUT-PQ test ML-DSA-65 seed " + label.encode()).hex()
        self._run("genpkey", "-algorithm", "ML-DSA-65", "-pkeyopt", "hexseed:" + seed, "-out", self.priv)
        der = self._run("pkey", "-in", self.priv, "-pubout", "-outform", "DER")
        self.pk = der[-self.PK:]
        assert len(der) == 22 + self.PK, len(der)
        self.pub = os.path.join(self.tmp, "pub.pem")
        self._run("pkey", "-in", self.priv, "-pubout", "-out", self.pub)

    @staticmethod
    def _run(*a):
        r = subprocess.run([OPENSSL, *a], capture_output=True)
        if r.returncode:
            raise RuntimeError(f"openssl {a[0]}: {r.stderr.decode()[:200]}")
        return r.stdout

    def sign(self, m: bytes) -> bytes:
        f = os.path.join(self.tmp, "m.bin")
        open(f, "wb").write(m)
        sig = self._run("pkeyutl", "-sign", "-inkey", self.priv, "-in", f)
        assert len(sig) == self.SIG, len(sig)
        return sig

    def verify(self, m: bytes, sig: bytes) -> bool:
        """OpenSSL's own verdict (the combined-key signer's self-check before release)."""
        f, g = os.path.join(self.tmp, "vm.bin"), os.path.join(self.tmp, "vs.bin")
        open(f, "wb").write(m)
        open(g, "wb").write(sig)
        r = subprocess.run([OPENSSL, "pkeyutl", "-verify", "-pubin", "-inkey", self.pub, "-in", f, "-sigfile", g],
                           capture_output=True)
        return r.returncode == 0


def flip(b: bytes, i: int) -> bytes:
    return b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]


def start_anvil():
    log = open(os.path.join(RUN, "anvil.log"), "w")
    p = subprocess.Popen(["anvil", "--port", str(PORT), "--chain-id", str(CHAIN_ID), "--silent",
                          "--code-size-limit", "24576"], stdout=log, stderr=log)
    for _ in range(60):
        try:
            T.rpc("eth_chainId", [])
            return p
        except Exception:  # noqa: BLE001
            time.sleep(0.5)
    p.kill()
    raise SystemExit("anvil did not start")


def main():
    warnings.simplefilter("ignore")
    if not shutil.which("anvil"):
        raise SystemExit("anvil not found (foundry)")
    proc = start_anvil()
    try:
        return run()
    finally:
        proc.kill()
        shutil.rmtree(RUN, ignore_errors=True)


def run():
    R = {"testnet": TESTNET, "chainId": CHAIN_ID, "precompile": XL_SLH}
    cid, err = node("eth_chainId", [])
    check(cid is not None and int(cid, 16) == CHAIN_ID, f"0: the node is {NAME} testnet (chain {CHAIN_ID})")
    R["clientVersion"] = node("web3_clientVersion", [])[0]
    tip = node("eth_getBlockByNumber", ["latest", False])[0]
    now, R["block"] = int(tip["timestamp"], 16), int(tip["number"], 16)

    # ---- 1. the precompile and our signer
    sk, pk = S.keygen(bytes.fromhex(SLH_SEED))
    msg = PQ.keccak(b"xlayer precompile check")
    sig = S.sign(msg, sk)
    raw = pk + msg + sig
    check(len(raw) == 7920, "1: input is 7,920 bytes (pk 32 + msg 32 + sig 7,856)")

    def pc(data):
        res, e = node("eth_call", [{"to": XL_SLH, "data": "0x" + data.hex()}, "latest"])
        return None if e else int(res, 16)
    check(pc(raw) == 1, f"1: {NAME}'s SLH-DSA precompile accepts a signature from pq/slhdsa.py")
    for at, what in ((5, "public key"), (40, "message"), (64 + 3000, "signature"), (7919, "last byte")):
        check(pc(flip(raw, at)) == 0, f"1: ... and rejects one flipped bit in the {what}")
    g, _ = node("eth_estimateGas", [{"to": XL_SLH, "data": "0x" + raw.hex()}])
    R["precompileCallTxGas"] = int(g, 16)

    # ---- build wrapper + account locally
    ch = T.Chain(DEPLOYER)
    T.rpc("anvil_setBalance", [ch.addr, hex(10 ** 22)])
    check(int(node("eth_getTransactionCount", [ch.addr, "latest"])[0], 16) == 0,
          "0: the local deployer was never used on the real chain (its contract addresses are empty there)")
    rc = ch.send(None, F.artifact("Bep736Wrapper") + encode(["address", "uint256", "uint256"], [XL_SLH, 7920, GAS_CAP]))
    check(F.ok(rc), f"local: Bep736Wrapper({SLH_AT}, 7920, 100000) built")
    wrapper = rc["contractAddress"]
    bk = T.wots_key(BACKUP_SEED, T.BH)
    key = V.Key.ext(wrapper, pk)
    args = encode([T.KEY_T, "uint256", T.KEY_T, "uint256", "uint256", "address"],
                  [key.t(), T.H, V.Key.wots(bk).t(), T.BH, T.DELAY, A.EP07])
    rc = ch.send(None, F.artifact("PqAccount") + args)
    check(F.ok(rc), "local: PqAccount with its SLH-DSA primary on the wrapper built")
    acct = rc["contractAddress"]
    code = {a: T.rpc("eth_getCode", [a, "latest"]) for a in (wrapper, acct)}
    slots = {}
    for i in range(32):
        v = T.rpc("eth_getStorageAt", [acct, hex(i), "latest"])
        if int(v, 16):
            slots["0x" + i.to_bytes(32, "big").hex()] = "0x" + int(v, 16).to_bytes(32, "big").hex()
    R["wrapper"], R["account"] = wrapper, acct

    def overrides(nonce_slot_extra=None):
        return {wrapper: {"code": code[wrapper]},
                acct: {"code": code[acct], "state": slots, "balance": hex(10 ** 18)}}

    # ---- 2. direct execute on the node
    leaf = 0
    op = V.ExecOp(CHAIN_ID, acct, 0, leaf, now + 3600, RELAYER, T.PAY, T.CG, b"", verifier=key.verifier)
    d = op.digest()
    proof = V.ext_proof(pk, S.sign(d, sk))
    cd = op.calldata(proof)
    call = {"from": RELAYER, "to": acct, "data": "0x" + cd.hex(), "gas": hex(3_000_000)}
    res, e = node("eth_call", [call, "latest", overrides()])
    check(e is None, f"2: direct execute verified by the precompile on the node ({(e or {}).get('message', 'ok')})")
    bad = op.calldata(flip(proof, len(proof) - 100))
    res, e = node("eth_call", [{**call, "data": "0x" + bad.hex()}, "latest", overrides()])
    check(e is not None, f"2: ... one flipped signature bit reverts ({(e or {}).get('message', '')[:60]})")
    g, e = node("eth_estimateGas", [call, "latest", overrides()])
    check(e is None, "2: eth_estimateGas of the direct execute")
    R["directEstimateGas"] = int(g, 16)
    R["directCalldataFloor"] = floor_gas(cd)

    # ---- 3. ERC-4337 through the node's EntryPoint v0.7
    gp = int(node("eth_gasPrice", [])[0], 16)
    caps = A.Caps(verification_gas=300_000, call_gas_limit=300_000, pre_verification_gas=200_000,
                  max_priority_fee=max(3 * gp, 10 ** 8), max_fee=max(3 * gp, 10 ** 8))
    leaf = 1
    intent = V.UserOpIntent(CHAIN_ID, A.EP07, acct, 0, leaf, now + 3600, caps, RELAYER, T.PAY, T.CG, b"",
                            verifier=key.verifier)
    usig = intent.signature(V.ext_proof(pk, S.sign(intent.digest(), sk)))
    uop = intent.user_op(usig, 300_000, A.call_gas_floor(T.CG, len(intent.call_data)) + 20_000, 150_000, gp, gp)
    hd = A.handle_ops_data([uop], RELAYER)
    hcall = {"from": RELAYER, "to": A.EP07, "data": "0x" + hd.hex(), "gas": hex(3_000_000)}
    res, e = node("eth_call", [hcall, "latest", overrides()])
    check(e is None, f"3: handleOps on the node's EntryPoint v0.7 lands the UserOperation ({(e or {}).get('message', 'ok')})")
    g, e = node("eth_estimateGas", [hcall, "latest", overrides()])
    R["aaEstimateGas"] = int(g, 16) if e is None else None
    R["aaCalldataFloor"] = floor_gas(hd)
    badu = intent.user_op(usig[:-100] + bytes([usig[-100] ^ 1]) + usig[-99:], 300_000,
                          A.call_gas_floor(T.CG, len(intent.call_data)) + 20_000, 150_000, gp, gp)
    res, e = node("eth_call", [{**hcall, "data": "0x" + A.handle_ops_data([badu], RELAYER).hex()}, "latest",
                               overrides()])
    check(e is not None, f"3: ... a tampered UserOperation is refused ({(e or {}).get('message', '')[:60]})")
    R["userOpVerificationGasLimit"] = 300_000

    # ---- 4. compare with the EVM verifier (mainnet fork run)
    # eth_estimateGas is the gas LIMIT the call needs, not gas used: the account and the EntryPoint check that enough
    # gas is left for the declared inner-call gas before running it. On the mainnet fork the gap (estimate - receipt
    # gasUsed) is the same for all three accounts (it does not depend on the verifier), so: gas used here =
    # max(estimate - gap, EIP-7623 calldata floor). The floor is what binds for a 7.9 KB signature.
    p = os.path.join(F.ROOT, "reports/xlayer-fork.json")
    f = json.load(open(p))["accounts"]
    gaps = {k: {f[a][k]["estimateGas"] - (f[a][k]["gasUsed"] if k == "direct" else f[a][k]["handleOpsGas"])
                for a in f} for k in ("direct", "aa")}
    check(all(len(v) == 1 for v in gaps.values()), f"4: estimate-vs-used gap identical for all accounts on the fork {gaps}")
    gd, ga = gaps["direct"].pop(), gaps["aa"].pop()
    R["estimateMinusUsedGap(mainnetFork)"] = {"direct": gd, "aa": ga}
    R["directGasUsedDerived"] = max(R["directEstimateGas"] - gd, R["directCalldataFloor"])
    R["aaGasUsedDerived"] = max(R["aaEstimateGas"] - ga, R["aaCalldataFloor"])
    R["directExecutionGasDerived"] = R["directEstimateGas"] - gd
    R["aaExecutionGasDerived"] = R["aaEstimateGas"] - ga
    R["directGasEvmVerifier(mainnetFork)"] = f["slh"]["direct"]["gasUsed"]
    R["aaGasEvmVerifier(mainnetFork)"] = f["slh"]["aa"]["handleOpsGas"]
    # ---- 5. ML-DSA-65 (X Layer's other precompile) through XLayerMlDsa65Wrapper (reorders pk‖m‖sig -> pk‖sig‖m)
    ml = MlDsa65("xlayer-primary")
    mm = PQ.keccak(b"xlayer ml-dsa-65 precompile check")
    msig = ml.sign(mm)

    def pcm(data):
        res, e = node("eth_call", [{"to": XL_MLDSA, "data": "0x" + data.hex()}, "latest"])
        return None if e else int(res, 16)
    mraw = ml_in(ml.pk, mm, msig)                                     # the precompile's own order
    check(pcm(mraw) == 1, f"5: {NAME}'s ML-DSA-65 precompile accepts an OpenSSL ML-DSA-65 signature")
    check(pcm(ml_in(ml.pk, mm, flip(msig, 100))) == 0 and pcm(ml_in(ml.pk, flip(mm, 31), msig)) == 0,
          "5: ... and rejects one flipped bit in the signature / the message")
    other = ml.pk + msig + mm if BSC else ml.pk + mm + msig
    check(pcm(other) == 0, "5: ... and rejects X Layer's pk‖sig‖m order" if BSC else
          "5: ... and rejects our pk‖m‖sig order passed through unchanged")
    if BSC:
        rc = ch.send(None, F.artifact("Bep736Wrapper") + encode(["address", "uint256", "uint256"],
                                                                [XL_MLDSA, 5293, GAS_CAP]))
    else:
        rc = ch.send(None, F.artifact("XLayerMlDsa65Wrapper") + encode(["uint256"], [GAS_CAP]))
    check(F.ok(rc), "local: " + ("Bep736Wrapper(0x71, 5293, 100000)" if BSC else "XLayerMlDsa65Wrapper(100000)")
          + " built")
    mwrap = rc["contractAddress"]
    mkey = V.Key.ext(mwrap, ml.pk)
    margs = encode([T.KEY_T, "uint256", T.KEY_T, "uint256", "uint256", "address"],
                   [mkey.t(), T.H, V.Key.wots(bk).t(), T.BH, T.DELAY, A.EP07])
    rc = ch.send(None, F.artifact("PqAccount") + margs)
    check(F.ok(rc), "local: PqAccount with an ML-DSA-65 primary on the wrapper built")
    macct = rc["contractAddress"]
    mcode = {a: T.rpc("eth_getCode", [a, "latest"]) for a in (mwrap, macct)}
    mslots = {}
    for i in range(32):
        v = T.rpc("eth_getStorageAt", [macct, hex(i), "latest"])
        if int(v, 16):
            mslots["0x" + i.to_bytes(32, "big").hex()] = "0x" + int(v, 16).to_bytes(32, "big").hex()
    mov = {mwrap: {"code": mcode[mwrap]}, macct: {"code": mcode[macct], "state": mslots, "balance": hex(10 ** 18)}}
    wcall = {"to": mwrap, "data": "0x" + (ml.pk + mm + msig).hex()}
    res, e = node("eth_call", [wcall, "latest", mov])
    check(e is None and int(res, 16) == 1, "5: the wrapper on the node answers 1 for pk‖m‖sig")

    op = V.ExecOp(CHAIN_ID, macct, 0, 0, now + 3600, RELAYER, T.PAY, T.CG, b"", verifier=mkey.verifier)
    mproof = V.ext_proof(ml.pk, ml.sign(op.digest()))
    mcd = op.calldata(mproof)
    mcall = {"from": RELAYER, "to": macct, "data": "0x" + mcd.hex(), "gas": hex(3_000_000)}
    res, e = node("eth_call", [mcall, "latest", mov])
    check(e is None, f"5: ML-DSA-65 direct execute verified by the precompile ({(e or {}).get('message', 'ok')})")
    res, e = node("eth_call", [{**mcall, "data": "0x" + op.calldata(flip(mproof, len(mproof) - 50)).hex()},
                               "latest", mov])
    check(e is not None, "5: ... one flipped signature bit reverts")
    g, e = node("eth_estimateGas", [mcall, "latest", mov])
    R["mldsa65"] = {"precompile": XL_MLDSA, "wrapper": mwrap, "account": macct,
                    "directEstimateGas": int(g, 16), "directCalldataFloor": floor_gas(mcd),
                    "directCalldataBytes": len(mcd)}
    intent = V.UserOpIntent(CHAIN_ID, A.EP07, macct, 0, 1, now + 3600, caps, RELAYER, T.PAY, T.CG, b"",
                            verifier=mkey.verifier)
    musig = intent.signature(V.ext_proof(ml.pk, ml.sign(intent.digest())))
    muop = intent.user_op(musig, 300_000, A.call_gas_floor(T.CG, len(intent.call_data)) + 20_000, 150_000, gp, gp)
    mhd = A.handle_ops_data([muop], RELAYER)
    mh = {"from": RELAYER, "to": A.EP07, "data": "0x" + mhd.hex(), "gas": hex(3_000_000)}
    res, e = node("eth_call", [mh, "latest", mov])
    check(e is None, f"5: ML-DSA-65 UserOperation passes validation in handleOps ({(e or {}).get('message', 'ok')})")
    g, e = node("eth_estimateGas", [mh, "latest", mov])
    M = R["mldsa65"]
    M.update({"aaEstimateGas": int(g, 16), "aaCalldataFloor": floor_gas(mhd), "aaCalldataBytes": len(mhd),
              "userOpSignatureBytes": len(musig)})
    M["directExecutionGasDerived"] = M["directEstimateGas"] - gd
    M["aaExecutionGasDerived"] = M["aaEstimateGas"] - ga
    M["directGasUsedDerived"] = max(M["directExecutionGasDerived"], M["directCalldataFloor"])
    M["aaGasUsedDerived"] = max(M["aaExecutionGasDerived"], M["aaCalldataFloor"])
    R["wotsGas(mainnetFork)"] = {"direct": f["wots"]["direct"]["gasUsed"], "aa": f["wots"]["aa"]["handleOpsGas"]}
    lifecycle(ch, R, now, wrapper, mwrap, gd)
    hybrid(ch, R, now, gd, ga)

    json.dump(R, open(os.path.join(F.ROOT, "reports", C["report"]), "w"), indent=1)
    print(json.dumps(R, indent=1))
    print(f"{NAME} testnet precompile: {ok} checks passed")
    return 0


# ---------------------------------------------------------------- 6. key lifecycle on the node
MAINNET = os.environ.get(C["env"] + "_MAINNET", C["mainnet"])
LP_SEED, LB_SEED, NB_SLH_SEED = "a1" * 32, "b2" * 32, "66" * 48
RETIRED_SLOT, CANCELLED_SLOT = 19, 20           # forge inspect PqAccount storageLayout


def node_at(url, method, params):
    """Read-only JSON-RPC (eth_call / eth_estimateGas / eth_getCode ...): a dropped connection is retried, up to 4
    times; a JSON-RPC error is returned as is, never retried."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    for i in range(5):
        req = urllib.request.Request(url, body, {"content-type": "application/json", "user-agent": "pq-xlayer/1"})
        try:
            r = json.load(T.OPENER.open(req, timeout=60))
            return r.get("result"), r.get("error")
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            if i == 4:
                raise
            time.sleep(3 * (i + 1))


def snapshot(acct, roots):
    """Non-zero storage of the LOCAL account: slots 0..31 plus retired[r] / cancelledPop[r] for the given roots.
    The account does not exist on the testnet, so every other slot there reads 0, as it does locally."""
    s = {}
    keys = [hex(i) for i in range(32)]
    for r in roots:
        for base in (RETIRED_SLOT, CANCELLED_SLOT):
            keys.append("0x" + PQ.keccak(r + base.to_bytes(32, "big")).hex())
    for k in keys:
        v = T.rpc("eth_getStorageAt", [acct, k, "latest"])
        if int(v, 16):
            s["0x" + int(k, 16).to_bytes(32, "big").hex()] = "0x" + int(v, 16).to_bytes(32, "big").hex()
    return s


def reverted_with(e, err):
    """The node's eth_call error carries the revert data: check the custom error's selector, not just 'reverted'."""
    data = (e or {}).get("data") or ""
    return isinstance(data, str) and data[:10].lower() == "0x" + F.sel(err).hex()


def lifecycle(ch, R, now, wrapper, mwrap, gd):
    """A WOTS+C account moves its primary to ML-DSA-65 (rotate), then its WOTS backup recovers it onto a second
    ML-DSA-65 key with an SLH-DSA key as the new backup. eth_simulateV1 is not served by the testnet node, so the
    steps are chained this way: each step runs LOCALLY first (X Layer's two precompiles replaced by stand-ins that
    answer 1 only for the one exact input expected, so a wrong byte still fails) to get the next storage state;
    every step is ALSO run on the testnet node against the state before it, where the real precompiles verify.
    A local stand-in never decides a check: only node results are checked."""
    L = R.setdefault("lifecycle", {})
    vu = now + 30 * 86400                       # outlives the 7-day recovery delay
    ex = json.load(open(os.path.join(F.ROOT, "out/XLayerMlDsa65Wrapper.t.sol/ExpectInput.json")))
    rc = ch.send(None, bytes.fromhex(ex["bytecode"]["object"][2:]))
    stand_in = T.rpc("eth_getCode", [rc["contractAddress"], "latest"])
    for a in (XL_MLDSA, XL_SLH):
        T.rpc("anvil_setCode", [a, stand_in])

    def expect(pc, data):
        T.rpc("anvil_setStorageAt", [pc, "0x0", "0x" + PQ.keccak(data).hex()])

    lp, lb = T.wots_key(LP_SEED, T.H), T.wots_key(LB_SEED, T.BH)
    args = encode([T.KEY_T, "uint256", T.KEY_T, "uint256", "uint256", "address"],
                  [V.Key.wots(lp).t(), T.H, V.Key.wots(lb).t(), T.BH, T.DELAY, A.EP07])
    rc = ch.send(None, F.artifact("PqAccount") + args)
    check(F.ok(rc), "local: PqAccount (WOTS+C primary, WOTS+C backup) built for the lifecycle")
    acct = rc["contractAddress"]
    L["account"] = acct
    codes = {a: T.rpc("eth_getCode", [a, "latest"]) for a in (wrapper, mwrap, acct)}
    roots = [lp.root, lb.root]

    def ov(state):
        return {wrapper: {"code": codes[wrapper]}, mwrap: {"code": codes[mwrap]},
                acct: {"code": codes[acct], "state": state, "balance": hex(10 ** 18)}}

    def call(data, state, url=TESTNET, t=None):
        p = [{"from": RELAYER, "to": acct, "data": "0x" + data.hex(), "gas": hex(3_000_000)}, "latest", ov(state)]
        if t is not None:
            p.append({"time": hex(t)})
        return node_at(url, "eth_call", p)

    def est(data, state, t=None):
        p = [{"from": RELAYER, "to": acct, "data": "0x" + data.hex(), "gas": hex(3_000_000)}, "latest", ov(state)]
        if t is not None:
            p.append({"time": hex(t)})
        g, e = node_at(TESTNET, "eth_estimateGas", p)
        return int(g, 16) if e is None else None

    def wots_exec(key, cid, leaf, epoch, target, value, cg, data):
        op = V.ExecOp(cid, acct, epoch, leaf, vu, target, value, cg, data)
        return op.calldata(V.wots_proof(*key.sign(leaf, op.digest())))

    def ml_exec(ml, k, leaf, epoch):
        op = V.ExecOp(CHAIN_ID, acct, epoch, leaf, vu, RELAYER, T.PAY, T.CG, b"", verifier=k.verifier)
        return op.calldata(V.ext_proof(ml.pk, ml.sign(op.digest())))

    def is_true(res, e):
        return e is None and res is not None and int(res, 16) == 1

    # 6.1 rotate the WOTS+C primary onto ML-DSA-65 (proof of possession verified by the precompile)
    S0 = snapshot(acct, roots)
    ml1 = MlDsa65("xlayer-rotate")
    K1 = V.Key.ext(mwrap, ml1.pk)
    m1 = V.pop_digest(CHAIN_ID, acct, V.POP_ROTATE, 1, K1)
    s1 = ml1.sign(m1)
    pop1 = V.ext_proof(ml1.pk, s1)
    RG = 500_000
    d_rot = wots_exec(lp, CHAIN_ID, 0, 0, acct, 0, RG, V.rotate_data(K1, pop1))
    check(is_true(*call(d_rot, S0)),
          f"6: rotate WOTS+C -> ML-DSA-65 succeeds on the node (execute returns true; PoP verified by {ML_AT})")
    d_bad = wots_exec(lp, CHAIN_ID, 1, 0, acct, 0, RG, V.rotate_data(K1, pop1[:-50] + bytes([pop1[-50] ^ 1]) + pop1[-49:]))
    res, e = call(d_bad, S0)
    check(e is None and int(res, 16) == 0, "6: ... with one flipped PoP bit the rotate is refused (execute returns false)")
    L["rotateEstimateGas"] = est(d_rot, S0)
    # mainnet: while its ML-DSA-65 precompile is not live, the same rotate must be refused (no key on a dead verifier);
    # once it is live, it must pass. Which of the two holds is probed first, on the bare precompile.
    mid = C["main_chain"]
    pres, _ = node_at(MAINNET, "eth_call", [{"to": XL_MLDSA, "data": "0x" + ml_in(ml1.pk, m1, s1).hex()}, "latest"])
    live = bool(pres) and pres != "0x" and int(pres, 16) == 1
    R["mainnetMlDsa65Live"] = live
    m196 = V.pop_digest(mid, acct, V.POP_ROTATE, 1, K1)
    d196 = wots_exec(lp, mid, 2, 0, acct, 0, RG, V.rotate_data(K1, V.ext_proof(ml1.pk, ml1.sign(m196))))
    cid196, _ = node_at(MAINNET, "eth_chainId", [])
    res, e = call(d196, S0, url=MAINNET)
    wres, we = node_at(MAINNET, "eth_call", [{"to": mwrap, "data": "0x" + (ml1.pk + m1 + s1).hex()}, "latest",
                                              {mwrap: {"code": codes[mwrap]}}])
    check(we is None and int(wres, 16) == int(live),
          f"6: on {NAME} MAINNET the ML-DSA-65 wrapper answers {int(live)} for a valid signature "
          f"(precompile {'live' if live else 'not live'})")
    check(cid196 is not None and int(cid196, 16) == mid and e is None and int(res, 16) == int(live),
          f"6: on {NAME} MAINNET the same rotate is " + ("accepted (precompile live)" if live else
          "refused: execute runs, PoP fails (no ML-DSA-65 precompile yet)"))
    expect(XL_MLDSA, ml_in(ml1.pk, m1, s1))
    rc = ch.send(acct, d_rot, gas=1_500_000)
    check(F.ok(rc) and ch.uint(acct, "epoch()") == 1, "local: rotate replayed to get the next state")
    roots.append(K1.root)
    S1 = snapshot(acct, roots)

    # 6.2 the ML-DSA-65 key signs; the old WOTS+C key no longer does
    d = ml_exec(ml1, K1, 1, 1)
    check(is_true(*call(d, S1)), "6: after the rotate, the ML-DSA-65 key's execute succeeds on the node")
    old = wots_exec(lp, CHAIN_ID, 3, 1, RELAYER, T.PAY, T.CG, b"")
    res, e = call(old, S1)
    check(reverted_with(e, "BadSig()"), "6: ... and the old WOTS+C key is refused (BadSig)")

    # 6.3 recovery by the WOTS+C backup: new primary ML-DSA-65, new backup SLH-DSA (both PoPs on the precompiles)
    ml2 = MlDsa65("xlayer-recover")
    K2 = V.Key.ext(mwrap, ml2.pk)
    nsk, npk = S.keygen(bytes.fromhex(NB_SLH_SEED))
    NB = V.Key.ext(wrapper, npk)
    rop = V.RecoveryOp(CHAIN_ID, acct, 0, 0, vu, K2, NB)
    rproof = V.wots_proof(*lb.sign(0, rop.digest()))
    m2 = V.pop_digest(CHAIN_ID, acct, V.POP_RECOVER, 1, K2)
    s2 = ml2.sign(m2)
    mnb = V.pop_digest(CHAIN_ID, acct, V.POP_NEW_BACKUP, 1, NB)
    snb = S.sign(mnb, nsk)
    d_init = rop.calldata(rproof, V.ext_proof(ml2.pk, s2), V.ext_proof(npk, snb))
    res, e = call(d_init, S1)
    check(e is None, f"6: initiateRecovery signed by the WOTS+C backup succeeds on the node "
                     f"({(e or {}).get('message', 'ok')}); PoPs verified by both precompiles")
    snb_bad = snb[:-9] + bytes([snb[-9] ^ 1]) + snb[-8:]
    res, e = call(rop.calldata(rproof, V.ext_proof(ml2.pk, s2), V.ext_proof(npk, snb_bad)), S1)
    check(reverted_with(e, "BadPop()"), "6: ... with one flipped bit in the SLH-DSA backup's PoP it reverts (BadPop)")
    L["initiateRecoveryEstimateGas"] = est(d_init, S1)
    L["initiateRecoveryCalldataBytes"] = len(d_init)
    L["initiateRecoveryCalldataFloor"] = floor_gas(d_init)
    expect(XL_MLDSA, ml_in(ml2.pk, m2, s2))
    expect(XL_SLH, npk + mnb + snb)
    rc = ch.send(acct, d_init, gas=3_000_000)
    ready = ch.uint(acct, "readyAt()")
    check(F.ok(rc) and ready > 0, "local: initiateRecovery replayed to get the pending state")
    roots += [K2.root, NB.root]
    S2 = snapshot(acct, roots)

    # 6.4 finalize: refused one second early, accepted at readyAt (block time overridden on the node)
    FIN = F.sel("finalizeRecovery()")
    res, e = call(FIN, S2, t=ready - 1)
    check(reverted_with(e, "NotReady()"), "6: finalizeRecovery one second before readyAt is refused on the node (NotReady)")
    res, e = call(FIN, S2, t=ready)
    check(e is None, "6: finalizeRecovery at readyAt succeeds on the node")
    L["finalizeEstimateGas"] = est(FIN, S2, t=ready)
    T.rpc("evm_setNextBlockTimestamp", [hex(ready)])
    rc = ch.send(acct, FIN, gas=500_000)
    check(F.ok(rc) and ch.uint(acct, "epoch()") == 2 and ch.uint(acct, "backupEpoch()") == 1,
          "local: finalize replayed (epoch 2, backupEpoch 1)")
    S3 = snapshot(acct, roots)

    # 6.5 the recovered ML-DSA-65 key signs; the rotated-out one does not; the backup is now SLH-DSA
    d = ml_exec(ml2, K2, 1, 2)
    check(is_true(*call(d, S3, t=ready + 60)), "6: after recovery, the new ML-DSA-65 key's execute succeeds on the node")
    res, e = call(ml_exec(ml1, K1, 2, 2), S3, t=ready + 60)
    check(reverted_with(e, "BadSig()"), "6: ... and the replaced ML-DSA-65 key is refused (BadSig)")
    res, e = call(F.sel("backupVerifier()"), S3, t=ready + 60)
    check(e is None and ("0x" + res[-40:]).lower() == wrapper.lower(),
          "6: the node reads the new backup key as SLH-DSA behind the Bep736Wrapper")
    L.update({"rotateTo": "ML-DSA-65", "recoveredTo": "ML-DSA-65", "newBackup": "SLH-DSA-SHA2-128s",
              "recoveryDelaySeconds": T.DELAY, "note": "estimates are gas limits on the node, not gas used"})


# ---------------------------------------------------------------- 7. WOTS+C AND ML-DSA-65 (src/WotsMlDsa65Verifier.sol)
HY_H = 8
HY_SEED, HY_ROT_SEED, HY_ACCT_SEED, HY_NEXT_SEED = "d4" * 32, "e5" * 32, "f6" * 32, "a7" * 32
HY_BK_SEED, HY_BK_ACCT_SEED, HY_REC_K_SEED, HY_REC_NB_SEED = "b8" * 32, "c9" * 32, "da" * 32, "eb" * 32


class Hybrid:
    """A combined TEST key: WOTS+C tree (pq/pqsig.py) + ML-DSA-65 (OpenSSL). Leaf = the account's sequence number."""

    def __init__(self, seed_hex, label, verifier):
        self.w = T.wots_key(seed_hex, HY_H)
        self.ml = MlDsa65(label)
        self.pk = self.w.pub_seed + self.w.root + self.ml.pk
        self.key = V.Key.ext(verifier, self.pk)

    def halves(self, leaf, m):
        salt, sig, auth = self.w.sign(leaf, m)
        wots = leaf.to_bytes(32, "big") + salt.to_bytes(32, "big") + b"".join(sig) + b"".join(auth)
        return wots, self.ml.sign(m)

    def proof(self, leaf, m):
        w, s = self.halves(leaf, m)
        return V.ext_proof(self.pk, w + s)


def accept_inputs(inputs):
    """LOCAL stand-in at the ML-DSA-65 address that answers 1 iff storage[keccak(input)] == 1 (raw runtime:
    calldatacopy, keccak, sload, eq 1, return one word), armed with `inputs`."""
    T.rpc("anvil_setCode", [XL_MLDSA, "0x365f5f37365f205460011460" + "0052" + "60205ff3"])
    for x in inputs:
        T.rpc("anvil_setStorageAt", [XL_MLDSA, "0x" + PQ.keccak(x).hex(), "0x" + "00" * 31 + "01"])


def hybrid(ch, R, now, gd, ga):
    Y = R.setdefault("wotsMlDsa65", {})
    # its constructor asks the precompile a known-answer vector
    init = (F.artifact("WotsMlDsa65VerifierBep736") + encode(["uint256", "uint256", "address"], [HY_H, GAS_CAP, XL_MLDSA])
            if BSC else F.artifact("WotsMlDsa65Verifier") + encode(["uint256", "uint256"], [HY_H, GAS_CAP]))
    d = open(os.path.join(F.ROOT, "test/fixtures/wots-mldsa65-eip8051-input.bin"), "rb").read()
    single = T.rpc("eth_getCode", [XL_MLDSA, "latest"])
    accept_inputs([ml_in(d[64:2016], d[2016:2048], d[4416:])])
    rc = ch.send(None, init)
    T.rpc("anvil_setCode", [XL_MLDSA, single])
    check(F.ok(rc), f"local: combined verifier (H={HY_H}, {GAS_CAP}) built")
    hv = rc["contractAddress"]
    hcode = T.rpc("eth_getCode", [hv, "latest"])
    res, e = node("eth_call", [{"data": "0x" + init.hex(), "gas": hex(10_000_000)}, "latest"])
    check(e is None and res == hcode, "7: the verifier's deploy-time self-check passes against the node's real "
                                      "precompile, and its runtime code equals the local one")
    hk = Hybrid(HY_SEED, "xlayer-hybrid", hv)
    # 7.2 / 7.3 sign through the wallet's combined-key signer (pq/hybrid.py): state file, ledger, high-water, op.leaf
    # = WOTS leaf, op.verifier = hv. 7.1 and the bit flips use the raw test key (leaf 9, never handed out below)
    sd = os.path.join(RUN, "hybrid-signer")
    os.makedirs(sd, exist_ok=True)
    led = PQ.KeyLedger.create(os.path.join(sd, "keys.jsonl"))
    hwm = PQ.FileHighWater.create(os.path.join(sd, "high-water.jsonl"))
    hs = HY.HybridSigner.new(hk.w, hk.ml, hv, os.path.join(sd, "primary.json"), led, hwm, reserve=2)
    check(hs.key == hk.key, "local: HybridSigner's on-chain key = the test key (same pk, verifier)")
    Y.update({"verifier": hv, "inputBytes": 7469 + 32 * HY_H, "proofBytes": 2 + len(hk.pk) + 32 * (2 + 64 + HY_H) + 3309})

    # 7.1 the verifier itself on the node
    m = PQ.keccak(b"xlayer wots+c and ml-dsa-65 check")
    w, s = hk.halves(9, m)
    vin = hk.pk + m + w + s

    def q(data, url=TESTNET):
        res, e = node_at(url, "eth_call", [{"to": hv, "data": "0x" + data.hex()}, "latest", {hv: {"code": hcode}}])
        return None if e else int(res, 16)
    check(q(vin) == 1, f"7: combined verifier on the node answers 1 (WOTS+C in the EVM, ML-DSA-65 by {ML_AT})")
    check(q(hk.pk + m + w + flip(s, 100)) == 0, "7: ... ML-DSA-65 half flipped, WOTS+C valid -> 0")
    check(q(hk.pk + m + flip(w, 64 + 32 * 10 + 3) + s) == 0, "7: ... WOTS+C half flipped, ML-DSA-65 valid -> 0")
    live = R["mainnetMlDsa65Live"]
    check(q(vin, url=MAINNET) == int(live), f"7: on {NAME} MAINNET it answers {int(live)} (ML-DSA-65 precompile "
          + ("live)" if live else "not live): fail closed"))

    # 7.2 an account whose primary is the combined key
    bk = T.wots_key(BACKUP_SEED, T.BH)
    args = encode([T.KEY_T, "uint256", T.KEY_T, "uint256", "uint256", "address"],
                  [hk.key.t(), T.H, V.Key.wots(bk).t(), T.BH, T.DELAY, A.EP07])
    rc = ch.send(None, F.artifact("PqAccount") + args)
    check(F.ok(rc), "local: PqAccount with a WOTS+C AND ML-DSA-65 primary built")
    acct = rc["contractAddress"]
    acode = T.rpc("eth_getCode", [acct, "latest"])
    st = snapshot(acct, [])
    ov = {hv: {"code": hcode}, acct: {"code": acode, "state": st, "balance": hex(10 ** 18)}}

    def call(data, method="eth_call", to=None):
        p = [{"from": RELAYER, "to": to or acct, "data": "0x" + data.hex(), "gas": hex(3_000_000)}, "latest", ov]
        return node_at(TESTNET, method, p)

    vu = now + 30 * 86400                       # part 6 warped the LOCAL chain 7 days; 7.4 / 7.5 replay there
    l0 = hs.allocate()
    op = V.ExecOp(CHAIN_ID, acct, 0, l0, vu, RELAYER, T.PAY, T.CG, b"", verifier=hv)
    pr = hs.sign(l0, op)
    wo = 2 + len(hk.pk)                                    # WOTS half starts here; ML-DSA-65 half = last 3309 bytes
    cd = op.calldata(pr)
    res, e = call(cd)
    check(e is None and int(res, 16) == 1, f"7: direct execute signed by HybridSigner (leaf {l0}) succeeds on the node")
    res, e = call(op.calldata(flip(pr, len(pr) - HY.ML_SIG + 200)))
    check(reverted_with(e, "BadSig()"), "7: ... ML-DSA-65 half flipped -> BadSig")
    res, e = call(op.calldata(flip(pr, wo + 64 + 5)))
    check(reverted_with(e, "BadSig()"), "7: ... WOTS+C half flipped -> BadSig")
    g, _ = call(cd, "eth_estimateGas")
    Y["directEstimateGas"], Y["directCalldataFloor"], Y["directCalldataBytes"] = int(g, 16), floor_gas(cd), len(cd)

    gp = int(node("eth_gasPrice", [])[0], 16)
    # same op gas fields as parts 3 and 5, so the fork-measured estimate-vs-used gap applies unchanged
    caps = A.Caps(verification_gas=300_000, call_gas_limit=300_000, pre_verification_gas=200_000,
                  max_priority_fee=max(3 * gp, 10 ** 8), max_fee=max(3 * gp, 10 ** 8))
    l1 = hs.allocate()
    intent = V.UserOpIntent(CHAIN_ID, A.EP07, acct, 0, l1, vu, caps, RELAYER, T.PAY, T.CG, b"", verifier=hv)
    usig = intent.signature(hs.sign(l1, intent))
    uop = intent.user_op(usig, 300_000, A.call_gas_floor(T.CG, len(intent.call_data)) + 20_000, 150_000, gp, gp)
    hd = A.handle_ops_data([uop], RELAYER)
    res, e = call(hd, to=A.EP07)
    check(e is None, f"7: handleOps signed by HybridSigner (leaf {l1}) passes on the node "
                     f"({(e or {}).get('message', 'ok')})")
    g, _ = call(hd, "eth_estimateGas", to=A.EP07)
    Y.update({"aaEstimateGas": int(g, 16), "aaCalldataFloor": floor_gas(hd), "aaCalldataBytes": len(hd),
              "userOpSignatureBytes": len(usig)})
    for k in ("direct", "aa"):
        ex = Y[f"{k}EstimateGas"] - (gd if k == "direct" else ga)
        Y[f"{k}ExecutionGasDerived"] = ex
        Y[f"{k}GasUsedDerived"] = max(ex, Y[f"{k}CalldataFloor"])

    # 7.3 rotate a WOTS+C account onto a combined key (proof of possession = both halves at WOTS leaf 0)
    ap = T.wots_key(HY_ACCT_SEED, T.H)
    args = encode([T.KEY_T, "uint256", T.KEY_T, "uint256", "uint256", "address"],
                  [V.Key.wots(ap).t(), T.H, V.Key.wots(bk).t(), T.BH, T.DELAY, A.EP07])
    rc = ch.send(None, F.artifact("PqAccount") + args)
    check(F.ok(rc), "local: second PqAccount (WOTS+C primary) built for the rotate")
    acct2 = rc["contractAddress"]
    ov[acct2] = {"code": T.rpc("eth_getCode", [acct2, "latest"]), "state": snapshot(acct2, []),
                 "balance": hex(10 ** 18)}
    hr = Hybrid(HY_ROT_SEED, "xlayer-hybrid-rotate", hv)
    hrs = HY.HybridSigner.new(hr.w, hr.ml, hv, os.path.join(sd, "rotate.json"), led, hwm, reserve=2)
    pp = hrs.pop(CHAIN_ID, acct2, V.POP_ROTATE, 1)           # leaf 0, built by the signer from its fields

    def rot(leaf, pop):
        o = V.ExecOp(CHAIN_ID, acct2, 0, leaf, vu, acct2, 0, 500_000, V.rotate_data(hr.key, pop))
        return o.calldata(V.wots_proof(*ap.sign(leaf, o.digest())))
    res, e = call(rot(0, pp), to=acct2)
    check(e is None and int(res, 16) == 1, "7: rotate WOTS+C -> WOTS+C AND ML-DSA-65 succeeds on the node (PoP by "
                                           "HybridSigner.pop: both halves)")
    res, e = call(rot(1, flip(pp, len(pp) - HY.ML_SIG + 300)), to=acct2)
    check(e is None and int(res, 16) == 0, "7: ... PoP with the ML-DSA-65 half flipped: rotate refused")
    res, e = call(rot(2, flip(pp, 2 + len(hr.pk) + 64 + 32 * 20 + 7)), to=acct2)
    check(e is None and int(res, 16) == 0, "7: ... PoP with the WOTS+C half flipped: rotate refused")

    # 7.4 the rotated-in combined key's FIRST operation (HybridSigner leaf 1, after the PoP at leaf 0), on the node.
    # Chained like part 6: the rotate is replayed locally (ML-DSA-65 precompile = part 6's exact-input stand-in) to
    # get the account's next storage; the node then runs the new key's execute against that state.
    expect_in = ml_in(hr.ml.pk, V.pop_digest(CHAIN_ID, acct2, V.POP_ROTATE, 1, hr.key), pp[-HY.ML_SIG:])
    T.rpc("anvil_setStorageAt", [XL_MLDSA, "0x0", "0x" + PQ.keccak(expect_in).hex()])
    rc = ch.send(acct2, rot(0, pp), gas=2_000_000)
    check(F.ok(rc) and ch.uint(acct2, "epoch()") == 1, "local: rotate onto the combined key replayed (epoch 1)")
    ov[acct2]["state"] = snapshot(acct2, [ap.root, bk.root, hrs.key.root])
    l1r = hrs.allocate()
    op1 = V.ExecOp(CHAIN_ID, acct2, 1, l1r, vu, RELAYER, T.PAY, T.CG, b"", verifier=hv)
    pr1 = hrs.sign(l1r, op1)
    res, e = call(op1.calldata(pr1), to=acct2)
    check(l1r == 1 and e is None and int(res, 16) == 1,
          "7: after the rotate, the combined key's first execute (HybridSigner leaf 1) succeeds on the node")
    res, e = call(op1.calldata(flip(pr1, len(pr1) - HY.ML_SIG + 9)), to=acct2)
    check(reverted_with(e, "BadSig()"), "7: ... same op with the ML-DSA-65 half flipped -> BadSig")
    oo = V.ExecOp(CHAIN_ID, acct2, 1, 3, vu, RELAYER, T.PAY, T.CG, b"")
    res, e = call(oo.calldata(V.wots_proof(*ap.sign(3, oo.digest()))), to=acct2)
    check(e is not None, "7: ... the replaced WOTS+C key's execute is refused")

    # 7.5 lost state: HybridSigner.recover() on the inner tree hands out a RESERVED leaf only, which signs the rotate
    # onto a fresh combined key. The account takes leaf >= nonce, so the reserved leaf lands above the sequence.
    T.rpc("anvil_setStorageAt", [XL_MLDSA, "0x0", "0x" + PQ.keccak(ml_in(hr.ml.pk, op1.digest(), pr1[-HY.ML_SIG:])).hex()])
    rc = ch.send(acct2, op1.calldata(pr1), gas=2_000_000)
    nn = ch.uint(acct2, "nonce()")
    check(F.ok(rc) and nn == 2, "local: the first execute replayed (nonce 2)")
    ov[acct2]["state"] = snapshot(acct2, [ap.root, bk.root, hrs.key.root])
    hrec = HY.HybridSigner.recover(hr.w, hr.ml, hv, os.path.join(sd, "rotate-recovered.json"), nn, 2, led, hwm)
    lres = hrec.allocate("rotate")
    hn = Hybrid(HY_NEXT_SEED, "xlayer-hybrid-next", hv)
    hns = HY.HybridSigner.new(hn.w, hn.ml, hv, os.path.join(sd, "next.json"), led, hwm, reserve=2)
    popn = hns.pop(CHAIN_ID, acct2, V.POP_ROTATE, 2)
    opr = V.ExecOp(CHAIN_ID, acct2, 1, lres, vu, acct2, 0, 500_000, V.rotate_data(hns.key, popn), verifier=hv)
    prr = hrec.sign(lres, opr)
    res, e = call(opr.calldata(prr), to=acct2)
    check(lres == (1 << HY_H) - 2 and e is None and int(res, 16) == 1,
          f"7: lost state -> HybridSigner.recover: reserved leaf {lres} rotates to a fresh combined key on the node")
    res, e = call(opr.calldata(flip(prr, len(prr) - HY.ML_SIG + 77)), to=acct2)
    check(reverted_with(e, "BadSig()"), "7: ... same rotate with the ML-DSA-65 half flipped -> BadSig")

    # 7.6 a combined key as the BACKUP: HybridSigner(role="backup") signs initiateRecovery (backup leaf 0; installed by
    # the constructor, so no PoP leaf), onto a fresh combined primary + a fresh combined backup, each with its PoP.
    # Three ML-DSA-65 verifications in one call: the local exact-input stand-in answers one, so this is node-only.
    hb = Hybrid(HY_BK_SEED, "xlayer-hybrid-backup", hv)
    hbs = HY.HybridSigner.new(hb.w, hb.ml, hv, os.path.join(sd, "backup.json"), led, hwm, role="backup")
    ap3 = T.wots_key(HY_BK_ACCT_SEED, T.H)
    args = encode([T.KEY_T, "uint256", T.KEY_T, "uint256", "uint256", "address"],
                  [V.Key.wots(ap3).t(), T.H, hbs.key.t(), HY_H, T.DELAY, A.EP07])
    rc = ch.send(None, F.artifact("PqAccount") + args)
    check(F.ok(rc), "local: PqAccount with a WOTS+C primary and a WOTS+C AND ML-DSA-65 BACKUP built")
    acct3 = rc["contractAddress"]
    ov[acct3] = {"code": T.rpc("eth_getCode", [acct3, "latest"]), "state": snapshot(acct3, []),
                 "balance": hex(10 ** 18)}
    hk3 = Hybrid(HY_REC_K_SEED, "xlayer-hybrid-rec-k", hv)
    hk3s = HY.HybridSigner.new(hk3.w, hk3.ml, hv, os.path.join(sd, "rec-k.json"), led, hwm, reserve=2)
    hn3 = Hybrid(HY_REC_NB_SEED, "xlayer-hybrid-rec-nb", hv)
    hn3s = HY.HybridSigner.new(hn3.w, hn3.ml, hv, os.path.join(sd, "rec-nb.json"), led, hwm, role="backup")
    kpop = hk3s.pop(CHAIN_ID, acct3, V.POP_RECOVER, 1)
    nbpop = hn3s.pop(CHAIN_ID, acct3, V.POP_NEW_BACKUP, 1)
    lb3 = hbs.allocate()
    rop3 = V.RecoveryOp(CHAIN_ID, acct3, 0, lb3, vu, hk3s.key, hn3s.key, backup_verifier=hv)
    rpr = hbs.sign(lb3, rop3)
    d_init3 = rop3.calldata(rpr, kpop, nbpop)
    res, e = call(d_init3, to=acct3)
    check(lb3 == 0 and e is None, "7: initiateRecovery signed by the combined BACKUP (HybridSigner role=backup, leaf 0) "
                                  f"succeeds on the node ({(e or {}).get('message', 'ok')}); new primary and new backup "
                                  f"both combined keys, three ML-DSA-65 checks by {ML_AT}")
    res, e = call(rop3.calldata(flip(rpr, len(rpr) - HY.ML_SIG + 31), kpop, nbpop), to=acct3)
    check(reverted_with(e, "BadSig()"), "7: ... recovery proof with the ML-DSA-65 half flipped -> BadSig")
    res, e = call(rop3.calldata(rpr, kpop, flip(nbpop, len(nbpop) - HY.ML_SIG + 31)), to=acct3)
    check(reverted_with(e, "BadPop()"), "7: ... new backup's PoP with the ML-DSA-65 half flipped -> BadPop")
    res, e = call(rop3.calldata(rpr, flip(kpop, 2 + len(hk3.pk) + 64 + 32 * 7 + 1), nbpop), to=acct3)
    check(reverted_with(e, "BadPop()"), "7: ... new primary's PoP with the WOTS+C half flipped -> BadPop")
    g, _ = call(d_init3, "eth_estimateGas", to=acct3)
    Y.update({"recoveryByBackupEstimateGas": int(g, 16), "recoveryByBackupCalldataBytes": len(d_init3),
              "recoveryByBackupCalldataFloor": floor_gas(d_init3)})

    # 7.7 finalize that recovery and use the recovered combined primary. Local replay needs the ML-DSA-65 stand-in to
    # accept THREE exact inputs, so it is swapped for accept_inputs()'s. As in part 6, it only builds the next local state; every
    # verdict below is a node result.
    want = [ml_in(hb.ml.pk, rop3.digest(), rpr[-HY.ML_SIG:]),
            ml_in(hk3.ml.pk, V.pop_digest(CHAIN_ID, acct3, V.POP_RECOVER, 1, hk3s.key), kpop[-HY.ML_SIG:]),
            ml_in(hn3.ml.pk, V.pop_digest(CHAIN_ID, acct3, V.POP_NEW_BACKUP, 1, hn3s.key), nbpop[-HY.ML_SIG:])]
    accept_inputs(want)
    probe = [int(T.rpc("eth_call", [{"to": XL_MLDSA, "data": "0x" + x.hex()}, "latest"]), 16)
             for x in (want[0], flip(want[0], 5))]
    check(probe == [1, 0], "local: multi-input stand-in answers 1 for an expected input, 0 for a flipped one")
    rc = ch.send(acct3, d_init3, gas=5_000_000)
    ready3 = ch.uint(acct3, "readyAt()")
    check(F.ok(rc) and ready3 > 0, "local: initiateRecovery by the combined backup replayed (pending state)")
    r3 = [ap3.root, hbs.key.root, hk3s.key.root, hn3s.key.root]
    ov[acct3]["state"] = snapshot(acct3, r3)

    def call_t(data, t, to):
        p = [{"from": RELAYER, "to": to, "data": "0x" + data.hex(), "gas": hex(3_000_000)}, "latest", ov,
             {"time": hex(t)}]
        return node_at(TESTNET, "eth_call", p)
    FIN = F.sel("finalizeRecovery()")
    res, e = call_t(FIN, ready3 - 1, acct3)
    check(reverted_with(e, "NotReady()"), "7: finalizeRecovery one second before readyAt is refused on the node")
    res, e = call_t(FIN, ready3, acct3)
    check(e is None, "7: finalizeRecovery at readyAt succeeds on the node (combined primary + combined backup)")
    T.rpc("evm_setNextBlockTimestamp", [hex(ready3)])
    rc = ch.send(acct3, FIN, gas=500_000)
    ep3 = ch.uint(acct3, "epoch()")
    check(F.ok(rc) and ep3 == 1 and ch.uint(acct3, "backupEpoch()") == 1, "local: finalize replayed (epoch 1, backupEpoch 1)")
    ov[acct3]["state"] = snapshot(acct3, r3)
    l3 = hk3s.allocate()
    op3 = V.ExecOp(CHAIN_ID, acct3, ep3, l3, vu, RELAYER, T.PAY, T.CG, b"", verifier=hv)
    pr3 = hk3s.sign(l3, op3)
    res, e = call_t(op3.calldata(pr3), ready3 + 60, acct3)
    check(l3 == 1 and e is None and int(res, 16) == 1,
          "7: after recovery, the new combined primary's first execute (HybridSigner leaf 1) succeeds on the node")
    res, e = call_t(op3.calldata(flip(pr3, len(pr3) - HY.ML_SIG + 11)), ready3 + 60, acct3)
    check(reverted_with(e, "BadSig()"), "7: ... same op with the ML-DSA-65 half flipped -> BadSig")
    oo3 = V.ExecOp(CHAIN_ID, acct3, ep3, 2, vu, RELAYER, T.PAY, T.CG, b"")
    res, e = call_t(oo3.calldata(V.wots_proof(*ap3.sign(2, oo3.digest()))), ready3 + 60, acct3)
    check(e is not None, "7: ... the replaced WOTS+C primary is refused")
    res, e = call_t(F.sel("backupRoot()"), ready3 + 60, acct3)
    check(e is None and bytes.fromhex(res[2:]) == hn3s.key.root,
          "7: the node reads the new backup root = the new combined backup key")


if __name__ == "__main__":
    sys.exit(main())
