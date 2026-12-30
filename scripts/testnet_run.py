"""BSC TESTNET (chain 97) run of PqAccount v6: the first transactions on a real network.

Two accounts, same contract, different primary key:
  wots: inline WOTS+C primary (H = 8), stateful, signed through pq.pqsig.Signer with a state file and a high-water
        file (SIGNER-SPEC 5.4: both under ~/.config/tapeout-pq, on one disk: a TEST setup, not a 5.4b setup);
  slh:  SLH-DSA-SHA2-128s primary through the EVM verifier (src/SlhDsaVerifier.sol), stateless.
Both have a WOTS backup tree (BH = 4). For each account:
  1. direct: the deployer EOA relays execute(), the account sends 0.0001 tBNB back to the deployer;
  2. ERC-4337: the deployer EOA acts as bundler and calls handleOps on EntryPoint v0.7
     (0x0000000071727De22E5E9d8BAf0edAc6f37da032, same code hash as on BSC mainnet), same transfer;
  3. replay of the direct execute is simulated (eth_call) and must revert.

Keys: random, generated for this run, kept OUTSIDE the repo in ~/.config/tapeout-pq/testnet.json (mode 600).
They are test keys and must never hold mainnet funds. The deployer EOA is ECDSA: it only pays gas
(ECDSA-RESIDUAL-zh.md E4). Resumable: every landed step is recorded in ~/.config/tapeout-pq/testnet-run.json and is
not repeated; WOTS leaves are allocated by the Signer, so a rerun never signs a leaf twice.
Writes reports/testnet.json (addresses, tx hashes, gasUsed; no secrets).

Usage: python3 scripts/testnet_run.py [--dry | --ledger-only]
  --dry: check balance and print the plan, send nothing
  --ledger-only: bring the wallet key ledger up to date (offline), send nothing
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.request
import warnings

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from eth_abi import encode  # noqa: E402
from eth_account import Account  # noqa: E402
from eth_utils import to_checksum_address  # noqa: E402
from eth_hash.auto import keccak  # noqa: E402

from pq import account as A  # noqa: E402
from pq import account_v6 as V  # noqa: E402
from pq import fork as F  # noqa: E402
from pq import pqsig as PQ  # noqa: E402
from pq import slhdsa as S  # noqa: E402

RPCS = [os.environ["PQ_RPC"]] if os.environ.get("PQ_RPC") else [
    "https://bsc-testnet-rpc.publicnode.com", "https://data-seed-prebsc-1-s1.bnbchain.org:8545"]
CHAIN_ID = 97
CFG = os.path.expanduser("~/.config/tapeout-pq")
# rehearsal against a local anvil fork of the testnet: PQ_RPC=http://127.0.0.1:8547 PQ_RUN_DIR=<scratch dir>
RUN_DIR = os.environ.get("PQ_RUN_DIR", CFG)
REPORT = "reports/testnet.json" if not os.environ.get("PQ_RUN_DIR") else os.path.join(RUN_DIR, "testnet.json")
H, BH = 8, 4
DELAY = 7 * 24 * 3600
KEY_T = "(address,bytes32,bytes32)"
CG = 50_000
FUND = 5 * 10 ** 15          # 0.005 tBNB into each account (4337 prefund at 1 gwei used up to 0.0018)
PAY = 10 ** 14               # 0.0001 tBNB per transfer
EP_CODEHASH = "8db5ff695839d655"   # first 8 bytes, read from BSC mainnet and testnet 2026-12-05


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a 3xx: a redirect target would get the endpoint's authority (audit r2 D-6). 3xx raises."""
    def redirect_request(self, *a, **kw):
        return None


OPENER = urllib.request.build_opener(_NoRedirect)


def rpc(method, params):
    last = None
    for u in RPCS:
        for _ in range(3):
            try:
                req = urllib.request.Request(u, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                                                            "params": params}).encode(),
                                             {"content-type": "application/json", "user-agent": "pq-testnet/1"})
                r = json.load(OPENER.open(req, timeout=30))
                if "error" in r:
                    raise RuntimeError(r["error"])
                return r["result"]
            except RuntimeError:
                raise
            except Exception as e:  # network: retry, then next RPC
                last = e
                time.sleep(2)
    raise RuntimeError(f"all RPCs failed: {last}")


def load_json(p, default=None):
    return json.load(open(p)) if os.path.exists(p) else default


def save_run(run):
    p = os.path.join(RUN_DIR, "testnet-run.json")
    tmp = p + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, json.dumps(run, indent=1).encode())
    os.fsync(fd)
    os.close(fd)
    os.replace(tmp, p)


class Chain:
    def __init__(self, key_hex):
        self.acct = Account.from_key(key_hex)
        self.addr = self.acct.address

    def balance(self, who):
        return int(rpc("eth_getBalance", [who, "latest"]), 16)

    def now(self):
        return int(rpc("eth_getBlockByNumber", ["latest", False])["timestamp"], 16)

    def call(self, to, data, frm=None):
        tx = {"to": to, "data": "0x" + data.hex()}
        if frm:
            tx["from"] = frm
        return rpc("eth_call", [tx, "latest"])

    def uint(self, to, sig, types=(), args=()):
        return int(self.call(to, F.sel(sig) + (encode(list(types), list(args)) if types else b"")), 16)

    def send(self, to, data, value=0, gas=None):
        nonce = int(rpc("eth_getTransactionCount", [self.addr, "pending"]), 16)
        gp = int(rpc("eth_gasPrice", []), 16)
        tx = {"chainId": CHAIN_ID, "nonce": nonce, "gasPrice": gp, "value": value, "data": data}
        if to:
            tx["to"] = to_checksum_address(to)
        if gas is None:
            est = {"from": self.addr, "data": "0x" + data.hex(), "value": hex(value)}
            if to:
                est["to"] = to
            gas = int(int(rpc("eth_estimateGas", [est]), 16) * 1.3) + 20_000
        tx["gas"] = gas
        raw = self.acct.sign_transaction(tx).raw_transaction
        h = rpc("eth_sendRawTransaction", ["0x" + raw.hex()])
        for _ in range(180):
            rc = rpc("eth_getTransactionReceipt", [h])
            if rc:
                return rc
            time.sleep(2)
        raise RuntimeError(f"no receipt for {h}")


def wots_key(seed_hex, h, target=PQ.TARGET):
    s = bytes.fromhex(seed_hex)
    k = PQ.WotsKey(keccak(b"sk" + s), keccak(b"pub" + s), h, salt_prf=True, target=target)
    k._build()
    return k


# ---- one key ledger for the whole test wallet (self-review 2026-12-06 F-2) ----
# Both testnet scripts used to keep their own ledger (signer/ and signer-t640/), so the ledger could not see that
# testnet_t640.py installed testnet_run.py's backup tree on a second account. Now every key of this wallet, primary
# or backup, goes into ONE ledger (signer/keys.jsonl), and a backup tree is registered BEFORE the account that
# uses it is deployed: a seed already used anywhere in the wallet is refused (KeyReuse) before it reaches the chain.
LEGACY_T640_LEDGER = "signer-t640/keys.jsonl"
SHARED_BACKUP_REASON = ("backupSeed is the backup root of two accounts (PqAccount wots, deployed 2026-12-05, and "
                        "PqAccountT640, deployed 2026-12-06): self-review 2026-12-06 F-2, never sign with it")
MARKS = ("signer", "signer-t640")         # every high-water file of this wallet


def _signer_dir(sub):
    """The directory of one signer's files. Its ledger / mark files are created only together with a NEW
    directory: a file missing from an existing directory is an error, never silently recreated empty
    (KeyLedger rev3 L2; review 2026-12-08 L7)."""
    d = os.path.join(RUN_DIR, sub)
    if not os.path.isdir(d):
        os.makedirs(d, mode=0o700)
        PQ.FileHighWater.create(os.path.join(d, "high-water.jsonl"))
        if sub == "signer":
            PQ.KeyLedger.create(os.path.join(d, "keys.jsonl"))
    return d


def wallet_ledger():
    return PQ.KeyLedger(os.path.join(_signer_dir("signer"), "keys.jsonl"))


def high_water(sub):
    return PQ.FileHighWater(os.path.join(_signer_dir(sub), "high-water.jsonl"))


def ensure_backup(led, hw, key, path):
    """Register a backup tree (reserve 0) with a never-used state file. Idempotent: an existing registration is
    accepted only if its state file opens (MAC and mark check) as a reserve-0 backup state. Refuses a retired tree
    and any seed the wallet already used for another key."""
    if led.retired(key) is not None:
        raise PQ.KeyReuse(f"backup tree {key.root.hex()[:10]} is retired: do not deploy an account with it")
    e = led.exact(key)
    if e is not None and os.path.exists(path):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", PQ.RollbackUnchecked)
            sg = PQ.Signer(key, path, high_water=hw)
        if e.get("role") != "backup" or sg.reserve != 0:
            raise PQ.KeyReuse(f"{path} / ledger entry for {key.root.hex()[:10]} is not a backup tree")
        return
    PQ.Signer.new(key, path, reserve=0, ledger=led, role="backup", high_water=hw)


def adopt_legacy(led, key, legacy_path):
    """Copy a primary key's history from a script's old private ledger into the wallet ledger: its registration
    (now with the key's target) and every recoveryOf / bindOf line of it, so the recovery floor and the binding
    carry over (review 2026-12-08 M3). Only for exactly one old entry matching this key (seed fingerprint,
    pub_seed, root, height) that is a marked primary with reserve 2..4. The target is the CALLER's claim: the old
    entry has none. Call it only with the target of the contract the key is deployed on. Idempotent."""
    fp = PQ.KeyLedger.fingerprint(key)
    lines = [e for e in PQ._read_jsonl(legacy_path) if isinstance(e, dict)]
    old = [e for e in lines if e.get("fp") == fp]
    want = {"pubSeed": key.pub_seed.hex(), "root": key.root.hex(), "h": key.h}
    if len(old) != 1 or any(old[0].get(k) != v for k, v in want.items()):
        raise PQ.KeyReuse(f"no single matching entry for {key.root.hex()[:10]} in {legacy_path}")
    o = old[0]
    if o.get("target", key.target) != key.target or o.get("role") != "primary" or o.get("marked") is not True \
            or type(o.get("reserve")) is not int or not 2 <= o["reserve"] <= 4:
        raise PQ.KeyReuse(f"old entry for {key.root.hex()[:10]} is not a marked primary with reserve 2..4: {o}")
    have = led._entries()
    for e in lines:                                        # history first: a crash leaves extra history, never less
        if (e.get("recoveryOf") == fp or e.get("bindOf") == fp) and e not in have:
            PQ._append_jsonl(led.path, e)
    if led.exact(key) is None:
        led.register(key, "primary", o["reserve"], marked=True)


def backup_roots(sec, t640_deploy):
    """Backup root of each deployed account, from the run files. The T640 deploy of 2026-12-06 did not record
    its backup root; it used backupSeed (that is finding F-2). Later deploys record it."""
    roots = {}
    if t640_deploy is not None:
        roots["t640"] = t640_deploy.get("backupRoot") or wots_key(sec["backupSeed"], BH).root.hex()
    return roots


def prepare_ledger(sec, t640_deploy):
    """Bring the wallet ledger up to date for every key in testnet.json. Offline; safe to run again.
    t640_deploy: the "deploy" step of testnet-t640.json, or None if PqAccountT640 is not deployed."""
    led = wallet_ledger()
    roots = backup_roots(sec, t640_deploy)
    if "wotsSeed640" in sec and t640_deploy is not None:
        lp = os.path.join(RUN_DIR, LEGACY_T640_LEDGER)
        if os.path.exists(lp):
            adopt_legacy(led, wots_key(sec["wotsSeed640"], H, target=640), lp)
    bk = wots_key(sec["backupSeed"], BH)
    if roots.get("t640") == bk.root.hex():                 # the PqAccount wots account has it too: retire it
        for m in MARKS:                                    # seal it in every mark of the wallet, then the ledger
            led.retire(bk, SHARED_BACKUP_REASON, high_water=high_water(m))
    else:
        ensure_backup(led, high_water("signer"), bk, os.path.join(RUN_DIR, "signer", "backup-wots.json"))
    ensure_backup(led, high_water("signer"), wots_key(sec["backupSeed2"], BH),
                  os.path.join(RUN_DIR, "signer", "backup-slh.json"))
    if "backupSeed640" in sec:
        b640 = wots_key(sec["backupSeed640"], BH, target=640)
        if roots.get("t640") in (None, b640.root.hex()):
            ensure_backup(led, high_water("signer-t640"), b640, os.path.join(RUN_DIR, "signer-t640", "backup.json"))
    return led


def deploy_once(ch, st, save, name, data, value):
    """Deploy a contract at most once per run file (review 2026-12-08 M4). The predicted CREATE address is saved
    BEFORE sending; if a rerun finds that marker without a finished step, it adopts a contract that is already at
    the address and otherwise refuses: a second deploy would install the same keys on a second account (F-2)."""
    import rlp
    pk = name + "_pending"
    if pk in st:
        addr = st[pk]["address"]
        if rpc("eth_getCode", [addr, "latest"]) not in ("0x", "0x0", None):
            r = {"address": addr, "recovered": True, "nonce": st[pk]["nonce"]}
            st.pop(pk)
            save()
            return r
        raise SystemExit(f"{name}: a deploy was sent from nonce {st[pk]['nonce']} to {addr} and no contract is "
                         f"there. Wait until the deployer nonce is past it; if nothing landed, delete '{pk}' from "
                         f"the run file by hand. Deploying again would put the same keys on two accounts (F-2)")
    nonce = int(rpc("eth_getTransactionCount", [ch.addr, "pending"]), 16)
    addr = to_checksum_address(keccak(rlp.encode([bytes.fromhex(ch.addr[2:]), nonce]))[12:])
    st[pk] = {"nonce": nonce, "address": addr}
    save()
    rc = ch.send(None, data, value=value)
    assert F.ok(rc) and rc["contractAddress"].lower() == addr.lower(), (rc, addr)
    st.pop(pk)
    return {"tx": rc["transactionHash"], "block": int(rc["blockNumber"], 16), "gasUsed": F.gas(rc), "address": addr}

def main():
    if set(sys.argv[1:]) - {"--dry", "--ledger-only"}:       # --help too: never start the run by mistake
        sys.exit(__doc__)
    dry = "--dry" in sys.argv
    sec = load_json(os.path.join(CFG, "testnet.json"))
    assert sec and sec["chainId"] == CHAIN_ID, "no testnet key file"
    t640_deploy = load_json(os.path.join(RUN_DIR, "testnet-t640.json"), {"steps": {}})["steps"].get("deploy")
    if "--ledger-only" in sys.argv:
        led = prepare_ledger(sec, t640_deploy)
        print(f"wallet ledger {led.path}: {len(led._entries())} lines")
        return
    assert int(rpc("eth_chainId", []), 16) == CHAIN_ID, "RPC is not BSC testnet"
    code = bytes.fromhex(rpc("eth_getCode", [A.EP07, "latest"])[2:])
    assert keccak(code).hex().startswith(EP_CODEHASH), "EntryPoint v0.7 code differs"
    ch = Chain(sec["deployerKey"])
    assert ch.addr == sec["deployer"]
    bal = ch.balance(ch.addr)
    print(f"deployer {ch.addr} balance {bal / 1e18:.6f} tBNB, gasPrice {int(rpc('eth_gasPrice', []), 16) / 1e9} gwei")
    if dry:
        return
    if bal < 3 * FUND:
        raise SystemExit("not enough tBNB: fund the deployer first")

    run = load_json(os.path.join(RUN_DIR, "testnet-run.json"), {"steps": {}})
    st = run["steps"]

    def step(name, fn):
        if name in st:
            print(f"  {name}: done before ({st[name].get('tx', '')})")
            return st[name]
        r = fn()
        st[name] = r
        save_run(run)
        print(f"  {name}: {r}")
        return r

    def rec(rc, **extra):
        assert F.ok(rc), rc
        return {"tx": rc["transactionHash"], "block": int(rc["blockNumber"], 16), "gasUsed": F.gas(rc), **extra}

    wk = wots_key(sec["wotsSeed"], H)
    bk = wots_key(sec["backupSeed"], BH)
    bk2 = wots_key(sec["backupSeed2"], BH)
    sk, pk = S.keygen(bytes.fromhex(sec["slhSeed"]))

    # stateful signing: ledger, high-water and state files for the WOTS primary
    # every backup tree is in the wallet ledger before any account is deployed with it (F-2)
    led = prepare_ledger(sec, t640_deploy)
    hw = high_water("signer")
    spath = os.path.join(RUN_DIR, "signer", "wots-primary.json")

    # 0. verifier and two accounts
    def deploy_verifier():
        rc = ch.send(None, _verifier_code())
        return rec(rc, address=rc["contractAddress"])
    VER = step("deploy_verifier", deploy_verifier)["address"]

    def deploy(name, primary, backup, backup_root):
        args = encode([KEY_T, "uint256", KEY_T, "uint256", "uint256", "address"],
                      [primary.t(), H, backup.t(), BH, DELAY, A.EP07])
        return dict(deploy_once(ch, st, lambda: save_run(run), name, F.artifact("PqAccount") + args, FUND),
                    backupRoot=backup_root)

    keys = {"wots": V.Key.wots(wk), "slh": V.Key.ext(VER, pk)}
    accts = {"wots": step("deploy_wots", lambda: deploy("deploy_wots", keys["wots"], V.Key.wots(bk), bk.root.hex()))["address"],
             "slh": step("deploy_slh", lambda: deploy("deploy_slh", keys["slh"], V.Key.wots(bk2), bk2.root.hex()))["address"]}

    if not os.path.exists(spath):
        PQ.Signer.new(wk, spath, ledger=led, high_water=hw)
    signer = PQ.Signer(wk, spath, chain_nonce=ch.uint(accts["wots"], "nonce()"), high_water=hw)

    def leaf_for(name, acct):
        if name == "slh":
            return ch.uint(acct, "nonce()")            # stateless: any leaf >= nonce; use the nonce
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", PQ.LeafWarning)
            return signer.allocate()

    def proof(name, leaf, digest, op=None):
        if name == "slh":
            return V.ext_proof(pk, S.sign(digest, sk))
        return V.wots_proof(*signer.sign(leaf, digest, op=op))

    for name, acct in accts.items():
        key = keys[name]

        def direct():
            leaf = leaf_for(name, acct)
            vu = ch.now() + 1800
            op = V.ExecOp(CHAIN_ID, acct, 0, leaf, vu, ch.addr, PAY, CG, b"", verifier=key.verifier)
            cd = op.calldata(proof(name, leaf, op.digest(), op))
            b0 = ch.balance(acct)
            rc = ch.send(acct, cd, gas=2_000_000 if name == "slh" else 400_000)
            r = rec(rc, leaf=leaf, calldataBytes=len(cd))
            assert ch.balance(acct) == b0 - PAY and ch.uint(acct, "nonce()") == leaf + 1, "transfer did not happen"
            # replay: the same calldata must now revert
            try:
                ch.call(acct, cd, frm=ch.addr)
                r["replayReverted"] = False
            except RuntimeError as e:
                r["replayReverted"] = True
                r["replayError"] = str(e)[:120]
            r["calldata"] = "0x" + cd.hex()[:16] + "..."
            return r

        def aa():
            leaf = leaf_for(name, acct)
            vu = ch.now() + 1800
            vgl = 1_400_000 if name == "slh" else 250_000
            caps = A.Caps(verification_gas=vgl, call_gas_limit=300_000, pre_verification_gas=200_000,
                          max_priority_fee=5 * 10 ** 9, max_fee=5 * 10 ** 9)
            intent = V.UserOpIntent(CHAIN_ID, A.EP07, acct, 0, leaf, vu, caps, ch.addr, PAY, CG, b"",
                                    verifier=key.verifier)
            sig = intent.signature(proof(name, leaf, intent.digest(), intent))
            gp = int(rpc("eth_gasPrice", []), 16)
            op = intent.user_op(sig, vgl, A.call_gas_floor(CG, len(intent.call_data)) + 20_000, 150_000, gp, gp)
            hd = A.handle_ops_data([op], ch.addr)
            b0 = ch.balance(acct)
            rc = ch.send(A.EP07, hd, gas=3_000_000 if name == "slh" else 600_000)
            r = rec(rc, leaf=leaf, userOpSignatureBytes=len(sig), handleOpsCalldataBytes=len(hd),
                    verificationGasLimit=vgl)
            assert ch.uint(acct, "nonce()") == leaf + 1, "UserOperation did not land"
            r["accountPaid"] = b0 - ch.balance(acct)
            return r

        step(f"{name}_direct", direct)
        step(f"{name}_4337", aa)

    out = {"chainId": CHAIN_ID, "entryPoint": A.EP07, "verifier": VER, "accounts": accts,
           "deployer": ch.addr, "H": H, "BH": BH, "steps": {k: {x: y for x, y in v.items() if x != "calldata"}
                                                             for k, v in st.items()},
           "explorer": "https://testnet.bscscan.com/tx/"}
    json.dump(out, open(os.path.join(F.ROOT, REPORT), "w"), indent=1)
    print(json.dumps(out, indent=1))


def _verifier_code() -> bytes:
    a = json.load(open(os.path.join(F.ROOT, "out/SlhDsaVerifier.sol/SlhDsaSha2_128sVerifier.json")))
    return bytes.fromhex(a["bytecode"]["object"].removeprefix("0x"))


if __name__ == "__main__":
    main()
