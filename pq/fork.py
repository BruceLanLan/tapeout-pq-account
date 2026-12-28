"""Minimal local BSC fork helpers (anvil). Talks only to a local anvil that forks BSC mainnet state read-only;
nothing is ever sent to a real network. TapeOut addresses are the public mainnet deployments."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
import urllib.request

from eth_abi import encode
from eth_hash.auto import keccak

UPSTREAM = os.environ.get("PQ_UPSTREAM", "https://bsc-rpc.publicnode.com")
PORT = int(os.environ.get("PQ_FORK_PORT", "8593"))

PROCESSOR = "0xb1024b89886B9a34Aa4ff5F31C411D708b20a14C"     # TapeOut processor (BSC)
TRANSISTORS = "0xCC42ba5De07f01B472a5b14cF45aBcCA79Eb8087"   # ERC-1155: id 0 NAND, id 1 LATCH
FACTORY = "0x68224F668083c29e9800Be2a646d42d18cedF7e2"
TAPEOUT_FEE = 200_000_000_000_000                             # 0.0002 BNB
TX_GAS_CAP = 16_777_216
OZ1155_NS = bytes.fromhex("88be536d5240c274a3b1d3a1be54482fd9caa294f08c62a7cde569f49a3c4500")
TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def sel(sig: str) -> bytes:
    return keccak(sig.encode())[:4]


def tapeout_calldata(netlist: bytes, n_in: int, n_out: int) -> bytes:
    return bytes.fromhex("7bd3ac1d") + encode(["bytes", "uint256", "uint256"], [netlist, n_in, n_out])


def artifact(name: str) -> bytes:
    a = json.load(open(os.path.join(ROOT, f"out/{name}.sol/{name}.json")))
    return bytes.fromhex(a["bytecode"]["object"][2:])


class Fork:
    def __init__(self):
        if not shutil.which("anvil"):
            raise SystemExit("anvil not found")
        self.url = f"http://127.0.0.1:{PORT}"
        blk = subprocess.run(["cast", "block-number", "--rpc-url", UPSTREAM], capture_output=True, text=True,
                             check=True).stdout.strip()
        self.block = int(blk)
        os.makedirs(os.path.join(ROOT, "cache"), exist_ok=True)
        log = open(os.path.join(ROOT, "cache/anvil.log"), "w")
        self.proc = subprocess.Popen(["anvil", "--fork-url", UPSTREAM, "--fork-block-number", blk, "--port", str(PORT),
                                      "--silent"], stdout=log, stderr=log)
        for _ in range(120):
            try:
                self.call("eth_chainId", [])
                return
            except Exception:
                time.sleep(0.5)
        self.proc.kill()
        raise SystemExit("anvil did not start")

    def close(self):
        self.proc.kill()

    def call(self, method, params):
        for attempt in range(8):
            req = urllib.request.Request(self.url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                                                               "params": params}).encode(),
                                         {"Content-Type": "application/json"})
            r = json.loads(urllib.request.urlopen(req, timeout=120).read())
            if "error" in r:
                if "Fork Error" in str(r["error"]) and attempt < 7:
                    time.sleep(1 + attempt)
                    continue
                raise RuntimeError(r["error"])
            return r["result"]

    def eth_call(self, to: str, data: bytes) -> bytes:
        return bytes.fromhex(self.call("eth_call", [{"to": to, "data": "0x" + data.hex()}, "latest"])[2:])

    def uint(self, to, sig, types=(), args=()) -> int:
        return int.from_bytes(self.eth_call(to, sel(sig) + encode(list(types), list(args))), "big")

    def fund(self, who: str, bnb: int = 10 ** 19):
        self.call("anvil_setBalance", [who, hex(bnb)])
        self.call("anvil_impersonateAccount", [who])

    def give_transistors(self, who: str, amount: int):
        for tid in (0, 1):
            inner = keccak(tid.to_bytes(32, "big") + OZ1155_NS)
            slot = keccak(bytes(12) + bytes.fromhex(who[2:]) + inner)
            self.call("anvil_setStorageAt", [TRANSISTORS, "0x" + slot.hex(), "0x" + amount.to_bytes(32, "big").hex()])

    def send(self, frm: str, to, data: bytes, value: int = 0, gas: int = 5_000_000):
        tx = {"from": frm, "data": "0x" + data.hex(), "value": hex(value), "gas": hex(gas)}
        if to:
            tx["to"] = to
        h = self.call("eth_sendTransaction", [tx])
        for _ in range(600):
            rc = self.call("eth_getTransactionReceipt", [h])
            if rc:
                return rc
            time.sleep(0.1)
        raise RuntimeError("no receipt")

    def estimate(self, frm, to, data: bytes, value=0) -> int:
        return int(self.call("eth_estimateGas", [{"from": frm, "to": to, "data": "0x" + data.hex(),
                                                  "value": hex(value)}]), 16)


def ok(rc) -> bool:
    return rc is not None and int(rc["status"], 16) == 1


def gas(rc) -> int:
    return int(rc["gasUsed"], 16)
