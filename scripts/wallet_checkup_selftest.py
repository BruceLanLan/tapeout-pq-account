#!/usr/bin/env python3
"""scripts/wallet_checkup.py on a made-up chain: what is there is found, what an RPC fails, hides or gets wrong is never
printed as "nothing", a move is followed to the end. Then each safeguard is taken out in turn and a case must fail.
No network (one server on this machine), no forge, no keys. About a minute. Usage: python3 scripts/wallet_checkup_selftest.py"""
import contextlib
import copy
import functools
import http.server
import io
import json
import os
import sys
import tempfile
import threading
import time
import types
from concurrent.futures import Future, ProcessPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "scripts")]
import eth_hash.auto  # noqa: E402
from eth_abi import decode, encode  # noqa: E402

keccak = eth_hash.auto.keccak = functools.lru_cache(maxsize=None)(eth_hash.auto.keccak)     # the same few hashes, half a million times

SRC = open(os.path.join(ROOT, "scripts", "wallet_checkup.py"), encoding="utf-8").read()
PAST = open(os.path.join(ROOT, "scripts", "wallet_history.py"), encoding="utf-8").read()
OLD, NEW, SPY, OTHER = ("0x" + c * 40 for c in "1234")
CPU2, T2, CPU3, T3 = ("0x" + c * 40 for c in "5678")
A, B, HIST, HIST2 = "https://a.example", "https://b.example", "https://h.example", "https://i.example"
sel = lambda s: keccak(s.encode())[:4]  # noqa: E731
W32 = lambda n: n.to_bytes(32, "big")  # noqa: E731
n = 0


class Inline:
    """A thread pool without threads: the broken versions run on it, which is cheaper. The real one runs on threads."""

    def __init__(self, _):
        pass

    def submit(self, f, *a):
        r = Future()
        try:
            r.set_result(f(*a))
        except BaseException as e:  # noqa: BLE001
            r.set_exception(e)
        return r

    def map(self, f, *xs):
        return iter([f(*x) for x in zip(*xs)])

    __enter__ = lambda self: self  # noqa: E731
    __exit__ = lambda self, *e: None  # noqa: E731


def load(src, past=None, threads=True):
    m = types.ModuleType("wallet_checkup")
    m.__file__ = os.path.join(ROOT, "scripts", "wallet_checkup.py")
    exec(compile(src, "wallet_checkup.py", "exec"), m.__dict__)
    m.H = types.ModuleType("wallet_history")
    exec(compile(past or PAST, "wallet_history.py", "exec"), m.H.__dict__)
    if not threads:
        m.ThreadPoolExecutor = m.H.ThreadPoolExecutor = Inline
    m.MIN_CPUS, m.OWNER_CHUNK, m.CHUNK = 3, 2, 8
    m.H.START, m.H.WINDOW, m.H.KNOWN_LOGS = 100, 50, 2
    return m


class World:
    """A small TapeOut. `bend(url, contract, data, answer)` may change any single answer: (ok, bytes)."""

    def __init__(self, m):
        self.m, self.bend, self.rpc_bend = m, lambda u, c, d, a: a, lambda u, me, p, a: a
        self.cpus = [(m.PROCESSOR, m.TRANSISTORS), (CPU2, T2), (CPU3, T3)]
        self.owner = {(m.PROCESSOR, i): OTHER for i in range(1, 12)}
        self.owner.update({(m.PROCESSOR, 1): OLD, (m.PROCESSOR, 6): OLD, (m.PROCESSOR, 11): OLD, (CPU2, 1): OLD})
        self.t = {(m.TRANSISTORS, OLD): [7, 9], (T3, OLD): [0, 4]}
        self.bem, self.bnb, self.owed, self.creator = {OLD: 123456789}, {OLD: 2 * 10 ** 18}, {}, {}
        self.approved, self.allow, self.all, self.code = {}, {}, set(), {NEW: "0x6001", m.TRANSISTORS: "0x61", T2: "0x61", T3: "0x62"}
        self.names_bem, self.receipts, self.beacon = {T3: m.BEM}, {}, m.TRANSISTORS
        self.status, self.txs, self.logs, self.late, self.asked = {}, [130, 131, 700], [], 0, set()
        self.block = 1000

    def call(self, c, d):
        if c == NEW:
            f = {sel("LEN()"): 64, sel("MAX_VETOES()"): 2, sel("entryPoint()"): self.m.ENTRYPOINT, sel("recoveryDelay()"): 30 * 86400, sel("root()"): 7}
            return True, W32(f[d[:4]])
        m, s, w = self.m, d[:4], [int.from_bytes(d[i:i + 32], "big") for i in range(4, len(d), 32)]
        ad = lambda i: "0x" + w[i].to_bytes(20, "big").hex()  # noqa: E731
        f = {sel(x): x.split("(")[0] for x in ("cpuCount()", "cpus(uint256)", "transistors()", "nextId()", "ownerOf(uint256)", "balanceOf(address)",
             "balanceOf(address,uint256)", "owed(address)", "creator()", "getMiner(bytes32)", "pending(bytes32)", "getApproved(uint256)",
             "allowance(address,address)", "isApprovedForAll(address,address)", "implementation()", "BEM()")}[s]
        key = {keccak(bytes.fromhex(x[2:]) + W32(i)): (x, i) for x, i in self.owner}
        a = lambda x: int(x, 16)  # noqa: E731
        if f == "cpuCount":
            v = len(self.cpus)
        elif f == "cpus":
            v = a(self.cpus[w[0]][0])
        elif f == "transistors":
            v = a(dict(self.cpus)[c])
        elif f == "nextId" and c in getattr(self, "odd", {}):
            v = self.odd[c]
        elif f == "nextId":
            v = max([i for x, i in self.owner if x == c] or [0])
        elif f == "ownerOf":
            if (c, w[0]) not in self.owner:
                return False, b""
            v = a(self.owner[c, w[0]])
        elif f == "balanceOf" and c == m.BEM:
            v = self.bem.get(ad(0), 0)
        elif f == "balanceOf" and len(w) == 1:
            v = sum(x == c and o == ad(0) for (x, _), o in self.owner.items())
        elif f == "balanceOf":
            v = self.t.get((c, ad(0)), [0, 0])[w[1]]
        elif f == "BEM":
            if c not in self.names_bem:
                return False, b""
            v = a(self.names_bem[c])
        elif f == "owed":
            v = self.owed.get((c, ad(0)), 0)
        elif f == "creator":
            v = a(self.creator.get(c, OTHER))
        elif f == "getMiner":
            x = [0] * m.MINER_WORDS
            x[m.STATUS_WORD] = self.status.get(key[d[4:]], 1)
            return True, b"".join(map(W32, x))
        elif f == "pending":
            v = 50 if self.status.get(key[d[4:]], 1) == 1 else 0
        elif f == "getApproved":
            v = a(self.approved.get((c, w[0]), "0x0"))
        elif f == "allowance":
            v = self.allow.get((ad(0), ad(1)) if c == m.BEM else (c, ad(0), ad(1)), 0)
        elif f == "isApprovedForAll":
            v = int((c, ad(0), ad(1)) in self.all)
        else:                                              # implementation() of a made-up beacon
            v = a(next(want for x, _, want in m.KNOWN.values() if c[-4:] == x[-4:]))
        return True, W32(v)

    def rpc(self, url, method, p):
        m = self.m
        if method == "eth_chainId":
            r = "0x38"
        elif method == "eth_getBlockByNumber":
            b = self.block if p[0] == "finalized" else int(p[0], 16)
            r = {"number": hex(b), "hash": "0x" + W32(b).hex(), "timestamp": hex(int(time.time()) - self.late)}
        elif method == "eth_getBalance":
            r = hex(self.bnb.get(p[0], 0))
        elif method == "eth_getTransactionCount":
            r = hex(5 + sum(b <= int(p[1], 16) for b in self.txs))
        elif method == "eth_getCode":
            r = self.code.get(p[0], "0x")
            if p[0] == m.H.FACTORY:
                r = "0x" + "60" * 60 if int(p[1], 16) >= 100 else "0x"
        elif method == "eth_getLogs":
            q = p[0]
            r = [{}] * 2 if len(q["topics"]) == 1 else [g for g in self.logs if int(q["fromBlock"], 16) <= int(g["blockNumber"], 16) <= int(q["toBlock"], 16)]
        elif method == "eth_getTransactionReceipt":
            r = self.receipts.get(p[0])
        elif method == "eth_getStorageAt":
            impl = next((x[2] for x in m.KNOWN.values() if x[0] == p[0]), None)
            at = p[0] if impl else self.beacon             # the other transistor contracts: the main one's beacon, if not said otherwise
            r = "0x" + (impl if p[1] == m.IMPL_SLOT else "0x" + "00" * 18 + at[-4:])[2:].rjust(64, "0")
        else:
            assert method == "eth_call" and p[0]["to"] == m.MULTICALL and p[1] == hex(self.block), (method, p)
            q = decode(["(address,bool,bytes)[]"], bytes.fromhex(p[0]["data"][10:]))[0]
            r = "0x" + encode(["(bool,bytes)[]"], [[self.bend(url, c, d, self.call(c, d)) for c, _, d in q]]).hex()
        r = self.rpc_bend(url, method, p, r)
        if isinstance(r, Exception):
            raise r
        return r

    def log(self, block, contract, who, all_=False, owner=OLD, nft=None):
        pad = lambda x: "0x" + x[2:].rjust(64, "0")  # noqa: E731
        t = [self.m.H.FOR_ALL if all_ else self.m.H.APPROVAL, pad(owner), pad(who)] + ([pad(hex(nft))] if nft else [])
        self.logs.append({"blockNumber": hex(block), "address": contract, "topics": t, "data": "0x"})

    def sent(self, i, amount, to=NEW, who=OLD, coin=None, block=1500, status=1, more=()):
        """A receipt: `amount` of BEM from OLD to NEW, unless told otherwise. -> the arguments that name it"""
        h, pad = "0x" + W32(i).hex(), lambda x: "0x" + x[2:].rjust(64, "0")
        self.receipts[h] = {"transactionHash": h, "status": hex(status), "blockNumber": hex(block), "blockHash": "0x" + W32(block).hex(), "logs": [
            {"address": coin or self.m.BEM, "topics": [self.m.TRANSFER, pad(a), pad(b)], "data": "0x" + W32(v).hex()} for a, b, v in ((who, to, amount), *more)]}
        return "--tx", h

    def run(self, *args, urls=(A, B)):
        out = []
        with contextlib.redirect_stderr(io.StringIO()):
            rc = self.m.main([OLD, *[x for u in urls for x in ("--rpc", u)], *args], rpc=self.rpc, out=lambda x="": out.append(x), sleep=lambda s: None)
        return rc, "\n".join(out)

    def move(self):
        for d in (self.owner,):
            d.update({k: NEW for k, o in d.items() if o == OLD})
        self.t = {(t, NEW if o == OLD else o): v for (t, o), v in self.t.items()}
        self.bem, self.bnb, self.block = {NEW: self.bem[OLD]}, {OLD: 10 ** 15, NEW: 10 ** 18}, 2000


def ok(c, what):
    global n
    if not c:
        raise AssertionError(what)
    n += 1


def says(got, rc, *has, no=()):
    ok(got[0] == rc, f"exit {got[0]}, wanted {rc}:\n{got[1]}")
    for x in has:
        ok(x in got[1], f"does not say {x!r}:\n{got[1]}")
    for x in no:
        ok(x not in got[1], f"says {x!r}:\n{got[1]}")
    for x in ("没问题", "放心", "全部安全", "已搬完"):
        ok(x not in got[1], f"reassures: {x}")


def typed(m):
    """What must never leave this computer when it is typed in the wrong place: a private key, a seed phrase."""
    from eth_keys import keys
    key = "ab" * 32
    own_ = keys.PrivateKey(bytes.fromhex(key)).public_key.to_address()

    def call(*args):
        out, asked = [], []
        with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()) as std:
            try:
                rc = m.main([*args, "--rpc", A, "--rpc", B], rpc=lambda *x: asked.append(x), out=lambda x="": out.append(x), sleep=lambda s: None)
            except SystemExit as e:
                rc = e.code
        return (rc, "\n".join(out) + err.getvalue() + std.getvalue()), asked
    for args in ((key,), ("0x" + key,), (" 0X" + key.upper() + " ",), (OLD, "--probe", key), (OLD, "--new", "0x" + key, "--before", "none.json")):
        got, asked = call(*args)
        says(got, 2, "像是私钥", "没有发出去", no=(key, key.upper()))
        ok(not asked, "a private key in the place of an address asks nobody anything")
    for who, new in ((own_, NEW), (OLD, own_)):
        got, asked = call(who, "--before", "none.json", "--new", new, "--tx", "0x" + key)
        says(got, 2, "私钥，不是交易哈希", no=(key,))
        ok(not asked, "a private key in the place of a transaction asks nobody anything")
    got, asked = call("apple", "banana", "cat", "--whatever")
    says(got, 2, "命令写得不对", no=("apple", "banana", "cat"))
    ok(not asked, "a seed phrase asks nobody anything")
    ok(m.address("  " + OLD + "\n", "x") == OLD, "spaces around a pasted address")
    ok(m.server("https://a.publicnode.com") == m.server("https://b.publicnode.com") != m.server("https://a.example.org"), "one operator is one")


def hits(sig, contract=None, url=None, answer=(False, b"")):
    return lambda u, c, d, a: answer if d[:4] == sel(sig) and contract in (None, c) and url in (None, u) else a


def cases(m, tmp):
    typed(m)
    new = lambda: World(m)  # noqa: E731
    w = new()
    says(w.run(), 0, "查到 0 件", "0 项没查成", "BEM：1.23456789", "NAND 7，LATCH 9", "NAND 0，LATCH 4", "电路（主处理器）：3 个，#1、#6、#11",
         f"电路（{CPU2}）：1 个，#1", "正在挖 4 个", "约 0.000002 BEM", "本工具看不到的", no=("晶体管：查到 0 个",))

    # ---- what stays behind
    w = new()
    w.owed = {(m.TRANSISTORS, OLD): 3, (T3, OLD): 5, (m.FACTORY, OLD): 6}
    w.creator, w.approved, w.allow = {T2: OLD}, {(m.PROCESSOR, 6): SPY}, {(OLD, list(m.PERMIT2)[1]): 2 ** 256 - 1, (OLD, SPY): 1}
    w.all, w.code[OLD] = {(m.PROCESSOR, OLD, SPY)}, "0xef0100" + "ab" * 20
    w.status[m.PROCESSOR, 11] = 2
    says(w.run("--probe", SPY), 0, "0.000000000000000003 BNB", f"{T3} 记着欠这个地址 0.00000005 BEM", f"{T2} 的创建者是这个地址", "记着欠这个地址 0.000000000000000006 BNB",
         f"{SPY} 可以转走电路（主处理器）#6", "PancakeSwap 的 Permit2 有权动", "不限量", "BEM 额度 0.00000001", "转走 主处理器 里的全部东西", "7702 委托",
         "永久取消挖矿资格 1 个", "查到 9 件")
    # ---- what owed() counts in: read from the code, never assumed
    for code, coin, text in (("0x61", None, "0.000000000000000005 BNB"), ("0x61", m.BEM, "0.00000005 BEM"), ("0x61", SPY, "数值 5（这份合约的代码没见过"), ("0x62", m.BEM, "0.00000005 BEM"),
                             ("0x62", None, "数值 5（这份合约的代码没见过"), ("0x62", SPY, "数值 5（这份合约的代码没见过"), ("0x", None, "数值 5（这份合约的代码没见过")):
        w = new()
        w.owed, w.code[T3], w.names_bem = {(T3, OLD): 5}, code, {T3: coin} if coin else {}
        says(w.run(), 0, f"{T3} 记着欠这个地址 {text}")
    w = new()                                              # the two RPCs differ on the code, or on the coin
    w.owed, w.names_bem = {(T3, OLD): 5}, {}
    w.rpc_bend = lambda u, me, p, r: "0x61" if me == "eth_getCode" and p[0] == T3 and u == B else r
    says(w.run(), 0, "数值 5（这份合约的代码没见过")
    w = new()
    w.owed, w.code[T3], w.code[m.TRANSISTORS], w.names_bem = {(T3, OLD): 5}, "0x", "0x", {}
    says(w.run(), 0, "数值 5（这份合约的代码没见过")
    w = new()                                              # it names BEM, one RPC does not say so; only the beacon tells it from the main one
    w.owed, w.code[T3], w.beacon = {(T3, OLD): 5}, w.code[m.TRANSISTORS], OTHER
    w.bend = lambda u, c, d, a: (False, b"") if u == B and c == T3 and d[:4] == m.sel("BEM()") else a
    says(w.run(), 0, "数值 5（这份合约的代码没见过")

    # ---- the frame around every answer
    last = "这只是清单，不是叫您现在搬。本仓库的账户未经第三方审计，不要放真实资产。"
    r = new().run()
    says(r, 0, "结论：在本工具能查的范围内，查到 0 件不会自动跟着走、或者要先处理的事；0 项没查成。这不等于安全：另有 7 类东西看不到（见下）。", "授权没有全部查过：这次没有用 --history", "先撤单")
    ok(r[1].endswith(last) and new().run(urls=(A,))[1].endswith(last), "the last line")
    says(new().run(urls=()), 2, "--rpc https://bsc-rpc.publicnode.com --rpc https://56.rpc.thirdweb.com")
    for u in ("http://b.example", "http://127.0.0.1.example", "file:///etc/hosts", "b.example", "http://["):
        says(new().run(urls=(A, u)), 2, "https:// 开头")
    says(new().run(urls=("http://localhost:1", "http://127.0.0.1:2")), 0)
    ok("不限量" not in new().run()[1], "an allowance out of nothing")

    # ---- a failure is never "nothing"
    for sig, c, text in (("balanceOf(address,uint256)", T3, "1 份晶体管合约没查全"), ("owed(address)", T2, "1 份晶体管合约没查全"),
                         ("creator()", T2, "1 份晶体管合约没查全"), ("balanceOf(address)", CPU2, "1 台处理器上有没有电路，没查成"),
                         ("balanceOf(address)", m.BEM, "BEM 余额没查成"), ("nextId()", CPU2, "编号没查全"), ("getMiner(bytes32)", None, "4 个电路的挖矿状态"),
                         ("pending(bytes32)", None, "4 个电路的挖矿状态"), ("getApproved(uint256)", CPU2, "1 个电路的挖矿状态"),
                         ("allowance(address,address)", None, "授权没查成"), ("owed(address)", m.FACTORY, "工厂合约里的待提款没查成"),
                         ("transistors()", CPU2, "1 台处理器的晶体管合约地址没查到"), ("implementation()", None, "用哪份代码，没查成")):
        for url in (None, A, B):
            for answer in ((False, W32(0)), (True, b""), (True, W32(0) + b"\0")):
                w = new()
                w.bend = hits(sig, c, url, answer)
                says(w.run(), 2, text)
    for url in (A, B):                                     # one of the two says "zero"
        for sig, c, text in (("balanceOf(address)", m.PROCESSOR, "没查成"), ("balanceOf(address,uint256)", T3, "没查全"), ("balanceOf(address)", m.BEM, "BEM 余额没查成")):
            w = new()
            w.bend = hits(sig, c, url, (True, W32(0)))
            says(w.run(), 2, text)
    w = new()                                              # both hide a circuit: the count gives it away
    w.bend = lambda u, c, d, a: (True, W32(int(OTHER, 16))) if d == sel("ownerOf(uint256)") + W32(6) else a
    says(w.run(), 2, "有 3 个电路，编号没查全")
    w = new()                                              # one hides it, the other finds it: fine only if both confirm
    w.bend = lambda u, c, d, a: (True, W32(int(OTHER, 16))) if u == A and d == sel("ownerOf(uint256)") + W32(6) else a
    says(w.run(), 2, "编号没查全")
    for last in (2 ** 40, 0):                              # a clone that counts to the moon, or not at all
        w = new()
        w.odd = {CPU2: last}
        says(w.run(), 2, "编号没查全")
    w = new()                                              # code that is not the code we read
    w.bend = hits("implementation()", answer=(True, W32(5)))
    says(w.run(), 2, "主处理器换过代码", "主晶体管合约换过代码")

    w = new()                                              # the only holding is in what was not read
    w.t, w.owner = {(T3, OLD): [0, 4]}, {(m.PROCESSOR, 1): OTHER, (CPU2, 1): OLD}
    w.bend = hits("balanceOf(address,uint256)", T3)
    says(w.run(), 2, "晶体管：没查全", no=("晶体管：查到 0 个",))
    w.bend = hits("balanceOf(address)", CPU2)
    says(w.run(), 2, "电路：没查全", no=("电路：查到 0 个",))
    w = new()                                              # a contract's nonce says nothing about a key
    w.code[OLD] = "0x60"
    says(w.run(), 0, "是合约，不是普通钱包", no=("公钥早已公开",))

    # ---- no answer at all
    w = new()
    w.rpc_bend = lambda u, me, p, r: RuntimeError("limit exceeded") if me == "eth_call" and u == B else r
    says(w.run(), 2, "什么结论都没有", no=("查到 0 件",))
    for bad in (hits("cpuCount()", answer=(True, W32(2))), hits("cpuCount()"), hits("cpus(uint256)", answer=(True, W32(9)))):
        w = new()
        w.bend = bad
        says(w.run(), 2, "什么结论都没有", no=("查到 0 件",))
    w = new()
    w.rpc_bend = lambda u, me, p, r: {**r, "hash": "0x1"} if me == "eth_getBlockByNumber" and u == B else r
    says(w.run(), 2, "同一个区块不一样")
    w = new()
    w.rpc_bend = lambda u, me, p, r: "0x61" if me == "eth_chainId" and u == B else r
    says(w.run(), 2, "不是 BSC 主网")
    for me, text in (("eth_getBalance", "BNB 余额没查成"), ("eth_getTransactionCount", "发过几笔交易没查成"), ("eth_getCode", "有没有代码没查成")):
        w = new()
        w.rpc_bend = lambda u, x, p, r: "0x0" if x == me and u == B else r
        w.code[OLD], w.bnb[OLD] = "0x60", 7
        says(w.run(), 2, text)
    w, calls = new(), [0]                                  # a rate limit that passes is not a failure

    def limit(u, me, p, r):
        calls[0] += 1
        return RuntimeError("429") if calls[0] % 3 == 0 else r
    w.rpc_bend = limit
    m.AT_ONCE = 1
    ok(w.run()[0] in (0, 2), "rate limit")
    m.AT_ONCE = 3
    says(new().run(urls=(A,)), 2, "两个不同运营方")
    for same in (A + "/key", A + "./", A.upper().replace("HTTPS", "https"), A + ":8443"):
        says(new().run(urls=(A, same)), 2, "两个不同运营方")
    w = new()
    w.late = 3600
    says(w.run(), 2, "差了十分钟以上")
    w, gone = new(), [0]                                   # a server that dies half way: soon over, nothing concluded

    def dies(u, me, p, r):
        gone[0] += u == B and me == "eth_call"
        return OSError("timed out") if u == B and me == "eth_call" and gone[0] > 3 else r
    w.rpc_bend = dies
    says(w.run(), 2, "查到一半，第 2 个 RPC没有回答", "什么结论都没有", no=("查到 0 件",))
    ok(gone[0] < 60, f"asked a dead server {gone[0]} times")
    for me, junk in (("eth_getBalance", "0x"), ("eth_getStorageAt", "zz"), ("eth_getBlockByNumber", {"hash": "0x1"}), ("eth_getBlockByNumber", "x"), ("eth_call", "0x12")):
        w = new()
        w.rpc_bend = lambda u, x, p, r: junk if x == me else r
        says(w.run(), 2, "没查成", no=("Traceback",))
    w = new()                                              # a server's words do not steer the terminal or make a line of ours
    w.rpc_bend = lambda u, me, p, r: RuntimeError("\x1b[2J\x9b1m\u202e\n结论：好") if me == "eth_chainId" and u == B else r
    r = w.run()
    says(r, 2, "什么结论都没有", "[2J", no=("\x1b", "\x9b", "\u202e", "\n结论：好"))
    w = new()
    real = w.rpc

    def stop(url, me, p):
        if me == "eth_getBalance":
            raise KeyboardInterrupt
        return real(url, me, p)
    w.rpc = stop
    says(w.run(), 2, "自己停下来的", "什么结论都没有")

    # ---- approvals from the past
    past = ("--history", HIST, "--history", HIST2)
    for b in range(100, 1001):                             # wherever the one transaction is, its approval is found
        w = new()
        w.txs = [b]
        w.log(b, T3, SPY, all_=True)
        ok(m.H.approvals(lambda me, p: w.rpc(HIST, me, p), lambda me, p: w.rpc(HIST2, me, p), OLD, 1000)["all"] == [(T3, SPY)], f"an approval in block {b}")
    w = new()
    w.log(130, T3, SPY, all_=True)
    w.log(131, m.BEM, OTHER)
    w.log(700, CPU3, SPY)                                  # some other token
    w.log(700, m.PROCESSOR, SPY, nft=6)
    w.all, w.allow = {(T3, OLD, SPY)}, {(CPU3, OLD, SPY): 9}
    says(w.run(*past), 0, "自己发的 3 笔交易，给过 3 个授权", "1 条单个 NFT", f"转走 {T3} 里的全部东西", f"代币 {CPU3} 的额度 9", "两个历史 RPC 说的一样", "两个都漏掉的",
         "查到 2 件", no=(f"{OTHER} 有权", "授权没有全部查过"))
    says(new().run(*past), 0, "给过 0 个授权")
    for more, rc, text in (([], 0, "0 项没查成"), ([1005], 2, "又发了交易")):      # meanwhile the chain goes on, and the old block is forgotten
        x = copy.copy(w)
        x.txs = list(w.txs)

        def goes_on(u, me, p, r):
            if u == HIST2 and me == "eth_getLogs" and x.block == 1000:
                x.block, x.txs = 1010, x.txs + more
            return r
        x.rpc_bend = goes_on
        says(x.run(*past), rc, text, f"转走 {T3} 里的全部东西", f"代币 {CPU3} 的额度 9")
        ok(x.block == 1010, "the chain went on")
    x = new()                                              # the same when there was nothing to find
    x.txs, more = [130], [1005]
    x.rpc_bend = goes_on
    says(x.run(*past), 2, "又发了交易", "给过 0 个授权")
    x = copy.copy(w)                                       # an RPC that dies during the history does not take the rest with it
    x.rpc_bend = lambda u, me, p, r: OSError("down") if u == B and me == "eth_getBlockByNumber" and x.asked.add(1) is None and HIST in x.asked else (
        x.asked.add(u), r)[1]
    x.asked = set()
    says(x.run(*past), 2, "以前给过的 3 个授权，现在还有没有效，没查成", "BEM：1.23456789")
    ok("加 --history（写两次）可以" in new().run()[1], "says what was not looked for")
    w.bend = hits("isApprovedForAll(address,address)")
    says(w.run(*past), 2, "授权没查成")
    w.bend = lambda u, c, d, a: a
    for bad in (("--history", HIST), ("--history", HIST, "--history", HIST + "/k"), (*past, "--history", HIST2 + "/k"), (*past, "--history", "https://j.example")):
        says(w.run(*bad), 2, "--history 要写两次", "56.rpc.thirdweb.com", "bsc.api.pocket.network")
    says(w.run("--history", HIST, "--history", "http://i.example"), 2, "https:// 开头")
    says(w.run("--history", A, "--history", B), 0, "两个历史 RPC 说的一样")          # the same two may do both jobs
    asked = lambda me, p: me == "eth_getLogs" and len(p[0]["topics"]) == 2  # noqa: E731
    for one in (HIST, HIST2):                              # one of the two leaves something out: still found, and said
        w.rpc_bend = lambda u, me, p, r: r[1:] if u == one and asked(me, p) else r
        says(w.run(*past), 2, "两个历史 RPC 有 2 段记录不一样", f"转走 {T3} 里的全部东西", f"代币 {CPU3} 的额度 9", no=("说的一样",))
        for bend in (lambda u, me, p, r: hex(int(r, 16) - 1) if u == one and me == "eth_getTransactionCount" and 700 <= int(p[1], 16) < 900 else r,
                     lambda u, me, p, r: hex(int(r, 16) + len(w.txs)) if u == one and me == "eth_getTransactionCount" and int(p[1], 16) == 99 else r,
                     lambda u, me, p, r: RuntimeError("no archive") if u == one and me == "eth_getLogs" else r,
                     lambda u, me, p, r: r[:1] if u == one and me == "eth_getLogs" and len(p[0]["topics"]) == 1 else r,
                     lambda u, me, p, r: "0xef01" if u == one and me == "eth_getCode" and 100 < int(p[1], 16) < 800 else r,
                     *(lambda u, me, p, r, k=k, v=v: [{**g, k: v} for g in r] if u == one and asked(me, p) else r for k, v in (
                         ("address", "0x\x1b[2J" + "1" * 36), ("address", CPU3 + "\n"), ("address", None), ("data", "\x1b"), ("topics", "x"), ("blockNumber", "x"),
                         ("topics", [m.H.APPROVAL, "0x" + OLD[2:].rjust(64, "0"), "0x" + "\x1b" * 64])))):
            w.rpc_bend = bend
            says(w.run(*past), 2, "以前给过谁授权，没查成", "授权没有全部查过：历史没查成", no=("个授权，现在", "\x1b"))
    for bend in (lambda u, me, p, r: RuntimeError("pruned") if u == HIST and me == "eth_getTransactionCount" and int(p[1], 16) < 500 else r,
                 lambda u, me, p, r: hex(int(r, 16) + 1) if u in (HIST, HIST2) and me == "eth_getTransactionCount" else r,
                 lambda u, me, p, r: [] if u == HIST and me == "eth_getLogs" else r,
                 lambda u, me, p, r: r[:1] if u == HIST and me == "eth_getLogs" else r,
                 lambda u, me, p, r: w.rpc(A, me, [p[0], hex(w.block)]) if u == HIST and p[1:] != [hex(w.block)] and me in ("eth_getCode", "eth_getTransactionCount") else r,
                 lambda u, me, p, r: {} if u == HIST and me == "eth_getLogs" else r,
                 lambda u, me, p, r: [{**g, "topics": [g["topics"][0], "0x" + SPY[2:].rjust(64, "0"), *g["topics"][2:]]} for g in r] if me == "eth_getLogs" else r,
                 lambda u, me, p, r: "0xef01" if u == HIST and me == "eth_getCode" and 100 < int(p[1], 16) < 600 else r,
                 lambda u, me, p, r: {**r, "hash": "0x2"} if u == HIST and me == "eth_getBlockByNumber" else r):
        w.rpc_bend = bend
        w.txs = [130, 700]
        says(w.run(*past), 2, "以前给过谁授权，没查成", no=("给过 0 个",))
    w = new()
    w.logs.append({"blockNumber": hex(130), "address": T2, "topics": [m.H.APPROVAL, "0x" + OLD[2:].rjust(64, "0")], "data": "0x"})
    says(w.run(*past), 2, "记授权的方式不标准", T2)
    w = new()
    w.code[OLD] = "0xef0100" + "ab" * 20
    says(w.run(*past), 2, "以前给过谁授权，没查成")

    # ---- the move
    f = lambda x: os.path.join(tmp, x)  # noqa: E731
    for x in os.listdir(tmp):
        os.unlink(f(x))
    w = new()
    says(w.run("--save", f("old.json")), 0, "清单存在", "没有加 --new")
    w.bem[NEW], w.t[m.TRANSISTORS, NEW] = 100, [3, 0]      # the new account was not empty
    before, made = os.umask(0), []
    real_open = os.open
    m.os = types.SimpleNamespace(**{**vars(os), "open": lambda *x: (real_open(*x), made.append(os.stat(x[0]).st_mode & 0o777))[0]})
    says(w.run("--save", f("b.json"), "--new", NEW), 0, "清单存在", "先领完，再重新存一份", no=("没有加 --new",))
    os.umask(before)
    m.os = os
    ok(made == [0o600], "for a moment others could read the list")
    ok(os.stat(f("b.json")).st_mode & 0o77 == 0, "others can read the list")
    says(w.run("--save", f("b.json")), 2, "不覆盖")
    says(w.run("--save", f("no/b.json")), 2, "这个文件夹")
    after = ("--before", f("b.json"), "--new", NEW)
    says(w.run(*after), 1, "还在旧地址", "旧地址还有 BEM", "旧地址还有晶体管", "旧地址还有 2 BNB", "已经在新地址的 0 个", "旧地址不要再收任何资产")
    w.move()
    w.bem[NEW] += 100
    w.t[m.TRANSISTORS, NEW] = [10, 9]
    says(w.run(*after), 2, "0 处没搬完", "1 项没查成", "请加上 --tx")
    BEM, bare = 123456789, after
    after = (*bare, *w.sent(1, BEM))
    says(w.run(*after), 0, "0 处没搬完", "0 项没查成", "已经在新地址的 4 个", "看不到", "原来就有 3", "accept_account.py 验收", "1.23456789 从旧地址到了新地址", "旧地址自己又领过奖励")

    # ---- did the BEM arrive? NEW mines: its balance proves nothing
    w.bem[NEW] += 10 ** 6
    for rows, rc, text in (
            ([dict(amount=BEM)], 0, "从旧地址到了新地址"),
            ([dict(amount=BEM - 7), dict(amount=7)], 0, "从旧地址到了新地址"),
            ([dict(amount=BEM - 100, more=((OLD, SPY, 100),))], 2, "还差 0.000001"),
            ([dict(amount=BEM, coin=SPY)], 2, "还差 1.23456789"),
            ([dict(amount=BEM, who=OTHER)], 2, "还差 1.23456789"),
            ([dict(amount=BEM, to=SPY)], 2, "还差 1.23456789"),
            ([dict(amount=BEM, status=0)], 2, "这笔交易失败了"),
            ([dict(amount=BEM, block=1000)], 2, "不是存清单以后的交易"),
            ([dict(amount=BEM, block=2001)], 2, "还没最终确认"),
            ([dict(amount=BEM), dict(amount=0, more=((NEW, OLD, 5),))], 2, "从新地址转出去"),
            ([dict(amount=BEM, more=((NEW, SPY, BEM),))], 2, "从新地址转出去")):
        w.receipts = {}
        says(w.run(*bare, *[x for i, row in enumerate(rows) for x in w.sent(i + 1, **row)]), rc, text)
    w.receipts = {}
    half = w.sent(1, BEM // 2 + 1)
    says(w.run(*bare, *half, *half), 2, "还差")             # one transaction named twice, also in capitals
    says(w.run(*bare, "--tx", "0x" + "AB" * 32, "--tx", "0x" + "ab" * 32), 2, "没有回答")
    for bend in (lambda r: {**r, "logs": []}, lambda r: None, lambda r: {**r, "blockHash": "0x1"}, lambda r: {}, lambda r: {**r, "logs": 7}, lambda r: "x"):
        for url in (A, B):
            w.receipts = {}
            ask = (*bare, *w.sent(1, BEM))
            w.rpc_bend = lambda u, me, p, r: bend(r) if me == "eth_getTransactionReceipt" and u == url else r
            says(w.run(*ask), 2, "BEM 有没有全部到新地址，没查成")
    w.rpc_bend = lambda u, me, p, r: {**r, "transactionHash": "0x" + "9" * 64} if me == "eth_getTransactionReceipt" else r
    says(w.run(*after), 2, "收据对不上")
    w.rpc_bend = lambda u, me, p, r: r
    w.bem[NEW] -= 10 ** 6
    for bad in ("0x12", "0x" + "g" * 64, "1" * 66):
        says(w.run(*bare, "--tx", bad), 2, "64 位十六进制")
    says(w.run(*after[4:]), 2, "--tx 要和 --before")
    says(w.run("--before", f("old.json"), "--new", NEW), 2, "分不清")
    for name, change, text in (
            ("a circuit went elsewhere", lambda x: x.owner.update({(m.PROCESSOR, 6): SPY}), f"#6 既不在旧地址也不在新地址，现在的主人是 {SPY}"),
            ("a circuit stayed", lambda x: x.owner.update({(CPU2, 1): OLD}), "#1 还在旧地址"),
            ("a circuit came later", lambda x: x.owner.update({(m.PROCESSOR, 12): OLD}), "清单以外的电路：#12"),
            ("BEM is short", lambda x: x.bem.update({NEW: 101}), "BEM 有 1.23456788 既不在旧地址"),
            ("NEW's own coins stand in for the lost", lambda x: x.bem.update({NEW: 123456788}), "BEM 有 0.00000101 既不在"),
            ("NEW's own transistors do", lambda x: x.t.update({(m.TRANSISTORS, NEW): [7, 9]}), "NAND（主晶体管合约） 有 3 既不在"),
            ("transistors are short", lambda x: x.t.update({(T3, NEW): [0, 3]}), f"LATCH（{T3}） 有 1 既不在"),
            ("transistors stayed", lambda x: x.t.update({(T3, OLD): [0, 1]}), "旧地址还有晶体管"),
            ("money not withdrawn", lambda x: x.owed.update({(T2, OLD): 1}), "没提的钱"),
            ("coins stayed", lambda x: x.bnb.update({OLD: 10 ** 17}), "旧地址还有 0.1 BNB"),
            ("not an account", lambda x: x.code.update({NEW: "0x"}), "没有合约代码"),
            ("7702", lambda x: x.code.update({NEW: "0xef0100" + "ab" * 20}), "普通钱包")):
        x = copy.copy(w)
        for k in ("owner", "t", "bem", "bnb", "owed", "code"):
            setattr(x, k, dict(getattr(w, k)))
        change(x)
        says(x.run(*after), 1, text)
    x = copy.copy(w)                                       # something else sits at NEW
    x.call = lambda c, d: (True, W32(5)) if c == NEW else w.call(c, d)
    says(x.run(*after), 1, "不像抗量子账户")
    w.bend = hits("ownerOf(uint256)", CPU2)
    says(w.run(*after), 2, "现在是谁的，没查成")
    w.bend = hits("balanceOf(address,uint256)", T3)
    says(w.run(*after), 2, "搬没搬到，没查成", no=("既不在旧地址",))
    x = new()
    x.bend = hits("balanceOf(address,uint256)", T3)
    says(x.run("--save", f("holes.json")), 2)
    w.bend = lambda u, c, d, a: a
    says(w.run("--before", f("holes.json"), "--new", NEW), 2, "比不出来")
    says(w.run("--new", NEW), 2, "一起用")
    says(w.run("--before", f("b.json")), 2, "要一起给")
    says(w.run("--before", f("b.json"), "--new", OLD), 2, "同一个")
    d = json.load(open(f("b.json")))
    cid = next(iter(d["circuits"]))
    bad = [({k: v}, text) for k, v, text in (("address", SPY, "另一个地址"), ("block", 10 ** 9, "还新"), ("format", 0, "不是本工具"), ("circuits", {}, "不是本工具"),
           ("transistors", [], "不是本工具"), ("block", "7", "不是本工具"), ("bem", "7", "不是本工具"), ("unsure", None, "不是本工具"), ("new", {}, "不是本工具"))]
    bad += [({"circuits": {**d["circuits"], cid: x}}, "不是本工具") for x in ({"count": 3, "ids": None}, {"count": 3, "ids": []}, {"count": 1, "ids": ["1"]}, 7)]
    for change, text in bad:
        for resealed in (True, False):
            x = {**d, **change}
            if resealed:
                x["check"] = m.seal(x)
            json.dump(x, open(f("x.json"), "w"))
            if resealed and change == {"circuits": {}}:    # well formed: only the seal can tell
                continue
            says(w.run("--before", f("x.json"), "--new", NEW), 2, text if resealed else "不是本工具")
    for text in ("", "[]", "7", "{}"):
        open(f("x.json"), "w").write(text)
        says(w.run("--before", f("x.json"), "--new", NEW), 2, "不是本工具")

    # ---- a server that sends us elsewhere is not followed
    class Away(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            seen.append(self.path)
            self.send_response(200 if self.path == "/ok" else int(self.path[1:]))
            self.send_header("Location", "/ok")
            self.end_headers()
            self.wfile.write(b'{"result": "0x38"}')
        do_GET = do_POST

        def log_message(self, *x):
            pass
    seen, srv = [], http.server.HTTPServer(("127.0.0.1", 0), Away)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    here = f"http://127.0.0.1:{srv.server_port}/"
    ok(m.ACC.rpc(here + "ok", "eth_chainId", []) == "0x38", "the server on this machine answers")
    for code in (301, 302, 303, 307, 308):
        try:
            m.ACC.rpc(here + str(code), "eth_chainId", [])
        except OSError as e:
            ok("127.0.0.1" in str(e), f"HTTP {code} does not name the server: {e}")
            continue
        ok(False, f"followed HTTP {code}")
    ok(seen == ["/ok", "/301", "/302", "/303", "/307", "/308"], "went where it was sent")
    srv.shutdown()
    srv.server_close()

    # ---- addresses, and the new one stays private before the move
    good = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
    ok(m.address(good, "") == good.lower(), "checksum")
    for bad in (good.replace("aA", "AA"), good[:-1], "0x" + "0" * 40, "0x" + "g" * 40):
        try:
            m.address(bad, "x")
        except m.Refuse:
            continue
        ok(False, f"took {bad}")
    ok(m.units(1, 18) == "0.000000000000000001" and m.units(10 ** 21, 18) == "1,000", "units")


MUTANTS = {
    "a failed call counts": ("x is not None and x[0] and len", "x is not None and len"),
    "any length counts": ("len(x[1]) == 32 * words and ", ""),
    "the second RPC is not compared": (" and x[1] == a[1] for x in answers", " for x in answers"),
    "only one RPC is asked": ("for u in urls or self.urls]", "for u in (urls or self.urls)[:1]]"),
    "one RPC is enough": ("if len(got) == 1 else None\n\n    def _batch", "\n\n    def _batch"),
    "the count is not checked": ("if len(ids) == count and all", "if all"),
    "the finds are not confirmed": ("and all(v and v[0] == me for v in own)", ""),
    "the list of processors may be short": ("if not MIN_CPUS <= n < 200_000:", "if False:"),
    "other blocks are accepted": ('if len({b["hash"] for b in blocks}) != 1:', "if False:"),
    "holes in the first list are forgotten": ('if before["unsure"]:', "if False:"),
    "unfinished looks finished": ("return 2 if rep.unsure else 1", "return 1"),
    "later arrivals are not seen": ('if x["ids"] is None or more:', "if False:"),
    "money left with the contract is not seen": ('if x["owed"]:\n            left', "if False:\n            left"),
    "a wrong new address passes": ('elif code == "0x":\n        left', "elif False:\n        left"),
    "changed code is trusted": ("elif got != want:", "elif False:"),
    "NEW's own coins count as arrived": ("at_new - base + old < was", "at_new + old < was"),
    "an unknown start counts as empty": ("    if rows and not had:", "    if False:"),
    "an old block will do": ("if abs(time.time() - self.time) > LATE:", "if False:"),
    "any contract will do as NEW": ('left.append("新地址的合约不像', 'lines.append("新地址的合约不像'),
    "a list with a hole is taken": ('or b["check"] != seal(b)', ""),
    "a dot makes another server": ('.rstrip(".")', ""),
    "unread looks empty": ('if s["circuitsRead"] else "电路：没查全', 'if True else "电路：没查全'),
    "the history is not compared": ('if h["firstNonce"] + h["txs"] != s["nonce"]:', "if False:"),
    "old records are not asked for first": ('if gone != "0x" or len(there) < 100 or len(logs) != KNOWN_LOGS:', "if False:"),
    "a block falls between two windows": ('"fromBlock": hex(a + 1)', '"fromBlock": hex(a + 2)'),
    "half the history is skipped": ("for t in ((a, x, m, z), (m, z, b, y))", "for t in ((m, z, b, y),)"),
    "past delegations are forgotten": ('if h["acted"]:', "if False:"),
    "the second history server is not compared": ('out["differ"] += logs != logs2', 'out["differ"] += 0'),
    "what only the second history server knows is dropped": ("in logs | logs2:", "in logs:"),
    "the second history server's count is not checked": ("if ask is ask2 and (nonce", "if False and (nonce"),
    "only the first history server must know old records": ("in enumerate((ask, ask2)):", "in enumerate((ask,)):"),
    "a past delegation only the second server knows": ("acted |= c | c2", "acted |= c"),
    "one history server is enough": ("        if a.history:\n", "        if len(a.history) > 1:\n"),
    "any text passes for an address": ("ADDRESS.fullmatch(g[\"address\"]) and ", ""),
    "a server steers the terminal": ('" " if unicodedata.category(c)[0] in "CZ" else c', "c"),
    "plain http will do": ('x.scheme == "https" or x.scheme == "http" and', 'x.scheme in ("https", "http") or'),
    "others can read the list for a moment": ("os.O_WRONLY, 0o600)", "os.O_WRONLY, 0o644)"),
    "a failed transaction counts": ("if name != h or status != 1:", "if name != h:"),
    "another transaction's receipt counts": ("if name != h or status != 1:", "if status != 1:"),
    "a transaction from before the list counts": ('if not before["block"] < block <= ch.block:', "if not block <= ch.block:"),
    "a transaction that is not final counts": ('if not before["block"] < block <= ch.block:', 'if not before["block"] < block:'),
    "another coin counts": ('for g in r["logs"] if g["address"].lower() == BEM]', 'for g in r["logs"]]'),
    "somebody else's transfer counts": ("for t, n in moves if t == there)", "for t, n in moves)"),
    "a transaction counts twice": ("for h in dict.fromkeys(hashes):", "for h in hashes:"),
    "receipts are not compared": ('            raise Refuse(f"{h[:12]}… 的收据', '            str(f"{h[:12]}… 的收据'),
    "coins that went back and forth count twice": ("        if back: ", "        if False: "),
    "a shortfall in the receipts is not seen": ("elif n < gone:", "elif False:"),
    "no --tx is fine": ("            if not hashes:\n                rep.unsure", "            if not hashes:\n                lines"),
    "after the history the old block is asked": ('            ch.pin()\n            if num(', '            if num('),
    "a transaction during the history is not noticed": ('if num(ch.same("eth_getTransactionCount", who)) != s["nonce"]:', "if False:"),
    "the first server is believed about the start": ("if (nonce(start - 1, ask2), nonce(end, ask2)) != (lo, hi):", "if False:"),
    "BEM sent on by NEW counts as arrived": ("any(t[:2] == [TRANSFER, there[2]]", "any(t == [TRANSFER, there[2], there[1]]"),
    "equal proxies count in the same coin": ("if coin is not None:", "if False:"),
    "another beacon counts in BNB too": ('return "BNB" if slot and slot == ch.same("eth_getStorageAt", TRANSISTORS, BEACON_SLOT) else None', 'return "BNB"'),
    "every owed() is BNB": ('if not (code and code != "0x" and code == main):', "if False:"),
    "owed() is BEM without asking": ("== BEM else None", "!= 0 else None"),
    "a private key is sent as a transaction": ("            if mine in (who, new):", "            if False:"),
    "a private key is just no address": ('if len(h or s) == 64 and all(', 'if False and all('),
    "two names of one operator pass as two": ('".".join(h.split(".")[-2:])', "h"),
    "two empty answers are the same code": ('code != "0x" and code == main', "code == main"),
    "a dead server is asked for ever": ("            except Refuse as gone:\n                self.stop", "            except ZeroDivisionError as gone:\n                self.stop"),
}


def broken(what):
    """None when a case fails on this broken version, or what is wrong with the test."""
    a, b = MUTANTS[what]
    if (SRC + PAST).count(a) != 1:
        return f"mutant {what!r} no longer fits the source ({(SRC + PAST).count(a)} places)"
    with tempfile.TemporaryDirectory() as tmp:
        try:
            cases(load(SRC.replace(a, b), PAST.replace(a, b), threads=False), tmp)
        except AssertionError:
            return None
    return f"nothing notices when {what}"


def main():
    with ProcessPoolExecutor(4) as pool, tempfile.TemporaryDirectory() as tmp:
        jobs = [pool.submit(broken, what) for what in MUTANTS]
        cases(load(SRC), tmp)
        for why in filter(None, (j.result() for j in jobs)):
            sys.exit(f"FAILED: {why}")
    print(f"wallet_checkup: {n} checks passed, {len(MUTANTS)} broken versions caught")


if __name__ == "__main__":
    main()
