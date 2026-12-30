#!/usr/bin/env python3
"""What does this address hold on TapeOut, and what would STAY BEHIND after a move? Read-only, BSC mainnet. 2026-12-30.

  before the move:  python3 scripts/wallet_checkup.py OLD --rpc URL --rpc URL2 --new NEW --save before.json
  after the move:   python3 scripts/wallet_checkup.py OLD --rpc URL --rpc URL2 --new NEW --before before.json
  just looking:     without --new, --save and --before; the RPC operators then see only OLD
  --history URL     (twice, two operators) also finds who OLD gave approvals to; both need the full history (slow, see wallet_history.py)
  --tx HASH         (repeatable, with --before) a transaction that sent BEM from OLD to NEW: its receipt proves the arrival
  --probe ADDRESS   (repeatable) also asks whether this contract or person may move OLD's circuits, transistors or BEM

No key, no signature, no transaction. It looks at every processor and transistor contract in the TapeOut factory.
Every answer is one of three: FOUND (查到了), NOT FINISHED (没查成: an RPC failed, two RPCs differ, a count does not add
up), CANNOT SEE (看不到: printed every time). A zero is printed only when the call succeeded, had exactly the right length,
and both RPCs gave it at the same final block. It never says "all clear": it cannot know that.
What NEW held before the move is saved too: without it, coins that were NEW's all along would pass for coins that arrived.
BEM needs the receipts as well: NEW mines, and what it earned would hide what got lost.
Exit 0 finished; 1 (only with --before) something is still at OLD or did not arrive at NEW; 2 something was not finished,
whatever else was found.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import unicodedata
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

sys.path[:0] = [os.path.dirname(os.path.dirname(os.path.abspath(__file__))), os.path.dirname(os.path.abspath(__file__))]
try:
    from eth_abi import decode, encode  # noqa: E402
    from eth_hash.auto import keccak  # noqa: E402
    from eth_keys import keys  # noqa: E402
except ImportError as e:
    if __name__ != "__main__":
        raise
    print(f"还不能查：缺 Python 包（{e.name}）。先进到这个文件夹，再运行这两行：\n"
          "  source ~/tapeout-pq-venv/bin/activate\n  python3 -m pip install --require-hashes -r requirements-checkup.lock\n"
          "第一行说找不到，就先运行 python3 -m venv ~/tapeout-pq-venv。")
    sys.exit(2)

import accept_account as ACC  # noqa: E402  rpc()
import wallet_history as H  # noqa: E402

PROCESSOR = "0xb1024b89886b9a34aa4ff5f31c411d708b20a14c"     # the main processor and its transistors
TRANSISTORS = "0xcc42ba5de07f01b472a5b14cf45abcca79eb8087"
FACTORY = "0x68224f668083c29e9800be2a646d42d18cedf7e2"
POD = "0x7e2e0dc66a3bd9103e69b766afa62d9f7b697b46"
BEM = "0x5ce033b2bfca3af30b3e8c8457deaf776a8b695a"
MULTICALL = "0xca11bde05977b3631167028862be2a173976ca11"
PERMIT2 = {"0x000000000022d473030f116ddee9f6b43ac78ba3": "Permit2", "0x31c2f6fcff4f8759b3bd5bf0e1084a055615c768": "PancakeSwap 的 Permit2"}
IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
BEACON_SLOT = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"
# the code this script's explanations were read from (block 142,226,893)
ENTRYPOINT = 0x0000000071727De22E5E9d8BAf0edAc6f37da032
KNOWN = {"挖矿合约": (POD, IMPL_SLOT, "0xa3dbe873da37cd4e4a13c7cef23a7db6ca60f898"),
         "主处理器": (PROCESSOR, BEACON_SLOT, "0x8e1d125def6d3826c278299273a0760d47626068"),
         "主晶体管合约": (TRANSISTORS, BEACON_SLOT, "0x32e1fa125b6abe0ff12eec43e2dab482019a1e97")}
MIN_CPUS = 1508                  # the list only grows
CHUNK, OWNER_CHUNK = 400, 1500
AT_ONCE = 3                      # questions in flight per RPC
TRIES = 6                        # some public RPCs pass each question to another server, and not all of those know the block
MINER_WORDS, STATUS_WORD, STOP_WORD = 22, 9, 18
STATUS = {0: "没在挖", 1: "正在挖", 2: "已被永久取消挖矿资格", 3: "停挖冷却中"}
MAX_IDS = 2_000_000              # circuits on one processor; the largest has 18,846
LATE, DEADLINE = 600, 900        # seconds: how old the final block may be, how long one run may take
DUST = 5 * 10 ** 15              # 0.005 BNB: what is left after paying the last fee
FORMAT = 2
TRANSFER = "0x" + keccak(b"Transfer(address,address,uint256)").hex()
TWO_RPCS = "--rpc https://bsc-rpc.publicnode.com --rpc https://56.rpc.thirdweb.com"
TWO_OLD = "--history https://56.rpc.thirdweb.com --history https://bsc.api.pocket.network"      # worked in one of two runs on 2026-12-30: the second is unsteady


class Refuse(Exception):
    pass


sel = lambda s: keccak(s.encode())[:4]  # noqa: E731
word = lambda n: n.to_bytes(32, "big")  # noqa: E731
aw = lambda a: bytes(12) + bytes.fromhex(a[2:])  # noqa: E731


def address(s: str, what: str) -> str:
    """Lower case; a mixed-case address must have the right checksum."""
    s = s.strip()
    h = s[2:] if s[:2] in ("0x", "0X") else ""
    if len(h or s) == 64 and all(c in "0123456789abcdefABCDEF" for c in h or s):
        raise Refuse(f"{what}有 64 位，像是私钥，不是地址。本工具不要私钥，这次也没有发出去。真是私钥的话，它已经留在终端的历史记录里：当它泄露了，尽快换钱包")
    if len(h) != 40 or any(c not in "0123456789abcdefABCDEF" for c in h):
        raise Refuse(f"{what}不是地址：应该是 0x 加 40 位十六进制")
    if int(h, 16) == 0:
        raise Refuse(f"{what}是零地址")
    k = keccak(h.lower().encode()).hex()
    if h not in (h.lower(), h.upper()) and h != "".join(c.upper() if int(k[i], 16) > 7 else c for i, c in enumerate(h.lower())):
        raise Refuse(f"{what}的大小写校验不对，多半抄错了一位")
    return "0x" + h.lower()


def units(n: int, d: int) -> str:
    """Exact, never rounded to zero."""
    a, b = divmod(n, 10 ** d)
    return f"{a:,}" + (("." + str(b).rjust(d, "0").rstrip("0")) if b else "")


def clean(s) -> str:
    """One line of plain text. A server's words must not steer the terminal or pass for a line of ours."""
    return "".join(" " if unicodedata.category(c)[0] in "CZ" else c for c in str(s))


def check_urls(urls: list, few: str) -> None:
    """Two or more different operators, over https (plain http only on this machine)."""
    for u in urls:
        try:
            x = urllib.parse.urlsplit(u)
            good = x.hostname and (x.scheme == "https" or x.scheme == "http" and x.hostname in ("localhost", "127.0.0.1"))
        except ValueError:
            good = False
        if not good:
            raise Refuse("RPC 的网址要以 https:// 开头（http:// 只能用在本机），不然半路上谁都能改它的回答")
    if len(urls) < 2 or len({server(u) for u in urls}) < len(urls):
        raise Refuse(few)


def server(url: str):
    """Which operator, as far as a URL can show: the host. Ports count only on this machine."""
    u = urllib.parse.urlsplit(url)
    h = (u.hostname or "").rstrip(".")
    return ("here", u.port) if h in ("localhost", "127.0.0.1", "::1") else h if h.replace(".", "").isdigit() else ".".join(h.split(".")[-2:])


class Chain:
    """The same question to every RPC at one final block. An answer counts only if all give it."""

    def __init__(self, urls: list, rpc=None, sleep=time.sleep):
        self.urls, self._rpc, self.sleep, self.stop, self.until = urls, rpc or ACC.rpc, sleep, None, time.monotonic() + DEADLINE
        check_urls(urls, f"要两个不同运营方的 RPC：--rpc 写两次，网址不能是同一台服务器。例如 {TWO_RPCS}")
        self.name = {u: f"第 {i + 1} 个 RPC" for i, u in enumerate(urls)}
        self.pool = {u: ThreadPoolExecutor(AT_ONCE) for u in urls}
        for u in urls:
            if self.ask(u, "eth_chainId", []) != "0x38":
                raise Refuse(f"{self.name[u]}不是 BSC 主网")
        self.pin()

    def pin(self):
        """Everything is asked at this block from now on. Ordinary servers forget a block's state after some minutes."""
        urls, heads = self.urls, []
        for u in urls:
            heads.append(int(self.ask(u, "eth_getBlockByNumber", ["finalized", False])["number"], 16))
        self.block, self.tag = min(heads), hex(min(heads))
        blocks = [self.ask(u, "eth_getBlockByNumber", [self.tag, False]) for u in urls]
        if len({b["hash"] for b in blocks}) != 1:
            raise Refuse("两个 RPC 给出的同一个区块不一样，不能用来核对")
        self.hash, self.time = blocks[0]["hash"], int(blocks[0]["timestamp"], 16)
        if abs(time.time() - self.time) > LATE:
            raise Refuse("最终确认的区块和这台电脑的时钟差了十分钟以上：有一个 RPC 落后了，或者电脑时间不对")

    def ask(self, url, method, params, tries=TRIES):
        for i in range(tries):
            if self.stop or time.monotonic() > self.until:
                raise Refuse(self.stop or "用的时间太长")
            try:
                r = self._rpc(url, method, params)
                if r is None:
                    raise RuntimeError(f"{method}: null")
                return r
            except Exception as e:  # noqa: BLE001  rate limit, timeout, pruned state: say which, never guess
                err = e
            if i + 1 < tries:
                self.sleep(min(1.5 * 2 ** i, 4))
        raise Refuse(f"{self.name[url]}没有回答。检查网络，过几分钟重跑，或者换一个 RPC（{method}：{str(err)[:120]}）")

    def same(self, method, *params):
        """One value all RPCs agree on, or None."""
        got = {str(self.ask(u, method, [*params, self.tag])).lower() for u in self.urls}
        return got.pop() if len(got) == 1 else None

    def _batch(self, url, calls):
        """[(ok, bytes)] for one RPC; a batch it will not do is halved, a single call it will not do is None."""
        data = "0x" + (sel("aggregate3((address,bool,bytes)[])") + encode(["(address,bool,bytes)[]"], [[(a, True, d) for a, d in calls]])).hex()
        try:
            r = self.ask(url, "eth_call", [{"to": MULTICALL, "data": data}, self.tag], tries=TRIES)
            out = decode(["(bool,bytes)[]"], bytes.fromhex(r[2:]))[0]
            if len(out) != len(calls):
                raise ValueError("wrong number of answers")
            return list(out)
        except Exception as e:  # noqa: BLE001
            if self.stop:
                raise Refuse(self.stop) from None
            try:                                           # too much at once, or is the server gone?
                self.ask(url, "eth_call", [{"to": FACTORY, "data": "0x" + sel("cpuCount()").hex()}, self.tag], tries=TRIES)
            except Refuse as gone:
                self.stop = self.stop or f"查到一半，{gone}"
                raise Refuse(self.stop) from e
            if len(calls) <= CHUNK // 8:
                return [None] * len(calls)
            m = len(calls) // 2
            return self._batch(url, calls[:m]) + self._batch(url, calls[m:])

    def many(self, calls, words=1, chunk=CHUNK, urls=None):
        """For each (contract, data): `words` 32-byte words as ints, or None when the answer cannot be relied on."""
        out, parts = [], [calls[i:i + chunk] for i in range(0, len(calls), chunk)]
        jobs = [[self.pool[u].submit(self._batch, u, part) for part in parts] for u in urls or self.urls]
        for answers in zip(*([x for j in js for x in j.result()] for js in jobs)):
            a = answers[0]
            good = all(x is not None and x[0] and len(x[1]) == 32 * words and x[1] == a[1] for x in answers)
            out.append([int.from_bytes(a[1][j:j + 32], "big") for j in range(0, 32 * words, 32)] if good else None)
        if len(out) != len(calls):
            raise Refuse("回答的个数和问题的个数对不上")
        return out

    def one(self, contract, data):
        r = self.many([(contract, data)])[0]
        return None if r is None else r[0]


def as_address(v) -> str:
    """None when the word is not an address."""
    return None if v is None or v[0] >> 160 else "0x" + v[0].to_bytes(20, "big").hex()


class Report:
    def __init__(self):
        self.found, self.act, self.unsure = [], [], []


def contracts(ch: Chain, rep: Report) -> list:
    """[(processor, transistors or None)] from the factory. The main pair must be in it: a server that answers with
    nothing is caught here."""
    n = ch.one(FACTORY, sel("cpuCount()"))
    if n is None:
        raise Refuse("工厂合约的处理器数量没查成")
    if not MIN_CPUS <= n < 200_000:
        raise Refuse(f"工厂说有 {n} 台处理器，不对（2026-12-30 就有 {MIN_CPUS} 台）")
    cpus = [as_address(v) for v in ch.many([(FACTORY, sel("cpus(uint256)") + word(i)) for i in range(n)])]
    if None in cpus:
        rep.unsure.append(f"{cpus.count(None)} 台处理器的地址没查到，上面可能有东西")
    known = [c for c in cpus if c]
    if len(set(known)) != len(known) or PROCESSOR not in known:
        raise Refuse("处理器名单不对：有重复，或者里面没有主处理器")
    pairs = list(zip(known, (as_address(v) for v in ch.many([(c, sel("transistors()")) for c in known]))))
    if (PROCESSOR, TRANSISTORS) not in pairs:
        raise Refuse("主处理器配的晶体管合约和已知的不一样")
    bad = sum(t is None for _, t in pairs)
    if bad:
        rep.unsure.append(f"{bad} 台处理器的晶体管合约地址没查到")
    return pairs


def check_code(ch: Chain, rep: Report) -> None:
    """The explanations below hold for the code we read. A changed implementation is reported, not trusted."""
    for name, (a, slot, want) in KNOWN.items():
        v = ch.same("eth_getStorageAt", a, slot)
        got = as_address([int(v, 16)]) if v else None
        if got and slot == BEACON_SLOT:
            got = as_address(ch.many([(got, sel("implementation()"))])[0])
        if got is None:
            rep.unsure.append(f"{name}现在用哪份代码，没查成")
        elif got != want:
            rep.unsure.append(f"{name}换过代码（现在是 {got}）。本工具的解释是照旧代码写的，可能不对")


def circuits_of(ch: Chain, who: str, cpu: str, count: int) -> list:
    """Every circuit of `who` on this processor, or None. There is no list on chain, so ids are asked one by one; it is
    complete only when as many are found as balanceOf says. One RPC searches, all confirm what it found."""
    last = ch.one(cpu, sel("nextId()"))
    if last is None or not count <= last <= MAX_IDS:
        return None
    for u in ch.urls:
        ids, a, me = [], last, int(who, 16)
        while a > 0 and len(ids) < count:                  # newest first
            part = list(range(a, max(a - AT_ONCE * OWNER_CHUNK, 0), -1))
            got = ch.many([(cpu, sel("ownerOf(uint256)") + word(i)) for i in part], chunk=OWNER_CHUNK, urls=[u])
            ids += [i for i, v in zip(part, got) if v and v[0] == me]
            a -= AT_ONCE * OWNER_CHUNK
        own = ch.many([(cpu, sel("ownerOf(uint256)") + word(i)) for i in ids])
        if len(ids) == count and all(v and v[0] == me for v in own):
            return sorted(ids)
    return None


def stock(ch: Chain, who: str, ts: list) -> dict:
    """BEM and transistors of the new address before the move."""
    v = ch.many([(BEM, sel("balanceOf(address)") + aw(who))] + [(t, sel("balanceOf(address,uint256)") + aw(who) + word(i)) for t in ts for i in (0, 1)])
    v = [x and x[0] for x in v]
    return {"address": who, "bem": v[0], "transistors": {t: v[1 + 2 * i:3 + 2 * i] for i, t in enumerate(ts)}}


def unit_of(ch: Chain, t: str):
    """What this transistor contract's owed() counts in. The same code as the main one: BNB. One that names BEM as its coin:
    BEM. Anything else, or no answer: None. (Both kinds read 2026-12-30: 1486 and 22 contracts.)"""
    coin = ch.many([(t, sel("BEM()"))])[0]                 # asked first: equal proxies may have unequal code behind them
    if coin is not None:
        return "BEM" if as_address(coin) == BEM else None
    code, main = ch.same("eth_getCode", t), ch.same("eth_getCode", TRANSISTORS)
    if not (code and code != "0x" and code == main):
        return None
    slot = ch.same("eth_getStorageAt", t, BEACON_SLOT)     # no answer above may also be a failed call: the same beacon as well
    return "BNB" if slot and slot == ch.same("eth_getStorageAt", TRANSISTORS, BEACON_SLOT) else None


def scan(ch: Chain, who: str, rep: Report, probes=(), new=None, history=None) -> dict:
    """Everything this script knows how to read about `who`, as plain data for --save. None = not known."""
    s = {"format": FORMAT, "chainId": 56, "address": who, "block": ch.block, "blockHash": ch.hash, "time": ch.time, "unsure": [], "missing": []}
    pairs = contracts(ch, rep)
    check_code(ch, rep)
    num = lambda x: None if x is None else int(x, 16)  # noqa: E731
    s["bnb"], s["nonce"], s["code"] = num(ch.same("eth_getBalance", who)), num(ch.same("eth_getTransactionCount", who)), ch.same("eth_getCode", who)
    s["bem"] = ch.one(BEM, sel("balanceOf(address)") + aw(who))
    s["factoryOwed"] = ch.one(FACTORY, sel("owed(address)") + aw(who))
    for k, what in (("bnb", "BNB 余额"), ("nonce", "发过几笔交易"), ("code", "地址上有没有代码"), ("bem", "BEM 余额"),
                    ("factoryOwed", "工厂合约里的待提款")):
        if s[k] is None:
            rep.unsure.append(f"{what}没查成")

    ts = [t for _, t in pairs if t]
    q = [sel("balanceOf(address,uint256)") + aw(who) + word(0), sel("balanceOf(address,uint256)") + aw(who) + word(1),
         sel("owed(address)") + aw(who), sel("creator()")]
    r = ch.many([(t, d) for t in ts for d in q])
    s["transistors"], missing = {}, []
    for i, t in enumerate(ts):
        nand, latch, owed, creator = r[4 * i:4 * i + 4]
        made = as_address(creator)
        if nand is None or latch is None or owed is None or made is None:
            missing.append(t)
        row = {"nand": nand and nand[0], "latch": latch and latch[0], "owed": owed and owed[0], "creator": made == who}
        if any(row.values()):
            s["transistors"][t] = row
    s["missing"] = missing + (["晶体管"] if any(t is None for _, t in pairs) else [])
    if missing:
        rep.unsure.append(f"{len(missing)} 份晶体管合约没查全：{'、'.join(missing[:3])}{' 等' if len(missing) > 3 else ''}")
    for t, row in s["transistors"].items():
        if row["owed"]:
            row["unit"] = unit_of(ch, t)

    counts = ch.many([(c, sel("balanceOf(address)") + aw(who)) for c, _ in pairs])
    s["circuits"], none = {}, sum(v is None for v in counts)
    s["circuitsRead"] = not none and not any("台处理器的地址没查到" in x for x in rep.unsure)
    if none:
        rep.unsure.append(f"{none} 台处理器上有没有电路，没查成")
    for (cpu, _), v in zip(pairs, counts):
        if v and v[0]:
            ids = circuits_of(ch, who, cpu, v[0])
            s["circuits"][cpu] = {"count": v[0], "ids": ids}
            if ids is None:
                rep.unsure.append(f"处理器 {cpu} 上有 {v[0]} 个电路，编号没查全")
    flat = [(c, i) for c, x in s["circuits"].items() for i in x["ids"] or []]
    keys = [keccak(bytes.fromhex(c[2:]) + word(i)) for c, i in flat]
    miners = ch.many([(POD, sel("getMiner(bytes32)") + k) for k in keys], words=MINER_WORDS, chunk=100)
    pend = ch.many([(POD, sel("pending(bytes32)") + k) for k in keys])
    appr = ch.many([(c, sel("getApproved(uint256)") + word(i)) for c, i in flat])
    s["mining"], s["getApproved"], lost = {}, {}, 0
    for (c, i), m, p, a in zip(flat, miners, pend, appr):
        a = as_address(a)
        if m is None or p is None or a is None or m[STATUS_WORD] not in STATUS:
            lost += 1
        s["mining"][f"{c}/{i}"] = {"status": m and m[STATUS_WORD], "pending": p and p[0], "stopBlock": m and m[STOP_WORD]}
        if a and int(a, 16):
            s["getApproved"][f"{c}/{i}"] = a
    if lost:
        rep.unsure.append(f"{lost} 个电路的挖矿状态、待领奖励或单独授权没查全")

    s["probes"], s["history"] = {}, None
    ask = [(p, "BEM 额度", BEM, sel("allowance(address,address)") + aw(who) + aw(p)) for p in [*PERMIT2, *probes]]
    owns = list(s["circuits"]) + [t for t, x in s["transistors"].items() if x["nand"] or x["latch"]]
    for p in probes:
        ask += [(p, "全部转走", c, sel("isApprovedForAll(address,address)") + aw(who) + aw(p)) for c in dict.fromkeys([PROCESSOR, TRANSISTORS, *owns])]

    def allowed(ask):
        for (p, kind, c, _), v in zip(ask, ch.many([(c, d) for _, _, c, d in ask])):
            if v is None:
                rep.unsure.append(f"{p} 对 {c} 的授权没查成")
            elif v[0]:
                s["probes"].setdefault(p, []).append([kind, c, v[0]])
    allowed(ask)
    if new:
        s["new"] = stock(ch, new, ts)
        if None in [s["new"]["bem"], *(x for v in s["new"]["transistors"].values() for x in v)]:
            rep.unsure.append("新地址现在有多少 BEM 和晶体管，没查全")
    if ch.one(FACTORY, sel("cpuCount()")) is None:         # the block was still being served at the end
        rep.unsure.append("查到最后，RPC 已经不提供这个区块了")
    if history:                                            # last: it takes long, and then needs a fresh block
        seen = [x for x in past(ch, who, s, rep, history) if x not in ask]
        try:
            ch.pin()
            if num(ch.same("eth_getTransactionCount", who)) != s["nonce"]:
                rep.unsure.append("翻历史的时候这个地址又发了交易，或者交易个数没查成：重跑一次")
            if seen:
                allowed(seen)
        except Refuse as e:
            rep.unsure.append(f"以前给过的 {len(seen)} 个授权，现在还有没有效，没查成：{e}")
    s["unsure"] = list(rep.unsure)
    return s


def past(ch: Chain, who: str, s: dict, rep: Report, urls: list) -> list:
    """The questions to ask about everyone the address ever approved. What the history servers say is only a lead."""
    if s["nonce"] is None or s["code"] is None:
        rep.unsure.append("以前给过谁授权，没查成")
        return []
    if s["code"] != "0x":
        rep.unsure.append("以前给过谁授权，没查成：这个地址有代码，别人也能替它发起操作，本工具的办法不适用")
        return []
    try:
        ch.until = time.monotonic() + 3600
        for i, u in enumerate(urls):
            ch.name.setdefault(u, f"第 {i + 1} 个历史 RPC")
            if ch.ask(u, "eth_getBlockByNumber", [ch.tag, False])["hash"] != ch.hash:
                raise H.Unknown(f"{ch.name[u]}不在同一条链上")
        h = H.approvals(*(lambda m, p, u=u: ch.ask(u, m, p, tries=25) for u in urls), who, ch.block)
        if h["firstNonce"] + h["txs"] != s["nonce"]:
            raise H.Unknown("交易个数和另外两个 RPC 对不上")
        if h["acted"]:
            raise H.Unknown("这个地址以前做过委托，别人也能替它发起操作")
    except (H.Unknown, Refuse, KeyError, TypeError, ValueError, IndexError) as e:
        if ch.stop:
            raise Refuse(ch.stop) from None
        ch.until = time.monotonic() + DEADLINE
        rep.unsure.append(f"以前给过谁授权，没查成：{str(e)[:160]}")
        return []
    if h["differ"]:
        rep.unsure.append(f"以前给过谁授权，没查全：两个历史 RPC 有 {h['differ']} 段记录不一样，至少有一个漏报或者多报。两边说的都查了；过一会儿重跑，或者换一个历史 RPC")
    if h["odd"]:
        rep.unsure.append(f"{len(h['odd'])} 份代币合约记授权的方式不标准，给了谁没读出来：{'、'.join(h['odd'][:3])}")
    ch.until = time.monotonic() + DEADLINE
    s["history"] = {"from": H.START, "txs": h["txs"], "pairs": len(h["allowance"]) + len(h["all"]), "single": h["single"], "differ": h["differ"]}
    return [(p, "BEM 额度" if c == BEM else "代币额度", c, sel("allowance(address,address)") + aw(who) + aw(p)) for c, p in h["allowance"]] \
        + [(p, "全部转走", c, sel("isApprovedForAll(address,address)") + aw(who) + aw(p)) for c, p in h["all"]]


short = lambda a: {PROCESSOR: "主处理器", TRANSISTORS: "主晶体管合约"}.get(a, a)  # noqa: E731
ids_text = lambda ids: "、".join(f"#{i}" for i in ids[:12]) + (f" 等 {len(ids)} 个（全部编号在 --save 的文件里）" if len(ids) > 12 else "")  # noqa: E731


def describe(s: dict, rep: Report) -> None:
    add, act = rep.found.append, rep.act.append
    if s["bnb"] is not None:
        add(f"BNB：{units(s['bnb'], 18)}")
    if s["bem"] is not None:
        add(f"BEM：{units(s['bem'], 8)}")
    held = 0
    for t, x in s["transistors"].items():
        if x["nand"] or x["latch"]:
            held += 1
            add(f"晶体管（{short(t)}）：NAND {x['nand'] if x['nand'] is not None else '没查成'}，LATCH {x['latch'] if x['latch'] is not None else '没查成'}")
    if not held:
        add("晶体管：没查全，见“没查成”" if s["missing"] else "晶体管：查到 0 个")
    for c, x in s["circuits"].items():
        add(f"电路（{short(c)}）：{x['count']} 个" + (f"，{ids_text(x['ids'])}" if x["ids"] else ""))
    if not s["circuits"]:
        add("电路：查到 0 个" if s["circuitsRead"] else "电路：没查全，见“没查成”")
    by = {}
    for k, m in s["mining"].items():
        by.setdefault(m["status"], []).append(k)
    for st, ks in sorted(by.items(), key=lambda kv: str(kv[0])):
        if st in STATUS:
            add(f"挖矿：{STATUS[st]} {len(ks)} 个")
    p = sum(m["pending"] or 0 for m in s["mining"].values())
    if p:
        add(f"待领的挖矿奖励：约 {units(p, 8)} BEM（跟着电路走，搬完由新地址领，不用先停挖）")
    code = s["code"]
    wallet = code is not None and (code == "0x" or code.startswith("0xef0100"))
    h = s["history"]
    if h:
        add(f"授权：翻了 TapeOut 上线以来这个地址自己发的 {h['txs']} 笔交易，给过 {h['pairs']} 个授权，现在还有效的都列在“要先处理”里（" + ("两个历史 RPC 说的不一样，见“没查成”" if h["differ"] else "两个历史 RPC 说的一样") + "）"
            + (f"；另有 {h['single']} 条单个 NFT 的授权，TapeOut 电路的已经查过，其他 NFT 的没查" if h["single"] else ""))
    if not wallet:
        pass
    elif s["nonce"]:
        add(f"这个地址发过 {s['nonce']} 笔交易，公钥早已公开")
    elif s["nonce"] == 0:
        add("这个地址在 BSC 上没发过交易。这不等于公钥没公开：在别的链上发过、签过登录消息都会公开")

    # ---- what a transfer does not move
    for t, x in s["transistors"].items():
        if x["owed"]:
            much = f"{units(x['owed'], 18)} BNB" if x["unit"] == "BNB" else f"{units(x['owed'], 8)} BEM" if x["unit"] == "BEM" else f"数值 {x['owed']}（这份合约的代码没见过，不知道按什么币算）"
            act(f"有钱没提：{short(t)} 记着欠这个地址 {much}。只有这个地址自己能提，搬之前调用它的 withdraw()")
        if x["creator"]:
            act(f"创建者收入：{short(t)} 的创建者是这个地址，而且改不了。以后的收入还会记在这里，这把钥匙要留着，定期提走")
    if s["factoryOwed"]:
        act(f"有钱没提：工厂合约（{FACTORY}）记着欠这个地址 {units(s['factoryOwed'], 18)} BNB。只有这个地址自己能提，搬之前调用它的 withdraw()")
    one = {}
    for k, a in s["getApproved"].items():
        c, i = k.split("/")
        one.setdefault((a, c), []).append(int(i))
    for (a, c), ids in one.items():
        act(f"单独授权：{a} 可以转走电路（{short(c)}）{ids_text(ids)}。不认识就撤掉（电路转走时会自动失效）")
    for a, xs in s["probes"].items():
        for kind, c, n in xs:
            what = "BEM 额度 " + ("不限量" if n >= 2 ** 255 else units(n, 8)) if kind == "BEM 额度" else \
                f"代币 {c} 的额度 " + ("不限量" if n >= 2 ** 255 else f"{n}（最小单位）") if kind == "代币额度" else f"转走 {short(c)} 里的全部东西"
            act(f"授权：{PERMIT2.get(a, short(a))} 有权动这个地址的资产：{what}。东西搬空后暂时没用，以后再收到就又能被转走")
    if code and code.startswith("0xef0100") and len(code) == 48:
        act(f"这个地址做过 7702 委托（给 0x{code[8:]}）。委托不会让旧钥匙失效，资产照样要搬走")
    elif code and code != "0x":
        act("这个地址是合约，不是普通钱包：里面的钥匙和权限，本工具不懂")


def load_before(path: str, who: str) -> dict:
    is_n = lambda x: type(x) is int and x >= 0  # noqa: E731
    is_a = lambda x: isinstance(x, str) and address(x, "") == x  # noqa: E731
    maybe = lambda x: x is None or is_n(x)  # noqa: E731
    try:
        with open(path, encoding="utf-8") as f:
            b = json.load(f)
        c, t, new = b["circuits"], b["transistors"], b.get("new")
        good = b["format"] == FORMAT and b["chainId"] == 56 and is_a(b["address"]) and is_n(b["block"]) and maybe(b["bem"]) \
            and all(isinstance(x, str) for x in b["unsure"]) and type(b["circuitsRead"]) is bool \
            and all(is_a(k) and is_n(x["count"]) and (x["ids"] is None and b["unsure"] or len(set(x["ids"])) == x["count"] and all(map(is_n, x["ids"]))) for k, x in c.items()) \
            and all(is_a(k) and maybe(x["nand"]) and maybe(x["latch"]) for k, x in t.items()) \
            and (new is None or is_a(new["address"]) and maybe(new["bem"]) and all(is_a(k) and len(x) == 2 and all(map(maybe, x)) for k, x in new["transistors"].items()))
        if not good or b["check"] != seal(b):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError, AttributeError, Refuse) as e:
        raise Refuse(f"{path} 不是本工具用 --save 存的清单，被改过，或者读不了") from e
    if b["address"] != who:
        raise Refuse("这份清单是另一个地址的，不能拿来比")
    return b


def seal(s: dict) -> str:
    """Notices a damaged or hand-edited list. It proves nothing against somebody who wants to cheat."""
    return keccak(json.dumps({k: v for k, v in s.items() if k != "check"}, sort_keys=True, ensure_ascii=False).encode()).hex()


def sent(ch: Chain, before: dict, new: str, hashes: list) -> int:
    """BEM that went OLD -> NEW in these transactions, all of them after the list. All RPCs must give the same receipts. A
    transaction left out makes it smaller; coins that went back to OLD in one that is not listed would count twice."""
    pad = lambda a: "0x" + a[2:].rjust(64, "0")  # noqa: E731
    there, total = [TRANSFER, pad(before["address"]), pad(new)], 0
    for h in dict.fromkeys(hashes):
        got = set()
        for u in ch.urls:
            r = ch.ask(u, "eth_getTransactionReceipt", [h])
            moves = [([t.lower() for t in g["topics"]], int(g["data"], 16)) for g in r["logs"] if g["address"].lower() == BEM]
            got.add((r["transactionHash"].lower(), int(r["status"], 16), int(r["blockNumber"], 16), r["blockHash"].lower(),
                     sum(n for t, n in moves if t == there), any(t[:2] == [TRANSFER, there[2]] for t, _ in moves)))
        if len(got) != 1:
            raise Refuse(f"{h[:12]}… 的收据，两个 RPC 给的不一样")
        name, status, block, _, n, back = got.pop()
        if name != h or status != 1:
            raise Refuse(f"{h[:12]}… 这笔交易失败了，或者收据对不上")
        if not before["block"] < block <= ch.block:
            raise Refuse(f"{h[:12]}… 不是存清单以后的交易，或者还没最终确认（等几分钟再试）")
        if back:                                           # the same coins could be counted twice
            raise Refuse(f"{h[:12]}… 里又有 BEM 从新地址转出去，转来转去的数本工具算不清，到区块浏览器里逐笔核对")
        total += n
    return total


def compare(ch: Chain, before: dict, s: dict, new: str, rep: Report, hashes=()) -> list:
    """Lines to print; problems go to rep.left and rep.unsure. Circuits are followed one by one; amounts are what NEW has
    more than it had at the time of the list."""
    lines, left = [], []
    code = ch.same("eth_getCode", new)
    if code is None:
        rep.unsure.append("新地址有没有代码，没查成")
    elif code == "0x":
        left.append("新地址上没有合约代码：它不是部署好的抗量子账户。先别再转，核对地址")
    elif code.startswith("0xef0100"):
        left.append("新地址是一个做了 7702 委托的普通钱包，旧式钥匙仍然管得到它，不是抗量子账户")
    else:
        v = ch.many([(new, sel(f)) for f in ("LEN()", "MAX_VETOES()", "entryPoint()", "recoveryDelay()", "root()")])
        if None in v or v[0][0] != 64 or v[1][0] != 2 or v[2][0] != ENTRYPOINT or not 3 <= v[3][0] / 86400 <= 90 or not v[4][0]:
            left.append("新地址的合约不像抗量子账户（v6）。先别再转，核对地址")
        else:
            lines.append("新地址的合约像抗量子账户。是不是您自己的，要用 scripts/accept_account.py 验收，本工具不管")
    if before["unsure"]:
        rep.unsure.append(f"搬之前那份清单本来就有 {len(before['unsure'])} 项没查成，那些东西搬没搬走，比不出来")
    had = before["new"] if (before.get("new") or {}).get("address") == new else None
    rows = [("BEM", BEM, sel("balanceOf(address)") + aw(new), before["bem"], s["bem"], had and had["bem"], 8)]
    for t, x in before["transistors"].items():
        now = s["transistors"].get(t) or ({"nand": None, "latch": None} if t in s["missing"] else {"nand": 0, "latch": 0})
        for i, k in enumerate(("nand", "latch")):
            rows.append((f"{k.upper()}（{short(t)}）", t, sel("balanceOf(address,uint256)") + aw(new) + word(i), x[k], now[k],
                         had and had["transistors"].get(t, [None, None])[i], 0))
    rows = [r for r in rows if r[3] != 0]
    if rows and not had:
        rep.unsure.append("BEM 和晶体管到没到新地址，分不清：存清单时没有加 --new，不知道新地址原来有多少。到区块浏览器里核对每笔转账的收款人")
    for (name, _, _, was, old, base, d), v in zip(rows, ch.many([(c, q) for _, c, q, *_ in rows])):
        at_new = v and v[0]
        if was is None or old is None or at_new is None or had and base is None:
            rep.unsure.append(f"{name} 搬没搬到，没查成")
            continue
        lines.append(f"{name}：搬之前旧地址有 {units(was, d)}；现在旧地址 {units(old, d)}，新地址 {units(at_new, d)}" + (f"（原来就有 {units(base, d)}）" if base else ""))
        if had and at_new - base + old < was:              # what is still at the old address is listed below
            left.append(f"{name} 有 {units(was - old - max(at_new - base, 0), d)} 既不在旧地址，也没到新地址。如果不是自己花掉的，查一下转去了哪里")
    if before["bem"] and s["bem"] is not None and s["bem"] < before["bem"]:
        gone = before["bem"] - s["bem"]
        try:
            n = sent(ch, before, new, hashes) if hashes else 0
            if not hashes:
                rep.unsure.append("BEM 有没有全部到新地址，没查成：新地址挖到的奖励混在余额里，光看余额会漏。请加上 --tx 和转 BEM 那笔交易的哈希"
                                  "（0x 开头，钱包的转账记录里有）；转了几笔就写几个 --tx")
            elif n < gone:
                rep.unsure.append(f"BEM 有没有全部到新地址，没查成：旧地址少了 {units(gone, 8)}，--tx 给的交易只转了 {units(n, 8)} 到新地址，还差 {units(gone - n, 8)}。"
                                  "还有别的转账就都用 --tx 加上；没有的话，这些 BEM 去了别处")
            else:
                lines.append(f"BEM：按 --tx 给的交易收据，{units(n, 8)} 从旧地址到了新地址，不少于旧地址减少的数。存清单以后旧地址自己又领过奖励的，那部分去了哪里这里看不出")
        except (Refuse, KeyError, TypeError, ValueError, AttributeError) as e:
            rep.unsure.append(f"BEM 有没有全部到新地址，没查成：{str(e)[:200] if isinstance(e, Refuse) else '收据不像样'}")
    ids = [(c, i) for c, x in before["circuits"].items() for i in x["ids"] or []]
    here, at = 0, {}
    for (c, i), v in zip(ids, ch.many([(c, sel("ownerOf(uint256)") + word(i)) for c, i in ids])):
        o = as_address(v)
        if o is None:
            rep.unsure.append(f"电路（{short(c)}）#{i} 现在是谁的，没查成")
        elif o == new:
            here += 1
        else:
            at.setdefault((c, o), []).append(i)
    for (c, o), xs in at.items():
        left.append(f"电路（{short(c)}）{ids_text(xs)} " + ("还在旧地址" if o == s["address"] else f"既不在旧地址也不在新地址，现在的主人是 {o}"))
    if ids:
        lines.append(f"电路：搬之前 {len(ids)} 个，已经在新地址的 {here} 个")
    # everything still at the old address, whether or not it was in the list
    if s["bem"]:
        left.append(f"旧地址还有 BEM {units(s['bem'], 8)}")
    for t, x in s["transistors"].items():
        if x["nand"] or x["latch"]:
            left.append(f"旧地址还有晶体管（{short(t)}）：NAND {x['nand']}，LATCH {x['latch']}")
        if x["owed"]:
            left.append(f"旧地址还有没提的钱，在 {short(t)}")
    was_ids = {(c, i) for c, i in ids}
    for c, x in s["circuits"].items():
        more = [i for i in x["ids"] or [] if (c, i) not in was_ids]
        if x["ids"] is None or more:
            left.append(f"旧地址在 {short(c)} 还有清单以外的电路" + (f"：{ids_text(more)}" if more else ""))
    if s["factoryOwed"]:
        left.append("工厂合约还记着欠旧地址的款")
    if s["bnb"] and s["bnb"] > DUST:
        left.append(f"旧地址还有 {units(s['bnb'], 18)} BNB")
    rep.left = left
    return lines


SEEN_ALL = "  1. 别人代交的授权签名（permit）给出的额度，以及 TapeOut 上线之前给出的授权。历史由两个 RPC 各查一遍，两个都漏掉的，本工具发现不了。"
BLIND = """本工具看不到的（每次都一样，要自己想一遍）：
  1. 全部授权名单。链上没有“谁有权动我的东西”这张表，本工具只问了 Permit2 和 --probe 给的地址，其余不知道有没有。加 --history（写两次）可以翻出这个地址自己给过的。
  2. 签过名、还没人用的东西：挂单、授权签名、预先签好的交易。
  3. 其他代币和 NFT；质押、锁定、借出、跨链途中的资产；市场上还没成交的挂单（挂出去的东西押在市场合约里，不在余额里，搬之前先撤单）。
  4. 登记过、还没兑现的设计承诺（commitDesign）。它认的是旧地址，新地址兑现不了。搬之前怎么处理，分三种情况，见 docs/MIGRATION-zh.md 第 2a 节。
  5. 把这个地址当主人、签名人、白名单或收款地址的地方。
  6. 其他链上的同一个地址。
  7. 旧钥匙有没有已经落到别人手里。"""


LAST = "这只是清单，不是叫您现在搬。本仓库的账户未经第三方审计，不要放真实资产。"


def show(s: dict, rep: Report, before=None, lines=(), out=print, asked=False) -> int:
    out(f"地址 {s['address']}\nBSC 主网，区块 {s['block']:,}，{time.strftime('%Y-%m-%d %H:%M', time.localtime(s['time']))}（已最终确认，两个 RPC 核对过）。只读，没有签名，没有发交易。")
    left = getattr(rep, "left", [])
    if before is None:
        out(f"\n结论：在本工具能查的范围内，查到 {len(rep.act)} 件不会自动跟着走、或者要先处理的事；{len(rep.unsure)} 项没查成。这不等于安全：另有 7 类东西看不到（见下）。")
        if not s["history"]:
            out("授权没有全部查过：" + ("历史没查成，见下。" if asked else "这次没有用 --history，只问了几个已知的合约。"))
    else:
        out(f"\n结论：和区块 {before['block']:,} 的清单比，{len(left)} 处没搬完或对不上；{len(rep.unsure)} 项没查成；旧地址还有 {len(rep.act)} 件要处理的事；另有 7 类东西本工具看不到。")
    for title, xs in ((None if before is None else "没搬完或对不上：", left), ("没查成（不等于没有）。过几分钟重跑，或者换一个 RPC：", rep.unsure),
                      ("不会自动跟着走、或者要先处理：", rep.act), ("搬家对照：", lines), ("旧地址现在有：" if before else "查到了：", rep.found)):
        if title and xs:
            out("\n" + title)
            for x in xs:
                out("  - " + clean(x))
    blind = BLIND.split("\n")
    if s["history"]:
        blind[1] = SEEN_ALL
    out("\n" + "\n".join(blind))
    if before is not None:
        out("\n旧地址不要再收任何资产。")
    return 2 if rep.unsure else 1 if left else 0


EXAMPLES = f"""三种用法（把“0x旧地址”“0x新账户”“0x交易哈希”换成自己的）：

  只看看，不搬：
    python3 scripts/wallet_checkup.py 0x旧地址 {TWO_RPCS}

  搬之前，存一份清单（顺便翻出给过谁授权，比较慢）：
    python3 scripts/wallet_checkup.py 0x旧地址 {TWO_RPCS} {TWO_OLD} --new 0x新账户 --save before.json

  搬完以后，拿清单对照：
    python3 scripts/wallet_checkup.py 0x旧地址 {TWO_RPCS} --new 0x新账户 --before before.json --tx 0x交易哈希

退出码：0 查完了；1（只在对照时）有东西没搬完或对不上；2 有东西没查成。0 也不等于安全。
{LAST}"""


def main(argv=None, rpc=None, out=print, sleep=time.sleep) -> int:
    p = argparse.ArgumentParser(description="只读检查：一个地址在 TapeOut 上有什么，搬家时什么会留下。不要钥匙，不签名，不发交易。", epilog=EXAMPLES,
                                formatter_class=argparse.RawDescriptionHelpFormatter, add_help=False)
    p.add_argument("address", metavar="旧地址", help="要查的地址，0x 开头")
    p.add_argument("-h", "--help", action="help", help="显示这份说明")
    p.add_argument("--rpc", action="append", default=[], metavar="网址", help="查询用的节点。要写两次，用两家不同的，互相核对。节点的运营方会看到您的 IP 和查的地址")
    p.add_argument("--history", action="append", default=[], metavar="网址", help="翻出这个地址以前给过谁授权。也要写两次、用两家不同的，而且要能查很早的记录；交易多的地址要等很久")
    p.add_argument("--probe", action="append", default=[], metavar="地址", help="多问一句：这个合约或人，现在能不能动旧地址的东西。可以写多次")
    p.add_argument("--new", metavar="新账户", help="要搬去的地址。和 --save 或 --before 一起用")
    p.add_argument("--save", metavar="文件", help="搬之前用：把查到的存成清单。要在旧地址领的挖矿奖励，先领完再存")
    p.add_argument("--before", metavar="文件", help="搬完以后用：和 --save 存的清单对照，看有没有落下的")
    p.add_argument("--tx", action="append", default=[], metavar="交易哈希", help="和 --before 一起用：把 BEM 从旧地址转到新账户的那笔交易。转了几笔就写几次")
    def wrong(_):                                          # argparse would repeat what was typed: it may be a seed phrase
        out("没查成：命令写得不对。旧地址只写一个，0x 开头；别的都要跟在 --rpc 这样的选项后面。不要输入私钥或助记词。用法见 --help")
        sys.exit(2)
    p.error = wrong
    rc = run(p.parse_args(argv), rpc, out, sleep)
    out("\n" + LAST)
    return rc


def run(a, rpc, out, sleep) -> int:
    ch = None
    try:
        who, probes = address(a.address, "要查的地址"), [address(x, "--probe ") for x in a.probe]
        if a.before and not a.new:
            raise Refuse("搬完以后对照，--before 和 --new 要一起给")
        if a.new and not (a.before or a.save):
            raise Refuse("--new 要和 --save（搬之前）或者 --before（搬之后）一起用")
        new = address(a.new, "新地址") if a.new else None
        if new == who:
            raise Refuse("新地址和旧地址是同一个")
        if a.tx and not a.before:
            raise Refuse("--tx 要和 --before（搬完以后对照）一起用")
        hashes = [x.lower() for x in a.tx]
        if not all(H.WORD.fullmatch(x) for x in hashes):
            raise Refuse("--tx 后面要写交易哈希：0x 加 64 位十六进制")
        for x in hashes:                                   # a private key looks just like a transaction hash
            try:
                mine = keys.PrivateKey(bytes.fromhex(x[2:])).public_key.to_address()
            except Exception:  # noqa: BLE001  not a possible key
                continue
            if mine in (who, new):
                raise Refuse("--tx 后面写的是这个地址的私钥，不是交易哈希。没有发出去，但它已经留在终端的历史记录里：当它泄露了，尽快换钱包")
        if a.history:
            check_urls(a.history if len(a.history) == 2 else [], f"--history 要写两次，用两个不同运营方、能查很早记录的 RPC，互相核对。2026-12-30 试过这两个（第二个时好时坏，没查成就重跑）：{TWO_OLD}")
        before = load_before(a.before, who) if a.before else None
        if a.save and os.path.exists(a.save):
            raise Refuse(f"{a.save} 已经存在，不覆盖：换一个文件名")
        if a.save and not os.access(os.path.dirname(os.path.abspath(a.save)), os.W_OK):
            raise Refuse(f"写不进 {os.path.dirname(os.path.abspath(a.save))} 这个文件夹，或者没有它")
        print("正在查，大约一两分钟，节点慢的时候要几分钟，中间不会有提示" + ("；翻历史要再等几分钟到半小时" if a.history else "") + "……", file=sys.stderr)
        ch, rep = Chain(a.rpc, rpc, sleep), Report()
        if before and before["block"] > ch.block:
            raise Refuse("清单比现在的区块还新：RPC 落后了，换一个")
        s = scan(ch, who, rep, probes, new if a.save else None, a.history)
        describe(s, rep)
        lines = compare(ch, before, s, new, rep, hashes) if before else ()
    except (Exception, KeyboardInterrupt) as e:  # noqa: BLE001  an answer of a shape nobody expected is no answer
        if ch:
            ch.stop = ch.stop or "停下来了"
        out(f"没查成：{clean(e) if isinstance(e, Refuse) else '自己停下来的' if isinstance(e, KeyboardInterrupt) else '回答不像样（' + type(e).__name__ + '），换一个 RPC 再试'}。什么结论都没有，不等于没有东西。")
        return 2
    rc = show(s, rep, before, lines, out, bool(a.history))
    if a.save:
        s["check"] = seal(s)
        with open(os.open(a.save, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w", encoding="utf-8") as f:
            json.dump(s, f, indent=1, ensure_ascii=False)
        out(f"\n清单存在 {a.save}。里面没有钥匙，但有您的地址和资产，别公开。搬完后用 --before 和 --new 对照。")
        out("要领挖矿奖励的，先领完，再重新存一份（换个文件名）：存清单以后旧地址再领的 BEM，搬完对照时看不出去了哪里。转 BEM 的每笔交易哈希都记下来，对照时用 --tx 给出。")
        if not new:
            out("没有加 --new：搬完以后，BEM 和晶体管到没到新地址会分不清。已经有新账户的，加上它重存一份。")
    return rc


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="backslashreplace")       # a terminal that has no Chinese: ugly, but no crash
    sys.exit(main())
