"""Which approvals has an ordinary wallet ever given on BSC since TapeOut exists? For wallet_checkup.py --history. 2026-12-30.

An approval of the TapeOut contracts needs a transaction or call BY the owner (none of them has a permit). An ordinary wallet
acts only by its own transactions, and each raises its nonce. So: bisect the nonce over the blocks, and read the approval
logs only where it rose, a few hundred calls instead of 26,000. This does not hold for a contract or while an EIP-7702
delegation is in force (others can then make it act), nor for other tokens whose permit somebody else submits.
A delegation made and undone
within the same 500 blocks (4 minutes) is not noticed. The logs find WHO; how much is still allowed is read again from the state, by all RPCs.
Two servers: the first finds the blocks, the second confirms the nonce at both ends of each and reads the logs too. What
either gives is used, and a difference is counted. A log both leave out is not noticed.
"""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor

from eth_hash.auto import keccak

FACTORY = "0x68224f668083c29e9800be2a646d42d18cedf7e2"
START = 116_042_002                                      # the factory's first block; nothing of TapeOut is older
KNOWN_LOGS = 33                                          # approvals in that block (two servers agree, 2026-12-30)
WINDOW, AT_ONCE, BUDGET = 500, 2, 6000                    # blocks per question (one server's limit), questions at once per server
APPROVAL = "0x" + keccak(b"Approval(address,address,uint256)").hex()
FOR_ALL = "0x" + keccak(b"ApprovalForAll(address,address,bool)").hex()


ADDRESS, WORD = re.compile("0x[0-9a-fA-F]{40}"), re.compile("0x[0-9a-fA-F]{64}")


class Unknown(Exception):
    """The history could not be read to the end."""


def approvals(ask, ask2, who: str, end: int, budget: int = BUDGET) -> dict:
    """ask, ask2 (method, params) -> result, or it raises. {"allowance"/"all": sorted [(contract, spender)], "single": count of
    approvals for one NFT, "differ": stretches where the two servers gave different logs, "txs": transactions seen, "acted": True if the address had code at any point looked at}"""
    used, start = [0], START
    if end < start:
        raise Unknown("区块比 TapeOut 还早")

    def do(method, *params, ask=ask):
        used[0] += 1
        if used[0] > budget:
            raise Unknown(f"交易太多，问了 {budget} 次还没查完")
        return ask(method, list(params))

    nonce = lambda b, ask=ask: int(do("eth_getTransactionCount", who, hex(b), ask=ask), 16)  # noqa: E731
    code = lambda b, ask=ask: do("eth_getCode", who, hex(b), ask=ask) != "0x"  # noqa: E731
    topic = "0x" + who[2:].lower().rjust(64, "0")

    def look(w, ask=ask):
        a, x, b, y = w
        if ask is ask2 and (nonce(a, ask2), nonce(b, ask2)) != (x, y):
            raise Unknown("两个历史 RPC 的交易计数不一样")
        logs = do("eth_getLogs", {"fromBlock": hex(a + 1), "toBlock": hex(b), "topics": [[APPROVAL, FOR_ALL], topic]}, ask=ask)
        if not isinstance(logs, list):
            raise Unknown("历史记录的回答不像样")
        for g in logs:                                   # a server that ignores the question is caught here
            if not (type(g["address"]) is str and ADDRESS.fullmatch(g["address"]) and type(g["topics"]) is list and 2 <= len(g["topics"]) <= 4
                    and all(type(t) is str and WORD.fullmatch(t) for t in g["topics"]) and type(g["data"]) is str and re.fullmatch("0x[0-9a-fA-F]*", g["data"])):
                raise Unknown("历史记录的回答不像样")
            if g["topics"][1].lower() != topic or g["topics"][0] not in (APPROVAL, FOR_ALL) or not a < int(g["blockNumber"], 16) <= b:
                raise Unknown("历史记录里有没问过的东西")
        return {(int(g["blockNumber"], 16), g["address"].lower(), *(t.lower() for t in g["topics"])) for g in logs}, code(b, ask)

    # Do both really answer for old blocks, and with all the logs? The factory is not there before START and is there at START.
    for i, q in enumerate((ask, ask2)):
        gone, there = (do("eth_getCode", FACTORY, hex(b), ask=q) for b in (start - 1, start))
        logs = do("eth_getLogs", {"fromBlock": hex(start), "toBlock": hex(start), "topics": [[APPROVAL, FOR_ALL]]}, ask=q)
        if gone != "0x" or len(there) < 100 or len(logs) != KNOWN_LOGS:
            raise Unknown(f"第 {i + 1} 个历史 RPC 给不出完整的历史：已知的旧记录对不上")

    with ThreadPoolExecutor(AT_ONCE) as pool, ThreadPoolExecutor(AT_ONCE) as pool2:
        lo, hi = pool.map(nonce, (start - 1, end))
        if (nonce(start - 1, ask2), nonce(end, ask2)) != (lo, hi):
            raise Unknown("两个历史 RPC 的交易计数不一样")
        todo, windows, acted = [(start - 1, lo, end, hi)], [], False
        while todo:
            split = []
            for a, x, b, y in todo:
                if y < x:
                    raise Unknown("交易计数倒退了，这个节点的历史不可信")
                if x != y:
                    (windows if b - a <= WINDOW else split).append((a, x, b, y))
            mid = [(a + b) // 2 for a, _, b, _ in split]
            todo = [t for (a, x, b, y), m, z in zip(split, mid, pool.map(nonce, mid)) for t in ((a, x, m, z), (m, z, b, y))]
        out = {"allowance": set(), "all": set(), "single": 0, "odd": set(), "txs": hi - lo, "firstNonce": lo, "differ": 0}
        jobs = [(pool.submit(look, w), pool2.submit(look, w, ask2)) for w in windows]
        try:
            answers = [(one.result(), two.result()) for one, two in jobs]
        except BaseException:                            # over: the questions still waiting are not asked
            used[0] = budget
            for j in jobs:
                for f in j:
                    f.cancel()
            raise
        for (logs, c), (logs2, c2) in answers:
            acted |= c | c2
            out["differ"] += logs != logs2
            for _, contract, *t in logs | logs2:
                if len(t) == 3:
                    out["all" if t[0] == FOR_ALL else "allowance"].add((contract, "0x" + t[2][-40:]))
                elif len(t) == 4 and t[0] == APPROVAL:
                    out["single"] += 1
                else:
                    out["odd"].add(contract)
        acted |= any(code(b, q) for b in (start - 1, end) for q in (ask, ask2))
    return {**out, "allowance": sorted(out["allowance"]), "all": sorted(out["all"]), "odd": sorted(out["odd"]), "acted": acted, "calls": used[0]}
