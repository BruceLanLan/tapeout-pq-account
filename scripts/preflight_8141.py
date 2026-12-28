#!/usr/bin/env python3
"""A wallet's two chain checks for PqAccount8141, both read-only, both asked of at least two RPCs that must agree:
  accepted(...)   once, before any asset moves in: all of accept_account.py, backup key and rehearsal included;
  sign(...)       before every signature: the live state fits the key, then pq.account_8141.sign_frame_tx. A refusal
                  raises Refuse (or PoolWouldRefuse) and takes no leaf.
NOT covered: whether the user's calls succeed or can be paid from the balance (simulate them), rotation from a reserved leaf, keys other than inline
WOTS+C, deployments through a factory. Whether two RPCs have different operators is for the owner to know. An RPC pair
that lies in the same way can make a leaf be wasted, never used twice: the leaf comes from the signer's own state.
While a recovery is pending sign() refuses, unless `pending` names that recovery's new root: for the owner who has looked
at it and wants to veto it or to move the assets out. Never do that when the recovery is the owner's own because the
signer's state was lost: that signer must not sign again.
Self-tests: scripts/preflight_8141_selftest.py (signing), scripts/owner_checks_selftest.py (acceptance).
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import accept_account as ACC  # noqa: E402
from pq import account_8141 as E, keyfile as KF  # noqa: E402

EXPIRY_CODE = "60083614600a575f5ffd5b5f3560c01c4211601657005b5f5ffd"       # EIP-8141's expiry verifier, all of it
MIN_TTL = 60                                                               # seconds left to get into a block
MAX_CLOCK_SKEW = 120                                                       # seconds between this machine and the chain


class Refuse(ValueError):
    """The chain does not fit the key or the transaction. Nothing was signed, no leaf was taken."""


@dataclass(frozen=True)
class State:
    """What the RPCs must agree on."""
    chain_id: int
    code_hash: str
    expiry_code: str
    verifier: int
    root: int
    pub_seed: int
    epoch: int
    counter: int
    nonce: int
    pending_root: int
    pending_backup: int
    escalated: int
    h: int


@dataclass(frozen=True)
class Live:
    """What may differ between two honest RPCs a block apart."""
    time: int
    balance: int
    base_fee: int


def read(url: str, account: str, rpc=ACC.rpc):
    """(State, Live) at one block of one RPC; the protocol nonce also counts what is waiting in the pool."""
    b = rpc(url, "eth_getBlockByNumber", ["latest", False])
    at, w = b["number"], ACC.word
    get = lambda sig: w(rpc(url, "eth_call", [{"to": account, "data": "0x" + E.F.sel(sig + "()").hex()}, at]))  # noqa: E731
    code = ACC.hx(rpc(url, "eth_getCode", [account, at]))
    if not code:
        raise Refuse(f"{url}: no contract at {account}")
    mined, queued = (w(rpc(url, "eth_getTransactionCount", [account, t])) for t in (at, "pending"))
    if queued > mined:
        raise Refuse(f"{url}: a transaction of this account is still waiting: replace it with bump_fees, or let it land")
    return State(w(rpc(url, "eth_chainId", [])), ACC.keccak(code).hex(), ACC.hx(rpc(url, "eth_getCode", [E.EXPIRY_VERIFIER, at])).hex(),
                 get("verifier"), get("root"), get("pubSeed"), get("epoch"), get("nonce"), mined, get("pendingRoot"),
                 get("pendingBackupRoot"), get("escalated"), get("H")), Live(w(b["timestamp"]), w(rpc(url, "eth_getBalance", [account, at])), w(b.get("baseFeePerGas") or "0x0"))


def agree(urls: list, account: str, rpc=ACC.rpc):
    """(State, [Live of each RPC]), or Refuse."""
    if ACC.distinct(urls) < 2:
        raise Refuse("two RPCs from different operators are needed: one alone could show anything")
    got = [read(u, account, rpc) for u in urls]
    if len({s for s, _ in got}) != 1:
        a, b = got[0][0], next(s for s, _ in got if s != got[0][0])
        raise Refuse("the RPCs disagree on " + ", ".join(f for f in State.__dataclass_fields__ if getattr(a, f) != getattr(b, f))
                     + ": wait for the next block and ask again")
    return got[0][0], [l for _, l in got]


def accepted(urls: list, exp: dict, again: bool = False, rpc=ACC.rpc) -> str:
    """The code hash to store with the key and to give to sign(). `exp` is accept_account.py's expected.json, made on the
    OWNER's devices; everything that script checks is checked, the backup key and its rehearsal included."""
    if not ACC.is_8141(exp):
        raise Refuse('this is for PqAccount8141: say "account": "8141"')
    refuse, undecided, seen = ACC.verdict(exp, urls, again, rpc)
    if refuse or undecided:
        raise Refuse("; ".join(refuse + undecided))
    return seen.pop()


def check_cancel(account: str, user: list, s: State, rules: E.Rules) -> None:
    """Refuses a veto that would fail: another recovery's roots, one that is escalated, or, where state gas exists, a
    frame without enough for the slot written per cancelled root (195,840 measured for two)."""
    from eth_abi import decode
    cancel, multi = E.F.sel("cancelRecovery(bytes32,bytes32)"), E.F.sel(f"multicall({E.CALLS_T})")
    todo = [(f.data, f.state_limit) for f in user if f.mode == E.SENDER and (f.target or account).lower() == account.lower()]
    while todo:
        d, state = todo.pop()
        if d[:4] == multi:                                       # unreadable or too deep: sign_frame_tx refuses it
            try:
                todo += [(x, state) for to, _, x in decode([E.CALLS_T], d[4:])[0] if to.lower() == account.lower()]
            except Exception as e:  # noqa: BLE001
                raise Refuse("multicall with unreadable arguments") from e
        elif d[:4] == cancel:
            if s.pending_root == 0 or d[4:] != s.pending_root.to_bytes(32, "big") + s.pending_backup.to_bytes(32, "big"):
                raise Refuse("the veto names a recovery that is not the pending one")
            if s.escalated:
                raise Refuse("this recovery is escalated and cannot be vetoed: move the assets out before readyAt")
            want = E.NEW_SLOT_STATE_GAS * (2 if s.pending_backup else 1) if rules.state_gas else 0
            if type(state) is not int or state < want:
                raise Refuse(f"a veto needs {want} state gas here, the frame has {state}")


def sign(signer, urls: list, chain_id: int, account: str, code_hash: str, user: list, max_fee: int, prio: int, *,
         rules: E.Rules, now: int, ttl: int = 600, pending: int = 0, fee_cap: int = None, prio_cap: int = None, saved=None, rpc=ACC.rpc) -> E.FrameTx:
    """`code_hash` from accepted(), `now` this machine's clock. The epoch comes from the signer's binding.
    The deadline is `ttl` seconds after the later of the two clocks. Give BOTH caps room above the fees, or bump_fees
    has none. `saved`: for a rotate, see account_8141.check_saved; it is asked for before the network is."""
    with signer._locked():                                       # the state file as it is now
        pass
    b = getattr(signer, "binding", None)
    if not b or "epoch" not in b:
        raise Refuse("the key is not bound to a chain, account and epoch (Signer.bind)")
    user = list(user)
    if saved != KF.THROWAWAY:                                    # a bad proof is refused before any RPC (SIGNER-SPEC 2.6c)
        t = E.self_relay(account, 0, 0, user, 1, 1, 1)
        E.check_static(t, chain_id, rules)
        E.check_saved(E.check_calls(t, rules), saved)
    s, live = agree(urls, account, rpc)
    start = max(now, *(l.time for l in live))
    for ok, why in ((s.chain_id == chain_id, "wrong chain"),
                    (s.code_hash == code_hash, "the account's code is not the accepted one"),
                    (s.expiry_code == EXPIRY_CODE, "EIP-8141's expiry verifier is not on this chain: every transaction would fail"),
                    (s.verifier == 0 and s.root == int.from_bytes(signer.key.root, "big")
                     and s.pub_seed == int.from_bytes(signer.key.pub_seed, "big"), "this key is not the account's everyday key"),
                    (s.h == signer.key.h, f"the account expects a tree of height {s.h}, the key has {signer.key.h}"),
                    (s.epoch == b["epoch"], f"the account is in epoch {s.epoch}, the key is bound to {b['epoch']}"),
                    (pending == s.pending_root, f"a recovery to root {s.pending_root:#x} is pending. If it is not yours, name it in "
                     "`pending` to veto it or to move the assets out" if s.pending_root else "no recovery is pending any more"),
                    (all(abs(now - l.time) <= MAX_CLOCK_SKEW for l in live),
                     "the chain's time and this machine's differ: a stalled RPC, or a wrong clock"),
                    (type(ttl) is int and MIN_TTL <= ttl <= 86_400, "the lifetime must be 1 minute to 1 day")):
        if not ok:
            raise Refuse(why)
    check_cancel(account, user, s, rules)
    if type(max_fee) is not int or min(l.balance for l in live) < max_fee:
        raise Refuse(f"the balance is below max_fee, {max_fee}")
    base = max(l.base_fee for l in live)
    return E.sign_frame_tx(signer, chain_id, account, s.epoch, s.nonce, s.counter, user, max_fee, prio,
                           start + ttl, start, fee_cap, prio_cap, rules=rules,
                           base_fee=base + base // 8, saved=saved)   # it can rise by an eighth in the next block
