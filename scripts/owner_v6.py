#!/usr/bin/env python3
"""The owner's side of a PqAccount (v6), one function per step: deploy, adopt, pay, veto, rotate, recover, and whether it
really happened. Nothing here sends a transaction: each step returns call data that ANY address may relay. The whole
journey, in order, is scripts/owner_v6_selftest.py; the same in words is docs/OWNER-GUIDE-zh.md.

Before a leaf is taken, the live state is read from at least two RPCs that must agree and must fit the key. One server
that does not answer at all may be missing if two others agree; one that answers something else stops everything. After
signing, the exact bytes are run on those RPCs (eth_call); what would fail is not handed out. execute() does NOT revert
when the inner call fails: a transaction with status 1 may have done nothing. Always ask landed().

NOT covered: keys other than inline WOTS+C for the everyday key and SLH-DSA (the EVM verifier) for the backup; accounts
made by a factory; a bundler's own rules. Whether the RPCs have different operators is for the owner to know. Two RPCs
lying alike cannot make a leaf sign twice, but everything the owner is told rests on them: they could show a veto that never
happened, or hide a recovery.
"""
from __future__ import annotations

import contextlib
import errno
import fcntl
import hmac
import http.client
import json
import os
import re
import sys
import tempfile
import urllib.parse
import warnings
from dataclasses import dataclass
from typing import NamedTuple, Optional

sys.path[:0] = [os.path.dirname(os.path.dirname(os.path.abspath(__file__))), os.path.dirname(os.path.abspath(__file__))]
from eth_abi import decode, encode  # noqa: E402

import accept_account as ACC  # noqa: E402
from pq import account as A, account_v6 as V, backup_key as B, fork as F, keyfile as KF, pqsig as PQ, submit4337 as S4  # noqa: E402

NAMES = ("verifier", "root", "pubSeed", "epoch", "nonce", "backupVerifier", "backupRoot", "backupEpoch", "backupNonce",
         "pendingRoot", "pendingBackupRoot", "readyAt", "escalated", "vetoes", "H", "BH", "recoveryDelay", "entryPoint")
VERIFIER = "SlhDsaVerifier.sol/SlhDsaSha2_128sVerifier"
EP = f"0x{ACC.ENTRYPOINT:040x}"
ANYONE = "0x" + "00" * 19 + "01"                          # who relays does not matter to the account
MAX_CLOCK_SKEW, MIN_TTL, MAX_TTL = 120, 360, 86_400       # MIN_TTL: a reserved leaf refuses less than 5 minutes
SELF_GAS = 3_000_000                                      # callGas for self-calls and batches when none is given
CALLS_T = "(address,uint256,bytes)[]"
CANCEL, MULTI = F.sel("cancelRecovery(bytes32,bytes32)"), F.sel(f"multicall({CALLS_T})")
MAX_INDEX = 32                                            # backup_key.find_index looks no further
TOKEN = [F.sel(x) for x in ("transfer(address,uint256)", "transferFrom(address,address,uint256)", "approve(address,uint256)")]
NO_BACKUP = "NO BACKUP"                                   # recover(new_backup=…): the owner wants none, and knows it
THROWAWAY = "THROWAWAY KEY"                               # saved=…: this key may be lost (tests, a simulated thief)
VETO_GAS = 300_000                                        # a veto needs little; the sender must hold the coins for the limit
LAST = ".last"                                            # the state file of last_rotation(), beside the signer's own
EVICT_GAS = 3_500_000                                     # callGas of a veto and a recovery in one operation: 2M fails inside, 2.5M works
PENDING_SLOT = 10                                         # where PqAccount keeps pendingRoot; compared with the getter before use
SHORT_DELAY = 30 * 86_400                                 # deployment() warns below this
# No answer at all. Everything else a server sends, an error included, is an answer: if what a node SAYS could drop it,
# the one honest node could be dropped.
SILENT = (OSError, http.client.HTTPException, json.JSONDecodeError, UnicodeDecodeError)


class Refuse(ValueError):
    """Nothing was signed and no leaf was taken."""


def _root(x) -> int:
    """A root as a number, or as text the way the watcher prints it: 0x and up to 64 hex digits."""
    if type(x) is int and x >= 0:
        return x
    if isinstance(x, str) and re.fullmatch("0x[0-9a-fA-F]{1,64}", x):
        return int(x, 16)
    raise Refuse(f"{x!r} is not a root: give a number, or 0x and 1 to 64 hex digits")


def _code(x) -> str:
    if isinstance(x, str) and re.fullmatch("(0x)?[0-9a-fA-F]{64}", x):
        return x[-64:].lower()
    raise Refuse(f"{x!r} is not a code hash: 64 hex digits, with or without 0x")


def check_address(a, what: str = "a recipient") -> str:
    """Refuses what is no address, the zero address, and mixed case that does not fit the EIP-55 checksum. All lower or
    all upper case carries no checksum."""
    if not PQ._is_addr(a):
        raise Refuse(f"{what} is not an address: {a!r}")
    d = a[2:]
    if not int(d, 16):
        raise Refuse(f"{what} is the zero address")
    h = ACC.keccak(d.lower().encode()).hex()
    if d not in (d.lower(), d.upper()) and d != "".join(c.upper() if int(q, 16) > 7 else c for c, q in zip(d.lower(), h)):
        raise Refuse(f"{what} is mistyped: the checksum of {a} is wrong")
    return a


class WouldFail(RuntimeError):
    """Signed, run on the RPCs, and it would fail. The leaf is spent. The RPCs have seen the bytes, and what fails now
    could succeed later: the next attempt must exclude this one (replaces=). A reserved leaf cannot be replaced."""

    def __init__(self, why: str, leaf: Optional[int] = None, reserved: bool = False):
        super().__init__(why + ("" if leaf is None else f" (leaf {leaf} is spent; retry with replaces={leaf})" if not reserved else
                                f" (reserved leaf {leaf} is spent. If the cause can pass before the deadline, send the same bytes "
                                "then; otherwise another Signer.recover() gives the next reserved leaf, or use the backup key)"))
        self.leaf = leaf
        self.signed = None                                # last_rotation() only: the bytes, which may still be sent again


class Unchecked(RuntimeError):
    """Signed, but an RPC did not answer. Call check(e.signed, urls) again (or check(load(signer, leaf), urls) in
    a new process); do not sign it anew."""

    def __init__(self, signed: "Signed", why: str):
        super().__init__(f"signed, but not checked yet: {why}")
        self.signed = signed


@dataclass
class Signed:
    kind: str                                             # "direct", "4337" or "recovery"
    account: str
    to: str                                               # send `data` here, from any address
    data: bytes
    gas: int                                              # gas limit the relaying transaction needs
    leaf: Optional[int]
    epoch: int
    valid_until: int
    expect: list                                          # what landed() must find: numbers, and the start of the data
    op: object = None
    reserved: bool = False
    user_op: Optional[tuple] = None                       # kind 4337: the PackedUserOperation, for a bundler
    new_backup: object = None                             # kind recovery: the next backup key's index, or NO_BACKUP. Write it down
    note: str = ""                                        # what the owner should be told, if anything


PENDING = "THE RECOVERY IS STILL PENDING"


def _then(s: dict) -> str:
    """What to do after a rotation that could not cancel the pending recovery."""
    return f" {PENDING}: this leaf could sign the rotation only. As soon as it has landed: adopt(), then, if it is not yours, " + (
        "move the assets out with the new key before readyAt; this recovery cannot be vetoed and will replace that key too." if
        s["escalated"] else "veto() with the new key.")


def _file(signer, leaf: Optional[int]) -> str:
    return f"{signer.path}.signed.{'recovery' if leaf is None else leaf}"


def _mac(signer, d: dict) -> str:
    return ACC.keccak(ACC.keccak(b"TAPEOUT-PQ-SIGNED-MAC-v1" + signer.key.sk_seed) + json.dumps(d, sort_keys=True).encode()).hex()


def _full_fsync(fd: int) -> None:
    """As in pq/remote_hw.py: plain fsync only where the disk does not know F_FULLFSYNC."""
    if sys.platform == "darwin" and hasattr(fcntl, "F_FULLFSYNC"):
        try:
            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            return
        except OSError as e:
            if e.errno not in (errno.ENOTSUP, errno.EINVAL):
                raise
    os.fsync(fd)


def _store(signer, leaf: Optional[int], d: dict) -> None:
    """One JSON file beside the signer's state, under a MAC, on the disk with its name when this returns."""
    folder = os.path.dirname(os.path.abspath(signer.path))
    fd, tmp = tempfile.mkstemp(dir=folder)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump({**d, "mac": _mac(signer, d)}, f)
            f.flush()
            _full_fsync(f.fileno())
        os.replace(tmp, _file(signer, leaf))
    except BaseException:
        os.unlink(tmp)
        raise
    fd = os.open(folder, os.O_RDONLY)                     # the name too must survive a power cut
    try:
        _full_fsync(fd)
    finally:
        os.close(fd)


@contextlib.contextmanager
def _alone(signer):
    """One program at a time takes a leaf, writes its plan, signs and stores: a second one would write its own plan over
    that of a leaf that has signed. The signer's own lock is not held across these steps. Goes when the program dies."""
    fd = os.open(signer.path + ".signing", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _keep(x: Signed, signer) -> Signed:
    """Written beside the signer's state BEFORE the first node sees it: if this program dies now, load() has it."""
    d = {k: v for k, v in vars(x).items() if k not in ("op", "user_op")}
    _store(signer, x.leaf, {**d, "data": x.data.hex()})
    return x


def _stored(signer, leaf: Optional[int]) -> dict:
    with open(_file(signer, leaf)) as f:
        d = json.load(f)
    if not isinstance(d, dict) or not hmac.compare_digest(str(d.pop("mac", "")), _mac(signer, d)) or d["leaf"] != leaf:
        raise Refuse(f"{_file(signer, leaf)} was changed or is not this signer's: do not send it")
    return d


def load(signer, leaf: Optional[int]) -> Signed:
    """What `signer` signed on `leaf` (None: the recovery that installs this signer's key), to check(), send and ask
    landed() about. If the program died while signing, the same operation is signed again here, and no other can be.
    Refuse if anybody but this signer wrote the file, or if the leaf has signed nothing."""
    with _alone(signer):
        d = _stored(signer, leaf)
        if "plan" in d:
            p = d["plan"]
            if signer.used[leaf]["purpose"] == "rotate" and PENDING not in p["note"]:
                p["note"] = (p["note"] + " This rotation cancels no recovery. Look now: if one is pending that is not yours, the new key must act "
                             "against it as soon as this has landed and adopt() is done.").strip()
            return _finish(signer, d)
    return Signed(**{**d, "data": bytes.fromhex(d["data"])})


def _finish(signer, d: dict) -> Signed:
    """Signs the operation written down in the plan `d` and stores the result. The leaf must have signed exactly this
    already, or it is _signed() that calls, which has just written the plan."""
    p, leaf = d["plan"], d["leaf"]
    data, common = bytes.fromhex(p["data"]), dict(max_nonce=p["max_nonce"])
    args = (p["epoch"], leaf, p["until"])
    if p["kind"] == "direct":
        op = V.ExecOp(p["chain_id"], p["account"], *args, p["target"], p["value"], p["cg"], data, **common)
    else:
        c = A.Caps(**p["caps"])
        op = V.UserOpIntent(p["chain_id"], EP, p["account"], *args, c, p["target"], p["value"], p["cg"], data, **common)
    m = op.digest()
    with signer._locked():
        have = (signer.used.get(leaf) or {}).get("digest")
    if have is None and not d.get("fresh"):
        raise Refuse(f"leaf {leaf} was taken and has signed nothing: call the same step again, it uses this leaf")
    if have not in (None, m.hex()):
        raise Refuse(f"leaf {leaf} has signed something else than {_file(signer, leaf)} says: do not send it")
    proof = V.wots_proof(*signer.sign(leaf, m, op=op))
    if p["kind"] == "direct":
        out = Signed("direct", p["account"], p["account"], op.calldata(proof), p["cg"] + p["cg"] // 63 + 600_000, leaf, p["epoch"], p["until"],
                     [p["epoch"], leaf, int(p["target"], 16)], op)
    else:
        uo = op.user_op(op.signature(proof), c.verification_gas, c.call_gas_limit, c.pre_verification_gas,
                        min(p["fee"], c.max_priority_fee), p["fee"], p["seq"])
        out = Signed("4337", p["account"], EP, A.handle_ops_data([uo], p["beneficiary"]), c.verification_gas + c.call_gas_limit + 700_000,
                     leaf, p["epoch"], p["until"], [int(p["account"], 16), uo[1]], op, user_op=uo)
    out.reserved, out.note = leaf >= signer.first_reserved, p["note"]
    return _keep(out, signer)


def _unfinished(signer, leaf: int) -> Optional[dict]:
    """The plan of a leaf that has signed while its result was never stored: nobody has it. Not that of a burned leaf, which
    never signs again."""
    if signer.used[leaf]["digest"] is None or signer.used[leaf].get("burned"):
        return None
    try:
        d = _stored(signer, leaf)
    except (OSError, ValueError):
        return None
    return d if "plan" in d else None


# ---------------------------------------------------------------- reading

def _name(u: str) -> str:
    """The server without the path: a path may hold an access key."""
    p = urllib.parse.urlsplit(u)
    return f"{p.hostname}:{p.port}" if p.port else str(p.hostname)


def _same(u: str, v: str) -> bool:
    return ACC.distinct([u, v]) == 1


def _ask_all(urls: list, f):
    """([(url, f(url))] of those that answered, {url: why} with one entry per silent server). A server is silent from
    its first failure on, whatever its other URLs would say; no retry."""
    got, silent = [], {}
    for u in urls:
        if any(_same(u, v) for v in silent):
            continue
        try:
            got.append((u, f(u)))
        except SILENT as e:
            silent[u] = f"{type(e).__name__}: {e}"
    return got, silent


def _speaking(got: list, silent: dict) -> list:
    """The URLs that count. Two different servers must be among them, and at most one server silent; else []."""
    up = [u for u, _ in got if not any(_same(u, v) for v in silent)]
    return up if len(silent) <= 1 and ACC.distinct(up) >= 2 else []


def _look(urls: list, account: str, rpc):
    """look(), and the URLs that answered: one operation uses these and no others from here on."""
    if ACC.distinct(urls) < 2:
        raise Refuse("two RPCs from different operators are needed: one alone could show anything")

    def one(u):
        try:
            b = rpc(u, "eth_getBlockByNumber", ["latest", False])
            at, w = b["number"], ACC.word
            code = ACC.hx(rpc(u, "eth_getCode", [account, at]))
            if not code:
                raise Refuse(f"{_name(u)}: no contract at {account}")
            s = {n: w(rpc(u, "eth_call", [{"to": account, "data": "0x" + F.sel(n + "()").hex()}, at])) for n in NAMES}
            return ({"chainId": w(rpc(u, "eth_chainId", [])), "codeHash": ACC.keccak(code).hex(), **s},
                    (w(b["timestamp"]), w(rpc(u, "eth_getBalance", [account, at]))))
        except (Refuse, *SILENT):
            raise
        except Exception as e:  # noqa: BLE001             an error is an answer too, and not the one we need
            raise Refuse(f"{_name(u)} answers with an error ({type(e).__name__}: {str(e)[:200]}). Ask again, or leave it out") from e
    got, silent = _ask_all(urls, one)
    say = lambda v: hex(v) if type(v) is int else v  # noqa: E731
    bad = [f"{n} (" + ", ".join(f"{_name(u)}: {say(g[n])}" for u, (g, _) in got) + ")"
           for n in (got[0][1][0] if got else ()) if len({g[n] for _, (g, _) in got}) != 1]
    if bad:
        raise Refuse(f"the RPCs disagree on {', '.join(bad)}: wait for the next block and ask again. If it stays so, one of them is "
                     "wrong: find out which before you go on")
    up = _speaking(got, silent)
    if not up:
        raise Refuse("two different servers must answer, and at most one may be silent. " + "; ".join(
            [f"{_name(u)}: answered" for u, _ in got] + [f"{_name(u)}: {why}" for u, why in silent.items()]))
    return got[0][1][0], [t for u, (_, t) in got if u in up], up


def look(urls: list, account: str, rpc=ACC.rpc):
    """({name: value} the RPCs agree on, [(time, balance) of each]), all read at one block per RPC, or Refuse."""
    return _look(urls, account, rpc)[:2]


def b32(x: int) -> bytes:
    return x.to_bytes(32, "big")


def _late(up: list, live: list, now: int) -> str:
    """The servers whose latest block is not from about now, and by how much."""
    return ", ".join(f"{_name(u)} {t - now:+} s" for u, (t, _) in zip(up, live) if abs(now - t) > MAX_CLOCK_SKEW)


def _fits(signer, seen: tuple, chain_id: int, account: str, code_hash: str, now: int, ttl: int, pending: int, stolen: bool = False):
    """`stolen`: for last_rotation() alone, which needs a chain that is ahead of the signer."""
    s, live, up = seen
    b = getattr(signer, "binding", None) or {}
    k = signer.key
    for ok, why in (
            (b.get("chainId") == chain_id and b.get("account") == account.lower() and "epoch" in b,
             "the key is not bound to this chain, account and an epoch: adopt() it first"),
            (s["chainId"] == chain_id, "wrong chain"),
            (s["codeHash"] == code_hash, "the account's code is not the accepted one"),
            (s["verifier"] == 0 and b32(s["root"]) == k.root and b32(s["pubSeed"]) == k.pub_seed,
             "this key is not the account's everyday key"),
            (s["H"] == k.h, f"the account expects a tree of height {s['H']}, the key has {k.h}"),
            (s["epoch"] == b.get("epoch"), f"the account is in epoch {s['epoch']}, the key is bound to {b.get('epoch')}"),
            (not stolen or signer.next < s["nonce"], "the chain is not ahead of this signer: nobody else has used the key there. Use rotate()"),
            (stolen or signer.next >= s["nonce"], f"the account's leaf counter is {s['nonce']}, the signer's next leaf {signer.next}: "
             "its state is behind the chain. Stop: somebody else signs with this key, or the state was rolled back"),
            (pending == s["pendingRoot"], f"a recovery to root {s['pendingRoot']:#x} is pending. If it is not yours, name it in "
             "pending= to veto it or to move the assets out" if s["pendingRoot"] else "no recovery is pending any more"),
            (not _late(up, live, now), f"the chain's time and this machine's differ: a stalled RPC, or a wrong clock ({_late(up, live, now)})"),
            (type(ttl) is int and MIN_TTL <= ttl <= MAX_TTL, "the lifetime must be 6 minutes to 1 day")):
        if not ok:
            raise Refuse(why)


def _no(e: RuntimeError) -> bool:
    return "revert" in str(e).lower() or "insufficient" in str(e).lower()


def _firm(rpc):
    """`rpc` between look() and the signature: the servers are fixed, so one that fails now stops the operation while
    nothing is spent. The next attempt chooses again."""
    def f(u, method, params):
        try:
            return rpc(u, method, params)
        except (RuntimeError, *SILENT) as e:
            if isinstance(e, RuntimeError) and _no(e):
                raise
            raise Refuse(f"{_name(u)} failed during the checks ({type(e).__name__}: {str(e)[:200]}): ask again. If it "
                         "fails again, leave this server out") from e
    return f


def _ask(rpc, u, method, params):
    """(answer, None), or (None, reason) when the CHAIN says no. Trouble with the connection is raised."""
    try:
        return rpc(u, method, params), None
    except RuntimeError as e:                             # accept_account.rpc: the RPC answered with an error
        if _no(e):
            return None, str(e)[:300]
        raise


def _cancel(s: dict) -> bytes:
    return V.cancel_data(b32(s["pendingRoot"]), b32(s["pendingBackupRoot"]))


def _precheck(urls, account, calls, s, rpc) -> Optional[int]:
    """Refuses calls that are certain to fail or to do nothing; gas for the inner call if it can be estimated."""
    est = 0
    for i, (to, value, data) in enumerate(calls):
        if to.lower() == account.lower():
            if data[:4] == CANCEL:
                if data != _cancel(s) or not s["pendingRoot"]:
                    raise Refuse("the veto names a recovery that is not the pending one")
                if s["escalated"]:
                    raise Refuse("this recovery is escalated and cannot be vetoed: move the assets out before readyAt")
            est = None                                    # a self-call can only be tried with its signature
            continue
        if data and any(rpc(u, "eth_getCode", [to, "latest"]) in ("0x", None) for u in urls):
            raise Refuse(f"{to} has no code: this call would do nothing and still count as done")
        if i:                                             # later calls may need the earlier ones
            est = None
            continue
        tx = {"from": account, "to": to, "value": hex(value), "data": "0x" + data.hex()}
        for u in urls:
            for m in ("eth_call", "eth_estimateGas"):
                r, no = _ask(rpc, u, m, [tx, "latest"] if m == "eth_call" else [tx])
                if no or (m == "eth_call" and data[:4] in TOKEN and len(r) == 66 and ACC.word(r) == 0):
                    raise Refuse(f"the call would fail: {no or 'the token answers false'}")
            est = max(est, ACC.word(r))
    return est if len(calls) == 1 else None


def _unsettled(signer, nonce: int) -> dict:
    """{leaf: the highest account nonce at which what it signed can still land}: signed, and not overtaken yet. The signer
    does not know deadlines, so an expired one counts until a later leaf has landed."""
    top = {x: min(x, q["maxNonce"]) for x, q in signer.used.items() if q["digest"] is not None and q["purpose"] != "pop"}
    return {x: t for x, t in top.items() if t >= nonce}


def _held(signer, nonce: int) -> Optional[dict]:
    """The record of the newest leaf, if an interrupted call took it, it has signed nothing, and it can still land."""
    last = signer.used.get(signer.next - 1)
    return last if last and last["digest"] is None and not last.get("burned") and last["maxNonce"] >= nonce else None


def _leaf(signer, nonce: int, purpose: str, replaces: Optional[int]):
    """(leaf, maxNonce). The newest leaf, if an interrupted call took it and signed nothing, is used up first: on a restored
    signer it may be the only one. Two callers with one leaf: the signer lets only one of them sign."""
    old = None if replaces is None else signer.used[replaces]
    want = signer.next - 1 if old is None else min(replaces, old["maxNonce"])
    last = _held(signer, nonce)
    if last and signer.next > signer.first_reserved:
        n = f"reserved leaf {signer.next - 1} was taken "
        if last["purpose"] != purpose:
            raise Refuse(n + f"for a {last['purpose']} and has signed nothing: " + (
                "it signs a rotation alone: call rotate() without first=" if last["purpose"] == "rotate" else "call rotate(), it uses this leaf"))
        if last["maxNonce"] != want:
            was = next((x for x, q in signer.used.items() if q["digest"] and min(x, q["maxNonce"]) == last["maxNonce"]), None)
            raise Refuse(n + (f"to replace leaf {was}, and only for that: give replaces={was}" if last["maxNonce"] < signer.next - 1 else
                              "beside what was signed earlier, not instead of it: give also=True and no replaces="))
    if last and last["purpose"] == purpose and last["maxNonce"] == want:
        return signer.next - 1, want
    if old is not None:
        return signer.replace(replaces, purpose)
    leaf = signer.allocate(purpose)
    while leaf < nonce:                                   # handed back from an interrupted call, spent since
        leaf = signer.allocate(purpose)
    return leaf, leaf


# ---------------------------------------------------------------- signing

def _batch(account: str, calls: list, multi: bool):
    if len(calls) == 1 and not multi:
        return calls[0]
    return account, 0, MULTI + encode([CALLS_T], [[tuple(c) for c in calls]])


def prepare(signer, urls: list, chain_id: int, account: str, code_hash: str, calls: list, *, now: int, ttl: int = 600,
            call_gas: int = None, pending=0, replaces: int = None, also: bool = False, beneficiary: str = None,
            rpc=ACC.rpc) -> Signed:
    """One operation of the account: calls = [(address, wei, bytes), …], all or nothing. `code_hash`: from adopt().
    `pending`: the new root (a number, or 0x…) of a pending recovery that is NOT the owner's, to act while it runs. `replaces`: the leaf
    of an earlier attempt that must not land any more. While something signed earlier could still land, one of `replaces`
    and also=True (both are wanted) must be given (not for a veto; and if this program died while signing, the same call
    again finishes that very operation): without it a retry
    could pay twice, or a rotation given up could still install its key. beneficiary: makes it a UserOperation, whose gas the ACCOUNT pays, to
    that address: `data` is then handleOps() for that relayer, user_op is for a bundler. The run on the RPCs cannot see
    whether the inner call of a UserOperation works: only landed() can."""
    return _operate(signer, _look(urls, account, rpc), chain_id, account, code_hash, calls, now=now, ttl=ttl, call_gas=call_gas,
                    pending=pending, replaces=replaces, also=also, beneficiary=beneficiary, rpc=rpc)


def _operate(signer, seen: tuple, chain_id: int, account: str, code_hash: str, calls: list, *, now: int, ttl: int = 600, call_gas: int = None,
             pending=0, replaces: int = None, also: bool = False, beneficiary: str = None, rpc=ACC.rpc, purpose: str = "op",
             final=None, note: str = "") -> Signed:
    if signer.path.endswith(LAST):
        raise Refuse("this state signs the one last rotation of a stolen key and nothing else: call last_rotation() again")
    with _alone(signer):
        x = _signed(signer, seen, chain_id, account, code_hash, calls, now, ttl, call_gas, pending, replaces, also, beneficiary, rpc, purpose,
                    final, note)
    return check(x, seen[2], rpc)


def _signed(signer, seen, chain_id, account, code_hash, calls, now, ttl, call_gas, pending, replaces, also, beneficiary, rpc, purpose, final, note) -> Signed:
    """prepare(), on what _look() has seen. `final`: gives the calls again with their real bytes, of the same length, once
    nothing can refuse any more (the new key of a rotation signs its proof only then)."""
    s, live, urls = seen
    pending, code_hash = _root(pending), _code(code_hash)
    with signer._locked():                                # the state file as it is now
        pass
    calls = [(to, v, bytes(d)) for to, v, d in calls]
    if not calls:
        raise Refuse("nothing to do")
    for to, _, _ in calls:
        check_address(to)
    if beneficiary is not None:
        check_address(beneficiary, "the beneficiary")
    _fits(signer, seen, chain_id, account, code_hash, now, ttl, pending)
    opened = _unsettled(signer, s["nonce"])
    if replaces is not None and replaces not in opened:
        raise Refuse(f"leaf {replaces} has nothing left to replace: it, or a later leaf, has LANDED. Ask landed() which one before "
                     "you sign again" if (signer.used.get(replaces) or {}).get("digest") else f"leaf {replaces} has signed nothing")
    ask = ACC.keccak(json.dumps([[(to.lower(), v, d.hex()) for to, v, d in calls], purpose, beneficiary, replaces, chain_id]).encode()).hex()
    harmless = all(to.lower() == account.lower() and d[:4] == CANCEL for to, _, d in calls)      # a veto twice is one veto
    if harmless:
        note = (note + _spoiled(signer, opened, s)).strip()
    for x in opened if not also else ():
        d = _unfinished(signer, x)
        if d and d["plan"]["ask"] == ask and d["plan"]["until"] > max(now, *(t for t, _ in live)):
            d["plan"]["note"] = note                      # as things are now: a recovery may have appeared since
            return _finish(signer, d)
    first = min(opened, key=lambda x: (opened[x], -x), default=None)
    if opened and not also and not harmless and (replaces is None or opened[replaces] > opened[first]):
        stuck = signer.next >> signer.key.h or (signer.limit is not None and signer.next > signer.limit)
        raise Refuse(f"what leaf {first} signed earlier can still land. " + (
            (f"Leaf {first} is burned" if signer.used[first].get("burned") else
             f"load(signer, {first}) has it: check() and send that") + ". This signer has no other leaf. If it cannot land any more, another "
            "Signer.recover() gives the next reserved leaf, or use the backup key." +
            (_then(s) if s["pendingRoot"] and signer.used[first]["purpose"] == "rotate" else "") if stuck else
            f"Give replaces={first} if this is instead of it (also when its deadline has passed), or also=True if you want both"))
    for to, v, d in calls:
        if type(v) is not int or v < 0:
            raise Refuse("a call is (address, whole number of wei, bytes)")
    balance, total = min(b for _, b in live), sum(v for to, v, _ in calls if to.lower() != account.lower())
    if len(calls) == 1 and balance < total:
        raise Refuse(f"balance {balance} is below {total}")
    est = _precheck(urls, account, calls, s, _firm(rpc))
    cg = call_gas or (est * 5 // 4 + 20_000 if est is not None else SELF_GAS)
    if type(cg) is not int or not (1 if purpose == "op" else PQ.MIN_ROTATE_GAS) <= cg <= PQ.MAX_CALL_GAS:
        raise Refuse("callGas must be 1 to 30,000,000, for a rotation at least 30,000")
    target, value, data = _batch(account, calls, purpose == "rescue")
    until = max(now, *(t for t, _ in live)) + ttl
    caps = _caps(urls, s, account, target, value, cg, data, balance, total, _firm(rpc)) if beneficiary else None
    seqs = _sequences(signer, urls, account, _firm(rpc)) if beneficiary else {}

    leaf, max_nonce = _leaf(signer, s["nonce"], purpose, replaces)
    if beneficiary and leaf not in seqs:
        raise RuntimeError(f"another program used this signer meanwhile. Leaf {leaf} is taken and has signed nothing: ask again")
    if final:
        target, value, data = _batch(account, final(), purpose == "rescue")
    plan = dict(ask=ask, kind="4337" if beneficiary else "direct", chain_id=chain_id, account=account, epoch=s["epoch"], until=until,
                max_nonce=max_nonce, target=target, value=value, cg=cg, data=data.hex(), note=note)
    if beneficiary:
        plan.update(caps=vars(caps[0]), fee=caps[1], seq=seqs[leaf], beneficiary=beneficiary)
    _store(signer, leaf, {"leaf": leaf, "plan": plan})    # first: once the leaf has signed, nothing else can use it
    return _finish(signer, {"leaf": leaf, "plan": plan, "fresh": True})


def _spoiled(signer, opened: dict, s: dict) -> str:
    """For a veto: what if a rotation signed earlier lands before it."""
    turns = [x for x in opened if signer.used[x]["purpose"] in ("rotate", "rescue") and not signer.used[x].get("burned")]
    for x in turns:
        try:
            d = _stored(signer, x)
            same = _cancel(s).hex() in (d["plan"] if "plan" in d else d)["data"]
        except (OSError, ValueError):
            same = False
        if not same:
            return (f" Leaf {x} signed a rotation that anybody who has it can still send. If it lands before this veto, the veto fails and "
                    "the NEW key must veto: send this one first, and ask landed().")
    return f" Leaf {turns[0]} signed a rotation that cancels this recovery too. If it lands first, this veto fails and is not needed." if turns else ""


def _bare(signer, nonce: int, also: bool, replaces: Optional[int]) -> bool:
    """The newest leaf is a reserved one that has signed a rotation alone for a call that died, and this is that call again."""
    leaf = signer.next - 1
    q = signer.used.get(leaf)
    if leaf < signer.first_reserved or not q or q["purpose"] != "rotate" or also or q["maxNonce"] < nonce or not _unfinished(signer, leaf):
        return False
    old = None if replaces in (None, leaf) else signer.used.get(replaces)
    return q["maxNonce"] == (min(replaces, old["maxNonce"]) if old else leaf) and replaces != leaf


def _sequences(signer, urls, account, rpc) -> dict:
    """{leaf: the EntryPoint's sequence for it}, for every leaf that _leaf() can give: asked before one is taken. Not 0 if
    this leaf number went through ERC-4337 in an earlier epoch (SIGNER-SPEC 7.6)."""
    with signer._locked():
        leaves = {int(k) for k in signer._unclaimed_read() if k.isdecimal()} | {max(signer.next - 1, 0), signer.next}
    out = {}
    for leaf in sorted(leaves):
        q = "0x" + (F.sel("getNonce(address,uint192)") + encode(["address", "uint192"], [account, leaf])).hex()
        got = {ACC.word(rpc(u, "eth_call", [{"to": EP, "data": q}, "latest"])) & (2**64 - 1) for u in urls}
        if len(got) != 1:
            raise Refuse(f"the RPCs disagree on the EntryPoint's sequence for leaf {leaf}: ask again")
        out[leaf] = got.pop()
    return out


def _caps(urls, s, account, target, value, cg, data, balance, total, rpc):
    if s["entryPoint"] != ACC.ENTRYPOINT:
        raise Refuse("the account has another EntryPoint")
    fee = max(ACC.word(rpc(u, "eth_gasPrice", [])) for u in urls)
    draft = V.UserOpIntent(1, EP, account, 0, 0, 1, None, target, value, cg, data)
    size = 160 + 32 * (1 + 64 + s["H"])
    packed = A.handle_ops_data([(account, 0, b"", draft.call_data, bytes(32), 0, bytes(32), b"", b"\xff" * size)], ANYONE)
    try:
        c = S4.caps_for("wots", S4.local_pvg(packed), fee, fee, A.call_gas_floor(cg, len(draft.call_data)) + 20_000)
        dep = min(ACC.word(rpc(u, "eth_call", [{"to": EP, "data": "0x" + (F.sel("balanceOf(address)")
                  + encode(["address"], [account])).hex()}, "latest"])) for u in urls)
        S4.affordable(total, balance, dep, c)
    except S4.Unaffordable as e:
        raise Refuse(str(e)) from e
    return c, fee


def check(x: Signed, urls: list, rpc=ACC.rpc) -> Signed:
    """Runs the signed bytes on every RPC. Returns x if two different servers say it works and none says anything else;
    a server that gives no answer at all does not count."""
    good, silent, odd = [], {}, None
    for u in urls:
        if any(_same(u, v) for v in silent):
            continue
        try:
            r, no = _ask(rpc, u, "eth_call", [{"from": ANYONE, "to": x.to, "data": "0x" + x.data.hex(), "gas": hex(x.gas)}, "latest"])
            bad = no or (x.kind == "direct" and r == "0x" + "00" * 32)       # execute() returns one word, the other two nothing
            if not bad and r != ("0x" + "00" * 31 + "01" if x.kind == "direct" else "0x"):
                raise ValueError(f"no usable answer: {str(r)[:80]}")
        except SILENT as e:
            silent[u] = e
            continue
        except Exception as e:  # noqa: BLE001             whatever a node answers: the signed bytes must not be lost
            odd = odd or (u, e)
            continue
        if bad:
            raise WouldFail(f"it would fail ({_name(u)}): " + (no or "the signature is good, the call inside is not"), x.leaf, x.reserved)
        good.append(u)
    if odd or ACC.distinct([u for u in good if not any(_same(u, v) for v in silent)]) < 2:
        u, e = odd or next(iter(silent.items()), (None, None))
        raise Unchecked(x, f"{_name(u)}: {type(e).__name__}: {e}" if u else "two RPCs from different operators are needed") from e
    return x


# ---------------------------------------------------------------- did it happen?

EXECUTED = "0x" + ACC.keccak(b"Executed(uint256,uint256,address,uint256,bool)").hex()
USEROP = "0x" + ACC.keccak(b"UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)").hex()
ROTATED = "0x" + ACC.keccak(b"Rotated(uint256,bytes32,address)").hex()
INITIATED = "0x" + ACC.keccak(b"RecoveryInitiated(uint256,uint256,bytes32,bytes32,uint256,bool)").hex()


def landed(x: Signed, tx: str, urls: list, rpc=ACC.rpc) -> str:
    """"done" (final, and the call inside did not revert), "FAILED INSIDE" (final; the transaction may well have status 1,
    but the leaf is spent and nothing happened), either with ", not final yet" (a reorganisation can still turn one into the
    other: sign nothing instead of it yet), "not in this transaction" (reverted, or another one: the same
    bytes may still land until the deadline), or "waiting" (also while fewer than two servers answer)."""
    if ACC.distinct(urls) < 2:
        raise Refuse("two RPCs from different operators are needed: one alone could show anything")

    def one(u):
        rc = rpc(u, "eth_getTransactionReceipt", [tx])
        blk = rc and rpc(u, "eth_getBlockByNumber", [rc["blockNumber"], False])
        if not rc or not blk or blk["hash"] != rc["blockHash"]:
            return "waiting"
        ok = None
        for g in rc["logs"]:
            t, d = g["topics"], ACC.hx(g["data"])
            at = g["address"].lower()
            w = [ACC.word(q) for q in t]
            if x.kind == "direct" and at == x.account.lower() and t[0] == EXECUTED and w[1:] == x.expect:
                ok = decode(["uint256", "bool"], d)[1]
            elif x.kind == "4337" and at == EP and t[0] == USEROP and w[2] == x.expect[0] \
                    and decode(["uint256", "bool", "uint256", "uint256"], d)[0] == x.expect[1]:
                ok = decode(["uint256", "bool", "uint256", "uint256"], d)[1]
            elif x.kind == "recovery" and at == x.account.lower() and t[0] == INITIATED and w[1:] == x.expect[:2] \
                    and d[:64].hex() == x.expect[2]:
                ok = True
        fin = rpc(u, "eth_getBlockByNumber", ["finalized", False])
        final = bool(fin) and ACC.word(fin["number"]) >= ACC.word(rc["blockNumber"])
        return "not in this transaction" if ACC.word(rc["status"]) != 1 or ok is None else \
            ("done" if ok else "FAILED INSIDE") + ("" if final else ", not final yet")

    def ask(u):
        try:
            return one(u)
        except SILENT:
            raise
        except Exception as e:  # noqa: BLE001             an error, or a receipt with something missing
            raise Refuse(f"{_name(u)} answers with an error or something unusable ({type(e).__name__}: {str(e)[:200]}), so nobody knows yet. Ask again, or "
                         "leave it out") from e
    got, silent = _ask_all(urls, ask)
    if not _speaking(got, silent):
        return "waiting"
    says = [v for _, v in got]
    if len(set(says)) == 1:
        return says[0]
    one = {x.removesuffix(", not final yet") for x in says}
    return one.pop() + ", not final yet" if len(one) == 1 else "waiting"


# ---------------------------------------------------------------- the steps

def deployment(chain_id: int, key, backup_pk: bytes, verifier: str, delay: int, bh: int = 3):
    """(creation data to deploy from any address, expected.json without address, tx and rehearsal). `verifier`: the
    deployed SLH-DSA verifier; the acceptance check compares its code. Read docs/OWNER-GUIDE-zh.md for the height.
    The delay can never be changed. Below 30 days this warns: it should be longer than you are ever away from the signer."""
    if not 3 * 86400 <= delay <= 90 * 86400:
        raise Refuse("the recovery delay must be 3 to 90 days")
    if delay < SHORT_DELAY:
        warnings.warn(f"a recovery delay of {delay / 86400:g} days can never be changed: a thief's recovery that you do not see and veto "
                      "within that time takes the account. 30 days or more is safer. After two vetoes the third recovery takes three times the "
                      f"delay ({3 * delay / 86400:g} days) and cannot be stopped", stacklevel=2)
    backup = V.Key.ext(verifier, backup_pk)
    data = ACC.artifact("PqAccount.sol/PqAccount")[0] + encode(ACC.ARGS, [V.Key.wots(key).t(), key.h, backup.t(), bh, delay, EP])
    return data, {"chainId": chain_id, "H": key.h, "BH": bh, "recoveryDelay": delay, "entryPoint": EP,
                  "primary": {"verifier": "0x0", "root": key.root.hex(), "pubSeed": key.pub_seed.hex()},
                  "backup": {"artifact": VERIFIER, "verifier": verifier, "pk": backup_pk.hex()}}


def _openssl() -> None:
    """The second SLH-DSA implementation is there, or Refuse. Asked on the calm day too, not first when the key is lost."""
    try:
        getattr(B, "need_openssl", lambda: None)()
    except getattr(B, "OpenSSLMissing", ()) as e:
        raise Refuse(str(e)) from e


def accept(exp: dict, address: str, tx: str, seed: bytes, index: int, urls: list, rpc=None) -> str:
    """Rehearses the backup key with both SLH-DSA implementations, runs the whole of accept_account.py, returns the code
    hash. Refuse otherwise. Every RPC must answer: this is done on a calm day."""
    _openssl()
    sk, pk = B.derive(seed, index)
    if pk.hex() != exp["backup"]["pk"]:
        raise Refuse("this is not the backup key of the deployment")
    ch = os.urandom(32)
    try:
        sig = B.sign_checked(sk, B.rehearsal_digest(exp["chainId"], address, ch))
    except RuntimeError as e:
        raise Refuse(f"the rehearsal of the backup key failed: {e}") from e
    exp = {**exp, "address": address, "tx": tx, "rehearsal": {"challenge": ch.hex(), "sig": sig.hex()}}
    refuse, undecided, seen = ACC.verdict(exp, urls, False, rpc)
    if refuse or undecided:
        raise Refuse("; ".join(refuse + undecided))
    r = {ACC.keccak(ACC.hx((rpc or ACC.rpc)(u, "eth_getCode", [address, "latest"]))).hex() for u in urls} | seen
    if len(r) != 1:
        raise Refuse("the RPCs show different code at the account")
    return r.pop()


class Asked(NamedTuple):
    """The recovery that was signed to install a signer's key. The two roots say everything: that of an SLH-DSA key is a hash
    over its verifier and public key, and the contract checks a proof of both keys."""
    backup_epoch: int
    valid_until: int
    root: bytes
    backup_root: bytes                                    # 32 zero bytes: no backup from then on
    backup_verifier: str


def asked(new) -> Optional[Asked]:
    """What the recovery stored beside `new` asks for, or None if recover() was never called with this signer."""
    if not os.path.exists(_file(new, None)):
        return None
    d = _stored(new, None)
    _, until, k, nb = decode(["uint256", "uint256", V.KEY_T, V.KEY_T, "bytes", "bytes", "bytes"], bytes.fromhex(d["data"])[4:])[:4]
    return Asked(d["expect"][0], until, k[1], nb[1], nb[0])


def whose(new, s: dict) -> str:
    """The pending recovery in `s` (from look()), seen from the signer `new`: "none", "mine" (both roots are what recover()
    asked for), "SPLICED" (it installs this key, with a backup key that is NOT the one asked for), "unproven" (this key, but nothing
    stored here says which backup key belongs to it) or "other"."""
    if not s["pendingRoot"]:
        return "none"
    if b32(s["pendingRoot"]) != new.key.root:
        return "other"
    a = asked(new)
    if a is None or a.root != new.key.root or a.backup_epoch != s["backupEpoch"]:
        return "unproven"
    return "mine" if b32(s["pendingBackupRoot"]) == a.backup_root else "SPLICED"


def _spliced(w: str, s: dict) -> str:
    """What happened, and what the owner can do now."""
    return ("the pending recovery installs your new everyday key, but " + (
        "NOT the backup key you asked for: somebody who has your backup key saw your recovery on its way and put his own backup key into "
        "a copy of it" if w == "SPLICED" else "nothing stored beside this signer says which backup key you asked for, so it may be somebody "
        "else's copy") + f" (backup root {s['pendingBackupRoot']:#x}). Do not finalize it. " + (
        "It is escalated: nobody can cancel it. With the old everyday key, move the assets out before " if s["escalated"] else
        "With the old everyday key: recover(…, everyday=…, new_backup_seed=…) with this SAME new signer cancels it and starts yours in one "
        "operation, or veto() alone. Do it before ") + f"{s['readyAt']} (Unix time). Without the old everyday key nothing can stop it, and "
        "anybody may finalize it. Then your new key does command the account: adopt(…, lost_backup=True) and move everything to a new "
        "account at once, before he starts a recovery of his own; the new key can veto him twice, not a third time")


def _backup_fits(signer, s: dict, chain_id: int, account: str) -> None:
    """Refuses if a recovery installed this key with another backup key than the owner asked for."""
    with signer._locked():
        first = (signer.used.get(0) or {}).get("digest")  # None: a state restored with Signer.recover(), which cannot know
    if first != V.pop_digest(chain_id, account, V.POP_RECOVER, s["backupEpoch"], V.Key.wots(signer.key)).hex() and (first or not s["backupEpoch"]):
        return                                            # deployed or rotated in, not by the last recovery
    a = asked(signer)
    out = ("Whoever has that backup key can start a recovery and take the account. This key commands it now: call again with lost_backup=True, "
           "then move everything to a new account at once. The new key can veto his recoveries twice, not a third time")
    if a is None or a.backup_epoch + 1 != s["backupEpoch"]:
        raise Refuse("a recovery installed this key" + ("" if first else ", or may have,") + " and nothing stored beside the signer says which backup key was asked for. Compare "
                     f"the account's backup root {s['backupRoot']:#x} with your recovery sheet. If it is yours: lost_backup=True. If not: " + out)
    if (b32(s["backupRoot"]), s["backupVerifier"]) != (a.backup_root, int(a.backup_verifier, 16)):
        raise Refuse(f"the recovery is finished and your new key is in, but the account's backup key (root {s['backupRoot']:#x}) is NOT the "
                     "one you asked for: somebody who had the old backup key put his own into a copy of your recovery. " + out)


def adopt(signer, ledger, urls: list, chain_id: int, account: str, code_hash: str, rpc=ACC.rpc, *, lost_backup: bool = False) -> int:
    """Binds the signer to the account's current epoch, once the chain shows its key there: after the accepted
    deployment, after a rotation, after a finalized recovery. Returns the epoch. Every RPC must answer. After a recovery the
    backup key must be the one that recover() asked for too; `lost_backup`: the owner has read that it is not, and needs the
    new key all the same, to move out."""
    s, _, up = _look(urls, account, rpc)
    if len(up) != len(urls):
        raise Refuse(f"every RPC must answer here, and {', '.join(_name(u) for u in urls if u not in up)} does not: wait, or leave it out")
    if s["chainId"] != chain_id or s["codeHash"] != _code(code_hash):
        raise Refuse("wrong chain, or the account's code is not the accepted one")
    if s["verifier"] or b32(s["root"]) != signer.key.root or b32(s["pubSeed"]) != signer.key.pub_seed or s["H"] != signer.key.h:
        raise Refuse("this key is not (yet) the account's everyday key")
    if not lost_backup:
        _backup_fits(signer, s, chain_id, account)
    signer.bind(chain_id, account, ledger=ledger, epoch=s["epoch"], entry_point=f"0x{s['entryPoint']:040x}")
    return s["epoch"]


def _saved(new, saved, chain_id: int = None) -> str:
    """Proof that the key of `new` can be opened again after this process: the file, read from disk now, decrypts under the
    passphrase given now to exactly this key's secret. Returns a warning, or "". Refuse otherwise.
    It does NOT show that the owner will know the passphrase next month, nor that the key works on another computer:
    that also needs the ledger, the mark and the reserve."""
    again = "Nothing was signed. Mend the file or the passphrase and call again with the SAME signer"
    if saved == THROWAWAY:
        if chain_id != 31337:
            raise Refuse("a new key that may be lost is for a local test chain only: save it, and give saved=(key file, passphrase)")
        return ""
    if not (isinstance(saved, tuple) and len(saved) == 2 and all(isinstance(x, str) for x in saved)):
        raise Refuse("the new everyday key is not saved: if this program ends, the account could be locked for good. First "
                     "keyfile.save_key(new.key, path, passphrase), then saved=(path, passphrase)")
    path, passphrase = saved
    if os.path.realpath(path) == os.path.realpath(new.path):
        raise Refuse(f"{path} is the signer's state, which does not hold the key: save the key with keyfile.save_key()")
    try:
        head, secret = (getattr(KF, "read_everyday", None) or (lambda p, w: KF._read(p, w, "everyday", 64)))(path, passphrase)
        near = os.stat(path).st_dev == os.stat(new.path).st_dev
    except (KF.BadKeyFile, OSError) as e:
        raise Refuse(f"the new everyday key cannot be read back from {path}: {e}. {again}") from e
    k = new.key                                           # the head is not secret, so the secret itself must match too
    if not hmac.compare_digest(secret, k.sk_seed + k.pub_seed) or \
            (head.get("h"), head.get("joint"), head.get("root")) != (k.h, k.joint, k.root.hex()):
        raise Refuse(f"{path} holds another key, not the one to be installed. {again}")
    return f"{path} is on the same disk as the signer's state: keep a copy on another medium" if near else ""


def _new_key(new, s: dict, pop: bytes):
    """Refuses a new key that cannot be installed, before anything is signed with it. `pop`: what its leaf 0 will sign."""
    if new.key.h != s["H"]:
        raise Refuse(f"the new tree must have height {s['H']}")
    if new.key.joint:
        raise Refuse("a joint-salt key cannot sign its proof here: use an ordinary key")
    if b32(s["root"]) == new.key.root:
        raise Refuse("this is the current key")
    with new._locked():
        r0, nxt = new.used.get(0), new.next
    if nxt and (r0 is None or r0["purpose"] != "pop"):
        raise Refuse("the new key has already been used")
    if r0 and r0["digest"] not in (None, pop.hex()):
        raise Refuse("the new key has already signed for another step (a rotation or recovery of another epoch): make another key")


def _pop(new, digest: bytes) -> bytes:
    """The new key's proof of possession, on its leaf 0; the same proof again if asked again."""
    with new._locked():
        r0 = new.used.get(0)
    if r0 is None:
        new.allocate("pop")
    return V.wots_proof(*new.sign(0, digest))


def _both(pending, s: dict) -> int:
    """The first root of `pending` = (root, backup root), if exactly that recovery is pending. Refuse otherwise."""
    if not isinstance(pending, (tuple, list)) or len(pending) != 2:
        raise Refuse("name the recovery that is to be cancelled by both roots, as you saw them: pending=(root, backup root)")
    want, have = tuple(_root(x) for x in pending), (s["pendingRoot"], s["pendingBackupRoot"])
    if want != have:
        raise Refuse("no recovery is pending any more" if not have[0] else f"another recovery is pending than the one you named: root {have[0]:#x}, "
                     f"backup root {have[1]:#x}. If it is your own, do not cancel it")
    return want[0]


def _named(pending, s: dict, up: list, account: str, rpc) -> int:
    """The first root of the recovery that is to be cancelled. Both roots, or one that names it without doubt."""
    if isinstance(pending, (tuple, list)):
        return _both(pending, s)
    if s["pendingRoot"] and _root(pending) == s["pendingRoot"]:
        q = "0x" + (F.sel("cancelledPop(bytes32)") + b32(s["pendingRoot"])).hex()
        if any(ACC.word(_firm(rpc)(u, "eth_call", [{"to": account, "data": q}, "latest"])) for u in up):
            raise Refuse(f"a recovery with this root was cancelled before, so the one that is pending now may be your own. It names the backup root "
                         f"{s['pendingBackupRoot']:#x}: if that is yours, do NOT veto it. If it is not, give both roots: pending=(root, backup root)")
    return _root(pending)


def veto(signer, urls, chain_id, account, code_hash, pending, *, call_gas: int = VETO_GAS, ttl: int = MAX_TTL, rpc=ACC.rpc, **kw) -> Signed:
    """Cancels the pending recovery whose new root is `pending` (a number, or 0x… as in the alert); the second root is read
    from the chain. Better give both, (root, backup root): a thief's copy and the owner's own recovery can have the same first root.
    One alone is refused once a recovery with this root was cancelled before. Whoever started it still holds the backup key and can start again, and the third time cannot be
    vetoed: move to a new account. Good for a day by default: it can do nothing but cancel this one recovery."""
    seen = _look(urls, account, rpc)
    s, up = seen[0], seen[2]
    pending = _named(pending, s, up, account, rpc)
    return _operate(signer, seen, chain_id, account, code_hash, [(account, 0, _cancel(s))], pending=pending, call_gas=call_gas,
                    ttl=ttl, rpc=rpc, **kw)


def rotate(signer, new, ledger, urls, chain_id, account, code_hash, *, saved=None, pending=0, first: list = (), now: int, ttl: int = 600,
           rpc=ACC.rpc, **kw) -> Signed:
    """Installs the key of the signer `new`. `saved`: (key file, passphrase) of that key, opened and compared here on every
    call, or THROWAWAY. Works from a reserved leaf too, which is all that a signer restored with
    Signer.recover() has. A reserved leaf cannot sign a bare veto; with `pending` this vetoes that recovery AND rotates
    in one operation. `pending` names it as in veto(): better both roots. `first`: calls to make before (moving assets out); keep them few and certain, one failing undoes all.
    An escalated recovery cannot be vetoed and will replace the new key too: then only `first` helps, and is required.
    If an interrupted call left a reserved leaf that signs a bare rotation only, that is what it is used for, and `note` says
    what the new key must do at once.
    adopt(new, …) once it has landed."""
    note = _saved(new, saved, chain_id)
    code_hash = _code(code_hash)
    seen = _look(urls, account, rpc)
    s = seen[0]
    pending = _named(pending, s, seen[2], account, rpc) if pending else 0
    with signer._locked():
        held = _held(signer, s["nonce"]) if signer.next > signer.first_reserved else None
        died = not first and _bare(signer, s["nonce"], kw.get("also", False), kw.get("replaces"))
    _fits(signer, seen, chain_id, account, code_hash, now, ttl, pending)
    alone = died or held and held["purpose"] == "rotate"  # this leaf signs one bare rotate() and nothing else (SIGNER-SPEC 4.2)
    if alone and first:
        raise Refuse(f"reserved leaf {signer.next - 1} was taken for a rotation alone: call without first=, then adopt() and move the "
                     "assets with the new key")
    if alone and pending:
        note = (note + _then(s)).strip()
    if s["escalated"] and not first and not alone:
        raise Refuse("this recovery is escalated: a rotation cannot stop it, and it will replace the new key as well. Give the calls "
                     "that move the assets out in first=, before readyAt")
    k = V.Key.wots(new.key)
    m = V.pop_digest(chain_id, account, V.POP_ROTATE, s["epoch"] + 1, k)
    _new_key(new, s, m)
    before = list(first) + ([(account, 0, _cancel(s))] if pending and not s["escalated"] and not alone else [])
    calls = lambda pop: before + [(account, 0, V.rotate_data(k, pop))]  # noqa: E731

    def final():
        new.bind(chain_id, account, ledger=ledger)        # its epoch is set by adopt()
        return calls(_pop(new, m))
    return _operate(signer, seen, chain_id, account, code_hash, calls(b"\xff" * 32 * (1 + 64 + s["H"])), pending=pending, now=now, ttl=ttl,
                    rpc=rpc, purpose=held["purpose"] if held else "rescue" if before else "rotate", final=final, note=note, **kw)


class Foreign(NamedTuple):
    """An operation that the chain has executed and this folder has not signed."""
    leaf: int
    target: Optional[str]                                 # None: a UserOperation sent in a way this tool cannot read. Look at `tx`
    value: Optional[int]
    tx: str


class Folder(NamedTuple):
    """What last_rotation() needs of a signer that does not open any more, because last_rotation() has begun."""
    key: object
    path: str
    high_water: object


def foreign(signer, urls: list, *, since: int, step: int = 5000, rpc=ACC.rpc) -> list:
    """[Foreign, …] by leaf: what the chain has executed in this epoch on leaves this folder never signed, from two servers
    that agree. `since`: the block of the deployment, or any block before the last rotation. One that is too late is refused; in
    epoch 0 the servers must show that there was no account just before it (or give 0). `step`: blocks
    per question; many servers allow few. A Folder will do once last_rotation() has begun. Not listed: another message on a leaf that this folder has signed too."""
    account, mine = _own(signer)
    return _foreign(mine, account, _look(urls, account, rpc), since, step, rpc)


def _own(signer) -> tuple:
    """(account, the leaves this folder has signed): from the signer's state, or, once last_rotation() has begun, from what it
    wrote down before the old state was closed."""
    path = os.path.realpath(signer.path).removesuffix(LAST) + LAST
    if os.path.exists(path) or os.path.exists(path + ".pending"):
        try:
            d = _stored(Folder(signer.key, path, None), BEGUN)
        except (OSError, ValueError) as e:
            raise Refuse(f"{path} was not made by last_rotation(): nothing shows what this folder has signed." + OVER) from e
        return d["account"], set(d["mine"])
    if isinstance(signer, Folder):
        raise Refuse("no last rotation was begun here: give the signer itself")
    with signer._locked():
        if not signer.binding:
            raise Refuse("the key is not bound to an account")
        return signer.binding["account"], {x for x, q in signer.used.items() if q["digest"] is not None}


def _inner(tx: dict, account: str, nonce: int) -> tuple:
    """(target, value) of the UserOperation of `account` with this nonce, if the transaction is a plain handleOps()."""
    data = ACC.hx(tx["input"])
    if (tx["to"] or "").lower() != EP or data[:4] != F.sel(f"handleOps({A.USEROP_T}[],address)"):
        return None, None
    for u in decode([f"{A.USEROP_T}[]", "address"], data[4:])[0]:
        if u[0].lower() == account.lower() and u[1] == nonce:
            return decode(["address", "uint256", "uint256", "bytes"], u[3][4:])[:2]
    return None, None


def _executed(u: str, account: str, s: dict, since: int, step: int, rpc) -> list:
    """Every operation of this epoch below the account's leaf counter, as the server `u` shows it."""
    end, w, me = ACC.word(rpc(u, "eth_blockNumber", [])), ACC.word, "0x" + account[2:].lower().rjust(64, "0")

    def logs(address, topics):
        out = []
        for a in range(since, end + 1, step):
            out += rpc(u, "eth_getLogs", [{"address": address, "topics": topics, "fromBlock": hex(a), "toBlock": hex(min(a + step - 1, end))}])
        return sorted(out, key=lambda g: (w(g["blockNumber"]), w(g["logIndex"])))

    epoch, begin = "0x" + b32(s["epoch"]).hex(), None
    at = lambda g: (w(g["blockNumber"]), w(g["logIndex"]))  # noqa: E731
    if not s["epoch"] and since and rpc(u, "eth_getCode", [account, hex(since - 1)]) != "0x":
        raise Refuse(f"{_name(u)}: the account was there before block {since}, so operations may be missing: give the block of the deployment")
    if s["epoch"]:
        begin = (logs(account, [ROTATED, epoch]) or [None])[-1]
        if not begin:
            raise Refuse(f"{_name(u)} shows no start of epoch {s['epoch']} after block {since}: give an earlier since=")
    out = [Foreign(w(g["topics"][2]), "0x" + g["topics"][3][-40:].lower(), decode(["uint256", "bool"], ACC.hx(g["data"]))[0], g["transactionHash"])
           for g in logs(account, [EXECUTED, epoch])]
    for g in logs(EP, [USEROP, None, me]):
        # a rotation through ERC-4337 reports itself after Rotated, with a leaf of the epoch before
        if begin and (at(g) < at(begin) or g["transactionHash"] == begin["transactionHash"]):
            continue
        nonce = decode(["uint256", "bool", "uint256", "uint256"], ACC.hx(g["data"]))[0]
        out.append(Foreign(nonce >> 64, *_inner(rpc(u, "eth_getTransactionByHash", [g["transactionHash"]]), account, nonce), g["transactionHash"]))
    return sorted((x for x in out if x.leaf < s["nonce"]), key=lambda x: x.leaf)


def _foreign(mine: set, account: str, seen: tuple, since: int, step: int, rpc) -> list:
    s, _, up = seen
    if type(since) is not int or since < 0 or type(step) is not int or step < 1:
        raise Refuse("since= is a block number, step= a number of blocks")

    def one(u):
        try:
            return _executed(u, account, s, since, step, rpc)
        except (Refuse, *SILENT):
            raise
        except Exception as e:  # noqa: BLE001
            raise Refuse(f"{_name(u)} does not show the account's history ({type(e).__name__}: {str(e)[:200]}). Try a smaller step=, or another server") from e
    got, silent = _ask_all(up, one)
    if not _speaking(got, silent):
        raise Refuse("two different servers must show the account's history")
    ops = got[0][1]
    if any(x != ops for _, x in got):
        raise Refuse("the RPCs disagree on what the account has executed: " + "; ".join(
            f"{_name(u)} shows {len(x)} operations, leaves {[q.leaf for q in x][-8:]}" for u, x in got) + ". Ask again. If it stays so, find out which one "
            "is wrong, and leave it out")
    if s["nonce"] > (1 if s["epoch"] else 0) and (not ops or ops[-1].leaf != s["nonce"] - 1):
        raise Refuse(f"the history is incomplete: leaf {s['nonce'] - 1} was used and no operation shows it. Give an earlier since=")
    return [x for x in ops if x.leaf not in mine]


BEGUN = "begun"                                            # the file of _own() ends in this instead of a leaf
DONE = "After it has landed: adopt(), then take back what the thief approved."
OVER = " This key is finished: start the recovery with the backup key now."


def _denied(found: list, denied) -> None:
    try:
        said = sorted(Foreign(*x) for x in denied)
    except TypeError:
        said = None
    if not found or said != sorted(found):
        raise Refuse(f"denied= must name exactly the operations that the owner did not sign, as foreign() lists them now: {found}")


def _still(s: dict, signer, top: int) -> None:
    if s["epoch"] != (signer.binding or {}).get("epoch"):
        raise Refuse(f"the account is in epoch {s['epoch']}: the thief has changed the key already." + OVER)
    if s["nonce"] > top:
        raise Refuse(f"the top leaf {top} was used on the chain." + OVER)


def _proven(signer, seen: tuple, ledger, chain_id, account, code_hash, denied, now: int, since: int, step: int, last: str, rpc) -> None:
    """The conditions of SIGNER-SPEC 5.1a that a program can see. Changes nothing."""
    s, key, top = seen[0], signer.key, (1 << signer.key.h) - 1
    try:
        with signer._locked():                            # also: the state is the one that the mark knows
            pass
    except PQ.StateLost as e:
        raise Refuse(f"this folder is not the current one of this key: {e}") from e
    entry = ledger.exact(key)
    if not entry or ledger.retired(key) or entry.get("reserve") != signer.reserve or ledger.binding(key) != signer.binding:
        raise Refuse("the ledger and the signer's state do not fit each other: this is not the folder that was always used." + OVER)
    k, floor = ledger.recovery_floor(key)
    if signer.mode != "normal" or (k and ledger.last_recovery(key).get("path") != last):
        raise Refuse("this key was restored with Signer.recover() before: the folder is not the original." + OVER)
    _still(s, signer, top)
    if max(signer.next, floor, signer.high_water.get(ledger.fingerprint(key))["next"]) > top:
        raise Refuse(f"the top leaf {top} was handed out before, and may have signed." + OVER)
    _fits(signer, seen, chain_id, account, code_hash, now, MAX_TTL, s["pendingRoot"], stolen=True)
    _denied(_foreign(_own(signer)[1], account, seen, since, step, rpc), denied)


def _take_over(signer, ledger, nonce: int, last: str):
    """The signer of the top leaf and of nothing else. From here on the old state file never opens again. Signer.recover() gives
    the lowest reserved leaf left, so the ones below the top are given up first, in the ledger. If the program dies after
    the ledger has the top leaf and before the new state is on the disk, that leaf is lost, and unsigned."""
    key, top = signer.key, (1 << signer.key.h) - 1
    account, mine = _own(signer)
    _store(Folder(key, last, None), BEGUN, {"leaf": BEGUN, "account": account, "mine": sorted(mine)})
    k, floor = ledger.recovery_floor(key)
    if max(signer.first_reserved + k, floor, signer.next) < top:
        ledger.start_recovery(key, signer.reserve, lambda *_: top - 1, last)
    one = PQ.Signer.recover(key, last, nonce, signer.reserve, ledger=ledger, high_water=signer.high_water)
    if one.next != top:
        raise Refuse(f"Signer.recover() gave leaf {one.next}, not the top leaf {top}: nothing was signed." + OVER)
    return one


def last_rotation(signer, new, ledger, urls, chain_id, account, code_hash, *, saved, denied, now: int, since: int, step: int = 5000,
                  rpc=ACC.rpc) -> Signed:
    """SIGNER-SPEC 5.1a: a thief has the everyday key and has used it. The one last message of that key: a bare rotate() to
    the key of `new`, on the top leaf, good for 24 hours. Then the key is retired. `denied`: what foreign() lists, after the
    owner has said of each one "not mine". The program cannot see, and the caller must ask: that this folder was never
    restored or copied, and that no second one signs elsewhere. If any of it is unclear, use recover().

    Called again, it goes on where it died, or returns the same bytes; it never signs another message. The old state does not
    open then: give Folder(key, path of the old state, mark) as `signer`. Send only these bytes, with any fee, by any way.
    WouldFail (its .signed has the bytes), a deadline that has passed, or landed() saying FAILED INSIDE: recover() at once.
    After it has landed: adopt(new, …), veto a recovery that is not the owner's, take back what the thief approved."""
    key, path = signer.key, os.path.realpath(signer.path).removesuffix(LAST)
    top, last = (1 << key.h) - 1, Folder(key, path + LAST, signer.high_water)
    with _alone(Folder(key, path, signer.high_water)):
        d = _stored(last, top) if os.path.exists(_file(last, top)) else None
        if not d or "plan" in d:
            d = _last_signed(signer, new, ledger, urls, chain_id, account, code_hash, saved, denied, now, since, step, rpc, last)
        if new.key.root.hex() not in d["data"]:
            raise Refuse("the last message of this key installs another key than this one: give the signer it was made with")
        ledger.retire(key, "stolen: its last rotation is signed (SIGNER-SPEC 5.1a)", signer.high_water)
    x = Signed(**{**d, "data": bytes.fromhex(d["data"])})
    try:                                                  # as things are now: a recovery may have come or gone since it was signed
        s = _look(urls, account, rpc)[0]
        now_ = _then(s) if s["pendingRoot"] else ""
    except Refuse as e:
        now_ = f" Whether a recovery is pending could not be seen just now ({e}): look again."
    x.note = x.note.partition(DONE)[0] + DONE + now_
    try:
        return check(x, urls, rpc)
    except WouldFail as e:
        out = WouldFail(f"the last rotation: {str(e).split(' (reserved leaf')[0]}. Never sign it again. The same bytes may be sent until "
                        f"{x.valid_until} (Unix time), but do not wait for that." + OVER)
        out.leaf, out.signed = top, x
        raise out from e


def _last_signed(signer, new, ledger, urls, chain_id, account, code_hash, saved, denied, now, since, step, rpc, last: Folder) -> dict:
    """Signs the last rotation, or finishes one that died, and returns what is on the disk then."""
    top = (1 << last.key.h) - 1
    one = None
    if os.path.exists(last.path) or os.path.exists(last.path + ".pending"):
        try:
            one = PQ.Signer(last.key, last.path, high_water=last.high_water)
        except PQ.StateLost as e:
            raise Refuse(f"the last rotation was begun and cannot go on: {e}." + OVER) from e
        if one.mode != "recovery" or one.limit != top:
            raise Refuse(f"{last.path} is not the state of the top leaf: last_rotation() did not make it. Nothing was signed." + OVER)
        q = one.used.get(top) or {}
        if q.get("burned"):
            raise Refuse(f"the top leaf {top} is burned." + OVER)
        if q.get("digest") is not None:                   # signed, not stored
            load(one, top)
            return _stored(one, top)
    note = _saved(new, saved, chain_id)
    code_hash = _code(code_hash)
    seen = _look(urls, account, rpc)
    s = seen[0]
    if one is None:
        if isinstance(signer, Folder):
            _own(signer)                                  # refuses
        _proven(signer, seen, ledger, chain_id, account, code_hash, denied, now, since, step, last.path, rpc)
    else:
        _still(s, one, top)
        _denied(_foreign(_own(last)[1], account, seen, since, step, rpc), denied)
    k = V.Key.wots(new.key)
    m = V.pop_digest(chain_id, account, V.POP_ROTATE, s["epoch"] + 1, k)
    _new_key(new, s, m)
    if one is None:
        one = _take_over(signer, ledger, s["nonce"], last.path)

    def final():
        new.bind(chain_id, account, ledger=ledger)        # its epoch is set by adopt()
        return [(account, 0, V.rotate_data(k, _pop(new, m)))]
    note = (note + " " + DONE).strip()
    with _alone(one):
        _signed(one, seen, chain_id, account, code_hash, [(account, 0, V.rotate_data(k, b"\xff" * 32 * (1 + 64 + s["H"])))], now, MAX_TTL, None,
                s["pendingRoot"], None, False, None, rpc, "rotate", final, note)
    return _stored(one, top)


def recover(seed: bytes, new, ledger, urls, chain_id, account, code_hash, *, new_backup, new_backup_seed: bytes = None, everyday=None,
            pending=None, escalate: bool = False, replaces: int = None, also: bool = False, now: int, saved=None, ttl: int = 3600,
            rpc=ACC.rpc) -> Signed:
    """Starts a recovery with the backup key, when the everyday key or its state is lost, or when the backup key is stolen. It takes
    effect after recoveryDelay: then anyone sends finalize(), and adopt(new, …). Until then the old key still commands the account.
    `saved`: (key file, passphrase) of the new key, as in rotate(): the wait is days, and only the file survives it.
    Asked again before the deadline, use the SAME `new`: with another one, two recoveries are out and either can land. `new_backup`: the index of the next backup key
    (higher than any used before; it is in the result, write it down), or NO_BACKUP to end up with none: then the key file
    is the only way in. Never use the old signer again.

    The backup key is STOLEN and the everyday key is not: give `new_backup_seed`, a new random seed that is already on the recovery
    sheet; new_backup is an index in that one. With nothing pending this is the same recovery. If the thief's own is pending, give
    `everyday` (the signer of the everyday key) and `pending`, both roots of his as the alert showed them: the result is ONE operation of that key, which cancels his and
    starts this one (kind "direct"; `replaces`, `also` as in prepare()). It uses up a veto. If it is the second one, this recovery comes
    out escalated: three times the delay, and nobody can cancel it; escalate=True says that the owner knows.
    Once it is pending do not veto it: that is a veto too, and the thief's next recovery could not be stopped.
    Whether it is really yours that is pending: whose(new, look(…)[0])."""
    note = _saved(new, saved, chain_id)
    _openssl()
    seen = _look(urls, account, rpc)
    s, live, up = seen
    if s["chainId"] != chain_id or s["codeHash"] != _code(code_hash):
        raise Refuse("wrong chain, or the account's code is not the accepted one")
    if s["backupNonce"] >= 1 << 64:
        raise Refuse("the last sequence of the backup key was used: nobody can start a recovery any more, and this account has no backup key for "
                     "good. " + ("veto() alone still cancels the pending one. " if s["pendingRoot"] and not s["escalated"] else "") +
                     "The everyday key and the address stay yours: move to a new account in your own time")
    if pending is not None:
        _both(pending, s)
    evict = _pending_allows(whose(new, s), s, everyday, new_backup_seed, new_backup, escalate, pending)
    if _late(up, live, now):
        raise Refuse(f"the chain's time and this machine's differ: a stalled RPC, or a wrong clock ({_late(up, live, now)})")
    if not (type(ttl) is int and MIN_TTL <= ttl <= MAX_TTL):
        raise Refuse("the lifetime must be 6 minutes to 1 day")
    until = max(now, *(t for t, _ in live)) + ttl
    if evict:
        _fits(everyday, seen, chain_id, account, _code(code_hash), now, ttl, s["pendingRoot"])
        early = _vetoes_out(everyday, s["nonce"]) if also and escalate is not True else []
        if early:
            raise Refuse(f"leaf {early[0]} signed a veto that can still land first. Then your own recovery could come out ESCALATED: three times the "
                         f"delay, and nobody can cancel it. Give replaces={early[0]} instead of also=True, or escalate=True if you want that")
    x = _recovery(seed, new, ledger, s, live, chain_id, account, new_backup, new_backup_seed, until, evict, note)
    if not evict:
        if s["vetoes"] >= 2:
            x.note = (x.note + " After two vetoes this recovery is escalated: three times the delay, and nobody can cancel it").strip()
        return check(_keep(x, new), up, rpc)
    _would_start(up, account, s, x.data, _firm(rpc))
    _keep(x, new)                                         # adopt() and whose() compare with this
    with everyday._locked():
        held = _held(everyday, s["nonce"])
    purpose = held["purpose"] if held and held["purpose"] != "rotate" else "rescue" if everyday.next >= everyday.first_reserved else "op"
    say = "Cancels the pending recovery and starts yours. Once it has landed do not veto it: ask whose(), wait, finalize(), adopt()." + (
        " It comes out escalated: three times the delay, and nobody can cancel it." if s["vetoes"] else "")
    out = _operate(everyday, seen, chain_id, account, code_hash, [(account, 0, _cancel(s)), (account, 0, x.data)], now=now, ttl=ttl,
                   call_gas=EVICT_GAS, pending=s["pendingRoot"], replaces=replaces, also=also, rpc=rpc, purpose=purpose, note=(note + " " + say).strip())
    out.new_backup = new_backup
    return out


def _vetoes_out(signer, nonce: int) -> list:
    """The leaves that signed a veto, alone or with other calls, which can still land. One whose file cannot be read counts."""
    out = []
    for x in _unsettled(signer, nonce):
        try:
            d = _stored(signer, x)
            if CANCEL.hex() in d.get("plan", d)["data"]:
                out.append(x)
        except (OSError, ValueError):
            out.append(x)
    return out


def _pending_allows(w: str, s: dict, everyday, new_seed, new_backup, escalate: bool, pending) -> bool:
    """False: nothing is pending. True: somebody else's recovery is, and the everyday key can cancel it. Refuse otherwise."""
    if w == "none":
        if s["vetoes"] >= 2 and escalate is not True:
            raise Refuse(f"two vetoes were used, so this recovery comes out ESCALATED: {3 * s['recoveryDelay'] / 86400:g} days instead of "
                         f"{s['recoveryDelay'] / 86400:g}, and nobody can cancel it, you included. If you want that: escalate=True")
        return False
    if w == "mine":
        raise Refuse("a recovery is pending already: it is this one, with the backup key you asked for")
    if everyday is None:
        raise Refuse("a recovery is pending already: " + _spliced(w, s) if w != "other" else "a recovery is pending already"
                     f", to root {s['pendingRoot']:#x}, ready at {s['readyAt']} (Unix time). The account takes no second one while it is "
                     "pending. If you started it with another signer, wait and go on with that one. If it is not yours, only the everyday key "
                     "can act: with its key file, Signer.recover() and then rotate(pending=…" +
                     (", first=…) to move the assets out, since this one cannot be vetoed" if s["escalated"] else ") veto it") +
                     ". Without that file this tool can do nothing")
    if s["escalated"]:
        raise Refuse("the pending recovery is escalated: nobody can cancel it. Move the assets out with the everyday key before "
                     f"{s['readyAt']} (Unix time): prepare(…, pending=…)")
    _both(pending, s)                                     # it may be the owner's own, made with another signer
    if new_seed is None and new_backup != NO_BACKUP:
        raise Refuse("somebody else started a recovery, so he has the backup key: the next one must come from a new seed, new_backup_seed=…")
    if s["vetoes"] and escalate is not True:
        raise Refuse("one veto was used already, and this operation uses the second: your own recovery would come out ESCALATED. It takes "
                     f"{3 * s['recoveryDelay'] / 86400:g} days instead of {s['recoveryDelay'] / 86400:g}, and nobody can cancel it, you included. "
                     "If you want that: escalate=True. If not: veto() alone, and move to a new account; the thief's next one cannot be vetoed")
    return True


def _recovery(seed, new, ledger, s: dict, live: list, chain_id, account, new_backup, new_seed, until: int, evict: bool, note: str) -> Signed:
    """The signed initiateRecovery() of the backup key. For `evict` it outlives the operation that carries it, and one that is still
    good is taken again, so that a call that died is finished as the same operation."""
    ver = f"0x{s['backupVerifier']:040x}"
    i = B.find_index(seed, ver, b32(s["backupRoot"]), MAX_INDEX)
    if i is None:
        raise Refuse(f"this seed does not hold the account's backup key at index 0 to {MAX_INDEX - 1}. KEEP THE SEED: a copying mistake, another "
                     "index or derivation, or the wrong account or chain looks the same. Compare the public key on your recovery "
                     "sheet: docs/BACKUP-SEED-zh.md, section 2")
    if new_seed is not None and (not isinstance(new_seed, bytes) or len(new_seed) != 32 or hmac.compare_digest(new_seed, seed) or new_backup == NO_BACKUP):
        raise Refuse("new_backup_seed must be 32 new random bytes, not the seed that was stolen, and new_backup an index in it")
    low = i if new_seed is None else -1
    if new_backup != NO_BACKUP and (type(new_backup) is not int or not low < new_backup < MAX_INDEX):
        raise Refuse(f"the next backup key's index must be above {low} and below {MAX_INDEX}, or say NO_BACKUP")
    be = s["backupEpoch"] + 1
    k, nb, nb_pop = V.Key.wots(new.key), V.Key(V.ZERO, bytes(32), bytes(32)), b""
    m = V.pop_digest(chain_id, account, V.POP_RECOVER, be, k)
    _new_key(new, s, m)
    if new_backup != NO_BACKUP:
        nsk, npk = B.derive(new_seed or seed, new_backup)
        nb = V.Key.ext(ver, npk)
    old = asked(new)
    d = _stored(new, None) if old else None
    if old and (old.backup_epoch != s["backupEpoch"] or d["expect"][1] < s["backupNonce"]):
        old = None                                        # it can never land any more
    if old and old.valid_until >= min(t for t, _ in live) and old.backup_root != nb.root:
        raise Refuse("this new key was already sent out in a recovery that names another next backup key, and it can still land. Ask for the same "
                     f"one again, or wait until {old.valid_until} (Unix time)")
    if evict and old and old.valid_until >= until and old.backup_root == nb.root and d["expect"][1] == s["backupNonce"]:
        return Signed(**{**d, "data": bytes.fromhex(d["data"])})
    new.bind(chain_id, account, ledger=ledger)            # its epoch is set by adopt()
    if new_backup != NO_BACKUP:
        nb_pop = V.ext_proof(npk, B.sign_checked(nsk, V.pop_digest(chain_id, account, V.POP_NEW_BACKUP, be, nb)))
    op = V.RecoveryOp(chain_id, account, s["backupEpoch"], s["backupNonce"], until + (MAX_TTL if evict else 0), k, nb, ver)
    sk, pk = B.derive(seed, i)
    data = op.calldata(V.ext_proof(pk, B.sign_checked(sk, op.digest())), _pop(new, m), nb_pop)
    return Signed("recovery", account, account, data, 6_000_000, None, s["epoch"], op.valid_until,
                  [op.backup_epoch, op.leaf, (op.k.root + op.nb.root).hex()], op, new_backup=new_backup, note=note)


def _would_start(urls: list, account: str, s: dict, data: bytes, rpc) -> None:
    """Before the everyday key signs: would the recovery inside work once the pending one is cancelled, with the gas it will get?
    The servers run it on a state where nothing is pending; one that cannot do that stops the operation."""
    slot = "0x" + b32(PENDING_SLOT).hex()
    for u in urls:
        if ACC.word(rpc(u, "eth_getStorageAt", [account, slot, "latest"])) != s["pendingRoot"]:
            raise Refuse(f"{_name(u)}: the pending recovery changed, or this account keeps it elsewhere: ask again")
        r, no = _ask(rpc, u, "eth_call", [{"from": ANYONE, "to": account, "data": "0x" + data.hex(), "gas": hex(EVICT_GAS * 63 // 64 - VETO_GAS)},
                                          "latest", {account: {"stateDiff": {slot: "0x" + "00" * 32}}}])
        if no or r != "0x":
            raise Refuse(f"your recovery would fail inside this operation and the leaf would be lost ({_name(u)}: {no or r}). Nothing was signed with "
                         "the everyday key. A server that cannot simulate a changed state answers like this too: try another")


def finalize(new, urls: list, chain_id: int, account: str, code_hash: str, rpc=ACC.rpc) -> bytes:
    """The data that anyone may send to the account now, to finish the recovery that installs the key of `new`. Refuse if the
    pending one is not exactly what recover() asked for, both keys, or if its time has not come."""
    s, live, _ = _look(urls, account, rpc)
    if s["chainId"] != chain_id or s["codeHash"] != _code(code_hash):
        raise Refuse("wrong chain, or the account's code is not the accepted one")
    w = whose(new, s)
    if w != "mine":
        raise Refuse("no recovery is pending" if w == "none" else "the pending recovery is not yours: do not finalize it" if w == "other" else _spliced(w, s))
    if min(t for t, _ in live) < s["readyAt"]:
        raise Refuse(f"not before {s['readyAt']} (Unix time)")
    return finalize_data()


def finalize_data() -> bytes:
    """The bare call. It names no recovery and finishes whichever is pending: ask finalize(), which looks first."""
    return F.sel("finalizeRecovery()")


if __name__ == "__main__":
    print("NOTHING WAS DONE. This file is a library; the commands are in scripts/owner.py", file=sys.stderr)
    sys.exit(2)
