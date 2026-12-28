"""Encoding helpers for PqAccount8141 (src/PqAccount8141.sol): the EIP-8141 frame-transaction entry point of
PqAccount v6. `encoded()` is the ABI form for the forge emulator; `wire()` is the real type-0x06 transaction, run on a
local Geth hegota-devnet-1 (scripts/p8141_hegota.py). Design: docs/P1-2-8141-zh.md. NOT covered by the self-review."""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import List, Optional

import rlp
from eth_abi import encode
from eth_hash.auto import keccak

from . import fork as F

DEFAULT, VERIFY, SENDER, PROOF = 0, 1, 2, 3
APPROVE_PAYMENT, APPROVE_EXECUTION, APPROVE_BOTH, ATOMIC = 1, 2, 3, 4
EXPIRY_VERIFIER = "0x81413f0cF12e9b6a49B1D0439E081c577D57FfFf"
# Execution limit of the expiry frame: cold access of its target is charged inside the frame (3,000 under EIP-8038)
# plus ~51 gas of verifier bytecode; 3,200 leaves a little room. The verifier is NOT a predeploy (EIP-8141: "it is
# not installed by the protocol at activation"): check eth_getCode on each chain before relying on it.
EXPIRY_GAS = 3_200
MARK_GAS = 30_000
# The public pool caps the SUM of the execution limits of the validation prefix (expiry frame + verify frame) at 100,000.
MAX_VERIFY_GAS = 100_000
MAX_VERIFY_STATE_GAS = 500_000                           # same rule, for the sum of the prefix's state limits
TX_MAX_GAS = 1 << 24                                     # EIP-7825, per transaction; state gas does not count
POOL_VERIFY_GAS = MAX_VERIFY_GAS - EXPIRY_GAS            # 96,800: the most our verify frame may declare
FRAME_T = "(uint8,uint8,address,uint64,uint64,uint256,bytes)"
TX_T = f"(address,uint256,uint256,uint256,uint256,{FRAME_T}[])"


@dataclass(frozen=True)
class Frame:
    mode: int
    flags: int
    target: str           # resolved target (the account itself for a null target)
    exec_limit: int
    state_limit: int = 0
    value: int = 0
    data: bytes = b""

    def t(self) -> tuple:
        return (self.mode, self.flags, self.target, self.exec_limit, self.state_limit, self.value, self.data)


@dataclass(frozen=True)
class FrameTx:
    sender: str
    nonce: int
    max_fee: int                     # total, in wei (8141 fee budget)
    max_priority_fee_per_gas: int
    frames: List[Frame]
    blob_count: int = 0

    def t(self) -> tuple:
        return (self.sender, self.nonce, self.max_fee, self.max_priority_fee_per_gas, self.blob_count,
                [f.t() for f in self.frames])

    def encoded(self) -> bytes:
        return encode([TX_T], [self.t()])


def frames_hash(frames: List[Frame], me: int) -> bytes:
    hs = b""
    for i, f in enumerate(frames):
        dh = b"\0" * 32 if i == me else keccak(f.data)
        hs += keccak(encode(["uint256"] * 6 + ["bytes32"], [f.mode, f.flags, int(f.target, 16), f.exec_limit,
                                                             f.state_limit, f.value, dh]))
    return keccak(hs)


def digest(cid: int, account: str, verifier: str, epoch: int, tx: FrameTx, me: int, leaf: int, fee_cap: int,
           prio_cap: int) -> bytes:
    return keccak(encode(["string", "uint256", "address", "address", "uint256", "uint256", "uint256", "uint256",
                          "uint256", "uint256", "uint256", "bytes32"],
                         ["TAPEOUT-PQ-8141-v1", cid, account, verifier, epoch, tx.nonce, leaf, fee_cap, prio_cap,
                          len(tx.frames), me, frames_hash(tx.frames, me)]))


def verify_data(leaf: int, fee_cap: int, prio_cap: int, proof: bytes) -> bytes:
    """Compact layout (P1-2): verifyFrame() ‖ leaf:8 ‖ maxFeeCap:16 ‖ maxPriorityFeeCap:16 ‖ proof."""
    assert leaf < 1 << 64 and fee_cap < 1 << 128 and prio_cap < 1 << 128
    return (F.sel("verifyFrame()") + leaf.to_bytes(8, "big") + fee_cap.to_bytes(16, "big")
            + prio_cap.to_bytes(16, "big") + proof)


def mark_data(leaf: int) -> bytes:
    return F.sel("markLeaf(uint256)") + encode(["uint256"], [leaf])


def self_relay(account: str, nonce: int, leaf: int, user: List[Frame], max_fee: int, prio: int,
               expiry: Optional[int], verify_gas: int = POOL_VERIFY_GAS) -> FrameTx:
    """[expiry_verify] [self_verify] [SENDER markLeaf(leaf)] [user frames…]. The deadline is required by the
    account (expiry=None builds a transaction it refuses, for tests). The verify frame's data is filled in later
    (it is excluded from the digest)."""
    fs = []
    if expiry is not None:
        fs.append(Frame(VERIFY, 0, EXPIRY_VERIFIER, EXPIRY_GAS, 0, 0, expiry.to_bytes(8, "big")))
    fs.append(Frame(VERIFY, APPROVE_BOTH, account, verify_gas))
    fs.append(Frame(SENDER, 0, account, MARK_GAS, 0, 0, mark_data(leaf)))
    return FrameTx(account, nonce, max_fee, prio, fs + list(user))


def me_of(tx: FrameTx, account: str) -> int:
    return next(i for i, f in enumerate(tx.frames) if f.mode == VERIFY and f.target.lower() == account.lower())


def with_verify_data(tx: FrameTx, me: int, data: bytes) -> FrameTx:
    fs = list(tx.frames)
    fs[me] = replace(fs[me], data=data)
    return replace(tx, frames=fs)


# ---- the real transaction (measured on Geth hegota-devnet-1 @137e737 and bnb-chain/bsc#3932 @abeb14c8e, 2026-12-24)

@dataclass(frozen=True)
class Rules:
    """What one client charges. verify_* are fitted on that client: see verify_gas_max."""
    tx_base: int
    state_gas: bool              # False: every frame must declare zero state gas, new storage is execution gas
    expiry_min: int              # what the expiry frame uses
    verify_base: int
    transfer: int                # a frame that sends value to somebody else
    verify_level: int = 297
    verify_frame: int = 371


# Geth hegota-devnet-1 and tests-hegota-devnet@v1.0.0: base 12,000; the EIP text says 9,000 since 2026-12-18
HEGOTA = Rules(12_000, True, 3_051, 80_500, 6_000)
# BSC draft PtolemyII (bnb-chain/bsc#3932 @abeb14c8e, before Amsterdam): a draft, no public activation proposed
BSC = Rules(21_000, False, 2_651, 80_500, 9_000)


def _frame_rlp(tx: FrameTx, f: Frame) -> list:
    # An empty target means the sender. Same resolved target, which is all the digest sees, for 20 bytes less.
    tgt = b"" if f.target.lower() == tx.sender.lower() else bytes.fromhex(f.target[2:])
    return [f.mode, f.flags, tgt, [f.exec_limit, f.state_limit], f.value, f.data]


def wire(tx: FrameTx, cid: int) -> bytes:
    """0x06 || rlp([chain_id, nonce_keys, nonce, sender, frames, [max_fee, max_priority_fee_per_gas], blob_hashes])."""
    if tx.blob_count:
        raise ValueError("the account refuses blobs")
    return b"\x06" + rlp.encode([cid, [], tx.nonce, bytes.fromhex(tx.sender[2:]), [_frame_rlp(tx, f) for f in tx.frames],
                                 [tx.max_fee, tx.max_priority_fee_per_gas], []])


def floor_gas(tx: FrameTx, rules: Rules = HEGOTA) -> int:
    """The calldata floor: what a light transaction pays (execution gas only; state gas comes on top)."""
    raw = b"".join(rlp.encode(_frame_rlp(tx, f)) for f in tx.frames)
    if rules.state_gas:
        return rules.tx_base + 64 * len(raw)
    return rules.tx_base + 40 * len(raw) - 30 * raw.count(0)     # 10 per token: 1 token for a zero byte, 4 otherwise


def intrinsic_gas(tx: FrameTx, rules: Rules = HEGOTA) -> int:
    """Charged before any frame runs. gasUsed = max(floor_gas, intrinsic_gas + execution gas of the frames - refund)
    + state gas (checked to the last unit on both clients)."""
    data = b"".join(f.data for f in tx.frames)
    moved = sum(1 for f in tx.frames if f.value and f.target.lower() != tx.sender.lower())
    return rules.tx_base + 475 * len(tx.frames) + rules.transfer * moved + 16 * len(data) - 12 * data.count(0)


def verify_gas_max(tx: FrameTx, h: int, rules: Rules = HEGOTA) -> int:
    """Upper bound on what verifyFrame of an inline WOTS+C key of height h uses, for ANY signature of this
    transaction: ask before signing, because a transaction the pool refuses has already spent its leaf. Fitted on the
    client and checked there on every run; valid for the native build of src/PqAccount8141.sol only.
    The signature moves the cost by 13.5 gas per odd digit (64 at most); a 1 bit in the leaf index saves 15."""
    me = me_of(tx, tx.sender)                                    # its own data is not hashed
    words = [(len(f.data) + 31) // 32 for i, f in enumerate(tx.frames) if f.data and i != me]
    big = max(words, default=0) + 80                             # memory the longest frame is copied to
    return (rules.verify_base + rules.verify_level * h + rules.verify_frame * len(tx.frames) + 9 * sum(words) + 3 * big
            + big * big // 512)


def fits_public_pool(tx: FrameTx, h: int, rules: Rules = HEGOTA) -> bool:
    """Shape and gas of the public pool's validation prefix, for the account's shape
    [expiry][verify][SENDER or DEFAULT ...] (that markLeaf is among them is not checked; self_relay puts it there). The gas rule is on DECLARED limits; the frame must also really run within
    them. Call it before signing. It does not look at balance, nonce, fees or the deadline."""
    fs = tx.frames
    if not 3 <= len(fs) <= 64 or tx.blob_count:
        return False
    e, v = fs[0], fs[1]
    return (e.mode == VERIFY and e.target.lower() == EXPIRY_VERIFIER.lower() and len(e.data) == 8
            and not (e.flags or e.value or e.state_limit) and e.exec_limit >= rules.expiry_min
            and v.mode == VERIFY and v.target.lower() == tx.sender.lower() and v.flags == APPROVE_BOTH and not v.value
            and all(f.mode in (DEFAULT, SENDER) for f in fs[2:])
            and e.exec_limit + v.exec_limit <= MAX_VERIFY_GAS and v.state_limit <= MAX_VERIFY_STATE_GAS
            and (rules.state_gas or not any(f.state_limit for f in fs))
            and verify_gas_max(tx, h, rules) <= v.exec_limit)


# ---- from a stateful signer: checks come before a leaf is taken

class PoolWouldRefuse(ValueError):
    """The transaction would not enter the public pool, or the account would refuse it. No leaf was allocated."""


@dataclass(frozen=True)
class FrameOp:
    """A frame transaction as the operation given to pq.pqsig.Signer.sign(op=): the signer recomputes the digest and
    compares chain, account and epoch with the key's binding. It has no call target, so a reserved leaf refuses it."""
    ABI = "8141"
    chain_id: int
    account: str
    epoch: int
    leaf: int
    tx: FrameTx
    fee_cap: int
    prio_cap: int
    verifier: str = "0x" + "00" * 20

    def digest(self) -> bytes:
        return digest(self.chain_id, self.account, self.verifier, self.epoch, self.tx, me_of(self.tx, self.account),
                      self.leaf, self.fee_cap, self.prio_cap)


def max_exec_gas(tx: FrameTx, rules: Rules = HEGOTA) -> int:
    return max(floor_gas(tx, rules), intrinsic_gas(tx, rules) + sum(f.exec_limit for f in tx.frames))


def max_gas(tx: FrameTx, rules: Rules = HEGOTA) -> int:
    """What max_fee must cover at the block's base fee: a transaction with less is invalid."""
    return max_exec_gas(tx, rules) + sum(f.state_limit for f in tx.frames)


def check_static(tx: FrameTx, cid: int, rules: Rules = HEGOTA) -> None:
    """The EIP's static validity rules (text of 2026-12-22) for the frames this module builds (no PROOF frames, no
    blobs), with both transaction gas caps. Raises PoolWouldRefuse. Types are strict: a float or a hex string in a
    field would otherwise fail only when the signed transaction is encoded."""
    def need(ok, what):
        if not ok:
            raise PoolWouldRefuse("invalid transaction: " + what)
    num = lambda x, bits: type(x) is int and 0 <= x < 1 << bits                             # noqa: E731
    def addr(a):
        try:
            return isinstance(a, str) and a[:2] == "0x" and len(a) == 42 and len(bytes.fromhex(a[2:])) == 20
        except ValueError:
            return False
    need(num(cid, 256) and num(tx.nonce, 64) and tx.nonce < (1 << 64) - 1, "chain id or nonce")
    need(num(tx.max_fee, 128) and num(tx.max_priority_fee_per_gas, 128), "fees")
    need(addr(tx.sender) and type(tx.blob_count) is int and tx.blob_count == 0, "sender or blobs")
    need(0 < len(tx.frames) <= 64, "number of frames")
    before = 0                                                   # flags of the previous frame
    for i, f in enumerate(tx.frames):
        at = f"frame {i}: "
        need(isinstance(f, Frame) and type(f.mode) is int and f.mode in (DEFAULT, VERIFY, SENDER), at + "mode")
        need(num(f.flags, 3), at + "flags")
        need(addr(f.target), at + "target")
        need(num(f.exec_limit, 64) and num(f.state_limit, 64), at + "gas limits")
        need(num(f.value, 256) and (f.mode == SENDER or f.value == 0), at + "value")
        need(isinstance(f.data, bytes), at + "data")
        need(not f.flags & APPROVE_EXECUTION or f.target.lower() == tx.sender.lower(), at + "approval for another target")
        if f.flags & ATOMIC:
            need(f.mode != VERIFY and i + 1 < len(tx.frames) and tx.frames[i + 1].mode != VERIFY, at + "atomic batch")
        need(not (f.flags | before) & ATOMIC or not f.flags & APPROVE_BOTH, at + "approval inside a batch")
        before = f.flags
    gas = max_exec_gas(tx, rules)
    need(gas <= TX_MAX_GAS, f"{gas} execution gas is over the transaction cap {TX_MAX_GAS}")
    need(gas + sum(f.state_limit for f in tx.frames) < 1 << 32, "total gas is over the transaction cap")


CALLS_T = "(address,uint256,bytes)[]"
NEW_SLOT_STATE_GAS = 97_920                              # EIP-8037; a rotate always writes at least one new slot


def check_calls(tx: FrameTx, rules: Rules = HEGOTA) -> List[bytes]:
    """Returns the call data of every rotate of the account, for check_saved. Refuses calls of the account to itself that are certain to fail: the leaf would be spent for nothing.
    finalizeRecovery in the account's own frame transaction (also inside multicall): send it from any other account.
    rotate with less state gas than its one certain new slot, where state gas exists. Self-only functions and
    finalizeRecovery in a DEFAULT frame, whose caller is not the account. What a call through ANOTHER
    contract does is not visible here: simulate the transaction for that.
    Also refuses a rotate, a cancelRecovery or a markLeaf (it voids signed operations) that shares its fate with code
    of somebody else, in one frame (nested multicalls included) or in one atomic batch. Before it, that code can use up the gas or the
    state gas it needs; after it, that code can fail, and multicall and a batch then undo everything. So the order
    does not help. A frame of its own does: it has its own limits and nobody else's failure undoes it.
    Also refuses those three with a value (they are not payable: certain to fail), and execute() of the account itself in
    any frame: it spends a second leaf, and does not revert when the call inside it fails."""
    from eth_abi import decode
    fin, multi, rot = F.sel("finalizeRecovery()"), F.sel(f"multicall({CALLS_T})"), F.sel("rotate((address,bytes32,bytes32),bytes)")
    keep = {rot, F.sel("cancelRecovery(bytes32,bytes32)"), F.sel("markLeaf(uint256)")}
    execute = F.sel("execute(uint256,uint256,uint256,address,uint256,uint256,bytes,bytes)")

    rots = []

    def look(data: bytes, value: int, state: int, fate: list, depth: int = 0) -> None:
        if data[:4] == execute:
            raise PoolWouldRefuse("execute() of the account in its own frame transaction spends a second leaf: make the call directly")
        if data[:4] in keep and value:
            raise PoolWouldRefuse("rotate, cancelRecovery and markLeaf take no value: the call would revert")
        if data[:4] == fin:
            raise PoolWouldRefuse("finalizeRecovery always reverts in the account's own frame transaction: send it from "
                                  "another account")
        if data[:4] == rot and rules.state_gas and state < NEW_SLOT_STATE_GAS:
            raise PoolWouldRefuse(f"rotate needs at least {NEW_SLOT_STATE_GAS} state gas, the frame has {state}")
        if data[:4] == rot:
            rots.append(data)
        if data[:4] == multi:
            if depth > 8:
                raise PoolWouldRefuse("multicall nested too deep to check")
            try:
                calls = decode([CALLS_T], data[4:])[0]
            except Exception as e:
                raise PoolWouldRefuse("multicall with unreadable arguments") from e
            for to, v, d in calls:
                if to.lower() == tx.sender.lower():
                    look(d, v, state, fate, depth + 1)
                else:
                    fate.append(False)
        elif data:                                               # what another function does is not known here
            fate.append(data[:4] in keep)
    selfonly = {fin, multi, rot, F.sel("markLeaf(uint256)"), F.sel("cancelRecovery(bytes32,bytes32)")}
    fate, batched = [], 0                                        # one entry per call: True must not be lost, False is not ours
    for f in tx.frames:
        if f.mode == DEFAULT and f.target.lower() == tx.sender.lower() and f.data[:4] in selfonly:
            raise PoolWouldRefuse("the account refuses this function from a DEFAULT frame")
        if not batched:
            fate = []
        if f.target.lower() != tx.sender.lower():
            fate.append(False)
        elif f.mode != VERIFY:
            look(f.data, f.value, f.state_limit, fate)
        if len(set(fate)) == 2:
            raise PoolWouldRefuse("a rotate, cancelRecovery or markLeaf together with a call to other code, which can make it fail "
                                  "or undo it: give it a frame of its own, outside any atomic batch")
        batched = f.flags & ATOMIC
    return rots


def check_saved(rots: List[bytes], saved) -> None:
    """SIGNER-SPEC 2.6c: every rotate in `rots` (from check_calls) must install a key that is proven saved. `saved` is
    (new key, path, passphrase): the everyday key file is read back now and must hold exactly that key. keyfile.THROWAWAY
    instead: the key may be lost (tests). A key behind an external verifier has no such file, so only THROWAWAY passes."""
    if not rots:
        return
    from eth_abi import decode
    from . import keyfile as KF
    if saved == KF.THROWAWAY:
        return
    if not (isinstance(saved, tuple) and len(saved) == 3 and all(isinstance(x, str) for x in saved[1:])):
        raise PoolWouldRefuse("the new everyday key is not saved: if this program ends, the account could be locked for good. First "
                              "keyfile.save_key(key, path, passphrase), then saved=(key, path, passphrase)")
    key, path, passphrase = saved
    try:
        for d in rots:
            verifier, root, pub_seed = decode(["(address,bytes32,bytes32)", "bytes"], d[4:])[0]
            if (int(verifier, 16), root, pub_seed) != (0, key.root, key.pub_seed):
                raise PoolWouldRefuse("the rotate installs another key than the one proven saved")
        KF.prove_saved(key, path, passphrase)
    except PoolWouldRefuse:
        raise
    except Exception as e:
        raise PoolWouldRefuse(f"the new everyday key cannot be read back from {path}: {e}. Nothing was signed") from e


def bump_fees(tx: FrameTx, max_fee: int, prio: int) -> FrameTx:
    """The same signed transaction with higher fees, to replace one that is stuck: no new leaf, no new signature.
    Only within the caps that were signed, and only if both fees rise by 10% or more (what Geth's pool asks of a
    replacement). Raises PoolWouldRefuse otherwise. Out of room under the caps: wait, or let the deadline pass."""
    d = tx.frames[me_of(tx, tx.sender)].data
    if len(d) < 44 or d[:4] != F.sel("verifyFrame()"):
        raise PoolWouldRefuse("not a signed frame transaction")
    fee_cap, prio_cap = int.from_bytes(d[12:28], "big"), int.from_bytes(d[28:44], "big")
    for what, new, old, cap in (("max_fee", max_fee, tx.max_fee, fee_cap), ("prio", prio, tx.max_priority_fee_per_gas, prio_cap)):
        if type(new) is not int or not 10 * new >= 11 * old or new <= old:
            raise PoolWouldRefuse(f"{what} must rise by at least 10% from {old}")
        if new > cap:
            raise PoolWouldRefuse(f"{what} {new} is above the signed cap {cap}")
    return replace(tx, max_fee=max_fee, max_priority_fee_per_gas=prio)


def sign_frame_tx(signer, cid: int, account: str, epoch: int, nonce: int, counter: int, user: List[Frame],
                  max_fee: int, prio: int, expiry: int, now: int, fee_cap: Optional[int] = None, prio_cap: Optional[int] = None,
                  *, rules: Rules, base_fee: int = 0, saved=None) -> FrameTx:
    """Checks, then takes the next leaf, then signs. The pool refuses a transaction AFTER its leaf was spent, so the
    arguments, the static rules, self-calls certain to fail or easily lost (check_calls), the pool's shape and gas rules, the key's binding and the leaf counter are checked
    first; those refusals raise PoolWouldRefuse and leave the signer untouched (a signer with only reserved leaves left
    raises its own ReserveOnly, also without taking one). The signer must be bound to chain and account; an epoch in the
    binding is compared if there is one. `nonce` is the account's protocol nonce, `counter` its leaf
    counter (nonce(), at least 1: leaf 0 is for the proof of possession), `now` the chain's time, `rules` the client's
    (HEGOTA or BSC; no default, because they differ), `base_fee` per gas, which max_fee must cover for the whole
    gas limit (0: not checked). NOT checked: balance, whether nonce and counter are current,
    whether the user's calls succeed, whether the account really holds this key. For fee bumps give
    fee_cap / prio_cap above the fees: the same signature then stays valid. `saved`: a transaction that rotates needs the
    proof that the new key is saved (check_saved). Only for the inline WOTS+C primary key; not
    for rotation from a reserved leaf (relay execute() for that)."""
    from . import account_v6 as V, pqsig as PQ
    user = list(user)                                            # it is read twice: a generator would be empty then
    fee_cap, prio_cap = max_fee if fee_cap is None else fee_cap, prio if prio_cap is None else prio_cap
    for what, x in (("epoch", epoch), ("counter", counter), ("max_fee", max_fee), ("prio", prio), ("expiry", expiry),
                    ("now", now), ("base_fee", base_fee), ("fee_cap", fee_cap), ("prio_cap", prio_cap)):
        if type(x) is not int or x < 0:
            raise PoolWouldRefuse(f"{what} must be a non-negative int, not {x!r}")
    if not isinstance(account, str):
        raise PoolWouldRefuse("account must be a 0x address")
    if signer.key.fmt != PQ.FMT:
        raise PoolWouldRefuse("format 7 keys: there is no v7 account for frame transactions yet")
    if signer.key.joint or signer.key.target != PQ.TARGET:
        raise PoolWouldRefuse("joint-salt keys and other digit sums are not supported here")
    if getattr(signer, "ext_verifier", None) is not None:
        raise PoolWouldRefuse("this tree is half of a combined key: the account would refuse a plain WOTS+C proof")
    with signer._locked():                                       # reads the state file again: another process may have
        b = getattr(signer, "binding", None)                     # signed since this object last looked
    if b is None:                                                # SIGNER-SPEC 7.7: the binding must be checked first
        raise PoolWouldRefuse("the key is not bound to a chain and an account (Signer.bind)")
    if "backupEpoch" in b or (b["chainId"], b["account"], b.get("epoch", epoch)) != (cid, account.lower(), epoch):
        raise PoolWouldRefuse(f"this key is bound to {b}")
    if not (0 < max_fee <= fee_cap < 1 << 128 and prio <= prio_cap < 1 << 128):
        raise PoolWouldRefuse("fees above the signed caps")
    if counter < 1:
        raise PoolWouldRefuse("an account's leaf counter is never 0")
    if signer.next < counter:
        raise PoolWouldRefuse(f"the account's leaf counter is {counter}, the signer's next leaf {signer.next}: allocate "
                              f"leaf 0 as \"pop\" on a new tree; otherwise the state is behind the chain")
    if not now < expiry < 1 << 64:
        raise PoolWouldRefuse("the deadline has passed")
    build = lambda leaf: self_relay(account, nonce, leaf, user, max_fee, prio, expiry)    # noqa: E731
    h = signer.key.h                                             # a dress rehearsal with the largest leaf and proof
    trial = with_verify_data(build((1 << h) - 1), 1, verify_data((1 << 64) - 1, fee_cap, prio_cap, b"\xff" * 32 * (65 + h)))
    check_static(trial, cid, rules)
    check_saved(check_calls(trial, rules), saved)
    if max_fee < max_gas(trial, rules) * base_fee:
        raise PoolWouldRefuse(f"max_fee is a total and must be at least {max_gas(trial, rules) * base_fee} wei now")
    if not fits_public_pool(trial, h, rules):                    # the leaf number changes neither shape nor bound
        raise PoolWouldRefuse("shape or verification gas outside the public pool's rules")
    try:
        FrameOp(cid, account, epoch, 0, trial, fee_cap, prio_cap).digest(), wire(trial, cid)
    except Exception as e:
        raise PoolWouldRefuse(f"cannot be encoded: {e!r}") from e
    leaf = signer.allocate()
    while leaf < counter:                                        # handed back from an interrupted call, spent since
        leaf = signer.allocate()
    op = FrameOp(cid, account, epoch, leaf, build(leaf), fee_cap, prio_cap)
    proof = V.wots_proof(*signer.sign(leaf, op.digest(), op=op))
    return with_verify_data(op.tx, me_of(op.tx, account), verify_data(leaf, fee_cap, prio_cap, proof))
