"""Encoding helpers for WotsAccount v5: direct-relay digest / execute calldata (v5 adds maxNonce), rotate and
recovery with a proof of possession, and ERC-4337 (EntryPoint v0.7) UserOperations.
Design: docs/v5-4337.md."""
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Tuple

from eth_abi import encode
from eth_hash.auto import keccak

from . import fork as F

EXEC_SIG = "execute(uint256,uint256,uint256,address,uint256,uint256,bytes,uint256,bytes32[],bytes32[])"
ROTATE_SIG = "rotate(bytes32,bytes32,(uint256,bytes32[],bytes32[]))"
PROOF_T = "(uint256,bytes32[],bytes32[])"
Proof = Tuple[int, List[bytes], List[bytes]]          # (salt, sig, auth)


def digest(chain_id: int, account: str, epoch: int, leaf: int, valid_until: int, target: str, value: int,
           call_gas: int, data: bytes, max_nonce: Optional[int] = None) -> bytes:
    """Direct-relay digest. max_nonce defaults to leaf (a normal operation)."""
    mn = leaf if max_nonce is None else max_nonce
    return keccak(encode(["string", "uint256", "address", "uint256", "uint256", "uint256", "uint256", "address",
                          "uint256", "uint256", "bytes32"],
                         ["TAPEOUT-PQ-WOTS-v5", chain_id, account, epoch, leaf, valid_until, mn, target, value,
                          call_gas, keccak(data)]))


def execute_data(leaf: int, valid_until: int, target: str, value: int, call_gas: int, data: bytes, salt: int,
                 sig: List[bytes], auth: List[bytes], max_nonce: Optional[int] = None) -> bytes:
    mn = leaf if max_nonce is None else max_nonce
    return F.sel(EXEC_SIG) + encode(["uint256", "uint256", "uint256", "address", "uint256", "uint256", "bytes",
                                     "uint256", "bytes32[]", "bytes32[]"],
                                    [leaf, valid_until, mn, target, value, call_gas, data, salt, sig, auth])


@dataclass
class ExecOp:
    """A direct-relay operation's fields; .digest() recomputes the signed digest (pq.pqsig.Signer checks it)."""
    ABI = "v5"             # which account ABI this digest belongs to (pq.pqsig.RESTRICTED_BY_ABI)
    chain_id: int
    account: str
    epoch: int
    leaf: int
    valid_until: int
    target: str
    value: int
    call_gas: int
    data: bytes
    max_nonce: Optional[int] = None

    def __post_init__(self):
        if self.max_nonce is None:
            self.max_nonce = self.leaf

    def digest(self) -> bytes:
        return digest(self.chain_id, self.account, self.epoch, self.leaf, self.valid_until, self.target, self.value,
                      self.call_gas, self.data, self.max_nonce)

    def calldata(self, salt, sig, auth) -> bytes:
        return execute_data(self.leaf, self.valid_until, self.target, self.value, self.call_gas, self.data, salt, sig,
                            auth, self.max_nonce)


def multicall_data(calls: List[Tuple[str, int, bytes]]) -> bytes:
    return F.sel("multicall((address,uint256,bytes)[])") + encode(["(address,uint256,bytes)[]"], [calls])


# ---- proof of possession (v5)
POP_ROTATE, POP_RECOVER = 0, 1


def pop_digest(chain_id: int, account: str, kind: int, ep: int, new_root: bytes, new_seed: bytes) -> bytes:
    return keccak(encode(["string", "uint256", "uint256", "address", "uint256", "bytes32", "bytes32"],
                         ["TAPEOUT-PQ-POP-v1", kind, chain_id, account, ep, new_root, new_seed]))


def new_tree(key, state_path: str, chain_id: int, account: str, kind: int, ep: int, reserve: int = 2,
             ledger=None, high_water=None, role: str = "primary"):
    """State for a brand-new tree plus its proof of possession (leaf 0). Returns (signer, proof).
    ledger / high_water: the wallet's KeyLedger and FileHighWater (SIGNER-SPEC 2.2a, 5.4); pass them in real use."""
    from . import pqsig as PQ
    sg = PQ.Signer.new(key, state_path, reserve=reserve, ledger=ledger, high_water=high_water, role=role)
    leaf = sg.allocate("pop")
    return sg, sg.sign(leaf, pop_digest(chain_id, account, kind, ep, key.root, key.pub_seed))


def rotate_data(new_root: bytes, new_seed: bytes, pop: Proof) -> bytes:
    return F.sel(ROTATE_SIG) + encode(["bytes32", "bytes32", PROOF_T], [new_root, new_seed, tuple(pop)])


# ---- backup-root recovery ----
INIT_SIG = ("initiateRecovery(uint256,uint256,bytes32,bytes32,bytes32,bytes32,uint256,bytes32[],bytes32[],"
            "(uint256,bytes32[],bytes32[]))")
DAY = 86_400
EP07 = "0x0000000071727De22E5E9d8BAf0edAc6f37da032"     # ERC-4337 EntryPoint v0.7 (same address on BSC)


def deploy_args(root: bytes, pub_seed: bytes, h: int, backup_root: bytes, backup_seed: bytes, bh: int,
                delay: int = 7 * DAY, entry_point: str = EP07) -> bytes:
    """Constructor arguments: (root, pubSeed, H, backupRoot, backupPubSeed, BH, recoveryDelay, entryPoint)."""
    return encode(["bytes32", "bytes32", "uint256", "bytes32", "bytes32", "uint256", "uint256", "address"],
                  [root, pub_seed, h, backup_root, backup_seed, bh, delay, entry_point])


def recovery_digest(chain_id: int, account: str, backup_epoch: int, leaf: int, valid_until: int, new_root: bytes,
                    new_seed: bytes, new_backup_root: bytes, new_backup_seed: bytes) -> bytes:
    return keccak(encode(["string", "uint256", "address", "uint256", "uint256", "uint256", "bytes32", "bytes32",
                          "bytes32", "bytes32"],
                         ["TAPEOUT-PQ-RECOVER-v1", chain_id, account, backup_epoch, leaf, valid_until, new_root,
                          new_seed, new_backup_root, new_backup_seed]))


@dataclass
class RecoveryOp:
    """v5 initiateRecovery, signed by the BACKUP key on a normal leaf (review 2026-12-09 #1: a bound backup key
    signs only with an op, so v5 needs this class like v6 does). Not a call: refused on any restricted leaf."""
    ABI = "v5"
    chain_id: int
    account: str
    backup_epoch: int
    leaf: int
    valid_until: int
    new_root: bytes
    new_seed: bytes
    new_backup_root: bytes
    new_backup_seed: bytes

    def digest(self) -> bytes:
        return recovery_digest(self.chain_id, self.account, self.backup_epoch, self.leaf, self.valid_until,
                               self.new_root, self.new_seed, self.new_backup_root, self.new_backup_seed)


def initiate_data(leaf: int, valid_until: int, new_root: bytes, new_seed: bytes, new_backup_root: bytes,
                  new_backup_seed: bytes, salt: int, sig: List[bytes], auth: List[bytes], pop: Proof) -> bytes:
    return F.sel(INIT_SIG) + encode(["uint256", "uint256", "bytes32", "bytes32", "bytes32", "bytes32", "uint256",
                                     "bytes32[]", "bytes32[]", PROOF_T],
                                    [leaf, valid_until, new_root, new_seed, new_backup_root, new_backup_seed, salt,
                                     sig, auth, tuple(pop)])


def cancel_data() -> bytes:
    return F.sel("cancelRecovery()")


def finalize_data() -> bytes:
    return F.sel("finalizeRecovery()")


# ---- ERC-4337 (EntryPoint v0.7)
USEROP_T = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"
EXEC4337_SIG = "execute4337(address,uint256,uint256,bytes)"
AA_CALL_SLACK = 50_000


def pack128(hi: int, lo: int) -> bytes:
    assert hi < 1 << 128 and lo < 1 << 128
    return ((hi << 128) | lo).to_bytes(32, "big")


def execute4337_data(target: str, value: int, call_gas: int, data: bytes) -> bytes:
    return F.sel(EXEC4337_SIG) + encode(["address", "uint256", "uint256", "bytes"], [target, value, call_gas, data])


def call_gas_floor(call_gas: int, call_data_len: int) -> int:
    """Smallest callGasLimit validateUserOp accepts for an inner callGas and a userOp.callData of call_data_len
    bytes. The length term pays for execute4337 copying `data` to memory before its gas check (audit N-1)."""
    w = (call_data_len + 31) // 32 + 5
    return call_gas + call_gas // 63 + AA_CALL_SLACK + 6 * w + w * w // 512


@dataclass
class Caps:
    """What the WOTS signature commits to instead of the exact fees: every fee / gas field may be raised up to
    these caps (and callGasLimit must stay >= call_gas_floor) without a new signature."""
    verification_gas: int
    call_gas_limit: int
    pre_verification_gas: int
    max_priority_fee: int
    max_fee: int

    @property
    def gas_caps(self) -> bytes:
        return pack128(self.verification_gas, self.call_gas_limit)

    @property
    def fee_caps(self) -> bytes:
        return pack128(self.max_priority_fee, self.max_fee)


def user_op_digest(chain_id: int, entry_point: str, account: str, epoch: int, leaf: int, valid_until: int,
                   max_nonce: int, caps: Caps, call_data: bytes) -> bytes:
    return keccak(encode(["string", "uint256", "address", "address", "uint256", "uint256", "uint256", "uint256",
                          "bytes32", "uint256", "bytes32", "bytes32"],
                         ["TAPEOUT-PQ-4337-v1", chain_id, entry_point, account, epoch, leaf, valid_until, max_nonce,
                          caps.gas_caps, caps.pre_verification_gas, caps.fee_caps, keccak(call_data)]))


@dataclass
class UserOpIntent:
    """The signed part of a UserOperation. .target / .data are the INNER call (what the Signer restricts)."""
    ABI = "v5"
    chain_id: int
    entry_point: str
    account: str
    epoch: int
    leaf: int
    valid_until: int
    caps: Caps
    target: str
    value: int
    call_gas: int
    data: bytes
    max_nonce: Optional[int] = None

    def __post_init__(self):
        if self.max_nonce is None:
            self.max_nonce = self.leaf

    @property
    def call_data(self) -> bytes:
        return execute4337_data(self.target, self.value, self.call_gas, self.data)

    def digest(self) -> bytes:
        return user_op_digest(self.chain_id, self.entry_point, self.account, self.epoch, self.leaf, self.valid_until,
                              self.max_nonce, self.caps, self.call_data)

    def signature(self, salt: int, sig: List[bytes], auth: List[bytes]) -> bytes:
        """userOp.signature: validUntil ‖ maxNonce ‖ gasCaps ‖ pvgCap ‖ feeCaps ‖ salt ‖ sig[64] ‖ auth[H]."""
        w = lambda x: x.to_bytes(32, "big")
        return (w(self.valid_until) + w(self.max_nonce) + self.caps.gas_caps + w(self.caps.pre_verification_gas)
                + self.caps.fee_caps + w(salt) + b"".join(sig) + b"".join(auth))

    def user_op(self, signature: bytes, verification_gas: int, call_gas_limit: int, pre_verification_gas: int,
                max_priority_fee: int, max_fee: int, call_data: Optional[bytes] = None) -> tuple:
        """A concrete PackedUserOperation (tuple for eth_abi) with chosen fees / gas limits."""
        return (self.account, self.leaf << 64, b"", self.call_data if call_data is None else call_data,
                pack128(verification_gas, call_gas_limit), pre_verification_gas, pack128(max_priority_fee, max_fee),
                b"", signature)


def handle_ops_data(ops: List[tuple], beneficiary: str) -> bytes:
    return F.sel(f"handleOps({USEROP_T}[],address)") + encode([f"{USEROP_T}[]", "address"], [ops, beneficiary])


def user_op_hash(op: tuple, entry_point: str, chain_id: int) -> bytes:
    """EntryPoint v0.7 getUserOpHash (UserOperationLib.hash)."""
    sender, nonce, init_code, call_data, agl, pvg, fees, pmd, _ = op
    packed = encode(["address", "uint256", "bytes32", "bytes32", "bytes32", "uint256", "bytes32", "bytes32"],
                    [sender, nonce, keccak(init_code), keccak(call_data), agl, pvg, fees, keccak(pmd)])
    return keccak(encode(["bytes32", "address", "uint256"], [keccak(packed), entry_point, chain_id]))
