"""Encoding helpers for PqAccount v6 (src/PqAccount.sol): keys are (verifier, root, pubSeed); every signature is
one `proof` blob. Design: docs/P1-3-zh.md. NOT covered by the 2026-12-04 self-review."""
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional

from eth_abi import encode
from eth_hash.auto import keccak

from . import fork as F
from .account import Caps, execute4337_data, multicall_data, pack128

ZERO = "0x" + "00" * 20
KEY_T = "(address,bytes32,bytes32)"
EXEC_SIG = "execute(uint256,uint256,uint256,address,uint256,uint256,bytes,bytes)"
ROTATE_SIG = f"rotate({KEY_T},bytes)"
INIT_SIG = f"initiateRecovery(uint256,uint256,{KEY_T},{KEY_T},bytes,bytes,bytes)"
POP_ROTATE, POP_RECOVER, POP_NEW_BACKUP = 0, 1, 2


@dataclass(frozen=True)
class Key:
    verifier: str          # ZERO = inline WOTS+C
    root: bytes            # Merkle root, or keccak(verifier ‖ pk)
    pub_seed: bytes        # WOTS seed; 32 zero bytes for an external verifier

    def t(self) -> tuple:
        return (self.verifier, self.root, self.pub_seed)

    @staticmethod
    def wots(k) -> "Key":
        return Key(ZERO, k.root, k.pub_seed)

    @staticmethod
    def ext(verifier: str, pk: bytes) -> "Key":
        return Key(verifier, keccak(bytes.fromhex(verifier[2:]) + pk), b"\0" * 32)


def wots_proof(salt: int, sig: List[bytes], auth: List[bytes]) -> bytes:
    return salt.to_bytes(32, "big") + b"".join(sig) + b"".join(auth)


def ext_proof(pk: bytes, sig: bytes) -> bytes:
    assert len(pk) < 1 << 16
    return len(pk).to_bytes(2, "big") + pk + sig


def exec_digest(cid: int, account: str, verifier: str, epoch: int, leaf: int, valid_until: int, max_nonce: int,
                target: str, value: int, call_gas: int, data: bytes) -> bytes:
    return keccak(encode(["string", "uint256", "address", "address", "uint256", "uint256", "uint256", "uint256",
                          "address", "uint256", "uint256", "bytes32"],
                         ["TAPEOUT-PQ-EXEC-v6", cid, account, verifier, epoch, leaf, valid_until, max_nonce, target,
                          value, call_gas, keccak(data)]))


def execute_data(leaf: int, valid_until: int, max_nonce: int, target: str, value: int, call_gas: int, data: bytes,
                 proof: bytes) -> bytes:
    return F.sel(EXEC_SIG) + encode(["uint256", "uint256", "uint256", "address", "uint256", "uint256", "bytes",
                                     "bytes"], [leaf, valid_until, max_nonce, target, value, call_gas, data, proof])


def pop_digest(cid: int, account: str, kind: int, ep: int, k: Key) -> bytes:
    return keccak(encode(["string", "uint256", "uint256", "address", "uint256", "address", "bytes32", "bytes32"],
                         ["TAPEOUT-PQ-POP-v6", kind, cid, account, ep, k.verifier, k.root, k.pub_seed]))


def rotate_data(k: Key, pop: bytes) -> bytes:
    return F.sel(ROTATE_SIG) + encode([KEY_T, "bytes"], [k.t(), pop])


def cancel_data(new_root: bytes, new_backup_root: bytes) -> bytes:
    """Inner call data for a veto (sign it with execute, target = the account). Names the recovery it cancels."""
    return F.sel("cancelRecovery(bytes32,bytes32)") + encode(["bytes32", "bytes32"], [new_root, new_backup_root])


def recovery_digest(cid: int, account: str, backup_verifier: str, backup_epoch: int, leaf: int, valid_until: int,
                    k: Key, nb: Key) -> bytes:
    return keccak(encode(["string", "uint256", "address", "address", "uint256", "uint256", "uint256", "address",
                          "bytes32", "bytes32", "address", "bytes32", "bytes32"],
                         ["TAPEOUT-PQ-RECOVER-v6", cid, account, backup_verifier, backup_epoch, leaf, valid_until,
                          k.verifier, k.root, k.pub_seed, nb.verifier, nb.root, nb.pub_seed]))


def initiate_data(leaf: int, valid_until: int, k: Key, nb: Key, proof: bytes, pop: bytes, nb_pop: bytes = b"") -> bytes:
    return F.sel(INIT_SIG) + encode(["uint256", "uint256", KEY_T, KEY_T, "bytes", "bytes", "bytes"],
                                    [leaf, valid_until, k.t(), nb.t(), proof, pop, nb_pop])


def user_op_digest(cid: int, entry_point: str, account: str, verifier: str, epoch: int, leaf: int,
                   valid_until: int, max_nonce: int, caps: Caps, call_data: bytes) -> bytes:
    return keccak(encode(["string", "uint256", "address", "address", "address", "uint256", "uint256", "uint256",
                          "uint256", "bytes32", "uint256", "bytes32", "bytes32"],
                         ["TAPEOUT-PQ-4337-v6", cid, entry_point, account, verifier, epoch, leaf, valid_until,
                          max_nonce, caps.gas_caps, caps.pre_verification_gas, caps.fee_caps, keccak(call_data)]))


def user_op_signature(valid_until: int, max_nonce: int, caps: Caps, proof: bytes) -> bytes:
    w = lambda x: x.to_bytes(32, "big")
    return (w(valid_until) + w(max_nonce) + caps.gas_caps + w(caps.pre_verification_gas) + caps.fee_caps + proof)


# ---- op objects for pq.pqsig.Signer.sign(op=...) (SIGNER-SPEC 6.1). Parallel to pq.account.ExecOp / UserOpIntent:
# .digest() is the v6 digest above, and ABI = "v6" makes the signer apply the v6 selectors to a restricted leaf.

@dataclass
class ExecOp:
    """A v6 direct-relay operation's fields. A rotate, a multicall rescue or a veto (cancel_data) is this with
    target = account and value = 0."""
    ABI = "v6"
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
    verifier: str = ZERO          # the PRIMARY key's verifier; ZERO for a WOTS key (the only kind pqsig signs)

    def __post_init__(self):
        if self.max_nonce is None:
            self.max_nonce = self.leaf

    def digest(self) -> bytes:
        return exec_digest(self.chain_id, self.account, self.verifier, self.epoch, self.leaf, self.valid_until,
                           self.max_nonce, self.target, self.value, self.call_gas, self.data)

    def calldata(self, proof: bytes) -> bytes:
        return execute_data(self.leaf, self.valid_until, self.max_nonce, self.target, self.value, self.call_gas,
                            self.data, proof)


@dataclass
class UserOpIntent:
    """The signed part of a v6 UserOperation. .target / .data are the INNER call (what the Signer restricts)."""
    ABI = "v6"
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
    verifier: str = ZERO

    def __post_init__(self):
        if self.max_nonce is None:
            self.max_nonce = self.leaf

    @property
    def call_data(self) -> bytes:
        return execute4337_data(self.target, self.value, self.call_gas, self.data)

    def digest(self) -> bytes:
        return user_op_digest(self.chain_id, self.entry_point, self.account, self.verifier, self.epoch, self.leaf,
                              self.valid_until, self.max_nonce, self.caps, self.call_data)

    def signature(self, proof: bytes) -> bytes:
        return user_op_signature(self.valid_until, self.max_nonce, self.caps, proof)

    def user_op(self, signature: bytes, verification_gas: int, call_gas_limit: int, pre_verification_gas: int,
                max_priority_fee: int, max_fee: int, sequence: int = 0) -> tuple:
        """A concrete PackedUserOperation (tuple for eth_abi) with chosen fees / gas limits. sequence = EntryPoint's
        64-bit sequence for key = leaf (EntryPoint.getNonce(account, leaf) & (2^64 - 1)): it is never reset, so a
        leaf number used through 4337 in an earlier epoch needs it (audit r2 D-5). It is not signed."""
        if not 0 <= sequence < 2 ** 64:
            raise ValueError("sequence must fit 64 bits")
        return (self.account, (self.leaf << 64) | sequence, b"", self.call_data, pack128(verification_gas, call_gas_limit),
                pre_verification_gas, pack128(max_priority_fee, max_fee), b"", signature)


@dataclass
class RecoveryOp:
    """initiateRecovery, signed by the BACKUP key. Not a call: it has no target / data, so the Signer refuses it on
    any restricted leaf (a backup tree has reserve = 0 and signs it on a normal leaf)."""
    ABI = "v6"
    chain_id: int
    account: str
    backup_epoch: int
    leaf: int
    valid_until: int
    k: Key
    nb: Key
    backup_verifier: str = ZERO

    def digest(self) -> bytes:
        return recovery_digest(self.chain_id, self.account, self.backup_verifier, self.backup_epoch, self.leaf,
                               self.valid_until, self.k, self.nb)

    def calldata(self, proof: bytes, pop: bytes, nb_pop: bytes = b"") -> bytes:
        return initiate_data(self.leaf, self.valid_until, self.k, self.nb, proof, pop, nb_pop)


__all__ = ["ExecOp", "UserOpIntent", "RecoveryOp", "Key", "ZERO", "wots_proof", "ext_proof", "exec_digest",
           "execute_data", "pop_digest", "rotate_data", "cancel_data", "recovery_digest", "initiate_data",
           "user_op_digest", "user_op_signature", "execute4337_data", "multicall_data", "Caps"]
