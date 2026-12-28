"""Submitting a signed PqAccount UserOperation to an ERC-4337 bundler (SIGNER-SPEC section 6a).

The WOTS / SLH-DSA signature commits to CAPS (verification gas, call gas, preVerificationGas, fees), not to exact
values. Two consequences, both measured on BSC testnet with Pimlico's public bundler (2026-12-06):
  - eth_estimateUserOperationGas cannot be used: it simulates with inflated gas limits, above the signed caps, and
    validateUserOp reverts FeeCap (AA23). The wallet sets gas itself (verification gas is a constant per key type).
  - the bundler's required preVerificationGas is learnt by offering 1 with the SIGNED op: it answers
    "preVerificationGas is not enough, required: X, got: 1" (offering 1 is harmless: it is the op the wallet wants to
    land anyway). A dummy signature does not work: Pimlico simulates validation first and rejects it (AA23). So the
    cap signed into the op comes from a local estimate (local_pvg), and the probe refines the submitted value.
Pure helpers only; no network. Used by scripts/pimlico_probe.py and checked by scripts/submit4337_selftest.py.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

from . import account as A

# verification gas the account needs, measured (forge and BSC testnet), with headroom; constant per key type
VERIFY_GAS = {"wots": 250_000, "slh": 1_400_000}
PVG_CAP_FACTOR = (3, 2)          # signed preVerificationGas cap = 1.5 x local_pvg (or a stated requirement)
PVG_SEND_MARGIN = 5              # percent added to the requirement when submitting
FEE_CAP_FACTOR = 3               # signed fee caps = 3 x the bundler's quoted fee at signing time
MAX_FEE_CEILING = 50 * 10 ** 9   # wallet-side absolute ceiling on a signed fee cap (wei/gas): a bundler's quote is
                                 # untrusted input (audit r2 D-1); BSC fees are ~0.1-5 gwei. Raise it deliberately.
MAX_MESSAGE = 4096               # bundler error text is untrusted: read at most this much (audit r2 D-7)

EXT_LEAF_WINDOW = 16             # an external-verifier key signs leaf numbers nonce .. nonce + 16 only (SIGNER-SPEC 6a.8)

PVG_OVERHEAD = 40_000            # Pimlico on BSC testnet: requirement - calldata gas of the packed op was 39,561
                                 # (SLH-DSA, 8,704 bytes) and 39,189 (WOTS+C, 3,136 bytes), 2026-12-06

MAX_PVG_REQUIRED = 2_000_000     # our largest operation needs about 190,000 (SLH-DSA). Chains that put L1 data fees
                                 # into preVerificationGas may need more: pass pvg_ceiling there, on purpose

_REQ = re.compile(r"preVerificationGas[^0-9.;]{0,40}?(?:required|expected|at least)[^0-9a-z.;,]{0,10}([0-9]+)(?![0-9a-z.])",
                  re.I)    # one clause only, a whole decimal number (not 0x.., 1e6) (audit r2 D-7)


def required_pvg(error_message: str) -> Optional[int]:
    """The bundler's required preVerificationGas from its rejection message, or None if the message is something
    else (then the wallet must not guess: it falls back to its signed cap or stops)."""
    m = _REQ.search((error_message or "")[:MAX_MESSAGE])
    return int(m.group(1)) if m else None


def calldata_gas(b: bytes) -> int:
    return sum(4 if x == 0 else 16 for x in b)


def local_pvg(packed_op: bytes) -> int:
    """Estimate of a bundler's preVerificationGas before signing: calldata gas of the ABI-encoded packed op (use a
    random signature of the right length: real signatures are almost all non-zero bytes) plus a fixed overhead.
    Calibrated on Pimlico / BSC testnet; other bundlers and L2s price differently, hence the 1.5x cap."""
    return calldata_gas(packed_op) + PVG_OVERHEAD


def caps_for(kind: str, pvg_required: int, quoted_max_fee: int, quoted_prio: int, call_gas_limit: int,
             fee_floor: int = 0, fee_ceiling: int = MAX_FEE_CEILING, pvg_ceiling: int = MAX_PVG_REQUIRED) -> A.Caps:
    """Caps to sign. pvg_required: local_pvg() of a same-size draft op, or the requirement a bundler stated for
    an earlier op of the same key type and size. Caps are NOT free: whoever submits the op may raise every fee and
    gas field to its cap, so the account must afford prefund_at_caps() on top of the op's value (affordable())."""
    if min(pvg_required, quoted_max_fee, quoted_prio, call_gas_limit, fee_floor) < 0:
        raise ValueError("negative input")
    if pvg_required > pvg_ceiling:                       # review round 3, R3-5: the requirement may be a bundler's claim
        raise Unaffordable(f"preVerificationGas requirement {pvg_required} is above the wallet ceiling {pvg_ceiling}: "
                           "not signing (this gas is paid to the bundler in full)")
    mf, mp = max(quoted_max_fee * FEE_CAP_FACTOR, fee_floor), max(quoted_prio * FEE_CAP_FACTOR, fee_floor)
    if mf > fee_ceiling or mp > fee_ceiling:
        raise Unaffordable(f"quoted fee {quoted_max_fee} wei/gas gives a cap above the wallet ceiling {fee_ceiling}: "
                           "not signing (a submitter may charge up to the cap)")
    num, den = PVG_CAP_FACTOR
    return A.Caps(verification_gas=VERIFY_GAS[kind], call_gas_limit=call_gas_limit,
                  pre_verification_gas=pvg_required * num // den,
                  max_priority_fee=mp, max_fee=mf)


def prefund_at_caps(caps: A.Caps) -> int:
    """The most EntryPoint v0.7 can take from the account for one op signed with these caps (no paymaster):
    (verificationGasLimit + callGasLimit + preVerificationGas) x maxFeePerGas, all at their caps."""
    return (caps.verification_gas + caps.call_gas_limit + caps.pre_verification_gas) * caps.max_fee


class Unaffordable(Exception):
    """Do not sign: a submitter who raises fees and gas to the caps would drain the prefund from the balance and the
    signed transfer would fail AFTER the leaf is spent (audit 2026-12-06 contract L-1). Lower the value, lower the
    caps, or deposit at least prefund_at_caps() into the EntryPoint for the account first."""


def affordable(value: int, balance: int, deposit: int, caps: A.Caps) -> None:
    """Wallet rule before signing (SIGNER-SPEC 6a.7): value <= balance - max(0, prefund_at_caps - deposit).
    balance: the account's native balance; deposit: EntryPoint.balanceOf(account). Raises Unaffordable."""
    need = max(0, prefund_at_caps(caps) - deposit)
    if value > balance - need:
        raise Unaffordable(f"value {value} + prefund at caps {need} (after deposit {deposit}) > balance {balance}")


class LeafTooFar(Exception):
    """Do not sign: the leaf number is spent already, or so far ahead that landing it could use up the key."""


def near_nonce(leaf: int, nonce: int) -> int:
    """The leaf, if a key with an external verifier (SLH-DSA, ML-DSA) may sign it (SIGNER-SPEC 6a.8). Such a key has no
    tree that ends: the account takes any leaf number below 2^64 and then sets nonce = leaf + 1, so one landed signature on
    the last number leaves the key nothing to sign with, a rotate included. nonce:
    PqAccount.nonce(), read now from at least two RPCs that agree: one lying RPC could name a number near the end."""
    if type(leaf) is not int or type(nonce) is not int or nonce < 0:
        raise ValueError("leaf and nonce must be whole numbers")
    if not nonce <= leaf <= nonce + EXT_LEAF_WINDOW:
        raise LeafTooFar(f"leaf {leaf} is not within {nonce} .. {nonce + EXT_LEAF_WINDOW} (nonce on chain + {EXT_LEAF_WINDOW})")
    return leaf


@dataclass
class Submit:
    verification_gas: int
    call_gas_limit: int
    pre_verification_gas: int
    max_priority_fee: int
    max_fee: int


class OverCap(Exception):
    """The bundler wants more than the signature allows. Do not submit; re-sign on a NEW leaf with higher caps as a
    replacement (SIGNER-SPEC 4.4: maxNonce = the replaced leaf), never a second digest on the same leaf."""


def choose(caps: A.Caps, pvg_required: int, call_gas: int, call_data_len: int, max_fee: int, prio: int) -> Submit:
    """Values to submit under the signed caps. Raises OverCap instead of silently clamping below a requirement."""
    pvg = pvg_required * (100 + PVG_SEND_MARGIN) // 100
    cgl = A.call_gas_floor(call_gas, call_data_len) + 20_000
    s = Submit(caps.verification_gas, cgl, pvg, prio, max_fee)
    if pvg_required > caps.pre_verification_gas:
        raise OverCap(f"preVerificationGas required {pvg_required} > cap {caps.pre_verification_gas}")
    s.pre_verification_gas = min(pvg, caps.pre_verification_gas)
    if cgl > caps.call_gas_limit:
        raise OverCap(f"callGasLimit floor {cgl} > cap {caps.call_gas_limit}")
    if max_fee > caps.max_fee or prio > caps.max_priority_fee or prio > max_fee:
        raise OverCap(f"fees {prio}/{max_fee} above caps {caps.max_priority_fee}/{caps.max_fee}")
    return s
