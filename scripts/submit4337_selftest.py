#!/usr/bin/env python3
"""Self-test for pq/submit4337.py (SIGNER-SPEC 6a). Offline; the numbers are the BSC testnet measurements of
2026-12-06 (reports/pimlico-minpvg.json)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pq import account as A  # noqa: E402
from pq import submit4337 as U  # noqa: E402

n = 0


def ok(c, what):
    global n
    assert c, what
    n += 1


# 1. parsing the bundler's answer
ok(U.required_pvg("preVerificationGas is not enough, required: 171493, got: 1") == 171493, "pimlico message")
ok(U.required_pvg('{"message": "preVerificationGas is not enough, required: 82573, got: 1", "code": -32500}')
   == 82573, "json-wrapped message")
ok(U.required_pvg("preVerificationGas too low, expected at least 90000") == 90000, "other wording")
ok(U.required_pvg("UserOperation reverted during simulation with reason: AA23 reverted 0x6187e5a7") is None,
   "FeeCap is not a pvg answer")
ok(U.required_pvg("maxFeePerGas must be at least 55000000") is None, "a fee requirement is not a pvg answer")
ok(U.required_pvg("") is None and U.required_pvg(None) is None, "empty")
ok(U.required_pvg("preVerificationGas ok. maxFeePerGas required: 777") is None, "no reading across clauses (D-7)")
ok(U.required_pvg("preVerificationGas required: 0x29de5") is None and
   U.required_pvg("preVerificationGas at least 1e6") is None, "hex / exponent forms refused (D-7)")
_t = __import__("time").process_time()                  # CPU time: a busy machine is not a slow parser
U.required_pvg("preVerificationGas " * 60000)
ok(__import__("time").process_time() - _t < 1.0, "1 MB hostile message parses fast (bounded input, D-7)")


def refuses(f, exc, what):
    try:
        f()
    except exc:
        return ok(True, what)
    ok(False, what)


GWEI = 10 ** 9
refuses(lambda: U.caps_for("wots", 100_000, 500 * GWEI, GWEI, 300_000), U.Unaffordable,
        "500 gwei quote hits the wallet ceiling (D-1)")
refuses(lambda: U.caps_for("wots", 100_000, GWEI, 500 * GWEI, 300_000), U.Unaffordable,
        "500 gwei priority fee hits the wallet ceiling too")
top = U.caps_for("wots", U.MAX_PVG_REQUIRED, 10 * GWEI, 10 * GWEI, 300_000, fee_ceiling=30 * GWEI)
ok(top.max_fee == top.max_priority_fee == 30 * GWEI and top.pre_verification_gas == 3_000_000, "exactly at the ceilings: allowed")
refuses(lambda: U.caps_for("wots", U.MAX_PVG_REQUIRED + 1, GWEI, GWEI, 300_000), U.Unaffordable,
        "preVerificationGas requirement above the wallet ceiling (R3-5)")
good = dict(pvg_required=100_000, quoted_max_fee=GWEI, quoted_prio=GWEI, call_gas_limit=300_000, fee_floor=0)
U.caps_for("wots", **good)
for name in good:
    refuses(lambda: U.caps_for("wots", **{**good, name: -1}), ValueError, f"negative {name} refused")

# 2. caps: 1.5 x requirement, 3 x quoted fee, constant verification gas
c = U.caps_for("slh", 171_493, 55_000_000, 55_000_000, 300_000, fee_floor=10 ** 9)
ok(c.pre_verification_gas == 257_239 and c.verification_gas == 1_400_000, "slh caps")
ok(c.max_fee == 10 ** 9 and c.max_priority_fee == 10 ** 9, "fee floor applies")
c2 = U.caps_for("wots", 82_573, 2 * 10 ** 9, 10 ** 9, 300_000)
ok(c2.pre_verification_gas == 123_859 and c2.max_fee == 6 * 10 ** 9 and c2.max_priority_fee == 3 * 10 ** 9,
   "wots caps")
ok(c2.verification_gas == 250_000, "wots verification gas")

# 3. choosing values under the caps
cd_len = 228
s = U.choose(c, 171_493, 50_000, cd_len, 55_000_000, 55_000_000)
ok(s.pre_verification_gas == 180_067, "pvg + 5%")
ok(s.call_gas_limit == A.call_gas_floor(50_000, cd_len) + 20_000 <= c.call_gas_limit, "callGasLimit floor")
ok(s.verification_gas == c.verification_gas, "verification gas is the signed cap (constant cost)")
# margin clipped to the cap, requirement itself still fits
s = U.choose(c, 250_000, 50_000, cd_len, 55_000_000, 55_000_000)
ok(s.pre_verification_gas == c.pre_verification_gas, "margin clipped at cap")
for args, why in [((c, 300_000, 50_000, cd_len, 1, 1), "pvg above cap"),
                  ((c, 171_493, 300_000, cd_len, 1, 1), "call gas above cap"),
                  ((c, 171_493, 50_000, cd_len, 2 * 10 ** 9, 1), "max fee above cap"),
                  ((c, 171_493, 50_000, cd_len, 5, 6), "prio above max fee")]:
    try:
        U.choose(*args)
        ok(False, why)
    except U.OverCap:
        ok(True, why)

refuses(lambda: U.choose(c2, 82_573, 50_000, cd_len, 6 * GWEI, 3 * GWEI + 1), U.OverCap,
        "priority fee above its cap, below the max fee")
s = U.choose(c2, 82_573, 50_000, cd_len, 6 * GWEI, 3 * GWEI)
ok((s.max_fee, s.max_priority_fee) == (6 * GWEI, 3 * GWEI), "fees exactly at the caps: allowed, not swapped")

# 4. local estimate vs the measured requirements (within 2%). The signature here is random bytes (almost no zero
# bytes); the measured value came from a real one with more zero bytes, which cost less calldata gas. That alone
# puts the estimate about 1% high, so a 1% bound failed at random (seen 2026-12-08, about 1 run in 3).
import os as _os  # noqa: E402
from eth_abi import encode  # noqa: E402
for sl, req in ((8050, 171_493), (2496, 82_573)):
    op = ("0x" + "22" * 20, 2 << 64, b"", A.execute4337_data("0x" + "11" * 20, 10 ** 14, 50_000, b""),
          A.pack128(1_400_000, 150_000), 180_000, A.pack128(55_000_000, 55_000_000), b"", _os.urandom(sl))
    est = U.local_pvg(encode([A.USEROP_T], [op]))
    ok(abs(est - req) < req // 50, f"local pvg {est} vs measured {req}")
    ok(est * 3 // 2 > req, "cap from the local estimate covers the requirement")

# 5. balance rule (audit 2026-12-06 contract L-1): value + prefund at caps must fit, a deposit counts
c5 = A.Caps(250_000, 300_000, 120_000, 3 * 10 ** 9, 3 * 10 ** 9)
pf = U.prefund_at_caps(c5)
ok(pf == 670_000 * 3 * 10 ** 9, "prefund at caps = (vgl + cgl + pvg) x maxFee")
U.affordable(10 ** 18 - pf, 10 ** 18, 0, c5)
ok(True, "value + prefund == balance: allowed")
for args, why in [((10 ** 18 - pf + 1, 10 ** 18, 0, c5), "one wei over: refused"),
                  ((999 * 10 ** 15, 10 ** 18, 0, c5), "the auditor's 0.999-of-1 transfer at 3 gwei caps: refused")]:
    try:
        U.affordable(*args)
        ok(False, why)
    except U.Unaffordable:
        ok(True, why)
U.affordable(10 ** 18, 10 ** 18, pf, c5)
ok(True, "a deposit >= prefund at caps lets the whole balance be sent")

# 6. a key with an external verifier signs near the nonce on chain only (6a.8)
ok([U.near_nonce(x, 7) for x in (7, 8, 23)] == [7, 8, 23], "leaf nonce .. nonce + 16: allowed")
for leaf, why in ((6, "a leaf below the nonce refused"), (24, "leaf nonce + 17 refused"),
                  (2 ** 64 - 1, "the last leaf number refused")):
    refuses(lambda: U.near_nonce(leaf, 7), U.LeafTooFar, why)
for a in ((True, 0), ("7", 7), (7.0, 7), (7, 7.0), (7, None), (0, -1)):
    refuses(lambda: U.near_nonce(*a), ValueError, f"near_nonce{a}: not whole numbers, refused")

print(f"submit4337 selftest: {n} checks passed")
