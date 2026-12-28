#!/usr/bin/env python3
"""Signer-side guard for a combined WOTS+C AND ML-DSA-65 key (src/WotsMlDsa65Verifier.sol).

The account's reuse guards (retired roots, fresh seeds) see only keccak(verifier ‖ pk), pk = pubSeed ‖ wotsRoot ‖
mlDsaPk, so the same WOTS tree paired with ANOTHER ML-DSA key (or behind another verifier) is a new root to the
chain, with its sequence number back at 0: leaf reuse the chain cannot see. The wallet's KeyLedger fingerprints the
WOTS key's own secret material and pub_seed, independent of any on-chain root, so registering the INNER WOTS key
there refuses that reuse. This checks it. Usage: python3 scripts/hybrid_ledger_selftest.py   (exit 0 = passed)
"""
import os
import sys
import tempfile
import warnings

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pq import pqsig as PQ  # noqa: E402

warnings.simplefilter("ignore")
ok = 0


def check(cond, what):
    global ok
    if not cond:
        raise SystemExit(f"FAIL: {what}")
    ok += 1
    print(f"ok  {what}")


def main():
    d = tempfile.mkdtemp(prefix="hyb-ledger-")
    ledger = PQ.KeyLedger.create(os.path.join(d, "keys.jsonl"))
    hw = PQ.FileHighWater.create(os.path.join(d, "high-water.jsonl"))
    w = PQ.WotsKey(PQ.keccak(b"sk hybrid ledger"), PQ.keccak(b"pub hybrid ledger"), 4, salt_prf=True)
    w._build()
    verifier = bytes.fromhex("11" * 20)
    root_a = PQ.keccak(verifier + w.pub_seed + w.root + PQ.keccak(b"ml-dsa pk A") * 61)
    root_b = PQ.keccak(verifier + w.pub_seed + w.root + PQ.keccak(b"ml-dsa pk B") * 61)
    check(root_a != root_b, "the same WOTS tree with two ML-DSA keys gives two different on-chain roots")
    PQ.Signer.new(w, os.path.join(d, "a.json"), reserve=2, ledger=ledger, high_water=hw)
    check(ledger.find(w) is not None, "the inner WOTS key is registered when its first combined key starts")
    try:
        PQ.Signer.new(w, os.path.join(d, "b.json"), reserve=2, ledger=ledger, high_water=hw)
        check(False, "a second start of the same WOTS tree must be refused")
    except (PQ.KeyReuse, PQ.StateLost) as e:
        check(True, f"the same WOTS tree under a second combined key is refused by Signer.new ({type(e).__name__})")
    try:
        ledger.register(w, "primary", 2)
        check(False, "the ledger alone must refuse it as well")
    except PQ.KeyReuse:
        check(True, "... and by the KeyLedger alone (KeyReuse), whatever the on-chain root")
    w2 = PQ.WotsKey(PQ.keccak(b"sk hybrid ledger"), PQ.keccak(b"pub other"), 4, salt_prf=True)
    w2._build()
    try:
        PQ.Signer.new(w2, os.path.join(d, "c.json"), reserve=2, ledger=ledger, high_water=hw)
        check(False, "same secret material under another pub_seed must be refused")
    except (PQ.KeyReuse, PQ.StateLost):
        check(True, "the same WOTS secret material under another pub_seed is refused too")
    print(f"hybrid ledger selftest: {ok} checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
