// SPDX-License-Identifier: MIT
// TapeOut post-quantum research by @BruceBlue (independent research, MIT). Not audited. Test keys only.
pragma solidity ^0.8.24;

/// @title SLH-DSA-SHA2-128s verifier in EVM code (FIPS 205), with the BEP-736 precompile interface.
/// @notice Input: publicKey (32) ‖ message (32) ‖ signature (7,856) = exactly 7,920 bytes, no selector.
///         Output: one 32-byte word, 1 = valid, 0 = invalid (wrong length or failed verification). Never reverts
///         on bad input. Pure SLH-DSA with an empty context: M' = 0x00 ‖ 0x00 ‖ message (as BEP-736 4.2).
///         Stateless, no storage, no constructor arguments: suitable as a PqAccount v6 external verifier (its code
///         hash is pinned there) and as a stand-in until a precompile is live.
/// @dev    Accepts 12 signatures made by OpenSSL with fresh random keys and 2 from pq/slhdsa.py (which matches
///         OpenSSL byte for byte, scripts/slhdsa_crosscheck.py); a flipped bit in any of the 495 16-byte blocks of
///         the input is rejected (test/SlhDsaVerifier.t.sol). SHA-256 via the 0x02 precompile, about 2,100 hash
///         calls. Gas per verification (cold, CALL included): about 730k-880k for valid signatures; an invalid one
///         can be ground to cost up to about 1.2M (WOTS digits forced low), so budget about 1.2M for it.
///         Memory (all fixed, the function returns from assembly):
///           0x100        SHA-256 output
///           0x200..0x486 tweakable-hash input: PK.seed ‖ 0^48 ‖ ADRSc (22, at 0x240) ‖ message (at 0x256)
///           0x600..0x830 chain ends / FORS roots (35 × 16 bytes)
///           0x1000       H_msg input
contract SlhDsaSha2_128sVerifier {
    fallback() external {
        assembly {
            function sha(p, len) -> h {
                if iszero(staticcall(gas(), 2, p, len, 0x100, 32)) { revert(0, 0) }
                h := mload(0x100)
            }
            function hi(x) -> y { y := and(x, 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000) }
            // ADRSc as the top 22 bytes of a word: layer:1 ‖ tree (low 8 bytes):8 ‖ type:1 ‖ w1:4 ‖ w2:4 ‖ w3:4
            function adrs(layer, tree, typ, w1, w2, w3) -> w {
                w := or(or(or(shl(248, layer), shl(184, and(tree, 0xffffffffffffffff))), or(shl(176, typ), shl(144, w1))),
                        or(shl(112, w2), shl(80, w3)))
            }
            function f(aw, x) -> r {
                mstore(0x240, aw)
                mstore(0x256, x)
                r := hi(sha(0x200, 102))
            }
            function h2(aw, l, r_) -> r {
                mstore(0x240, aw)
                mstore(0x256, l)
                mstore(0x266, r_)
                r := hi(sha(0x200, 118))
            }
            function t(aw, nbytes) -> r {
                mstore(0x240, aw)
                mcopy(0x256, 0x600, nbytes)
                r := hi(sha(0x200, add(86, nbytes)))
            }
            // one WOTS+ chain from digit d to w - 1 = 15 (WOTS_HASH = type 0)
            function chainEnd(layer, tree, leaf, i, d, x) -> r {
                // ADRSc right-aligned at 0x236..0x256 (its top 10 bytes are zero and fall in the zero padding), the
                // hash address is its lowest byte; each SHA-256 output goes straight to 0x256 as the next input.
                // (Optimization from the 2026-12-04 review; re-checked on 22,006 OpenSSL differential cases, 0 mismatches.)
                mstore(0x256, x)
                let a := shr(80, adrs(layer, tree, 0, leaf, i, d))
                let ok := 1
                for { } lt(and(a, 0xff), 15) { a := add(a, 1) } {
                    mstore(0x236, a)
                    ok := and(ok, staticcall(gas(), 2, 0x200, 102, 0x256, 32))
                }
                if iszero(ok) { revert(0, 0) }
                r := hi(mload(0x256))
            }
            // XMSS root at `layer` from the signature at calldata offset xs over the 16-byte message m
            function xmssRoot(layer, tree, leaf, m, xs) -> node {
                let csum := 0
                for { let i := 0 } lt(i, 32) { i := add(i, 1) } {
                    let d := and(shr(sub(252, shl(2, i)), m), 15)
                    csum := add(csum, sub(15, d))
                    mstore(add(0x600, shl(4, i)), chainEnd(layer, tree, leaf, i, d, hi(calldataload(add(xs, shl(4, i))))))
                }
                let c := shl(4, csum)                                     // len2 * lg_w = 12 bits, left-aligned in 16
                for { let i := 32 } lt(i, 35) { i := add(i, 1) } {
                    let d := and(shr(sub(12, shl(2, sub(i, 32))), c), 15)
                    mstore(add(0x600, shl(4, i)), chainEnd(layer, tree, leaf, i, d, hi(calldataload(add(xs, shl(4, i))))))
                }
                node := t(adrs(layer, tree, 1, leaf, 0, 0), 560)          // WOTS_PK
                for { let k := 0 } lt(k, 9) { k := add(k, 1) } {
                    let au := hi(calldataload(add(xs, shl(4, add(35, k)))))
                    let aw := adrs(layer, tree, 2, 0, add(k, 1), shr(add(k, 1), leaf))    // TREE
                    switch and(shr(k, leaf), 1)
                    case 0 { node := h2(aw, node, au) }
                    default { node := h2(aw, au, node) }
                }
            }

            mstore(0, 0)
            if iszero(eq(calldatasize(), 7920)) { return(0, 32) }
            // tweakable-hash prefix: PK.seed ‖ 48 zero bytes
            mstore(0x200, hi(calldataload(0)))
            mstore(0x220, 0)
            // H_msg = MGF1-SHA-256(R ‖ PK.seed ‖ SHA-256(R ‖ PK.seed ‖ PK.root ‖ M'), 30), M' = 0x0000 ‖ message
            mstore(0x1000, hi(calldataload(64)))                          // R
            mstore(0x1010, calldataload(0))                               // PK.seed ‖ PK.root
            mstore(0x1030, 0)
            calldatacopy(0x1032, 32, 32)                                  // 0x00 0x00 ‖ message
            let inner := sha(0x1000, 82)
            mstore(0x1010, hi(calldataload(0)))
            mstore(0x1020, inner)
            mstore(0x1040, 0)                                             // MGF1 counter 0 (32 bytes >= m = 30)
            let dg := sha(0x1000, 68)
            let idxTree := and(shr(32, dg), 0x3fffffffffffff)             // bytes 21..27 mod 2^54
            let idxLeaf := and(shr(16, dg), 0x1ff)                        // bytes 28..29 mod 2^9
            // FORS: k = 14 trees of height a = 12, signature at calldata 80 (after pk, message, R)
            for { let i := 0 } lt(i, 14) { i := add(i, 1) } {
                let x := and(shr(sub(244, mul(12, i)), dg), 0xfff)
                let base := add(80, mul(i, 208))
                let ti := add(shl(12, i), x)
                let node := f(adrs(0, idxTree, 3, idxLeaf, 0, ti), hi(calldataload(base)))
                for { let j := 0 } lt(j, 12) { j := add(j, 1) } {
                    let au := hi(calldataload(add(base, shl(4, add(j, 1)))))
                    let aw := adrs(0, idxTree, 3, idxLeaf, add(j, 1), shr(add(j, 1), ti))
                    switch and(shr(j, x), 1)
                    case 0 { node := h2(aw, node, au) }
                    default { node := h2(aw, au, node) }
                }
                mstore(add(0x600, shl(4, i)), node)
            }
            let node := t(adrs(0, idxTree, 4, idxLeaf, 0, 0), 224)        // FORS_ROOTS
            // hypertree: d = 7 XMSS layers of height 9, signature at calldata 80 + 2,912 = 2,992, 704 bytes each
            let tree := idxTree
            let leaf := idxLeaf
            for { let j := 0 } lt(j, 7) { j := add(j, 1) } {
                if j {
                    leaf := and(tree, 0x1ff)
                    tree := shr(9, tree)
                }
                node := xmssRoot(j, tree, leaf, node, add(2992, mul(j, 704)))
            }
            mstore(0, eq(node, hi(calldataload(16))))
            return(0, 32)
        }
    }
}
