// SPDX-License-Identifier: MIT
// TapeOut post-quantum research by @BruceBlue (independent research, MIT). Not audited. Test keys only.
pragma solidity ^0.8.24;

import "./MlDsa65Kat.sol";

/// @title WOTS+C AND ML-DSA-65: a combined key as a PqAccount v6 external verifier (no account change).
/// @notice Answers 1 only if BOTH signatures on m are valid: a WOTS+C signature under a Merkle tree (hash-based, the
///         same scheme, tweaks and TARGET as PqAccount's inline WOTS+C, so pq/pqsig.py signs it unchanged) and an
///         ML-DSA-65 signature checked by X Layer's precompile 0x786C…0100 (pk(1952) ‖ sig(3309) ‖ msg, FIPS 204 pure,
///         empty context; testnet only as of 2026-12-13). Breaking the key needs a forgery of both.
///         Input (PqAccount v6 sends pk ‖ m ‖ sig):
///           pk  = pubSeed(32) ‖ wotsRoot(32) ‖ mlDsaPk(1952)                                    2,016 bytes
///           m   = 32 bytes
///           sig = wotsLeaf(32) ‖ salt(32) ‖ chains(64 × 32) ‖ auth(H × 32) ‖ mlDsaSig(3309)
///         total 7,469 + 32·H bytes; anything else answers 0.
/// @dev    Stateless, so the account cannot bind the WOTS leaf to its own sequence number: it only sees m. The rule
///         "wotsLeaf = the account's sequence number" (leaf 0 = the proof of possession) MUST be kept by the SIGNER
///         (pq/hybrid.py HybridSigner: every signature needs the operation's fields, op.leaf = WOTS leaf; state
///         file, high-water mark, key ledger), which must also register the inner WOTS seed: the account's reuse
///         guards (retired roots, fresh seeds) see only keccak(verifier ‖ pk), so the same WOTS tree under another
///         ML-DSA key would look new to them. If the signer ever signs two messages on one WOTS leaf, the key falls
///         back to ML-DSA-65 alone, not to nothing. Capacity is the inner tree's 2^H leaves, not the account's 2^64: after
///         that the verifier answers 0, so reserve leaves and rotate as for a plain WOTS key. docs/XLAYER-zh.md 3.5.
///         Never reverts on any input once deployed; no public functions (a 4-byte selector match on pk could not
///         reach one). The constructor reverts unless the precompile passes a known-answer check (round 3, R3-E), so
///         this contract can only be deployed where the precompile is live, switched on (XLayerConfig bit 3) and really
///         verifies ML-DSA-65. The check runs once: if the precompile later goes away the verifier answers 0; if it
///         later accepts everything, only the WOTS+C half still protects the key.
contract WotsMlDsa65Verifier {
    uint256 internal constant TARGET = 560;            // WOTS+C fixed digit sum, as PqAccount
    uint256 internal constant ML_PK = 1952;
    uint256 internal constant ML_SIG = 3309;
    address internal constant MLDSA65 = 0x786C617965720000000000000000000000000100;   // X Layer precompile
    uint256 internal immutable H;                      // WOTS tree height of keys on this verifier
    uint256 internal immutable LEN;                    // exact input length
    uint256 internal immutable gasCap;                 // forwarded to the precompile

    constructor(uint256 h_, uint256 gasCap_) {
        require(h_ >= 3 && h_ <= 20, "H");             // >= 3: as PqAccount asks of a WOTS backup (round 3, R3-B)
        // Deploy-time self-check (src/MlDsa65Kat.sol), in this precompile's order pk ‖ sig ‖ m
        MlDsa65Kat.selfCheck(MLDSA65, gasCap_, bytes.concat(MlDsa65Kat.pk(), MlDsa65Kat.sig(), MlDsa65Kat.M), 1952, 5261);
        H = h_;
        LEN = 2016 + 32 + 32 + 32 + 2048 + 32 * h_ + ML_SIG;
        gasCap = gasCap_;
    }

    fallback() external {
        uint256 ok;
        if (msg.data.length == LEN) ok = _verify() ? 1 : 0;
        assembly {
            mstore(0, ok)
            return(0, 32)
        }
    }

    function _verify() internal view returns (bool) {
        uint256 h = H;
        bytes32 seed = bytes32(msg.data[0:32]);
        bytes32 root = bytes32(msg.data[32:64]);
        bytes32 m = bytes32(msg.data[2016:2048]);
        uint256 leaf = uint256(bytes32(msg.data[2048:2080]));
        if (leaf >> h != 0) return false;
        uint256 salt = uint256(bytes32(msg.data[2080:2112]));
        bytes32[] calldata sig;
        bytes32[] calldata auth;
        assembly {
            sig.offset := 2112
            sig.length := 64
            auth.offset := 4160
            auth.length := h
        }
        (bool sumOk, bytes32 node) = _rootOk(seed, m, salt, leaf, sig, auth);
        if (!sumOk || node != root) return false;
        uint256 cap = gasCap;
        uint256 mlSigOff = 4160 + 32 * h;
        bool ok;
        assembly ("memory-safe") {
            let p := mload(0x40)                               // pk ‖ sig ‖ m, not allocated
            calldatacopy(p, 64, 1952)
            calldatacopy(add(p, 1952), mlSigOff, 3309)
            mstore(add(p, 5261), m)
            if staticcall(cap, MLDSA65, p, 5293, 0, 0) {
                if eq(returndatasize(), 32) {
                    returndatacopy(p, 0, 32)
                    ok := eq(mload(p), 1)
                }
            }
        }
        return ok;
    }

    /// Copied verbatim from PqAccount._rootOk (v5 / v6): (sumOk, root implied by (m, salt, leaf, sig, auth)).
    function _rootOk(bytes32 seed, bytes32 m, uint256 salt, uint256 leafIdx, bytes32[] calldata sig,
                     bytes32[] calldata auth) internal pure returns (bool sumOk, bytes32 node)
    {
        assembly ("memory-safe") {
            let q := mload(0x40)
            mstore(q, m)
            mstore(add(q, 32), salt)
            let mm := keccak256(q, 64)
            let sum := 0
            for { let i := 0 } lt(i, 64) { i := add(i, 1) } { sum := add(sum, and(shr(shl(2, i), mm), 15)) }
            sumOk := eq(sum, TARGET)
            if sumOk {
                let p := add(q, 2112)
                let lf := shl(224, and(leafIdx, 0xffffffff))
                mstore(q, seed)
                mstore(add(q, 32), lf)
                mstore(p, seed)
                let p37 := add(p, 37)
                let p38 := add(p, 38)
                let sp := sig.offset
                let e := add(q, 36)
                for { let i := 0 } lt(i, 64) { i := add(i, 1) } {
                    let d := and(shr(sub(252, shl(2, i)), mm), 15)
                    mstore(add(p, 32), or(lf, shl(216, i)))
                    let x := calldataload(add(sp, shl(5, i)))
                    for { } lt(d, 14) { d := add(d, 2) } {
                        mstore8(p37, d)
                        mstore(p38, x)
                        x := keccak256(p, 70)
                        mstore8(p37, add(d, 1))
                        mstore(p38, x)
                        x := keccak256(p, 70)
                    }
                    if lt(d, 15) {
                        mstore8(p37, d)
                        mstore(p38, x)
                        x := keccak256(p, 70)
                    }
                    mstore(add(e, shl(5, i)), x)
                }
                node := keccak256(q, 2084)
                let ap := auth.offset
                for { let l := 0 } lt(l, auth.length) { l := add(l, 1) } {
                    let lv := add(l, 1)
                    let pos := and(shr(lv, leafIdx), 0xffffffff)
                    mstore(add(p, 32), shl(208, or(or(shl(40, 0x4e), shl(32, lv)), pos)))
                    let sib := calldataload(add(ap, shl(5, l)))
                    switch and(shr(l, leafIdx), 1)
                    case 0 { mstore(p38, node) mstore(add(p, 70), sib) }
                    default { mstore(p38, sib) mstore(add(p, 70), node) }
                    node := keccak256(p, 102)
                }
            }
        }
    }
}
