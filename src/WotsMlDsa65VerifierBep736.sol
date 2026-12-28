// SPDX-License-Identifier: MIT
// TapeOut post-quantum research by @BruceBlue (independent research, MIT). Not audited. Test keys only.
pragma solidity ^0.8.24;

import "./MlDsa65Kat.sol";

/// @title WOTS+C AND ML-DSA-65 for a BSC BEP-736 MLDSA65VERIFY precompile (proposed; not on any BSC network as of
///        2026-12-16).
/// @notice Same key, input and answers as WotsMlDsa65Verifier (X Layer); only the ML-DSA-65 call differs. BEP-736 as
///         rewritten by bnb-chain/BEPs PR #743 (open, head d8c0b847, 2026-12-15) and implemented by bnb-chain/bsc PR
///         #3927 (open, head 4445d17e, Hooke hard fork, no activation time): input pk(1952) ‖ m(32) ‖ sig(3309) =
///         5293 bytes, FIPS 204 pure, empty context, one 32-byte word 1 / 0; address 0x71 and 9,000 gas in that
///         text. BEP-736 on master still says ML-DSA-44 at 0x101, so the address and the gas cap are constructor
///         arguments; the input order is the PR's and fixed here (a new order needs a new contract).
///         The WOTS+C part (_rootOk) is a verbatim copy of WotsMlDsa65Verifier's, which is checked against
///         PqAccount's by test/WotsMlDsa65Verifier.t.sol; this copy is checked the same way in
///         test/WotsMlDsa65VerifierBep736.t.sol. Every result here comes from a stand-in precompile: nothing has
///         been judged by the BSC client.
/// @dev    Input layout, the leaf rule ("wotsLeaf = the account's sequence number", kept by pq/hybrid.py
///         HybridSigner), the registration of the inner WOTS seed and the capacity of 2^H leaves are exactly as in
///         WotsMlDsa65Verifier's developer notes; read them there. Never reverts on any input once deployed.
///         The constructor reverts unless the configured precompile passes a known-answer check (see the
///         constructor), so this contract can only be deployed where that precompile is live and really verifies
///         ML-DSA-65 in this input order. The check runs once: a later fork that changes the address is not seen.
contract WotsMlDsa65VerifierBep736 {
    uint256 internal constant TARGET = 560;            // WOTS+C fixed digit sum, as PqAccount
    uint256 internal constant ML_PK = 1952;
    uint256 internal constant ML_SIG = 3309;
    uint256 internal immutable H;                      // WOTS tree height of keys on this verifier
    uint256 internal immutable LEN;                    // exact input length
    uint256 internal immutable gasCap;                 // forwarded to the precompile
    address internal immutable mlDsa65;                // BEP-736 MLDSA65VERIFY (0x71 in PR #743 / bsc PR #3927)

    constructor(uint256 h_, uint256 gasCap_, address mlDsa65_) {
        require(h_ >= 3 && h_ <= 20, "H");             // >= 3: as PqAccount asks of a WOTS backup (round 3, R3-B)
        require(mlDsa65_ != address(0), "precompile");
        // Deploy-time self-check (src/MlDsa65Kat.sol): the configured address, with the configured gas, must accept
        // a known ML-DSA-65 vector in this contract's order (pk ‖ m ‖ sig) and refuse it with one bit flipped. Otherwise
        // an address that answers 1 to everything would leave keys on this verifier protected by WOTS+C alone.
        MlDsa65Kat.selfCheck(mlDsa65_, gasCap_, bytes.concat(MlDsa65Kat.pk(), MlDsa65Kat.M, MlDsa65Kat.sig()), 1984, 1952);
        H = h_;
        LEN = 2016 + 32 + 32 + 32 + 2048 + 32 * h_ + ML_SIG;
        gasCap = gasCap_;
        mlDsa65 = mlDsa65_;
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
        address pre = mlDsa65;
        uint256 mlSigOff = 4160 + 32 * h;
        bool ok;
        assembly ("memory-safe") {
            let p := mload(0x40)                               // pk ‖ m ‖ sig (BEP-736 order), not allocated
            calldatacopy(p, 64, 1952)
            mstore(add(p, 1952), m)
            calldatacopy(add(p, 1984), mlSigOff, 3309)
            if staticcall(cap, pre, p, 5293, 0, 0) {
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
