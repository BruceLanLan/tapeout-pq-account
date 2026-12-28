// SPDX-License-Identifier: MIT
// TapeOut post-quantum research by @BruceBlue (independent research, MIT). Not audited. Test keys only.
pragma solidity ^0.8.24;

import "./MlDsa65Kat.sol";

/// @title WOTS+C AND ML-DSA-65 for an EIP-8051 precompile (Ethereum draft; no client implements it as of 2026-12-16).
/// @notice Same key, input and answers as WotsMlDsa65Verifier (X Layer); only the ML-DSA-65 call differs. EIP-8051
///         (Draft, commit bdec619a, 2026-12-10) VERIFY_MLDSA65: input m(32) ‖ sig(3309) ‖ pk(1952) = 5293 bytes,
///         FIPS 204 pure, empty context, one 32-byte word 1 / 0; address 0x25 and 17000 gas in that text. The
///         address and the gas cap are constructor arguments because the draft moved them once already (0x12 ->
///         0x25, 4500 -> 17000); the input order is the EIP's and fixed here (a new order needs a new contract).
///         The WOTS+C part (_rootOk) is a verbatim copy of WotsMlDsa65Verifier's, which is checked against
///         PqAccount's by test/WotsMlDsa65Verifier.t.sol; this copy is checked the same way in
///         test/WotsMlDsa65VerifierEip8051.t.sol. Every result here comes from a stand-in precompile: nothing has
///         been judged by a real EIP-8051 implementation.
/// @dev    Input layout, the leaf rule ("wotsLeaf = the account's sequence number", kept by pq/hybrid.py
///         HybridSigner), the registration of the inner WOTS seed and the capacity of 2^H leaves are exactly as in
///         WotsMlDsa65Verifier's developer notes; read them there. Never reverts on any input once deployed.
///         The constructor reverts unless the configured precompile passes a known-answer check (see the
///         constructor), so this contract can only be deployed where that precompile is live and really verifies
///         ML-DSA-65 in this input order. The check runs once: a later fork that changes the address is not seen.
contract WotsMlDsa65VerifierEip8051 {
    uint256 internal constant TARGET = 560;            // WOTS+C fixed digit sum, as PqAccount
    uint256 internal constant ML_PK = 1952;
    uint256 internal constant ML_SIG = 3309;
    uint256 internal immutable H;                      // WOTS tree height of keys on this verifier
    uint256 internal immutable LEN;                    // exact input length
    uint256 internal immutable gasCap;                 // forwarded to the precompile
    address internal immutable mlDsa65;                // EIP-8051 VERIFY_MLDSA65 (0x25 in the 2026-12-10 draft)

    constructor(uint256 h_, uint256 gasCap_, address mlDsa65_) {
        require(h_ >= 3 && h_ <= 20, "H");             // >= 3: as PqAccount asks of a WOTS backup (round 3, R3-B)
        require(mlDsa65_ != address(0), "precompile");
        // Deploy-time self-check (src/MlDsa65Kat.sol): the configured address, with the configured gas, must accept
        // a known ML-DSA-65 vector in this contract's order (m ‖ sig ‖ pk) and refuse it with one bit flipped. Otherwise
        // an address that answers 1 to everything would leave keys on this verifier protected by WOTS+C alone.
        MlDsa65Kat.selfCheck(mlDsa65_, gasCap_, bytes.concat(MlDsa65Kat.M, MlDsa65Kat.sig(), MlDsa65Kat.pk()), 32, 0);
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
            let p := mload(0x40)                               // m ‖ sig ‖ pk (EIP-8051 order), not allocated
            mstore(p, m)
            calldatacopy(add(p, 32), mlSigOff, 3309)
            calldatacopy(add(p, 3341), 64, 1952)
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
