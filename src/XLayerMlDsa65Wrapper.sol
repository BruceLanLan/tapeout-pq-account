// SPDX-License-Identifier: MIT
// TapeOut post-quantum research by @BruceBlue (independent research, MIT). Not audited. Test keys only.
pragma solidity ^0.8.24;

/// @title Fixed wrapper around X Layer's ML-DSA-65 verification precompile, as a PqAccount v6 external verifier.
/// @notice PqAccount v6 calls an external verifier with pk ‖ m ‖ sig and accepts exactly one 32-byte word equal to 1.
///         X Layer's ML-DSA-65 precompile (okx/xlayer-sdk, pqc/rust/ml-dsa/README.md; testnet only as of
///         2026-12-13) takes pk(1952) ‖ sig(3309) ‖ msg, FIPS 204 pure mode with an empty context, and answers one
///         word 1 / 0 without reverting. This wrapper accepts only pk(1952) ‖ m(32) ‖ sig(3309) = 5,293 bytes,
///         reorders it to pk ‖ sig ‖ m, forwards at most `gasCap` gas and answers 1 only when the precompile returned
///         exactly one word equal to 1. Where the precompile is not live (no code, empty return) it answers 0, so a
///         PqAccount key on it cannot pass its proof of possession.
contract XLayerMlDsa65Wrapper {
    address public constant PRECOMPILE = 0x786C617965720000000000000000000000000100;
    uint256 public constant PK_LEN = 1952;
    uint256 public constant SIG_LEN = 3309;
    uint256 public constant INPUT_LEN = PK_LEN + 32 + SIG_LEN;     // 5,293
    uint256 public immutable gasCap;

    constructor(uint256 gasCap_) {
        gasCap = gasCap_;
    }

    fallback() external {
        uint256 cap = gasCap;
        assembly {
            let ok := 0
            if eq(calldatasize(), 5293) {
                calldatacopy(0, 0, 1952)               // pk
                calldatacopy(1952, 1984, 3309)         // sig
                calldatacopy(5261, 1952, 32)           // m
                if staticcall(cap, 0x786c617965720000000000000000000000000100, 0, 5293, 0, 0) {
                    if eq(returndatasize(), 32) {
                        returndatacopy(0, 0, 32)
                        ok := eq(mload(0), 1)
                    }
                }
            }
            mstore(0, ok)
            return(0, 32)
        }
    }
}
