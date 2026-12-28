// SPDX-License-Identifier: MIT
// TapeOut post-quantum research by @BruceBlue (independent research, MIT). Not audited. Test keys only.
pragma solidity ^0.8.24;

/// @title Fixed wrapper around a BEP-736 verification precompile, for use as a PqAccount v6 external verifier.
/// @notice PqAccount v6 does not accept bare precompile addresses (a fork can change what an address means, and some
///         existing precompiles can be made to "verify" anything). This wrapper pins one precompile address and the
///         exact input length, caps the gas it forwards, and answers with one 32-byte word: 1 only when the
///         precompile returned exactly one word equal to 1. Before the precompile is live the call returns no data,
///         so the wrapper answers 0, and a PqAccount key on it cannot pass its proof of possession.
///         The constructor refuses a zero address, a zero input length and a zero gas cap, and nothing more: unlike
///         the WotsMlDsa65Verifier* contracts it carries no known-answer vector (it is generic over the scheme), so
///         it does NOT check that the address really verifies anything. PqAccount's proof of possession does that
///         for a key that sits on this wrapper alone (the same proof must fail on another message).
/// @dev    BEP-736 (Draft, 2026-11-13): SLH-DSA-SHA2-128s at 0x102 (60,000 gas, input 7,920 bytes),
///         ML-DSA-44 at 0x101 (10,000 gas, input 3,764 bytes). Deploy one wrapper per precompile.
contract Bep736Wrapper {
    address public immutable precompile;
    uint256 public immutable inputLength;
    uint256 public immutable gasCap;

    constructor(address precompile_, uint256 inputLength_, uint256 gasCap_) {
        require(precompile_ != address(0), "precompile");
        require(inputLength_ > 0, "length");
        require(gasCap_ > 0, "gas cap");
        precompile = precompile_;
        inputLength = inputLength_;
        gasCap = gasCap_;
    }

    fallback() external {
        address p = precompile;
        uint256 len = inputLength;
        uint256 cap = gasCap;
        assembly {
            let ok := 0
            if eq(calldatasize(), len) {
                calldatacopy(0, 0, len)
                if staticcall(cap, p, 0, len, 0, 0) {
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
