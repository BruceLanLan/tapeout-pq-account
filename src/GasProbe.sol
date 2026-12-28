// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Test helper: records the gas it received on entry.
contract GasProbe {
    uint256 public seen;

    fallback() external payable {
        seen = gasleft();
    }
}
