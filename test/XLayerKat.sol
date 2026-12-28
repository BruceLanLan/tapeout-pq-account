// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../src/MlDsa65Kat.sol";
import "../src/WotsMlDsa65Verifier.sol";

interface VmK {
    function etch(address, bytes calldata) external;
    function store(address, bytes32, bytes32) external;
}

/// Answers 1 for every input whose keccak256 has a non-zero storage slot, else 0 (a stand-in, it verifies nothing).
contract AcceptSetXLayer {
    fallback(bytes calldata d) external returns (bytes memory) {
        bytes32 k = keccak256(d);
        uint256 r;
        assembly { r := sload(k) }
        return abi.encode(r != 0 ? uint256(1) : uint256(0));
    }
}

/// Deploys X Layer's combined verifier in forge, which has no X Layer precompile: while the constructor runs, the
/// precompile address holds a stand-in that accepts exactly the known-answer vector; afterwards the address gets back
/// the code it had before, so a test still decides itself what the deployed verifier talks to.
library XLayerKat {
    VmK constant vm = VmK(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant P = 0x786C617965720000000000000000000000000100;

    /// The vector in X Layer's order pk ‖ sig ‖ m.
    function input() internal pure returns (bytes memory) {
        return bytes.concat(MlDsa65Kat.pk(), MlDsa65Kat.sig(), MlDsa65Kat.M);
    }

    function deploy(uint256 h, uint256 cap) internal returns (address v) {
        bytes memory before = P.code;
        vm.etch(P, type(AcceptSetXLayer).runtimeCode);
        vm.store(P, keccak256(input()), bytes32(uint256(1)));
        v = address(new WotsMlDsa65Verifier(h, cap));
        vm.store(P, keccak256(input()), bytes32(0));
        vm.etch(P, before);
    }
}
