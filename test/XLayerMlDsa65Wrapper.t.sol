// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../src/XLayerMlDsa65Wrapper.sol";

interface VmX {
    function etch(address, bytes calldata) external;
    function store(address, bytes32, bytes32) external;
}

/// Stand-in for X Layer's ML-DSA-65 precompile: answers 1 only for the one input whose keccak is in slot 0, so the
/// test checks the exact bytes (order pk ‖ sig ‖ msg, length) the wrapper forwards. It does not verify ML-DSA; the
/// real precompile is checked against the X Layer testnet node by scripts/xlayer_pqc_testnet.py.
contract ExpectInput {
    bytes32 want;
    fallback(bytes calldata d) external returns (bytes memory) {
        return abi.encode(keccak256(d) == want ? uint256(1) : uint256(0));
    }
}

contract XLayerMlDsa65WrapperTest {
    VmX constant vm = VmX(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant P = 0x786C617965720000000000000000000000000100;

    function _bytes(uint256 n, uint8 seed) internal pure returns (bytes memory b) {
        b = new bytes(n);
        for (uint256 i; i < n; ++i) b[i] = bytes1(uint8(uint256(keccak256(abi.encode(seed, i)))));
    }

    function _call(address w, bytes memory d) internal view returns (bool ok, uint256 r) {
        bytes memory ret;
        (ok, ret) = w.staticcall(d);
        if (ok && ret.length == 32) r = abi.decode(ret, (uint256));
    }

    function test_reorder_and_fail_closed() public {
        XLayerMlDsa65Wrapper w = new XLayerMlDsa65Wrapper(100_000);
        bytes memory pk = _bytes(1952, 1);
        bytes memory m = _bytes(32, 2);
        bytes memory sig = _bytes(3309, 3);
        bytes memory input = bytes.concat(pk, m, sig);
        require(input.length == w.INPUT_LEN(), "len");

        (bool ok, uint256 r) = _call(address(w), input);
        require(ok && r == 0, "no precompile -> 0");

        vm.etch(P, address(new ExpectInput()).code);
        vm.store(P, 0, keccak256(bytes.concat(pk, sig, m)));          // the precompile's order
        (ok, r) = _call(address(w), input);
        require(ok && r == 1, "reordered input accepted");

        vm.store(P, 0, keccak256(input));                              // our order passed through unchanged: wrong
        (ok, r) = _call(address(w), input);
        require(ok && r == 0, "must not forward pk||m||sig as is");

        vm.store(P, 0, keccak256(bytes.concat(pk, sig, m)));
        (ok, r) = _call(address(w), bytes.concat(input, hex"00"));
        require(ok && r == 0, "longer input -> 0");
        bytes memory shortIn = new bytes(5292);
        for (uint256 i; i < 5292; ++i) shortIn[i] = input[i];
        (ok, r) = _call(address(w), shortIn);
        require(ok && r == 0, "shorter input -> 0");

        vm.etch(P, hex"600260005260206000f3");                         // returns 2
        (ok, r) = _call(address(w), input);
        require(ok && r == 0, "2 is not 1");
        vm.etch(P, hex"600160005260406000f3");                         // returns 64 bytes
        (ok, r) = _call(address(w), input);
        require(ok && r == 0, "64 bytes");
        vm.etch(P, hex"60006000fd");                                   // reverts
        (ok, r) = _call(address(w), input);
        require(ok && r == 0, "revert -> 0");
    }

    function test_gas_cap() public {
        XLayerMlDsa65Wrapper w = new XLayerMlDsa65Wrapper(5_000);     // below the precompile's 9,000 base
        vm.etch(P, hex"5b600056");                                     // loops until out of gas
        (bool ok, uint256 r) = _call(address(w), new bytes(5293));
        require(ok && r == 0, "out of gas inside the cap -> 0, wrapper still answers");
    }
}
