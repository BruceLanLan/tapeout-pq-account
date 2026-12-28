// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../../src/WotsAccount.sol";
import "./TestWots.sol";
import "./AuthHarness.sol";
import {Sink} from "./WotsInvariant.t.sol";

interface VmR {
    function deal(address, uint256) external;
    function prank(address) external;
    function etch(address, bytes calldata) external;
}

/// Return-bomb probe: a target that returns a large buffer must not make the account pay to copy it.
/// Measures gas of execute / execute4337 with a 0-byte and a large return, and the callee's own cost.
contract ReturnBombTest {
    using TestWots for TestWots.Key;

    VmR constant vm = VmR(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 constant H = 2;
    uint256 constant CALL_GAS = 12_000_000;
    uint256 constant BOMB = 2_000_000;   // bytes

    event Log(string what, uint256 v);

    WotsAccount acc;
    Sink sink;
    TestWots.Key p;
    address constant EP = address(0xE9);

    function setUp() public {
        sink = new Sink();
        p = TestWots.keygen(bytes32(uint256(11)), bytes32(uint256(12)), H);
        TestWots.Key memory b = TestWots.keygen(bytes32(uint256(21)), bytes32(uint256(22)), 3);
        acc = new WotsAccount(p.root(), p.seed, H, b.root(), b.seed, 3, 3 days, EP);
        vm.deal(address(acc), 1 ether);
    }

    function _exec(uint256 leaf) internal returns (uint256 used, bool ok) {
        TestWots.Key memory k = p;
        uint256 vu = block.timestamp + 1 hours;
        bytes32 m = acc.digest(leaf, vu, type(uint256).max, address(sink), 0, CALL_GAS, "");
        (uint256 salt, bytes32[] memory sig) = k.sign(leaf, m);
        bytes32[] memory a = k.auth(leaf);
        uint256 g = gasleft();
        ok = acc.execute{gas: 20_000_000}(leaf, vu, type(uint256).max, address(sink), 0, CALL_GAS, "", salt, sig, a);
        used = g - gasleft();
    }

    function _calleeCost() internal returns (uint256 used) {
        uint256 g = gasleft();
        (bool ok, ) = address(sink).call{gas: CALL_GAS}("");
        used = g - gasleft();
        require(ok, "sink failed");
    }

    function test_returnBomb_execute() public {
        (uint256 g0, bool ok0) = _exec(0);
        sink.setBomb(BOMB);
        (uint256 g1, bool ok1) = _exec(1);
        uint256 callee = _calleeCost();
        emit Log("execute, 0-byte return", g0);
        emit Log("execute, 2MB return", g1);
        emit Log("callee alone, 2MB return (incl. copy here)", callee);
        require(ok0 && ok1, "inner call failed");
        require(acc.nonce() == 2, "nonce");
        // If the account copied the return data it would pay roughly the callee's memory cost a second time.
        require(g1 - g0 < 1_000_000 + (callee * 6) / 10, "return data appears to be copied by execute");
    }

    /// A WOTS-signed UserOperation for execute4337(sink, 0, CALL_GAS, "").
    function _op(uint256 leaf) internal view returns (PqAccount.PackedUserOperation memory o) {
        TestWots.Key memory k = p;
        bytes memory cd = abi.encodeCall(WotsAccount.execute4337, (address(sink), 0, CALL_GAS, bytes("")));
        bytes32 caps = bytes32((uint256(3_000_000) << 128) | 12_300_000);
        bytes32 fees = bytes32((uint256(1) << 128) | 1);
        uint256 vu = block.timestamp + 1 hours;
        (uint256 salt, bytes32[] memory sig) = k.sign(leaf, acc.userOpDigest(leaf, vu, leaf, caps, 0, fees, cd));
        o = PqAccount.PackedUserOperation(address(acc), leaf << 64, "", cd, caps, 0, fees, "",
                                          abi.encodePacked(vu, leaf, caps, uint256(0), fees, salt, sig, k.auth(leaf)));
    }

    /// R2-1: execute4337 needs a validation in the same transaction, so EP is a MiniEntryPoint (validate, then
    /// execute4337 with 20M gas, in one call); g0 / g1 are the execute4337 call alone.
    function test_returnBomb_execute4337() public {
        vm.etch(EP, address(new MiniEntryPoint()).code);
        (bool ok0, , uint256 g0) = MiniEntryPoint(payable(EP)).run(address(acc), _op(0), 20_000_000);
        sink.setBomb(BOMB);
        (bool ok1, , uint256 g1) = MiniEntryPoint(payable(EP)).run(address(acc), _op(1), 20_000_000);
        require(ok0 && ok1, "execute4337 failed");
        uint256 callee = _calleeCost();
        emit Log("execute4337, 0-byte return", g0);
        emit Log("execute4337, 2MB return", g1);
        emit Log("callee alone", callee);
        require(g1 - g0 < 1_000_000 + (callee * 6) / 10, "return data appears to be copied by execute4337");
    }
}
