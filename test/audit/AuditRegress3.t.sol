// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
import "../../src/WotsAccount.sol";
import "../../src/GasProbe.sol";
interface VmR {
    function etch(address, bytes calldata) external;
    function store(address, bytes32, bytes32) external;
    function readFileBinary(string calldata) external view returns (bytes memory);
    function warp(uint256) external;
    function snapshotState() external returns (uint256);
    function revertToState(uint256) external returns (bool);
}
contract AuditPoC3 {
    VmR constant vm = VmR(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant PROBE = address(0xb7);
    event log_named_uint(string key, uint256 val);
    /// For each data length: the smallest outer gas at which execute succeeds, and the gas the probe received
    /// (signed callGas = 100,000; GasProbe's own entry overhead is < 100 gas).
    function test_poc_data_length_sweep() public {
        (bytes32 r, bytes32 s, uint256[] memory sizes, bytes[] memory execs) =
            abi.decode(vm.readFileBinary("test/fixtures/poc3.bin"), (bytes32, bytes32, uint256[], bytes[]));
        bytes memory code = address(new WotsAccount(r, s, 3, keccak256("b"), keccak256("bs"), 3, 7 days,
                                                    address(0))).code;
        vm.etch(PROBE, address(new GasProbe()).code);
        vm.warp(1_000_000);
        for (uint256 i; i < sizes.length; ++i) {
            address a = address(uint160(0x1000 + i));
            vm.etch(a, code);
            vm.store(a, bytes32(uint256(0)), r);
            vm.store(a, bytes32(uint256(1)), s);
            vm.store(a, bytes32(uint256(2)), bytes32(uint256(1)));
            vm.store(a, bytes32(uint256(4)), keccak256("b"));
            uint256 lo = 100_000; uint256 hi = 3_000_000;
            while (hi - lo > 1) {
                uint256 mid = (lo + hi) / 2;
                uint256 snap = vm.snapshotState();
                (bool ok,) = a.call{gas: mid}(execs[i]);
                vm.revertToState(snap);
                if (ok) hi = mid; else lo = mid;
            }
            vm.store(PROBE, bytes32(0), bytes32(0));
            (bool ok2, bytes memory ret) = a.call{gas: hi}(execs[i]);
            require(ok2);
            emit log_named_uint("  execute returned ok (inner call succeeded)", abi.decode(ret, (bool)) ? 1 : 0);
            emit log_named_uint("data bytes", sizes[i]);
            emit log_named_uint("  probe received", GasProbe(payable(PROBE)).seen());
        }
    }
}
