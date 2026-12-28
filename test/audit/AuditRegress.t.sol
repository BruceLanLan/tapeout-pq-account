// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../../src/WotsAccount.sol";
import "../../src/GasProbe.sol";

interface VmP {
    function etch(address, bytes calldata) external;
    function store(address, bytes32, bytes32) external;
    function deal(address, uint256) external;
    function readFileBinary(string calldata) external view returns (bytes memory);
    function warp(uint256) external;
    function snapshotState() external returns (uint256);
    function revertToState(uint256) external returns (bool);
}

interface IEP {
    function handleOps(WotsAccount.PackedUserOperation[] calldata ops, address payable beneficiary) external;
    function getNonce(address sender, uint192 key) external view returns (uint256);
}

contract AuditPoC {
    VmP constant vm = VmP(address(uint160(uint256(keccak256("hevm cheat code")))));
    IEP constant EP = IEP(0x0000000071727De22E5E9d8BAf0edAc6f37da032);
    address payable constant ACCT = payable(address(0xa7));
    address payable constant ACCT2 = payable(address(0xa8));
    address constant PROBE = address(0xb7);

    bytes32 r1; bytes32 s1; bytes32 r2; bytes32 s2;
    string[] names; bytes[] ops; bytes rotateExec; bytes bigExec;

    event log_named_uint(string key, uint256 val);
    event log_named_bytes(string key, bytes val);

    function setUp() public {
        vm.etch(address(EP), vm.readFileBinary("test/fixtures/entrypoint-v07.bin"));
        (r1, s1, r2, s2, names, ops, rotateExec, bigExec) = abi.decode(vm.readFileBinary("test/fixtures/poc.bin"),
            (bytes32, bytes32, bytes32, bytes32, string[], bytes[], bytes, bytes));
        bytes memory code = address(new WotsAccount(r1, s1, 3, keccak256("backup"), keccak256("backup seed"), 4,
                                                    7 days, address(EP))).code;
        _init(ACCT, code);
        _init(ACCT2, code);
        vm.etch(PROBE, address(new GasProbe()).code);
        vm.warp(1_000_000);
    }

    function _init(address payable a, bytes memory code) internal {
        vm.etch(a, code);
        vm.store(a, bytes32(uint256(0)), r1);
        vm.store(a, bytes32(uint256(1)), s1);
        vm.store(a, bytes32(uint256(2)), bytes32(uint256(1)));
        vm.store(a, bytes32(uint256(4)), keccak256("backup"));
        vm.store(a, bytes32(uint256(5)), keccak256("backup seed"));
        vm.deal(a, 10 ether);
    }

    function uop(string memory n) internal view returns (WotsAccount.PackedUserOperation[] memory arr) {
        for (uint256 i; i < names.length; ++i) if (keccak256(bytes(names[i])) == keccak256(bytes(n))) {
            arr = new WotsAccount.PackedUserOperation[](1);
            arr[0] = abi.decode(ops[i], (WotsAccount.PackedUserOperation));
            return arr;
        }
        revert(n);
    }

    /// After rotate, the new tree cannot use (via 4337) any leaf index the old tree already used via 4337:
    /// EntryPoint's nonceSequenceNumber[acct][leaf] is 1, the account insists on sequence 0.
    function test_poc_entrypoint_key_not_reset_by_rotate() public {
        EP.handleOps(uop("t1_leaf1"), payable(address(0xbe)));
        require(EP.getNonce(ACCT, 1) == (uint256(1) << 64) | 1, "seq for key 1 should be 1");
        (bool ok,) = ACCT.call(rotateExec);
        require(ok && WotsAccount(ACCT).root() == r2 && WotsAccount(ACCT).nonce() == 1, "rotate");
        emit log_named_uint("epoch", WotsAccount(ACCT).epoch());
        try EP.handleOps(uop("t2_leaf1"), payable(address(0xbe))) { revert("t2 leaf1 landed (no bug)"); }
        catch (bytes memory e) { emit log_named_bytes("t2_leaf1 revert", e); }
        EP.handleOps(uop("t2_leaf3"), payable(address(0xbe)));
        require(WotsAccount(ACCT).nonce() == 4, "t2 leaf3 should land");
    }

    /// After the fix: the bundler uses EntryPoint's current sequence for key 1; the same signature lands.
    function test_fixed_t2_leaf1_with_sequence1() public {
        EP.handleOps(uop("t1_leaf1"), payable(address(0xbe)));
        (bool ok,) = ACCT.call(rotateExec);
        require(ok && WotsAccount(ACCT).nonce() == 1, "rotate");
        WotsAccount.PackedUserOperation[] memory o = uop("t2_leaf1");
        o[0].nonce = EP.getNonce(ACCT, 1);
        require(o[0].nonce == (uint256(1) << 64) | 1, "seq");
        EP.handleOps(o, payable(address(0xbe)));
        require(WotsAccount(ACCT).nonce() == 2, "t2 leaf1 landed with sequence 1");
    }

    /// Large `data`: gasleft() check passes but memory expansion for copying `data` eats the slack, so the inner
    /// call receives less than the signed callGas, and the leaf is spent.
    function test_poc_large_data_starves_inner_call() public {
        uint256 lo = 100_000; uint256 hi = 3_000_000;
        while (hi - lo > 1) {
            uint256 mid = (lo + hi) / 2;
            uint256 snap = vm.snapshotState();
            (bool ok,) = ACCT2.call{gas: mid}(bigExec);
            vm.revertToState(snap);
            if (ok) hi = mid; else lo = mid;
        }
        (bool ok2,) = ACCT2.call{gas: hi}(bigExec);
        require(ok2, "min gas call");
        emit log_named_uint("min outer gas", hi);
        emit log_named_uint("probe saw gasleft", GasProbe(payable(PROBE)).seen());
        emit log_named_uint("account nonce", WotsAccount(ACCT2).nonce());
        require(GasProbe(payable(PROBE)).seen() >= 100_000 - 200, "L-1 regression: inner call starved");
    }
}
