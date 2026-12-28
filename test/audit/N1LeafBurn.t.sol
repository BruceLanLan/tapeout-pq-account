// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../../src/PqAccount.sol";
import "../../src/WotsAccount.sol";
import "./TestWots.sol";

/// Audit N-1 (docs/audit/SCOPE-zh.md 5.3): execute4337 copies `data` to memory before its gasleft() check, and
/// callGasLimit is not signed (only its cap). Before the fix the validation floor had no data-length term, so anyone
/// could submit a large-data op with callGasLimit at the floor: validation passed, the leaf was spent, execution
/// reverted LowGas and the inner call never ran.
///
/// These tests put callGasLimit at EXACTLY the floor validateUserOp accepts and require, for every data size, that
/// the inner call runs with the full signed callGas; and at floor - 1 that validation rejects with LowGas and the
/// leaf is kept. Never "leaf spent + LowGas". Path: real EntryPoint v0.7 bytecode (test/fixtures).

interface VmN1 {
    struct Log { bytes32[] topics; bytes data; address emitter; }
    function etch(address, bytes calldata) external;
    function deal(address, uint256) external;
    function warp(uint256) external;
    function readFileBinary(string calldata) external view returns (bytes memory);
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory);
}

/// Test-only verifier (BEP-736 interface): valid iff sig == keccak(pk ‖ m). NOT a signature scheme.
contract N1Verifier {
    fallback(bytes calldata i) external returns (bytes memory) {
        if (i.length != 96) return abi.encode(uint256(0));
        return abi.encode(bytes32(i[64:96]) == keccak256(i[0:64]) ? uint256(1) : uint256(0));
    }
}

/// Inner-call target: counts calls, records the gas and the data length it received.
contract N1Probe {
    uint256 public calls;
    uint256 public seen;
    uint256 public len;

    fallback() external payable {
        seen = gasleft();
        ++calls;
        len = msg.data.length;
    }
}

/// Stands in for EntryPoint in the direct measurements: calls the account with an exact gas amount (nested call,
/// so no transaction-level accounting is involved).
contract N1Caller {
    function exec(address acct, bytes calldata cd, uint256 gas_) external returns (bool ok, bytes4 err) {
        bytes memory c = cd;
        bytes32 r;
        assembly {
            ok := call(gas_, acct, 0, add(c, 0x20), mload(c), 0, 0)
            if and(iszero(ok), gt(returndatasize(), 3)) { returndatacopy(0, 0, 4) r := mload(0) }
        }
        err = bytes4(r);
    }
}

contract N1LeafBurnTest {
    using TestWots for TestWots.Key;

    VmN1 constant vm = VmN1(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant EP = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
    bytes32 constant UOP_EVENT =
        keccak256("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)");
    bytes4 constant FAILED_OP_WITH_REVERT = bytes4(keccak256("FailedOpWithRevert(uint256,string,bytes)"));
    string constant HANDLE_OPS = "handleOps((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)[],address)";
    uint256 constant VU = 1 << 40;
    uint256 constant CG = 100_000;
    uint256 constant H5 = 4;
    bytes32 constant PK = keccak256("n1 mock pk");

    N1Probe probe;
    N1Caller caller;
    PqAccount v6;          // entryPoint = EP, primary = mock external key (leaves are not scarce)
    WotsAccount v5;        // entryPoint = EP, WOTS tree of height H5
    PqAccount v6d;         // entryPoint = caller (direct measurements)
    WotsAccount v5d;

    event log_named_uint(string key, uint256 val);

    function setUp() public {
        vm.etch(EP, vm.readFileBinary("test/fixtures/entrypoint-v07.bin"));
        probe = new N1Probe();
        caller = new N1Caller();
        address mock = address(new N1Verifier());
        PqAccount.Key memory k = PqAccount.Key(mock, keccak256(abi.encodePacked(mock, PK)), 0);
        PqAccount.Key memory b = PqAccount.Key(address(0), keccak256("n1 backup"), keccak256("n1 backup seed"));
        v6 = new PqAccount(k, 4, b, 4, 7 days, EP);
        v6d = new PqAccount(k, 4, b, 4, 7 days, address(caller));
        TestWots.Key memory p = _k5();
        v5 = new WotsAccount(p.root(), p.seed, H5, keccak256("n1 backup"), keccak256("n1 backup seed"), 4, 7 days, EP);
        v5d = new WotsAccount(p.root(), p.seed, H5, keccak256("n1 backup"), keccak256("n1 backup seed"), 4, 7 days,
                              address(caller));
        vm.deal(address(v6), 100 ether);
        vm.deal(address(v5), 100 ether);
        vm.warp(1_000_000);
    }

    function _k5() internal pure returns (TestWots.Key memory) {
        return TestWots.keygen(bytes32(uint256(0x4e31)), bytes32(uint256(0x4e32)), H5);
    }

    /// The floor validateUserOp enforces (kept in step with src by the floor - 1 assertions below).
    function floorOf(uint256 callGas, uint256 cdLen) internal pure returns (uint256) {
        uint256 w = (cdLen + 31) / 32 + 5;
        return callGas + callGas / 63 + 50_000 + 6 * w + w * w / 512;
    }

    /// The floor before the fix (for the log only).
    function oldFloorOf(uint256 callGas) internal pure returns (uint256) {
        return callGas + callGas / 63 + 50_000;
    }

    /// Generous verification gas: validation hashes callData (copy + keccak + memory growth).
    function vglOf(uint256 cdLen) internal pure returns (uint256) {
        uint256 w = cdLen / 32 + 8;
        return 1_500_000 + 40 * w + w * w / 128;
    }

    // ------------------------------------------------------------------ EntryPoint plumbing

    /// Returns (reverted, account error inside FailedOpWithRevert, UserOperationEvent.success).
    function _handle(bytes memory handleOpsCall) internal returns (bool reverted, bytes4 acctErr, bool success) {
        vm.recordLogs();
        (bool ok, bytes memory ret) = EP.call(handleOpsCall);
        if (!ok) {
            reverted = true;
            if (bytes4(ret) == FAILED_OP_WITH_REVERT) {
                bytes memory body = new bytes(ret.length - 4);
                for (uint256 i; i < body.length; ++i) body[i] = ret[i + 4];
                (, , bytes memory inner) = abi.decode(body, (uint256, string, bytes));
                acctErr = bytes4(inner);
            }
            return (reverted, acctErr, false);
        }
        VmN1.Log[] memory logs = vm.getRecordedLogs();
        bool seenEvent;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == EP && logs[i].topics.length > 0 && logs[i].topics[0] == UOP_EVENT) {
                (, success,,) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
                seenEvent = true;
            }
        }
        require(seenEvent, "no UserOperationEvent");
    }

    /// One signature, two submissions: callGasLimit is not signed, so the submitter picks it (here `cglA`, `cglB`).
    function _v6calls(uint256 leaf, bytes memory cd, uint256 cglA, uint256 cglB)
        internal view returns (bytes memory a, bytes memory b)
    {
        uint256 vgl = vglOf(cd.length);
        bytes32 gasCaps = bytes32((vgl << 128) | floorOf(MAX_CG, cd.length));
        bytes32 feeCaps = bytes32((uint256(1) << 128) | 1);
        bytes32 m = v6.userOpDigest(leaf, VU, leaf, gasCaps, 0, feeCaps, cd);
        bytes memory sig = abi.encodePacked(VU, leaf, gasCaps, uint256(0), feeCaps,
                                            uint16(32), PK, keccak256(abi.encodePacked(PK, m)));
        PqAccount.PackedUserOperation[] memory arr = new PqAccount.PackedUserOperation[](1);
        arr[0] = PqAccount.PackedUserOperation(address(v6), leaf << 64, "", cd, bytes32((vgl << 128) | cglA), 0,
                                               feeCaps, "", sig);
        a = abi.encodeWithSignature(HANDLE_OPS, arr, address(0xbe));
        arr[0].accountGasLimits = bytes32((vgl << 128) | cglB);
        b = abi.encodeWithSignature(HANDLE_OPS, arr, address(0xbe));
    }

    uint256 constant MAX_CG = 30_000_000;

    function _v5calls(uint256 leaf, bytes memory cd, uint256 cglA, uint256 cglB)
        internal view returns (bytes memory a, bytes memory b)
    {
        uint256 vgl = vglOf(cd.length);
        bytes32 gasCaps = bytes32((vgl << 128) | floorOf(MAX_CG, cd.length));
        bytes32 feeCaps = bytes32((uint256(1) << 128) | 1);
        bytes32 m = v5.userOpDigest(leaf, VU, leaf, gasCaps, 0, feeCaps, cd);
        TestWots.Key memory k = _k5();
        (uint256 salt, bytes32[] memory sg) = k.sign(leaf, m);
        bytes memory sig = abi.encodePacked(VU, leaf, gasCaps, uint256(0), feeCaps, salt, sg, k.auth(leaf));
        WotsAccount.PackedUserOperation[] memory arr = new WotsAccount.PackedUserOperation[](1);
        arr[0] = WotsAccount.PackedUserOperation(address(v5), leaf << 64, "", cd, bytes32((vgl << 128) | cglA), 0,
                                                 feeCaps, "", sig);
        a = abi.encodeWithSignature(HANDLE_OPS, arr, address(0xbe));
        arr[0].accountGasLimits = bytes32((vgl << 128) | cglB);
        b = abi.encodeWithSignature(HANDLE_OPS, arr, address(0xbe));
    }

    /// One data size on v6 (external so each size starts with fresh memory).
    /// At floor - 1: AA23 with LowGas, leaf kept. At the floor: op success, inner call ran once with the full callGas.
    function v6Case(uint256 size, uint256 callGas) external {
        require(msg.sender == address(this), "self");
        bytes memory cd = abi.encodeCall(PqAccount.execute4337, (address(probe), 0, callGas, new bytes(size)));
        uint256 fl = floorOf(callGas, cd.length);
        uint256 leaf = v6.nonce();
        uint256 calls0 = probe.calls();

        (bytes memory below, bytes memory atFloor) = _v6calls(leaf, cd, fl - 1, fl);
        (bool reverted, bytes4 err, ) = _handle(below);
        require(reverted && err == PqAccount.LowGas.selector, "v6: floor - 1 not rejected with LowGas");
        require(v6.nonce() == leaf && probe.calls() == calls0, "v6: floor - 1 spent the leaf or ran the call");

        bool success;
        (reverted, err, success) = _handle(atFloor);
        if (reverted) {
            require(v6.nonce() == leaf, "v6: handleOps reverted but the leaf was spent");
            revert("v6: op at the floor was rejected (expected to land)");
        }
        require(v6.nonce() == leaf + 1, "v6: nonce");
        require(success, "v6: N-1 leaf spent, execution failed (LowGas)");
        require(probe.calls() == calls0 + 1 && probe.len() == size, "v6: inner call did not run");
        require(probe.seen() <= callGas && probe.seen() + 200 >= callGas, "v6: inner call did not get callGas");
        emit log_named_uint("v6 data bytes", size);
        emit log_named_uint("  callGasLimit = floor", fl);
        emit log_named_uint("  floor before the fix", oldFloorOf(callGas));
        emit log_named_uint("  probe saw gas", probe.seen());
    }

    function v5Case(uint256 size, uint256 callGas) external {
        require(msg.sender == address(this), "self");
        bytes memory cd = abi.encodeCall(WotsAccount.execute4337, (address(probe), 0, callGas, new bytes(size)));
        uint256 fl = floorOf(callGas, cd.length);
        uint256 leaf = v5.nonce();
        uint256 calls0 = probe.calls();

        (bytes memory below, bytes memory atFloor) = _v5calls(leaf, cd, fl - 1, fl);
        (bool reverted, bytes4 err, ) = _handle(below);
        require(reverted && err == WotsAccount.LowGas.selector, "v5: floor - 1 not rejected with LowGas");
        require(v5.nonce() == leaf && probe.calls() == calls0, "v5: floor - 1 spent the leaf or ran the call");

        bool success;
        (reverted, err, success) = _handle(atFloor);
        if (reverted) {
            require(v5.nonce() == leaf, "v5: handleOps reverted but the leaf was spent");
            revert("v5: op at the floor was rejected (expected to land)");
        }
        require(v5.nonce() == leaf + 1, "v5: nonce");
        require(success, "v5: N-1 leaf spent, execution failed (LowGas)");
        require(probe.calls() == calls0 + 1 && probe.len() == size, "v5: inner call did not run");
        require(probe.seen() <= callGas && probe.seen() + 200 >= callGas, "v5: inner call did not get callGas");
        emit log_named_uint("v5 data bytes", size);
        emit log_named_uint("  callGasLimit = floor", fl);
        emit log_named_uint("  probe saw gas", probe.seen());
    }

    /// v6 through EntryPoint v0.7, callGasLimit exactly at the floor. 2,097,152 bytes is more than a transaction
    /// under a 16,777,216 gas cap can carry (4 gas per zero calldata byte plus this floor already exceeds it).
    function test_N1_v6_floor_runs_inner_call_all_sizes() public {
        uint256[12] memory sizes = [uint256(0), 1, 31, 32, 33, 1_000, 32_000, 48_000, 99_996, 100_000, 250_000,
                                    500_000];
        for (uint256 i; i < sizes.length; ++i) this.v6Case(sizes[i], CG);
    }

    function test_N1_v6_floor_runs_inner_call_1MB() public { this.v6Case(1_048_576, CG); }

    function test_N1_v6_floor_runs_inner_call_2MB() public { this.v6Case(2_097_152, CG); }

    /// Other callGas values at sizes that failed before the fix (floor scales with callGas; MAX_CALL_GAS included).
    function test_N1_v6_floor_other_callgas() public {
        this.v6Case(48_000, 70_000);
        this.v6Case(48_000, 1_000_000);
        this.v6Case(100_000, 30_000_000);
        this.v6Case(1_048_576, 30_000_000);
    }

    /// v5 (WotsAccount) through EntryPoint v0.7, signed in Solidity (TestWots), callGasLimit exactly at the floor.
    function test_N1_v5_floor_runs_inner_call_all_sizes() public {
        uint256[7] memory sizes = [uint256(0), 1_000, 32_000, 48_000, 99_996, 100_000, 500_000];
        for (uint256 i; i < sizes.length; ++i) this.v5Case(sizes[i], CG);
    }

    function test_N1_v5_floor_runs_inner_call_1MB() public { this.v5Case(1_048_576, CG); }

    function test_N1_v5_floor_runs_inner_call_2MB() public { this.v5Case(2_097_152, CG); }

    // ------------------------------------------------------------------ direct measurement of the margin

    /// Smallest gas at which a direct execute4337 call succeeds, by bisection. Requires success at `fl`.
    function _minGas(address acct, bytes memory cd, uint256 fl) internal returns (uint256) {
        (bool ok, ) = caller.exec(acct, cd, fl);
        require(ok, "N-1: execute4337 fails with gas = floor");
        uint256 lo = fl - 16_384;                    // fails (checked), keeps the bisection short
        (ok, ) = caller.exec(acct, cd, lo);
        require(!ok, "N-1: margin above 16,384 gas (bound far looser than stated)");
        uint256 hi = fl;                             // succeeds
        while (hi - lo > 1) {
            uint256 mid = (lo + hi) / 2;
            (ok, ) = caller.exec(acct, cd, mid);
            if (ok) hi = mid; else lo = mid;
        }
        return hi;
    }

    /// R2-1: execute4337 needs the auth that a good validateUserOp sets in the same transaction. One real
    /// validation (through the caller, which is v6d / v5d's EntryPoint) at the start of each marginCase, which is
    /// one transaction: as in a real bundle, `epoch` is then warm when execute4337 reads it.
    function _validateOnce(bool isV6) internal {
        bytes memory cd = abi.encodeCall(PqAccount.execute4337, (address(probe), 0, CG, bytes("")));
        bytes32 gasCaps = bytes32((uint256(2_000_000) << 128) | 1_000_000);
        bytes32 feeCaps = bytes32((uint256(1) << 128) | 1);
        bytes32 agl = bytes32((uint256(2_000_000) << 128) | 1_000_000);
        bytes memory vcall;
        if (isV6) {
            uint256 leaf = v6d.nonce();
            bytes32 m = v6d.userOpDigest(leaf, VU, leaf, gasCaps, 0, feeCaps, cd);
            PqAccount.PackedUserOperation memory op = PqAccount.PackedUserOperation(address(v6d), leaf << 64, "", cd,
                agl, 0, feeCaps, "", abi.encodePacked(VU, leaf, gasCaps, uint256(0), feeCaps, uint16(32), PK,
                                                     keccak256(abi.encodePacked(PK, m))));
            vcall = abi.encodeCall(PqAccount.validateUserOp, (op, bytes32(0), 0));
        } else {
            uint256 leaf = v5d.nonce();
            bytes32 m = v5d.userOpDigest(leaf, VU, leaf, gasCaps, 0, feeCaps, cd);
            TestWots.Key memory k = _k5();
            (uint256 salt, bytes32[] memory sg) = k.sign(leaf, m);
            WotsAccount.PackedUserOperation memory op = WotsAccount.PackedUserOperation(address(v5d), leaf << 64, "",
                cd, agl, 0, feeCaps, "", abi.encodePacked(VU, leaf, gasCaps, uint256(0), feeCaps, salt, sg,
                                                          k.auth(leaf)));
            vcall = abi.encodeCall(WotsAccount.validateUserOp, (op, bytes32(0), 0));
        }
        (bool ok, ) = caller.exec(isV6 ? address(v6d) : address(v5d), vcall, 3_000_000);
        require(ok, "N-1: validation before the margin measurement failed");
    }

    function marginCase(bool isV6, bytes calldata cd, uint256 callGas, string calldata what) external {
        require(msg.sender == address(this), "self");
        address acct = isV6 ? address(v6d) : address(v5d);
        _validateOnce(isV6);
        uint256 fl = floorOf(callGas, cd.length);
        uint256 min = _minGas(acct, cd, fl);
        (, bytes4 err) = caller.exec(acct, cd, min - 1);
        require(err == PqAccount.LowGas.selector, "threshold is not the LowGas check");
        emit log_named_uint(what, cd.length);
        emit log_named_uint("  floor - smallest gas that passes", fl - min);
        // the margin is what is left of the 10,000 gap after fixed costs, plus the bound's slack: never negative
        // (checked by _minGas), and it must not grow into a second hidden constant either
        require(fl - min <= 10_000 + cd.length / 1024, "bound is far looser than stated");
    }

    function _canon(uint256 size) internal view returns (bytes memory) {
        return abi.encodeCall(PqAccount.execute4337, (address(probe), 0, CG, new bytes(size)));
    }

    /// For each size: floor - (smallest gas at which execute4337 passes its gasleft() check) >= 0, both accounts.
    function test_N1_margin_direct_canonical() public {
        uint256[9] memory sizes = [uint256(0), 31, 32, 33, 1_000, 32_000, 48_000, 99_996, 100_000];
        for (uint256 i; i < sizes.length; ++i) {
            this.marginCase(true, _canon(sizes[i]), CG, "v6 canonical, callData bytes");
            this.marginCase(false, _canon(sizes[i]), CG, "v5 canonical, callData bytes");
        }
    }

    function test_N1_margin_direct_canonical_500k() public {
        this.marginCase(true, _canon(500_000), CG, "v6 canonical, callData bytes");
        this.marginCase(false, _canon(500_000), CG, "v5 canonical, callData bytes");
    }

    function test_N1_margin_direct_canonical_v6_1MB() public {
        this.marginCase(true, _canon(1_048_576), CG, "v6 canonical, callData bytes");
    }

    function test_N1_margin_direct_canonical_v5_1MB() public {
        this.marginCase(false, _canon(1_048_576), CG, "v5 canonical, callData bytes");
    }

    function test_N1_margin_direct_canonical_v6_2MB() public {
        this.marginCase(true, _canon(2_097_152), CG, "v6 canonical, callData bytes");
    }

    function test_N1_margin_direct_canonical_v5_2MB() public {
        this.marginCase(false, _canon(2_097_152), CG, "v5 canonical, callData bytes");
    }

    /// Encodings the ABI decoder accepts where `data` overlaps the head, so data.length is closer to
    /// callData.length than in the canonical layout (the bound uses callData.length, so it must still hold).
    function test_N1_margin_direct_overlapping_encodings() public {
        uint256[3] memory lens = [uint256(99_996), 100_000, 100_028];
        for (uint256 i; i < lens.length; ++i) {
            uint256 L = lens[i];
            // offset = 0: the length word is the `target` word, data starts at the `value` word.
            // callData.length = 36 + L exactly (the decoder's minimum for this length).
            bytes memory a = abi.encodePacked(PqAccount.execute4337.selector, L, uint256(0), CG, uint256(0),
                                              new bytes(L - 96));
            require(a.length == 36 + L, "len a");
            this.marginCase(true, a, CG, "v6 offset 0, callData bytes");
            this.marginCase(false, a, CG, "v5 offset 0, callData bytes");
            // offset = 0x40: the length word is the `callGas` word, data starts at the offset word.
            bytes memory b = abi.encodePacked(PqAccount.execute4337.selector, uint256(uint160(address(probe))),
                                              uint256(0), L, uint256(0x40), new bytes(L - 32));
            require(b.length == 100 + L, "len b");
            this.marginCase(true, b, L, "v6 offset 0x40, callData bytes");
            this.marginCase(false, b, L, "v5 offset 0x40, callData bytes");
        }
    }
}
