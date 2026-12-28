// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../src/WotsAccount.sol";
import "../src/GasProbe.sol";

struct VmLog {
    bytes32[] topics;
    bytes data;
    address emitter;
}

interface VmA {
    function etch(address, bytes calldata) external;
    function store(address, bytes32, bytes32) external;
    function deal(address, uint256) external;
    function readFileBinary(string calldata) external view returns (bytes memory);
    function prank(address) external;
    function warp(uint256) external;
    function recordLogs() external;
    function getRecordedLogs() external returns (VmLog[] memory);
    function snapshotState() external returns (uint256);
    function revertToState(uint256) external returns (bool);
}

/// The subset of EntryPoint v0.7 used here (account-abstraction v0.7.0, IEntryPoint / INonceManager).
interface IEntryPoint07 {
    error FailedOp(uint256 opIndex, string reason);
    error FailedOpWithRevert(uint256 opIndex, string reason, bytes inner);
    event UserOperationEvent(bytes32 indexed userOpHash, address indexed sender, address indexed paymaster,
                             uint256 nonce, bool success, uint256 actualGasCost, uint256 actualGasUsed);
    function handleOps(WotsAccount.PackedUserOperation[] calldata ops, address payable beneficiary) external;
    function getNonce(address sender, uint192 key) external view returns (uint256);
    function getUserOpHash(WotsAccount.PackedUserOperation calldata op) external view returns (bytes32);
    function balanceOf(address) external view returns (uint256);
}

/// ERC-4337 path of the v5 account against the REAL EntryPoint v0.7 runtime code (fetched from BSC, code hash
/// 0x8db5ff69…fc58, same as Ethereum) etched at its canonical address. Fixtures: scripts/aa_fixtures.py.
contract WotsAccount4337Test {
    VmA constant vm = VmA(address(uint160(uint256(keccak256("hevm cheat code")))));
    IEntryPoint07 constant EP = IEntryPoint07(0x0000000071727De22E5E9d8BAf0edAc6f37da032);
    address payable constant ACCT = payable(address(0xa7));
    address constant PROBE = address(0xb7);
    address constant NOOP = address(0xdEaF);
    address payable constant BENEFICIARY = payable(address(0xbe));
    uint256 constant CG = 100_000;

    string[] names;
    bytes[] ops;
    bytes direct50;

    event log_named_uint(string key, uint256 val);
    event log_named_array(string key, uint256[] val);

    function setUp() public {
        vm.etch(address(EP), vm.readFileBinary("test/fixtures/entrypoint-v07.bin"));
        bytes32 r;
        bytes32 s;
        (r, s, names, ops, direct50) = abi.decode(vm.readFileBinary("test/fixtures/aa-ops.bin"),
                                                  (bytes32, bytes32, string[], bytes[], bytes));
        vm.etch(ACCT, address(new WotsAccount(r, s, 8, keccak256("backup"), keccak256("backup seed"), 4, 7 days,
                                              address(EP))).code);
        vm.store(ACCT, bytes32(uint256(0)), r);
        vm.store(ACCT, bytes32(uint256(1)), s);
        vm.store(ACCT, bytes32(uint256(2)), bytes32(uint256(1)));
        vm.store(ACCT, bytes32(uint256(4)), keccak256("backup"));
        vm.store(ACCT, bytes32(uint256(5)), keccak256("backup seed"));
        vm.etch(PROBE, address(new GasProbe()).code);
        vm.deal(ACCT, 10 ether);
        vm.warp(1_000_000);
    }

    function uop(string memory n) internal view returns (WotsAccount.PackedUserOperation[] memory arr) {
        for (uint256 i; i < names.length; ++i) {
            if (keccak256(bytes(names[i])) == keccak256(bytes(n))) {
                arr = new WotsAccount.PackedUserOperation[](1);
                arr[0] = abi.decode(ops[i], (WotsAccount.PackedUserOperation));
                return arr;
            }
        }
        revert(string.concat("no fixture ", n));
    }

    function nonce() internal view returns (uint256) {
        return WotsAccount(ACCT).nonce();
    }

    /// handleOps must succeed; returns UserOperationEvent.success and the gas of the handleOps call.
    function lands(string memory n) internal returns (bool success, uint256 g) {
        WotsAccount.PackedUserOperation[] memory arr = uop(n);
        vm.recordLogs();
        g = gasleft();
        EP.handleOps(arr, BENEFICIARY);
        g -= gasleft();
        VmLog[] memory logs = vm.getRecordedLogs();
        bool seen;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(EP) && logs[i].topics[0] == IEntryPoint07.UserOperationEvent.selector) {
                (, success,,) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
                seen = true;
            }
        }
        require(seen, string.concat("no UserOperationEvent: ", n));
    }

    function _revert(string memory n) internal returns (bytes memory ret) {
        WotsAccount.PackedUserOperation[] memory arr = uop(n);
        try EP.handleOps(arr, BENEFICIARY) { revert(string.concat("handleOps accepted: ", n)); }
        catch (bytes memory r) { ret = r; }
    }

    /// FailedOp(0, reason) from EntryPoint (e.g. "AA24 signature error")
    function failedOp(string memory n, string memory reason) internal {
        uint256 before = nonce();
        bytes memory ret = _revert(n);
        require(keccak256(ret) == keccak256(abi.encodeWithSelector(IEntryPoint07.FailedOp.selector, 0, reason)),
                string.concat("wrong FailedOp: ", n));
        require(nonce() == before, string.concat("leaf spent by a failed validation: ", n));
    }

    /// FailedOpWithRevert(0, "AA23 reverted", <account error>)
    function accountReverts(string memory n, bytes4 err) internal {
        uint256 before = nonce();
        bytes memory ret = _revert(n);
        require(bytes4(ret) == IEntryPoint07.FailedOpWithRevert.selector, string.concat("not FailedOpWithRevert: ", n));
        bytes memory body = new bytes(ret.length - 4);
        for (uint256 i; i < body.length; ++i) body[i] = ret[i + 4];
        (uint256 idx, string memory reason, bytes memory inner) = abi.decode(body, (uint256, string, bytes));
        require(idx == 0 && keccak256(bytes(reason)) == keccak256("AA23 reverted"), string.concat("reason: ", n));
        require(bytes4(inner) == err, string.concat("wrong account error: ", n));
        require(nonce() == before, string.concat("leaf spent: ", n));
    }

    function test_selector_and_entrypoint() public view {
        require(WotsAccount.validateUserOp.selector == bytes4(0x19822f7c), "IAccount selector");
        require(WotsAccount(ACCT).entryPoint() == address(EP), "entryPoint");
    }

    function test_noops_gas_and_nonce_mapping() public {
        uint256[] memory gs = new uint256[](16);
        uint256 mean;
        for (uint256 i = 1; i <= 16; ++i) {
            (bool ok, uint256 g) = lands(string.concat("noop", _str(i)));
            require(ok && nonce() == i + 1, "noop");
            require(EP.getNonce(ACCT, uint192(i)) == (i << 64) + 1, "EntryPoint key = leaf, sequence 0 -> 1");
            gs[i - 1] = g;
            mean += g;
        }
        emit log_named_array("handleOps call gas, 16 no-ops", gs);
        emit log_named_uint("handleOps mean call gas", mean / 16);
    }

    /// validateUserOp alone (pranked as EntryPoint), on a state snapshot that is rolled back.
    function test_validate_gas() public {
        WotsAccount.PackedUserOperation[] memory arr = uop("noop2");
        lands("noop1");
        uint256 snap = vm.snapshotState();
        bytes32 h = EP.getUserOpHash(arr[0]);
        vm.prank(address(EP));
        uint256 g = gasleft();
        uint256 vd = WotsAccount(ACCT).validateUserOp(arr[0], h, 0);
        g -= gasleft();
        require(vd == (uint256(1 << 40) << 160) && nonce() == 3, "validated");
        emit log_named_uint("validateUserOp, top-level call (isolate: incl. 21k + calldata; see test/p1)", g);
        vm.revertToState(snap);
    }

    function test_fee_bump_reuses_signature() public {
        WotsAccount.PackedUserOperation[] memory lo = uop("low20");
        WotsAccount.PackedUserOperation[] memory hi = uop("bump20");
        require(keccak256(lo[0].signature) == keccak256(hi[0].signature), "same signature bytes");
        require(EP.getUserOpHash(lo[0]) != EP.getUserOpHash(hi[0]), "different userOpHash");
        uint256 b0 = BENEFICIARY.balance;
        (bool ok,) = lands("bump20");
        require(ok && nonce() == 21, "bumped op landed");
        require(BENEFICIARY.balance > b0, "bundler paid");
        accountReverts("low20", WotsAccount.Used.selector);          // the low-fee twin is now a replay
        accountReverts("bump20", WotsAccount.Used.selector);
    }

    function test_fees_at_caps_land() public {
        (bool ok,) = lands("atCaps20");
        require(ok && nonce() == 21, "at caps");
    }

    function test_rejects_fee_and_gas_over_caps() public {
        accountReverts("overMaxFee20", WotsAccount.FeeCap.selector);
        accountReverts("overPrio20", WotsAccount.FeeCap.selector);
        accountReverts("overVgl20", WotsAccount.FeeCap.selector);
        accountReverts("overCgl20", WotsAccount.FeeCap.selector);
        accountReverts("overPvg20", WotsAccount.FeeCap.selector);
        accountReverts("lowCgl20", WotsAccount.LowGas.selector);     // below the signed callGas floor
        (bool ok,) = lands("low20");                                  // the honest op still lands afterwards
        require(ok, "honest");
    }

    function test_rejects_changed_content() public {
        failedOp("changedTarget20", "AA24 signature error");
        failedOp("changedData20", "AA24 signature error");
        failedOp("changedValue20", "AA24 signature error");
        failedOp("changedCallGas20", "AA24 signature error");
        failedOp("changedSalt20", "AA24 signature error");
        failedOp("changedMaxNonce20", "AA24 signature error");
        failedOp("changedValidUntil20", "AA24 signature error");
        failedOp("changedCaps20", "AA24 signature error");
        failedOp("flippedSig20", "AA24 signature error");
        failedOp("otherLeaf20", "AA24 signature error");
        failedOp("directSigAsUserOp50", "AA24 signature error");   // execute-domain signature, same leaf and call
        accountReverts("shortSig20", WotsAccount.BadSig.selector);
        failedOp("seq1_20", "AA25 invalid account nonce");             // sequence is EntryPoint's; it rejects 1 here
        accountReverts("paymaster20", WotsAccount.Unsupported.selector);
        (bool ok,) = lands("low20");                                  // bad signatures did not spend leaf 20
        require(ok && nonce() == 21, "not spent by failed validation");
    }

    function test_expiry() public {
        failedOp("expired21", "AA22 expired or not due");
        accountReverts("validUntil0_22", WotsAccount.Expired.selector);
    }

    function test_inner_failure_spends_leaf() public {
        (bool ok,) = lands("innerFails30");
        require(!ok && nonce() == 31, "inner failed, leaf spent");
        require(WotsAccount(ACCT).epoch() == 0, "no rotation");
        accountReverts("innerFails30", WotsAccount.Used.selector);
    }

    function test_maxNonce_via_4337() public {
        (bool ok,) = lands("A40");
        require(ok && nonce() == 41, "A");
        accountReverts("B41", WotsAccount.Replaced.selector);
    }

    function test_maxNonce_via_4337_new_first() public {
        (bool ok,) = lands("B41");
        require(ok && nonce() == 42, "B");
        accountReverts("A40", WotsAccount.Used.selector);
    }

    function test_shared_nonce_with_direct_relay() public {
        (bool ok, bytes memory ret) = ACCT.call(direct50);
        require(ok && abi.decode(ret, (bool)) && nonce() == 51, "direct execute at leaf 50");
        accountReverts("uop45", WotsAccount.Used.selector);
        (bool ok2,) = lands("uop51");
        require(ok2 && nonce() == 52, "uop 51");
    }

    /// callGasLimit floor for an op whose callData is `cdLen` bytes (audit N-1: the floor includes the cost of
    /// copying callData; see validateUserOp).
    function floorOf(uint256 cdLen) internal pure returns (uint256) {
        uint256 w = (cdLen + 31) / 32 + 5;
        return CG + CG / 63 + 50_000 + 6 * w + w * w / 512;
    }

    function test_callgas_floor_gives_full_callgas() public {
        // the fixture was built at the pre-N-1 floor (151,587): now one below nothing, rejected, leaf kept
        accountReverts("probeAtFloor60", WotsAccount.LowGas.selector);
        // callGasLimit is not signed: move it to the floor (151,653 for this 164-byte callData), same signature
        WotsAccount.PackedUserOperation[] memory arr = uop("probeAtFloor60");
        uint256 floor_ = floorOf(arr[0].callData.length);
        arr[0].accountGasLimits = bytes32((uint256(arr[0].accountGasLimits) >> 128 << 128) | floor_);
        vm.recordLogs();
        EP.handleOps(arr, BENEFICIARY);
        VmLog[] memory logs = vm.getRecordedLogs();
        bool ok;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(EP) && logs[i].topics[0] == IEntryPoint07.UserOperationEvent.selector) {
                (, ok,,) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
            }
        }
        emit log_named_uint("callGasLimit floor", floor_);
        uint256 seen = GasProbe(payable(PROBE)).seen();
        emit log_named_uint("probe saw gas at callGasLimit = floor", seen);
        require(ok && seen >= CG - 200, "inner call starved at the floor");
    }

    function test_rescue_multicall() public {
        uint256 b = NOOP.balance;
        (bool ok,) = lands("rescue70");
        require(ok && NOOP.balance == b + 1e15, "rescue");
    }

    function test_only_entrypoint() public {
        WotsAccount.PackedUserOperation[] memory arr = uop("noop1");
        try WotsAccount(ACCT).validateUserOp(arr[0], bytes32(0), 1 ether) { revert("outsider validated"); }
        catch (bytes memory r) { require(bytes4(r) == WotsAccount.OnlyEntryPoint.selector, "validate"); }
        try WotsAccount(ACCT).execute4337(NOOP, 1 ether, 0, "") { revert("outsider executed"); }
        catch (bytes memory r) { require(bytes4(r) == WotsAccount.OnlyEntryPoint.selector, "execute4337"); }
        require(nonce() == 1, "nothing spent");
    }

    /// A bundler that gives handleOps too little gas must not be able to make the call fail while the leaf is
    /// spent: for every tx gas limit, either the whole handleOps reverts (leaf kept) or the op succeeds.
    function test_bundler_cannot_starve_execution() public {
        WotsAccount.PackedUserOperation[] memory arr = uop("noop1");
        uint256 reverted;
        uint256 landedOk;
        for (uint256 g = 150_000; g <= 420_000; g += 1_000) {
            uint256 snap = vm.snapshotState();
            vm.recordLogs();
            try EP.handleOps{gas: g}(arr, BENEFICIARY) {
                VmLog[] memory logs = vm.getRecordedLogs();
                bool success;
                for (uint256 i; i < logs.length; ++i) {
                    if (logs[i].topics.length > 0 && logs[i].topics[0] == IEntryPoint07.UserOperationEvent.selector) {
                        (, success,,) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
                    }
                }
                require(success, "handleOps went through with a failed (starved) call: leaf spent");
                ++landedOk;
            } catch {
                require(nonce() == 1, "leaf spent by a reverted handleOps");
                ++reverted;
            }
            vm.revertToState(snap);
        }
        require(reverted > 0 && landedOk > 0, "range did not cover both outcomes");
        emit log_named_uint("gas limits that reverted handleOps", reverted);
        emit log_named_uint("gas limits where the op landed with success", landedOk);
    }

    /// Every unsigned-field variant a third party can build from the published signature (gas limits and fees
    /// anywhere from very low to the signed caps): either handleOps reverts as a whole with the leaf kept, or the
    /// op runs with success. Never "leaf spent, call failed". Inner call: GasProbe (an SSTORE), callGas 100k.
    function test_unsigned_field_sweep() public {
        WotsAccount.PackedUserOperation[] memory arr = uop("probeAtFloor60");
        uint256 floor_ = floorOf(arr[0].callData.length);
        uint256[5] memory vgls = [uint256(40_000), 90_000, 150_000, 220_000, 300_000];
        uint256[4] memory cgls = [floor_ - 1, floor_, floor_ + 20_000, 200_000];
        uint256[3] memory pvgs = [uint256(0), 40_000, 80_000];
        uint256[4] memory fees = [uint256(0), 1 gwei, 2 gwei, 3 gwei];
        uint256[3] memory counts;   // reverted, landed ok, (landed with failed call: must stay 0)
        for (uint256 i; i < vgls.length; ++i) for (uint256 j; j < cgls.length; ++j)
        for (uint256 k; k < pvgs.length; ++k) for (uint256 f; f < fees.length; ++f) {
            arr[0].accountGasLimits = bytes32((vgls[i] << 128) | cgls[j]);
            arr[0].preVerificationGas = pvgs[k];
            arr[0].gasFees = bytes32((fees[(f + 1) % 4] << 128) | fees[f]);   // priority may exceed maxFee too
            uint256 snap = vm.snapshotState();
            vm.recordLogs();
            try EP.handleOps(arr, BENEFICIARY) {
                VmLog[] memory logs = vm.getRecordedLogs();
                bool success;
                for (uint256 x; x < logs.length; ++x) {
                    if (logs[x].topics.length > 0 && logs[x].topics[0] == IEntryPoint07.UserOperationEvent.selector) {
                        (, success,,) = abi.decode(logs[x].data, (uint256, bool, uint256, uint256));
                    }
                }
                if (success) ++counts[1]; else ++counts[2];
            } catch {
                require(nonce() == 1, "leaf spent by a reverted handleOps");
                ++counts[0];
            }
            vm.revertToState(snap);
        }
        emit log_named_uint("variants: handleOps reverted (leaf kept)", counts[0]);
        emit log_named_uint("variants: landed with success", counts[1]);
        emit log_named_uint("variants: landed with a failed call", counts[2]);
        require(counts[2] == 0 && counts[0] > 0 && counts[1] > 0, "sweep");
    }

    function _str(uint256 v) internal pure returns (string memory) {
        if (v < 10) return string(abi.encodePacked(bytes1(uint8(48 + v))));
        return string(abi.encodePacked(bytes1(uint8(48 + v / 10)), bytes1(uint8(48 + v % 10))));
    }
}
