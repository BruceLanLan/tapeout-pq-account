// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../src/WotsAccount.sol";
import "./audit/AuthHarness.sol";

interface VmR {
    function readFileBinary(string calldata) external view returns (bytes memory);
    function warp(uint256) external;
    function prank(address) external;
    function etch(address, bytes calldata) external;
}

/// Backup-root recovery (docs/research/recovery.md). Operations are signed by pq/pqsig.py in
/// scripts/recovery_fixtures.py for the account deployed in setUp (first CREATE of this test contract, chain 31337).
/// Main tree K1 and backup tree B1 both have height 5; recovery moves to K2 / B2; K3 / B3 are third trees.
/// v5: initiations carry a proof of possession of the new main tree; rotate too; a new tree starts at nonce 1.
contract WotsAccountRecoveryTest {
    VmR constant vm = VmR(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 constant DELAY = 7 days;
    uint256 constant T0 = 1_000_000;

    WotsAccount acct;
    address expected;
    bytes32[8] r;   // k1.root, k1.seed, b1.root, b1.seed, k2.root, k2.seed, b2.root, b2.seed
    bytes32[4] r3;  // k3.root, k3.seed, k4.root, k4.seed
    string[] names;
    bytes[] datas;
    bytes[] bad;

    event log_named_uint(string key, uint256 val);

    function setUp() public {
        (expected, r, r3, names, datas, bad) = abi.decode(vm.readFileBinary("test/fixtures/recovery-ops.bin"),
            (address, bytes32[8], bytes32[4], string[], bytes[], bytes[]));
        acct = new WotsAccount(r[0], r[1], 5, r[2], r[3], 5, DELAY, address(0));
        require(address(acct) == expected, "account address differs from the fixtures' (regenerate fixtures)");
        vm.warp(T0);
    }

    function op(string memory n) internal view returns (bytes memory) {
        for (uint256 i; i < names.length; ++i) {
            if (keccak256(bytes(names[i])) == keccak256(bytes(n))) return datas[i];
        }
        revert(string.concat("no fixture ", n));
    }

    function call(string memory n) internal returns (bool ok, bytes memory ret) {
        (ok, ret) = address(acct).call(op(n));
    }

    /// Returns the gas of the account call alone (fixture loaded into memory first; excludes 21000 and calldata).
    function mustLand(string memory n) internal returns (uint256 g) {
        bytes memory d = op(n);
        address a = address(acct);
        g = gasleft();
        (bool ok, bytes memory ret) = a.call(d);
        g -= gasleft();
        require(ok, string.concat("op reverted: ", n));
        if (bytes4(d) == WotsAccount.execute.selector) require(abi.decode(ret, (bool)), string.concat("inner: ", n));
    }

    function mustRevert(string memory n, bytes4 err) internal {
        (bool ok, bytes memory ret) = call(n);
        require(!ok, string.concat("op accepted: ", n));
        require(bytes4(ret) == err, string.concat("wrong error: ", n));
    }

    function finalize() internal returns (bool ok, bytes memory ret) {
        (ok, ret) = address(acct).call(abi.encodeCall(WotsAccount.finalizeRecovery, ()));
    }

    function test_constructor_bounds() public {
        bytes32 a = keccak256("a");
        bytes32 b = keccak256("b");
        try new WotsAccount(a, a, 5, b, b, 5, 3 days - 1, address(0)) { revert("short delay"); } catch {}
        try new WotsAccount(a, a, 5, b, b, 5, 91 days, address(0)) { revert("long delay"); } catch {}
        try new WotsAccount(a, a, 5, 0, b, 5, DELAY, address(0)) { revert("zero backup"); } catch {}
        try new WotsAccount(a, a, 5, a, b, 5, DELAY, address(0)) { revert("backup == root"); } catch {}
        try new WotsAccount(a, a, 5, b, a, 5, DELAY, address(0)) { revert("same pubSeed"); } catch {}
        try new WotsAccount(a, a, 5, b, b, 21, DELAY, address(0)) { revert("BH"); } catch {}
        WotsAccount ok = new WotsAccount(a, a, 5, b, b, 5, 3 days, address(0));
        require(ok.recoveryDelay() == 3 days && ok.backupRoot() == b, "valid deploy");
    }

    /// backup initiates -> not before delay -> anyone finalizes -> new key works, old key and old backup dead
    function test_recovery_full_flow() public {
        uint256 gInit = mustLand("init0");
        require(acct.backupNonce() == 1 && acct.pendingRoot() == r[4] && acct.readyAt() == T0 + DELAY, "pending");
        require(!acct.escalated(), "not escalated");
        (bool ok, bytes memory ret) = finalize();
        require(!ok && bytes4(ret) == WotsAccount.NotReady.selector, "finalize at once");
        vm.warp(T0 + DELAY - 1);
        (ok, ret) = finalize();
        require(!ok && bytes4(ret) == WotsAccount.NotReady.selector, "finalize 1 s early");
        vm.warp(T0 + DELAY);
        uint256 g = gasleft();
        (ok,) = finalize();
        uint256 gFin = g - gasleft();
        require(ok, "finalize");
        require(acct.root() == r[4] && acct.pubSeed() == r[5] && acct.epoch() == 1 && acct.nonce() == 1, "main");
        require(acct.backupRoot() == r[6] && acct.backupPubSeed() == r[7] && acct.backupEpoch() == 1, "backup");
        require(acct.backupNonce() == 0 && acct.pendingRoot() == 0 && acct.readyAt() == 0, "cleared");
        (ok, ret) = finalize();
        require(!ok && bytes4(ret) == WotsAccount.NoPending.selector, "finalize twice");
        mustRevert("newKeyLeaf0", WotsAccount.Used.selector);         // K2 leaf 0 = proof of possession
        uint256 gNew = mustLand("newKeyOp");                          // K2 leaf 1, epoch 1
        mustRevert("oldKeyOp", WotsAccount.BadSig.selector);          // K1 leaf 7 signed for epoch 1
        mustRevert("init1", WotsAccount.BadRoot.selector);            // B1 op targeting K2, now the live root
        mustRevert("oldBackupAfter", WotsAccount.BadSig.selector);    // B1, signed for backupEpoch 1
        mustLand("newBackupInit");                                    // B2 is the live backup
        emit log_named_uint("initiateRecovery call gas", gInit);
        emit log_named_uint("finalizeRecovery call gas", gFin);
        emit log_named_uint("execute no-op with the new key, call gas", gNew);
    }

    function test_primary_cancel() public {
        mustLand("init0");
        (bool ok, bytes memory ret) = address(acct).call(abi.encodeCall(WotsAccount.cancelRecovery, ()));
        require(!ok && bytes4(ret) == WotsAccount.OnlySelf.selector, "outsider cancel");
        uint256 g = mustLand("cancel0");                              // primary veto through execute
        require(acct.pendingRoot() == 0 && acct.vetoes() == 1 && acct.nonce() == 1, "cancelled");
        vm.warp(T0 + DELAY);
        (ok, ret) = finalize();
        require(!ok && bytes4(ret) == WotsAccount.NoPending.selector, "finalize after cancel");
        require(acct.root() == r[0] && acct.epoch() == 0, "main unchanged");
        emit log_named_uint("cancelRecovery via execute, call gas", g);
    }

    function test_backup_one_time_rules() public {
        mustLand("init0");
        mustRevert("init1", WotsAccount.Pending.selector);            // one pending recovery at a time
        mustLand("cancel0");
        mustRevert("init0", WotsAccount.Used.selector);               // replay of a spent backup leaf
        mustLand("init2");                                            // skip: leaf 2 lands, nonce = 3
        require(acct.backupNonce() == 3, "skip");
        mustLand("cancel1");
        mustRevert("init1", WotsAccount.Used.selector);               // held-back leaf 1 is now dead
        mustRevert("init2", WotsAccount.Used.selector);
    }

    function test_backup_signature_binds_every_field() public {
        for (uint256 i; i < bad.length; ++i) {
            (bool ok, bytes memory ret) = address(acct).call(bad[i]);
            require(!ok && bytes4(ret) == WotsAccount.BadSig.selector, "tamper accepted or wrong error");
        }
        require(acct.backupNonce() == 0 && acct.pendingRoot() == 0, "state moved");
        mustRevert("mainSignsRecovery", WotsAccount.BadSig.selector); // primary tree cannot sign a recovery
        mustRevert("backupSignsExecute", WotsAccount.BadSig.selector);// backup tree cannot sign an execute
        mustLand("init0");                                            // the untampered one still lands
    }

    function test_expiry_and_reinstall_guards() public {
        mustRevert("initReinstallMain", WotsAccount.BadRoot.selector);   // new main root == current root
        mustRevert("initReinstallBackup", WotsAccount.BadRoot.selector); // new backup root == current backup root
        vm.warp(1001);
        mustRevert("initExpiring", WotsAccount.Expired.selector);
        require(acct.backupNonce() == 0, "nothing spent");
    }

    /// The primary has no way to replace the backup commitment: no setter, rotate keeps it, and
    /// rotate does not clear a pending recovery.
    function test_primary_cannot_change_backup() public {
        mustLand("init0");
        (bool ok, bytes memory ret) = call("setBackupTry");           // execute -> self.setBackup (no such function)
        require(ok && !abi.decode(ret, (bool)), "setter exists?");
        mustLand("rotateK3");                                         // primary rotates its own tree
        require(acct.root() == r3[0] && acct.epoch() == 1 && acct.nonce() == 1, "rotated");
        require(acct.backupRoot() == r[2] && acct.backupPubSeed() == r[3] && acct.backupEpoch() == 0, "backup kept");
        require(acct.pendingRoot() == r[4], "pending kept");
        vm.warp(T0 + DELAY);
        (ok,) = finalize();
        require(ok && acct.root() == r[4] && acct.epoch() == 2 && acct.backupRoot() == r[6], "recovery wins");
    }

    function innerFails(string memory n) internal {
        (bool ok, bytes memory ret) = call(n);
        require(ok && !abi.decode(ret, (bool)), string.concat("inner call succeeded: ", n));
    }

    /// A stolen primary must not be able to rotate onto the pending root (finalize would then revert forever) or
    /// onto the backup root; checked in the normal and the escalated state.
    function test_primary_cannot_block_finalize() public {
        mustLand("init0");
        innerFails("rotateOntoPending");
        innerFails("rotateOntoBackup");
        // the inner failures above must be BadRoot, not out-of-gas: call rotate as the account itself
        rotateAsSelf(r[4], WotsAccount.BadRoot.selector);             // pendingRoot
        rotateAsSelf(r[2], WotsAccount.BadRoot.selector);             // backupRoot
        rotateAsSelf(r[0], WotsAccount.BadRoot.selector);             // current root
        rotateAsSelf(0, WotsAccount.BadRoot.selector);                // zero root
        rotateAsSelf(r3[0], WotsAccount.BadPop.selector);             // a fresh root, but no valid proof
        require(acct.root() == r[0] && acct.epoch() == 0 && acct.pendingRoot() == r[4], "state");
        vm.warp(T0 + DELAY);
        (bool ok,) = finalize();
        require(ok && acct.root() == r[4] && acct.epoch() == 1, "finalize");
    }

    function rotateAsSelf(bytes32 newRoot, bytes4 err) internal {
        WotsAccount.Proof memory p;
        p.sig = new bytes32[](64);
        p.auth = new bytes32[](5);
        // R2-1 guard: run as the account itself through the test-only harness (same immutables), in one tx
        vm.etch(address(acct), wotsHarnessCode(acct));
        (bool ok, bytes memory ret) = address(acct).call(abi.encodeCall(WotsAccountHarness.asSelf,
                                                         (abi.encodeCall(WotsAccount.rotate, (newRoot, keccak256("seed"), p)))));
        require(!ok, "rotate accepted");
        require(bytes4(ret) == err, "rotate: wrong error");
    }

    /// v5: initiation needs a valid proof of possession of the new main tree (kind 1, backupEpoch + 1, leaf 0).
    function test_recovery_proof_of_possession() public {
        mustRevert("initPopWrongKind", WotsAccount.BadPop.selector);
        mustRevert("initPopWrongEpoch", WotsAccount.BadPop.selector);
        mustRevert("initPopOtherTree", WotsAccount.BadPop.selector);
        mustRevert("initPopLeaf1", WotsAccount.BadPop.selector);
        mustRevert("initPopDummy", WotsAccount.BadPop.selector);
        mustRevert("initPopShort", WotsAccount.BadPop.selector);
        mustRevert("initZeroRoot", WotsAccount.BadRoot.selector);
        require(acct.backupNonce() == 0 && acct.pendingRoot() == 0, "nothing spent");
        mustLand("init0");
    }

    function test_primary_cannot_block_escalated_finalize() public {
        mustLand("init0");
        mustLand("cancel0");
        mustLand("init1");
        mustLand("cancel1");
        mustLand("init2");
        require(acct.escalated(), "escalated");
        innerFails("rotateOntoPending");
        rotateAsSelf(r[4], WotsAccount.BadRoot.selector);
        require(acct.pendingRoot() == r[4] && acct.root() == r[0], "state");
        vm.warp(block.timestamp + 3 * DELAY);
        (bool ok,) = finalize();
        require(ok && acct.root() == r[4], "finalize");
    }

    /// After MAX_VETOES vetoes the next recovery waits 3 * delay and cannot be vetoed.
    function test_escalation() public {
        mustLand("init0");
        mustLand("cancel0");
        mustLand("init1");
        mustLand("cancel1");
        require(acct.vetoes() == 2, "two vetoes");
        uint256 t = block.timestamp;
        mustLand("init2");
        require(acct.escalated() && acct.readyAt() == t + 3 * DELAY, "escalated");
        (bool ok, bytes memory ret) = call("cancel2");                // veto through execute: inner call fails
        require(ok && !abi.decode(ret, (bool)), "escalated veto");
        require(acct.nonce() == 3 && acct.pendingRoot() == r[4] && acct.vetoes() == 2, "pending survives");
        vm.warp(t + DELAY);
        (ok, ret) = finalize();
        require(!ok && bytes4(ret) == WotsAccount.NotReady.selector, "escalated after 1x delay");
        vm.warp(t + 3 * DELAY);
        (ok,) = finalize();
        require(ok && acct.root() == r[4] && acct.vetoes() == 0 && acct.backupEpoch() == 1, "escalated finalize");
    }

    function test_void_backup() public {
        mustLand("initVoid");
        vm.warp(T0 + DELAY);
        (bool ok,) = finalize();
        require(ok && acct.backupRoot() == 0 && acct.root() == r[4], "voided");
        mustLand("newKeyOp");
        mustRevert("newBackupInit", WotsAccount.NoBackup.selector);
    }
}
