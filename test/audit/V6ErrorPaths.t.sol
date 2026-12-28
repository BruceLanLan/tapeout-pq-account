// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../../src/PqAccount.sol";
import {WotsAccount} from "../../src/WotsAccount.sol";
import "./TestWots.sol";
import {Sink} from "./WotsInvariant.t.sol";
import "./AuthHarness.sol";

/// v6 (src/PqAccount.sol) revert / return paths that had no v6 test (docs/audit/SCOPE-zh.md, section 4.1 and
/// auditor question 10). Every negative case has a positive control next to it: the same operation with the one
/// condition undone lands. Signatures are made here (mock external verifier, TestWots for WOTS keys): no fixture.
///
/// Line numbers below refer to src/PqAccount.sol at the time of writing.

interface VmE {
    function etch(address, bytes calldata) external;
    function deal(address, uint256) external;
    function warp(uint256) external;
    function prank(address) external;
    function readFileBinary(string calldata) external view returns (bytes memory);
}

/// Test-only verifier (BEP-736 interface): valid iff sig == keccak(pk ‖ m). NOT a signature scheme.
contract EVerifier {
    fallback(bytes calldata i) external returns (bytes memory) {
        if (i.length != 96) return abi.encode(uint256(0));
        return abi.encode(bytes32(i[64:96]) == keccak256(i[0:64]) ? uint256(1) : uint256(0));
    }
}

contract V6ErrorPathsTest {
    using TestWots for TestWots.Key;

    VmE constant vm = VmE(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant EPX = address(0xE9);                                   // pranked entry point
    address constant EP07 = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;     // real EntryPoint v0.7 bytecode
    uint256 constant T0 = 1_000_000;
    uint256 constant DELAY = 7 days;
    uint256 constant VU = 1 << 40;
    uint256 constant NOMAX = type(uint256).max;
    uint256 constant CG = 100_000;
    bytes32 constant PK = keccak256("e primary pk");
    bytes32 constant PK2 = keccak256("e new primary pk");
    bytes32 constant PK3 = keccak256("e new backup pk");
    bytes32 constant PK4 = keccak256("e new primary pk 2");
    bytes32 constant PK5 = keccak256("e new backup pk 2");
    // default 4337 caps (signed) and limits (not signed)
    bytes32 constant GAS_CAPS = bytes32((uint256(300_000) << 128) | 200_000);
    uint256 constant PVG_CAP = 80_000;
    bytes32 constant FEE_CAPS = bytes32((uint256(3 gwei) << 128) | 3 gwei);
    bytes32 constant AGL = bytes32((uint256(250_000) << 128) | 160_000);
    uint256 constant PVG = 60_000;
    bytes32 constant FEES = bytes32((uint256(1 gwei) << 128) | 1 gwei);

    address mock;
    Sink sink;

    event log_named_uint(string key, uint256 val);

    function setUp() public {
        mock = address(new EVerifier());
        sink = new Sink();
        vm.warp(T0);
    }

    // ------------------------------------------------------------------ keys and signatures

    function _mockKey(bytes32 pk) internal view returns (PqAccount.Key memory) {
        return PqAccount.Key(mock, keccak256(abi.encodePacked(mock, pk)), 0);
    }

    function _mockProof(bytes32 pk, bytes32 m) internal pure returns (bytes memory) {
        return abi.encodePacked(uint16(32), pk, keccak256(abi.encodePacked(pk, m)));
    }

    function _wotsKey(uint256 tag, uint256 h) internal pure returns (TestWots.Key memory) {
        return TestWots.keygen(bytes32(0xE000 + tag), bytes32(0xF000 + tag), h);
    }

    function _wotsProof(TestWots.Key memory k, uint256 leaf, bytes32 m) internal pure returns (bytes memory) {
        (uint256 salt, bytes32[] memory sig) = k.sign(leaf, m);
        return abi.encodePacked(salt, sig, k.auth(leaf));
    }

    function _wotsPq(TestWots.Key memory k) internal pure returns (PqAccount.Key memory) {
        return PqAccount.Key(address(0), k.root(), k.seed);
    }

    /// Account: primary = mock external key PK (H = 2 unused), backup = WOTS tree `bk`, delay 7 days.
    function _mk(TestWots.Key memory bk, address ep) internal returns (PqAccount a) {
        a = new PqAccount(_mockKey(PK), 2, _wotsPq(bk), bk.h, DELAY, ep);
        vm.deal(address(a), 10 ether);
    }

    function _mkPlain(address ep) internal returns (PqAccount) {
        return _mk(_wotsKey(1, 3), ep);
    }

    function _is(bool ok, bytes memory ret, bytes4 err, string memory what) internal pure {
        require(!ok, string.concat("accepted: ", what));
        require(bytes4(ret) == err, string.concat("wrong error: ", what));
    }

    // ------------------------------------------------------------------ direct relay helpers

    function _execCd(PqAccount a, bytes32 pk, uint256 leaf, uint256 vu, uint256 maxNonce, address target,
                     uint256 callGas, bytes memory data) internal view returns (bytes memory)
    {
        bytes32 m = a.digest(leaf, vu, maxNonce, target, 0, callGas, data);
        return abi.encodeCall(PqAccount.execute, (leaf, vu, maxNonce, target, 0, callGas, data, _mockProof(pk, m)));
    }

    /// A signed execute that must not revert; returns the inner call's result.
    function _exec(PqAccount a, bytes32 pk, uint256 leaf, address target, uint256 callGas, bytes memory data)
        internal returns (bool inner)
    {
        (bool ok, bytes memory ret) = address(a).call(_execCd(a, pk, leaf, VU, NOMAX, target, callGas, data));
        require(ok, "execute reverted");
        inner = abi.decode(ret, (bool));
    }

    /// The primary key vetoes the pending recovery through a signed execute (what a primary-key thief can do).
    function _veto(PqAccount a, uint256 leaf) internal returns (bool inner) {
        bytes memory cd = abi.encodeCall(PqAccount.cancelRecovery, (a.pendingRoot(), a.pendingBackupRoot()));
        inner = _exec(a, PK, leaf, address(a), 400_000, cd);
    }

    // ------------------------------------------------------------------ recovery helpers

    function _initCd(PqAccount a, TestWots.Key memory bk, uint256 leaf, uint256 vu, PqAccount.Key memory k,
                     PqAccount.Key memory nb, bytes memory pop, bytes memory nbPop)
        internal view returns (bytes memory)
    {
        bytes32 m = a.recoveryDigest(leaf, vu, k, nb);
        return abi.encodeCall(PqAccount.initiateRecovery, (leaf, vu, k, nb, _wotsProof(bk, leaf, m), pop, nbPop));
    }

    /// Recovery to mock keys (pkNew, pkNb), signed by backup leaf `leaf`.
    function _initMock(PqAccount a, TestWots.Key memory bk, uint256 leaf, uint256 vu, bytes32 pkNew, bytes32 pkNb)
        internal returns (bool ok, bytes memory ret)
    {
        PqAccount.Key memory k = _mockKey(pkNew);
        PqAccount.Key memory nb = _mockKey(pkNb);
        uint256 ep = a.backupEpoch() + 1;
        bytes memory cd = _initCd(a, bk, leaf, vu, k, nb, _mockProof(pkNew, a.popDigest(1, ep, k)),
                                  _mockProof(pkNb, a.popDigest(2, ep, nb)));
        (ok, ret) = address(a).call(cd);
    }

    function _finalize(PqAccount a) internal returns (bool ok, bytes memory ret) {
        (ok, ret) = address(a).call(abi.encodeCall(PqAccount.finalizeRecovery, ()));
    }

    // ------------------------------------------------------------------ 4337 helpers

    function _cd4337() internal view returns (bytes memory) {
        return abi.encodeCall(PqAccount.execute4337, (address(sink), 0, CG, bytes("")));
    }

    /// A user operation signed by mock key `pk` with the default caps and limits below the caps.
    function _op(PqAccount a, bytes32 pk, uint256 leaf, uint256 vu, uint256 maxNonce, bytes memory cd)
        internal view returns (PqAccount.PackedUserOperation memory o)
    {
        bytes32 m = a.userOpDigest(leaf, vu, maxNonce, GAS_CAPS, PVG_CAP, FEE_CAPS, cd);
        bytes memory sig = abi.encodePacked(vu, maxNonce, GAS_CAPS, PVG_CAP, FEE_CAPS, _mockProof(pk, m));
        o = PqAccount.PackedUserOperation(address(a), leaf << 64, "", cd, AGL, PVG, FEES, "", sig);
    }

    function _validateAs(address from, PqAccount a, PqAccount.PackedUserOperation memory o)
        internal returns (bool ok, bytes memory ret)
    {
        bytes memory cd = abi.encodeCall(PqAccount.validateUserOp, (o, bytes32(0), 0));
        vm.prank(from);
        (ok, ret) = address(a).call(cd);
    }

    /// A user operation with callGasLimit (and its cap) = `cgl`, for calls above the default limits.
    function _opCgl(PqAccount a, bytes32 pk, uint256 leaf, bytes memory cd, uint256 cgl)
        internal view returns (PqAccount.PackedUserOperation memory o)
    {
        bytes32 caps = bytes32((uint256(300_000) << 128) | cgl);
        bytes32 m = a.userOpDigest(leaf, VU, NOMAX, caps, PVG_CAP, FEE_CAPS, cd);
        bytes memory sig = abi.encodePacked(VU, NOMAX, caps, PVG_CAP, FEE_CAPS, _mockProof(pk, m));
        o = PqAccount.PackedUserOperation(address(a), leaf << 64, "", cd, bytes32((uint256(250_000) << 128) | cgl),
                                          PVG, FEES, "", sig);
    }

    /// EPX becomes a MiniEntryPoint: validateUserOp and execute4337 in one transaction (R2-1: execute4337 needs the
    /// auth that validation sets, and foundry's isolate mode clears transient storage between top-level calls).
    function _miniEP() internal returns (MiniEntryPoint) {
        vm.etch(EPX, address(new MiniEntryPoint()).code);
        return MiniEntryPoint(payable(EPX));
    }

    /// validateUserOp must revert with `err` and leave the nonce alone.
    function _vRev(PqAccount a, PqAccount.PackedUserOperation memory o, bytes4 err, string memory what) internal {
        uint256 n0 = a.nonce();
        (bool ok, bytes memory ret) = _validateAs(EPX, a, o);
        _is(ok, ret, err, what);
        require(a.nonce() == n0, string.concat("nonce moved: ", what));
    }

    /// validateUserOp must accept: returns validUntil << 160 and spends the leaf.
    function _vOk(PqAccount a, PqAccount.PackedUserOperation memory o, uint256 vu, string memory what) internal {
        (bool ok, bytes memory ret) = _validateAs(EPX, a, o);
        require(ok, string.concat("reverted: ", what));
        require(abi.decode(ret, (uint256)) == vu << 160, string.concat("validationData: ", what));
        require(a.nonce() == (o.nonce >> 64) + 1, string.concat("leaf not spent: ", what));
    }

    // ================================================================== 1. recovery delay, escalation
    // SCOPE A17. docs/P1-3-zh.md section 4: "the same keys proposed again, the third attempt is escalated and
    // finishes after 21 days".

    /// NotReady (:482): one second before readyAt reverts, at readyAt it finalizes.
    function test_NotReady_then_ready() public {
        TestWots.Key memory bk = _wotsKey(2, 3);
        PqAccount a = _mk(bk, EPX);
        (bool ok, bytes memory ret) = _finalize(a);
        _is(ok, ret, PqAccount.NoPending.selector, "finalize with nothing pending");
        (ok, ) = _initMock(a, bk, 0, VU, PK2, PK3);
        require(ok && a.readyAt() == T0 + DELAY && !a.escalated(), "initiated, normal delay");
        (ok, ret) = _finalize(a);
        _is(ok, ret, PqAccount.NotReady.selector, "finalize at once");
        vm.warp(T0 + DELAY - 1);
        (ok, ret) = _finalize(a);
        _is(ok, ret, PqAccount.NotReady.selector, "finalize one second early");
        require(a.root() == _mockKey(PK).root && a.pendingRoot() == _mockKey(PK2).root, "state moved");
        vm.warp(T0 + DELAY);
        (ok, ) = _finalize(a);
        require(ok && a.root() == _mockKey(PK2).root && a.backupRoot() == _mockKey(PK3).root
                && a.pendingRoot() == 0 && a.epoch() == 1 && a.backupEpoch() == 1, "finalized at readyAt");
    }

    /// The test docs/P1-3-zh.md section 4 refers to. A primary-key thief vetoes twice; the SAME keys with the
    /// SAME proofs of possession are proposed a third time (cancelledPop allows exactly that); the third attempt
    /// is escalated: delay 3 x 7 days, no veto (Escalated, :466), NotReady until day 21, then it finalizes and the
    /// thief's key is out. Backup tree BH = 3 (the minimum): three attempts use leaves 0, 1, 2.
    function test_escalation_third_attempt_finishes_after_21_days() public {
        TestWots.Key memory bk = _wotsKey(2, 3);
        PqAccount a = _mk(bk, EPX);
        bytes32 newRoot = _mockKey(PK2).root;
        bytes32 newBackup = _mockKey(PK3).root;

        // attempts 1 and 2: normal delay, vetoed by the (stolen) primary key
        for (uint256 i; i < 2; ++i) {
            (bool ok, ) = _initMock(a, bk, i, VU, PK2, PK3);
            require(ok && a.pendingRoot() == newRoot && !a.escalated() && a.readyAt() == T0 + DELAY, "attempt");
            require(_veto(a, i), "veto failed");                    // positive control for Escalated below
            require(a.pendingRoot() == 0 && a.vetoes() == i + 1 && a.readyAt() == 0, "vetoed");
            require(a.cancelledPop(newRoot) != 0 && a.cancelledPop(newBackup) != 0, "cancelled PoP recorded");
        }

        // attempt 3, same keys, same PoPs: escalated
        (bool ok3, ) = _initMock(a, bk, 2, VU, PK2, PK3);
        require(ok3 && a.pendingRoot() == newRoot && a.pendingBackupRoot() == newBackup, "third attempt");
        require(a.escalated() && a.readyAt() == T0 + 3 * DELAY && a.backupNonce() == 3, "escalated, 21 days");

        // no veto: through a signed execute the inner call fails (leaf spent, recovery untouched) ...
        require(!_veto(a, 2), "escalated recovery vetoed");
        require(a.pendingRoot() == newRoot && a.vetoes() == 2 && a.escalated() && a.nonce() == 3, "veto had effect");
        // ... and called as the account itself the error is Escalated
        // (R2-1 guard: a self-call needs the primary's auth, so it runs through the test-only harness, one tx)
        bytes memory cd = abi.encodeCall(PqAccount.cancelRecovery, (newRoot, newBackup));
        vm.etch(address(a), pqHarnessCode(a));
        (bool ok, bytes memory ret) = address(a).call(abi.encodeCall(PqAccountHarness.asSelf, (cd)));
        _is(ok, ret, PqAccount.Escalated.selector, "cancel escalated");
        // the thief cannot swap the primary under it either: rotating does not touch the pending recovery
        // (covered by test_F1_primary_thief_cannot_block_recovery); a second initiate is refused while pending
        (ok, ret) = _initMock(a, bk, 3, VU, PK4, PK5);
        _is(ok, ret, PqAccount.Pending.selector, "second recovery while pending");

        // not after 7 days, not one second before day 21
        vm.warp(T0 + DELAY);
        (ok, ret) = _finalize(a);
        _is(ok, ret, PqAccount.NotReady.selector, "escalated finalize after 7 days");
        vm.warp(T0 + 3 * DELAY - 1);
        (ok, ret) = _finalize(a);
        _is(ok, ret, PqAccount.NotReady.selector, "escalated finalize one second early");
        require(a.root() == _mockKey(PK).root, "primary changed early");

        // day 21: anyone finalizes
        vm.warp(T0 + 3 * DELAY);
        (ok, ) = _finalize(a);
        require(ok, "finalize at day 21");
        require(a.root() == newRoot && a.backupRoot() == newBackup && a.verifier() == mock, "new keys installed");
        require(a.epoch() == 1 && a.backupEpoch() == 1 && a.nonce() == 1 && a.backupNonce() == 1, "counters");
        require(a.vetoes() == 0 && !a.escalated() && a.pendingRoot() == 0 && a.readyAt() == 0, "reset");
        // old primary is dead, new primary works
        (ok, ret) = address(a).call(_execCd(a, PK, 5, VU, NOMAX, address(sink), CG, ""));
        _is(ok, ret, PqAccount.BadSig.selector, "old primary after recovery");
        require(_exec(a, PK2, 1, address(sink), CG, "") && a.nonce() == 2, "new primary signs");
    }

    // ================================================================== 2. small backup trees (SCOPE question 10)
    //
    // Fixed finding: the constructor used to accept any 0 < BH <= 20. Every initiateRecovery that lands spends a
    // backup leaf even when the primary key then vetoes it, and only the attempt made after MAX_VETOES = 2 vetoes
    // is escalated. With BH = 1 a primary-key thief vetoed twice and recovery became impossible for good; a backup
    // installed by a recovery (starts at leaf 1, its leaf 0 signed the PoP) with BH = 1 died after ONE veto.
    // Now BH >= 3 (v6 PqAccount and v5 WotsAccount): a constructor backup has >= 8 leaves, a recovery-installed
    // one >= 7. The tests below are the regression tests.

    /// BH = 0, 1, 2 and 21 are refused by the constructor; 3 and 20 are accepted. Same for v5 WotsAccount.
    function test_BH_bounds_v6_and_v5() public {
        uint256[4] memory bad = [uint256(0), 1, 2, 21];
        for (uint256 i; i < 4; ++i) {
            try new PqAccount(_mockKey(PK), 2, _mockKey(PK3), bad[i], DELAY, EPX) returns (PqAccount) {
                revert("v6 BH accepted");
            } catch Error(string memory r) { require(keccak256(bytes(r)) == keccak256("BH"), "v6 wrong reason"); }
            try new WotsAccount(keccak256("p"), keccak256("ps"), 4, keccak256("b"), keccak256("bs"), bad[i], DELAY,
                                address(0)) returns (WotsAccount) {
                revert("v5 BH accepted");
            } catch Error(string memory r) { require(keccak256(bytes(r)) == keccak256("BH"), "v5 wrong reason"); }
        }
        require(new PqAccount(_mockKey(PK), 2, _mockKey(PK3), 3, DELAY, EPX).BH() == 3, "v6 BH 3");
        require(new PqAccount(_mockKey(PK), 2, _mockKey(PK3), 20, DELAY, EPX).BH() == 20, "v6 BH 20");
        require(new WotsAccount(keccak256("p"), keccak256("ps"), 4, keccak256("b"), keccak256("bs"), 3, DELAY,
                                address(0)).BH() == 3, "v5 BH 3");
    }

    /// The old BH = 1 attack with the smallest allowed tree: a backup installed by a recovery (BH = 3, leaves 1..7)
    /// survives two vetoes by a thief of the new primary, the third attempt is escalated and finishes after 21 days.
    function test_BH3_after_recovery_survives_two_vetoes() public {
        TestWots.Key memory bk = _wotsKey(1, 3);
        TestWots.Key memory nbk = _wotsKey(3, 3);
        PqAccount a = _mk(bk, EPX);
        PqAccount.Key memory k = _mockKey(PK2);
        PqAccount.Key memory nb = _wotsPq(nbk);
        bytes memory cd = _initCd(a, bk, 0, VU, k, nb, _mockProof(PK2, a.popDigest(1, 1, k)),
                                  _wotsProof(nbk, 0, a.popDigest(2, 1, nb)));
        (bool ok, ) = address(a).call(cd);
        require(ok, "recovery 1");
        vm.warp(T0 + DELAY);
        (ok, ) = _finalize(a);
        require(ok && a.backupRoot() == nbk.root() && a.backupNonce() == 1 && a.vetoes() == 0, "recovered");

        // the new primary (PK2) is stolen; two honest attempts on leaves 1 and 2, both vetoed
        PqAccount.Key memory k2 = _mockKey(PK4);
        PqAccount.Key memory nb2 = _mockKey(PK5);
        uint256 t = block.timestamp;
        for (uint256 i; i < 2; ++i) {
            cd = _initCd(a, nbk, 1 + i, VU, k2, nb2, _mockProof(PK4, a.popDigest(1, 2, k2)),
                         _mockProof(PK5, a.popDigest(2, 2, nb2)));
            (ok, ) = address(a).call(cd);
            require(ok && a.pendingRoot() == k2.root && !a.escalated(), "attempt pending");
            bytes memory veto = abi.encodeCall(PqAccount.cancelRecovery, (a.pendingRoot(), a.pendingBackupRoot()));
            require(_exec(a, PK2, 1 + i, address(a), 400_000, veto) && a.vetoes() == i + 1, "veto");
        }
        // third attempt on leaf 3: escalated, cannot be vetoed, finishes at day 21
        cd = _initCd(a, nbk, 3, VU, k2, nb2, _mockProof(PK4, a.popDigest(1, 2, k2)),
                     _mockProof(PK5, a.popDigest(2, 2, nb2)));
        (ok, ) = address(a).call(cd);
        require(ok && a.escalated() && a.readyAt() == t + 3 * DELAY && a.backupNonce() == 4, "escalated");
        bytes memory veto3 = abi.encodeCall(PqAccount.cancelRecovery, (a.pendingRoot(), a.pendingBackupRoot()));
        require(!_exec(a, PK2, 3, address(a), 400_000, veto3) && a.pendingRoot() == k2.root, "escalated vetoed");
        vm.warp(t + 3 * DELAY);
        (ok, ) = _finalize(a);
        require(ok && a.root() == k2.root && a.backupRoot() == nb2.root, "thief's key replaced");
    }

    // ================================================================== 3. SIG_VALIDATION_FAILED (SCOPE A2, A22)

    /// validateUserOp with a bad proof returns 1 and does not write the nonce; the intact op returns
    /// validUntil << 160 and spends the leaf (:318–323). External primary key.
    function test_4337_bad_sig_returns_1_external() public {
        PqAccount a = _mkPlain(EPX);
        PqAccount.PackedUserOperation memory o = _op(a, PK, 3, VU, NOMAX, _cd4337());
        bytes memory good = o.signature;
        // flip one bit of: the signature word, the pk (wrong root), the signed caps (other digest)
        uint256[3] memory at = [good.length - 1, uint256(160 + 2), 95];
        for (uint256 i; i < at.length; ++i) {
            bytes memory bad = bytes.concat(good);
            bad[at[i]] ^= 0x01;
            o.signature = bad;
            (bool ok, bytes memory ret) = _validateAs(EPX, a, o);
            require(ok && abi.decode(ret, (uint256)) == 1, "bad sig: expected SIG_VALIDATION_FAILED");
            require(a.nonce() == 0, "bad sig moved the nonce");
        }
        // truncated proof (no pk): still 1, not a revert
        o.signature = abi.encodePacked(VU, NOMAX, GAS_CAPS, PVG_CAP, FEE_CAPS);
        (bool ok2, bytes memory ret2) = _validateAs(EPX, a, o);
        require(ok2 && abi.decode(ret2, (uint256)) == 1 && a.nonce() == 0, "empty proof");
        // shorter than the five header words: BadSig revert (:286)
        o.signature = new bytes(159);
        _vRev(a, o, PqAccount.BadSig.selector, "short signature");
        o.signature = good;
        _vOk(a, o, VU, "intact op");
    }

    /// Same with a WOTS primary key (inline verification).
    function test_4337_bad_sig_returns_1_wots() public {
        TestWots.Key memory p = _wotsKey(4, 2);
        PqAccount a = new PqAccount(_wotsPq(p), 2, _wotsPq(_wotsKey(1, 3)), 3, DELAY, EPX);
        bytes memory cd = _cd4337();
        bytes32 m = a.userOpDigest(1, VU, NOMAX, GAS_CAPS, PVG_CAP, FEE_CAPS, cd);
        bytes memory good = abi.encodePacked(VU, NOMAX, GAS_CAPS, PVG_CAP, FEE_CAPS, _wotsProof(p, 1, m));
        PqAccount.PackedUserOperation memory o =
            PqAccount.PackedUserOperation(address(a), uint256(1) << 64, "", cd, AGL, PVG, FEES, "", good);
        // a chain value, the last auth node, one word too many
        bytes memory bad = bytes.concat(good);
        bad[160 + 32 + 5] ^= 0x01;
        o.signature = bad;
        (bool ok, bytes memory ret) = _validateAs(EPX, a, o);
        require(ok && abi.decode(ret, (uint256)) == 1 && a.nonce() == 0, "bad chain");
        bad = bytes.concat(good);
        bad[bad.length - 1] ^= 0x01;
        o.signature = bad;
        (ok, ret) = _validateAs(EPX, a, o);
        require(ok && abi.decode(ret, (uint256)) == 1 && a.nonce() == 0, "bad auth");
        o.signature = bytes.concat(good, bytes32(0));
        (ok, ret) = _validateAs(EPX, a, o);
        require(ok && abi.decode(ret, (uint256)) == 1 && a.nonce() == 0, "long proof");
        o.signature = good;
        _vOk(a, o, VU, "intact WOTS op");
    }

    /// Through the real EntryPoint v0.7 bytecode: the bad-signature op is refused with AA24 and the leaf is kept;
    /// the intact op then lands.
    function test_4337_bad_sig_entrypoint_AA24() public {
        vm.etch(EP07, vm.readFileBinary("test/fixtures/entrypoint-v07.bin"));
        PqAccount a = _mkPlain(EP07);
        PqAccount.PackedUserOperation[] memory arr = new PqAccount.PackedUserOperation[](1);
        arr[0] = _op(a, PK, 0, VU, NOMAX, _cd4337());
        bytes memory good = arr[0].signature;
        bytes memory bad = bytes.concat(good);
        bad[bad.length - 1] ^= 0x01;
        arr[0].signature = bad;
        string memory sg = "handleOps((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)[],address)";
        (bool ok, bytes memory ret) = EP07.call(abi.encodeWithSignature(sg, arr, address(0xbe)));
        require(!ok && bytes4(ret) == bytes4(keccak256("FailedOp(uint256,string)")), "expected FailedOp");
        bytes memory body = new bytes(ret.length - 4);
        for (uint256 i; i < body.length; ++i) body[i] = ret[i + 4];
        (, string memory reason) = abi.decode(body, (uint256, string));
        require(keccak256(bytes(reason)) == keccak256("AA24 signature error"), reason);
        require(a.nonce() == 0 && sink.calls() == 0, "bad sig spent the leaf or ran the call");
        arr[0].signature = good;
        (ok, ) = EP07.call(abi.encodeWithSignature(sg, arr, address(0xbe)));
        require(ok && a.nonce() == 1 && sink.calls() == 1, "intact op did not land");
    }

    // ================================================================== 4. Expired (SCOPE A5)

    /// execute (:251): block.timestamp > validUntil reverts; block.timestamp == validUntil lands.
    function test_Expired_execute() public {
        PqAccount a = _mkPlain(EPX);
        (bool ok, bytes memory ret) = address(a).call(_execCd(a, PK, 0, T0 - 1, NOMAX, address(sink), CG, ""));
        _is(ok, ret, PqAccount.Expired.selector, "execute past validUntil");
        require(a.nonce() == 0 && sink.calls() == 0, "expired op had an effect");
        bytes memory atEdge = _execCd(a, PK, 0, T0, NOMAX, address(sink), CG, "");
        (ok, ) = address(a).call(atEdge);
        require(ok && a.nonce() == 1 && sink.calls() == 1, "validUntil == now must land");
        // a valid signature goes stale with time: signed now, sent one second after validUntil
        bytes memory late = _execCd(a, PK, 1, T0 + 100, NOMAX, address(sink), CG, "");
        vm.warp(T0 + 101);
        (ok, ret) = address(a).call(late);
        _is(ok, ret, PqAccount.Expired.selector, "sent late");
        vm.warp(T0 + 100);
        (ok, ) = address(a).call(late);
        require(ok && a.nonce() == 2, "same bytes land in time");
    }

    /// validateUserOp (:292): validUntil 0 (would mean "forever" to EntryPoint) and > uint48 are refused;
    /// uint48 max is accepted and comes back in validationData.
    function test_Expired_4337() public {
        PqAccount a = _mkPlain(EPX);
        bytes memory cd = _cd4337();
        _vRev(a, _op(a, PK, 0, 0, NOMAX, cd), PqAccount.Expired.selector, "validUntil 0");
        _vRev(a, _op(a, PK, 0, uint256(type(uint48).max) + 1, NOMAX, cd), PqAccount.Expired.selector,
              "validUntil > uint48");
        _vRev(a, _op(a, PK, 0, NOMAX, NOMAX, cd), PqAccount.Expired.selector, "validUntil max");
        _vOk(a, _op(a, PK, 0, type(uint48).max, NOMAX, cd), type(uint48).max, "validUntil uint48 max");
        _vOk(a, _op(a, PK, 1, 1, NOMAX, cd), 1, "validUntil 1 (EntryPoint enforces the time)");
    }

    /// initiateRecovery (:435): an expired recovery signature is refused and the backup leaf is kept.
    function test_Expired_initiateRecovery() public {
        TestWots.Key memory bk = _wotsKey(1, 3);
        PqAccount a = _mk(bk, EPX);
        (bool ok, bytes memory ret) = _initMock(a, bk, 0, T0 - 1, PK2, PK3);
        _is(ok, ret, PqAccount.Expired.selector, "recovery past validUntil");
        require(a.backupNonce() == 0 && a.pendingRoot() == 0, "expired recovery had an effect");
        (ok, ) = _initMock(a, bk, 0, T0, PK2, PK3);
        require(ok && a.backupNonce() == 1 && a.pendingRoot() != 0, "validUntil == now must land");
    }

    // ================================================================== 5. Replaced (SCOPE A4)

    /// execute (:250): a signature with maxNonce below the current nonce is void; maxNonce == nonce lands.
    function test_Replaced_execute() public {
        PqAccount a = _mkPlain(EPX);
        // signed while nonce == 0: "leaf 5, only if nothing after leaf 0 has been used" (maxNonce 1)
        bytes memory held = _execCd(a, PK, 5, VU, 1, address(sink), CG, "");
        bytes memory twin = _execCd(a, PK, 5, VU, 2, address(sink), CG, "");
        require(_exec(a, PK, 1, address(sink), CG, "") && a.nonce() == 2, "leaf 1 used: nonce 2");
        (bool ok, bytes memory ret) = address(a).call(held);
        _is(ok, ret, PqAccount.Replaced.selector, "nonce 2 > maxNonce 1");
        require(a.nonce() == 2 && sink.calls() == 1, "replaced op had an effect");
        (ok, ) = address(a).call(twin);
        require(ok && a.nonce() == 6 && sink.calls() == 2, "maxNonce == nonce must land");
    }

    /// validateUserOp (:293).
    function test_Replaced_4337() public {
        PqAccount a = _mkPlain(EPX);
        bytes memory cd = _cd4337();
        PqAccount.PackedUserOperation memory held = _op(a, PK, 5, VU, 1, cd);
        PqAccount.PackedUserOperation memory twin = _op(a, PK, 5, VU, 2, cd);
        require(_exec(a, PK, 1, address(sink), CG, "") && a.nonce() == 2, "leaf 1 used: nonce 2");
        _vRev(a, held, PqAccount.Replaced.selector, "nonce 2 > maxNonce 1");
        _vOk(a, twin, VU, "maxNonce == nonce");
    }

    // ================================================================== 6. OnlyEntryPoint (SCOPE A22)

    function test_OnlyEntryPoint_validateUserOp() public {
        PqAccount a = _mkPlain(EPX);
        PqAccount.PackedUserOperation memory o = _op(a, PK, 0, VU, NOMAX, _cd4337());
        address[3] memory who = [address(this), address(a), address(0xBAD)];
        for (uint256 i; i < who.length; ++i) {
            (bool ok, bytes memory ret) = _validateAs(who[i], a, o);
            _is(ok, ret, PqAccount.OnlyEntryPoint.selector, "validateUserOp from a stranger");
            require(a.nonce() == 0, "nonce moved");
        }
        _vOk(a, o, VU, "from the entry point");
    }

    /// An account deployed with entryPoint == 0 has no 4337 path: validateUserOp refuses address(0) too (:279).
    function test_OnlyEntryPoint_zero_entrypoint() public {
        PqAccount a = _mkPlain(address(0));
        PqAccount.PackedUserOperation memory o = _op(a, PK, 0, VU, NOMAX, _cd4337());
        (bool ok, bytes memory ret) = _validateAs(address(0), a, o);
        _is(ok, ret, PqAccount.OnlyEntryPoint.selector, "validateUserOp from address(0)");
        (ok, ret) = _validateAs(address(this), a, o);
        _is(ok, ret, PqAccount.OnlyEntryPoint.selector, "validateUserOp from a stranger");
        require(a.nonce() == 0, "nonce moved");
        // direct relay still works on that account
        require(_exec(a, PK, 0, address(sink), CG, "") && a.nonce() == 1, "direct execute");
    }

    function test_OnlyEntryPoint_execute4337() public {
        PqAccount a = _mkPlain(EPX);
        bytes memory cd = _cd4337();
        address[3] memory who = [address(this), address(a), address(0xBAD)];
        for (uint256 i; i < who.length; ++i) {
            vm.prank(who[i]);
            (bool ok, bytes memory ret) = address(a).call(cd);
            _is(ok, ret, PqAccount.OnlyEntryPoint.selector, "execute4337 from a stranger");
        }
        require(sink.calls() == 0, "inner call ran");
        // R2-1: from the entry point but with no validation in this transaction: StaleAuth
        vm.prank(EPX);
        (bool ok1, bytes memory ret1) = address(a).call(cd);
        _is(ok1, ret1, PqAccount.StaleAuth.selector, "execute4337 without a validated op");
        (bool ok2, , ) = _miniEP().run(address(a), _op(a, PK, 0, VU, NOMAX, cd), 1_000_000);
        require(ok2 && sink.calls() == 1, "execute4337 from the entry point");
    }

    // ================================================================== 7. FeeCap (SCOPE A22)

    /// Each of the five unsigned fields one above its signed cap reverts FeeCap (:299–300); all five exactly at
    /// the cap pass. One signature for all seven submissions (the limits are not in the digest).
    function test_FeeCap_each_field() public {
        PqAccount a = _mkPlain(EPX);
        PqAccount.PackedUserOperation memory o = _op(a, PK, 0, VU, NOMAX, _cd4337());
        uint256 gc = uint256(GAS_CAPS);
        uint256 fc = uint256(FEE_CAPS);

        o.accountGasLimits = bytes32(gc + (1 << 128));
        _vRev(a, o, PqAccount.FeeCap.selector, "verificationGasLimit cap + 1");
        o.accountGasLimits = bytes32(gc + 1);
        _vRev(a, o, PqAccount.FeeCap.selector, "callGasLimit cap + 1");
        o.accountGasLimits = bytes32(gc);

        o.preVerificationGas = PVG_CAP + 1;
        _vRev(a, o, PqAccount.FeeCap.selector, "preVerificationGas cap + 1");
        o.preVerificationGas = PVG_CAP;

        o.gasFees = bytes32(fc + (1 << 128));
        _vRev(a, o, PqAccount.FeeCap.selector, "maxPriorityFeePerGas cap + 1");
        o.gasFees = bytes32(fc + 1);
        _vRev(a, o, PqAccount.FeeCap.selector, "maxFeePerGas cap + 1");
        // a huge low half must not hide behind a small high half, and the other way round
        o.gasFees = bytes32(uint256(type(uint128).max));
        _vRev(a, o, PqAccount.FeeCap.selector, "maxFeePerGas uint128 max");
        o.gasFees = bytes32(uint256(type(uint128).max) << 128);
        _vRev(a, o, PqAccount.FeeCap.selector, "maxPriorityFeePerGas uint128 max");
        o.gasFees = bytes32(fc);

        _vOk(a, o, VU, "all five fields exactly at the cap");
    }

    // ================================================================== 8. BadCall, Unsupported (SCOPE A22)

    /// callData must be a full execute4337 call (:302). Each op is correctly signed over its own callData.
    function test_BadCall() public {
        PqAccount a = _mkPlain(EPX);
        bytes memory good = _cd4337();
        require(good.length == 164, "canonical empty-data call");

        bytes memory other = bytes.concat(good);
        other[0] = PqAccount.multicall.selector[0];
        other[1] = PqAccount.multicall.selector[1];
        other[2] = PqAccount.multicall.selector[2];
        other[3] = PqAccount.multicall.selector[3];
        _vRev(a, _op(a, PK, 0, VU, NOMAX, other), PqAccount.BadCall.selector, "multicall selector");

        bytes memory rot = abi.encodeCall(PqAccount.cancelRecovery, (bytes32(uint256(1)), bytes32(uint256(2))));
        _vRev(a, _op(a, PK, 0, VU, NOMAX, bytes.concat(rot, new bytes(100))), PqAccount.BadCall.selector,
              "cancelRecovery selector");

        bytes memory short_ = new bytes(131);                       // right selector, too short to hold callGas+data
        for (uint256 i; i < 131; ++i) short_[i] = good[i];
        _vRev(a, _op(a, PK, 0, VU, NOMAX, short_), PqAccount.BadCall.selector, "131 bytes");
        _vRev(a, _op(a, PK, 0, VU, NOMAX, ""), PqAccount.BadCall.selector, "empty callData");

        _vOk(a, _op(a, PK, 0, VU, NOMAX, good), VU, "execute4337 call");
    }

    /// initCode and paymasterAndData must be empty (:284). Neither is in the digest: one signature.
    function test_Unsupported() public {
        PqAccount a = _mkPlain(EPX);
        PqAccount.PackedUserOperation memory o = _op(a, PK, 0, VU, NOMAX, _cd4337());
        o.initCode = hex"00";
        _vRev(a, o, PqAccount.Unsupported.selector, "initCode");
        o.initCode = "";
        o.paymasterAndData = abi.encodePacked(address(0xBEEF), uint128(100_000), uint128(100_000));
        _vRev(a, o, PqAccount.Unsupported.selector, "paymasterAndData");
        o.paymasterAndData = hex"00";
        _vRev(a, o, PqAccount.Unsupported.selector, "one-byte paymasterAndData");
        o.paymasterAndData = "";
        _vOk(a, o, VU, "both empty");
    }

    // ================================================================== 9. LowGas (SCOPE A6/A22)

    function _floor(uint256 callGas, uint256 cdLen) internal pure returns (uint256) {
        uint256 w = (cdLen + 31) / 32 + 5;
        return callGas + callGas / 63 + 50_000 + 6 * w + w * w / 512;
    }

    /// validateUserOp (:315): callGasLimit one below the floor reverts, at the floor passes. (The floor's
    /// sufficiency through EntryPoint is test/audit/N1LeafBurn.t.sol.)
    function test_LowGas_validate_floor() public {
        PqAccount a = _mkPlain(EPX);
        bytes memory cd = _cd4337();
        PqAccount.PackedUserOperation memory o = _op(a, PK, 0, VU, NOMAX, cd);
        uint256 fl = _floor(CG, cd.length);
        require(fl <= uint128(uint256(GAS_CAPS)), "floor above the signed cap");
        o.accountGasLimits = bytes32((uint256(250_000) << 128) | (fl - 1));
        _vRev(a, o, PqAccount.LowGas.selector, "callGasLimit floor - 1");
        o.accountGasLimits = bytes32((uint256(250_000) << 128) | fl);
        _vOk(a, o, VU, "callGasLimit at the floor");
    }

    /// execute (:259): with too little gas to hand callGas to the target the whole call reverts LowGas, so the
    /// leaf is NOT spent and the same bytes land later with enough gas.
    function test_LowGas_execute() public {
        PqAccount a = _mkPlain(EPX);
        uint256 callGas = 5_000_000;
        bytes memory cd = _execCd(a, PK, 0, VU, NOMAX, address(sink), callGas, "");
        (bool ok, bytes memory ret) = address(a).call{gas: 2_000_000}(cd);
        _is(ok, ret, PqAccount.LowGas.selector, "execute with 2M gas for a 5M call");
        // just under what the check asks for (callGas * 64/63 + EXEC_SLACK), still refused
        (ok, ret) = address(a).call{gas: callGas + callGas / 63 + 40_000}(cd);
        _is(ok, ret, PqAccount.LowGas.selector, "execute just under the requirement");
        require(a.nonce() == 0 && sink.calls() == 0, "LowGas spent the leaf or ran the call");
        (ok, ret) = address(a).call{gas: 6_000_000}(cd);
        require(ok && abi.decode(ret, (bool)) && a.nonce() == 1 && sink.calls() == 1, "same bytes with enough gas");
    }

    /// execute4337 (:333).
    function test_LowGas_execute4337() public {
        PqAccount a = _mkPlain(EPX);
        uint256 callGas = 5_000_000;
        bytes memory cd = abi.encodeCall(PqAccount.execute4337, (address(sink), 0, callGas, bytes("")));
        MiniEntryPoint ep = _miniEP();
        (bool ok, bytes memory ret, ) = ep.run(address(a), _opCgl(a, PK, 0, cd, 5_200_000), 2_000_000);
        _is(ok, ret, PqAccount.LowGas.selector, "execute4337 with 2M gas for a 5M call");
        require(sink.calls() == 0, "inner call ran");
        (ok, , ) = ep.run(address(a), _opCgl(a, PK, 1, cd, 5_200_000), 6_000_000);
        require(ok && sink.calls() == 1, "execute4337 with enough gas");
    }

    // ================================================================== 10. return bomb (SCOPE A7)
    // Port of test/audit/ReturnBomb.t.sol (v5) to v6: a target returning 2 MB must not make the account pay to
    // copy it (_call, :337–339, uses out size 0 and never touches returndata).

    uint256 constant BOMB = 2_000_000;
    uint256 constant BOMB_GAS = 12_000_000;

    function _calleeCost() internal returns (uint256 used) {
        uint256 g = gasleft();
        (bool ok, ) = address(sink).call{gas: BOMB_GAS}("");
        used = g - gasleft();
        require(ok, "sink failed");
    }

    function _bombExec(PqAccount a, uint256 leaf) internal returns (uint256 used) {
        bytes memory cd = _execCd(a, PK, leaf, VU, NOMAX, address(sink), BOMB_GAS, "");
        uint256 g = gasleft();
        (bool ok, bytes memory ret) = address(a).call{gas: 20_000_000}(cd);
        used = g - gasleft();
        require(ok && abi.decode(ret, (bool)), "inner call failed");
    }

    function test_returnBomb_execute_v6() public {
        PqAccount a = _mkPlain(EPX);
        uint256 g0 = _bombExec(a, 0);
        sink.setBomb(BOMB);
        uint256 g1 = _bombExec(a, 1);
        uint256 callee = _calleeCost();
        emit log_named_uint("v6 execute, 0-byte return", g0);
        emit log_named_uint("v6 execute, 2MB return", g1);
        emit log_named_uint("callee alone, 2MB return (incl. copy here)", callee);
        require(a.nonce() == 2 && sink.calls() == 3, "calls");
        // control: the bomb is real (a caller that copies it pays for it)
        require(callee > 1_000_000, "bomb too small to tell");
        require(g1 - g0 < 1_000_000 + (callee * 6) / 10, "return data appears to be copied by execute");
    }

    function test_returnBomb_execute4337_v6() public {
        PqAccount a = _mkPlain(EPX);
        bytes memory cd = abi.encodeCall(PqAccount.execute4337, (address(sink), 0, BOMB_GAS, bytes("")));
        MiniEntryPoint ep = _miniEP();                   // validate + execute4337 in one tx; g0 / g1: execute4337 only
        (bool ok, , uint256 g0) = ep.run(address(a), _opCgl(a, PK, 0, cd, 12_300_000), 20_000_000);
        require(ok, "plain call");
        sink.setBomb(BOMB);
        uint256 g1;
        (ok, , g1) = ep.run(address(a), _opCgl(a, PK, 1, cd, 12_300_000), 20_000_000);
        require(ok, "bomb call");
        uint256 callee = _calleeCost();
        emit log_named_uint("v6 execute4337, 0-byte return", g0);
        emit log_named_uint("v6 execute4337, 2MB return", g1);
        emit log_named_uint("callee alone", callee);
        require(sink.calls() == 3 && callee > 1_000_000, "calls");
        require(g1 - g0 < 1_000_000 + (callee * 6) / 10, "return data appears to be copied by execute4337");
    }
}
