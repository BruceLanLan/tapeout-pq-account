// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../../src/PqAccount.sol";
import "../../src/WotsAccount.sol";
import "../../src/PqAccount8141.sol";
import "../../src/variants/PqAccountT640.sol";
import "./TestWots.sol";
import "./AuthHarness.sol";
import {InvVerifier, InvSink} from "./PqInvariantV6.t.sol";
import {FrameEnv, Fr, Ftx} from "../PqAccount8141.t.sol";

// Audit round 2, R2-1 (High): a call signed by the OLD primary could finalize a ready recovery (finalizeRecovery is
// callable by anyone) and then, still as a self-call, rotate onto the thief's key. Fix: a transient auth slot =
// epoch + 1 of the authorising primary, set by execute (around its inner call, previous value restored) and by a
// good validateUserOp; onlySelf and execute4337 require it to equal the CURRENT epoch + 1.
//
// Every "refused" test here hijacked the account on the pre-fix source (checked on a scratch copy with the two
// guard checks removed). Tests named control_* pass on both: they pin down what must keep working, or show where
// the attack was never possible (the old signature dies once finalize has landed before validation / signing).
// foundry.toml has isolate = true: each top-level call is its own transaction (transient storage cleared), so
// every multi-step attack runs inside ONE top-level call (a signed execute, one handleOps, or this.x()).

interface VmA {
    struct Log { bytes32[] topics; bytes data; address emitter; }
    function warp(uint256) external;
    function deal(address, uint256) external;
    function etch(address, bytes calldata) external;
    function readFileBinary(string calldata) external view returns (bytes memory);
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory);
    function expectRevert(bytes4) external;
}

interface IEP07 {
    function handleOps(PqAccount.PackedUserOperation[] calldata ops, address payable beneficiary) external;
}

/// Reaches finalizeRecovery through a third contract (inside the victim's multicall).
contract R2Finalizer {
    function fin(address a) external { PqAccount(payable(a)).finalizeRecovery(); }
}

/// Frame.ENV stand-in for a NON-frame transaction on a real 8141 chain: TXPARAM halts there.
contract HaltingEnv {
    fallback() external { assembly { invalid() } }
}

abstract contract R2Base {
    VmA constant vm = VmA(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant EP = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
    bytes32 constant REVERT_REASON = keccak256("UserOperationRevertReason(bytes32,address,uint256,bytes)");
    bytes32 constant UOP_EVENT = keccak256("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)");
    bytes32 constant GAS_CAPS = bytes32((uint256(3_000_000) << 128) | 3_000_000);
    bytes32 constant FEE_CAPS = bytes32((uint256(1 gwei) << 128) | 1 gwei);
    uint256 constant CG = 1_500_000;

    InvVerifier ver;
    InvSink sink;
    R2Finalizer fz;

    function _base() internal {
        vm.etch(EP, vm.readFileBinary("test/fixtures/entrypoint-v07.bin"));
        ver = new InvVerifier();
        sink = new InvSink();
        fz = new R2Finalizer();
        vm.warp(1_000_000);
    }

    /// Stub external key: valid iff sig == keccak(pk ‖ m) (plumbing only, NOT a signature scheme).
    function _key(bytes32 pk) internal view returns (PqAccount.Key memory) {
        return PqAccount.Key(address(ver), keccak256(abi.encodePacked(address(ver), pk)), 0);
    }

    function _sig(bytes32 pk, bytes32 m) internal pure returns (bytes memory) {
        return abi.encodePacked(uint16(32), pk, keccak256(abi.encodePacked(pk, m)));
    }

    function _calls2(address t0, bytes memory d0, address t1, bytes memory d1)
        internal pure returns (PqAccount.Call[] memory c)
    {
        c = new PqAccount.Call[](2);
        c[0] = PqAccount.Call(t0, 0, d0);
        c[1] = PqAccount.Call(t1, 0, d1);
    }

    /// A v6 op with stub key `pk` (account `a`, any PqAccount-shaped account incl. T640).
    function _op6(address a, bytes32 pk, uint256 leaf, bytes memory cd)
        internal view returns (PqAccount.PackedUserOperation memory)
    {
        uint256 vu = block.timestamp + 1 hours;
        bytes32 m = PqAccount(payable(a)).userOpDigest(leaf, vu, leaf, GAS_CAPS, 100_000, FEE_CAPS, cd);
        return PqAccount.PackedUserOperation(a, leaf << 64, "", cd, GAS_CAPS, 100_000, FEE_CAPS, "",
                                             abi.encodePacked(vu, leaf, GAS_CAPS, uint256(100_000), FEE_CAPS, _sig(pk, m)));
    }

    function _handle(PqAccount.PackedUserOperation[] memory ops) internal returns (VmA.Log[] memory) {
        vm.recordLogs();
        IEP07(EP).handleOps(ops, payable(address(0xbe)));
        return vm.getRecordedLogs();
    }

    /// The revert data EntryPoint reported for `sender`'s op (empty if the op succeeded).
    function _revertOf(VmA.Log[] memory logs, address sender) internal pure returns (bytes memory r) {
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == EP && logs[i].topics.length == 3 && logs[i].topics[0] == REVERT_REASON
                && address(uint160(uint256(logs[i].topics[2]))) == sender) {
                (, r) = abi.decode(logs[i].data, (uint256, bytes));
            }
        }
    }

    function _helper(bytes32 pk) internal returns (PqAccount h) {
        h = new PqAccount(_key(pk), 3, _key(keccak256(abi.encode("helper backup", pk))), 3, 3 days, EP);
        vm.deal(address(h), 10 ether);
    }
}

// ====================================================================================================== v6

contract R2AuthV6Test is R2Base {
    using TestWots for TestWots.Key;

    bytes32 constant PRIM = keccak256("primary (stolen)");
    bytes32 constant BACK = keccak256("backup (honest, cold)");
    bytes32 constant NP = keccak256("honest new primary");
    bytes32 constant NB = keccak256("honest new backup");
    bytes32 constant THIEF = keccak256("thief's next key");
    PqAccount acc;

    function setUp() public {
        _base();
        acc = new PqAccount(_key(PRIM), 3, _key(BACK), 3, 3 days, EP);
        vm.deal(address(acc), 10 ether);
    }

    function _exec(PqAccount a, bytes32 pk, bytes memory data) internal returns (bool ok) {
        uint256 leaf = a.nonce();
        uint256 vu = block.timestamp + 1 hours;
        bytes32 m = a.digest(leaf, vu, leaf, address(a), 0, CG, data);
        ok = a.execute(leaf, vu, leaf, address(a), 0, CG, data, _sig(pk, m));
    }

    /// Recovery to (NP, NB) signed by the backup, then the delay passes: anyone may finalize.
    function _readyRecovery() internal {
        uint256 ep = acc.backupEpoch() + 1;
        uint256 leaf = acc.backupNonce();
        uint256 vu = block.timestamp + 1 hours;
        PqAccount.Key memory k = _key(NP);
        PqAccount.Key memory nb = _key(NB);
        acc.initiateRecovery(leaf, vu, k, nb, _sig(BACK, acc.recoveryDigest(leaf, vu, k, nb)),
                             _sig(NP, acc.popDigest(1, ep, k)), _sig(NB, acc.popDigest(2, ep, nb)));
        vm.warp(block.timestamp + 3 days);
    }

    /// rotate onto the thief's key with a PoP for epoch + 2 (i.e. after the finalize in the same call).
    function _rot() internal view returns (bytes memory) {
        PqAccount.Key memory tk = _key(THIEF);
        return abi.encodeCall(PqAccount.rotate, (tk, _sig(THIEF, acc.popDigest(0, acc.epoch() + 2, tk))));
    }

    function _fin() internal pure returns (bytes memory) { return abi.encodeCall(PqAccount.finalizeRecovery, ()); }

    /// The hijack was refused AND the recovery still lands for the honest keys.
    function _stillRecoverable() internal {
        require(acc.root() != _key(THIEF).root, "R2-1: thief is primary");
        if (acc.pendingRoot() != 0) {
            require(acc.root() == _key(PRIM).root && acc.pendingRoot() == _key(NP).root, "state after refusal");
            acc.finalizeRecovery();
        }
        require(acc.root() == _key(NP).root && acc.backupRoot() == _key(NB).root, "recovery key installed");
        require(!acc.retired(_key(NP).root), "honest key burned");
    }

    /// NP-signed execute (epoch 1, after finalize) of a harmless call, built before finalize lands.
    function _npExec(uint256 leaf) internal view returns (bytes memory) {
        uint256 vu = block.timestamp + 1 hours;
        bytes memory d = abi.encodeWithSignature("ping()");
        bytes32 m = keccak256(abi.encode("TAPEOUT-PQ-EXEC-v6", block.chainid, address(acc), address(ver), uint256(1),
                                         leaf, vu, leaf, address(sink), uint256(0), uint256(100_000), keccak256(d)));
        return abi.encodeCall(PqAccount.execute, (leaf, vu, leaf, address(sink), 0, 100_000, d, _sig(NP, m)));
    }

    // ------------------------------------------------------------------ the three PoCs

    /// PoC 1 (direct): ONE op signed by the stolen primary: multicall[finalizeRecovery(), rotate(thiefKey)].
    function test_R2_1_direct_multicall_refused() public {
        _readyRecovery();
        bool ok = _exec(acc, PRIM, abi.encodeCall(PqAccount.multicall, (_calls2(address(acc), _fin(), address(acc), _rot()))));
        require(!ok, "the hijack op's inner call succeeded");
        _stillRecoverable();
    }

    /// Same composition, reason pinned: the rotate after the finalize reverts StaleAuth.
    function test_R2_1_direct_reason_is_StaleAuth() public {
        _readyRecovery();
        vm.etch(address(acc), pqHarnessCode(acc));
        bytes[] memory cds = new bytes[](2);
        (cds[0], cds[1]) = (_fin(), _rot());
        vm.expectRevert(PqAccount.StaleAuth.selector);
        PqAccountHarness(payable(address(acc))).asSelfMany(cds);
    }

    /// PoC 2 (4337 bundle, real EntryPoint v0.7): op 0 (another account) finalizes; op 1 (victim, validated under
    /// the OLD key before op 0 ran) executes rotate. op 1 now reverts StaleAuth; op 0's finalize stands.
    function test_R2_1_bundle_other_op_finalizes_refused() public {
        _readyRecovery();
        bytes32 HELP = keccak256("helper");
        PqAccount h = _helper(HELP);
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](2);
        ops[0] = _op6(address(h), HELP, 0, abi.encodeCall(PqAccount.execute4337, (address(acc), 0, CG, _fin())));
        ops[1] = _op6(address(acc), PRIM, acc.nonce(), abi.encodeCall(PqAccount.execute4337, (address(acc), 0, CG, _rot())));
        VmA.Log[] memory logs = _handle(ops);
        require(bytes4(_revertOf(logs, address(acc))) == PqAccount.StaleAuth.selector, "op 1 not refused with StaleAuth");
        require(acc.pendingRoot() == 0, "op 0's finalize did not land");
        _stillRecoverable();
    }

    /// PoC 3 control: the honest finalize lands first: the thief's old-key op is dead (signature binds epoch).
    function test_control_R2_1_honest_finalize_first() public {
        _readyRecovery();
        bytes memory data = _rot();
        uint256 leaf = acc.nonce();
        uint256 vu = block.timestamp + 1 hours;
        bytes memory proof = _sig(PRIM, acc.digest(leaf, vu, leaf, address(acc), 0, CG, data));
        acc.finalizeRecovery();
        try acc.execute(leaf, vu, leaf, address(acc), 0, CG, data, proof) { revert("landed"); } catch {}
        _stillRecoverable();
    }

    // ------------------------------------------------------------------ variants

    /// All keys inline WOTS+C (TestWots), not the stub verifier.
    function test_R2_1_wots_keys_direct_refused() public {
        TestWots.Key memory p = TestWots.keygen(keccak256("w p seed"), keccak256("w p sk"), 3);
        TestWots.Key memory b = TestWots.keygen(keccak256("w b seed"), keccak256("w b sk"), 3);
        TestWots.Key memory n = TestWots.keygen(keccak256("w n seed"), keccak256("w n sk"), 3);
        TestWots.Key memory t = TestWots.keygen(keccak256("w t seed"), keccak256("w t sk"), 3);
        PqAccount w = new PqAccount(PqAccount.Key(address(0), p.root(), p.seed), 3,
                                    PqAccount.Key(address(0), b.root(), b.seed), 3, 3 days, EP);
        PqAccount.Key memory kn = PqAccount.Key(address(0), n.root(), n.seed);
        PqAccount.Key memory none = PqAccount.Key(address(0), 0, 0);
        uint256 vu = block.timestamp + 1 hours;
        {
            (uint256 s1, bytes32[] memory g1) = b.sign(0, w.recoveryDigest(0, vu, kn, none));
            (uint256 s2, bytes32[] memory g2) = n.sign(0, w.popDigest(1, 1, kn));
            w.initiateRecovery(0, vu, kn, none, abi.encodePacked(s1, g1, b.auth(0)), abi.encodePacked(s2, g2, n.auth(0)), "");
        }
        vm.warp(block.timestamp + 3 days);
        PqAccount.Key memory kt = PqAccount.Key(address(0), t.root(), t.seed);
        (uint256 s3, bytes32[] memory g3) = t.sign(0, w.popDigest(0, 2, kt));
        bytes memory rot = abi.encodeCall(PqAccount.rotate, (kt, abi.encodePacked(s3, g3, t.auth(0))));
        bytes memory mc = abi.encodeCall(PqAccount.multicall, (_calls2(address(w), _fin(), address(w), rot)));
        vu = block.timestamp + 1 hours;
        (uint256 s4, bytes32[] memory g4) = p.sign(0, w.digest(0, vu, 0, address(w), 0, CG, mc));
        require(!w.execute(0, vu, 0, address(w), 0, CG, mc, abi.encodePacked(s4, g4, p.auth(0))), "inner call succeeded");
        require(w.root() != kt.root, "R2-1: thief tree is primary");
        require(w.root() == p.root() && w.pendingRoot() == kn.root, "state");
        w.finalizeRecovery();
        require(w.root() == kn.root && !w.retired(kn.root), "recovery tree installed");
    }

    /// finalize reached through a third contract inside the multicall (not a self-call).
    function test_R2_1_finalize_via_external_contract_refused() public {
        _readyRecovery();
        bool ok = _exec(acc, PRIM, abi.encodeCall(PqAccount.multicall, (_calls2(address(fz),
                        abi.encodeCall(R2Finalizer.fin, (address(acc))), address(acc), _rot()))));
        require(!ok, "the hijack op's inner call succeeded");
        _stillRecoverable();
    }

    /// One 4337 op: execute4337(self.multicall[finalize, rotate]).
    function test_R2_1_execute4337_multicall_refused() public {
        _readyRecovery();
        bytes memory mc = abi.encodeCall(PqAccount.multicall, (_calls2(address(acc), _fin(), address(acc), _rot())));
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](1);
        ops[0] = _op6(address(acc), PRIM, acc.nonce(), abi.encodeCall(PqAccount.execute4337, (address(acc), 0, CG, mc)));
        VmA.Log[] memory logs = _handle(ops);
        require(bytes4(_revertOf(logs, address(acc))) == PqAccount.CallFailed.selector, "op not refused");
        _stillRecoverable();
    }

    /// Two ops of the SAME sender, both validated under the old key: op A finalizes (its own call), op B rotates.
    function test_R2_1_two_ops_same_sender_refused() public {
        _readyRecovery();
        uint256 n = acc.nonce();
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](2);
        ops[0] = _op6(address(acc), PRIM, n, abi.encodeCall(PqAccount.execute4337, (address(acc), 0, CG, _fin())));
        ops[1] = _op6(address(acc), PRIM, n + 1, abi.encodeCall(PqAccount.execute4337, (address(acc), 0, CG, _rot())));
        VmA.Log[] memory logs = _handle(ops);
        require(bytes4(_revertOf(logs, address(acc))) == PqAccount.StaleAuth.selector, "op B not refused");
        _stillRecoverable();
    }

    /// Bypass attempt on the restore: between the victim's validation and execution, the bundler relays a PUBLIC
    /// honest execute signed by the NEW primary (sets auth = new epoch + 1 for its duration). execute restores the
    /// previous (stale) value afterwards, so the old-key op still reverts StaleAuth.
    function test_R2_1_honest_execute_relayed_between_refused() public {
        _readyRecovery();
        bytes32 HELP = keccak256("helper 2");
        PqAccount h = _helper(HELP);
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](3);
        ops[0] = _op6(address(h), HELP, 0, abi.encodeCall(PqAccount.execute4337, (address(acc), 0, CG, _fin())));
        ops[1] = _op6(address(h), HELP, 1, abi.encodeCall(PqAccount.execute4337, (address(acc), 0, CG, _npExec(1))));
        ops[2] = _op6(address(acc), PRIM, acc.nonce(), abi.encodeCall(PqAccount.execute4337, (address(acc), 0, CG, _rot())));
        VmA.Log[] memory logs = _handle(ops);
        require(bytes4(_revertOf(logs, address(acc))) == PqAccount.StaleAuth.selector, "old-key op not refused");
        require(_revertOf(logs, address(h)).length == 0 && acc.nonce() == 2, "honest relayed execute did not land");
        _stillRecoverable();
    }

    /// Bypass attempt, direct: multicall[finalize, honest NP execute (nested, restores the outer auth), rotate].
    function test_R2_1_nested_execute_restores_refused() public {
        _readyRecovery();
        PqAccount.Call[] memory c = new PqAccount.Call[](3);
        c[0] = PqAccount.Call(address(acc), 0, _fin());
        c[1] = PqAccount.Call(address(acc), 0, _npExec(1));
        c[2] = PqAccount.Call(address(acc), 0, _rot());
        require(!_exec(acc, PRIM, abi.encodeCall(PqAccount.multicall, (c))), "inner call succeeded");
        _stillRecoverable();
    }

    /// Control: finalize, then handleOps with an old-key op, in ONE transaction: validation already fails (the
    /// signature binds the epoch and the new root), so this was never an attack path.
    function test_control_finalize_then_handleOps_same_tx() public {
        _readyRecovery();
        this.finalizeThenHandle(_op6(address(acc), PRIM, acc.nonce(),
                                     abi.encodeCall(PqAccount.execute4337, (address(acc), 0, CG, _rot()))));
        _stillRecoverable();
    }

    function finalizeThenHandle(PqAccount.PackedUserOperation memory op) external {
        require(msg.sender == address(this), "self");
        acc.finalizeRecovery();
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](1);
        ops[0] = op;
        try IEP07(EP).handleOps(ops, payable(address(0xbe))) { revert("old-key op validated after finalize"); } catch {}
    }

    // ------------------------------------------------------------------ what must keep working

    /// The owner holding both keys vetoes a backup thief's recovery and starts their own, atomically.
    function test_control_atomic_veto_and_initiate() public {
        bytes32 t1 = keccak256("t1");
        bytes32 t2 = keccak256("t2");
        {
            uint256 e1 = acc.backupEpoch() + 1;
            uint256 vu1 = block.timestamp + 1 hours;
            acc.initiateRecovery(0, vu1, _key(t1), _key(t2), _sig(BACK, acc.recoveryDigest(0, vu1, _key(t1), _key(t2))),
                                 _sig(t1, acc.popDigest(1, e1, _key(t1))), _sig(t2, acc.popDigest(2, e1, _key(t2))));
        }
        uint256 ep = acc.backupEpoch() + 1;
        uint256 vu = block.timestamp + 1 hours;
        PqAccount.Key memory k = _key(NP);
        PqAccount.Key memory nb = _key(NB);
        bytes memory init = abi.encodeCall(PqAccount.initiateRecovery, (1, vu, k, nb,
            _sig(BACK, acc.recoveryDigest(1, vu, k, nb)), _sig(NP, acc.popDigest(1, ep, k)), _sig(NB, acc.popDigest(2, ep, nb))));
        bytes memory cancel = abi.encodeCall(PqAccount.cancelRecovery, (_key(t1).root, _key(t2).root));
        require(_exec(acc, PRIM, abi.encodeCall(PqAccount.multicall, (_calls2(address(acc), cancel, address(acc), init)))),
                "atomic veto + initiate");
        require(acc.pendingRoot() == k.root && acc.vetoes() == 1, "owner's recovery pending");
    }

    /// finalize inside a primary-signed call, followed by a non-self call: allowed (finalize is public).
    function test_control_finalize_inside_call() public {
        _readyRecovery();
        require(_exec(acc, PRIM, abi.encodeCall(PqAccount.multicall, (_calls2(address(acc), _fin(), address(sink),
                      abi.encodeWithSignature("ping()"))))), "finalize + ping");
        require(acc.root() == _key(NP).root && sink.calls() == 1, "finalized");
    }

    /// A legit rotate through 4337 and two self-only calls in one multicall still work.
    function test_control_4337_rotate_and_multicall() public {
        PqAccount.Key memory k2 = _key(keccak256("k2"));
        bytes memory rot = abi.encodeCall(PqAccount.rotate, (k2, _sig(keccak256("k2"), acc.popDigest(0, 1, k2))));
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](1);
        ops[0] = _op6(address(acc), PRIM, 0, abi.encodeCall(PqAccount.execute4337, (address(acc), 0, CG, rot)));
        VmA.Log[] memory logs = _handle(ops);
        require(_revertOf(logs, address(acc)).length == 0 && acc.root() == k2.root, "4337 rotate");
        PqAccount.Call[] memory none = new PqAccount.Call[](0);
        bytes memory inner = abi.encodeCall(PqAccount.multicall, (none));
        require(_exec(acc, keccak256("k2"), abi.encodeCall(PqAccount.multicall, (_calls2(address(acc), inner,
                      address(acc), inner)))), "nested self-only calls");
    }

    /// Stricter than before (intended): after a rotate inside a call, later self-only calls of that call fail.
    function test_new_behaviour_selfcall_after_rotate_refused() public {
        PqAccount.Key memory k2 = _key(keccak256("k2"));
        bytes memory rot = abi.encodeCall(PqAccount.rotate, (k2, _sig(keccak256("k2"), acc.popDigest(0, 1, k2))));
        PqAccount.Call[] memory none = new PqAccount.Call[](0);
        bytes memory after_ = abi.encodeCall(PqAccount.multicall, (none));
        require(!_exec(acc, PRIM, abi.encodeCall(PqAccount.multicall, (_calls2(address(acc), rot, address(acc), after_)))),
                "self-call after an in-call rotate succeeded");
        require(acc.root() == _key(PRIM).root, "rotate rolled back with the multicall");
    }
}

// ====================================================================================================== v5

contract R2AuthV5Test is R2Base {
    using TestWots for TestWots.Key;

    uint256 constant H = 3;
    WotsAccount acc;
    TestWots.Key p;
    TestWots.Key b;
    TestWots.Key n;
    TestWots.Key t;

    function setUp() public {
        _base();
        p = TestWots.keygen(keccak256("5 p seed"), keccak256("5 p sk"), H);
        b = TestWots.keygen(keccak256("5 b seed"), keccak256("5 b sk"), H);
        n = TestWots.keygen(keccak256("5 n seed"), keccak256("5 n sk"), H);
        t = TestWots.keygen(keccak256("5 t seed"), keccak256("5 t sk"), H);
        acc = new WotsAccount(p.root(), p.seed, H, b.root(), b.seed, H, 3 days, EP);
        vm.deal(address(acc), 10 ether);
    }

    function _proof(TestWots.Key memory k, uint256 leaf, bytes32 m) internal pure returns (WotsAccount.Proof memory pr) {
        (pr.salt, pr.sig) = k.sign(leaf, m);
        pr.auth = k.auth(leaf);
    }

    function _readyRecovery() internal {
        uint256 vu = block.timestamp + 1 hours;
        bytes32 m = acc.recoveryDigest(0, vu, n.root(), n.seed, 0, 0);
        WotsAccount.Proof memory rp = _proof(b, 0, m);
        acc.initiateRecovery(0, vu, n.root(), n.seed, 0, 0, rp.salt, rp.sig, rp.auth,
                             _proof(n, 0, acc.popDigest(1, 1, n.root(), n.seed)));
        vm.warp(block.timestamp + 3 days);
    }

    function _rot() internal view returns (bytes memory) {
        return abi.encodeCall(WotsAccount.rotate, (t.root(), t.seed, _proof(t, 0, acc.popDigest(0, acc.epoch() + 2,
                                                                                             t.root(), t.seed))));
    }

    function _fin() internal pure returns (bytes memory) { return abi.encodeCall(WotsAccount.finalizeRecovery, ()); }

    function _mc(bytes memory d0, bytes memory d1) internal view returns (bytes memory) {
        WotsAccount.Call[] memory c = new WotsAccount.Call[](2);
        c[0] = WotsAccount.Call(address(acc), 0, d0);
        c[1] = WotsAccount.Call(address(acc), 0, d1);
        return abi.encodeCall(WotsAccount.multicall, (c));
    }

    function _exec(bytes memory data) internal returns (bool) {
        uint256 leaf = acc.nonce();
        uint256 vu = block.timestamp + 1 hours;
        WotsAccount.Proof memory pr = _proof(p, leaf, acc.digest(leaf, vu, leaf, address(acc), 0, CG, data));
        return acc.execute(leaf, vu, leaf, address(acc), 0, CG, data, pr.salt, pr.sig, pr.auth);
    }

    function _op5(uint256 leaf, bytes memory cd) internal view returns (PqAccount.PackedUserOperation memory) {
        uint256 vu = block.timestamp + 1 hours;
        bytes32 m = acc.userOpDigest(leaf, vu, leaf, GAS_CAPS, 100_000, FEE_CAPS, cd);
        (uint256 salt, bytes32[] memory sig) = p.sign(leaf, m);
        return PqAccount.PackedUserOperation(address(acc), leaf << 64, "", cd, GAS_CAPS, 100_000, FEE_CAPS, "",
            abi.encodePacked(vu, leaf, GAS_CAPS, uint256(100_000), FEE_CAPS, salt, sig, p.auth(leaf)));
    }

    function _stillRecoverable() internal {
        require(acc.root() != t.root(), "R2-1: thief tree is primary");
        if (acc.pendingRoot() != 0) {
            require(acc.root() == p.root() && acc.pendingRoot() == n.root(), "state after refusal");
            acc.finalizeRecovery();
        }
        require(acc.root() == n.root(), "recovery tree installed");
    }

    function test_v5_R2_1_direct_multicall_refused() public {
        _readyRecovery();
        require(!_exec(_mc(_fin(), _rot())), "inner call succeeded");
        _stillRecoverable();
    }

    function test_v5_R2_1_direct_reason_is_StaleAuth() public {
        _readyRecovery();
        vm.etch(address(acc), wotsHarnessCode(acc));
        bytes[] memory cds = new bytes[](2);
        (cds[0], cds[1]) = (_fin(), _rot());
        vm.expectRevert(WotsAccount.StaleAuth.selector);
        WotsAccountHarness(payable(address(acc))).asSelfMany(cds);
    }

    function test_v5_R2_1_bundle_other_op_finalizes_refused() public {
        _readyRecovery();
        bytes32 HELP = keccak256("v5 helper");
        PqAccount h = _helper(HELP);
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](2);
        ops[0] = _op6(address(h), HELP, 0, abi.encodeCall(PqAccount.execute4337, (address(acc), 0, CG, _fin())));
        ops[1] = _op5(acc.nonce(), abi.encodeCall(WotsAccount.execute4337, (address(acc), 0, CG, _rot())));
        VmA.Log[] memory logs = _handle(ops);
        require(bytes4(_revertOf(logs, address(acc))) == WotsAccount.StaleAuth.selector, "op 1 not refused");
        require(acc.pendingRoot() == 0, "op 0's finalize did not land");
        _stillRecoverable();
    }

    function test_v5_R2_1_execute4337_multicall_refused() public {
        _readyRecovery();
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](1);
        ops[0] = _op5(acc.nonce(), abi.encodeCall(WotsAccount.execute4337, (address(acc), 0, CG, _mc(_fin(), _rot()))));
        VmA.Log[] memory logs = _handle(ops);
        require(bytes4(_revertOf(logs, address(acc))) == WotsAccount.CallFailed.selector, "op not refused");
        _stillRecoverable();
    }

    function test_v5_control_honest_finalize_first() public {
        _readyRecovery();
        bytes memory data = _rot();
        uint256 vu = block.timestamp + 1 hours;
        WotsAccount.Proof memory pr = _proof(p, 0, acc.digest(0, vu, 0, address(acc), 0, CG, data));
        acc.finalizeRecovery();
        try acc.execute(0, vu, 0, address(acc), 0, CG, data, pr.salt, pr.sig, pr.auth) { revert("landed"); } catch {}
        _stillRecoverable();
    }

    function test_v5_control_finalize_inside_call() public {
        _readyRecovery();
        WotsAccount.Call[] memory c = new WotsAccount.Call[](2);
        c[0] = WotsAccount.Call(address(acc), 0, _fin());
        c[1] = WotsAccount.Call(address(sink), 0, abi.encodeWithSignature("ping()"));
        require(_exec(abi.encodeCall(WotsAccount.multicall, (c))) && acc.root() == n.root(), "finalize + ping");
    }
}

// ====================================================================================================== T640

contract R2AuthT640Test is R2Base {
    bytes32 constant PRIM = keccak256("t640 primary");
    bytes32 constant BACK = keccak256("t640 backup");
    bytes32 constant NP = keccak256("t640 new primary");
    bytes32 constant THIEF = keccak256("t640 thief");
    PqAccountT640 acc;

    function setUp() public {
        _base();
        acc = new PqAccountT640(PqAccountT640.Key(address(ver), _key(PRIM).root, 0), 3,
                                PqAccountT640.Key(address(ver), _key(BACK).root, 0), 3, 3 days, EP);
        vm.deal(address(acc), 10 ether);
        uint256 vu = block.timestamp + 1 hours;
        PqAccountT640.Key memory k = PqAccountT640.Key(address(ver), _key(NP).root, 0);
        PqAccountT640.Key memory none = PqAccountT640.Key(address(0), 0, 0);
        acc.initiateRecovery(0, vu, k, none, _sig(BACK, acc.recoveryDigest(0, vu, k, none)),
                             _sig(NP, acc.popDigest(1, 1, k)), "");
        vm.warp(block.timestamp + 3 days);
    }

    function _rot() internal view returns (bytes memory) {
        PqAccountT640.Key memory tk = PqAccountT640.Key(address(ver), _key(THIEF).root, 0);
        return abi.encodeCall(PqAccountT640.rotate, (tk, _sig(THIEF, acc.popDigest(0, 2, tk))));
    }

    function _fin() internal pure returns (bytes memory) { return abi.encodeCall(PqAccountT640.finalizeRecovery, ()); }

    function _stillRecoverable() internal {
        require(acc.root() != _key(THIEF).root, "R2-1: thief is primary");
        if (acc.pendingRoot() != 0) acc.finalizeRecovery();
        require(acc.root() == _key(NP).root, "recovery key installed");
    }

    function test_T640_R2_1_direct_multicall_refused() public {
        PqAccountT640.Call[] memory c = new PqAccountT640.Call[](2);
        c[0] = PqAccountT640.Call(address(acc), 0, _fin());
        c[1] = PqAccountT640.Call(address(acc), 0, _rot());
        bytes memory data = abi.encodeCall(PqAccountT640.multicall, (c));
        uint256 vu = block.timestamp + 1 hours;
        bytes32 m = acc.digest(0, vu, 0, address(acc), 0, CG, data);
        require(!acc.execute(0, vu, 0, address(acc), 0, CG, data, _sig(PRIM, m)), "inner call succeeded");
        require(acc.pendingRoot() != 0, "finalize not rolled back");
        _stillRecoverable();
    }

    function test_T640_R2_1_bundle_other_op_finalizes_refused() public {
        bytes32 HELP = keccak256("t640 helper");
        PqAccount h = _helper(HELP);
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](2);
        ops[0] = _op6(address(h), HELP, 0, abi.encodeCall(PqAccount.execute4337, (address(acc), 0, CG, _fin())));
        ops[1] = _op6(address(acc), PRIM, 0, abi.encodeCall(PqAccountT640.execute4337, (address(acc), 0, CG, _rot())));
        VmA.Log[] memory logs = _handle(ops);
        require(bytes4(_revertOf(logs, address(acc))) == PqAccountT640.StaleAuth.selector, "op 1 not refused");
        _stillRecoverable();
    }

    function test_T640_control_honest_finalize_first() public {
        bytes memory data = _rot();
        uint256 vu = block.timestamp + 1 hours;
        bytes memory proof = _sig(PRIM, acc.digest(0, vu, 0, address(acc), 0, CG, data));
        acc.finalizeRecovery();
        try acc.execute(0, vu, 0, address(acc), 0, CG, data, proof) { revert("landed"); } catch {}
        _stillRecoverable();
    }
}

// ====================================================================================================== 8141

/// PqAccount8141 under the emulated frame transaction (FrameEnv from test/PqAccount8141.t.sol). Primary, backup
/// and recovery keys are stub external keys (MockVerifier8141 there has the same rule as InvVerifier).
/// NOTE: the emulator keeps the account's transient storage across frames (one forge call); real 8141 discards
/// it between frames. Nothing here depends on it: the 8141 rule accepts a self-call with auth == 0 and refuses a
/// finalize inside the account's own frame transaction (no transient state involved).
contract R2Auth8141Test is R2Base {
    address constant EXPIRY = 0x81413f0cF12e9b6a49B1D0439E081c577D57FfFf;
    uint256 constant FEE_CAP = 1e16;
    uint256 constant PRIO_CAP = 3 gwei;
    bytes32 constant PRIM = keccak256("8141 primary");
    bytes32 constant BACK = keccak256("8141 backup");
    bytes32 constant NP = keccak256("8141 new primary");
    bytes32 constant THIEF = keccak256("8141 thief");
    PqAccount8141 acc;

    function setUp() public {
        _base();
        vm.etch(Frame.ENV, address(new FrameEnv()).code);
        acc = new PqAccount8141(_key(PRIM), 3, _key(BACK), 3, 3 days, EP);
        vm.deal(address(acc), 10 ether);
    }

    function _readyRecovery() internal {
        uint256 vu = block.timestamp + 1 hours;
        PqAccount.Key memory k = _key(NP);
        PqAccount.Key memory none = PqAccount.Key(address(0), 0, 0);
        acc.initiateRecovery(0, vu, k, none, _sig(BACK, acc.recoveryDigest(0, vu, k, none)),
                             _sig(NP, acc.popDigest(1, 1, k)), "");
        vm.warp(block.timestamp + 3 days);
    }

    /// [expiry] [verify] [markLeaf(leaf)] + user frames (all SENDER to `targets`), signed by stub key `pk`.
    function _ftx(bytes32 pk, uint256 leaf, address[] memory targets, bytes[] memory datas)
        internal view returns (bytes memory)
    {
        uint256 n = 3 + datas.length;
        Fr[] memory f = new Fr[](n);
        f[0] = Fr(1, 0, EXPIRY, 3_051, 0, 0, abi.encodePacked(uint64(block.timestamp + 1 hours)));
        f[1] = Fr(1, 3, address(acc), 400_000, 0, 0, "");
        f[2] = Fr(2, 0, address(acc), 40_000, 0, 0, abi.encodeWithSelector(acc.MARK_LEAF(), leaf));
        for (uint256 i; i < datas.length; ++i) f[3 + i] = Fr(2, 0, targets[i], 1_000_000, 0, 0, datas[i]);
        bytes32[] memory hs = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            hs[i] = keccak256(abi.encode(uint256(f[i].mode), uint256(f[i].flags), uint256(uint160(f[i].target)),
                                         uint256(f[i].execLimit), uint256(f[i].stateLimit), f[i].value,
                                         i == 1 ? bytes32(0) : keccak256(f[i].data)));
        }
        bytes32 m = acc.digest8141(FrameEnv(Frame.ENV).protoNonce(address(acc)), leaf, FEE_CAP, PRIO_CAP, n, 1,
                                   keccak256(abi.encodePacked(hs)));
        f[1].data = abi.encodePacked(PqAccount8141.verifyFrame.selector, uint64(leaf), uint128(FEE_CAP),
                                     uint128(PRIO_CAP), _sig(pk, m));
        return abi.encode(Ftx(address(acc), FrameEnv(Frame.ENV).protoNonce(address(acc)), 1e9, 1e9, 0, f));
    }

    function _run(bytes memory e) internal returns (bool valid, uint8[] memory st) {
        (valid, st, ) = FrameEnv(Frame.ENV).exec(e);
    }

    /// The 8141 shape of R2-1: one frame transaction signed by the stolen primary, SENDER frames
    /// finalizeRecovery() then rotate(thief). The finalize frame is refused (FinalizeInOwnFrameTx); the rotate
    /// frame then fails too (its PoP was made for the epoch after the finalize).
    function test_8141_R2_1_finalize_then_rotate_frames_refused() public {
        _readyRecovery();
        PqAccount.Key memory tk = _key(THIEF);
        address[] memory to = new address[](2);
        bytes[] memory d = new bytes[](2);
        (to[0], to[1]) = (address(acc), address(acc));
        d[0] = abi.encodeCall(PqAccount.finalizeRecovery, ());
        d[1] = abi.encodeCall(PqAccount.rotate, (tk, _sig(THIEF, acc.popDigest(0, 2, tk))));
        (bool valid, uint8[] memory st) = _run(_ftx(PRIM, 1, to, d));
        require(valid && st[2] == 1, "frame tx approved, leaf marked");
        require(st[3] == 0 && st[4] == 0, "finalize / rotate frame succeeded");
        require(acc.root() != tk.root, "R2-1: thief is primary");
        require(acc.root() == _key(PRIM).root && acc.pendingRoot() == _key(NP).root && acc.nonce() == 2, "state");
        acc.finalizeRecovery();                                       // honest finalize, another transaction
        require(acc.root() == _key(NP).root, "recovery key installed");
    }

    /// Same, finalize reached through a third contract from a SENDER frame: TX_SENDER is still the account.
    function test_8141_R2_1_finalize_via_contract_refused() public {
        _readyRecovery();
        PqAccount.Key memory tk = _key(THIEF);
        address[] memory to = new address[](2);
        bytes[] memory d = new bytes[](2);
        (to[0], to[1]) = (address(fz), address(acc));
        d[0] = abi.encodeCall(R2Finalizer.fin, (address(acc)));
        d[1] = abi.encodeCall(PqAccount.rotate, (tk, _sig(THIEF, acc.popDigest(0, 2, tk))));
        (bool valid, uint8[] memory st) = _run(_ftx(PRIM, 1, to, d));
        require(valid && st[3] == 0 && acc.root() != tk.root && acc.pendingRoot() != 0, "R2-1 via contract");
    }

    /// Control: sender frames still make self-only calls (markLeaf, rotate) with no execute() around them.
    function test_8141_control_rotate_in_sender_frame() public {
        PqAccount.Key memory k2 = _key(keccak256("8141 k2"));
        address[] memory to = new address[](1);
        bytes[] memory d = new bytes[](1);
        to[0] = address(acc);
        d[0] = abi.encodeCall(PqAccount.rotate, (k2, _sig(keccak256("8141 k2"), acc.popDigest(0, 1, k2))));
        (bool valid, uint8[] memory st) = _run(_ftx(PRIM, 1, to, d));
        require(valid && st[2] == 1 && st[3] == 1 && acc.root() == k2.root && acc.epoch() == 1, "rotate frame");
    }

    /// Control: outside a frame transaction finalize works, also when TXPARAM halts (as on a real 8141 chain).
    function test_8141_control_finalize_outside_frame_tx() public {
        _readyRecovery();
        vm.etch(Frame.ENV, address(new HaltingEnv()).code);
        acc.finalizeRecovery();
        require(acc.root() == _key(NP).root, "finalize with a halting TXPARAM");
    }

    /// The probe cannot be starved into "not a frame transaction": too little gas reverts LowGas.
    function test_8141_finalize_low_gas_reverts() public {
        _readyRecovery();
        (bool ok, bytes memory ret) = address(acc).call{gas: 12_000}(abi.encodeCall(PqAccount.finalizeRecovery, ()));
        require(!ok && bytes4(ret) == PqAccount.LowGas.selector, "not LowGas");
        require(acc.pendingRoot() != 0, "finalized");
    }

    /// PoC 1 on the 8141 variant in a normal transaction: execute(multicall[finalize, rotate]) signed by the old
    /// key. finalize is allowed (not a frame transaction); the rotate after it sees a stale NONZERO auth.
    function test_8141_R2_1_direct_multicall_refused() public {
        _readyRecovery();
        PqAccount.Key memory tk = _key(THIEF);
        bytes memory rot = abi.encodeCall(PqAccount.rotate, (tk, _sig(THIEF, acc.popDigest(0, 2, tk))));
        bytes memory mc = abi.encodeCall(PqAccount.multicall, (_calls2(address(acc),
                                         abi.encodeCall(PqAccount.finalizeRecovery, ()), address(acc), rot)));
        uint256 vu = block.timestamp + 1 hours;
        bytes32 m = acc.digest(1, vu, 1, address(acc), 0, CG, mc);
        require(!acc.execute(1, vu, 1, address(acc), 0, CG, mc, _sig(PRIM, m)), "inner call succeeded");
        require(acc.root() != tk.root && acc.pendingRoot() == _key(NP).root, "R2-1 on 8141, direct");
        acc.finalizeRecovery();
        require(acc.root() == _key(NP).root, "recovery key installed");
    }

    /// The v6 4337 / execute protection is unchanged in the 8141 variant (stale nonzero auth refused).
    function test_8141_R2_1_bundle_refused() public {
        _readyRecovery();
        bytes32 HELP = keccak256("8141 helper");
        PqAccount h = _helper(HELP);
        PqAccount.Key memory tk = _key(THIEF);
        bytes memory rot = abi.encodeCall(PqAccount.rotate, (tk, _sig(THIEF, acc.popDigest(0, 2, tk))));
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](2);
        ops[0] = _op6(address(h), HELP, 0, abi.encodeCall(PqAccount.execute4337, (address(acc), 0, CG,
                      abi.encodeCall(PqAccount.finalizeRecovery, ()))));
        ops[1] = _op6(address(acc), PRIM, 1, abi.encodeCall(PqAccount.execute4337, (address(acc), 0, CG, rot)));
        VmA.Log[] memory logs = _handle(ops);
        require(bytes4(_revertOf(logs, address(acc))) == PqAccount.StaleAuth.selector, "op 1 not refused");
        require(acc.root() == _key(NP).root, "finalized by op 0, thief refused");
    }
}
