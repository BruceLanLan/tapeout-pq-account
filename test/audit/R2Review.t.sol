// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "./R2Auth.t.sol";

// Internal Claude-agent review of the R2-1 fix (2026-12-09, not a third-party audit). It found that a SECOND
// validation of the same account in one bundle, by the new key after a finalize run inside another op's validation,
// refreshed the auth for the old key's op (hijack on v6, v5, T640, 8141). Fixed: validateUserOp refuses while the
// transaction already holds an auth for an older epoch. The "hijack" tests below now assert the bundle is refused
// and the thief's key is not installed; on the pre-review commit 1a8bc5e they hijacked.

/// handleOps that must revert (the whole bundle): returns true if it did.
abstract contract R2RefusedBundle is R2Base {
    function _refused(PqAccount.PackedUserOperation[] memory ops) internal returns (bool) {
        (bool ok, ) = EP.call(abi.encodeWithSelector(IEP07.handleOps.selector, ops, payable(address(0xbe))));
        return !ok;
    }
}

/// A 4337 "account" whose validateUserOp calls victim.finalizeRecovery() (on-chain EntryPoint does not enforce
/// ERC-7562; anyone may call handleOps with any bundle).
contract FinalizeInValidation {
    address immutable victim;
    constructor(address v) { victim = v; }
    function validateUserOp(PqAccount.PackedUserOperation calldata, bytes32, uint256 missing) external returns (uint256) {
        PqAccount(payable(victim)).finalizeRecovery();
        if (missing != 0) { (bool s, ) = payable(msg.sender).call{value: missing}(""); s; }
        return 0;
    }
    fallback() external payable {}
    receive() external payable {}
}

contract R2ReviewV6Test is R2RefusedBundle {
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
        uint256 ep = acc.backupEpoch() + 1;
        uint256 vu = block.timestamp + 1 hours;
        PqAccount.Key memory k = _key(NP);
        PqAccount.Key memory nb = _key(NB);
        acc.initiateRecovery(0, vu, k, nb, _sig(BACK, acc.recoveryDigest(0, vu, k, nb)),
                             _sig(NP, acc.popDigest(1, ep, k)), _sig(NB, acc.popDigest(2, ep, nb)));
        vm.warp(block.timestamp + 3 days);
    }

    /// The honest owner's op, signed by the NEW primary for epoch 1 (e.g. presigned while their finalize tx is
    /// pending). Harmless call to sink.
    function _npOp(uint256 leaf) internal view returns (PqAccount.PackedUserOperation memory) {
        bytes memory cd = abi.encodeCall(PqAccount.execute4337, (address(sink), 0, 100_000,
                                                                  abi.encodeWithSignature("ping()")));
        uint256 vu = block.timestamp + 1 hours;
        bytes32 m = keccak256(abi.encode("TAPEOUT-PQ-4337-v6", block.chainid, EP, address(acc), address(ver), uint256(1),
                                         leaf, vu, leaf, GAS_CAPS, uint256(100_000), FEE_CAPS, keccak256(cd)));
        return PqAccount.PackedUserOperation(address(acc), leaf << 64, "", cd, GAS_CAPS, 100_000, FEE_CAPS, "",
                                             abi.encodePacked(vu, leaf, GAS_CAPS, uint256(100_000), FEE_CAPS, _sig(NP, m)));
    }

    /// Bundle [T (old key, epoch 0, rotate to thief), F (finalize inside ITS validateUserOp), N (new key, epoch 1)].
    /// Validation phase: T sets auth=1, F finalizes (epoch 1), N sets auth=2. Execution: T's execute4337 sees
    /// auth == epoch+1 and its old-key calldata rotates onto the thief's key.
    function test_review_validation_phase_finalize_then_new_key_op_refused() public {
        FinalizeInValidation f = new FinalizeInValidation(address(acc));
        vm.deal(address(f), 1 ether);
        PqAccount.Key memory tk = _key(THIEF);
        bytes memory rot = abi.encodeCall(PqAccount.rotate, (tk, _sig(THIEF, acc.popDigest(0, 2, tk))));
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](3);
        ops[0] = _op6(address(acc), PRIM, 0, abi.encodeCall(PqAccount.execute4337, (address(acc), 0, CG, rot)));
        ops[1] = PqAccount.PackedUserOperation(address(f), 0, "", "", GAS_CAPS, 100_000, FEE_CAPS, "", "");
        ops[2] = _npOp(1);
        require(_refused(ops), "bundle must be refused (N's validation sees a stale auth)");
        require(acc.root() != tk.root && acc.epoch() == 0, "thief's key not installed, nothing changed");
    }

    /// Control: without the new-key op N, T is refused (StaleAuth).
    function test_review_control_without_new_key_op() public {
        FinalizeInValidation f = new FinalizeInValidation(address(acc));
        vm.deal(address(f), 1 ether);
        PqAccount.Key memory tk = _key(THIEF);
        bytes memory rot = abi.encodeCall(PqAccount.rotate, (tk, _sig(THIEF, acc.popDigest(0, 2, tk))));
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](2);
        ops[0] = _op6(address(acc), PRIM, 0, abi.encodeCall(PqAccount.execute4337, (address(acc), 0, CG, rot)));
        ops[1] = PqAccount.PackedUserOperation(address(f), 0, "", "", GAS_CAPS, 100_000, FEE_CAPS, "", "");
        VmA.Log[] memory logs = _handle(ops);
        require(bytes4(_revertOf(logs, address(acc))) == PqAccount.StaleAuth.selector, "not StaleAuth");
        require(acc.root() == _key(NP).root, "finalized, thief refused");
    }

    event log_named_bytes(string, bytes);
    event log_named_uint(string, uint256);
}

/// Same attack on T640 and on the 8141 variant (both reuse the v6 validateUserOp shape).
contract R2ReviewVariantsTest is R2RefusedBundle {
    bytes32 constant PRIM = keccak256("v primary");
    bytes32 constant BACK = keccak256("v backup");
    bytes32 constant NP = keccak256("v new primary");
    bytes32 constant THIEF = keccak256("v thief");

    function setUp() public { _base(); }

    function _npOp(address a, uint256 leaf) internal view returns (PqAccount.PackedUserOperation memory) {
        bytes memory cd = abi.encodeCall(PqAccount.execute4337, (address(sink), 0, 100_000, abi.encodeWithSignature("ping()")));
        uint256 vu = block.timestamp + 1 hours;
        bytes32 m = keccak256(abi.encode("TAPEOUT-PQ-4337-v6", block.chainid, EP, a, address(ver), uint256(1),
                                         leaf, vu, leaf, GAS_CAPS, uint256(100_000), FEE_CAPS, keccak256(cd)));
        return PqAccount.PackedUserOperation(a, leaf << 64, "", cd, GAS_CAPS, 100_000, FEE_CAPS, "",
                                             abi.encodePacked(vu, leaf, GAS_CAPS, uint256(100_000), FEE_CAPS, _sig(NP, m)));
    }

    function _attack(address a, uint256 oldLeaf, uint256 newLeaf, bytes memory rot) internal {
        FinalizeInValidation f = new FinalizeInValidation(a);
        vm.deal(address(f), 1 ether);
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](3);
        ops[0] = _op6(a, PRIM, oldLeaf, abi.encodeCall(PqAccount.execute4337, (a, 0, CG, rot)));
        ops[1] = PqAccount.PackedUserOperation(address(f), 0, "", "", GAS_CAPS, 100_000, FEE_CAPS, "", "");
        ops[2] = _npOp(a, newLeaf);
        require(_refused(ops), "bundle must be refused");
    }

    function test_review_T640_hijack_refused() public {
        PqAccountT640 acc = new PqAccountT640(PqAccountT640.Key(address(ver), _key(PRIM).root, 0), 3,
                                              PqAccountT640.Key(address(ver), _key(BACK).root, 0), 3, 3 days, EP);
        vm.deal(address(acc), 10 ether);
        uint256 vu = block.timestamp + 1 hours;
        PqAccountT640.Key memory k = PqAccountT640.Key(address(ver), _key(NP).root, 0);
        PqAccountT640.Key memory none = PqAccountT640.Key(address(0), 0, 0);
        acc.initiateRecovery(0, vu, k, none, _sig(BACK, acc.recoveryDigest(0, vu, k, none)), _sig(NP, acc.popDigest(1, 1, k)), "");
        vm.warp(block.timestamp + 3 days);
        PqAccountT640.Key memory tk = PqAccountT640.Key(address(ver), _key(THIEF).root, 0);
        _attack(address(acc), 0, 1, abi.encodeCall(PqAccountT640.rotate, (tk, _sig(THIEF, acc.popDigest(0, 2, tk)))));
        require(acc.root() != tk.root, "T640: thief refused");
    }

    function test_review_8141_hijack_refused() public {
        PqAccount8141 acc = new PqAccount8141(_key(PRIM), 3, _key(BACK), 3, 3 days, EP);
        vm.deal(address(acc), 10 ether);
        uint256 vu = block.timestamp + 1 hours;
        PqAccount.Key memory k = _key(NP);
        PqAccount.Key memory none = PqAccount.Key(address(0), 0, 0);
        acc.initiateRecovery(0, vu, k, none, _sig(BACK, acc.recoveryDigest(0, vu, k, none)), _sig(NP, acc.popDigest(1, 1, k)), "");
        vm.warp(block.timestamp + 3 days);
        PqAccount.Key memory tk = _key(THIEF);
        _attack(address(acc), 1, 2, abi.encodeCall(PqAccount.rotate, (tk, _sig(THIEF, acc.popDigest(0, 2, tk)))));
        require(acc.root() != tk.root, "8141: thief refused");
    }
}

contract R2ReviewV5Test is R2RefusedBundle {
    using TestWots for TestWots.Key;
    uint256 constant H = 3;
    WotsAccount acc;
    TestWots.Key p; TestWots.Key b; TestWots.Key n; TestWots.Key t;

    function setUp() public {
        _base();
        p = TestWots.keygen(keccak256("r p seed"), keccak256("r p sk"), H);
        b = TestWots.keygen(keccak256("r b seed"), keccak256("r b sk"), H);
        n = TestWots.keygen(keccak256("r n seed"), keccak256("r n sk"), H);
        t = TestWots.keygen(keccak256("r t seed"), keccak256("r t sk"), H);
        acc = new WotsAccount(p.root(), p.seed, H, b.root(), b.seed, H, 3 days, EP);
        vm.deal(address(acc), 10 ether);
        uint256 vu = block.timestamp + 1 hours;
        WotsAccount.Proof memory rp = _proof(b, 0, acc.recoveryDigest(0, vu, n.root(), n.seed, 0, 0));
        acc.initiateRecovery(0, vu, n.root(), n.seed, 0, 0, rp.salt, rp.sig, rp.auth,
                             _proof(n, 0, acc.popDigest(1, 1, n.root(), n.seed)));
        vm.warp(block.timestamp + 3 days);
    }

    function _proof(TestWots.Key memory k, uint256 leaf, bytes32 m) internal pure returns (WotsAccount.Proof memory pr) {
        (pr.salt, pr.sig) = k.sign(leaf, m);
        pr.auth = k.auth(leaf);
    }

    function _op(TestWots.Key memory k, uint256 ep, uint256 leaf, bytes memory cd)
        internal view returns (PqAccount.PackedUserOperation memory)
    {
        uint256 vu = block.timestamp + 1 hours;
        bytes32 m = keccak256(abi.encode("TAPEOUT-PQ-4337-v1", block.chainid, EP, address(acc), ep, leaf,
                                         vu, leaf, GAS_CAPS, uint256(100_000), FEE_CAPS, keccak256(cd)));
        (uint256 salt, bytes32[] memory sig) = k.sign(leaf, m);
        return PqAccount.PackedUserOperation(address(acc), leaf << 64, "", cd, GAS_CAPS, 100_000, FEE_CAPS, "",
            abi.encodePacked(vu, leaf, GAS_CAPS, uint256(100_000), FEE_CAPS, salt, sig, k.auth(leaf)));
    }

    function test_review_v5_hijack_refused() public {
        FinalizeInValidation f = new FinalizeInValidation(address(acc));
        vm.deal(address(f), 1 ether);
        bytes memory rot = abi.encodeCall(WotsAccount.rotate, (t.root(), t.seed, _proof(t, 0, acc.popDigest(0, 2, t.root(), t.seed))));
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](3);
        ops[0] = _op(p, 0, 0, abi.encodeCall(WotsAccount.execute4337, (address(acc), 0, CG, rot)));
        ops[1] = PqAccount.PackedUserOperation(address(f), 0, "", "", GAS_CAPS, 100_000, FEE_CAPS, "", "");
        ops[2] = _op(n, 1, 1, abi.encodeCall(WotsAccount.execute4337, (address(sink), 0, 100_000, abi.encodeWithSignature("ping()"))));
        require(_refused(ops), "bundle must be refused");
        require(acc.root() != t.root(), "v5: thief refused");
    }
}

/// Calls finalizeRecovery with every gas value in [lo, hi] (step), counting successes.
contract FinalizeSweeper {
    uint256 public successes; uint256 public tried;
    function sweep(address a, uint256 lo, uint256 hi, uint256 step) external {
        for (uint256 g = lo; g <= hi; g += step) {
            (bool ok, ) = a.call{gas: g}(abi.encodeCall(PqAccount.finalizeRecovery, ()));
            if (ok) ++successes;
            ++tried;
        }
    }
}

/// 8141: try to starve the TXPARAM probe so finalize runs inside the account's own frame tx.
contract R2Review8141Test is R2Base {
    address constant EXPIRY = 0x81413f0cF12e9b6a49B1D0439E081c577D57FfFf;
    uint256 constant FEE_CAP = 1e16;
    uint256 constant PRIO_CAP = 3 gwei;
    bytes32 constant PRIM = keccak256("8141r primary");
    bytes32 constant BACK = keccak256("8141r backup");
    bytes32 constant NP = keccak256("8141r new primary");
    PqAccount8141 acc;

    function setUp() public {
        _base();
        vm.etch(Frame.ENV, address(new FrameEnv()).code);
        acc = new PqAccount8141(_key(PRIM), 3, _key(BACK), 3, 3 days, EP);
        vm.deal(address(acc), 10 ether);
        uint256 vu = block.timestamp + 1 hours;
        PqAccount.Key memory k = _key(NP);
        PqAccount.Key memory none = PqAccount.Key(address(0), 0, 0);
        acc.initiateRecovery(0, vu, k, none, _sig(BACK, acc.recoveryDigest(0, vu, k, none)), _sig(NP, acc.popDigest(1, 1, k)), "");
        vm.warp(block.timestamp + 3 days);
    }

    function _ftx(bytes32 pk, uint256 leaf, address target, bytes memory data, uint64 lim) internal view returns (bytes memory) {
        Fr[] memory f = new Fr[](4);
        f[0] = Fr(1, 0, EXPIRY, 3_051, 0, 0, abi.encodePacked(uint64(block.timestamp + 1 hours)));
        f[1] = Fr(1, 3, address(acc), 400_000, 0, 0, "");
        f[2] = Fr(2, 0, address(acc), 40_000, 0, 0, abi.encodeWithSelector(acc.MARK_LEAF(), leaf));
        f[3] = Fr(2, 0, target, lim, 0, 0, data);
        bytes32[] memory hs = new bytes32[](4);
        for (uint256 i; i < 4; ++i) {
            hs[i] = keccak256(abi.encode(uint256(f[i].mode), uint256(f[i].flags), uint256(uint160(f[i].target)),
                                         uint256(f[i].execLimit), uint256(f[i].stateLimit), f[i].value,
                                         i == 1 ? bytes32(0) : keccak256(f[i].data)));
        }
        bytes32 m = acc.digest8141(FrameEnv(Frame.ENV).protoNonce(address(acc)), leaf, FEE_CAP, PRIO_CAP, 4, 1,
                                   keccak256(abi.encodePacked(hs)));
        f[1].data = abi.encodePacked(PqAccount8141.verifyFrame.selector, uint64(leaf), uint128(FEE_CAP),
                                     uint128(PRIO_CAP), _sig(pk, m));
        return abi.encode(Ftx(address(acc), FrameEnv(Frame.ENV).protoNonce(address(acc)), 1e9, 1e9, 0, f));
    }

    function test_review_8141_probe_gas_sweep() public {
        FinalizeSweeper s = new FinalizeSweeper();
        bytes memory d = abi.encodeCall(FinalizeSweeper.sweep, (address(acc), 12_000, 26_000, 3));
        (bool valid, uint8[] memory st, ) = FrameEnv(Frame.ENV).exec(_ftx(PRIM, 1, address(s), d, 300_000_000));
        emit log_named_uint("tried", s.tried());
        emit log_named_uint("successes", s.successes());
        require(valid && st[3] == 1, "sweep frame ran");
        require(s.successes() == 0 && acc.pendingRoot() != 0, "finalize ran inside own frame tx");
    }

    /// Liveness: finalize outside (another tx), then the NEW key rotates through a frame tx.
    function test_review_8141_new_key_frame_rotate_after_finalize() public {
        acc.finalizeRecovery();
        PqAccount.Key memory k2 = _key(keccak256("8141r k2"));
        bytes memory rot = abi.encodeCall(PqAccount.rotate, (k2, _sig(keccak256("8141r k2"), acc.popDigest(0, 2, k2))));
        (bool valid, uint8[] memory st, ) = FrameEnv(Frame.ENV).exec(_ftx(NP, 1, address(acc), rot, 1_000_000));
        require(valid && st[3] == 1 && acc.root() == k2.root && acc.epoch() == 2, "new-key frame rotate");
    }

    event log_named_uint(string, uint256);
}

/// Liveness: finalize in tx 1; the NEW primary rotates in tx 2 by execute and by 4337 (v6, T640); veto+initiate on T640.
contract R2ReviewLivenessTest is R2Base {
    bytes32 constant PRIM = keccak256("l primary");
    bytes32 constant BACK = keccak256("l backup");
    bytes32 constant NP = keccak256("l new primary");
    bytes32 constant NB = keccak256("l new backup");
    PqAccount acc;

    function setUp() public {
        _base();
        acc = new PqAccount(_key(PRIM), 3, _key(BACK), 3, 3 days, EP);
        vm.deal(address(acc), 10 ether);
        uint256 vu = block.timestamp + 1 hours;
        PqAccount.Key memory k = _key(NP);
        PqAccount.Key memory nb = _key(NB);
        acc.initiateRecovery(0, vu, k, nb, _sig(BACK, acc.recoveryDigest(0, vu, k, nb)),
                             _sig(NP, acc.popDigest(1, 1, k)), _sig(NB, acc.popDigest(2, 1, nb)));
        vm.warp(block.timestamp + 3 days);
    }

    function test_review_v6_finalize_then_execute_rotate_next_tx() public {
        acc.finalizeRecovery();
        PqAccount.Key memory k2 = _key(keccak256("k2"));
        bytes memory rot = abi.encodeCall(PqAccount.rotate, (k2, _sig(keccak256("k2"), acc.popDigest(0, 2, k2))));
        uint256 leaf = acc.nonce();
        uint256 vu = block.timestamp + 1 hours;
        require(acc.execute(leaf, vu, leaf, address(acc), 0, CG, rot, _sig(NP, acc.digest(leaf, vu, leaf, address(acc), 0, CG, rot))), "rotate");
        require(acc.root() == k2.root && acc.epoch() == 2, "rotated");
    }

    function test_review_v6_finalize_then_4337_rotate_next_tx() public {
        acc.finalizeRecovery();
        PqAccount.Key memory k2 = _key(keccak256("k2"));
        bytes memory rot = abi.encodeCall(PqAccount.rotate, (k2, _sig(keccak256("k2"), acc.popDigest(0, 2, k2))));
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](1);
        ops[0] = _op6(address(acc), NP, acc.nonce(), abi.encodeCall(PqAccount.execute4337, (address(acc), 0, CG, rot)));
        VmA.Log[] memory logs = _handle(ops);
        require(_revertOf(logs, address(acc)).length == 0 && acc.root() == k2.root, "4337 rotate");
    }

    /// Backup-key flow inside a primary-signed multicall after recovery: new primary vetoes a new-backup thief's
    /// recovery and starts its own, atomically, via 4337.
    function test_review_v6_4337_veto_initiate_after_recovery() public {
        acc.finalizeRecovery();
        bytes32 t1 = keccak256("t1"); bytes32 t2 = keccak256("t2");
        uint256 e = acc.backupEpoch() + 1;
        uint256 vu = block.timestamp + 1 hours;
        uint256 bl = acc.backupNonce();
        acc.initiateRecovery(bl, vu, _key(t1), _key(t2), _sig(NB, acc.recoveryDigest(bl, vu, _key(t1), _key(t2))),
                             _sig(t1, acc.popDigest(1, e, _key(t1))), _sig(t2, acc.popDigest(2, e, _key(t2))));
        PqAccount.Key memory k = _key(keccak256("k3"));
        PqAccount.Key memory nb = _key(keccak256("nb3"));
        bytes memory init = abi.encodeCall(PqAccount.initiateRecovery, (bl + 1, vu, k, nb,
            _sig(NB, acc.recoveryDigest(bl + 1, vu, k, nb)), _sig(keccak256("k3"), acc.popDigest(1, e, k)),
            _sig(keccak256("nb3"), acc.popDigest(2, e, nb))));
        bytes memory cancel = abi.encodeCall(PqAccount.cancelRecovery, (_key(t1).root, _key(t2).root));
        bytes memory mc = abi.encodeCall(PqAccount.multicall, (_calls2(address(acc), cancel, address(acc), init)));
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](1);
        ops[0] = _op6(address(acc), NP, acc.nonce(), abi.encodeCall(PqAccount.execute4337, (address(acc), 0, CG, mc)));
        VmA.Log[] memory logs = _handle(ops);
        require(_revertOf(logs, address(acc)).length == 0 && acc.pendingRoot() == k.root && acc.vetoes() == 1, "veto+init");
    }

    function test_review_T640_finalize_then_rotate_and_veto() public {
        PqAccountT640 a = new PqAccountT640(PqAccountT640.Key(address(ver), _key(PRIM).root, 0), 3,
                                            PqAccountT640.Key(address(ver), _key(BACK).root, 0), 3, 3 days, EP);
        uint256 vu = block.timestamp + 1 hours;
        PqAccountT640.Key memory k = PqAccountT640.Key(address(ver), _key(NP).root, 0);
        PqAccountT640.Key memory nb = PqAccountT640.Key(address(ver), _key(NB).root, 0);
        a.initiateRecovery(0, vu, k, nb, _sig(BACK, a.recoveryDigest(0, vu, k, nb)), _sig(NP, a.popDigest(1, 1, k)),
                           _sig(NB, a.popDigest(2, 1, nb)));
        vm.warp(block.timestamp + 3 days);
        a.finalizeRecovery();
        // veto+initiate (new backup thief vs owner) in one execute signed by the new primary
        PqAccountT640.Key memory t1 = PqAccountT640.Key(address(ver), _key(keccak256("t1")).root, 0);
        PqAccountT640.Key memory none = PqAccountT640.Key(address(0), 0, 0);
        vu = block.timestamp + 1 hours;
        a.initiateRecovery(1, vu, t1, none, _sig(NB, a.recoveryDigest(1, vu, t1, none)), _sig(keccak256("t1"), a.popDigest(1, 2, t1)), "");
        PqAccountT640.Key memory k3 = PqAccountT640.Key(address(ver), _key(keccak256("k3")).root, 0);
        PqAccountT640.Call[] memory c = new PqAccountT640.Call[](3);
        c[0] = PqAccountT640.Call(address(a), 0, abi.encodeCall(PqAccountT640.cancelRecovery, (t1.root, 0)));
        c[1] = PqAccountT640.Call(address(a), 0, abi.encodeCall(PqAccountT640.initiateRecovery, (2, vu, k3, none,
                   _sig(NB, a.recoveryDigest(2, vu, k3, none)), _sig(keccak256("k3"), a.popDigest(1, 2, k3)), bytes(""))));
        PqAccountT640.Key memory k2 = PqAccountT640.Key(address(ver), _key(keccak256("k2")).root, 0);
        c[2] = PqAccountT640.Call(address(a), 0, abi.encodeCall(PqAccountT640.rotate, (k2, _sig(keccak256("k2"), a.popDigest(0, 2, k2)))));
        bytes memory mc = abi.encodeCall(PqAccountT640.multicall, (c));
        uint256 leaf = a.nonce();
        require(a.execute(leaf, vu, leaf, address(a), 0, CG, mc, _sig(NP, a.digest(leaf, vu, leaf, address(a), 0, CG, mc))), "T640 veto+init+rotate");
        require(a.root() == k2.root && a.pendingRoot() == k3.root && a.vetoes() == 1, "T640 state");
    }
}
