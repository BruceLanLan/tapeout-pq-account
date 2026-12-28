// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "./R2Review.t.sol";

interface IEPDR { function delegateAndRevert(address target, bytes calldata data) external; }

/// 4337 "account" whose validateUserOp makes an arbitrary call (e.g. victim.execute signed by the new key).
contract CallInValidation {
    address immutable t; bytes d;
    constructor(address t_, bytes memory d_) { t = t_; d = d_; }
    function validateUserOp(PqAccount.PackedUserOperation calldata, bytes32, uint256 missing) external returns (uint256) {
        (bool ok, ) = t.call(d); ok;
        if (missing != 0) { (bool s, ) = payable(msg.sender).call{value: missing}(""); s; }
        return 0;
    }
    fallback() external payable {}
    receive() external payable {}
}

/// Runs a sequence of calls in ONE transaction (isolate = true: one top-level call = one tx). Records successes.
contract Seq {
    bool[] public oks; bytes[] public rets;
    function run(address[] calldata ts, bytes[] calldata ds) external {
        for (uint256 i; i < ts.length; ++i) { (bool ok, bytes memory r) = ts[i].call(ds[i]); oks.push(ok); rets.push(r); }
    }
    function ok(uint256 i) external view returns (bool) { return oks[i]; }
}

/// Target of an old-key direct execute: runs handleOps inside the execute window.
contract NestedHandle {
    function go(PqAccount.PackedUserOperation[] calldata ops) external {
        IEP07(0x0000000071727De22E5E9d8BAf0edAc6f37da032).handleOps(ops, payable(address(0xbe)));
    }
}

/// delegatecalled by EntryPoint.delegateAndRevert: calls victim.execute4337 with msg.sender == EntryPoint.
contract DrainViaEP {
    function drain(address victim, address to) external {
        PqAccount(payable(victim)).execute4337(to, 1 ether, 50_000, "");
    }
}

contract R2Review2Test is R2RefusedBundle {
    bytes32 constant PRIM = keccak256("primary (stolen)");
    bytes32 constant BACK = keccak256("backup (honest, cold)");
    bytes32 constant NP = keccak256("honest new primary");
    bytes32 constant NB = keccak256("honest new backup");
    bytes32 constant THIEF = keccak256("thief's next key");
    PqAccount acc;
    uint256 L0;   // first unused leaf at deploy (0 on v6/T640, 1 on 8141)

    function _deploy() internal virtual returns (address) {
        return address(new PqAccount(_key(PRIM), 3, _key(BACK), 3, 3 days, EP));
    }

    function setUp() public {
        _base();
        acc = PqAccount(payable(_deploy()));
        vm.deal(address(acc), 10 ether);
        L0 = acc.nonce();
    }

    function _ready() internal {
        uint256 ep = acc.backupEpoch() + 1;
        uint256 vu = block.timestamp + 1 hours;
        PqAccount.Key memory k = _key(NP);
        PqAccount.Key memory nb = _key(NB);
        acc.initiateRecovery(0, vu, k, nb, _sig(BACK, acc.recoveryDigest(0, vu, k, nb)),
                             _sig(NP, acc.popDigest(1, ep, k)), _sig(NB, acc.popDigest(2, ep, nb)));
        vm.warp(block.timestamp + 3 days);
    }

    function _rotOp(uint256 leaf) internal view returns (PqAccount.PackedUserOperation memory) {
        PqAccount.Key memory tk = _key(THIEF);
        bytes memory rot = abi.encodeCall(PqAccount.rotate, (tk, _sig(THIEF, acc.popDigest(0, 2, tk))));
        return _op6(address(acc), PRIM, leaf, abi.encodeCall(PqAccount.execute4337, (address(acc), 0, CG, rot)));
    }

    function _npOp(bytes32 pk, uint256 ep, uint256 leaf) internal view returns (PqAccount.PackedUserOperation memory) {
        bytes memory cd = abi.encodeCall(PqAccount.execute4337, (address(sink), 0, 100_000, abi.encodeWithSignature("ping()")));
        uint256 vu = block.timestamp + 1 hours;
        bytes32 m = keccak256(abi.encode("TAPEOUT-PQ-4337-v6", block.chainid, EP, address(acc), address(ver), ep,
                                         leaf, vu, leaf, GAS_CAPS, uint256(100_000), FEE_CAPS, keccak256(cd)));
        return PqAccount.PackedUserOperation(address(acc), leaf << 64, "", cd, GAS_CAPS, 100_000, FEE_CAPS, "",
                                             abi.encodePacked(vu, leaf, GAS_CAPS, uint256(100_000), FEE_CAPS, _sig(pk, m)));
    }

    /// direct execute signed by `pk` for epoch `ep` at `leaf`, harmless call to sink
    function _execCd(bytes32 pk, uint256 ep, uint256 leaf) internal view returns (bytes memory) {
        uint256 vu = block.timestamp + 1 hours;
        bytes memory d = abi.encodeWithSignature("ping()");
        bytes32 m = keccak256(abi.encode("TAPEOUT-PQ-EXEC-v6", block.chainid, address(acc), address(ver), ep,
                                         leaf, vu, leaf, address(sink), uint256(0), uint256(100_000), keccak256(d)));
        return abi.encodeCall(PqAccount.execute, (leaf, vu, leaf, address(sink), 0, 100_000, d, _sig(pk, m)));
    }

    function _plain(address a) internal pure returns (PqAccount.PackedUserOperation memory) {
        return PqAccount.PackedUserOperation(a, 0, "", "", GAS_CAPS, 100_000, FEE_CAPS, "", "");
    }

    // ---- Q1a: execute's restore in the validation phase: [T old, F finalize, G -> victim.execute(new key)]
    function test_q1_execute_restore_in_validation_phase() public {
        _ready();
        FinalizeInValidation f = new FinalizeInValidation(address(acc));
        CallInValidation g = new CallInValidation(address(acc), _execCd(NP, 1, 1));
        vm.deal(address(f), 1 ether); vm.deal(address(g), 1 ether);
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](3);
        (ops[0], ops[1], ops[2]) = (_rotOp(L0), _plain(address(f)), _plain(address(g)));
        VmA.Log[] memory logs = _handle(ops);
        require(bytes4(_revertOf(logs, address(acc))) == PqAccount.StaleAuth.selector, "T not StaleAuth");
        require(acc.epoch() == 1 && acc.root() == _key(NP).root, "thief not installed");
        require(sink.calls() == 1, "G's new-key execute did run");
    }

    // ---- Q1a': G runs new-key execute, THEN a new-key 4337 op N after it (G restored stale value -> N refused)
    function test_q1_execute_restore_then_new_key_op() public {
        _ready();
        FinalizeInValidation f = new FinalizeInValidation(address(acc));
        CallInValidation g = new CallInValidation(address(acc), _execCd(NP, 1, 1));
        vm.deal(address(f), 1 ether); vm.deal(address(g), 1 ether);
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](4);
        (ops[0], ops[1], ops[2], ops[3]) = (_rotOp(L0), _plain(address(f)), _plain(address(g)), _npOp(NP, 1, 2));
        bool refused = _refused(ops);
        require(acc.root() != _key(THIEF).root, "HIJACK: thief key installed");
        require(refused && acc.epoch() == 0, "bundle must be refused");
    }

    // ---- Q1b: handleOps nested inside an old-key execute window: [T, F] and [T, F, N]
    function _nested(uint256 withN) internal {
        _ready();
        NestedHandle nh = new NestedHandle();
        FinalizeInValidation f = new FinalizeInValidation(address(acc));
        vm.deal(address(f), 1 ether);
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](2 + withN);
        (ops[0], ops[1]) = (_rotOp(L0 + 1), _plain(address(f)));
        if (withN == 1) ops[2] = _npOp(NP, 1, 2);   // EP key 1 already used by T
        bytes memory d = abi.encodeCall(NestedHandle.go, (ops));
        uint256 vu = block.timestamp + 1 hours;
        bytes32 m = acc.digest(L0, vu, L0, address(nh), 0, 5_000_000, d);
        vm.recordLogs();
        bool ok = acc.execute(L0, vu, L0, address(nh), 0, 5_000_000, d, _sig(PRIM, m));
        VmA.Log[] memory logs = vm.getRecordedLogs();
        emit log_named_uint("inner handleOps ok", ok ? 1 : 0);
        emit log_named_uint("epoch after", acc.epoch());
        emit log_named_bytes("T revert", _revertOf(logs, address(acc)));
        require(acc.root() != _key(THIEF).root, "HIJACK");
    }
    function test_q1_nested_handleOps_in_old_key_execute_TF() public { _nested(0); }
    function test_q1_nested_handleOps_in_old_key_execute_TFN() public { _nested(1); }

    // ---- Q1c / Q2: two handleOps in one tx: H1 [old-key benign op] ; finalize ; H2 [new-key op]
    function test_q2_two_handleOps_one_tx_after_finalize() public {
        _ready();
        PqAccount.PackedUserOperation[] memory h1 = new PqAccount.PackedUserOperation[](1);
        h1[0] = _npOp(PRIM, 0, L0);
        PqAccount.PackedUserOperation[] memory h2 = new PqAccount.PackedUserOperation[](1);
        h2[0] = _npOp(NP, 1, 1);
        Seq s = new Seq();
        address[] memory ts = new address[](3); bytes[] memory ds = new bytes[](3);
        (ts[0], ds[0]) = (EP, abi.encodeCall(IEP07.handleOps, (h1, payable(address(0xbe)))));
        (ts[1], ds[1]) = (address(acc), abi.encodeCall(PqAccount.finalizeRecovery, ()));
        (ts[2], ds[2]) = (EP, abi.encodeCall(IEP07.handleOps, (h2, payable(address(0xbe)))));
        s.run(ts, ds);
        emit log_named_uint("H1 ok", s.ok(0) ? 1 : 0);
        emit log_named_uint("finalize ok", s.ok(1) ? 1 : 0);
        emit log_named_uint("H2 (honest new-key op) ok", s.ok(2) ? 1 : 0);
        emit log_named_bytes("H2 revert", s.rets(2));
        emit log_named_uint("sink calls", sink.calls());
    }

    // ---- Q2: honest rotate through 4337 in H1, then the honest new-key op in H2 of the same tx
    function test_q2_two_handleOps_one_tx_after_honest_rotate() public {
        bytes32 NK = keccak256("owner's next key");
        PqAccount.Key memory nk = _key(NK);
        bytes memory rot = abi.encodeCall(PqAccount.rotate, (nk, _sig(NK, acc.popDigest(0, 1, nk))));
        PqAccount.PackedUserOperation[] memory h1 = new PqAccount.PackedUserOperation[](1);
        h1[0] = _op6(address(acc), PRIM, L0, abi.encodeCall(PqAccount.execute4337, (address(acc), 0, CG, rot)));
        PqAccount.PackedUserOperation[] memory h2 = new PqAccount.PackedUserOperation[](1);
        h2[0] = _npOp(NK, 1, 2);   // leaf 2: EntryPoint key 1 may already have seq 1 (8141 uses leaf 1 first)
        Seq s = new Seq();
        address[] memory ts = new address[](2); bytes[] memory ds = new bytes[](2);
        (ts[0], ds[0]) = (EP, abi.encodeCall(IEP07.handleOps, (h1, payable(address(0xbe)))));
        (ts[1], ds[1]) = (EP, abi.encodeCall(IEP07.handleOps, (h2, payable(address(0xbe)))));
        s.run(ts, ds);
        emit log_named_uint("H1 ok", s.ok(0) ? 1 : 0);
        emit log_named_uint("rotated (epoch)", acc.epoch());
        emit log_named_uint("H2 (honest new-key op) ok", s.ok(1) ? 1 : 0);
        emit log_named_bytes("H2 revert", s.rets(1));
        emit log_named_uint("sink calls", sink.calls());
    }

    function test_q2_control_new_key_op_next_tx_after_honest_rotate() public {
        bytes32 NK = keccak256("owner's next key");
        PqAccount.Key memory nk = _key(NK);
        bytes memory rot = abi.encodeCall(PqAccount.rotate, (nk, _sig(NK, acc.popDigest(0, 1, nk))));
        PqAccount.PackedUserOperation[] memory h1 = new PqAccount.PackedUserOperation[](1);
        h1[0] = _op6(address(acc), PRIM, L0, abi.encodeCall(PqAccount.execute4337, (address(acc), 0, CG, rot)));
        PqAccount.PackedUserOperation[] memory h2 = new PqAccount.PackedUserOperation[](1);
        h2[0] = _npOp(NK, 1, 2);   // leaf 2: EntryPoint key 1 may already have seq 1 (8141 uses leaf 1 first)
        IEP07(EP).handleOps(h1, payable(address(0xbe)));
        IEP07(EP).handleOps(h2, payable(address(0xbe)));
        require(acc.epoch() == 1 && sink.calls() == 1, "next tx works");
    }

    function test_q2_contrast_direct_execute_rotate_then_new_key_op_one_tx() public {
        bytes32 NK = keccak256("owner's next key");
        PqAccount.Key memory nk = _key(NK);
        bytes memory rot = abi.encodeCall(PqAccount.rotate, (nk, _sig(NK, acc.popDigest(0, 1, nk))));
        uint256 vu = block.timestamp + 1 hours;
        bytes32 m = acc.digest(L0, vu, L0, address(acc), 0, CG, rot);
        PqAccount.PackedUserOperation[] memory h2 = new PqAccount.PackedUserOperation[](1);
        h2[0] = _npOp(NK, 1, 1);
        Seq s = new Seq();
        address[] memory ts = new address[](2); bytes[] memory ds = new bytes[](2);
        (ts[0], ds[0]) = (address(acc), abi.encodeCall(PqAccount.execute, (L0, vu, L0, address(acc), 0, CG, rot, _sig(PRIM, m))));
        (ts[1], ds[1]) = (EP, abi.encodeCall(IEP07.handleOps, (h2, payable(address(0xbe)))));
        s.run(ts, ds);
        require(s.ok(0) && acc.epoch() == 1, "rotated");
        require(s.ok(1) && sink.calls() == 1, "new-key op in same tx ran");
    }

    // ---- Q2: two honest ops of one account in one bundle; honest execute then honest op in one tx
    function test_q2_two_honest_ops_one_bundle() public {
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](2);
        (ops[0], ops[1]) = (_npOp(PRIM, 0, L0), _npOp(PRIM, 0, L0 + 1));
        VmA.Log[] memory logs = _handle(ops);
        require(_revertOf(logs, address(acc)).length == 0 && sink.calls() == 2, "both ran");
    }

    function test_q2_honest_execute_then_honest_op_one_tx() public {
        PqAccount.PackedUserOperation[] memory h = new PqAccount.PackedUserOperation[](1);
        h[0] = _npOp(PRIM, 0, L0 + 1);
        Seq s = new Seq();
        address[] memory ts = new address[](2); bytes[] memory ds = new bytes[](2);
        (ts[0], ds[0]) = (address(acc), _execCd(PRIM, 0, L0));
        (ts[1], ds[1]) = (EP, abi.encodeCall(IEP07.handleOps, (h, payable(address(0xbe)))));
        s.run(ts, ds);
        require(s.ok(0) && s.ok(1) && sink.calls() == 2, "both ran");
    }

    // ---- Q1d: leftover auth + EntryPoint.delegateAndRevert (msg.sender == EP for execute4337) in the same tx
    function test_q1_leftover_auth_delegateAndRevert() public {
        PqAccount.PackedUserOperation[] memory h = new PqAccount.PackedUserOperation[](1);
        h[0] = _npOp(PRIM, 0, L0);
        DrainViaEP dr = new DrainViaEP();
        Seq s = new Seq();
        address[] memory ts = new address[](2); bytes[] memory ds = new bytes[](2);
        (ts[0], ds[0]) = (EP, abi.encodeCall(IEP07.handleOps, (h, payable(address(0xbe)))));
        (ts[1], ds[1]) = (EP, abi.encodeCall(IEPDR.delegateAndRevert, (address(dr),
                          abi.encodeCall(DrainViaEP.drain, (address(acc), address(0xdead))))));
        uint256 b0 = address(0xdead).balance;
        s.run(ts, ds);
        emit log_named_uint("H ok", s.ok(0) ? 1 : 0);
        emit log_named_uint("delegateAndRevert ok (always reverts)", s.ok(1) ? 1 : 0);
        require(address(0xdead).balance == b0, "drained");
        // the drain itself ran (success == true inside DelegateAndRevert): only the forced revert undid it
        bytes memory r = s.rets(1);
        require(bytes4(r) == bytes4(keccak256("DelegateAndRevert(bool,bytes)")), "not DelegateAndRevert");
        bytes memory body = new bytes(r.length - 4);
        for (uint256 i; i < body.length; ++i) body[i] = r[i + 4];
        (bool inner, ) = abi.decode(body, (bool, bytes));
        emit log_named_uint("execute4337 under leftover auth succeeded inside delegateAndRevert", inner ? 1 : 0);
    }

    event log_named_uint(string, uint256);
    event log_named_bytes(string, bytes);
}

contract R2Review2_8141Test is R2Review2Test {
    function _deploy() internal override returns (address) {
        return address(new PqAccount8141(_key(PRIM), 3, _key(BACK), 3, 3 days, EP));
    }
}

contract R2Review2_T640Test is R2Review2Test {
    function _deploy() internal override returns (address) {
        return address(new PqAccountT640(PqAccountT640.Key(address(ver), _key(PRIM).root, 0), 3,
                                         PqAccountT640.Key(address(ver), _key(BACK).root, 0), 3, 3 days, EP));
    }
}

contract R2Review2V5Test is R2RefusedBundle {
    using TestWots for TestWots.Key;
    uint256 constant H = 3;
    WotsAccount acc;
    TestWots.Key p; TestWots.Key b; TestWots.Key n; TestWots.Key t;

    function setUp() public {
        _base();
        p = TestWots.keygen(keccak256("q p seed"), keccak256("q p sk"), H);
        b = TestWots.keygen(keccak256("q b seed"), keccak256("q b sk"), H);
        n = TestWots.keygen(keccak256("q n seed"), keccak256("q n sk"), H);
        t = TestWots.keygen(keccak256("q t seed"), keccak256("q t sk"), H);
        acc = new WotsAccount(p.root(), p.seed, H, b.root(), b.seed, H, 3 days, EP);
        vm.deal(address(acc), 10 ether);
    }

    function _ready() internal {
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

    function _ping() internal view returns (bytes memory) {
        return abi.encodeCall(WotsAccount.execute4337, (address(sink), 0, 100_000, abi.encodeWithSignature("ping()")));
    }

    function _execCd(TestWots.Key memory k, uint256 ep, uint256 leaf) internal view returns (bytes memory) {
        uint256 vu = block.timestamp + 1 hours;
        bytes memory d = abi.encodeWithSignature("ping()");
        bytes32 m = keccak256(abi.encode("TAPEOUT-PQ-WOTS-v5", block.chainid, address(acc), ep, leaf, vu, leaf,
                                         address(sink), uint256(0), uint256(100_000), keccak256(d)));
        WotsAccount.Proof memory pr = _proof(k, leaf, m);
        return abi.encodeCall(WotsAccount.execute, (leaf, vu, leaf, address(sink), 0, 100_000, d, pr.salt, pr.sig, pr.auth));
    }

    function test_v5_q1_execute_restore_in_validation_phase() public {
        _ready();
        FinalizeInValidation f = new FinalizeInValidation(address(acc));
        CallInValidation g = new CallInValidation(address(acc), _execCd(n, 1, 1));
        vm.deal(address(f), 1 ether); vm.deal(address(g), 1 ether);
        bytes memory rot = abi.encodeCall(WotsAccount.rotate, (t.root(), t.seed, _proof(t, 0, acc.popDigest(0, 2, t.root(), t.seed))));
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](3);
        ops[0] = _op(p, 0, 0, abi.encodeCall(WotsAccount.execute4337, (address(acc), 0, CG, rot)));
        ops[1] = PqAccount.PackedUserOperation(address(f), 0, "", "", GAS_CAPS, 100_000, FEE_CAPS, "", "");
        ops[2] = PqAccount.PackedUserOperation(address(g), 0, "", "", GAS_CAPS, 100_000, FEE_CAPS, "", "");
        VmA.Log[] memory logs = _handle(ops);
        require(bytes4(_revertOf(logs, address(acc))) == WotsAccount.StaleAuth.selector, "T not StaleAuth");
        require(acc.root() == n.root() && sink.calls() == 1, "recovered; thief refused; G's execute ran");
    }

    function test_v5_q2_two_honest_ops_one_bundle() public {
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](2);
        (ops[0], ops[1]) = (_op(p, 0, 0, _ping()), _op(p, 0, 1, _ping()));
        VmA.Log[] memory logs = _handle(ops);
        require(_revertOf(logs, address(acc)).length == 0 && sink.calls() == 2, "both ran");
    }

    function test_v5_q2_two_handleOps_one_tx_after_finalize() public {
        _ready();
        PqAccount.PackedUserOperation[] memory h1 = new PqAccount.PackedUserOperation[](1);
        h1[0] = _op(p, 0, 0, _ping());
        PqAccount.PackedUserOperation[] memory h2 = new PqAccount.PackedUserOperation[](1);
        h2[0] = _op(n, 1, 1, _ping());
        Seq s = new Seq();
        address[] memory ts = new address[](3); bytes[] memory ds = new bytes[](3);
        (ts[0], ds[0]) = (EP, abi.encodeCall(IEP07.handleOps, (h1, payable(address(0xbe)))));
        (ts[1], ds[1]) = (address(acc), abi.encodeCall(WotsAccount.finalizeRecovery, ()));
        (ts[2], ds[2]) = (EP, abi.encodeCall(IEP07.handleOps, (h2, payable(address(0xbe)))));
        s.run(ts, ds);
        require(s.ok(0) && s.ok(1), "H1 and finalize ok");
        emit log_named_uint("v5 H2 (honest new-key op, same tx) ok", s.ok(2) ? 1 : 0);
        emit log_named_bytes("v5 H2 revert", s.rets(2));
    }

    event log_named_uint(string, uint256);
    event log_named_bytes(string, bytes);
}
