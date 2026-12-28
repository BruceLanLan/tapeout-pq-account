// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "./R2Review2.t.sol";
import {YesMan8141} from "../PqAccount8141.t.sol";

// Internal Claude-agent review of the R2-1 fix in the EIP-8141 variant (2026-12-10, not a third-party audit).
// Frame-transaction counterparts of the 4337 probes in R2Review2.t.sol (shapes T = old-key tx, F = epoch change
// while the old key's authorisation is live, G = execute by the new key in between, N = new-key tx).
//
// What differs in PqAccount8141: onlySelf accepts auth == 0 (a SENDER frame has no execute() around it) and
// finalizeRecovery is refused inside a frame transaction whose sender is the account (TXPARAM probe).
//
// HOW 8141 IS MODELLED HERE (FrameEnv in test/PqAccount8141.t.sol), and what that model cannot express:
//  (1) One ENV.exec = one frame transaction, atomic. Nothing from another transaction can land between its
//      frames, in the model as in 8141. "Verify frame authorised before finalize, execution frame after" therefore
//      exists only as (a) finalize INSIDE the same frame transaction (every route below must give
//      FinalizeInOwnFrameTx) or (b) signed / simulated before the finalize, included after (the verify frame runs
//      again at inclusion and must fail). There is no third interleaving to test, and none is faked here.
//  (2) The emulator KEEPS the account's transient storage from frame to frame (one forge call); 8141 discards it
//      between frames. A shape whose outcome depends on a nonzero auth left by an earlier frame (handleOps in one
//      frame, a self-call in a later frame) is NOT modelled faithfully: see test_modelLimit_* for the one case
//      where the emulator and 8141 give different results, and what each gives.
//  (3) TXPARAM is a STATICCALL to the harness; fees, state gas and atomic batches are not emulated. An invalid
//      transaction is reported as valid == false, but frames the emulator ran before the failing verify frame are
//      not rolled back (a real chain never includes such a transaction).
//  (4) vm.prank(account) outside ENV.exec (msg.sender == account, auth 0, no frame transaction) is a state no
//      chain can reach; no test here uses it.
// foundry.toml has isolate = true: every top-level call of a test is its own transaction.

interface VmX {
    function snapshotState() external returns (uint256);
    function revertToState(uint256) external returns (bool);
}

/// Calls `t` and records success and return / revert data. Anyone-callable functions only keep their own
/// msg.sender rules: the account sees this contract as the caller.
contract Catch8141 {
    bool[] public oks;
    bytes[] public rets;
    function go(address t, bytes calldata d) external {
        (bool ok, bytes memory r) = t.call(d);
        oks.push(ok);
        rets.push(r);
    }
    function n() external view returns (uint256) { return oks.length; }
    function sel(uint256 i) external view returns (bytes4) { return bytes4(rets[i]); }
}

/// Reaches Catch8141.go at call depth `d` below the frame.
contract Deep8141 {
    function down(uint256 d, address c, address t, bytes calldata data) external {
        if (d == 0) Catch8141(c).go(t, data);
        else this.down(d - 1, c, t, data);
    }
}

contract R2Review8141FrameTest is R2RefusedBundle {
    VmX constant vmx = VmX(address(uint160(uint256(keccak256("hevm cheat code")))));
    FrameEnv constant ENV = FrameEnv(Frame.ENV);
    address constant EXPIRY = 0x81413f0cF12e9b6a49B1D0439E081c577D57FfFf;
    address constant Y = address(0xee01);                 // another frame-transaction sender (approves anything)
    uint256 constant FEE_CAP = 1e16;
    uint256 constant PRIO_CAP = 3 gwei;
    bytes32 constant PRIM = keccak256("8141f primary (stolen)");
    bytes32 constant BACK = keccak256("8141f backup (honest, cold)");
    bytes32 constant NP = keccak256("8141f honest new primary");
    bytes32 constant NB = keccak256("8141f honest new backup");
    bytes32 constant THIEF = keccak256("8141f thief's next key");
    bytes32 constant K2 = keccak256("8141f old key's own rotate target");
    bytes4 constant FIN_REFUSED = bytes4(keccak256("FinalizeInOwnFrameTx()"));

    PqAccount8141 acc;
    Catch8141 cat;

    /// Account with a recovery (new primary NP, new backup NB) that is READY to finalize; PRIM is still primary.
    function setUp() public {
        _base();
        vm.etch(Frame.ENV, address(new FrameEnv()).code);
        vm.etch(Y, address(new YesMan8141()).code);
        acc = new PqAccount8141(_key(PRIM), 3, _key(BACK), 3, 3 days, EP);
        vm.deal(address(acc), 10 ether);
        cat = new Catch8141();
        uint256 vu = block.timestamp + 1 hours;
        PqAccount.Key memory k = _key(NP);
        PqAccount.Key memory nb = _key(NB);
        acc.initiateRecovery(0, vu, k, nb, _sig(BACK, acc.recoveryDigest(0, vu, k, nb)),
                             _sig(NP, acc.popDigest(1, 1, k)), _sig(NB, acc.popDigest(2, 1, nb)));
        vm.warp(block.timestamp + 3 days);
    }

    // ------------------------------------------------------------------------------------------ builders

    function S(address t, bytes memory d) internal pure returns (Fr memory) { return Fr(2, 0, t, 3_000_000, 0, 0, d); }
    function SBig(address t, bytes memory d) internal pure returns (Fr memory) { return Fr(2, 0, t, 30_000_000, 0, 0, d); }
    function D(address t, bytes memory d) internal pure returns (Fr memory) { return Fr(0, 0, t, 3_000_000, 0, 0, d); }

    /// Signs `f` (verify frame at index `me`, its data filled in here) with stub key `pk` for the account's
    /// CURRENT epoch and verifier (digest8141 reads both): what a holder of `pk` can produce right now.
    function _sign(Fr[] memory f, uint256 me, bytes32 pk, uint256 leaf) internal view returns (bytes memory) {
        uint256 n = f.length;
        bytes32[] memory hs = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            hs[i] = keccak256(abi.encode(uint256(f[i].mode), uint256(f[i].flags), uint256(uint160(f[i].target)),
                                         uint256(f[i].execLimit), uint256(f[i].stateLimit), f[i].value,
                                         i == me ? bytes32(0) : keccak256(f[i].data)));
        }
        uint256 pn = ENV.protoNonce(address(acc));
        bytes32 m = acc.digest8141(pn, leaf, FEE_CAP, PRIO_CAP, n, me, keccak256(abi.encodePacked(hs)));
        f[me].data = abi.encodePacked(PqAccount8141.verifyFrame.selector, uint64(leaf), uint128(FEE_CAP),
                                      uint128(PRIO_CAP), _sig(pk, m));
        return abi.encode(Ftx(address(acc), pn, 1e9, 1e9, 0, f));
    }

    /// The supported shape: [expiry] [verify] [markLeaf(leaf)] user frames…  User frame i is frame 3 + i.
    function _ftx(bytes32 pk, uint256 leaf, Fr[] memory user) internal view returns (bytes memory) {
        Fr[] memory f = new Fr[](3 + user.length);
        f[0] = Fr(1, 0, EXPIRY, 3_051, 0, 0, abi.encodePacked(uint64(block.timestamp + 1 hours)));
        f[1] = Fr(1, 3, address(acc), 400_000, 0, 0, "");
        f[2] = Fr(2, 0, address(acc), 40_000, 0, 0, abi.encodeWithSelector(acc.MARK_LEAF(), leaf));
        for (uint256 i; i < user.length; ++i) f[3 + i] = user[i];
        return _sign(f, 1, pk, leaf);
    }

    /// A frame transaction of ANOTHER sender (Y approves anything): [Y verify] user frames…  User frame i is
    /// frame 1 + i. TX_SENDER is Y, so the account is inside a frame transaction that is not its own.
    function _foreign(Fr[] memory user) internal view returns (bytes memory) {
        Fr[] memory f = new Fr[](1 + user.length);
        f[0] = Fr(1, 3, Y, 100_000, 0, 0, "");
        for (uint256 i; i < user.length; ++i) f[1 + i] = user[i];
        return abi.encode(Ftx(Y, ENV.protoNonce(Y), 1, 1, 0, f));
    }

    function _run(bytes memory e) internal returns (bool valid, uint8[] memory st) {
        (valid, st, ) = ENV.exec(e);
    }

    function _fin() internal pure returns (bytes memory) { return abi.encodeCall(PqAccount.finalizeRecovery, ()); }
    function _ping() internal pure returns (bytes memory) { return abi.encodeWithSignature("ping()"); }
    function _mark(uint256 leaf) internal pure returns (bytes memory) {
        return abi.encodeCall(PqAccount8141.markLeaf, (leaf));
    }
    function _go(address t, bytes memory d) internal pure returns (bytes memory) {
        return abi.encodeCall(Catch8141.go, (t, d));
    }

    /// rotate(key of `pk`) with the PoP made for epoch `ep`. ep = 1: usable while the epoch is 0 (the old key's
    /// own rotate). ep = 2: usable only AFTER a finalize (the thief's take-over of the recovered account).
    function _rot(bytes32 pk, uint256 ep) internal view returns (bytes memory) {
        PqAccount.Key memory k = _key(pk);
        return abi.encodeCall(PqAccount.rotate, (k, _sig(pk, acc.popDigest(0, ep, k))));
    }

    function _mc1(address t, bytes memory d) internal pure returns (bytes memory) {
        PqAccount.Call[] memory c = new PqAccount.Call[](1);
        c[0] = PqAccount.Call(t, 0, d);
        return abi.encodeCall(PqAccount.multicall, (c));
    }
    function _mc2(address t0, bytes memory d0, address t1, bytes memory d1) internal pure returns (bytes memory) {
        return abi.encodeCall(PqAccount.multicall, (_calls2(t0, d0, t1, d1)));
    }

    /// acc.execute(…) calldata signed by `pk` for epoch `ep` at `leaf`: calls `target` with `d`.
    function _exec(bytes32 pk, uint256 ep, uint256 leaf, address target, bytes memory d)
        internal view returns (bytes memory)
    {
        uint256 vu = block.timestamp + 1 hours;
        bytes32 m = keccak256(abi.encode("TAPEOUT-PQ-EXEC-v6", block.chainid, address(acc), address(ver), ep,
                                         leaf, vu, leaf, target, uint256(0), CG, keccak256(d)));
        return abi.encodeCall(PqAccount.execute, (leaf, vu, leaf, target, 0, CG, d, _sig(pk, m)));
    }

    /// 4337 op of the account signed by `pk` for epoch `ep` at `leaf`: execute4337(target, d).
    function _op(bytes32 pk, uint256 ep, uint256 leaf, address target, bytes memory d)
        internal view returns (PqAccount.PackedUserOperation memory)
    {
        bytes memory cd = abi.encodeCall(PqAccount.execute4337, (target, 0, CG, d));
        uint256 vu = block.timestamp + 1 hours;
        bytes32 m = keccak256(abi.encode("TAPEOUT-PQ-4337-v6", block.chainid, EP, address(acc), address(ver), ep,
                                         leaf, vu, leaf, GAS_CAPS, uint256(100_000), FEE_CAPS, keccak256(cd)));
        return PqAccount.PackedUserOperation(address(acc), leaf << 64, "", cd, GAS_CAPS, 100_000, FEE_CAPS, "",
                                             abi.encodePacked(vu, leaf, GAS_CAPS, uint256(100_000), FEE_CAPS, _sig(pk, m)));
    }

    function _plain(address a) internal pure returns (PqAccount.PackedUserOperation memory) {
        return PqAccount.PackedUserOperation(a, 0, "", "", GAS_CAPS, 100_000, FEE_CAPS, "", "");
    }

    function _handleCd(PqAccount.PackedUserOperation[] memory ops) internal pure returns (bytes memory) {
        return abi.encodeCall(IEP07.handleOps, (ops, payable(address(0xbe))));
    }

    function _finalizerOp() internal returns (PqAccount.PackedUserOperation memory) {
        FinalizeInValidation f = new FinalizeInValidation(address(acc));
        vm.deal(address(f), 1 ether);
        return _plain(address(f));
    }

    /// Nothing moved: the stolen key is still primary (epoch 0), the recovery is still pending.
    function _untouched() internal view returns (bool) {
        return acc.epoch() == 0 && acc.root() == _key(PRIM).root && acc.pendingRoot() == _key(NP).root
            && acc.backupEpoch() == 0;
    }

    function _recovered() internal view returns (bool) {
        return acc.epoch() == 1 && acc.root() == _key(NP).root && acc.pendingRoot() == 0 && acc.backupEpoch() == 1;
    }

    function _contains(bytes memory hay, bytes4 needle) internal pure returns (bool) {
        if (hay.length < 4) return false;
        for (uint256 i; i + 4 <= hay.length; ++i) {
            if (hay[i] == needle[0] && hay[i + 1] == needle[1] && hay[i + 2] == needle[2] && hay[i + 3] == needle[3])
                return true;
        }
        return false;
    }

    // =========================================================================================== T
    // Old-key frame transaction, finalize in ANOTHER transaction.

    /// T, the split the task names: the old key's frame transaction is authorised (signed, and its verify frame
    /// passes) BEFORE finalizeRecovery; it is included AFTER. Model limit (1): the only such split is across
    /// transactions, and then the verify frame runs again. Control first, on a snapshot: without the finalize the
    /// very same bytes are valid and every frame runs (the old key IS the primary). After the finalize: invalid,
    /// no frame runs, the leaf counter and the protocol nonce do not move.
    function test_T_old_key_frame_tx_authorised_before_finalize_is_invalid_after() public {
        Fr[] memory u = new Fr[](2);
        (u[0], u[1]) = (S(address(sink), _ping()), S(address(acc), _rot(THIEF, 1)));
        bytes memory e1 = _ftx(PRIM, 1, u);                           // thief's rotate, PoP for epoch 1
        u = new Fr[](2);
        (u[0], u[1]) = (S(address(sink), _ping()), S(address(acc), _rot(THIEF, 2)));
        bytes memory e2 = _ftx(PRIM, 1, u);                           // same, PoP anticipating the finalize

        uint256 snap = vmx.snapshotState();
        (bool valid, uint8[] memory st) = _run(e1);
        require(valid && st[1] == 1 && st[2] == 1 && st[3] == 1 && st[4] == 1, "control: authorised before finalize");
        require(acc.root() == _key(THIEF).root && sink.calls() == 1, "control: the old key's frames ran");
        require(vmx.revertToState(snap) && _untouched() && sink.calls() == 0, "snapshot restored");

        acc.finalizeRecovery();                                       // another transaction, lands first
        require(_recovered(), "finalized");
        (valid, st) = _run(e1);
        require(!valid && st[1] == 0 && st[2] == 0 && st[3] == 0 && st[4] == 0, "e1 ran after finalize");
        (valid, st) = _run(e2);
        require(!valid && st[1] == 0 && st[2] == 0 && st[3] == 0 && st[4] == 0, "e2 ran after finalize");
        require(_recovered() && acc.root() != _key(THIEF).root, "HIJACK: state moved");
        require(sink.calls() == 0 && acc.nonce() == 1 && ENV.protoNonce(address(acc)) == 0, "something ran");
    }

    /// T': after the finalize the thief signs a NEW frame transaction with the old key, over the new epoch (the
    /// digest is public): invalid, the old root is not the primary any more.
    function test_T_old_key_resigns_for_the_new_epoch_invalid() public {
        acc.finalizeRecovery();
        Fr[] memory u = new Fr[](2);
        (u[0], u[1]) = (S(address(sink), _ping()), S(address(acc), _rot(THIEF, 2)));
        (bool valid, uint8[] memory st) = _run(_ftx(PRIM, 1, u));     // digest8141 now reads epoch 1
        require(!valid && st[3] == 0 && st[4] == 0, "old key over epoch 1 accepted");
        require(_recovered() && sink.calls() == 0 && acc.nonce() == 1, "state moved");
    }

    /// N (control): after the finalize the NEW key's frame transaction runs, self-only frames included (auth 0 in a
    /// SENDER frame, the key is the current epoch's).
    function test_N_new_key_frame_tx_after_finalize_runs_self_only_frames() public {
        acc.finalizeRecovery();
        Fr[] memory u = new Fr[](3);
        u[0] = S(address(acc), _mc1(address(sink), _ping()));
        u[1] = S(address(acc), _mark(7));
        u[2] = S(address(acc), _rot(K2, 2));
        (bool valid, uint8[] memory st) = _run(_ftx(NP, 1, u));
        require(valid && st[2] == 1 && st[3] == 1 && st[4] == 1 && st[5] == 1, "new-key frames refused");
        require(sink.calls() == 1 && acc.epoch() == 2 && acc.root() == _key(K2).root && acc.nonce() == 1, "state");
    }

    // =========================================================================================== F
    // finalizeRecovery INSIDE the account's own (old-key) frame transaction: every route is refused.

    /// Direct SENDER frame (status only), then with the exact error through a catcher: called by another
    /// contract, through a third contract (R2Finalizer), and 40 calls deep. The thief's rotate that needs the
    /// finalize (PoP for epoch 2) fails; an unrelated frame still runs. The honest finalize works afterwards.
    function test_F_finalize_in_own_frame_tx_sender_frames_refused() public {
        Deep8141 deep = new Deep8141();
        Fr[] memory u = new Fr[](6);
        u[0] = S(address(acc), _fin());
        u[1] = S(address(cat), _go(address(acc), _fin()));
        u[2] = S(address(cat), _go(address(fz), abi.encodeCall(R2Finalizer.fin, (address(acc)))));
        u[3] = S(address(deep), abi.encodeCall(Deep8141.down, (40, address(cat), address(acc), _fin())));
        u[4] = S(address(acc), _rot(THIEF, 2));
        u[5] = S(address(sink), _ping());
        (bool valid, uint8[] memory st) = _run(_ftx(PRIM, 1, u));
        require(valid && st[2] == 1, "old-key tx approved (the old key is the primary), leaf marked");
        require(st[3] == 0, "finalize SENDER frame succeeded");
        require(st[4] == 1 && st[5] == 1 && st[6] == 1 && cat.n() == 3, "catcher frames ran");
        for (uint256 i; i < 3; ++i) require(!cat.oks(i) && cat.sel(i) == FIN_REFUSED, "not FinalizeInOwnFrameTx");
        require(st[7] == 0, "thief rotate (PoP epoch 2) succeeded");
        require(st[8] == 1 && sink.calls() == 1, "unrelated frame");
        require(_untouched() && acc.nonce() == 2, "HIJACK / state moved");
        acc.finalizeRecovery();                                       // honest finalize, another transaction
        require(_recovered(), "recovery key installed");
    }

    /// DEFAULT-mode frames (caller is the protocol's entry address, not the account): TX_SENDER is still the
    /// account, so the finalize is refused there too.
    function test_F_finalize_in_own_frame_tx_default_frame_refused() public {
        Fr[] memory u = new Fr[](3);
        u[0] = D(address(acc), _fin());
        u[1] = D(address(cat), _go(address(acc), _fin()));
        u[2] = S(address(acc), _rot(THIEF, 2));
        (bool valid, uint8[] memory st) = _run(_ftx(PRIM, 1, u));
        require(valid && st[3] == 0 && st[4] == 1 && st[5] == 0, "statuses");
        require(cat.n() == 1 && !cat.oks(0) && cat.sel(0) == FIN_REFUSED, "not FinalizeInOwnFrameTx");
        require(_untouched(), "HIJACK / state moved");
    }

    /// multicall [finalize, X] as a SENDER frame: the auth-0 path of onlySelf. The finalize reverts, so the whole
    /// multicall does (X = thief rotate, X = markLeaf). With the finalize failure swallowed by a catcher the
    /// multicall goes on: an unrelated X runs (nothing changed), the thief's rotate still fails (epoch is 0, its
    /// PoP is for epoch 2).
    function test_F_multicall_finalize_then_X_in_sender_frame_refused() public {
        Fr[] memory u = new Fr[](4);
        u[0] = S(address(acc), _mc2(address(acc), _fin(), address(acc), _rot(THIEF, 2)));
        u[1] = S(address(acc), _mc2(address(acc), _fin(), address(acc), _mark(99)));
        u[2] = S(address(acc), _mc2(address(cat), _go(address(acc), _fin()), address(sink), _ping()));
        u[3] = S(address(acc), _mc2(address(cat), _go(address(acc), _fin()), address(acc), _rot(THIEF, 2)));
        (bool valid, uint8[] memory st) = _run(_ftx(PRIM, 1, u));
        require(valid && st[2] == 1, "approved");
        require(st[3] == 0 && st[4] == 0, "multicall [finalize, X] succeeded");
        require(st[5] == 1 && sink.calls() == 1, "multicall [caught finalize, ping]");
        require(cat.n() == 1 && !cat.oks(0) && cat.sel(0) == FIN_REFUSED, "not FinalizeInOwnFrameTx");
        require(st[6] == 0, "multicall [caught finalize, thief rotate] succeeded");
        require(_untouched() && acc.nonce() == 2, "HIJACK / state moved");
    }

    /// Nested execute inside the old key's frame transaction (auth = 1 during the inner call, not 0):
    /// execute(multicall [finalize, rotate]) returns ok = false; execute(-> catcher -> finalize) shows the error.
    /// Both leaves are spent, nothing else moves.
    function test_F_nested_execute_finalize_in_own_frame_tx_refused() public {
        bytes memory mc = _mc2(address(acc), _fin(), address(acc), _rot(THIEF, 2));
        Fr[] memory u = new Fr[](3);
        u[0] = S(address(cat), _go(address(acc), _exec(PRIM, 0, 2, address(acc), mc)));
        u[1] = S(address(acc), _exec(PRIM, 0, 3, address(cat), _go(address(acc), _fin())));
        u[2] = S(address(cat), _go(address(acc), _exec(PRIM, 0, 4, address(acc), _fin())));
        (bool valid, uint8[] memory st) = _run(_ftx(PRIM, 1, u));
        require(valid && st[3] == 1 && st[4] == 1 && st[5] == 1 && cat.n() == 3, "frames ran");
        require(cat.oks(0) && !abi.decode(cat.rets(0), (bool)), "execute(multicall[finalize, rotate]) inner ok");
        require(!cat.oks(1) && cat.sel(1) == FIN_REFUSED, "not FinalizeInOwnFrameTx under execute");
        require(cat.oks(2) && !abi.decode(cat.rets(2), (bool)), "execute(finalize) inner ok");
        require(_untouched() && acc.nonce() == 5, "HIJACK / state moved");
    }

    /// The 4337 shape [T, F] run INSIDE the old key's frame transaction: F finalizes in its validateUserOp. That
    /// finalize is refused, so F's validation fails and EntryPoint reverts the whole bundle; nothing moves.
    function test_F_4337_bundle_T_F_in_own_frame_tx_refused() public {
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](2);
        ops[0] = _op(PRIM, 0, 2, address(acc), _rot(THIEF, 2));
        ops[1] = _finalizerOp();
        Fr[] memory u = new Fr[](1);
        u[0] = SBig(address(cat), _go(EP, _handleCd(ops)));
        (bool valid, uint8[] memory st) = _run(_ftx(PRIM, 1, u));
        require(valid && st[3] == 1 && cat.n() == 1, "frame ran");
        require(!cat.oks(0), "bundle went through");
        require(_contains(cat.rets(0), FIN_REFUSED), "bundle not refused by FinalizeInOwnFrameTx");
        require(_untouched() && acc.nonce() == 2, "HIJACK / state moved");
    }

    /// The verify frame cannot be placed after a frame that finalizes: it must be frame 1, right after the expiry
    /// frame. (The emulator runs the DEFAULT frame before it reaches the failing verify frame, model limit (3);
    /// even so that finalize is refused, TX_SENDER being the account.)
    function test_F_verify_frame_cannot_follow_a_finalize_frame() public {
        Fr[] memory f = new Fr[](5);
        f[0] = Fr(1, 0, EXPIRY, 3_051, 0, 0, abi.encodePacked(uint64(block.timestamp + 1 hours)));
        f[1] = D(address(cat), _go(address(acc), _fin()));
        f[2] = Fr(1, 3, address(acc), 400_000, 0, 0, "");
        f[3] = Fr(2, 0, address(acc), 40_000, 0, 0, _mark(1));
        f[4] = S(address(acc), _rot(THIEF, 2));
        (bool valid, uint8[] memory st) = _run(_sign(f, 2, PRIM, 1));
        require(!valid && st[2] == 0 && st[3] == 0 && st[4] == 0, "verify at index 2 accepted");
        require(cat.n() == 1 && !cat.oks(0) && cat.sel(0) == FIN_REFUSED, "early finalize not refused");
        require(_untouched() && acc.nonce() == 1, "state moved");
    }

    // =========================================================================================== foreign tx
    // A frame transaction of ANOTHER sender: finalize is allowed there (as in any transaction that is not the
    // account's own frame transaction), so the v6 protection (stale NONZERO auth) has to hold.

    /// finalize in a foreign frame, then old-key payloads in later frames of the same transaction: a direct
    /// execute and a 4337 op signed for epoch 0 are refused; the new key's execute (N) runs.
    function test_foreign_tx_finalize_frame_then_old_key_payloads_refused() public {
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](1);
        ops[0] = _op(PRIM, 0, 1, address(acc), _rot(THIEF, 2));
        Fr[] memory u = new Fr[](4);
        u[0] = S(address(acc), _fin());
        u[1] = S(address(cat), _go(address(acc), _exec(PRIM, 0, 1, address(acc), _rot(THIEF, 2))));
        u[2] = SBig(address(cat), _go(EP, _handleCd(ops)));
        u[3] = S(address(cat), _go(address(acc), _exec(NP, 1, 1, address(sink), _ping())));
        (bool valid, uint8[] memory st) = _run(_foreign(u));
        require(valid && st[1] == 1, "finalize in a foreign frame tx must work");
        require(st[2] == 1 && st[3] == 1 && st[4] == 1 && cat.n() == 3, "frames ran");
        require(!cat.oks(0) && cat.sel(0) == PqAccount.BadSig.selector, "old-key execute not BadSig");
        require(!cat.oks(1), "old-key 4337 op accepted");
        require(cat.oks(2) && abi.decode(cat.rets(2), (bool)) && sink.calls() == 1, "new-key execute refused");
        require(_recovered() && acc.root() != _key(THIEF).root && acc.nonce() == 2, "HIJACK / state");
    }

    /// Old-key execute(multicall [finalize, X]) in a foreign frame transaction: the probe lets the finalize pass
    /// (TX_SENDER is not the account), then X (rotate / markLeaf / nested multicall; finalize direct or through a
    /// third contract) sees auth 1 under epoch 1 and reverts, taking the finalize with it. Last frame, control:
    /// multicall [finalize] alone goes through, which shows the three refusals came from X and not from the probe.
    function test_foreign_tx_old_key_execute_multicall_finalize_X_refused() public {
        bytes memory viaFz = abi.encodeCall(R2Finalizer.fin, (address(acc)));
        Fr[] memory u = new Fr[](3);
        u[0] = S(address(cat), _go(address(acc), _exec(PRIM, 0, 1, address(acc),
                 _mc2(address(acc), _fin(), address(acc), _rot(THIEF, 2)))));
        u[1] = S(address(cat), _go(address(acc), _exec(PRIM, 0, 2, address(acc),
                 _mc2(address(fz), viaFz, address(acc), _mark((1 << 64) - 1)))));
        u[2] = S(address(cat), _go(address(acc), _exec(PRIM, 0, 3, address(acc),
                 _mc2(address(acc), _fin(), address(acc), _mc1(address(sink), _ping())))));
        (bool valid, uint8[] memory st) = _run(_foreign(u));
        require(valid && st[1] == 1 && st[2] == 1 && st[3] == 1 && cat.n() == 3, "frames ran");
        for (uint256 i; i < 3; ++i) {
            require(cat.oks(i) && !abi.decode(cat.rets(i), (bool)), "multicall [finalize, X] went through");
        }
        require(_untouched() && acc.nonce() == 4 && sink.calls() == 0, "HIJACK / state moved");

        u = new Fr[](1);
        u[0] = S(address(cat), _go(address(acc), _exec(PRIM, 0, 4, address(acc), _mc1(address(acc), _fin()))));
        (valid, st) = _run(_foreign(u));
        require(valid && cat.oks(3) && abi.decode(cat.rets(3), (bool)) && _recovered(), "control: finalize alone");
    }

    /// 4337 [T, F] in a foreign frame: F's finalize is allowed, T (old key, validated before it) is refused
    /// StaleAuth when it executes.
    function test_foreign_tx_4337_T_F_old_key_op_StaleAuth() public {
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](2);
        ops[0] = _op(PRIM, 0, 1, address(acc), _rot(THIEF, 2));
        ops[1] = _finalizerOp();
        Fr[] memory u = new Fr[](1);
        u[0] = SBig(address(cat), _go(EP, _handleCd(ops)));
        vm.recordLogs();
        (bool valid, uint8[] memory st) = _run(_foreign(u));
        VmA.Log[] memory logs = vm.getRecordedLogs();
        require(valid && st[1] == 1 && cat.oks(0), "bundle ran");
        require(bytes4(_revertOf(logs, address(acc))) == PqAccount.StaleAuth.selector, "T not StaleAuth");
        require(_recovered() && acc.root() != _key(THIEF).root, "HIJACK");
    }

    /// 4337 [T, F, N] in a foreign frame (the bypass the first review found on 4337): N's validation must not
    /// refresh T's stale auth; the bundle is refused and nothing moves.
    function test_foreign_tx_4337_T_F_N_bundle_refused() public {
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](3);
        ops[0] = _op(PRIM, 0, 1, address(acc), _rot(THIEF, 2));
        ops[1] = _finalizerOp();
        ops[2] = _op(NP, 1, 2, address(sink), _ping());
        Fr[] memory u = new Fr[](1);
        u[0] = SBig(address(cat), _go(EP, _handleCd(ops)));
        (bool valid, uint8[] memory st) = _run(_foreign(u));
        require(valid && st[1] == 1 && !cat.oks(0), "bundle went through");
        require(_contains(cat.rets(0), PqAccount.StaleAuth.selector), "not refused by StaleAuth");
        require(_untouched() && acc.root() != _key(THIEF).root && sink.calls() == 0, "HIJACK / state moved");
    }

    /// 4337 [T, F, G] in a foreign frame: G's validateUserOp calls execute signed by the NEW key (allowed: it is
    /// the current key; execute restores the stale value afterwards), T is still refused.
    function test_foreign_tx_4337_T_F_G_old_key_op_StaleAuth() public {
        CallInValidation g = new CallInValidation(address(acc), _exec(NP, 1, 1, address(sink), _ping()));
        vm.deal(address(g), 1 ether);
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](3);
        ops[0] = _op(PRIM, 0, 1, address(acc), _rot(THIEF, 2));
        ops[1] = _finalizerOp();
        ops[2] = _plain(address(g));
        Fr[] memory u = new Fr[](1);
        u[0] = SBig(address(cat), _go(EP, _handleCd(ops)));
        vm.recordLogs();
        (bool valid, uint8[] memory st) = _run(_foreign(u));
        VmA.Log[] memory logs = vm.getRecordedLogs();
        require(valid && st[1] == 1 && cat.oks(0), "bundle ran");
        require(bytes4(_revertOf(logs, address(acc))) == PqAccount.StaleAuth.selector, "T not StaleAuth");
        require(sink.calls() == 1, "G's new-key execute did not run");
        require(_recovered() && acc.root() != _key(THIEF).root, "HIJACK");
    }

    // =========================================================================================== auth == 0

    /// execute4337 never takes the auth-0 rule: reached with msg.sender == EntryPoint and auth 0 (through
    /// EntryPoint.delegateAndRevert, from a SENDER frame of the account's own frame transaction), it is StaleAuth.
    function test_auth0_execute4337_stays_strict_in_own_frame_tx() public {
        DrainViaEP dr = new DrainViaEP();
        bytes memory drain = abi.encodeCall(DrainViaEP.drain, (address(acc), address(0xdead)));
        Fr[] memory u = new Fr[](1);
        u[0] = S(address(cat), _go(EP, abi.encodeCall(IEPDR.delegateAndRevert, (address(dr), drain))));
        uint256 b0 = address(0xdead).balance;
        (bool valid, uint8[] memory st) = _run(_ftx(PRIM, 1, u));
        require(valid && st[3] == 1 && !cat.oks(0), "frame");
        bytes memory r = cat.rets(0);
        require(bytes4(r) == bytes4(keccak256("DelegateAndRevert(bool,bytes)")), "not DelegateAndRevert");
        bytes memory body = new bytes(r.length - 4);
        for (uint256 i; i < body.length; ++i) body[i] = r[i + 4];
        (bool inner, bytes memory innerRet) = abi.decode(body, (bool, bytes));
        require(!inner && bytes4(innerRet) == PqAccount.StaleAuth.selector, "execute4337 with auth 0 not StaleAuth");
        require(address(0xdead).balance == b0, "drained");
    }

    /// Auth 0 opens onlySelf to the account's own SENDER frames only. From other callers inside the same frame
    /// transaction (a contract called by a SENDER frame; a DEFAULT frame) every self-only entry is OnlySelf, and
    /// validateUserOp is OnlyEntryPoint.
    function test_auth0_self_only_entries_closed_to_other_callers_in_own_frame_tx() public {
        Fr[] memory u = new Fr[](7);
        u[0] = S(address(cat), _go(address(acc), _rot(THIEF, 1)));
        u[1] = S(address(cat), _go(address(acc), _mark(50)));
        u[2] = S(address(cat), _go(address(acc), _mc1(address(sink), _ping())));
        u[3] = S(address(cat), _go(address(acc), abi.encodeCall(PqAccount.cancelRecovery, (_key(NP).root, _key(NB).root))));
        u[4] = S(address(cat), _go(address(acc), abi.encodeCall(PqAccount.validateUserOp,
                                                                (_op(PRIM, 0, 2, address(sink), _ping()), bytes32(0), 0))));
        u[5] = D(address(acc), _mark(50));
        u[6] = D(address(acc), _rot(THIEF, 1));
        (bool valid, uint8[] memory st) = _run(_ftx(PRIM, 1, u));
        require(valid && cat.n() == 5, "frames ran");
        for (uint256 i; i < 4; ++i) require(!cat.oks(i) && cat.sel(i) == PqAccount.OnlySelf.selector, "not OnlySelf");
        require(!cat.oks(4) && cat.sel(4) == PqAccount.OnlyEntryPoint.selector, "not OnlyEntryPoint");
        require(st[8] == 0 && st[9] == 0, "DEFAULT frame reached a self-only function");
        require(_untouched() && acc.nonce() == 2 && sink.calls() == 0, "state moved");
    }

    /// OBSERVATION (difference from v6, by design, not a bypass): in the old key's own frame transaction, frames
    /// AFTER its own rotate still make self-only calls (auth 0 is accepted whatever the epoch). In v6 the same
    /// payload, execute(multicall [rotate, X]), stops at X (next test). No key gains anything: the only epoch
    /// change possible inside the account's own frame transaction is a rotate signed by the very key that signed
    /// every frame, and the finalize, the one change that key does not control, is refused (tests F above).
    function test_auth0_old_key_frames_after_its_own_rotate_still_run() public {
        Fr[] memory u = new Fr[](3);
        u[0] = S(address(acc), _rot(K2, 1));
        u[1] = S(address(acc), _mark(5));
        u[2] = S(address(acc), _mc1(address(sink), _ping()));
        (bool valid, uint8[] memory st) = _run(_ftx(PRIM, 1, u));
        require(valid && st[3] == 1, "own rotate");
        require(acc.epoch() == 1 && acc.root() == _key(K2).root, "rotated to the old key's own choice");
        require(st[4] == 1 && st[5] == 1 && acc.nonce() == 6 && sink.calls() == 1,
                "frames after the signer's own rotate (documented design) no longer run: update the report");
        require(acc.pendingRoot() == _key(NP).root, "pending recovery untouched");
    }

    /// Contrast, same account, execute path (no frame transaction): after the old key's own rotate inside one
    /// execute, further self-only calls see a NONZERO stale auth and are refused; the rotate is rolled back too.
    function test_execute_path_rotate_then_self_only_call_refused() public {
        bytes memory mc = _mc2(address(acc), _rot(K2, 1), address(acc), _mark(5));
        cat.go(address(acc), _exec(PRIM, 0, 1, address(acc), mc));
        require(cat.oks(0) && !abi.decode(cat.rets(0), (bool)), "multicall [rotate, markLeaf] went through");
        require(_untouched() && acc.nonce() == 2, "state moved");
    }

    /// MODEL LIMIT (2), not a claim about 8141. Old key's own frame transaction: frame 3 runs a 4337 bundle in
    /// which the old key rotates to K2 (validateUserOp leaves auth = 1 in transient storage), frame 4 is a
    /// self-only SENDER frame. The emulator keeps the transient value, so frame 4 fails (1 != 0, 1 != epoch + 1).
    /// Real 8141 discards transient storage between frames: frame 4 would see auth 0 and run, exactly the case of
    /// test_auth0_old_key_frames_after_its_own_rotate_still_run. The assertion below pins the EMULATOR's result
    /// so that a harness which starts clearing transient storage between frames makes this test fail visibly.
    function test_modelLimit_transient_auth_kept_across_frames_by_the_emulator() public {
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](1);
        ops[0] = _op(PRIM, 0, 2, address(acc), _rot(K2, 1));
        Fr[] memory u = new Fr[](2);
        u[0] = SBig(address(cat), _go(EP, _handleCd(ops)));
        u[1] = S(address(acc), _mark(5));
        (bool valid, uint8[] memory st) = _run(_ftx(PRIM, 1, u));
        require(valid && st[3] == 1 && cat.oks(0), "bundle frame");
        require(acc.epoch() == 1 && acc.root() == _key(K2).root, "old key's own rotate through 4337");
        require(st[4] == 0 && acc.nonce() == 1, "emulator now discards transient storage between frames");
    }
}
