// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../../src/PqAccount.sol";
import "../../src/Bep736Wrapper.sol";
import "../../src/WotsMlDsa65Verifier.sol";
import "./TestWots.sol";
import "../XLayerKat.sol";
import {R2Base} from "./R2Auth.t.sol";

// Internal review round 3 (AI agent; no third-party review). Precompile lifecycle: enabled -> disabled / re-priced /
// answers changed, for each key role. Stand-in precompiles only. isolate = true: each top-level call is its own tx.

/// Stand-in stateless precompile: valid iff sig == keccak(pk ‖ m), 96-byte input. Plumbing only, NOT a scheme.
contract R3Pre {
    fallback(bytes calldata i) external returns (bytes memory) {
        return abi.encode(i.length == 96 && bytes32(i[64:96]) == keccak256(i[0:64]) ? uint256(1) : uint256(0));
    }
}

/// Stand-in ML-DSA-65 precompile in X Layer order pk(1952) ‖ sig(3309) ‖ m: valid iff sig[0:32] == keccak(pk ‖ m).
contract R3MlPre {
    fallback(bytes calldata i) external returns (bytes memory) {
        bool ok = i.length == 5293 && bytes32(i[1952:1984]) == keccak256(abi.encodePacked(i[0:1952], i[5261:5293]));
        return abi.encode(ok ? uint256(1) : uint256(0));
    }
}

abstract contract R3Base is R2Base {
    address constant PRE = address(0x71);
    address constant MLPRE = 0x786C617965720000000000000000000000000100;
    bytes constant ACCEPT_ALL = hex"600160005260206000f3";
    bytes constant BURN_ALL = hex"5b600056";                 // what a price above the wrapper's gasCap looks like
    uint256 constant VU = 1 << 40;
    bytes32 constant PRIM = keccak256("r3 primary");
    bytes32 constant BACK = keccak256("r3 backup");
    bytes32 constant NP = keccak256("r3 new primary");
    bytes32 constant NB = keccak256("r3 new backup");
    bytes32 constant NP2 = keccak256("r3 new primary 2");
    bytes32 constant NB2 = keccak256("r3 new backup 2");
    address wrap;

    function _r3() internal {
        _base();
        wrap = address(new Bep736Wrapper(PRE, 96, 100_000));
        _on();
    }

    function _on() internal { vm.etch(PRE, type(R3Pre).runtimeCode); }
    function _off() internal { vm.etch(PRE, ""); }

    /// Key on the precompile wrapper (_key(pk) from R2Base is on a plain EVM verifier: independent of PRE).
    function _wkey(bytes32 pk) internal view returns (PqAccount.Key memory) {
        return PqAccount.Key(wrap, keccak256(abi.encodePacked(wrap, pk)), 0);
    }

    function _ex(PqAccount a, bytes32 pk, address t, bytes memory d) internal returns (bool landed, bool inner, bytes4 err) {
        uint256 leaf = a.nonce();
        bytes memory p = _sig(pk, a.digest(leaf, VU, leaf, t, 0, CG, d));
        (bool ok, bytes memory r) = address(a).call(abi.encodeCall(PqAccount.execute, (leaf, VU, leaf, t, 0, CG, d, p)));
        if (ok) return (true, abi.decode(r, (bool)), 0);
        return (false, false, bytes4(r));
    }

    function _rec(PqAccount a, bytes32 bpk, PqAccount.Key memory k, bytes32 kpk, PqAccount.Key memory nb, bytes32 nbpk)
        internal returns (bool ok, bytes4 err)
    {
        uint256 leaf = a.backupNonce();
        uint256 ep = a.backupEpoch() + 1;
        bytes memory cd = abi.encodeCall(PqAccount.initiateRecovery, (leaf, VU, k, nb,
            _sig(bpk, a.recoveryDigest(leaf, VU, k, nb)), _sig(kpk, a.popDigest(1, ep, k)), _sig(nbpk, a.popDigest(2, ep, nb))));
        bytes memory r;
        (ok, r) = address(a).call(cd);
        if (!ok) err = bytes4(r);
    }

    function _veto(PqAccount a, bytes32 pk) internal returns (bool inner) {
        (, inner,) = _ex(a, pk, address(a), abi.encodeCall(PqAccount.cancelRecovery, (a.pendingRoot(), a.pendingBackupRoot())));
    }

}

contract R3LifecycleTest is R3Base {
    PqAccount acc;

    function setUp() public {
        _r3();
        acc = new PqAccount(_key(PRIM), 3, _key(BACK), 3, 3 days, EP);
        vm.deal(address(acc), 10 ether);
    }

    function _bricked() internal returns (bool) {
        (bool l,, bytes4 e) = _ex(acc, NP, address(0xCAFE), "");
        (bool r, bytes4 e2) = _rec(acc, NB, _key(NP2), NP2, _key(NB2), NB2);
        return !l && e == PqAccount.BadSig.selector && !r && e2 == PqAccount.BadSig.selector;
    }

    /// R3-A: PoP is checked at initiate only. Keys go dead during the delay; the (working) backup cannot replace its
    /// own pending recovery, and a stranger can finalize: every key is then on the dead precompile.
    function test_R3A_finalize_onto_dead_keys_freezes_account() public {
        (bool ok,) = _rec(acc, BACK, _wkey(NP), NP, _wkey(NB), NB);
        require(ok, "initiate while live");
        _off();
        bytes4 e;
        (ok, e) = _rec(acc, BACK, _key(NP2), NP2, _key(NB2), NB2);       // healthy replacement keys, healthy backup
        require(!ok && e == PqAccount.Pending.selector, "backup cannot replace its pending recovery");
        vm.warp(acc.readyAt());
        fz.fin(address(acc));                                             // any third party
        require(acc.verifier() == wrap && acc.backupVerifier() == wrap, "installed");
        require(_bricked(), "no key can act");
        (ok, e) = _rec(acc, BACK, _key(NP2), NP2, _key(NB2), NB2);
        require(!ok && e == PqAccount.BadSig.selector, "old backup retired");
        _on();                                                            // frozen, not stolen: works again if re-enabled
        (bool l, bool inner,) = _ex(acc, NP, address(0xCAFE), "");
        require(l && inner, "revives");
    }

    /// R3-A, worse case: after two vetoes the third recovery cannot be cancelled even by a live, honest primary.
    function test_R3A_escalated_live_primary_cannot_stop_it() public {
        for (uint256 i; i < 2; ++i) {
            (bool o,) = _rec(acc, BACK, _wkey(NP), NP, _wkey(NB), NB);
            require(o && _veto(acc, PRIM), "veto");
        }
        (bool ok,) = _rec(acc, BACK, _wkey(NP), NP, _wkey(NB), NB);
        require(ok && acc.escalated(), "escalated");
        _off();
        require(!_veto(acc, PRIM), "live primary cannot cancel");
        vm.warp(acc.readyAt());
        fz.fin(address(acc));
        require(_bricked(), "frozen");
    }

    /// Control: new backup on an EVM verifier. The dead primary is replaced by one more recovery.
    function test_control_R3A_evm_backup_survives() public {
        (bool ok,) = _rec(acc, BACK, _wkey(NP), NP, _key(NB), NB);
        require(ok, "initiate");
        _off();
        vm.warp(acc.readyAt());
        fz.fin(address(acc));
        (ok,) = _rec(acc, NB, _key(NP2), NP2, _key(NB2), NB2);
        require(ok, "second recovery");
        vm.warp(acc.readyAt());
        fz.fin(address(acc));
        (bool l, bool inner,) = _ex(acc, NP2, address(0xCAFE), "");
        require(l && inner, "recovered");
    }

    /// Role table, disabled or re-priced above the gas cap: dead primary = BadSig, nothing spent; dead backup = no
    /// recovery, and the live primary has no operation that replaces it.
    function test_role_table_dead_or_repriced() public {
        PqAccount a = new PqAccount(_wkey(PRIM), 3, _wkey(BACK), 3, 3 days, EP);
        PqAccount b = new PqAccount(_key(PRIM), 3, _wkey(BACK), 3, 3 days, EP);
        for (uint256 i; i < 2; ++i) {
            vm.etch(PRE, i == 0 ? bytes("") : BURN_ALL);
            (bool l,, bytes4 e) = _ex(a, PRIM, address(sink), "");
            require(!l && e == PqAccount.BadSig.selector && a.nonce() == 0, "primary: no spend");
            (bool ok, bytes4 e2) = _rec(b, BACK, _key(NP), NP, _key(NB), NB);
            require(!ok && e2 == PqAccount.BadSig.selector && b.backupNonce() == 0, "backup: no spend, no recovery");
        }
        PqAccount.Key memory k = _key(NP);
        bytes32 br = b.backupRoot();
        (, bool inner,) = _ex(b, PRIM, address(b), abi.encodeCall(PqAccount.rotate, (k, _sig(NP, b.popDigest(0, 1, k)))));
        require(inner && b.backupRoot() == br && b.backupVerifier() == wrap, "rotate leaves the dead backup");
    }

    /// Changed answer (accepts everything): a single-scheme wrapper key is open to anyone. Known limit (P1-3 s.6).
    function test_accept_all_single_key_is_open() public {
        PqAccount a = new PqAccount(_wkey(PRIM), 3, _wkey(BACK), 3, 3 days, EP);
        vm.deal(address(a), 1 ether);
        vm.etch(PRE, ACCEPT_ALL);
        bytes memory junk = abi.encodePacked(uint16(32), PRIM, bytes32(uint256(7)));
        require(a.execute(0, VU, 0, address(0xBAD), 1 ether, 0, "", junk) && address(0xBAD).balance == 1 ether, "stolen");
    }

    /// R3-D: rotate signed while the precompile is live, landed while it is off: ok = false, the old key's leaf is
    /// spent. The new key is not lost: the epoch did not move, so the SAME PoP installs it from the next leaf.
    function test_R3D_rotate_landed_while_off_spends_leaf_pop_reusable() public {
        PqAccount.Key memory k = _wkey(NP);
        bytes memory d = abi.encodeCall(PqAccount.rotate, (k, _sig(NP, acc.popDigest(0, 1, k))));
        _off();
        (bool l, bool inner,) = _ex(acc, PRIM, address(acc), d);
        require(l && !inner && acc.nonce() == 1 && acc.epoch() == 0, "landed failure, leaf spent");
        _on();
        (l, inner,) = _ex(acc, PRIM, address(acc), d);
        require(l && inner && acc.epoch() == 1, "same PoP works later");
    }
}

contract R3CombinedTest is R3Base {
    using TestWots for TestWots.Key;

    bytes mlPk;

    function setUp() public {
        _r3();
        mlPk = new bytes(1952);
        mlPk[0] = 0x42;
        vm.etch(MLPRE, type(R3MlPre).runtimeCode);
    }

    function _pk(TestWots.Key memory w) internal view returns (bytes memory) {
        return abi.encodePacked(w.seed, w.root(), mlPk);
    }

    function _ck(address v, TestWots.Key memory w) internal view returns (PqAccount.Key memory) {
        return PqAccount.Key(v, keccak256(abi.encodePacked(v, _pk(w))), 0);
    }

    function _cproof(TestWots.Key memory w, uint256 leaf, bytes32 m, bool goodMl) internal view returns (bytes memory) {
        (uint256 salt, bytes32[] memory s) = w.sign(leaf, m);
        bytes memory ml = abi.encodePacked(goodMl ? keccak256(abi.encodePacked(mlPk, m)) : bytes32(0), new bytes(3277));
        return abi.encodePacked(uint16(2016), _pk(w), leaf, salt, s, w.auth(leaf), ml);
    }

    function _crec(PqAccount a, TestWots.Key memory w, uint256 seq, uint256 wl) internal returns (bool ok, bytes4 e) {
        PqAccount.Key memory k = _key(NP);
        PqAccount.Key memory nb = _key(NB);
        bytes memory p = _cproof(w, wl, a.recoveryDigest(seq, VU, k, nb), true);
        bytes memory r;
        (ok, r) = address(a).call(abi.encodeCall(PqAccount.initiateRecovery,
            (seq, VU, k, nb, p, _sig(NP, a.popDigest(1, 1, k)), _sig(NB, a.popDigest(2, 1, nb)))));
        if (!ok) e = bytes4(r);
    }

    /// R3-B: PqAccount requires BH >= 3 so that a primary thief's two vetoes cannot exhaust a WOTS backup. A combined
    /// verifier built with h = 1 (or 2, one leaf spent on the PoP) brought the lock-out back; the constructors now
    /// refuse it (fixed 2026-12-22; the lock-out itself was demonstrated in commit b59adc5). Control: h = 3 below.
    function test_R3B_combined_verifier_refuses_h_below_3() public {
        for (uint256 h; h < 3; ++h) {
            try new WotsMlDsa65Verifier(h, 100_000) { revert("h < 3 accepted"); }
            catch Error(string memory e) { require(keccak256(bytes(e)) == keccak256("H"), "other reason"); }
        }
    }

    function test_control_R3B_h3_third_attempt_escalates() public {
        address v = XLayerKat.deploy(3, 100_000);
        TestWots.Key memory w = TestWots.keygen(keccak256("s3"), keccak256("k3"), 3);
        PqAccount a = new PqAccount(_key(PRIM), 3, _ck(v, w), 3, 3 days, EP);
        for (uint256 i; i < 2; ++i) {
            (bool o,) = _crec(a, w, i, i);
            require(o && _veto(a, PRIM), "veto");
        }
        (bool ok,) = _crec(a, w, 2, 2);
        require(ok && a.escalated() && !_veto(a, PRIM), "escalated, no veto");
    }

    /// R3-E: with a precompile that answers 1 to everything X Layer's combined verifier used to deploy, so a key with a
    /// garbage ML-DSA half could be installed (shown in commit 2fd7725). Its constructor now refuses. The check runs
    /// once: if the precompile turns accept-all AFTER deployment the ML half is lost, and the WOTS half still binds.
    function test_R3E_xlayer_combined_refuses_accept_all_precompile() public {
        vm.etch(MLPRE, ACCEPT_ALL);
        try new WotsMlDsa65Verifier(3, 100_000) { revert("deployed on an accept-all precompile"); }
        catch Error(string memory e) {
            require(keccak256(bytes(e)) == keccak256("KAT: flipped signature accepted"), "other reason");
        }
        address v = XLayerKat.deploy(3, 100_000);                         // MLPRE is ACCEPT_ALL again afterwards
        TestWots.Key memory w = TestWots.keygen(keccak256("s3"), keccak256("k3"), 3);
        PqAccount a = new PqAccount(_ck(v, w), 3, _key(BACK), 3, 3 days, EP);
        bytes32 m = a.digest(1, VU, 1, address(0xCAFE), 0, 0, "");
        require(a.execute(1, VU, 1, address(0xCAFE), 0, 0, "", _cproof(w, 1, m, false)), "ML half ignored");
        bytes memory p = _cproof(w, 2, m, true);                          // WOTS half over another message
        (bool ok,) = address(a).call(abi.encodeCall(PqAccount.execute, (2, VU, 2, address(0xCAFE), 0, 0, "", p)));
        require(!ok, "WOTS half still binds");
    }

    /// No replay of a combined signature: other sequence number, other account, other role, PoP or 4337 domain.
    function test_combined_signature_domains() public {
        address v = XLayerKat.deploy(3, 100_000);
        TestWots.Key memory w = TestWots.keygen(keccak256("s3"), keccak256("k3"), 3);
        PqAccount.Key memory k = _ck(v, w);
        PqAccount a = new PqAccount(k, 3, _key(BACK), 3, 3 days, EP);
        PqAccount b = new PqAccount(k, 3, _key(BACK), 3, 3 days, EP);
        PqAccount c = new PqAccount(_key(PRIM), 3, k, 3, 3 days, EP);     // same key as backup
        bytes memory p = _cproof(w, 1, a.digest(1, VU, 1, address(0xCAFE), 0, 0, ""), true);
        _bad(address(b), abi.encodeCall(PqAccount.execute, (1, VU, 1, address(0xCAFE), 0, 0, "", p)), PqAccount.BadSig.selector);
        _bad(address(a), abi.encodeCall(PqAccount.execute, (2, VU, 1, address(0xCAFE), 0, 0, "", p)), PqAccount.BadSig.selector);
        _bad(address(c), abi.encodeCall(PqAccount.initiateRecovery,
            (1, VU, _key(NP), _key(NB), p, _sig(NP, c.popDigest(1, 1, _key(NP))), _sig(NB, c.popDigest(2, 1, _key(NB))))),
            PqAccount.BadSig.selector);
        PqAccount r = new PqAccount(_key(PRIM), 3, _key(BACK), 3, 3 days, EP);
        (, bool inner,) = _ex(r, PRIM, address(r), abi.encodeCall(PqAccount.rotate, (k, p)));
        require(!inner, "exec proof is no PoP");
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](1);
        ops[0] = _op6(address(a), PRIM, 1, abi.encodeCall(PqAccount.execute4337, (address(0xCAFE), 0, 0, "")));
        ops[0].signature = abi.encodePacked(block.timestamp + 1 hours, uint256(1), GAS_CAPS, uint256(100_000), FEE_CAPS, p);
        vm.deal(address(a), 10 ether);
        (bool ok,) = EP.call(abi.encodeWithSignature(
            "handleOps((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)[],address)", ops, address(0xbe)));
        require(!ok && a.nonce() == 0, "exec proof is no userOp");
        require(a.execute(1, VU, 1, address(0xCAFE), 0, 0, "", p), "control: lands where it was meant");
        _bad(address(a), abi.encodeCall(PqAccount.execute, (1, VU, 1, address(0xCAFE), 0, 0, "", p)), PqAccount.Used.selector);
    }

    function _bad(address t, bytes memory cd, bytes4 err) internal {
        (bool ok, bytes memory r) = t.call(cd);
        require(!ok && bytes4(r) == err, "expected refusal");
    }
}
