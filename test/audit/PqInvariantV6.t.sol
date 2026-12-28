// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../../src/PqAccount.sol";
import "./TestWots.sol";

// Stateful fuzz of PqAccount (v6), 2026-12-09. The v5 handler (WotsInvariant.t.sol) ported to v6 and extended to
// what v6 adds: keys that are inline WOTS+C or an external verifier (switching on rotate / recovery), the ERC-4337
// path sharing one leaf space with the direct path, retired / cancelled roots, verifier code pinning, and the
// domain separation between the direct, 4337, recovery and PoP digests. Properties: docs/audit/THREAT-MODEL.md §3b.

interface VmV6 {
    function warp(uint256) external;
    function deal(address, uint256) external;
    function etch(address, bytes calldata) external;
    function prank(address) external;
}

/// BEP-736-shaped test verifier: input pk(32) ‖ m(32) ‖ sig(32); valid iff sig == keccak(pk ‖ m). Plumbing only.
contract InvVerifier {
    fallback(bytes calldata i) external returns (bytes memory) {
        if (i.length != 96) return abi.encode(uint256(0));
        return abi.encode(bytes32(i[64:96]) == keccak256(i[0:64]) ? uint256(1) : uint256(0));
    }
}

/// Accepts everything: etched over InvVerifier, the pinned code hash must make the account refuse it.
contract InvYes {
    fallback(bytes calldata) external returns (bytes memory) { return abi.encode(uint256(1)); }
}

contract InvSink {
    uint256 public calls;
    uint256 public lastGas;
    fallback() external payable { lastGas = gasleft(); ++calls; }
}

/// Finalizes someone else's recovery: reaches finalizeRecovery through a third contract inside a multicall.
contract InvFinalizer {
    function fin(PqAccount a) external { a.finalizeRecovery(); }
}

contract HandlerV6 {
    using TestWots for TestWots.Key;

    VmV6 constant vm = VmV6(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 constant H = 3;
    uint256 constant BH = 3;

    struct K { bool ext; bytes32 seed; bytes32 sk; bytes32 pk; }
    struct Op {
        uint256 epoch; uint256 leaf; uint256 validUntil; uint256 maxNonce; address target; uint256 value;
        uint256 callGas; bytes data; bytes proof;
    }

    PqAccount public acc;
    InvSink public sink;
    InvVerifier public ver;
    InvYes public yes;

    K prim; K back; K pendP; K pendB; bool pendVoid;
    K[] retiredKeys;                                   // keys that served (primary or backup) and left
    uint256 counter;

    Op[] public landedOps;
    mapping(bytes32 => bool) public spent;             // keccak(epoch, leaf), direct AND 4337 landings
    uint256 public lastNonce; uint256 public lastEpoch;
    bytes32 lastRoot; bytes32 lastBackupRoot;

    string public bad;
    uint256 public nExec; uint256 public nAA; uint256 public nAAFail; uint256 public nReplay; uint256 public nForge;
    uint256 public nRotate; uint256 public nRotateExt; uint256 public nBadRotate; uint256 public nRecov;
    uint256 public nVeto; uint256 public nFinal; uint256 public nEtch; uint256 public nCross;
    uint256 public nAAField; uint256 public nBadRecov; uint256 public nExpired; uint256 public nRecReplay;
    uint256 public nHijack; uint256 public nHijackFinal; uint256[5] public nHijackShape;
    bytes32 public expRoot;                            // R2-1 model: the primary root the account must have
    InvFinalizer public finalizer;
    struct Rec { uint256 leaf; uint256 vu; PqAccount.Key kp; PqAccount.Key kb; bytes proof; bytes pop; bytes nbPop; }
    Rec lastRec;
    K cancelledP; bool hasCancelled;

    constructor() {
        sink = new InvSink();
        ver = new InvVerifier();
        yes = new InvYes();
        prim = _newKey(false);
        back = _newKey(false);
        // entryPoint = this handler: it calls validateUserOp / execute4337 itself
        acc = new PqAccount(_pub(prim, H), H, _pub(back, BH), BH, 3 days, address(this));
        vm.deal(address(acc), 100 ether);
        lastRoot = acc.root();
        lastBackupRoot = acc.backupRoot();
        expRoot = lastRoot;
        finalizer = new InvFinalizer();
    }

    // ------------------------------------------------------------------ keys

    function _newKey(bool ext) internal returns (K memory k) {
        ++counter;
        k.ext = ext;
        if (ext) k.pk = keccak256(abi.encode("pk", counter));
        else (k.seed, k.sk) = (keccak256(abi.encode("seed", counter)), keccak256(abi.encode("sk", counter)));
    }

    function _pub(K memory k, uint256 h) internal view returns (PqAccount.Key memory p) {
        if (k.ext) return PqAccount.Key(address(ver), keccak256(abi.encodePacked(address(ver), k.pk)), 0);
        return PqAccount.Key(address(0), TestWots.keygen(k.seed, k.sk, h).root(), k.seed);
    }

    function _prove(K memory k, uint256 h, uint256 leaf, bytes32 m) internal pure returns (bytes memory) {
        if (k.ext) return abi.encodePacked(uint16(32), k.pk, keccak256(abi.encodePacked(k.pk, m)));
        TestWots.Key memory w = TestWots.keygen(k.seed, k.sk, h);
        (uint256 salt, bytes32[] memory sig) = w.sign(leaf, m);
        return abi.encodePacked(salt, sig, w.auth(leaf));
    }

    function _room(K memory k, uint256 h, uint256 leaf) internal pure returns (bool) {
        return k.ext ? leaf < (1 << 64) : leaf < (1 << h);
    }

    function _flag(string memory why) internal {
        if (bytes(bad).length == 0) bad = why;
    }

    /// After every action: nonce monotone within an epoch, and every root that left service is retired on chain.
    function _checkState() internal {
        uint256 e = acc.epoch();
        uint256 n = acc.nonce();
        if (e == lastEpoch && n < lastNonce) _flag("nonce went backwards within an epoch");
        if (e < lastEpoch) _flag("epoch went backwards");
        bytes32 r = acc.root();
        bytes32 br = acc.backupRoot();
        if (r != lastRoot && !acc.retired(lastRoot)) _flag("a primary root left service without being retired");
        if (br != lastBackupRoot && lastBackupRoot != 0 && !acc.retired(lastBackupRoot))
            _flag("a backup root left service without being retired");
        if (acc.retired(r) || (br != 0 && acc.retired(br))) _flag("a retired root is in service");
        // R2-1: the primary changes only by a rotate signed by the primary of the moment, or by a finalized
        // recovery (then it is exactly the recovery's key until the NEW key rotates)
        if (r != expRoot) _flag("primary is not the model's key (only a legit rotate or a finalized recovery may change it; R2-1)");
        (lastEpoch, lastNonce, lastRoot, lastBackupRoot) = (e, n, r, br);
    }

    // ------------------------------------------------------------------ direct path

    function _signOp(uint256 leaf, uint256 maxNonce, address target, uint256 value, bytes memory data)
        internal view returns (Op memory o)
    {
        o.epoch = acc.epoch();
        o.leaf = leaf;
        o.validUntil = block.timestamp + 1 hours;
        o.maxNonce = maxNonce;
        o.target = target;
        o.value = value;
        o.callGas = 200_000;
        o.data = data;
        o.proof = _prove(prim, H, leaf, acc.digest(leaf, o.validUntil, maxNonce, target, value, o.callGas, data));
    }

    function _submit(Op memory o) internal returns (bool landed, bool ok) {
        try acc.execute{gas: 5_000_000}(o.leaf, o.validUntil, o.maxNonce, o.target, o.value, o.callGas, o.data,
                                       o.proof) returns (bool r) {
            return (true, r);
        } catch {
            return (false, false);
        }
    }

    function _spend(uint256 ep, uint256 leaf) internal {
        bytes32 id = keccak256(abi.encode(ep, leaf));
        if (spent[id]) _flag("a leaf landed twice in one epoch (direct or 4337)");
        spent[id] = true;
    }

    function _land(Op memory o) internal returns (bool landed, bool ok) {
        (landed, ok) = _submit(o);
        if (landed) {
            _spend(o.epoch, o.leaf);
            if (acc.epoch() == o.epoch && acc.nonce() != o.leaf + 1) _flag("nonce != leaf + 1 after landing");
            landedOps.push(o);
            ++nExec;
        }
        _checkState();
    }

    function execute(uint256 skip, uint256 value) external {
        _reserve();
        uint256 leaf = acc.nonce() + (skip % 3);
        if (!_room(prim, H, leaf)) return;
        uint256 c0 = sink.calls();
        uint256 b0 = address(sink).balance;
        (bool landed, bool ok) = _land(_signOp(leaf, leaf, address(sink), value % 1 ether, abi.encodeWithSignature("ping()")));
        if (!landed) _flag("a valid fresh operation did not land");
        if (!ok || sink.calls() != c0 + 1 || address(sink).balance != b0 + value % 1 ether)
            _flag("the signed call was not made exactly once with the signed value");
        if (sink.lastGas() > 200_000 + 2300) _flag("the call got more than the signed callGas");
    }

    function replay(uint256 i) external {
        if (landedOps.length == 0) return;
        (bool landed, ) = _submit(landedOps[i % landedOps.length]);
        if (landed) _flag("replay landed");
        ++nReplay;
        _checkState();
    }

    /// One tampered field, proof bit, leaf shift, or a signature made for another digest kind: must never land.
    function forge(uint256 which, uint256 bit) external {
        _reserve();
        uint256 leaf = acc.nonce();
        if (!_room(prim, H, leaf + 1)) return;
        Op memory o = _signOp(leaf, leaf, address(sink), 1, abi.encodeWithSignature("ping()"));
        uint256 k = which % 10;
        if (k == 0) {
            uint256 at = bit % o.proof.length;
            o.proof[at] = bytes1(uint8(o.proof[at]) ^ uint8(1 << (bit % 8)));
        } else if (k == 1) o.value += 1 + (bit % 1000);
        else if (k == 2) o.target = address(uint160(o.target) ^ uint160(1 << (bit % 160)));
        else if (k == 3) o.callGas += 1 + (bit % 1000);
        else if (k == 4) o.data = abi.encodeWithSignature("pong()");
        else if (k == 5) o.validUntil += 1 + (bit % 1000);
        else if (k == 6) o.maxNonce += 1 + (bit % 5);
        else if (k == 7) { o.leaf = leaf + 1; o.maxNonce = leaf + 1; }   // same proof, next leaf
        else if (k == 8) {                                                // a 4337 signature for this leaf
            bytes memory cd = abi.encodeCall(PqAccount.execute4337, (o.target, o.value, o.callGas, o.data));
            o.proof = _prove(prim, H, leaf, acc.userOpDigest(leaf, o.validUntil, o.maxNonce, bytes32(0), 0,
                                                             bytes32(0), cd));
        } else {                                                          // the rotate PoP digest for this leaf
            o.proof = _prove(prim, H, leaf, acc.popDigest(0, acc.epoch() + 1, _pub(prim, H)));
        }
        (bool landed, ) = _submit(o);
        if (landed) _flag("tampered or cross-domain operation landed");
        ++nForge;
        _checkState();
    }

    function skipCancel() external {
        _reserve();
        uint256 n = acc.nonce();
        if (!_room(prim, H, n + 1)) return;
        Op memory a = _signOp(n, n, address(sink), 0, abi.encodeWithSignature("a()"));
        Op memory b = _signOp(n + 1, n, address(sink), 0, abi.encodeWithSignature("b()"));   // maxNonce = n
        (bool lb, ) = _land(b);
        if (!lb) _flag("skip-ahead replacement did not land");
        (bool la, ) = _submit(a);
        if (la) _flag("replaced operation landed");
        if (_room(prim, H, n + 2)) {
            // leaf n + 2 is still unused, but maxNonce = n < nonce: only the Replaced rule stops these two
            (bool lc, ) = _submit(_signOp(n + 2, n, address(sink), 0, abi.encodeWithSignature("c()")));
            if (lc) _flag("an operation with maxNonce < nonce landed");
            (PqAccount.PackedUserOperation memory op, ) = _userOp(n + 2, n, false);
            try acc.validateUserOp(op, bytes32(0), 0) { _flag("a UserOperation with maxNonce < nonce validated"); } catch {}
            if (acc.nonce() != n + 2) _flag("a replaced operation moved the nonce");
        }
        _checkState();
    }

    function warp(uint256 dt) external {
        vm.warp(block.timestamp + (dt % 12 days));
    }

    // ------------------------------------------------------------------ ERC-4337 path (this handler = EntryPoint)

    function _userOp(uint256 leaf, uint256 maxNonce, bool tamper)
        internal view returns (PqAccount.PackedUserOperation memory op, uint256 vu)
    {
        uint256 callGas = 100_000;
        bytes memory cd = abi.encodeCall(PqAccount.execute4337, (address(sink), 0, callGas,
                                                                 abi.encodeWithSignature("aa()")));
        bytes32 gl = bytes32((uint256(400_000) << 128) | 400_000);
        bytes32 fees = bytes32((uint256(1 gwei) << 128) | 2 gwei);
        vu = block.timestamp + 1 hours;
        bytes32 m = acc.userOpDigest(leaf, vu, maxNonce, gl, 60_000, fees, cd);
        bytes memory proof = _prove(prim, H, leaf, m);
        if (tamper) proof[proof.length - 1] = bytes1(uint8(proof[proof.length - 1]) ^ 1);
        op = PqAccount.PackedUserOperation(address(acc), leaf << 64, "", cd, gl, 60_000, fees, "",
                                           abi.encodePacked(vu, maxNonce, gl, uint256(60_000), fees, proof));
    }

    function userOp(uint256 skip, bool tamper) external {
        _reserve();
        uint256 leaf = acc.nonce() + (skip % 3);
        if (!_room(prim, H, leaf)) return;
        uint256 ep = acc.epoch();
        uint256 n0 = acc.nonce();
        (PqAccount.PackedUserOperation memory op, uint256 vu) = _userOp(leaf, leaf + (skip % 2) * 3, tamper);
        uint256 vd;
        vm.prank(address(0xBEEF));
        try acc.validateUserOp(op, bytes32(0), 0) { _flag("validateUserOp ran for a caller that is not the EntryPoint"); } catch {}
        vm.prank(address(0xBEEF));
        try acc.execute4337(address(sink), 1 ether, 100_000, "") { _flag("execute4337 ran for a caller that is not the EntryPoint"); } catch {}
        if (acc.nonce() != n0) _flag("a foreign caller moved the nonce");
        bool execOk;
        uint256 c0 = sink.calls();
        // validate and execute4337 in ONE external call: execute4337 needs the auth validation sets (R2-1), and in
        // an invariant campaign (isolate = true) each call this handler makes to acc would be its own transaction
        try this.aaValidateExecute(op, !tamper, address(sink), 0, 100_000, abi.encodeWithSignature("aa()"))
            returns (uint256 r, bool e) { (vd, execOk) = (r, e); } catch {
            _flag("validateUserOp reverted on a well-formed op");
            return;
        }
        if (tamper) {
            if (vd != 1 || acc.nonce() != n0) _flag("a tampered UserOperation validated or moved the nonce");
            ++nAAFail;
        } else {
            if (vd != vu << 160) _flag("a valid UserOperation did not validate");
            _spend(ep, leaf);
            if (acc.nonce() != leaf + 1) _flag("4337: nonce != leaf + 1");
            if (!execOk) _flag("execute4337 failed after validation");
            if (sink.calls() != c0 + 1) _flag("execute4337 did not make the call");
            // the same UserOperation again: the leaf is spent
            try acc.validateUserOp(op, bytes32(0), 0) returns (uint256 r2) {
                if (r2 != 1) _flag("a spent UserOperation validated again");
            } catch {}
            ++nAA;
        }
        _checkState();
    }

    /// This handler is acc's EntryPoint: validation then (if `exec` and valid) the op's call, in one transaction.
    function aaValidateExecute(PqAccount.PackedUserOperation calldata op, bool exec, address target, uint256 value,
                               uint256 callGas, bytes calldata data) external returns (uint256 vd, bool execOk)
    {
        require(msg.sender == address(this), "self");
        vd = acc.validateUserOp(op, bytes32(0), 0);
        if (exec && uint160(vd) == 0) {
            try acc.execute4337(target, value, callGas, data) { execOk = true; } catch {}
        }
    }

    /// The R2-1 bundle shape in one transaction: acc's op is validated (under the CURRENT primary), then another
    /// "op" finalizes acc's recovery, then acc's op executes.
    function aaFinalizeBetween(PqAccount.PackedUserOperation calldata op, address target, uint256 callGas,
                               bytes calldata data) external returns (bool finOk, bool execOk)
    {
        require(msg.sender == address(this), "self");
        require(uint160(acc.validateUserOp(op, bytes32(0), 0)) == 0, "validated");
        try acc.finalizeRecovery() { finOk = true; } catch {}
        try acc.execute4337(target, 0, callGas, data) { execOk = true; } catch {}
    }

    // ------------------------------------------------------------------ R2-1: finalize inside a primary call

    function _userOpCd(uint256 leaf, bytes memory cd, uint256 cgl)
        internal view returns (PqAccount.PackedUserOperation memory op)
    {
        bytes32 gl = bytes32((uint256(400_000) << 128) | cgl);
        bytes32 fees = bytes32((uint256(1 gwei) << 128) | 2 gwei);
        uint256 vu = block.timestamp + 1 hours;
        bytes memory proof = _prove(prim, H, leaf, acc.userOpDigest(leaf, vu, leaf, gl, 60_000, fees, cd));
        op = PqAccount.PackedUserOperation(address(acc), leaf << 64, "", cd, gl, 60_000, fees, "",
                                           abi.encodePacked(vu, leaf, gl, uint256(60_000), fees, proof));
    }

    function _modelFinalized(bytes32 pr) internal {
        retiredKeys.push(prim);
        retiredKeys.push(back);
        prim = pendP;
        if (pendVoid) back = K(false, 0, 0, 0);
        else back = pendB;
        lastNonce = 1;
        lastEpoch = acc.epoch();
        expRoot = pr;
        ++nFinal;
    }

    /// The (stolen) current primary signs ONE operation that finalizes a ready recovery and then rotates onto a
    /// thief key. Shapes: 0 direct multicall[finalize, rotate]; 1 the same with finalize reached through a third
    /// contract; 2 4337 execute4337(self.multicall[finalize, rotate]); 3 4337 bundle: op validated, another op
    /// finalizes, then op's rotate; 4 control: multicall[finalize, ping] (finalize inside a call is fine).
    /// The model (expRoot, checked in _checkState) only ever accepts the recovery's key after a finalize.
    function hijack(uint256 shape) external {
        _reserve();
        if (acc.pendingRoot() == 0) {
            if (acc.backupRoot() == 0 || !_room(back, BH, acc.backupNonce())) return;
            this.initiateRecovery(false, false, true);
            if (acc.pendingRoot() == 0) return;
        }
        if (block.timestamp < acc.readyAt()) vm.warp(acc.readyAt());
        uint256 leaf = acc.nonce();
        if (!_room(prim, H, leaf)) return;
        uint256 k = shape % 5;
        bytes32 pr = acc.pendingRoot();
        uint256 ep = acc.epoch();
        K memory tk = _newKey(true);
        PqAccount.Key memory tpk = _pub(tk, H);
        bytes memory rot = abi.encodeCall(PqAccount.rotate, (tpk, _prove(tk, H, 0, acc.popDigest(0, ep + 2, tpk))));
        PqAccount.Call[] memory calls = new PqAccount.Call[](2);
        calls[0] = k == 1 ? PqAccount.Call(address(finalizer), 0, abi.encodeCall(InvFinalizer.fin, (acc)))
                          : PqAccount.Call(address(acc), 0, abi.encodeCall(PqAccount.finalizeRecovery, ()));
        calls[1] = k == 4 ? PqAccount.Call(address(sink), 0, abi.encodeWithSignature("ping()"))
                          : PqAccount.Call(address(acc), 0, rot);
        bytes memory mc = abi.encodeCall(PqAccount.multicall, (calls));
        bool innerOk;
        if (k == 0 || k == 1 || k == 4) {
            Op memory o = _signOp(leaf, leaf, address(acc), 0, mc);
            o.callGas = 1_500_000;
            o.proof = _prove(prim, H, leaf, acc.digest(leaf, o.validUntil, leaf, address(acc), 0, o.callGas, mc));
            bool landed;
            (landed, innerOk) = _submit(o);
            if (!landed) _flag("hijack: the signed op did not land");
            else { _spend(o.epoch, leaf); landedOps.push(o); }
            if (k == 4 && !innerOk) _flag("finalize inside a primary-signed multicall failed (control)");
        } else if (k == 2) {
            bytes memory cd = abi.encodeCall(PqAccount.execute4337, (address(acc), 0, 1_500_000, mc));
            try this.aaValidateExecute(_userOpCd(leaf, cd, 1_700_000), true, address(acc), 0, 1_500_000, mc)
                returns (uint256, bool e) { innerOk = e; _spend(ep, leaf); } catch { _flag("hijack 4337 reverted"); }
        } else {
            bytes memory cd = abi.encodeCall(PqAccount.execute4337, (address(acc), 0, 1_500_000, rot));
            try this.aaFinalizeBetween(_userOpCd(leaf, cd, 1_700_000), address(acc), 1_500_000, rot)
                returns (bool f, bool e) {
                innerOk = e;
                _spend(ep, leaf);
                if (!f) _flag("hijack: the other op's finalize failed");
            } catch { _flag("hijack bundle reverted"); }
        }
        if (acc.root() == tpk.root) _flag("R2-1: the thief's key is primary after a recovery finalized");
        if (acc.pendingRoot() == 0) {                     // finalized (inside the call, or by the other op)
            if (acc.root() == pr) _modelFinalized(pr);
            else { expRoot = pr; lastEpoch = acc.epoch(); lastNonce = acc.nonce(); }   // _checkState flags it
            ++nHijackFinal;
        } else if (acc.epoch() == ep) {
            // the whole call reverted with the recovery still pending: an honest finalize must still install it
            lastNonce = acc.nonce();
            this.finalize();
            if (acc.root() != pr) _flag("honest finalize after a refused hijack did not install the recovery key");
        }
        ++nHijack;
        ++nHijackShape[k];
        _checkState();
    }

    // ------------------------------------------------------------------ rotation

    function rotate(bool toExt) external {
        uint256 leaf = acc.nonce();
        if (!_room(prim, H, leaf)) return;
        K memory nk = _newKey(toExt);
        PqAccount.Key memory pk = _pub(nk, H);
        bytes memory pop = _prove(nk, H, 0, acc.popDigest(0, acc.epoch() + 1, pk));
        bytes32 old = acc.root();
        expRoot = pk.root;                                // a legit rotate by the current primary
        (bool landed, bool ok) = _land(_signOp(leaf, leaf, address(acc), 0, abi.encodeCall(PqAccount.rotate, (pk, pop))));
        if (!ok) expRoot = old;
        if (!landed) _flag("rotate op did not land");
        if (ok) {
            if (acc.root() != pk.root || acc.nonce() != 1 || acc.verifier() != pk.verifier || !acc.retired(old))
                _flag("rotate did not install the new key");
            retiredKeys.push(prim);
            prim = nk;
            lastNonce = 1;
            lastEpoch = acc.epoch();
            ++nRotate;
            if (toExt) ++nRotateExt;
        } else {
            _flag("a valid rotate failed");
        }
    }

    /// Rotate onto a key that must be refused: a retired one, the backup, the pending one, or with a bad PoP.
    function badRotate(uint256 which, uint256 i) external {
        _reserve();
        uint256 leaf = acc.nonce();
        if (!_room(prim, H, leaf)) return;
        uint256 k = which % 8;
        K memory nk;
        uint256 h = H;
        if (k == 0) {
            if (retiredKeys.length == 0) return;
            nk = retiredKeys[i % retiredKeys.length];
        } else if (k == 1) {
            if (acc.backupRoot() == 0) return;
            nk = back;
            h = BH;
        } else if (k == 2) {
            if (acc.pendingRoot() == 0) return;
            nk = pendP;
        } else if (k == 4) {                              // the pending BACKUP key, with a valid kind-0 PoP
            if (acc.pendingBackupRoot() == 0) return;
            nk = pendB;
            h = BH;
        } else if (k == 5) {                              // a vetoed key: its leaf 0 already signed a recovery PoP
            if (!hasCancelled) return;
            nk = cancelledP;
        } else if (k == 6) {                              // the current primary itself (nonce would go back to 1)
            nk = prim;
        } else if (k == 7) {                              // a new tree on a WOTS seed in use (primary's, else backup's)
            bytes32 sd = prim.ext ? back.seed : prim.seed;
            if (sd == 0) return;
            nk = K(false, sd, keccak256(abi.encode("sk3", ++counter)), 0);
        } else {
            nk = _newKey(i % 2 == 0);
        }
        PqAccount.Key memory pk = _pub(nk, h);
        bytes32 pm = acc.popDigest(0, acc.epoch() + 1, pk);
        bytes memory pop = _prove(nk, h, 0, k == 3 ? pm ^ bytes32(uint256(1)) : pm);
        bytes32 before = acc.root();
        (bool landed, bool ok) = _land(_signOp(leaf, leaf, address(acc), 0, abi.encodeCall(PqAccount.rotate, (pk, pop))));
        if (landed && ok) _flag("a refused key was installed by rotate");
        if (acc.root() != before) _flag("a failed rotate changed the root");
        ++nBadRotate;
    }

    // ------------------------------------------------------------------ recovery

    function initiateRecovery(bool voidBackup, bool pExt, bool bExt) external {
        if (acc.pendingRoot() != 0 || acc.backupRoot() == 0) return;
        uint256 leaf = acc.backupNonce();
        if (!_room(back, BH, leaf)) return;
        K memory np = _newKey(pExt);
        K memory nb = _newKey(bExt);
        uint256 ep = acc.backupEpoch() + 1;
        PqAccount.Key memory kp = _pub(np, H);
        PqAccount.Key memory kb = voidBackup ? PqAccount.Key(address(0), 0, 0) : _pub(nb, BH);
        bytes memory pop = _prove(np, H, 0, acc.popDigest(1, ep, kp));
        bytes memory nbPop = voidBackup ? bytes("") : _prove(nb, BH, 0, acc.popDigest(2, ep, kb));
        uint256 vu = block.timestamp + 1 hours;
        bytes memory proof = _prove(back, BH, leaf, acc.recoveryDigest(leaf, vu, kp, kb));
        uint8 vBefore = acc.vetoes();
        if (back.ext) {                                   // backup verifier code swapped: the pin must refuse
            bytes memory code = address(ver).code;
            vm.etch(address(ver), address(yes).code);
            try acc.initiateRecovery(leaf, vu, kp, kb, proof, pop, nbPop) {
                _flag("a recovery started while the backup verifier's code was swapped");
            } catch {}
            vm.etch(address(ver), code);
        }
        try acc.initiateRecovery(leaf, vu, kp, kb, proof, pop, nbPop) {
            (pendP, pendB, pendVoid) = (np, nb, voidBackup);
            lastRec = Rec(leaf, vu, kp, kb, proof, pop, nbPop);
            if (acc.readyAt() != block.timestamp + (vBefore >= 2 ? 9 days : 3 days)) _flag("readyAt wrong");
            if (acc.escalated() != (vBefore >= 2)) _flag("escalation flag wrong");
            if (acc.backupNonce() != leaf + 1) _flag("backupNonce != leaf + 1");
            ++nRecov;
        } catch {
            _flag("valid recovery initiation reverted");
        }
        // the same recovery signature again must not start a second one
        try acc.initiateRecovery(leaf, vu, kp, kb, proof, pop, nbPop) {
            _flag("a recovery signature was used twice");
        } catch {}
        _checkState();
    }

    function veto() external {
        _reserve();
        bytes32 pr = acc.pendingRoot();
        if (pr == 0) return;
        uint256 leaf = acc.nonce();
        if (!_room(prim, H, leaf)) return;
        bool esc = acc.escalated();
        uint8 v = acc.vetoes();
        (bool landed, bool ok) = _land(_signOp(leaf, leaf, address(acc), 0,
                                               abi.encodeCall(PqAccount.cancelRecovery, (pr, acc.pendingBackupRoot()))));
        if (!landed) _flag("veto op did not land");
        if (esc && ok) _flag("escalated recovery was vetoed");
        if (!esc && !ok) _flag("vetoable recovery could not be vetoed");
        if (ok) {
            if (acc.vetoes() != v + 1 || acc.pendingRoot() != 0) _flag("veto bookkeeping");
            if (acc.cancelledPop(pr) == 0) _flag("cancelled root has no recorded PoP");
            if (lastRec.kb.root != 0 && acc.cancelledPop(lastRec.kb.root) == 0)
                _flag("cancelled backup root has no recorded PoP");
            (cancelledP, hasCancelled) = (pendP, true);
            // the vetoed recovery's own signature, replayed: its backup leaf is spent
            try acc.initiateRecovery(lastRec.leaf, lastRec.vu, lastRec.kp, lastRec.kb, lastRec.proof, lastRec.pop,
                                     lastRec.nbPop) { _flag("a vetoed recovery was replayed"); } catch {}
            ++nRecReplay;
            ++nVeto;
        }
    }

    function finalize() external {
        bytes32 pr = acc.pendingRoot();
        if (pr == 0) return;
        bool ready = block.timestamp >= acc.readyAt();
        bytes32 oldB = acc.backupRoot();
        try acc.finalizeRecovery() {
            if (!ready) _flag("finalized before readyAt");
            if (acc.root() != pr || acc.nonce() != 1 || acc.vetoes() != 0 || acc.backupNonce() != 1)
                _flag("finalize state");
            if (!acc.retired(oldB)) _flag("old backup not retired");
            if (acc.backupRoot() != lastRec.kb.root || acc.backupPubSeed() != lastRec.kb.pubSeed
                || acc.backupVerifier() != lastRec.kb.verifier
                || acc.backupVerifierHash() != (lastRec.kb.verifier == address(0) ? bytes32(0) : lastRec.kb.verifier.codehash)
                || acc.pubSeed() != lastRec.kp.pubSeed || acc.verifier() != lastRec.kp.verifier)
                _flag("finalize did not install the signed keys");
            _modelFinalized(pr);
        } catch {
            if (ready) _flag("ready recovery could not be finalized");
        }
        _checkState();
    }

    /// Like the real signer: never spend the leaves a rotation needs; rotate once the tree runs low.
    function _reserve() internal {
        if (!prim.ext && acc.nonce() + 3 >= (1 << H)) this.rotate(counter % 3 == 0);
    }

    /// Finalize at the first moment it is allowed (plain `finalize` almost never finds a ready recovery).
    function finalizeReady() external {
        uint256 at = acc.readyAt();
        if (at == 0) return;
        if (block.timestamp < at) vm.warp(at);
        this.finalize();
    }

    function crossEpochReplay(uint256 i) external {
        if (landedOps.length == 0) return;
        Op memory o = landedOps[i % landedOps.length];
        if (o.epoch == acc.epoch()) return;
        (bool landed, ) = _submit(o);
        if (landed) _flag("operation from an old epoch landed");
        ++nCross;
        _checkState();
    }

    /// One signed 4337 field changed (still inside every cap): validation must return 1 and keep the nonce.
    function userOpField(uint256 which) external {
        _reserve();
        uint256 leaf = acc.nonce();
        if (!_room(prim, H, leaf)) return;
        (PqAccount.PackedUserOperation memory op, ) = _userOp(leaf, leaf, false);
        uint256 k = which % 6;
        if (k < 5) {                                      // validUntil, maxNonce, gasCaps, pvgCap, feeCaps: + 1
            bytes memory s = op.signature;
            uint256 off = 32 + 32 * k;
            assembly { mstore(add(s, off), add(mload(add(s, off)), 1)) }
        } else {
            op.callData = abi.encodeCall(PqAccount.execute4337, (address(sink), 1, 100_000, abi.encodeWithSignature("aa()")));
        }
        try acc.validateUserOp(op, bytes32(0), 0) returns (uint256 vd) {
            if (vd != 1 || acc.nonce() != leaf) _flag("a UserOperation with a changed signed field validated");
        } catch { _flag("4337 field tamper reverted"); }
        ++nAAField;
        _checkState();
    }

    /// Recoveries that must be refused: onto the current primary, a retired key, or a cancelled key under another
    /// PoP kind (a second message on its leaf 0).
    function badRecovery(uint256 which, uint256 i) external {
        if (acc.pendingRoot() != 0 || acc.backupRoot() == 0) return;
        uint256 leaf = acc.backupNonce();
        if (!_room(back, BH, leaf)) return;
        uint256 k = which % 9;
        K memory np = _newKey(true);                      // external keys: cheap to sign in the EVM
        K memory nb = _newKey(true);
        if (k == 0) np = prim;
        else if (k == 1) nb = prim;
        else if (k == 2) { if (retiredKeys.length == 0) return; np = retiredKeys[i % retiredKeys.length]; }
        else if (k == 3) { if (retiredKeys.length == 0) return; nb = retiredKeys[i % retiredKeys.length]; }
        else if (k == 4) { if (!hasCancelled) return; nb = cancelledP; }
        else if (k == 5) nb = np;
        else if (k == 6) np = back;                       // the backup key itself as the new primary
        else if (k == 7) nb = back;                       // re-installing the backup tree (backupNonce back to 1)
        else {                                            // another tree on the backup's WOTS seed
            if (back.ext) return;
            np = K(false, back.seed, keccak256(abi.encode("sk2", counter)), 0);
        }
        uint256 ep = acc.backupEpoch() + 1;
        PqAccount.Key memory kp = _pub(np, H);
        PqAccount.Key memory kb = _pub(nb, BH);
        uint256 vu = block.timestamp + 1 hours;
        bytes memory proof = _prove(back, BH, leaf, acc.recoveryDigest(leaf, vu, kp, kb));
        try acc.initiateRecovery(leaf, vu, kp, kb, proof, _prove(np, H, 0, acc.popDigest(1, ep, kp)),
                                 _prove(nb, BH, 0, acc.popDigest(2, ep, kb))) {
            _flag("a refused key was accepted by initiateRecovery");
        } catch {}
        if (acc.pendingRoot() != 0 || acc.backupNonce() != leaf) _flag("a refused recovery changed state");
        ++nBadRecov;
        _checkState();
    }

    /// A signed operation and a signed recovery, submitted after validUntil: neither lands.
    function expired(uint256 dt) external {
        uint256 leaf = acc.nonce();
        bool canOp = _room(prim, H, leaf);
        bool canRec = acc.pendingRoot() == 0 && acc.backupRoot() != 0 && _room(back, BH, acc.backupNonce());
        if (!canOp && !canRec) return;
        Op memory o;
        Rec memory r;
        if (canOp) o = _signOp(leaf, leaf, address(sink), 0, abi.encodeWithSignature("late()"));
        if (canRec) {
            K memory np = _newKey(true);
            r.leaf = acc.backupNonce();
            r.vu = block.timestamp + 1 hours;
            r.kp = _pub(np, H);
            r.proof = _prove(back, BH, r.leaf, acc.recoveryDigest(r.leaf, r.vu, r.kp, r.kb));
            r.pop = _prove(np, H, 0, acc.popDigest(1, acc.backupEpoch() + 1, r.kp));
        }
        vm.warp(block.timestamp + 1 hours + 1 + dt % 1 days);
        if (canOp) { (bool l, ) = _submit(o); if (l) _flag("an expired operation landed"); }
        if (canRec) {
            try acc.initiateRecovery(r.leaf, r.vu, r.kp, r.kb, r.proof, r.pop, "") { _flag("an expired recovery started"); } catch {}
        }
        ++nExpired;
        _checkState();
    }

    // ------------------------------------------------------------------ verifier code pinning

    /// Replace the external verifier's code with an accept-everything one: nothing may land, not even a valid
    /// signature (the pinned hash no longer matches). Restored afterwards.
    function etchVerifier(uint256 skip) external {
        _reserve();
        if (!prim.ext) return;
        uint256 leaf = acc.nonce() + (skip % 2);
        if (!_room(prim, H, leaf)) return;
        Op memory good = _signOp(leaf, leaf, address(sink), 0, abi.encodeWithSignature("e()"));
        Op memory junk = good;
        junk.proof = abi.encodePacked(uint16(32), prim.pk, bytes32(uint256(7)));
        bytes memory code = address(ver).code;
        vm.etch(address(ver), address(yes).code);
        (bool l1, ) = _submit(junk);
        (bool l2, ) = _submit(good);
        vm.etch(address(ver), code);
        if (l1 || l2) _flag("an operation landed while the verifier's code was swapped");
        ++nEtch;
        _checkState();
    }
}

contract PqInvariantV6Test {
    HandlerV6 h;

    function setUp() public {
        h = new HandlerV6();
    }

    function targetContracts() public view returns (address[] memory t) {
        t = new address[](1);
        t[0] = address(h);
    }

    function invariant_noViolation() public view {
        require(bytes(h.bad()).length == 0, h.bad());
    }

    function invariant_stateShape() public view {
        PqAccount a = h.acc();
        require(a.root() != 0, "root 0");
        require(a.vetoes() <= a.MAX_VETOES(), "vetoes > max");
        require((a.verifier() == address(0)) == (a.verifierHash() == 0), "primary verifier / hash");
        require((a.verifier() == address(0)) == (a.pubSeed() != 0), "primary pubSeed shape");
        if (a.verifier() == address(0)) require(a.nonce() <= (1 << a.H()), "nonce past tree");
        else require(a.nonce() <= a.MAX_SEQ(), "nonce past MAX_SEQ");
        if (a.backupRoot() != 0) {
            require(a.backupRoot() != a.root(), "backup == root");
            require((a.backupVerifier() == address(0)) == (a.backupVerifierHash() == 0), "backup verifier / hash");
            require(a.backupVerifier() != address(0) || a.backupNonce() <= (1 << a.BH()), "backupNonce past tree");
        }
        if (a.pendingRoot() != 0) {
            require(a.readyAt() != 0, "pending without readyAt");
            require(a.pendingRoot() != a.root(), "pending == root");
            require((a.pendingVerifier() == address(0)) == (a.pendingVerifierHash() == 0), "pending verifier / hash");
        } else {
            require(a.readyAt() == 0 && !a.escalated() && a.pendingBackupRoot() == 0 && a.pendingPubSeed() == 0
                    && a.pendingVerifier() == address(0) && a.pendingVerifierHash() == 0
                    && a.pendingBackupPubSeed() == 0 && a.pendingBackupVerifier() == address(0)
                    && a.pendingBackupVerifierHash() == 0, "stale pending fields");
        }
        if (a.escalated()) require(a.vetoes() >= a.MAX_VETOES(), "escalated without vetoes");
        require(!a.retired(a.root()) && (a.backupRoot() == 0 || !a.retired(a.backupRoot())), "retired root in use");
        if (a.backupRoot() != 0) {
            require((a.backupVerifier() == address(0)) == (a.backupPubSeed() != 0), "backup pubSeed shape");
            require(a.backupNonce() <= a.MAX_SEQ(), "backupNonce past MAX_SEQ");
            require(a.backupPubSeed() == 0 || a.backupPubSeed() != a.pubSeed(), "backup seed == primary seed");
        }
        if (a.pendingRoot() != 0) {
            require((a.pendingVerifier() == address(0)) == (a.pendingPubSeed() != 0), "pending pubSeed shape");
            require(a.pendingRoot() != a.backupRoot() && a.pendingRoot() != a.pendingBackupRoot(), "pending roots distinct");
            require(!a.retired(a.pendingRoot()), "retired root pending");
            require(a.escalated() == (a.vetoes() >= a.MAX_VETOES()), "escalated <=> vetoes at max");
            if (a.pendingBackupRoot() != 0) {
                require(a.pendingBackupRoot() != a.root() && a.pendingBackupRoot() != a.backupRoot(), "pending backup in use");
                require(!a.retired(a.pendingBackupRoot()), "retired root pending as backup");
                require((a.pendingBackupVerifier() == address(0)) == (a.pendingBackupVerifierHash() == 0)
                        && (a.pendingBackupVerifier() == address(0)) == (a.pendingBackupPubSeed() != 0), "pending backup shape");
            } else {
                require(a.pendingBackupVerifier() == address(0) && a.pendingBackupPubSeed() == 0
                        && a.pendingBackupVerifierHash() == 0, "void pending backup has fields");
            }
        }
    }

    /// Coverage: how much of the state machine one run reached (forge test --mt invariant -vv shows the numbers).
    function afterInvariant() public view {}

    /// Fixed walks through every handler path, so a handler that silently returns early cannot pass vacuously.
    /// Split in three: in-EVM WOTS signing rebuilds the tree each time and one walk would exceed the gas limit.
    function test_walkDirectAnd4337() public {
        h.execute(0, 1);
        h.userOp(0, false);
        h.userOp(1, true);
        for (uint256 k; k < 10; ++k) h.forge(k, 77 + k);
        h.skipCancel();
        h.replay(0);
        for (uint256 k; k < 6; ++k) h.userOpField(k);
        h.userOp(3, false);                               // maxNonce = leaf + 3: only the Used rule stops its replay
        require(h.nAAField() == 6 && h.nAA() == 2, "4337 field path not reached");
        require(bytes(h.bad()).length == 0, h.bad());
        require(h.nExec() >= 2 && h.nAAFail() == 1 && h.nForge() == 10 && h.nReplay() == 1,
                "a direct / 4337 path was not reached");
    }

    function test_walkRotateExternalAndPinning() public {
        h.rotate(true);                                   // WOTS -> external verifier
        h.etchVerifier(0);
        h.execute(1, 2);
        h.userOp(0, false);
        for (uint256 k; k < 10; ++k) h.forge(k, 5 + k);
        h.crossEpochReplay(0);
        h.badRotate(1, 0);                                // onto the backup key
        h.badRotate(3, 1);                                // bad PoP
        h.badRotate(6, 0);                                // onto the current (external) primary: only the root rule
        h.rotate(false);                                  // external -> WOTS
        h.badRotate(0, 0);                                // onto a retired key
        h.badRotate(7, 0);                                // a new tree on the primary's seed
        require(bytes(h.bad()).length == 0, h.bad());
        require(h.nRotate() == 2 && h.nRotateExt() == 1 && h.nEtch() == 1 && h.nAA() == 1 && h.nCross() == 1
                && h.nBadRotate() == 5 && h.nForge() == 10, "a rotate / pinning path was not reached");
    }

    function test_walkRecovery() public {
        h.initiateRecovery(false, true, false);
        h.badRotate(2, 0);                                // onto the pending key
        h.badRotate(4, 0);                                // onto the pending backup key
        h.veto();
        h.badRotate(5, 0);                                // onto the vetoed key
        h.initiateRecovery(false, false, true);
        h.veto();
        h.initiateRecovery(true, false, false);          // third: escalated, cannot be vetoed; voids the backup
        h.veto();
        h.warp(10 days);
        h.finalize();
        require(bytes(h.bad()).length == 0, h.bad());
        require(h.nRecov() == 3 && h.nVeto() == 2 && h.nFinal() == 1 && h.nBadRotate() == 3
                && h.nRecReplay() == 2, "a recovery path was not reached");
    }

    /// Two recoveries in a row: the second is signed by the (external) backup installed by the first.
    function test_walkRecoveryTwice() public {
        h.initiateRecovery(false, true, true);
        h.finalizeReady();
        h.badRotate(1, 0);                                // rotate onto the (external) backup key: only the root rule
        h.badRecovery(6, 0);                              // the (external) backup key as the new primary
        h.badRecovery(7, 0);                              // ... and as the new backup
        h.initiateRecovery(false, false, false);          // backup is external now: its code pin is checked too
        h.finalizeReady();
        h.execute(0, 1);
        require(bytes(h.bad()).length == 0, h.bad());
        require(h.nRecov() == 2 && h.nFinal() == 2 && h.nExec() == 2 && h.nBadRotate() == 1 && h.nBadRecov() == 2,
                "a second recovery was not reached");
    }

    /// R2-1: every hijack shape once (each sets up and warps its own recovery), then the account still works.
    function test_walkHijackDirect() public {
        h.hijack(0);
        h.hijack(1);
        h.hijack(4);
        h.execute(0, 1);
        require(bytes(h.bad()).length == 0, h.bad());
        require(h.nHijackShape(0) == 1 && h.nHijackShape(1) == 1 && h.nHijackShape(4) == 1 && h.nFinal() == 3,
                "a hijack path was not reached");
    }

    function test_walkHijack4337() public {
        h.hijack(2);
        h.hijack(3);
        h.userOp(0, false);
        require(bytes(h.bad()).length == 0, h.bad());
        require(h.nHijackShape(2) == 1 && h.nHijackShape(3) == 1 && h.nHijackFinal() == 1 && h.nFinal() == 2,
                "a hijack path was not reached");
    }

    function test_walkRecoveryRefusals() public {
        for (uint256 k; k < 2; ++k) h.badRecovery(k, 0);  // onto / demoting the current primary
        h.badRecovery(5, 0);                              // new backup == new primary
        for (uint256 k = 6; k < 9; ++k) h.badRecovery(k, 0);
        h.expired(0);
        h.initiateRecovery(false, false, false);
        h.veto();
        h.badRecovery(4, 0);                              // the cancelled primary candidate as a backup
        require(bytes(h.bad()).length == 0, h.bad());
        require(h.nBadRecov() == 7 && h.nExpired() == 1 && h.nVeto() == 1, "a refusal path was not reached");
    }
}
