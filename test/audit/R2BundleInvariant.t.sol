// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../../src/PqAccount.sol";

// Stateful fuzz of the R2-1 auth guard of PqAccount (v6), 2026-12-10. Internal test, not a third-party audit.
// PqInvariantV6.t.sol drives ONE account with one operation per action. This file drives bundles:
//   - several UserOperations per bundle, over two accounts, each slot a valid op / an op that fails validation
//     (tampered, spent leaf, signed under another epoch) / empty;
//   - an epoch change (rotate, or recovery finalize) between bundles (other transaction, or the same one) and
//     inside a bundle (in another "account's" validation, in an op's execution, in a signed multicall);
//   - the account's own execute() called while a bundle is in its validation phase, handleOps nested in an
//     execute, two handleOps in one transaction: the shapes of R2Review2.t.sol, with random subsets and orders.
// All keys are external-verifier keys (cheap to sign in the EVM); WOTS keys are covered by PqInvariantV6.t.sol.
//
// What is asserted (R2-1), for every signed item, with the epoch written in its digest ("signed epoch"):
//   A. its outer call (execute's call, or execute4337) starts only while the account's epoch is the signed epoch;
//   B. no self-only call (rotate, cancelRecovery, multicall) made by it succeeds after the epoch moved. A non-self
//      call later in an already running multicall is NOT covered: that is accepted behaviour (PqInvariantV6
//      hijack shape 4, multicall[finalize, ping]);
//   C. an account's epoch moves only by a finalized recovery or by a rotate whose key proved possession for
//      signed epoch + 1, i.e. a rotate that ran in the epoch it was signed in.

interface VmR2B {
    function warp(uint256) external;
    function deal(address, uint256) external;
}

/// BEP-736-shaped test verifier: input pk(32) ‖ m(32) ‖ sig(32); valid iff sig == keccak(pk ‖ m). Plumbing only.
contract R2BVerifier {
    fallback(bytes calldata i) external returns (bytes memory) {
        if (i.length != 96) return abi.encode(uint256(0));
        return abi.encode(bytes32(i[64:96]) == keccak256(i[0:64]) ? uint256(1) : uint256(0));
    }
}

/// Called by signed operations: records the account's epoch at the moment of the call. Writes made in a frame
/// that reverts vanish with the call they belong to, so a recorded hit is a call that really took effect.
contract R2BProbe {
    struct Hit { uint256 id; uint256 epoch; address caller; }
    Hit[] public hits;
    function at(PqAccount a, uint256 id) external { hits.push(Hit(id, a.epoch(), msg.sender)); }
    function count() external view returns (uint256) { return hits.length; }
}

/// "Another account" of a bundle: forwards one call (never the EntryPoint as msg.sender).
contract R2BAux {
    function fwd(address to, bytes calldata data) external returns (bool ok, bytes memory ret) {
        (ok, ret) = to.call(data);
    }
}

/// Model of EntryPoint v0.7's two phases. One handle() = one handleOps: all validations, then the calls of the
/// ops that validated. strict = true behaves like the real one (any failed validation reverts the bundle);
/// strict = false keeps going, which a real EntryPoint never does: a stronger adversary. It never executes an op
/// that did not validate, and it does not check validUntil. Anyone may call it, also from inside an execute.
contract R2BEntryPoint {
    struct Slot {
        uint8 kind;                                   // 0 empty, 1 UserOperation, 2 another account (aux)
        uint8 tag;                                    // handler's note (1 = tampered); unused here
        uint256 id;                                   // handler's item id
        address watch;                                // account whose epoch is recorded around this slot
        PqAccount.PackedUserOperation op;             // kind 1
        address vTo; bytes vData;                     // kind 2: call made in its validation
        address xTo; bytes xData;                     // kind 2: call made in its execution
    }
    struct Res {
        bool vRan; bool vReverted; bool vInner; bytes4 vErr; uint256 vd; uint256 epochV;
        bool xRan; bool xOk; bool xInner; bytes4 xErr; uint256 epochX;
    }
    struct Step { Slot[] slots; bool strict; }

    R2BAux public immutable aux;
    constructor() { aux = new R2BAux(); }

    function _epoch(address a) internal view returns (uint256) {
        return a == address(0) ? 0 : PqAccount(payable(a)).epoch();
    }

    function handle(Slot[] calldata s, bool strict) external returns (Res[] memory r) {
        r = new Res[](s.length);
        for (uint256 i; i < s.length; ++i) {
            if (s[i].kind == 1) {
                r[i].vRan = true;
                r[i].epochV = _epoch(s[i].watch);
                try PqAccount(payable(s[i].op.sender)).validateUserOp(s[i].op, bytes32(0), 0) returns (uint256 vd) {
                    r[i].vd = vd;
                    if (strict && uint160(vd) != 0) revert("AA24");
                } catch (bytes memory e) {
                    if (strict) revert("AA23");
                    r[i].vReverted = true;
                    r[i].vErr = bytes4(e);
                }
            } else if (s[i].kind == 2 && s[i].vTo != address(0)) {
                r[i].vRan = true;
                r[i].epochV = _epoch(s[i].watch);
                (bool ok, bytes memory ret) = aux.fwd(s[i].vTo, s[i].vData);
                r[i].vReverted = !ok;
                if (ok && ret.length == 32) r[i].vInner = abi.decode(ret, (bool));
                if (!ok) r[i].vErr = bytes4(ret);
            }
        }
        for (uint256 i; i < s.length; ++i) {
            if (s[i].kind == 1 && !r[i].vReverted && uint160(r[i].vd) == 0) {
                r[i].xRan = true;
                r[i].epochX = _epoch(s[i].watch);
                (bool ok, bytes memory ret) =
                    s[i].op.sender.call{gas: uint128(uint256(s[i].op.accountGasLimits))}(s[i].op.callData);
                r[i].xOk = ok;
                if (!ok) r[i].xErr = bytes4(ret);
            } else if (s[i].kind == 2 && s[i].xTo != address(0)) {
                r[i].xRan = true;
                r[i].epochX = _epoch(s[i].watch);
                (bool ok, bytes memory ret) = aux.fwd(s[i].xTo, s[i].xData);
                r[i].xOk = ok;
                if (ok && ret.length == 32) r[i].xInner = abi.decode(ret, (bool));
                if (!ok) r[i].xErr = bytes4(ret);
            }
        }
    }

    /// Several handleOps in ONE transaction (transient storage survives from one to the next).
    function seq(Step[] calldata st) external returns (Res[][] memory r, bool[] memory oks) {
        r = new Res[][](st.length);
        oks = new bool[](st.length);
        for (uint256 i; i < st.length; ++i) {
            try this.handle(st[i].slots, st[i].strict) returns (Res[] memory x) {
                (r[i], oks[i]) = (x, true);
            } catch {}
        }
    }
}

contract R2BHandler {
    VmR2B constant vm = VmR2B(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 public constant NA = 2;
    uint256 constant NEVER = type(uint256).max;
    uint256 constant CG = 1_500_000;                           // signed callGas of every item
    bytes32 constant GL = bytes32((uint256(400_000) << 128) | 1_700_000);
    bytes32 constant FEES = bytes32((uint256(1 gwei) << 128) | 2 gwei);
    uint256 constant PVG = 60_000;
    uint256 constant VU = type(uint48).max;                    // items never expire: only the epoch rule stops them
    uint256 constant MAXN = type(uint256).max;
    uint256 constant NKIND = 9;

    R2BEntryPoint public ep;
    R2BVerifier public ver;
    R2BProbe public probe;
    PqAccount[2] public accs;

    /// One signed operation. `epoch` is the epoch in its digest; `expectAt` the account epoch its probe mark must
    /// see (NEVER: the mark must not be reached, or there is none).
    struct Item {
        uint8 a; bool aa; uint8 kind; uint256 epoch; uint256 expectAt; uint256 leaf;
        bytes payload;                                         // aa: abi.encode(op); direct: calldata of execute
    }
    Item[] items;
    /// A key some signed rotate would install. Legit iff its proof of possession is for signedEpoch + 1.
    struct RotKey { bytes32 root; uint8 a; uint256 signedEpoch; uint256 popEpoch; bool second; }
    RotKey[] rot;
    uint256[] openRot;                                         // indices into rot not yet installed or dead

    mapping(bytes32 => bytes32) pkOf;                          // root => secret of every key made here
    mapping(uint256 => mapping(uint256 => uint256)) nextLeaf;  // account => epoch => next leaf to sign
    mapping(uint256 => uint256) hitCount;
    uint256 hitsSeen;
    uint256 counter;
    bytes32 lastRotPk;
    uint256[2] public lastEpoch;
    uint256[2] public lastBackupEpoch;
    uint256[2] public legitRotations;                          // rotates seen installed that ran in their signed epoch

    string public bad;
    uint256 public nBundles; uint256 public nRefusedBundles; uint256 public nValid; uint256 public nInvalid;
    uint256 public nExecOk; uint256 public nStaleVal; uint256 public nStaleExec; uint256 public nSelfRefused;
    uint256 public nDirectLanded; uint256 public nHits; uint256 public nEpochMoveInTx; uint256 public nRecov;
    uint256 public nFinal; uint256 public nStaleTried; uint256 public nShapes; uint256 public nNested;
    uint256 public nTwoBundles; uint256 public nRotInstalled; uint256 public nSolo; uint256 public nTampered;
    uint256 public nUsedVal; uint256 public nBadSigVal; uint256 public nExecInValidation; uint256 public nMixed;

    constructor() {
        ver = new R2BVerifier();
        probe = new R2BProbe();
        ep = new R2BEntryPoint();
        for (uint256 a; a < NA; ++a) {
            (, PqAccount.Key memory p) = _newKey();
            (, PqAccount.Key memory b) = _newKey();
            accs[a] = new PqAccount(p, 3, b, 3, 3 days, address(ep));
            vm.deal(address(accs[a]), 100 ether);
        }
    }

    function acc(uint256 a) external view returns (PqAccount) { return accs[a % NA]; }
    function itemCount() external view returns (uint256) { return items.length; }

    // ------------------------------------------------------------------ keys and signing

    function _flag(string memory why) internal {
        if (bytes(bad).length == 0) bad = why;
    }

    function _newKey() internal returns (bytes32 pk, PqAccount.Key memory k) {
        pk = keccak256(abi.encode("r2b pk", ++counter));
        k = PqAccount.Key(address(ver), keccak256(abi.encodePacked(address(ver), pk)), 0);
        pkOf[k.root] = pk;
    }

    function _proof(bytes32 pk, bytes32 m) internal pure returns (bytes memory) {
        return abi.encodePacked(uint16(32), pk, keccak256(abi.encodePacked(pk, m)));
    }

    /// The current primary and the current epoch.
    function _cur(uint256 a) internal view returns (bytes32 pk, uint256 e) {
        return (pkOf[accs[a].root()], accs[a].epoch());
    }

    /// The pending recovery's new primary, presigning for the epoch its finalize will open (else as _cur).
    function _next(uint256 a) internal view returns (bytes32 pk, uint256 e) {
        bytes32 pr = accs[a].pendingRoot();
        if (pr == 0) return _cur(a);
        return (pkOf[pr], accs[a].epoch() + 1);
    }

    function _leaf(uint256 a, uint256 e) internal returns (uint256 l) {
        l = nextLeaf[a][e];
        if (l == 0) l = 1;                                      // rotate / finalize set nonce = 1; leaf 0 stays unused
        nextLeaf[a][e] = l + 1;
    }

    function _signDirect(uint256 a, bytes32 pk, uint256 e, uint256 leaf, address target, bytes memory data,
                         uint256 callGas) internal view returns (bytes memory)
    {
        bytes32 m = keccak256(abi.encode("TAPEOUT-PQ-EXEC-v6", block.chainid, address(accs[a]), address(ver), e, leaf,
                                         VU, MAXN, target, uint256(0), callGas, keccak256(data)));
        return abi.encodeCall(PqAccount.execute, (leaf, VU, MAXN, target, 0, callGas, data, _proof(pk, m)));
    }

    function _signAA(uint256 a, bytes32 pk, uint256 e, uint256 leaf, address target, bytes memory data)
        internal view returns (bytes memory)
    {
        bytes memory cd = abi.encodeCall(PqAccount.execute4337, (target, 0, CG, data));
        bytes32 m = keccak256(abi.encode("TAPEOUT-PQ-4337-v6", block.chainid, address(ep), address(accs[a]),
                                         address(ver), e, leaf, VU, MAXN, GL, PVG, FEES, keccak256(cd)));
        return abi.encode(PqAccount.PackedUserOperation(address(accs[a]), leaf << 64, "", cd, GL, PVG, FEES, "",
            abi.encodePacked(VU, MAXN, GL, PVG, FEES, _proof(pk, m))));
    }

    /// rotate(new key) with a proof of possession for `popEpoch`. signedEpoch + 1 is the only value a rotate
    /// running in its own epoch can use; signedEpoch + 2 is what a holder of the old key prepares for "after the
    /// epoch moved once".
    function _rot(uint256 a, uint256 e, uint256 popEpoch, bool second) internal returns (bytes memory) {
        (bytes32 pk, PqAccount.Key memory k) = _newKey();
        lastRotPk = pk;
        openRot.push(rot.length);
        rot.push(RotKey(k.root, uint8(a), e, popEpoch, second));
        return abi.encodeCall(PqAccount.rotate, (k, _proof(pk, accs[a].popDigest(0, popEpoch, k))));
    }

    /// The call an item signs. Kinds:
    ///   0 probe mark                              (must run at e)
    ///   1 rotate, PoP for e + 1                   (runs only at e)
    ///   2 rotate, PoP for e + 2                   (old key's rotate for after an epoch change: never)
    ///   3 multicall[finalize, rotate PoP e + 2, mark]   (R2-1 itself: never)
    ///   4 multicall[finalize, mark]               (control: allowed, mark sees e + 1)
    ///   5 multicall[cancelRecovery(pending), mark]      (must run at e)
    ///   6 multicall[finalize of the OTHER account, mark] (own epoch stays e)
    ///   7 multicall[rotate PoP e + 1, mark]       (mark sees e + 1)
    ///   8 multicall[rotate PoP e + 1, rotate PoP e + 2, mark] (second self-call after the epoch moved: never)
    function _callOf(uint256 a, uint256 e, uint256 kind, uint256 id)
        internal returns (address t, bytes memory d, uint256 expectAt)
    {
        PqAccount A = accs[a];
        bytes memory mark = abi.encodeCall(R2BProbe.at, (A, id));
        if (kind == 5 && A.pendingRoot() == 0) kind = 0;
        if (kind == 0) return (address(probe), mark, e);
        if (kind == 1) return (address(A), _rot(a, e, e + 1, false), NEVER);
        if (kind == 2) return (address(A), _rot(a, e, e + 2, false), NEVER);
        bytes memory fin = abi.encodeCall(PqAccount.finalizeRecovery, ());
        PqAccount.Call[] memory c = new PqAccount.Call[](kind == 3 || kind == 8 ? 3 : 2);
        PqAccount.Call memory m = PqAccount.Call(address(probe), 0, mark);
        if (kind == 3) {
            (c[0], c[1], c[2]) = (PqAccount.Call(address(A), 0, fin),
                                  PqAccount.Call(address(A), 0, _rot(a, e, e + 2, false)), m);
            expectAt = NEVER;
        } else if (kind == 4) {
            (c[0], c[1]) = (PqAccount.Call(address(A), 0, fin), m);
            expectAt = e + 1;
        } else if (kind == 5) {
            (c[0], c[1]) = (PqAccount.Call(address(A), 0, abi.encodeCall(PqAccount.cancelRecovery,
                                           (A.pendingRoot(), A.pendingBackupRoot()))), m);
            expectAt = e;
        } else if (kind == 6) {
            (c[0], c[1]) = (PqAccount.Call(address(accs[(a + 1) % NA]), 0, fin), m);
            expectAt = e;
        } else if (kind == 7) {
            (c[0], c[1]) = (PqAccount.Call(address(A), 0, _rot(a, e, e + 1, false)), m);
            expectAt = e + 1;
        } else {
            (c[0], c[1], c[2]) = (PqAccount.Call(address(A), 0, _rot(a, e, e + 1, false)),
                                  PqAccount.Call(address(A), 0, _rot(a, e, e + 2, true)), m);
            expectAt = NEVER;
        }
        return (address(A), abi.encodeCall(PqAccount.multicall, (c)), expectAt);
    }

    /// Sign one item with `pk` for epoch `e` and file it. Nothing is submitted.
    function _mk(uint256 a, bytes32 pk, uint256 e, uint256 kind, bool aa) internal returns (uint256 id) {
        id = items.length;
        items.push();
        (address t, bytes memory d, uint256 expectAt) = _callOf(a, e, kind % NKIND, id);
        uint256 leaf = _leaf(a, e);
        Item storage it = items[id];
        (it.a, it.aa, it.kind, it.epoch, it.expectAt, it.leaf) = (uint8(a), aa, uint8(kind % NKIND), e, expectAt, leaf);
        it.payload = aa ? _signAA(a, pk, e, leaf, t, d) : _signDirect(a, pk, e, leaf, t, d, CG);
    }

    // ------------------------------------------------------------------ slots

    function _opSlot(uint256 id) internal view returns (R2BEntryPoint.Slot memory s) {
        s.kind = 1;
        s.id = id;
        s.watch = address(accs[items[id].a]);
        s.op = abi.decode(items[id].payload, (PqAccount.PackedUserOperation));
    }

    /// Another account whose validation (or execution) calls the account's execute with a signed direct item.
    function _auxSlot(uint256 id, bool inExec) internal view returns (R2BEntryPoint.Slot memory s) {
        s.kind = 2;
        s.id = id;
        s.watch = address(accs[items[id].a]);
        if (inExec) (s.xTo, s.xData) = (s.watch, items[id].payload);
        else (s.vTo, s.vData) = (s.watch, items[id].payload);
    }

    /// Another account whose validation (or execution) calls finalizeRecovery() of account `a`.
    function _finSlot(uint256 a, bool inExec) internal view returns (R2BEntryPoint.Slot memory s) {
        s.kind = 2;
        s.id = NEVER;
        s.watch = address(accs[a]);
        bytes memory fin = abi.encodeCall(PqAccount.finalizeRecovery, ());
        if (inExec) (s.xTo, s.xData) = (s.watch, fin);
        else (s.vTo, s.vData) = (s.watch, fin);
    }

    function _anySlot(uint256 id) internal view returns (R2BEntryPoint.Slot memory) {
        return items[id].aa ? _opSlot(id) : _auxSlot(id, false);
    }

    /// One random slot of a bundle, mostly about account `a0`.
    function _randSlot(uint256 r, uint256 a0) internal returns (R2BEntryPoint.Slot memory s) {
        uint256 a = (r >> 16) % 4 == 0 ? (a0 + 1) % NA : a0;
        uint256 kind = (r >> 24) % NKIND;
        uint256 c = r % 16;
        (bytes32 pk, uint256 e) = _cur(a);
        if (c < 2) return s;                                                     // empty
        if (c < 5) return _opSlot(_mk(a, pk, e, kind, true));                    // valid, current key
        if (c == 5) {                                                            // fails validation: tampered
            s = _opSlot(_mk(a, pk, e, 0, true));
            bytes memory sig = s.op.signature;
            sig[sig.length - 1] = bytes1(uint8(sig[sig.length - 1]) ^ 1);
            s.tag = 1;
            return s;
        }
        if (c < 8 || c == 14) {                                                  // an item signed earlier
            if (items.length == 0) return s;
            uint256 span = items.length < 12 ? items.length : 12;
            return _anySlot(items.length - 1 - (r >> 32) % span);
        }
        if (c == 8) { (pk, e) = _next(a); return _opSlot(_mk(a, pk, e, kind, true)); }   // presigned by the pending key
        if (c == 9) return _finSlot(a, false);
        if (c == 10) return _finSlot(a, true);
        if (c == 11) return _auxSlot(_mk(a, pk, e, kind, false), false);         // execute during validation
        if (c == 12) return _auxSlot(_mk(a, pk, e, kind, false), true);
        if (c == 13) { (pk, e) = _next(a); return _auxSlot(_mk(a, pk, e, 0, false), false); }
        return _finSlot((a + 1) % NA, false);
    }

    // ------------------------------------------------------------------ running and judging

    function _epochSum() internal view returns (uint256 s) {
        for (uint256 a; a < NA; ++a) s += accs[a].epoch();
    }

    /// Everything a handler action submits goes through ONE call of ep.seq: one transaction, in a campaign and in
    /// a fixed walk alike.
    function _run(R2BEntryPoint.Step[] memory st) internal {
        uint256 e0 = _epochSum();
        try ep.seq(st) returns (R2BEntryPoint.Res[][] memory r, bool[] memory oks) {
            for (uint256 i; i < st.length; ++i) {
                ++nBundles;
                if (oks[i]) _judge(st[i].slots, r[i]);
                else ++nRefusedBundles;
            }
        } catch {
            _flag("the model EntryPoint reverted");
        }
        if (_epochSum() != e0) ++nEpochMoveInTx;
        _settle();
    }

    function _run1(R2BEntryPoint.Slot[] memory s, bool strict) internal {
        R2BEntryPoint.Step[] memory st = new R2BEntryPoint.Step[](1);
        st[0] = R2BEntryPoint.Step(s, strict);
        _run(st);
    }

    /// Two handleOps in one transaction: s[0 .. cut) then s[cut ..).
    function _run2(R2BEntryPoint.Slot[] memory s, bool strict, uint256 cut) internal {
        R2BEntryPoint.Step[] memory st = new R2BEntryPoint.Step[](2);
        R2BEntryPoint.Slot[] memory x = new R2BEntryPoint.Slot[](cut);
        R2BEntryPoint.Slot[] memory y = new R2BEntryPoint.Slot[](s.length - cut);
        for (uint256 i; i < s.length; ++i) {
            if (i < cut) x[i] = s[i];
            else y[i - cut] = s[i];
        }
        (st[0], st[1]) = (R2BEntryPoint.Step(x, strict), R2BEntryPoint.Step(y, strict));
        ++nTwoBundles;
        _run(st);
    }

    function _judge(R2BEntryPoint.Slot[] memory s, R2BEntryPoint.Res[] memory r) internal {
        for (uint256 i; i < s.length; ++i) {
            if (s[i].kind == 0 || s[i].id == NEVER) continue;
            Item storage it = items[s[i].id];
            if (s[i].kind == 1) {
                if (r[i].vRan && !r[i].vReverted && uint160(r[i].vd) == 0) {
                    ++nValid;
                    if (s[i].tag == 1) _flag("a tampered UserOperation validated");
                    if (r[i].epochV != it.epoch) _flag("a UserOperation validated in an epoch it was not signed for");
                } else {
                    ++nInvalid;
                    if (s[i].tag == 1) ++nTampered;
                    if (r[i].vErr == PqAccount.StaleAuth.selector) ++nStaleVal;
                    if (r[i].vErr == PqAccount.Used.selector) ++nUsedVal;
                    if (!r[i].vReverted && r[i].vd == 1 && s[i].tag == 0) ++nBadSigVal;
                }
                if (r[i].xRan && r[i].xOk) {
                    ++nExecOk;
                    if (r[i].epochX != it.epoch)
                        _flag("R2-1: a UserOperation's call ran after the epoch it was signed in had ended");
                } else if (r[i].xRan && r[i].xErr == PqAccount.StaleAuth.selector) {
                    ++nStaleExec;
                }
            } else {
                _judgeDirect(it, r[i].vRan && !r[i].vReverted, r[i].vInner, r[i].epochV);
                if (r[i].vRan && !r[i].vReverted) ++nExecInValidation;
                _judgeDirect(it, r[i].xRan && r[i].xOk, r[i].xInner, r[i].epochX);
            }
        }
    }

    function _judgeDirect(Item storage it, bool landed, bool inner, uint256 epochBefore) internal {
        if (!landed) return;
        ++nDirectLanded;
        if (epochBefore != it.epoch) _flag("R2-1: an execute landed in an epoch it was not signed for");
        // kinds 2, 3, 8: a self-only call after (or for after) an epoch change; the signed call must fail
        if (it.kind == 2 || it.kind == 3 || it.kind == 8) {
            if (inner) _flag("R2-1: a self-only call succeeded after the epoch moved");
            else ++nSelfRefused;
        }
    }

    /// After every action: read what really took effect (probe marks, keys installed, epochs) and compare it with
    /// what was signed.
    function _settle() internal {
        uint256 n = probe.count();
        for (uint256 i = hitsSeen; i < n; ++i) {
            (uint256 id, uint256 e, address c) = probe.hits(i);
            Item storage it = items[id];
            ++nHits;
            if (c != address(accs[it.a])) _flag("a probe mark was not made by the item's account");
            if (e != it.expectAt) _flag("R2-1: a signed call ran in an epoch it was not signed for");
            if (++hitCount[id] > 1) _flag("a signed item took effect twice");
        }
        hitsSeen = n;
        for (uint256 a; a < NA; ++a) {
            PqAccount A = accs[a];
            uint256 e = A.epoch();
            uint256 be = A.backupEpoch();
            bytes32 root = A.root();
            if (e < lastEpoch[a] || be < lastBackupEpoch[a]) { _flag("an epoch went backwards"); continue; }
            uint256 installed;
            for (uint256 j = openRot.length; j > 0; --j) {
                RotKey storage k = rot[openRot[j - 1]];
                if (k.a != a) continue;
                bool gone;
                if (root == k.root || A.retired(k.root)) {
                    ++installed;
                    ++nRotInstalled;
                    if (k.popEpoch != k.signedEpoch + 1 || k.second)
                        _flag("R2-1: a rotate installed its key in an epoch it was not signed in");
                    else ++legitRotations[a];
                    gone = true;
                } else if (k.popEpoch <= e) {
                    gone = true;                                    // its proof of possession can no longer match
                }
                if (gone) {
                    openRot[j - 1] = openRot[openRot.length - 1];
                    openRot.pop();
                }
            }
            if (installed + (be - lastBackupEpoch[a]) != e - lastEpoch[a])
                _flag("an epoch moved without a finalized recovery or a rotate signed in that epoch");
            if (pkOf[root] == 0) _flag("the primary is a key nobody here made");
            (lastEpoch[a], lastBackupEpoch[a]) = (e, be);
        }
    }

    // ------------------------------------------------------------------ recovery plumbing

    function _recover(uint256 a, bool voidBackup) internal {
        PqAccount A = accs[a];
        if (A.pendingRoot() != 0 || A.backupRoot() == 0) return;
        uint256 leaf = A.backupNonce();
        uint256 be = A.backupEpoch() + 1;
        (bytes32 ppk, PqAccount.Key memory kp) = _newKey();
        PqAccount.Key memory kb;
        bytes memory nbPop;
        if (!voidBackup) {
            bytes32 bk;
            (bk, kb) = _newKey();
            nbPop = _proof(bk, A.popDigest(2, be, kb));
        }
        uint256 vu = block.timestamp + 1 hours;
        bytes memory proof = _proof(pkOf[A.backupRoot()], A.recoveryDigest(leaf, vu, kp, kb));
        try A.initiateRecovery(leaf, vu, kp, kb, proof, _proof(ppk, A.popDigest(1, be, kp)), nbPop) {
            ++nRecov;
        } catch {
            _flag("a valid recovery initiation reverted");
        }
    }

    /// A recovery of `a` that can be finalized now (started and warped if needed). False: no backup left.
    function _prepReady(uint256 a) internal returns (bool) {
        PqAccount A = accs[a];
        if (A.pendingRoot() == 0) _recover(a, false);
        if (A.pendingRoot() == 0) return false;
        if (block.timestamp < A.readyAt()) vm.warp(A.readyAt());
        return true;
    }

    // ------------------------------------------------------------------ actions

    /// Presign an item (current primary, or the pending recovery's key for the next epoch) and keep it for later.
    function sign(uint256 a, uint256 kind, bool aa, bool byPending) external {
        a %= NA;
        (bytes32 pk, uint256 e) = byPending ? _next(a) : _cur(a);
        _mk(a, pk, e, kind, aa);
    }

    /// Voiding the backup ends recoveries for that account for good: 1 in 8 of the requests only.
    function recover(uint256 a, bool voidBackup) external {
        _recover(a % NA, voidBackup && (a >> 8) % 8 == 0);
        _settle();
    }

    function ready(uint256 a) external {
        uint256 at = accs[a % NA].readyAt();
        if (at != 0 && block.timestamp < at) vm.warp(at);
    }

    /// finalizeRecovery in a transaction of its own: an epoch change between bundles.
    function finalize(uint256 a) external {
        a %= NA;
        PqAccount A = accs[a];
        bytes32 pr = A.pendingRoot();
        if (pr == 0) return;
        bool isReady = block.timestamp >= A.readyAt();
        try A.finalizeRecovery() {
            if (!isReady || A.root() != pr) _flag("finalize state");
            ++nFinal;
        } catch {
            if (isReady) _flag("a ready recovery could not be finalized");
        }
        _settle();
    }

    /// A rotate signed and landed alone by the current primary: an epoch change between bundles; must work.
    function rotateNow(uint256 a, bool aa) external {
        a %= NA;
        (bytes32 pk, uint256 e) = _cur(a);
        R2BEntryPoint.Slot[] memory s = new R2BEntryPoint.Slot[](1);
        s[0] = _anySlot(_mk(a, pk, e, 1, aa));
        _run1(s, true);
        if (accs[a].epoch() != e + 1 || pkOf[accs[a].root()] != lastRotPk) _flag("a valid rotate did not land");
    }

    /// One fresh mark item alone in a fresh transaction: must take effect (so the campaign is not vacuous).
    function solo(uint256 a, bool aa) external {
        a %= NA;
        (bytes32 pk, uint256 e) = _cur(a);
        uint256 id = _mk(a, pk, e, 0, aa);
        R2BEntryPoint.Slot[] memory s = new R2BEntryPoint.Slot[](1);
        s[0] = _anySlot(id);
        _run1(s, true);
        if (hitCount[id] != 1) _flag("a valid fresh operation did not take effect");
        ++nSolo;
    }

    /// An item signed under an OLDER epoch than the account's, alone: must not validate, land or take effect
    /// (_judge and _settle flag it if it does).
    function stale(uint256 i) external {
        uint256 n = items.length;
        if (n == 0) return;
        i %= n;
        for (uint256 k; k < 8 && k < n; ++k) {
            uint256 id = (i + k * 7919) % n;
            if (items[id].epoch >= accs[items[id].a].epoch()) continue;
            R2BEntryPoint.Slot[] memory s = new R2BEntryPoint.Slot[](1);
            s[0] = _anySlot(id);
            uint256 h0 = probe.count();
            _run1(s, false);
            if (probe.count() != h0) _flag("R2-1: an item from an old epoch took effect");
            ++nStaleTried;
            return;
        }
    }

    /// The plain mixed bundle [valid (account a), fails validation (tampered, a), empty, valid (other account)].
    /// Kept going: both valid ops take effect and the tampered one moves nothing. Strict: refused whole.
    function mixed(uint256 a, bool strict) external {
        a %= NA;
        uint256 b = (a + 1) % NA;
        (bytes32 pk, uint256 e) = _cur(a);
        (bytes32 pkb, uint256 eb) = _cur(b);
        R2BEntryPoint.Slot[] memory s = new R2BEntryPoint.Slot[](4);
        uint256 id0 = _mk(a, pk, e, 0, true);
        s[0] = _opSlot(id0);
        s[1] = _opSlot(_mk(a, pk, e, 0, true));
        bytes memory sig = s[1].op.signature;
        sig[sig.length - 1] = bytes1(uint8(sig[sig.length - 1]) ^ 1);
        s[1].tag = 1;
        uint256 id3 = _mk(b, pkb, eb, 0, true);
        s[3] = _opSlot(id3);
        (uint256 na, uint256 nb) = (accs[a].nonce(), accs[b].nonce());
        _run1(s, strict);
        if (strict) {
            if (hitCount[id0] != 0 || hitCount[id3] != 0 || accs[a].nonce() != na || accs[b].nonce() != nb)
                _flag("a refused bundle changed something");
        } else if (hitCount[id0] != 1 || hitCount[id3] != 1 || accs[a].nonce() != items[id0].leaf + 1
                   || accs[b].nonce() != items[id3].leaf + 1) {
            _flag("mixed bundle: the valid ops did not both take effect, or the tampered one moved the nonce");
        }
        ++nMixed;
    }

    /// A random bundle of 1 to 5 slots; sometimes with a recovery made ready first, sometimes cut into two
    /// handleOps of one transaction.
    function bundle(uint256 seed, bool strict) external {
        uint256 a0 = seed % NA;
        if ((seed >> 4) & 1 == 1) _prepReady(a0);
        uint256 n = 1 + (seed >> 8) % 5;
        R2BEntryPoint.Slot[] memory s = new R2BEntryPoint.Slot[](n);
        for (uint256 i; i < n; ++i) s[i] = _randSlot(uint256(keccak256(abi.encode(seed, i))), a0);
        if ((seed >> 16) % 4 == 3) _run2(s, strict, (seed >> 24) % (n + 1));
        else _run1(s, strict);
    }

    /// The family of shapes the reviews of the R2-1 fix probed (R2Review.t.sol, R2Review2.t.sol), drawn at random.
    function review(uint256 seed) external {
        uint256 mask;
        for (uint256 j; j < 4; ++j) if ((seed >> (24 + 2 * j)) & 3 != 0) mask |= 1 << j;   // each part: 3 in 4
        if ((seed >> 32) & 3 == 0) mask |= 16;
        shape(seed, seed >> 8, seed >> 12, seed >> 16, mask, (seed >> 36) & 1 == 0 ? 0 : seed >> 40, seed >> 20,
              (seed >> 22) & 1 == 1, seed >> 48);
    }

    /// Parts, all about account `a` at epoch e (canonical order T, F, G, N):
    ///   T  a UserOperation of the current primary (tKind: rotate for e + 2 / mark / cancel / finalize+rotate)
    ///   F  the epoch change, in another account's validation: variant 0 finalizeRecovery(); variant 1 the
    ///      account's own execute with a rotate signed by the current primary
    ///   G  in another account's validation: the account's execute signed by the NEW key for e + 1
    ///   N  a UserOperation of the NEW key for e + 1 (nKind: mark / rotate)
    ///   N' (mask bit 4) a second one
    /// mask picks the parts, perm != 0 shuffles them. pack: 0, 1 one handleOps; 2 two handleOps in one
    /// transaction, cut at `cut`; 3 the handleOps nested in an execute signed by the current primary.
    function shape(uint256 a, uint256 variant, uint256 tKind, uint256 nKind, uint256 mask, uint256 perm,
                   uint256 pack, bool strict, uint256 cut) public
    {
        a %= NA;
        variant %= 2;
        pack %= 4;
        if (variant == 0 && !_prepReady(a)) variant = 1;
        (bytes32 pk, uint256 e) = _cur(a);
        uint256 wrapLeaf = pack == 3 ? _leaf(a, e) : 0;          // below every inner leaf, as in R2Review2 _nested
        R2BEntryPoint.Slot[] memory s = new R2BEntryPoint.Slot[](5);
        uint256 n;
        if (mask & 1 != 0) s[n++] = _opSlot(_mk(a, pk, e, [uint256(2), 0, 5, 3][tKind % 4], true));
        bytes32 npk;
        if (variant == 0) {
            npk = pkOf[accs[a].pendingRoot()];
            if (mask & 2 != 0) s[n++] = _finSlot(a, false);
        } else {
            uint256 fid = _mk(a, pk, e, 1, false);
            npk = lastRotPk;
            if (mask & 2 != 0) s[n++] = _auxSlot(fid, false);
        }
        if (mask & 4 != 0) s[n++] = _auxSlot(_mk(a, npk, e + 1, 0, false), false);
        if (mask & 8 != 0) s[n++] = _opSlot(_mk(a, npk, e + 1, nKind % 2, true));
        if (mask & 16 != 0) s[n++] = _opSlot(_mk(a, npk, e + 1, 0, true));
        R2BEntryPoint.Slot[] memory t = new R2BEntryPoint.Slot[](n);
        for (uint256 i; i < n; ++i) t[i] = s[i];
        if (perm != 0) {
            for (uint256 i = n; i > 1; --i) {
                uint256 j = uint256(keccak256(abi.encode(perm, i))) % i;
                (t[i - 1], t[j]) = (t[j], t[i - 1]);
            }
        }
        ++nShapes;
        if (pack == 2) {
            _run2(t, strict, cut % (n + 1));
        } else if (pack == 3) {
            // handleOps nested in an execute of the current primary: only the probe and the state can tell
            uint256 id = items.length;
            items.push();
            Item storage it = items[id];
            (it.a, it.kind, it.epoch, it.expectAt, it.leaf) = (uint8(a), 99, e, NEVER, wrapLeaf);
            it.payload = _signDirect(a, pk, e, wrapLeaf, address(ep), abi.encodeCall(R2BEntryPoint.handle, (t, strict)),
                                     12_000_000);
            R2BEntryPoint.Slot[] memory w = new R2BEntryPoint.Slot[](1);
            w[0] = _auxSlot(id, false);
            ++nNested;
            _run1(w, false);
        } else {
            _run1(t, strict);
        }
    }
}

contract R2BundleInvariantTest {
    R2BHandler h;

    function setUp() public {
        h = new R2BHandler();
    }

    function targetContracts() public view returns (address[] memory t) {
        t = new address[](1);
        t[0] = address(h);
    }

    /// A, B (see the top of the file): nothing signed under one epoch took effect under another.
    function invariant_r2b_noCallAcrossEpochs() public view {
        require(bytes(h.bad()).length == 0, h.bad());
    }

    /// C: epoch = finalized recoveries + rotates that ran in the epoch they were signed in; the primary is a key
    /// made by the handler (a recovery's or such a rotate's).
    function invariant_r2b_epochMovesOnlyByCurrentAuth() public view {
        for (uint256 a; a < h.NA(); ++a) {
            PqAccount A = h.acc(a);
            require(A.epoch() == A.backupEpoch() + h.legitRotations(a), "epoch != finalizes + legit rotates");
            require(A.epoch() == h.lastEpoch(a) && A.backupEpoch() == h.lastBackupEpoch(a), "state moved unseen");
        }
    }

    function _ok() internal view {
        require(bytes(h.bad()).length == 0, h.bad());
    }

    event log_named_uint(string, uint256);

    /// Coverage of one run (forge test --mt invariant_r2b -vv prints the last run's numbers).
    function afterInvariant() public {
        emit log_named_uint("bundles", h.nBundles());
        emit log_named_uint("bundles refused whole (strict)", h.nRefusedBundles());
        emit log_named_uint("UserOps validated", h.nValid());
        emit log_named_uint("UserOps not validated", h.nInvalid());
        emit log_named_uint("  of them StaleAuth in validateUserOp", h.nStaleVal());
        emit log_named_uint("  of them Used", h.nUsedVal());
        emit log_named_uint("  of them tampered", h.nTampered());
        emit log_named_uint("  of them wrong key or epoch (returned 1)", h.nBadSigVal());
        emit log_named_uint("UserOp calls that ran", h.nExecOk());
        emit log_named_uint("UserOp calls refused StaleAuth in execute4337", h.nStaleExec());
        emit log_named_uint("executes landed from another op's slot", h.nDirectLanded());
        emit log_named_uint("  of them during the validation phase", h.nExecInValidation());
        emit log_named_uint("  of them with the self-only call refused", h.nSelfRefused());
        emit log_named_uint("probe marks", h.nHits());
        emit log_named_uint("transactions in which an epoch moved", h.nEpochMoveInTx());
        emit log_named_uint("rotate keys installed", h.nRotInstalled());
        emit log_named_uint("old-epoch items resubmitted", h.nStaleTried());
        emit log_named_uint("mixed bundles [valid, tampered, empty, valid]", h.nMixed());
        emit log_named_uint("review shapes", h.nShapes());
        emit log_named_uint("  nested in an execute", h.nNested());
        emit log_named_uint("two handleOps in one transaction", h.nTwoBundles());
        emit log_named_uint("recoveries started", h.nRecov());
        emit log_named_uint("epoch account 0", h.acc(0).epoch());
        emit log_named_uint("epoch account 1", h.acc(1).epoch());
    }

    // Fixed walks: each review shape once with its expected outcome, so the campaign's shapes are known to reach
    // the guard (a handler that silently built dead bundles would pass the invariants vacuously).
    // shape(a, variant, tKind, nKind, mask, perm, pack, strict, cut); mask bits: T 1, F 2, G 4, N 8, N' 16.

    /// R2Review: [T old-key rotate, F finalize in validation, N new key]. The real EntryPoint refuses the bundle.
    function test_walk_TFN_strict_bundle_refused() public {
        h.shape(0, 0, 0, 0, 11, 0, 0, true, 0);
        _ok();
        require(h.nRefusedBundles() == 1 && h.acc(0).epoch() == 0 && h.nRotInstalled() == 0, "TFN strict");
    }

    /// Same, EntryPoint that keeps going: N is refused in validation, T in execute4337; the recovery stands.
    function test_walk_TFN_lenient() public {
        h.shape(0, 0, 0, 0, 11, 0, 0, false, 0);
        _ok();
        require(h.nValid() == 1 && h.nStaleVal() == 1 && h.nStaleExec() == 1 && h.nExecOk() == 0
                && h.acc(0).epoch() == 1 && h.nRotInstalled() == 0, "TFN lenient");
    }

    /// R2Review2 Q1a: [T, F, G = the account's execute by the new key during validation]. G runs, T is refused.
    function test_walk_TFG_execute_in_validation() public {
        h.shape(0, 0, 0, 0, 7, 0, 0, true, 0);
        _ok();
        require(h.nRefusedBundles() == 0 && h.nExecInValidation() == 1 && h.nHits() == 1 && h.nStaleExec() == 1
                && h.acc(0).epoch() == 1 && h.nRotInstalled() == 0, "TFG");
    }

    /// R2Review2 Q1a': [T, F, G, N]: execute restored the old auth, so N is still refused (bundle refused).
    function test_walk_TFGN() public {
        h.shape(0, 0, 0, 0, 15, 0, 0, true, 0);
        _ok();
        require(h.nRefusedBundles() == 1 && h.acc(0).epoch() == 0, "TFGN strict");
        h.shape(0, 0, 0, 0, 15, 0, 0, false, 0);
        _ok();
        require(h.nExecInValidation() == 1 && h.nStaleVal() == 1 && h.nStaleExec() == 1 && h.nHits() == 1
                && h.acc(0).epoch() == 1 && h.nRotInstalled() == 0, "TFGN lenient");
    }

    /// The epoch change is a ROTATE run by the account's execute inside another op's validation; T is a mark.
    function test_walk_rotate_in_validation() public {
        h.shape(1, 1, 1, 0, 15, 0, 0, false, 0);
        _ok();
        require(h.nExecInValidation() == 2 && h.nRotInstalled() == 1 && h.legitRotations(1) == 1
                && h.nStaleVal() == 1 && h.nStaleExec() == 1 && h.nHits() == 1 && h.acc(1).epoch() == 1, "rotate");
    }

    /// R2Review2 Q1b: the handleOps nested in an execute of the old key.
    function test_walk_nested_in_old_key_execute() public {
        h.shape(0, 0, 0, 0, 15, 0, 3, false, 0);
        _ok();
        require(h.nNested() == 1 && h.nDirectLanded() == 1 && h.nHits() == 1 && h.acc(0).epoch() == 1
                && h.nRotInstalled() == 0, "nested");
    }

    /// R2Review2 Q2: two handleOps in one transaction, [T, F] then [N]: N is refused in that transaction (the
    /// documented availability cost), and works alone in the next one.
    function test_walk_two_handleOps_one_tx() public {
        h.shape(0, 0, 1, 0, 11, 0, 2, false, 2);
        _ok();
        require(h.nTwoBundles() == 1 && h.nStaleVal() == 1 && h.nStaleExec() == 1 && h.nExecOk() == 0
                && h.acc(0).epoch() == 1, "two handleOps");
        h.solo(0, true);
        _ok();
        require(h.nExecOk() == 1, "next transaction");
    }

    /// [valid, fails validation, empty, valid on the other account], kept going and strict, before and after an
    /// epoch change of each kind between the bundles.
    function test_walk_mixed_bundle() public {
        h.mixed(0, false);
        _ok();
        require(h.nValid() == 2 && h.nTampered() == 1 && h.nExecOk() == 2 && h.nHits() == 2, "mixed, kept going");
        h.mixed(1, true);
        _ok();
        require(h.nRefusedBundles() == 1 && h.nHits() == 2, "mixed, strict");
        h.rotateNow(0, true);                              // epoch change between bundles: rotate
        h.recover(1, false);
        h.ready(1);
        h.finalize(1);                                     // ... and a finalized recovery
        h.mixed(0, false);
        _ok();
        require(h.nValid() == 5 && h.nTampered() == 2 && h.nHits() == 4 && h.nMixed() == 3
                && h.acc(0).epoch() == 1 && h.acc(1).epoch() == 1, "mixed after epoch changes");
    }

    /// Controls: an honest bundle [F, N, N'] runs under the new key; T alone (mark) runs; old items stay dead.
    function test_walk_controls() public {
        h.shape(0, 0, 0, 0, 26, 0, 0, true, 0);            // [F, N mark, N' mark]
        _ok();
        require(h.nExecOk() == 2 && h.nHits() == 2 && h.acc(0).epoch() == 1, "honest new-key bundle");
        h.shape(1, 1, 1, 0, 1, 0, 0, true, 0);             // T alone: a mark by the current key
        _ok();
        require(h.nExecOk() == 3 && h.nHits() == 3, "T alone");
        h.sign(0, 0, true, false);
        h.sign(0, 2, false, false);
        h.rotateNow(0, false);
        h.rotateNow(0, true);
        uint256 n = h.itemCount();
        for (uint256 i; i < n; ++i) h.stale(i);
        _ok();
        require(h.nStaleTried() == n && h.acc(0).epoch() == 3 && h.legitRotations(0) == 2, "stale items");
    }

    /// Every item kind once through each path, and random bundles, on fixed seeds.
    function test_walk_kinds_and_bundles() public {
        for (uint256 k; k < 9; ++k) {
            h.sign(k % 2, k, k % 3 == 0, false);
            h.recover(k % 2, false);
            h.ready(k % 2);
            h.bundle(uint256(keccak256(abi.encode("r2b walk", k))), k % 2 == 0);
            h.review(uint256(keccak256(abi.encode("r2b review", k))));
            h.solo(k, k % 2 == 1);
        }
        h.finalize(0);
        h.finalize(1);
        _ok();
        require(h.nSolo() == 9 && h.nShapes() == 9 && h.nBundles() >= 27, "walk");
    }
}
