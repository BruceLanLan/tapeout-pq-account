// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../../src/WotsAccount.sol";
import "./TestWots.sol";

interface VmA {
    function warp(uint256) external;
    function deal(address, uint256) external;
}

/// Records every call it receives; can return a lot of data (return-bomb probe).
contract Sink {
    uint256 public calls;
    uint256 public bomb;      // bytes to return

    function setBomb(uint256 n) external { bomb = n; }

    fallback() external payable {
        ++calls;
        uint256 n = bomb;
        assembly { return(0, n) }
    }
}

/// Stateful fuzz handler: random sequences of signed operations, replays, tampering, rotation and backup recovery.
/// Any property violation is recorded in `bad` (checked by the invariants) instead of reverting.
contract Handler {
    using TestWots for TestWots.Key;

    VmA constant vm = VmA(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 constant H = 3;
    uint256 constant BH = 3;

    WotsAccount public acc;
    Sink public sink;

    // keys kept as (seed, skSeed); trees rebuilt on demand (small H)
    bytes32 public pSeed; bytes32 public pSk;
    bytes32 public bSeed; bytes32 public bSk;
    bytes32 public npSeed; bytes32 public npSk; bytes32 public nbSeed; bytes32 public nbSk; bool public nbVoid;
    uint256 public counter;

    struct Op {
        uint256 epoch; uint256 leaf; uint256 validUntil; uint256 maxNonce; address target; uint256 value;
        uint256 callGas; bytes data; uint256 salt; bytes32[] sig; bytes32[] auth;
    }
    Op[] public landedOps;
    mapping(bytes32 => bool) public spent;     // keccak(epoch, leaf) of every landed primary operation
    uint256 public lastNonce; uint256 public lastEpoch;

    string public bad;                         // first violation seen ("" = none)
    uint256 public nExec; uint256 public nReplay; uint256 public nForge; uint256 public nRecov; uint256 public nFinal;
    uint256 public nVeto; uint256 public nRotate;

    constructor() {
        sink = new Sink();
        (pSeed, pSk) = _fresh();
        (bSeed, bSk) = _fresh();
        TestWots.Key memory p = _key(pSeed, pSk, H);
        TestWots.Key memory b = _key(bSeed, bSk, BH);
        acc = new WotsAccount(p.root(), pSeed, H, b.root(), bSeed, BH, 3 days, address(0));
        vm.deal(address(acc), 100 ether);
    }

    function _fresh() internal returns (bytes32 s, bytes32 k) {
        ++counter;
        s = keccak256(abi.encode("seed", counter));
        k = keccak256(abi.encode("sk", counter));
    }

    function _key(bytes32 s, bytes32 k, uint256 h) internal pure returns (TestWots.Key memory) {
        return TestWots.keygen(s, k, h);
    }

    function _flag(string memory why) internal {
        if (bytes(bad).length == 0) bad = why;
    }

    function _checkNonce() internal {
        uint256 e = acc.epoch();
        uint256 n = acc.nonce();
        if (e == lastEpoch && n < lastNonce) _flag("nonce went backwards within an epoch");
        lastEpoch = e;
        lastNonce = n;
    }

    // ------------------------------------------------------------------ signed primary operations

    function _signOp(TestWots.Key memory p, uint256 leaf, uint256 maxNonce, address target, uint256 value,
                     bytes memory data) internal view returns (Op memory o)
    {
        o.epoch = acc.epoch();
        o.leaf = leaf;
        o.validUntil = block.timestamp + 1 hours;
        o.maxNonce = maxNonce;
        o.target = target;
        o.value = value;
        o.callGas = 200_000;
        o.data = data;
        bytes32 m = acc.digest(leaf, o.validUntil, maxNonce, target, value, o.callGas, data);
        (o.salt, o.sig) = p.sign(leaf, m);
        o.auth = p.auth(leaf);
    }

    function _submit(Op memory o) internal returns (bool landed, bool ok) {
        try acc.execute{gas: 5_000_000}(o.leaf, o.validUntil, o.maxNonce, o.target, o.value, o.callGas, o.data,
                                       o.salt, o.sig, o.auth) returns (bool r) {
            return (true, r);
        } catch {
            return (false, false);
        }
    }

    function _land(Op memory o) internal returns (bool landed, bool ok) {
        (landed, ok) = _submit(o);
        if (landed) {
            bytes32 id = keccak256(abi.encode(o.epoch, o.leaf));
            if (spent[id]) _flag("a leaf landed twice in one epoch");
            spent[id] = true;
            if (acc.epoch() == o.epoch && acc.nonce() != o.leaf + 1) _flag("nonce != leaf + 1 after landing");
            landedOps.push(o);
            ++nExec;
        }
        _checkNonce();
    }

    /// A normal operation on leaf nonce + skip (skip-ahead allowed).
    function execute(uint256 skip, uint256 value) external {
        uint256 leaf = acc.nonce() + (skip % 3);
        if (leaf >= (1 << H)) return;
        TestWots.Key memory p = _key(pSeed, pSk, H);
        Op memory o = _signOp(p, leaf, leaf, address(sink), value % 1 ether, abi.encodeWithSignature("ping()"));
        (bool landed, ) = _land(o);
        if (!landed) _flag("a valid fresh operation did not land");
    }

    /// Re-submit an operation that already landed: must never land again.
    function replay(uint256 i) external {
        if (landedOps.length == 0) return;
        Op memory o = landedOps[i % landedOps.length];
        (bool landed, ) = _submit(o);
        if (landed) _flag("replay landed");
        ++nReplay;
    }

    /// Sign a fresh operation, tamper with one field or bit, submit: must never land. The untampered op is dropped.
    function forge(uint256 which, uint256 bit) external {
        uint256 leaf = acc.nonce();
        if (leaf >= (1 << H)) return;
        TestWots.Key memory p = _key(pSeed, pSk, H);
        Op memory o = _signOp(p, leaf, leaf, address(sink), 1, abi.encodeWithSignature("ping()"));
        uint256 k = which % 9;
        if (k == 0) o.sig[bit % 64] ^= bytes32(uint256(1) << (bit % 256));
        else if (k == 1) o.auth[bit % H] ^= bytes32(uint256(1) << (bit % 256));
        else if (k == 2) o.salt ^= uint256(1) << (bit % 256);
        else if (k == 3) o.value += 1 + (bit % 1000);
        else if (k == 4) o.target = address(uint160(o.target) ^ uint160(1 << (bit % 160)));
        else if (k == 5) o.callGas += 1 + (bit % 1000);
        else if (k == 6) o.data = abi.encodeWithSignature("pong()");
        else if (k == 7) o.validUntil += 1 + (bit % 1000);
        else {
            // same signature presented for the next leaf
            if (leaf + 1 >= (1 << H)) return;
            o.leaf = leaf + 1;
            o.maxNonce = leaf + 1;
            o.auth = p.auth(leaf + 1);
        }
        (bool landed, ) = _submit(o);
        if (landed) _flag("tampered operation landed");
        ++nForge;
        _checkNonce();
    }

    /// Cancel an unlanded signed operation by landing a later leaf, then try the cancelled one.
    function skipCancel() external {
        uint256 n = acc.nonce();
        if (n + 1 >= (1 << H)) return;
        TestWots.Key memory p = _key(pSeed, pSk, H);
        Op memory a = _signOp(p, n, n, address(sink), 0, abi.encodeWithSignature("a()"));
        Op memory b = _signOp(p, n + 1, n + 1, address(sink), 0, abi.encodeWithSignature("b()"));
        (bool lb, ) = _land(b);
        if (!lb) _flag("skip-ahead leaf did not land");
        (bool la, ) = _submit(a);
        if (la) _flag("cancelled (skipped) operation landed");
    }

    function warp(uint256 dt) external {
        vm.warp(block.timestamp + (dt % 12 days));
    }

    // ------------------------------------------------------------------ rotation

    function _pop(uint256 kind, uint256 ep, bytes32 s, bytes32 k) internal view returns (WotsAccount.Proof memory pr, bytes32 r) {
        TestWots.Key memory nk = _key(s, k, H);
        r = nk.root();
        bytes32 m = acc.popDigest(kind, ep, r, s);
        (pr.salt, pr.sig) = nk.sign(0, m);
        pr.auth = nk.auth(0);
    }

    function rotate() external {
        uint256 leaf = acc.nonce();
        if (leaf >= (1 << H)) return;
        (bytes32 s, bytes32 k) = _fresh();
        (WotsAccount.Proof memory pr, bytes32 r) = _pop(0, acc.epoch() + 1, s, k);
        TestWots.Key memory p = _key(pSeed, pSk, H);
        Op memory o = _signOp(p, leaf, leaf, address(acc), 0, abi.encodeCall(WotsAccount.rotate, (r, s, pr)));
        (bool landed, bool ok) = _land(o);
        if (!landed) _flag("rotate op did not land");
        if (ok) {
            if (acc.root() != r || acc.nonce() != 1) _flag("rotate did not install the new tree");
            (pSeed, pSk) = (s, k);
            lastNonce = 1;
            lastEpoch = acc.epoch();
            ++nRotate;
        }
    }

    // ------------------------------------------------------------------ backup recovery

    function initiateRecovery(bool voidBackup) external {
        if (acc.pendingRoot() != 0 || acc.backupRoot() == 0) return;
        uint256 leaf = acc.backupNonce();
        if (leaf >= (1 << BH)) return;
        (bytes32 s, bytes32 k) = _fresh();
        (WotsAccount.Proof memory pr, bytes32 r) = _pop(1, acc.backupEpoch() + 1, s, k);
        (bytes32 bs, bytes32 bk) = _fresh();
        bytes32 br = voidBackup ? bytes32(0) : _key(bs, bk, BH).root();
        uint256 vu = block.timestamp + 1 hours;
        bytes32 m = acc.recoveryDigest(leaf, vu, r, s, br, voidBackup ? bytes32(0) : bs);
        TestWots.Key memory b = _key(bSeed, bSk, BH);
        (uint256 salt, bytes32[] memory sig) = b.sign(leaf, m);
        uint8 vBefore = acc.vetoes();
        try acc.initiateRecovery(leaf, vu, r, s, br, voidBackup ? bytes32(0) : bs, salt, sig, b.auth(leaf), pr) {
            (npSeed, npSk, nbSeed, nbSk, nbVoid) = (s, k, bs, bk, voidBackup);
            if (acc.escalated() != (vBefore >= 2)) _flag("escalation flag wrong");
            ++nRecov;
        } catch {
            _flag("valid recovery initiation reverted");
        }
    }

    function veto() external {
        if (acc.pendingRoot() == 0) return;
        uint256 leaf = acc.nonce();
        if (leaf >= (1 << H)) return;
        bool esc = acc.escalated();
        uint8 v = acc.vetoes();
        TestWots.Key memory p = _key(pSeed, pSk, H);
        Op memory o = _signOp(p, leaf, leaf, address(acc), 0, abi.encodeCall(WotsAccount.cancelRecovery, ()));
        (bool landed, bool ok) = _land(o);
        if (!landed) _flag("veto op did not land");
        if (esc && ok) _flag("escalated recovery was vetoed");
        if (!esc && !ok) _flag("vetoable recovery could not be vetoed");
        if (ok) {
            if (acc.vetoes() != v + 1 || acc.pendingRoot() != 0) _flag("veto bookkeeping");
            ++nVeto;
        }
    }

    function finalize() external {
        bytes32 pr = acc.pendingRoot();
        if (pr == 0) return;
        bool ready = block.timestamp >= acc.readyAt();
        try acc.finalizeRecovery() {
            if (!ready) _flag("finalized before readyAt");
            if (acc.root() != pr || acc.nonce() != 1 || acc.vetoes() != 0) _flag("finalize state");
            (pSeed, pSk) = (npSeed, npSk);
            if (nbVoid) { bSeed = 0; bSk = 0; } else { (bSeed, bSk) = (nbSeed, nbSk); }
            lastNonce = 1;
            lastEpoch = acc.epoch();
            ++nFinal;
        } catch {
            if (ready) _flag("ready recovery could not be finalized");
        }
    }

    /// Re-submit a landed operation from an earlier epoch after rotation/recovery: must not land.
    function crossEpochReplay(uint256 i) external {
        if (landedOps.length == 0) return;
        Op memory o = landedOps[i % landedOps.length];
        if (o.epoch == acc.epoch()) return;
        (bool landed, ) = _submit(o);
        if (landed) _flag("operation from an old epoch landed");
    }
}

contract WotsInvariantTest {
    Handler h;

    function setUp() public {
        h = new Handler();
    }

    function targetContracts() public view returns (address[] memory t) {
        t = new address[](1);
        t[0] = address(h);
    }

    function invariant_noViolation() public view {
        require(bytes(h.bad()).length == 0, h.bad());
    }

    function invariant_stateShape() public view {
        WotsAccount a = h.acc();
        require(a.root() != 0, "root 0");
        require(a.vetoes() <= a.MAX_VETOES(), "vetoes > max");
        require(a.nonce() <= (1 << a.H()), "nonce past tree");
        if (a.pendingRoot() != 0) {
            require(a.readyAt() != 0, "pending without readyAt");
            require(a.pendingRoot() != a.root(), "pending == root");
        } else {
            require(a.readyAt() == 0 && !a.escalated() && a.pendingBackupRoot() == 0, "stale pending fields");
        }
        if (a.escalated()) require(a.vetoes() >= a.MAX_VETOES(), "escalated without vetoes");
        if (a.backupRoot() != 0) require(a.backupRoot() != a.root(), "backup == root");
    }

    /// Reached at the end of every run: shows how much of the state machine the fuzzer exercised.
    function afterInvariant() public view {
        // no assertion; counters are inspected with -vv / forge test --mt
    }
}
