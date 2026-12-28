// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../../src/PqAccount.sol";
import "./TestWots.sol";
import {InvVerifier, InvSink} from "./PqInvariantV6.t.sol";

// Stateless fuzz of PqAccount (v6), 2026-12-09: proof parsing, field binding, the 4337 caps and the maxNonce rule.
// The primary is an external-verifier key (cheap to sign in the EVM, so every run signs a fresh operation); a second
// account with an inline WOTS primary takes the random-proof fuzz. Properties: docs/audit/THREAT-MODEL.md §3b.

interface VmF {
    function warp(uint256) external;
    function deal(address, uint256) external;
    function expectRevert() external;
    function assume(bool) external;
}

contract PqFuzzV6Test {
    using TestWots for TestWots.Key;

    VmF constant vm = VmF(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 constant H = 3;
    bytes32 constant PK = keccak256("fuzz pk");

    PqAccount ext;     // external-verifier primary; entryPoint = this test
    PqAccount wots;    // inline WOTS primary
    InvVerifier ver;
    InvSink sink;

    function setUp() public {
        ver = new InvVerifier();
        sink = new InvSink();
        TestWots.Key memory b = TestWots.keygen(keccak256("b"), keccak256("bk"), 3);
        PqAccount.Key memory bk = PqAccount.Key(address(0), b.root(), keccak256("b"));
        ext = new PqAccount(PqAccount.Key(address(ver), keccak256(abi.encodePacked(address(ver), PK)), 0), H, bk, 3,
                            3 days, address(this));
        TestWots.Key memory p = TestWots.keygen(keccak256("p"), keccak256("pk"), H);
        wots = new PqAccount(PqAccount.Key(address(0), p.root(), keccak256("p")), H, bk, 3, 3 days, address(this));
        vm.deal(address(ext), 10 ether);
        vm.deal(address(wots), 10 ether);
        vm.warp(1_000_000);
        wVu = block.timestamp + 1 hours;
        (uint256 salt, bytes32[] memory sig) = p.sign(0, wots.digest(0, wVu, 0, address(sink), 0, 50_000, ""));
        wProof = abi.encodePacked(salt, sig, p.auth(0));
    }

    bytes wProof;      // a valid WOTS proof for leaf 0 of `wots`
    uint256 wVu;

    /// A valid WOTS proof with any one byte changed never lands; unchanged, it does.
    function testFuzz_wotsProofOneByte(uint256 pos, uint8 x) public {
        vm.assume(x != 0);
        bytes memory pr = wProof;
        pos = pos % pr.length;
        pr[pos] = bytes1(uint8(pr[pos]) ^ x);
        require(!_lands(wots, 0, wVu, 0, address(sink), 0, 50_000, "", pr) && wots.nonce() == 0,
                "a WOTS proof with one byte changed landed");
        require(_lands(wots, 0, wVu, 0, address(sink), 0, 50_000, "", wProof) && wots.nonce() == 1,
                "the valid WOTS proof did not land");
    }

    function _proof(bytes32 m) internal pure returns (bytes memory) {
        return abi.encodePacked(uint16(32), PK, keccak256(abi.encodePacked(PK, m)));
    }

    function _lands(PqAccount a, uint256 leaf, uint256 vu, uint256 mn, address t, uint256 v, uint256 cg,
                    bytes memory d, bytes memory proof) internal returns (bool) {
        try a.execute(leaf, vu, mn, t, v, cg, d, proof) returns (bool) { return true; } catch { return false; }
    }

    /// Random proof bytes on a WOTS primary never land and never move the nonce.
    function testFuzz_randomProofWots(bytes calldata proof, uint256 leaf) public {
        leaf = leaf % 8;
        bool l = _lands(wots, leaf, block.timestamp + 1, leaf, address(sink), 0, 50_000, "", proof);
        require(!l && wots.nonce() == 0, "a random proof landed on the WOTS account");
    }

    /// Random external proofs (any pk length, any pk, any sig) never land, except the one correct signature.
    function testFuzz_randomProofExternal(uint16 pkLen, bytes calldata body, uint256 leaf) public {
        leaf = leaf % 1000;
        bytes memory proof = abi.encodePacked(pkLen, body);
        bytes32 m = ext.digest(leaf, block.timestamp + 1, leaf, address(sink), 0, 50_000, "");
        vm.assume(keccak256(proof) != keccak256(_proof(m)));
        bool l = _lands(ext, leaf, block.timestamp + 1, leaf, address(sink), 0, 50_000, "", proof);
        require(!l && ext.nonce() == 0, "a random external proof landed");
    }

    /// Sign one operation, change exactly one signed field by a random amount: it never lands; the original does.
    function testFuzz_eachFieldIsBound(uint8 which, uint256 delta, uint256 leaf) public {
        leaf = leaf % 1000;
        delta = 1 + delta % 1e18;
        uint256 vu = block.timestamp + 1 hours;
        address t = address(sink);
        uint256 v = 1;
        uint256 cg = 60_000;
        bytes memory d = abi.encodeWithSignature("x()");
        bytes memory proof = _proof(ext.digest(leaf, vu, leaf, t, v, cg, d));
        uint256 k = which % 7;
        uint256 l2 = leaf;
        uint256 vu2 = vu;
        uint256 mn2 = leaf;
        address t2 = t;
        uint256 v2 = v;
        uint256 cg2 = cg;
        bytes memory d2 = d;
        if (k == 0) l2 = leaf + 1 + delta % 1000;
        else if (k == 1) vu2 = vu + 1 + delta % 1e9;
        else if (k == 2) mn2 = leaf + delta;
        else if (k == 3) t2 = address(uint160(t) ^ uint160(1 + delta % type(uint160).max));
        else if (k == 4) v2 = v + 1 + delta % 1 ether;
        else if (k == 5) cg2 = cg + 1 + delta % 1_000_000;
        else d2 = abi.encodePacked(d, bytes1(uint8(delta)));
        require(!_lands(ext, l2, vu2, mn2, t2, v2, cg2, d2, proof), "an operation with a changed field landed");
        require(ext.nonce() == 0, "a refused operation moved the nonce");
        require(_lands(ext, leaf, vu, leaf, t, v, cg, d, proof), "the original operation did not land");
        require(!_lands(ext, leaf, vu, leaf, t, v, cg, d, proof), "the original operation landed twice");
    }

    /// maxNonce: an operation lands only while nonce <= maxNonce and leaf >= nonce.
    function testFuzz_maxNonceRule(uint256 first, uint256 leaf, uint256 mn) public {
        first = first % 50;
        leaf = leaf % 60;
        mn = mn % 60;
        if (first > 0) {
            bytes memory p0 = _proof(ext.digest(first, block.timestamp + 1, first, address(sink), 0, 50_000, ""));
            require(_lands(ext, first, block.timestamp + 1, first, address(sink), 0, 50_000, "", p0), "setup");
        }
        uint256 n = ext.nonce();
        bytes memory p = _proof(ext.digest(leaf, block.timestamp + 1, mn, address(sink), 0, 50_000, ""));
        bool l = _lands(ext, leaf, block.timestamp + 1, mn, address(sink), 0, 50_000, "", p);
        require(l == (leaf >= n && n <= mn), "maxNonce / used rule");
    }

    /// The digests, recomputed here field by field: a field dropped from a digest in the contract fails this.
    function testFuzz_goldenDigests(uint256 leaf, uint256 vu, uint256 mn, address t, uint256 v, uint256 cg,
                                    bytes calldata d, bytes32 caps, uint256 pvgCap, bytes32 fcap, uint256 kind) public view {
        PqAccount.Key memory k = PqAccount.Key(t, bytes32(v), bytes32(cg));
        PqAccount.Key memory nb = PqAccount.Key(address(uint160(mn)), caps, fcap);
        require(ext.digest(leaf, vu, mn, t, v, cg, d) == keccak256(abi.encode("TAPEOUT-PQ-EXEC-v6", block.chainid,
                address(ext), ext.verifier(), ext.epoch(), leaf, vu, mn, t, v, cg, keccak256(d))), "exec digest");
        require(ext.userOpDigest(leaf, vu, mn, caps, pvgCap, fcap, d) == keccak256(abi.encode("TAPEOUT-PQ-4337-v6",
                block.chainid, ext.entryPoint(), address(ext), ext.verifier(), ext.epoch(), leaf, vu, mn, caps, pvgCap,
                fcap, keccak256(d))), "4337 digest");
        require(ext.recoveryDigest(leaf, vu, k, nb) == keccak256(abi.encode("TAPEOUT-PQ-RECOVER-v6", block.chainid,
                address(ext), ext.backupVerifier(), ext.backupEpoch(), leaf, vu, k.verifier, k.root, k.pubSeed,
                nb.verifier, nb.root, nb.pubSeed)), "recovery digest");
        require(ext.popDigest(kind, leaf, k) == keccak256(abi.encode("TAPEOUT-PQ-POP-v6", kind, block.chainid,
                address(ext), leaf, k.verifier, k.root, k.pubSeed)), "pop digest");
    }

    /// The right pk (so the root check passes and the verifier is really called) with a random signature / tail.
    function testFuzz_rightPkRandomSig(bytes calldata sig, uint256 leaf) public {
        leaf = leaf % 1000;
        bytes32 m = ext.digest(leaf, block.timestamp + 1, leaf, address(sink), 0, 50_000, "");
        bytes memory proof = abi.encodePacked(uint16(32), PK, sig);
        vm.assume(keccak256(proof) != keccak256(_proof(m)));
        require(!_lands(ext, leaf, block.timestamp + 1, leaf, address(sink), 0, 50_000, "", proof) && ext.nonce() == 0,
                "a wrong signature under the right pk landed");
    }

    /// A pk that is NOT the committed one, with a signature that its verifier accepts: the root binding refuses it.
    function testFuzz_otherPkValidSig(bytes32 pk, uint256 leaf) public {
        vm.assume(pk != PK);
        leaf = leaf % 1000;
        bytes32 m = ext.digest(leaf, block.timestamp + 1, leaf, address(sink), 0, 50_000, "");
        bytes memory proof = abi.encodePacked(uint16(32), pk, keccak256(abi.encodePacked(pk, m)));
        require(!_lands(ext, leaf, block.timestamp + 1, leaf, address(sink), 0, 50_000, "", proof) && ext.nonce() == 0,
                "a signature under another pk landed");
    }

    /// callGas above MAX_CALL_GAS is refused with GasCap on both paths (not merely by running out of gas).
    function testFuzz_gasCap(uint256 cg) public {
        cg = 30_000_001 + cg % 1e12;
        bytes memory proof = _proof(ext.digest(0, block.timestamp + 1, 0, address(sink), 0, cg, ""));
        try ext.execute(0, block.timestamp + 1, 0, address(sink), 0, cg, "", proof) returns (bool) {
            revert("callGas above the cap landed");
        } catch (bytes memory why) { require(bytes4(why) == PqAccount.GasCap.selector, "direct: not GasCap"); }
        bytes memory cd = abi.encodeCall(PqAccount.execute4337, (address(sink), 0, cg, bytes("")));
        bytes32 caps = bytes32((uint256(500_000) << 128) | type(uint128).max);
        uint256 vu = block.timestamp + 1 hours;
        bytes memory pr = _proof(ext.userOpDigest(0, vu, 0, caps, 80_000, bytes32(0), cd));
        PqAccount.PackedUserOperation memory op = PqAccount.PackedUserOperation(address(ext), 0, "", cd, caps, 0,
            bytes32(0), "", abi.encodePacked(vu, uint256(0), caps, uint256(80_000), bytes32(0), pr));
        try ext.validateUserOp(op, bytes32(0), 0) returns (uint256) {
            revert("4337: callGas above the cap validated");
        } catch (bytes memory why) { require(bytes4(why) == PqAccount.GasCap.selector, "4337: not GasCap"); }
    }

    /// execute4337 reverts CallFailed when the inner call fails (the EntryPoint then reports the failure).
    /// (R2-1: execute4337 runs only after a validation in the same transaction; this test is ext's EntryPoint, and
    /// foundry's isolate mode makes each top-level call its own transaction, hence one external self-call.)
    function test_execute4337_bubblesFailure() public {
        this.validateThenExecute4337();
    }

    function validateThenExecute4337() external {
        require(msg.sender == address(this), "self");
        bytes memory cd = abi.encodeCall(PqAccount.execute4337, (address(wots), 0, 100_000,
                                                                 abi.encodeCall(PqAccount.finalizeRecovery, ())));
        bytes32 caps = bytes32((uint256(500_000) << 128) | 400_000);
        uint256 vu = block.timestamp + 1 hours;
        bytes memory pr = _proof(ext.userOpDigest(0, vu, 0, caps, 80_000, bytes32(0), cd));
        PqAccount.PackedUserOperation memory op = PqAccount.PackedUserOperation(address(ext), 0, "", cd, caps, 0,
            bytes32(0), "", abi.encodePacked(vu, uint256(0), caps, uint256(80_000), bytes32(0), pr));
        require(ext.validateUserOp(op, bytes32(0), 0) == vu << 160, "validated");
        try ext.execute4337(address(wots), 0, 100_000, abi.encodeCall(PqAccount.finalizeRecovery, ())) {
            revert("a failed inner call was swallowed");
        } catch (bytes memory why) { require(bytes4(why) == PqAccount.CallFailed.selector, "not CallFailed"); }
    }

    /// Constructor rules: distinct roots, distinct WOTS seeds, delay inside [MIN, MAX].
    function test_constructorRules() public {
        PqAccount.Key memory a = PqAccount.Key(address(0), keccak256("ra"), keccak256("sa"));
        PqAccount.Key memory b = PqAccount.Key(address(0), keccak256("rb"), keccak256("sb"));
        new PqAccount(a, 3, b, 3, 3 days, address(this));                                  // control
        try new PqAccount(a, 3, PqAccount.Key(address(0), a.root, b.pubSeed), 3, 3 days, address(this)) { revert("same root"); } catch {}
        try new PqAccount(a, 3, PqAccount.Key(address(0), b.root, a.pubSeed), 3, 3 days, address(this)) { revert("same seed"); } catch {}
        try new PqAccount(a, 3, b, 3, 3 days - 1, address(this)) { revert("delay below MIN"); } catch {}
        try new PqAccount(a, 3, b, 3, 90 days + 1, address(this)) { revert("delay above MAX"); } catch {}
    }

    /// rotate refuses the EntryPoint as a verifier even when it answers like a live verifier (constructor aside).
    function test_rotateRefusesEntryPointAsVerifier() public {
        InvVerifier ep = new InvVerifier();
        TestWots.Key memory b = TestWots.keygen(keccak256("b"), keccak256("bk"), 3);
        PqAccount a = new PqAccount(PqAccount.Key(address(ver), keccak256(abi.encodePacked(address(ver), PK)), 0), H,
                                    PqAccount.Key(address(0), b.root(), keccak256("b")), 3, 3 days, address(ep));
        bytes32 pk2 = keccak256("pk2");
        PqAccount.Key memory nk = PqAccount.Key(address(ep), keccak256(abi.encodePacked(address(ep), pk2)), 0);
        bytes memory pop = abi.encodePacked(uint16(32), pk2, keccak256(abi.encodePacked(pk2, a.popDigest(0, 1, nk))));
        bytes memory d = abi.encodeCall(PqAccount.rotate, (nk, pop));
        bytes32 m = a.digest(0, block.timestamp + 1, 0, address(a), 0, 500_000, d);
        bool ok = a.execute(0, block.timestamp + 1, 0, address(a), 0, 500_000, d, _proof(m));
        require(!ok && a.verifier() == address(ver), "the EntryPoint was installed as the verifier");
        // control: the same rotate onto a third verifier contract works
        InvVerifier v3 = new InvVerifier();
        nk = PqAccount.Key(address(v3), keccak256(abi.encodePacked(address(v3), pk2)), 0);
        pop = abi.encodePacked(uint16(32), pk2, keccak256(abi.encodePacked(pk2, a.popDigest(0, 1, nk))));
        d = abi.encodeCall(PqAccount.rotate, (nk, pop));
        m = a.digest(1, block.timestamp + 1, 1, address(a), 0, 500_000, d);
        require(a.execute(1, block.timestamp + 1, 1, address(a), 0, 500_000, d, _proof(m)) && a.verifier() == address(v3), "control rotate");
    }

    // ---------------------------------------------------------------- 4337 caps

    function _uop(uint256 leaf, bytes32 gl, uint256 pvg, bytes32 fees, bytes32 gcap, uint256 pvgCap, bytes32 fcap,
                  bool goodSig) internal view returns (PqAccount.PackedUserOperation memory op, uint256 vu) {
        bytes memory cd = abi.encodeCall(PqAccount.execute4337, (address(sink), 0, 100_000, bytes("")));
        vu = block.timestamp + 1 hours;
        bytes32 m = ext.userOpDigest(leaf, vu, leaf, gcap, pvgCap, fcap, cd);
        bytes memory proof = _proof(goodSig ? m : m ^ bytes32(uint256(1)));
        op = PqAccount.PackedUserOperation(address(ext), leaf << 64, "", cd, gl, pvg, fees, "",
                                           abi.encodePacked(vu, leaf, gcap, pvgCap, fcap, proof));
    }

    /// Each gas / fee field above its signed cap is refused (FeeCap); at or below every cap, it validates. A bad
    /// signature never moves the nonce.
    function testFuzz_4337Caps(uint128 vgl, uint128 cgl, uint64 pvg, uint128 tip, uint128 maxFee, bool goodSig)
        public
    {
        bytes32 gcap = bytes32((uint256(500_000) << 128) | 400_000);
        uint256 pvgCap = 80_000;
        bytes32 fcap = bytes32((uint256(2 gwei) << 128) | 5 gwei);
        cgl = uint128(bound(cgl, 300_000, 600_000));     // keep >= the callGasLimit floor (~153k) for this callData
        vgl = uint128(bound(vgl, 0, 600_000));            // near the caps, so both branches run often
        pvg = uint64(bound(pvg, 0, 100_000));
        tip = uint128(bound(tip, 0, 3 gwei));
        maxFee = uint128(bound(maxFee, 0, 6 gwei));
        bytes32 gl = bytes32((uint256(vgl) << 128) | cgl);
        bytes32 fees = bytes32((uint256(tip) << 128) | maxFee);
        (PqAccount.PackedUserOperation memory op, uint256 vu) = _uop(0, gl, pvg, fees, gcap, pvgCap, fcap, goodSig);
        bool over = vgl > 500_000 || cgl > 400_000 || pvg > pvgCap || tip > 2 gwei || maxFee > 5 gwei;
        try ext.validateUserOp(op, bytes32(0), 0) returns (uint256 vd) {
            require(!over, "a field above its cap validated");
            if (goodSig) require(vd == vu << 160 && ext.nonce() == 1, "valid op within caps");
            else require(vd == 1 && ext.nonce() == 0, "bad signature moved the nonce or validated");
        } catch (bytes memory why) {
            require(over && bytes4(why) == PqAccount.FeeCap.selector, "unexpected revert within caps");
        }
    }

    function bound(uint256 x, uint256 lo, uint256 hi) internal pure returns (uint256) {
        return lo + x % (hi - lo + 1);
    }
}
