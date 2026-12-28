// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../src/PqAccount.sol";
import "./audit/AuthHarness.sol";

interface Vm6 {
    function etch(address, bytes calldata) external;
    function store(address, bytes32, bytes32) external;
    function load(address, bytes32) external view returns (bytes32);
    function deal(address, uint256) external;
    function readFileBinary(string calldata) external view returns (bytes memory);
    function prank(address) external;
    function warp(uint256) external;
}

interface IEntryPoint07v6 {
    event UserOperationEvent(bytes32 indexed userOpHash, address indexed sender, address indexed paymaster,
                             uint256 nonce, bool success, uint256 actualGasCost, uint256 actualGasUsed);
    function handleOps(PqAccount.PackedUserOperation[] calldata ops, address payable beneficiary) external;
}

/// Test-only verifier with the BEP-736 interface: input pk(32) ‖ m(32) ‖ sig(32); valid iff sig == keccak(pk ‖ m).
/// NOT a signature scheme (anyone who knows pk can "sign"); it only exercises the account's plumbing.
contract MockVerifier {
    fallback(bytes calldata i) external returns (bytes memory) {
        if (i.length != 96) return abi.encode(uint256(0));
        return abi.encode(bytes32(i[64:96]) == keccak256(i[0:64]) ? uint256(1) : uint256(0));
    }
}

/// Any ERC-165 contract (here a minimal one): answers supportsInterface(0x01ffc9a7) with true.
contract MockVerifierHost {
    function supportsInterface(bytes4 id) external pure returns (bool) { return id == 0x01ffc9a7; }
}

/// Accepts everything (used to replace MockVerifier's code: pinning must reject it).
contract YesVerifier {
    fallback(bytes calldata) external returns (bytes memory) { return abi.encode(uint256(1)); }
}

/// An attacker's verifier that passes the PoP negative check: accepts iff sig[0] & 1 == m[31] & 1 (input pk(32) ‖
/// m(32) ‖ sig), so the signer picks which of m / m ^ 1 verifies.
contract PickyVerifier {
    fallback(bytes calldata i) external returns (bytes memory) {
        if (i.length < 65) return abi.encode(uint256(0));
        return abi.encode(uint8(i[64]) & 1 == uint8(i[63]) & 1 ? uint256(1) : uint256(0));
    }
}

/// Malformed answers that must all count as "not verified".
contract Returns2 {
    fallback(bytes calldata) external returns (bytes memory) { return abi.encode(uint256(2)); }
}

contract Returns64 {
    fallback(bytes calldata) external returns (bytes memory) { return abi.encode(uint256(1), uint256(1)); }
}

contract Reverts1 {
    fallback(bytes calldata) external returns (bytes memory) { revert(string(abi.encode(uint256(1)))); }
}

contract ReturnsNothing {
    fallback() external {}
}

/// How a precompile is meant to be reached: a fixed wrapper. Forwards pk ‖ m ‖ sig to TARGET and passes back a
/// single 32-byte answer, or 0 when the precompile is not live (no return data).
contract PrecompileWrapper {
    address constant TARGET = address(0x102);   // BEP-736 SLH-DSA-SHA2-128s slot (not live in forge)
    fallback(bytes calldata i) external returns (bytes memory) {
        (bool ok, bytes memory r) = TARGET.staticcall(i);
        return abi.encode(ok && r.length == 32 && abi.decode(r, (uint256)) == 1 ? uint256(1) : uint256(0));
    }
}

/// CALL + callee gas, measured inside an etched contract (foundry isolate = true; see test/p1/VerifyGas.t.sol).
contract Meter6 {
    function measure(address t, bytes calldata cd) external returns (uint256 g, bool ok) {
        bytes memory c = cd;
        assembly {
            g := gas()
            ok := call(gas(), t, 0, add(c, 32), mload(c), 0, 0)
            g := sub(g, gas())
        }
    }
}

/// PqAccount v6 (P1-3). Fixtures: scripts/v6_fixtures.py. Mock signatures are computed here.
contract PqAccountV6Test {
    Vm6 constant vm = Vm6(address(uint160(uint256(keccak256("hevm cheat code")))));
    address payable constant ACCT = payable(address(0xa6));
    address constant MOCK = address(0xb0);
    address constant NOOP = address(0xdEaF);
    IEntryPoint07v6 constant EP = IEntryPoint07v6(0x0000000071727De22E5E9d8BAf0edAc6f37da032);
    uint256 constant VU = 1 << 40;
    uint256 constant CG = 100_000;

    bytes32[8] keys;     // K root/seed, KB root/seed, KN root/seed, KB2 root/seed
    bytes32[2] pks;      // mock pk 1, mock pk 2
    string[] names;
    bytes[] ops;
    bytes popKN2;

    event log_named_uint(string key, uint256 val);

    function setUp() public {
        (keys, pks, names, ops, popKN2) = abi.decode(vm.readFileBinary("test/fixtures/v6-ops.bin"),
                                                     (bytes32[8], bytes32[2], string[], bytes[], bytes));
        vm.etch(MOCK, address(new MockVerifier()).code);
        vm.etch(address(0xb1), address(new PrecompileWrapper()).code);
        vm.etch(address(0xb3), address(new PickyVerifier()).code);
        vm.etch(address(EP), vm.readFileBinary("test/fixtures/entrypoint-v07.bin"));
        PqAccount a = new PqAccount(PqAccount.Key(address(0), keys[0], keys[1]), 4,
                                    PqAccount.Key(address(0), keys[2], keys[3]), 4, 7 days, address(EP));
        vm.etch(ACCT, address(a).code);
        for (uint256 s; s < 26; ++s) vm.store(ACCT, bytes32(s), vm.load(address(a), bytes32(s)));
        vm.store(ACCT, bytes32(uint256(2)), bytes32(uint256(1) << 160));   // verifier = 0 (WOTS), nonce = 1
        vm.deal(ACCT, 10 ether);
        vm.warp(1_000_000);
    }

    function acct() internal pure returns (PqAccount) { return PqAccount(ACCT); }

    function fx(string memory n) internal view returns (bytes memory) {
        for (uint256 i; i < names.length; ++i) if (keccak256(bytes(names[i])) == keccak256(bytes(n))) return ops[i];
        revert(string.concat("no fixture ", n));
    }

    function send(string memory n) internal returns (bool ok, bytes memory ret) {
        (ok, ret) = ACCT.call(fx(n));
    }

    function lands(string memory n) internal returns (bool inner) {
        (bool ok, bytes memory ret) = send(n);
        require(ok, string.concat("reverted: ", n));
        inner = abi.decode(ret, (bool));
    }

    function revertsWith(bytes memory cd, bytes4 err, string memory what) internal {
        uint256 n0 = acct().nonce();
        (bool ok, bytes memory ret) = ACCT.call(cd);
        require(!ok, string.concat("accepted: ", what));
        require(bytes4(ret) == err, string.concat("wrong error: ", what));
        require(acct().nonce() == n0, string.concat("nonce moved: ", what));
    }

    /// An execute signed by the mock key `pk` (primary must be an external key on MOCK).
    function extExec(bytes32 pk, uint256 leaf, address target, uint256 callGas, bytes memory data)
        internal view returns (bytes memory)
    {
        bytes32 m = acct().digest(leaf, VU, leaf, target, 0, callGas, data);
        return abi.encodeCall(PqAccount.execute, (leaf, VU, leaf, target, 0, callGas, data,
                                                  abi.encodePacked(uint16(32), pk, keccak256(abi.encodePacked(pk, m)))));
    }

    // ---------------------------------------------------------------- WOTS primary (v5 behaviour)

    function test_wots_execute() public {
        require(lands("exec1") && acct().nonce() == 2, "exec1");
    }

    function test_wots_tamper() public {
        string[6] memory b = ["bad_salt", "bad_chain", "bad_auth", "bad_short", "bad_long", "bad_leaf2"];
        for (uint256 i; i < b.length; ++i) revertsWith(fx(b[i]), PqAccount.BadSig.selector, b[i]);
        require(lands("exec1"), "leaf 1 still usable");
    }

    /// The verifier address is in the digest: a WOTS signature over a digest naming another verifier fails.
    function test_verifier_bound_in_digest() public {
        revertsWith(fx("bad_verifier_bound"), PqAccount.BadSig.selector, "verifier bound");
    }

    // ---------------------------------------------------------------- rotate across algorithms

    function test_rotate_wots_to_external_and_back() public {
        require(lands("rotToMock"), "rotate to mock");
        require(acct().verifier() == MOCK && acct().root() == keccak256(abi.encodePacked(MOCK, pks[0]))
                && acct().pubSeed() == 0 && acct().epoch() == 1 && acct().nonce() == 1, "state after rotate");
        require(acct().verifierHash() == MOCK.codehash, "pinned");
        // backup untouched
        require(acct().backupRoot() == keys[2] && acct().backupVerifier() == address(0), "backup untouched");
        // external ops: stateless, any leaf >= nonce, < 2^64
        (bool ok, bytes memory ret) = ACCT.call(extExec(pks[0], 1, NOOP, CG, ""));
        require(ok && abi.decode(ret, (bool)) && acct().nonce() == 2, "ext op 1");
        (ok, ret) = ACCT.call(extExec(pks[0], 5000, NOOP, CG, ""));
        require(ok && acct().nonce() == 5001, "ext op far leaf");
        // old WOTS key no longer works (exec1 was signed under epoch 0 and verifier 0)
        revertsWith(fx("exec1"), PqAccount.Used.selector, "old key");
        // back to WOTS tree KN (PoP from the fixture, epoch 2), signed by the mock key
        PqAccount.Key memory kn = PqAccount.Key(address(0), keys[4], keys[5]);
        (ok, ret) = ACCT.call(extExec(pks[0], 6000, ACCT, 600_000, abi.encodeCall(PqAccount.rotate, (kn, popKN2))));
        require(ok && abi.decode(ret, (bool)), "rotate back to WOTS");
        require(acct().verifier() == address(0) && acct().root() == keys[4] && acct().verifierHash() == 0
                && acct().epoch() == 2 && acct().nonce() == 1, "state after rotate back");
    }

    function test_external_tamper() public {
        require(lands("rotToMock"), "rotate");
        bytes32 pk = pks[0];
        bytes32 m = acct().digest(1, VU, 1, NOOP, 0, CG, "");
        bytes32 good = keccak256(abi.encodePacked(pk, m));
        bytes[6] memory bad = [
            abi.encodePacked(uint16(32), pk, good ^ bytes32(uint256(1))),           // wrong signature
            abi.encodePacked(uint16(32), pks[1], keccak256(abi.encodePacked(pks[1], m))),  // valid sig, wrong pk
            abi.encodePacked(uint16(31), pk, good),                                 // pk length lies
            abi.encodePacked(uint16(200), pk, good),                                // pk longer than proof
            abi.encodePacked(uint16(32)),                                           // truncated
            abi.encodePacked(bytes1(0x00))                                          // 1 byte
        ];
        for (uint256 i; i < bad.length; ++i)
            revertsWith(abi.encodeCall(PqAccount.execute, (1, VU, 1, NOOP, 0, CG, "", bad[i])),
                        PqAccount.BadSig.selector, "ext tamper");
        revertsWith(extExec(pk, 1 << 64, NOOP, CG, ""), PqAccount.Exhausted.selector, "seq bound");
        (bool ok, ) = ACCT.call(extExec(pk, 1, NOOP, CG, ""));
        require(ok, "good one still lands");
    }

    /// Pinning: if the verifier's code changes (here: replaced by one that accepts everything), nothing verifies.
    function test_pinned_codehash() public {
        require(lands("rotToMock"), "rotate");
        vm.etch(MOCK, address(new YesVerifier()).code);
        bytes memory cd = abi.encodeCall(PqAccount.execute, (1, VU, 1, NOOP, 0, CG, "",
                                                             abi.encodePacked(uint16(32), pks[0], bytes32(0))));
        revertsWith(cd, PqAccount.BadSig.selector, "code changed");
        vm.etch(MOCK, address(new MockVerifier()).code);
        (bool ok, ) = ACCT.call(extExec(pks[0], 1, NOOP, CG, ""));
        require(ok, "original code back");
    }

    /// Rotations that must fail inside the signed call (leaf spent, key unchanged): a bare precompile address
    /// (0x102), a codeless address, a PoP for the wrong epoch, a root equal to the backup root, and a wrapper around
    /// a precompile that is not live (its PoP cannot verify).
    function test_rotate_refused() public {
        string[5] memory r = ["rotToDead", "rotToHighCodeless", "rotToMockWrongEpoch", "rotToBackupRoot",
                              "rotToWrappedDead"];
        uint256 n = 1;
        for (uint256 i; i < r.length; ++i) {
            require(!lands(r[i]), string.concat("inner call succeeded: ", r[i]));
            require(acct().verifier() == address(0) && acct().root() == keys[0] && acct().epoch() == 0,
                    string.concat("key changed: ", r[i]));
            require(acct().nonce() > n, "leaf spent");
            n = acct().nonce();
        }
    }

    function test_rotate_only_self() public {
        PqAccount.Key memory k = PqAccount.Key(MOCK, keccak256(abi.encodePacked(MOCK, pks[0])), 0);
        revertsWith(abi.encodeCall(PqAccount.rotate, (k, "")), PqAccount.OnlySelf.selector, "outsider rotate");
    }

    // ---------------------------------------------------------------- malformed verifier answers

    function test_malformed_verifier_answers() public {
        address[4] memory vs = [address(new Returns2()), address(new Returns64()), address(new Reverts1()),
                                address(new ReturnsNothing())];
        for (uint256 i; i < vs.length; ++i) {
            PqAccount a = new PqAccount(PqAccount.Key(vs[i], keccak256(abi.encodePacked(vs[i], pks[0])), 0), 4,
                                        PqAccount.Key(address(0), keys[2], keys[3]), 4, 7 days, address(0));
            bytes32 m = a.digest(0, VU, 0, NOOP, 0, CG, "");
            bytes memory proof = abi.encodePacked(uint16(32), pks[0], keccak256(abi.encodePacked(pks[0], m)));
            (bool ok, bytes memory ret) = address(a).call(
                abi.encodeCall(PqAccount.execute, (0, VU, 0, NOOP, 0, CG, "", proof)));
            require(!ok && bytes4(ret) == PqAccount.BadSig.selector, "malformed answer accepted");
        }
    }

    function test_constructor_key_rules() public {
        PqAccount.Key memory b = PqAccount.Key(address(0), keys[2], keys[3]);
        bytes32 r = keccak256("r");
        vm.etch(address(0xb2), abi.encodePacked(hex"ef0100", address(MOCK)));     // EIP-7702 designator
        PqAccount.Key[8] memory bad = [
            PqAccount.Key(address(0), r, 0),                       // WOTS without seed
            PqAccount.Key(MOCK, r, keccak256("s")),                // external with a seed
            PqAccount.Key(address(0xdEaD0), r, 0),                 // codeless above 0xffff
            PqAccount.Key(MOCK, 0, 0),                             // zero root
            PqAccount.Key(address(0), keys[2], keys[3]),           // same as backup
            PqAccount.Key(address(0x102), r, 0),                   // bare precompile slot
            PqAccount.Key(address(0x05), r, 0),                    // modexp: would accept forged "signatures"
            PqAccount.Key(address(0xb2), r, 0)                     // 7702-delegated EOA
        ];
        for (uint256 i; i < bad.length; ++i) {
            try new PqAccount(bad[i], 4, b, 4, 7 days, address(0)) returns (PqAccount) {
                revert("bad key accepted");
            } catch {}
        }
        new PqAccount(PqAccount.Key(address(0xb1), r, 0), 4, b, 4, 7 days, address(0));    // wrapper contract ok
    }

    // ---------------------------------------------------------------- recovery

    function test_recovery_to_external_key() public {
        (bool ok, ) = send("initRecSwappedBackup");
        require(!ok, "swapped new backup accepted");
        (ok, ) = send("initRecVoidMismatch");
        require(!ok, "void with a verifier accepted");
        bytes memory ret;
        (ok, ret) = send("initRecBadNbPop");
        require(!ok && bytes4(ret) == PqAccount.BadPop.selector, "new backup without a valid PoP");
        (ok, ret) = send("initRecNoNbPop");
        require(!ok && bytes4(ret) == PqAccount.BadPop.selector, "new backup with no PoP");
        (ok, ) = send("initRec");
        require(ok && acct().pendingVerifier() == MOCK && acct().pendingBackupRoot() == keys[6], "initiated");
        vm.warp(1_000_000 + 7 days);
        acct().finalizeRecovery();
        require(acct().verifier() == MOCK && acct().root() == keccak256(abi.encodePacked(MOCK, pks[1]))
                && acct().backupRoot() == keys[6] && acct().backupVerifier() == address(0)
                && acct().epoch() == 1 && acct().backupEpoch() == 1, "finalized");
        (ok, ) = ACCT.call(extExec(pks[1], 1, NOOP, CG, ""));
        require(ok && acct().nonce() == 2, "new key works");
    }

    // ---------------------------------------------------------------- gas (cold, CALL included)

    function test_gas_validate_v6() public {
        PqAccount.PackedUserOperation memory o = abi.decode(fx("uop9"), (PqAccount.PackedUserOperation));
        vm.etch(address(EP), address(new Meter6()).code);
        (uint256 g, bool ok) = Meter6(address(EP)).measure(ACCT,
            abi.encodeCall(PqAccount.validateUserOp, (o, bytes32(0), 0)));
        require(ok && acct().nonce() == 10, "validated");
        emit log_named_uint("[meter] v6 validateUserOp, WOTS H=4 (v5 H=8: 85,668)", g);
    }

    function test_gas_execute_v6() public {
        address m = address(0x3e7e4);
        vm.etch(m, address(new Meter6()).code);
        (uint256 g, bool ok) = Meter6(m).measure(ACCT, fx("exec1"));
        require(ok && acct().nonce() == 2, "exec1");
        emit log_named_uint("[meter] v6 execute WOTS H=4, no-op inner call", g);
        require(lands("rotToMock"), "rotate");
        (g, ok) = Meter6(m).measure(ACCT, extExec(pks[0], 1, NOOP, CG, ""));
        require(ok && acct().nonce() == 2, "ext");
        emit log_named_uint("[meter] v6 execute via external verifier (mock), no-op", g);
    }

    /// Review F1: a primary thief rotates onto a tree reusing the pending recovery's new pubSeed (front-run). The
    /// recovery must still be accepted and finalize.
    function test_F1_primary_thief_cannot_block_recovery() public {
        require(lands("thiefRotSameSeed"), "thief rotation");
        (bool ok, bytes memory ret) = send("initRecToKR");
        require(ok, string(abi.encodePacked("recovery blocked: ", ret)));
        vm.warp(1_000_000 + 7 days);
        acct().finalizeRecovery();
        require(acct().epoch() == 2 && acct().verifier() == address(0) && acct().backupRoot() == 0, "recovered");
    }

    /// Review 2, A: the new backup's leaf 0 signed its PoP, so after finalize the backup starts at leaf 1.
    function test_R2A_new_backup_starts_at_leaf1() public {
        (bool ok, ) = send("initRec");
        require(ok, "initiated");
        vm.warp(1_000_000 + 7 days);
        acct().finalizeRecovery();
        require(acct().backupNonce() == 1 && acct().nonce() == 1, "nonces after finalize");
    }

    /// Review 2, B/C: a recovery may not re-install the current primary tree, nor demote it to backup (refused before
    /// the signature is even checked).
    function test_R2BC_recovery_cannot_reuse_current_primary() public {
        PqAccount.Key memory cur = PqAccount.Key(address(0), keys[0], keys[1]);
        PqAccount.Key memory other = PqAccount.Key(address(0), keys[6], keys[7]);
        revertsWith(abi.encodeCall(PqAccount.initiateRecovery, (0, VU, cur, other, "", "", "")),
                    PqAccount.BadRoot.selector, "re-install current primary");
        revertsWith(abi.encodeCall(PqAccount.initiateRecovery, (0, VU, other, cur, "", "", "")),
                    PqAccount.BadRoot.selector, "demote current primary to backup");
    }

    /// Review 2, C (rotate side): while a recovery is pending, the primary may not rotate onto its new backup root.
    function test_R2C_rotate_refuses_pending_backup_root() public {
        (bool ok, ) = send("initRec");
        require(ok && acct().pendingBackupRoot() == keys[6], "pending");
        require(lands("rotToMock"), "rotate to mock");
        PqAccount.Key memory kb2 = PqAccount.Key(address(0), keys[6], keys[7]);
        bytes memory ret;
        (ok, ret) = ACCT.call(extExec(pks[0], 1, ACCT, 600_000, abi.encodeCall(PqAccount.rotate, (kb2, popKN2))));
        require(ok && !abi.decode(ret, (bool)) && acct().verifier() == MOCK, "rotate onto pending backup refused");
    }

    /// Review 2, D: any ERC-165 contract answers 1 to pk = 0x01ffc9a7 ‖ bytes32(bytes4(0x01ffc9a7)) (the input decodes
    /// as supportsInterface(0x01ffc9a7)). The PoP negative check refuses to install such a key.
    function test_R2D_accept_all_verifier_refused() public {
        require(lands("rotToMock"), "rotate to mock");
        address erc165 = address(new MockVerifierHost());
        bytes memory pk = abi.encodePacked(bytes4(0x01ffc9a7), bytes32(bytes4(0x01ffc9a7)));
        PqAccount.Key memory k = PqAccount.Key(erc165, keccak256(abi.encodePacked(erc165, pk)), 0);
        bytes memory pop = abi.encodePacked(uint16(pk.length), pk, bytes32(0));
        // it really does accept anything:
        (bool ok, bytes memory r) = erc165.staticcall(abi.encodePacked(pk, keccak256("any"), bytes32(0)));
        require(ok && abi.decode(r, (uint256)) == 1, "accept-all");
        bytes memory ret;
        (ok, ret) = ACCT.call(extExec(pks[0], 1, ACCT, 600_000, abi.encodeCall(PqAccount.rotate, (k, pop))));
        require(ok && !abi.decode(ret, (bool)) && acct().verifier() == MOCK, "accept-all verifier installed");
    }

    /// Review 2, E: the EntryPoint can never be a verifier.
    function test_R2E_entrypoint_not_a_verifier() public {
        try new PqAccount(PqAccount.Key(address(EP), keccak256("r"), 0), 4, PqAccount.Key(address(0), keys[2], keys[3]),
                          4, 7 days, address(EP)) returns (PqAccount) {
            revert("entrypoint accepted as verifier");
        } catch {}
    }

    /// Review F2: a backup thief front-runs the owner's rotate to an external key with a recovery naming the same
    /// pk under an attacker verifier (one that even passes the PoP negative check). The roots differ (verifier bound), so the rotate lands.
    function test_F2_backup_thief_cannot_burn_rotate() public {
        (bool ok, ) = send("thiefRecYes");
        require(ok && acct().pendingVerifier() == address(0xb3), "thief recovery pending");
        require(lands("rotToMock"), "owner rotate blocked");
        require(acct().verifier() == MOCK, "rotated");
        // the owner then vetoes the thief's recovery with the new key
        (ok, ) = ACCT.call(extExec(pks[0], 1, ACCT, 200_000, abi.encodeCall(PqAccount.cancelRecovery,
                                                                            (acct().pendingRoot(), acct().pendingBackupRoot()))));
        require(ok && acct().pendingRoot() == 0 && acct().vetoes() == 1, "vetoed");
    }

    /// Self-review I-5: a veto names the recovery it cancels. A veto for another recovery (or a stale one that lands
    /// late) fails and leaves the pending recovery and the veto count alone; the leaf is still spent.
    function test_veto_names_the_recovery() public {
        (bool ok, ) = send("thiefRecYes");
        require(ok && acct().pendingRoot() != 0, "pending");
        require(lands("rotToMock"), "rotate");
        bytes32 r = acct().pendingRoot();
        bytes32 b = acct().pendingBackupRoot();
        bytes memory ret;
        (ok, ret) = ACCT.call(extExec(pks[0], 1, ACCT, 200_000, abi.encodeCall(PqAccount.cancelRecovery, (keccak256("other"), b))));
        require(ok && !abi.decode(ret, (bool)) && acct().pendingRoot() == r && acct().vetoes() == 0, "wrong root vetoed");
        (ok, ret) = ACCT.call(extExec(pks[0], 2, ACCT, 200_000, abi.encodeCall(PqAccount.cancelRecovery, (r, keccak256("other")))));
        require(ok && !abi.decode(ret, (bool)) && acct().pendingRoot() == r && acct().vetoes() == 0, "wrong backup vetoed");
        (ok, ret) = ACCT.call(extExec(pks[0], 3, ACCT, 200_000, abi.encodeCall(PqAccount.cancelRecovery, (r, b))));
        require(ok && abi.decode(ret, (bool)) && acct().pendingRoot() == 0 && acct().vetoes() == 1, "named veto");
    }

    // ---------------------------------------------------------------- retired keys (2026-12-05)

    function mockKey(bytes32 pk) internal pure returns (PqAccount.Key memory) {
        return PqAccount.Key(MOCK, keccak256(abi.encodePacked(MOCK, pk)), 0);
    }

    function mockPop(uint256 kind, uint256 ep, bytes32 pk) internal view returns (bytes memory) {
        bytes32 m = acct().popDigest(kind, ep, mockKey(pk));
        return abi.encodePacked(uint16(32), pk, keccak256(abi.encodePacked(pk, m)));
    }

    /// Calls the account as itself (onlySelf) and expects `err`.
    /// A self-call authorised by the current primary (R2-1 auth guard), in one transaction: test-only harness code
    /// is etched over ACCT (same immutables, storage untouched) and runs `cd` as the account itself. Before the
    /// guard these tests used vm.prank(ACCT), which no longer carries an authorisation.
    function asSelfCd(bytes memory cd) internal returns (bytes memory) {
        vm.etch(ACCT, pqHarnessCode(PqAccount(ACCT)));
        return abi.encodeCall(PqAccountHarness.asSelf, (cd));
    }

    function selfCall(bytes memory cd) internal {
        (bool ok, ) = ACCT.call(asSelfCd(cd));
        require(ok, "self-call reverted");
    }

    function selfRevertsWith(bytes memory cd, bytes4 err, string memory what) internal {
        (bool ok, bytes memory ret) = ACCT.call(asSelfCd(cd));
        require(!ok, string.concat("accepted: ", what));
        require(bytes4(ret) == err, string.concat("wrong error: ", what));
    }

    /// K -> KM -> KM2 -> KM (or K) would set the counter of a used tree back to 1 and reopen its used leaves (two
    /// messages on one leaf). A root that has served is retired for good. The PoP here is valid: only the
    /// retired-root rule refuses it.
    function test_retired_primary_never_comes_back() public {
        require(lands("rotToMock"), "K -> KM");
        bytes32 pk2 = keccak256("second mock pk");
        bytes memory pop2 = mockPop(0, 2, pk2);
        selfCall(abi.encodeCall(PqAccount.rotate, (mockKey(pk2), pop2)));
        require(acct().epoch() == 2 && acct().retired(keys[0]) && acct().retired(mockKey(pks[0]).root), "retired");
        selfRevertsWith(abi.encodeCall(PqAccount.rotate, (mockKey(pks[0]), mockPop(0, 3, pks[0]))),
                        PqAccount.BadRoot.selector, "KM re-installed by rotate");
        selfRevertsWith(abi.encodeCall(PqAccount.rotate, (PqAccount.Key(address(0), keys[0], keys[1]), "")),
                        PqAccount.BadRoot.selector, "K re-installed by rotate");
        // nor through a recovery, as new primary or new backup (refused before the backup signature is checked)
        PqAccount.Key memory k = PqAccount.Key(address(0), keys[0], keys[1]);
        PqAccount.Key memory fresh = mockKey(keccak256("fresh"));
        revertsWith(abi.encodeCall(PqAccount.initiateRecovery, (0, VU, k, fresh, "", "", "")),
                    PqAccount.BadRoot.selector, "K as recovered primary");
        revertsWith(abi.encodeCall(PqAccount.initiateRecovery, (0, VU, fresh, mockKey(pks[0]), "", "", "")),
                    PqAccount.BadRoot.selector, "KM as recovered backup");
    }

    /// A finalized recovery retires the old primary and the old backup (whose leaves signed the recovery).
    function test_recovery_retires_old_keys() public {
        (bool ok, ) = send("initRec");
        require(ok, "initiated");
        vm.warp(1_000_000 + 7 days);
        acct().finalizeRecovery();
        require(acct().retired(keys[0]) && acct().retired(keys[2]), "old primary and backup retired");
        selfRevertsWith(abi.encodeCall(PqAccount.rotate, (PqAccount.Key(address(0), keys[2], keys[3]), "")),
                        PqAccount.BadRoot.selector, "old backup installed as primary");
    }

    /// A cancelled pending key already signed one PoP at leaf 0 (kind 1 or 2, epoch backupEpoch + 1). It may be
    /// proposed again only with that same message: not by rotate (kind 0), not in the other role.
    function test_cancelled_key_keeps_its_one_pop() public {
        (bool ok, ) = send("thiefRecYes");
        require(ok, "pending");
        PqAccount.Key memory ky = PqAccount.Key(acct().pendingVerifier(), acct().pendingRoot(), acct().pendingPubSeed());
        require(lands("rotToMock"), "rotate");
        bytes memory ret;
        (ok, ret) = ACCT.call(extExec(pks[0], 1, ACCT, 300_000, abi.encodeCall(PqAccount.cancelRecovery, (ky.root, 0))));
        require(ok && abi.decode(ret, (bool)) && acct().pendingRoot() == 0, "vetoed");
        require(acct().cancelledPop(ky.root) == acct().popDigest(1, 1, ky), "cancelled PoP recorded");
        selfRevertsWith(abi.encodeCall(PqAccount.rotate, (ky, "")), PqAccount.BadRoot.selector, "rotate to cancelled key");
        PqAccount.Key memory fresh = mockKey(keccak256("fresh"));
        revertsWith(abi.encodeCall(PqAccount.initiateRecovery, (3, VU, fresh, ky, "", "", "")),
                    PqAccount.BadRoot.selector, "cancelled primary proposed as backup (kind 2)");
        // a cancelled pending backup is recorded too (kind 2)
        setUp();
        (ok, ) = send("initRec");
        require(ok, "initRec");
        PqAccount.Key memory kb2 = PqAccount.Key(address(0), acct().pendingBackupRoot(), acct().pendingBackupPubSeed());
        bytes32 pr = acct().pendingRoot();
        selfCall(abi.encodeCall(PqAccount.cancelRecovery, (pr, kb2.root)));
        require(acct().cancelledPop(kb2.root) == acct().popDigest(2, 1, kb2), "cancelled backup PoP recorded");
        selfRevertsWith(abi.encodeCall(PqAccount.rotate, (kb2, "")), PqAccount.BadRoot.selector, "rotate to cancelled backup");
        setUp();
        (ok, ) = send("thiefRecYes");
        ky = PqAccount.Key(acct().pendingVerifier(), acct().pendingRoot(), acct().pendingPubSeed());
        selfCall(abi.encodeCall(PqAccount.cancelRecovery, (ky.root, 0)));
        // same role, same epoch: same PoP message, so freshness passes (it then fails on the missing signature)
        revertsWith(abi.encodeCall(PqAccount.initiateRecovery, (3, VU, ky, PqAccount.Key(address(0), 0, 0), "", "", "")),
                    PqAccount.BadSig.selector, "same recovery proposed again");
    }

    // ---------------------------------------------------------------- ERC-4337

    function landsAA(PqAccount.PackedUserOperation memory o) internal returns (bool success) {
        PqAccount.PackedUserOperation[] memory arr = new PqAccount.PackedUserOperation[](1);
        arr[0] = o;
        EP.handleOps(arr, payable(address(0xbe)));
        success = true;
    }

    function test_4337_wots() public {
        PqAccount.PackedUserOperation memory o = abi.decode(fx("uop9"), (PqAccount.PackedUserOperation));
        landsAA(o);
        require(acct().nonce() == 10, "leaf 9 spent via 4337");
    }

    function test_4337_external() public {
        require(lands("rotToMock"), "rotate");
        bytes memory cd = abi.encodeCall(PqAccount.execute4337, (NOOP, 0, CG, bytes("")));
        bytes32 gasCaps = bytes32((uint256(300_000) << 128) | 200_000);
        bytes32 feeCaps = bytes32((uint256(3 gwei) << 128) | 3 gwei);
        uint256 leaf = 7;
        bytes32 m = acct().userOpDigest(leaf, VU, leaf, gasCaps, 80_000, feeCaps, cd);
        bytes memory sig = abi.encodePacked(VU, leaf, gasCaps, uint256(80_000), feeCaps,
                                            abi.encodePacked(uint16(32), pks[0], keccak256(abi.encodePacked(pks[0], m))));
        PqAccount.PackedUserOperation memory o = PqAccount.PackedUserOperation(
            ACCT, leaf << 64, "", cd, bytes32((uint256(250_000) << 128) | 160_000), 60_000,
            bytes32((uint256(1 gwei) << 128) | 1 gwei), "", sig);
        landsAA(o);
        require(acct().nonce() == 8, "ext leaf 7 spent via 4337");
    }
}
