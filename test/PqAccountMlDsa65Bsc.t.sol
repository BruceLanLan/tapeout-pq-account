// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../src/PqAccount.sol";
import "./audit/AuthHarness.sol";
import "../src/Bep736Wrapper.sol";

interface VmMlB {
    function etch(address, bytes calldata) external;
    function store(address, bytes32, bytes32) external;
    function load(address, bytes32) external view returns (bytes32);
    function deal(address, uint256) external;
    function readFileBinary(string calldata) external view returns (bytes memory);
    function prank(address) external;
    function warp(uint256) external;
}

interface IEntryPoint07MlB {
    function handleOps(PqAccount.PackedUserOperation[] calldata ops, address payable beneficiary) external;
}

/// Stand-in for the BEP-736 ML-DSA-65 precompile (0x71), which forge does not have. It does NOT verify ML-DSA.
/// It follows the BEP-736 interface (exactly 3,764 input bytes, always one 32-byte word, never reverts) and
/// answers 1 exactly for the inputs whose keccak256 the test stored in its storage: those are pk ‖ m ‖ sig
/// triples that OpenSSL verified offline (scripts/mldsa65_bsc_fixtures.py). Everything else gets 0.
contract MockMlDsa65Bsc {
    fallback() external {
        assembly {
            let r := 0
            if eq(calldatasize(), 5293) {
                calldatacopy(0, 0, 5293)
                r := sload(keccak256(0, 5293))
            }
            mstore(0, r)
            return(0, 32)
        }
    }
}

/// Things 0x71 could turn out to be: used to show what the wrapper and the account do in each case.
contract MlYesB {
    fallback(bytes calldata) external returns (bytes memory) { return abi.encode(uint256(1)); }
}

contract MlReturns2B {
    fallback(bytes calldata) external returns (bytes memory) { return abi.encode(uint256(2)); }
}

contract MlReturns64B {
    fallback(bytes calldata) external returns (bytes memory) { return abi.encode(uint256(1), uint256(1)); }
}

contract MlReturns31B {
    fallback() external {
        assembly {
            mstore(0, 1)
            return(1, 31)
        }
    }
}

contract MlReverts1B {
    fallback() external {
        assembly {
            mstore(0, 1)
            revert(0, 32)
        }
    }
}

contract MlReturnsNothingB {
    fallback() external {}
}

/// Burns all the gas it is given (as a precompile does on an input it cannot parse on some chains).
contract MlBurnerB {
    fallback() external {
        assembly { invalid() }
    }
}

contract MeterMlB {
    function measure(address t, bytes calldata cd) external returns (uint256 g, bool ok) {
        bytes memory c = cd;
        assembly {
            g := gas()
            ok := call(gas(), t, 0, add(c, 32), mload(c), 0, 0)
            g := sub(g, gas())
        }
    }

    function measureStatic(address t, bytes calldata cd) external view returns (uint256 g, bool ok) {
        bytes memory c = cd;
        assembly {
            g := gas()
            ok := staticcall(gas(), t, add(c, 32), mload(c), 0, 0)
            g := sub(g, gas())
        }
    }
}

/// PqAccount v6 with a BEP-736 ML-DSA-65 primary key through Bep736Wrapper(0x71, 5293, 30_000).
/// Fixtures: scripts/mldsa65_bsc_fixtures.py (real ML-DSA-65 signatures from OpenSSL; the precompile is mocked).
/// Copy of test/PqAccountMlDsa.t.sol (ML-DSA-44 at 0x101) re-pointed to BEP-736 as rewritten on 2026-12-14/15
/// (bnb-chain/BEPs PR #743 and bnb-chain/bsc PR #3927, both open): ML-DSA-65 at 0x71, input pk ‖ m ‖ sig = 5293 bytes.
contract PqAccountMlDsa65BscTest {
    VmMlB constant vm = VmMlB(address(uint160(uint256(keccak256("hevm cheat code")))));
    address payable constant ACCT = payable(address(0xa6));
    address payable constant ACCT20 = payable(address(0xa7));
    address constant WRAP = address(0xb4);
    address constant PRECOMPILE = address(0x71);
    address constant NOOP = address(0xdEaF);
    IEntryPoint07MlB constant EP = IEntryPoint07MlB(0x0000000071727De22E5E9d8BAf0edAc6f37da032);
    uint256 constant VU = 1 << 40;
    uint256 constant PK_LEN = 1952;
    uint256 constant SIG_LEN = 3309;
    uint256 constant IN_LEN = 5293;
    uint256 constant GAS_CAP = 30_000;

    bytes32[8] keys;     // K root/seed, KB root/seed, KN root/seed, K20 root/seed
    bytes pk1;
    bytes pk2;
    string[] names;
    bytes[] ops;
    string[] bnames;
    bytes[] blobs;
    bytes32[] accepted;

    event log_named_uint(string key, uint256 val);

    function setUp() public {
        (keys, pk1, pk2, names, ops, bnames, blobs, accepted) = abi.decode(
            vm.readFileBinary("test/fixtures/mldsa65-bsc-ops.bin"),
            (bytes32[8], bytes, bytes, string[], bytes[], string[], bytes[], bytes32[]));
        vm.etch(WRAP, address(new Bep736Wrapper(PRECOMPILE, IN_LEN, GAS_CAP)).code);
        vm.etch(PRECOMPILE, "");                                         // not live until live() is called
        vm.etch(address(EP), vm.readFileBinary("test/fixtures/entrypoint-v07.bin"));
        _install(ACCT, PqAccount.Key(address(0), keys[0], keys[1]), 4);
        _install(ACCT20, PqAccount.Key(address(0), keys[6], keys[7]), 20);
        vm.warp(1_000_000);
    }

    function _install(address payable at, PqAccount.Key memory primary, uint256 h) internal {
        PqAccount a = new PqAccount(primary, h, PqAccount.Key(address(0), keys[2], keys[3]), 4, 7 days, address(EP));
        vm.etch(at, address(a).code);
        for (uint256 s; s < 26; ++s) vm.store(at, bytes32(s), vm.load(address(a), bytes32(s)));
        vm.store(at, bytes32(uint256(2)), bytes32(uint256(1) << 160));     // verifier = 0 (WOTS), nonce = 1
        vm.deal(at, 10 ether);
    }

    /// "Activate" the precompile: the mock, loaded with the inputs OpenSSL accepted.
    function live() internal {
        vm.etch(PRECOMPILE, address(new MockMlDsa65Bsc()).code);
        for (uint256 i; i < accepted.length; ++i) vm.store(PRECOMPILE, accepted[i], bytes32(uint256(1)));
    }

    function acct() internal pure returns (PqAccount) { return PqAccount(ACCT); }

    function _find(string[] storage ns, bytes[] storage vs, string memory n) internal view returns (bytes memory) {
        for (uint256 i; i < ns.length; ++i) if (keccak256(bytes(ns[i])) == keccak256(bytes(n))) return vs[i];
        revert(string.concat("no fixture ", n));
    }

    function fx(string memory n) internal view returns (bytes memory) { return _find(names, ops, n); }
    function blob(string memory n) internal view returns (bytes memory) { return _find(bnames, blobs, n); }

    function lands(string memory n) internal returns (bool inner) {
        (bool ok, bytes memory ret) = ACCT.call(fx(n));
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

    function kml() internal view returns (PqAccount.Key memory) {
        return PqAccount.Key(WRAP, keccak256(abi.encodePacked(WRAP, pk1)), 0);
    }

    /// The wrapper's answer: the call must succeed and return exactly one word.
    function ask(bytes memory input) internal view returns (uint256 r) {
        (bool ok, bytes memory ret) = WRAP.staticcall(input);
        require(ok && ret.length == 32, "wrapper must always answer one word");
        r = abi.decode(ret, (uint256));
    }

    function flipAt(bytes memory b, uint256 i) internal pure returns (bytes memory c) {
        c = bytes.concat(b);
        c[i] = bytes1(uint8(c[i]) ^ 1);
    }

    // ---------------------------------------------------------------- encoding

    /// BEP-736 section 4.2: pk 1,312 ‖ m 32 ‖ sig 2,420 = 3,764 bytes. The account's proof is pkLen:2 ‖ pk ‖ sig.
    function test_encoding_sizes() public view {
        require(pk1.length == PK_LEN && pk2.length == PK_LEN, "pk length");
        require(blob("validInput").length == IN_LEN, "input length");
        require(blob("pop").length == 2 + PK_LEN + SIG_LEN, "proof length");
        Bep736Wrapper w = Bep736Wrapper(WRAP);
        require(w.precompile() == PRECOMPILE && w.inputLength() == IN_LEN && w.gasCap() == GAS_CAP, "wrapper");
    }

    // ---------------------------------------------------------------- the wrapper alone

    function test_wrapper_answers() public {
        bytes memory good = blob("validInput");
        // precompile not active: no code at 0x71, the call "succeeds" with no data -> 0
        require(ask(good) == 0, "answered 1 with no precompile");
        live();
        require(ask(good) == 1, "valid vector");
        require(ask(flipAt(good, 0)) == 0, "pk byte flipped");
        require(ask(flipAt(good, PK_LEN + 31)) == 0, "m ^ 1");
        require(ask(flipAt(good, PK_LEN + 32)) == 0, "first sig byte flipped");
        require(ask(flipAt(good, IN_LEN - 1)) == 0, "last sig byte flipped");
        require(ask(bytes.concat(good, hex"00")) == 0, "trailing byte");
        require(ask("") == 0, "empty input");
    }

    /// The wrapper's own length check, shown with a precompile that says yes to everything: only an input of
    /// exactly 3,764 bytes is forwarded.
    function test_wrapper_length_is_exact() public {
        vm.etch(PRECOMPILE, address(new MlYesB()).code);
        bytes memory good = blob("validInput");
        require(ask(good) == 1, "5293 bytes forwarded");
        require(ask(bytes.concat(good, hex"00")) == 0, "5294 bytes forwarded");
        bytes memory short = new bytes(IN_LEN - 1);
        for (uint256 i; i < short.length; ++i) short[i] = good[i];
        require(ask(short) == 0, "5292 bytes forwarded");
        require(ask(new bytes(160)) == 0, "160 bytes forwarded");        // a P256VERIFY-sized input
        require(ask("") == 0, "empty input forwarded");
    }

    /// Whatever sits at 0x71, the wrapper answers one word, and 1 only for a 32-byte answer equal to 1.
    function test_wrapper_malformed_precompile_answers() public {
        bytes memory good = blob("validInput");
        address[6] memory bad = [address(new MlReturns2B()), address(new MlReturns64B()), address(new MlReturns31B()),
                                 address(new MlReverts1B()), address(new MlReturnsNothingB()), address(new MlBurnerB())];
        for (uint256 i; i < bad.length; ++i) {
            vm.etch(PRECOMPILE, bad[i].code);
            require(ask(good) == 0, "malformed answer counted as valid");
        }
    }

    /// A precompile that burns everything costs the caller at most the cap (plus the wrapper's own work).
    function test_wrapper_caps_gas() public {
        vm.etch(PRECOMPILE, address(new MlBurnerB()).code);
        MeterMlB m = new MeterMlB();
        (uint256 g, bool ok) = m.measureStatic(WRAP, blob("validInput"));
        require(ok, "wrapper reverted");
        emit log_named_uint("[meter] wrapper call when 0x71 burns all gas (cap 30,000)", g);
        require(g < GAS_CAP + 10_000, "more than the cap was lost");
    }

    // ---------------------------------------------------------------- rotate WOTS -> ML-DSA-65, then operate

    function test_rotate_wots_to_mldsa_and_execute() public {
        live();
        require(lands("rotToMl"), "rotate to ML-DSA");
        require(acct().verifier() == WRAP && acct().root() == keccak256(abi.encodePacked(WRAP, pk1))
                && acct().pubSeed() == 0 && acct().epoch() == 1 && acct().nonce() == 1, "state after rotate");
        require(acct().verifierHash() == WRAP.codehash, "wrapper code pinned");
        require(acct().backupRoot() == keys[2] && acct().backupVerifier() == address(0), "backup untouched");
        require(acct().retired(keys[0]), "old WOTS root retired");
        // ML-DSA-signed operations: stateless key, the sequence number only has to grow
        require(lands("mlExec1") && acct().nonce() == 2, "ML-DSA op 1");
        require(lands("mlExec5000") && acct().nonce() == 5001, "ML-DSA op far sequence");
        revertsWith(fx("mlExec1"), PqAccount.Used.selector, "replay");
        revertsWith(fx("wotsExec"), PqAccount.Used.selector, "old WOTS key");
        // and back to a WOTS tree, authorised by the ML-DSA key
        require(lands("mlRotBack"), "rotate back to WOTS");
        require(acct().verifier() == address(0) && acct().root() == keys[4] && acct().verifierHash() == 0
                && acct().epoch() == 2 && acct().nonce() == 1, "state after rotate back");
        require(acct().retired(keccak256(abi.encodePacked(WRAP, pk1))), "ML-DSA key retired");
    }

    function test_mldsa_tamper() public {
        live();
        require(lands("rotToMl"), "rotate");
        string[11] memory b = ["ml_bad_sig", "ml_bad_sig_last", "ml_bad_pk", "ml_wrong_msg", "ml_sig_long",
                               "ml_sig_short", "ml_pklen_short", "ml_pklen_long", "ml_other_key", "ml_other_key_sig",
                               "ml_wrong_epoch"];
        for (uint256 i; i < b.length; ++i) revertsWith(fx(b[i]), PqAccount.BadSig.selector, b[i]);
        // a real ML-DSA-65 signature made with a non-empty context string: FIPS 204 verification with the empty
        // context (what BEP-736 specifies) rejects it
        revertsWith(fx("ml_ctx"), PqAccount.BadSig.selector, "context string");
        // sequence numbers at or above 2^64 are refused before any signature check
        revertsWith(abi.encodeCall(PqAccount.execute, (1 << 64, VU, 1 << 64, NOOP, 0, 100_000, "", blob("pop"))),
                    PqAccount.Exhausted.selector, "sequence >= 2^64");
        require(lands("mlExec1") && acct().nonce() == 2, "sequence 1 still usable");
    }

    // ---------------------------------------------------------------- proof of possession

    /// Before BEP-736 is active the wrapper answers 0, so an ML-DSA key cannot be installed by rotate.
    function test_pop_fails_before_activation() public {
        selfRevertsWith(abi.encodeCall(PqAccount.rotate, (kml(), blob("pop"))), PqAccount.BadPop.selector,
                        "rotate onto a dead precompile");
        // the same thing through the signed path: the inner call fails, the leaf is spent, the key stays
        require(!lands("rotToMl"), "inner rotate succeeded");
        require(acct().verifier() == address(0) && acct().root() == keys[0] && acct().epoch() == 0
                && acct().nonce() == 3, "key changed");
    }

    /// The precompile address itself is refused as a verifier: it has no code (as on a real chain).
    function test_bare_precompile_refused() public {
        PqAccount.Key memory k = PqAccount.Key(PRECOMPILE, keccak256(abi.encodePacked(PRECOMPILE, pk1)), 0);
        selfRevertsWith(abi.encodeCall(PqAccount.rotate, (k, blob("popBare"))), PqAccount.BadKey.selector,
                        "bare 0x71 as verifier");
    }

    /// The negative check: if 0x71 answered 1 to everything (for example another chain's precompile at that
    /// address), the PoP itself would pass; the account then asks about m ^ 1 and refuses the key.
    function test_pop_negative_check_refuses_accept_all() public {
        vm.etch(PRECOMPILE, address(new MlYesB()).code);
        bytes memory good = blob("validInput");
        require(ask(good) == 1 && ask(flipAt(good, PK_LEN + 31)) == 1, "accept-all precompile: both digests pass");
        selfRevertsWith(abi.encodeCall(PqAccount.rotate, (kml(), blob("pop"))), PqAccount.BadPop.selector,
                        "accept-all precompile");
        require(acct().verifier() == address(0) && acct().epoch() == 0, "key changed");
    }

    function test_pop_cases_when_live() public {
        live();
        PqAccount.Key memory k = kml();
        selfRevertsWith(abi.encodeCall(PqAccount.rotate, (k, blob("popWrongEpoch"))), PqAccount.BadPop.selector,
                        "PoP for another epoch");
        selfRevertsWith(abi.encodeCall(PqAccount.rotate, (k, blob("popOtherKey"))), PqAccount.BadPop.selector,
                        "PoP signed by another key");
        selfRevertsWith(abi.encodeCall(PqAccount.rotate, (k, flipAt(blob("pop"), 2 + PK_LEN + 9))),
                        PqAccount.BadPop.selector, "PoP signature tampered");
        selfRevertsWith(abi.encodeCall(PqAccount.rotate, (k, bytes.concat(blob("pop"), hex"00"))),
                        PqAccount.BadPop.selector, "PoP with a trailing byte");
        selfRevertsWith(abi.encodeCall(PqAccount.rotate, (k, "")), PqAccount.BadPop.selector, "no PoP");
        // a key record with pubSeed != 0 is not an external key
        selfRevertsWith(abi.encodeCall(PqAccount.rotate, (PqAccount.Key(WRAP, k.root, bytes32(uint256(1))), blob("pop"))),
                        PqAccount.BadKey.selector, "external key with a seed");
        selfCall(abi.encodeCall(PqAccount.rotate, (k, blob("pop"))));
        require(acct().verifier() == WRAP && acct().epoch() == 1, "valid PoP refused");
    }

    // ---------------------------------------------------------------- what the code-hash pin does and does not cover

    /// The account pins the WRAPPER's code. What 0x71 does is decided by the chain: if the precompile goes away,
    /// the key stops working (use the backup key); if the address ever accepted everything, so would the account.
    function test_precompile_behaviour_is_not_pinned() public {
        live();
        require(lands("rotToMl"), "rotate");
        // wrapper code replaced: refused (pinned)
        bytes memory wcode = WRAP.code;
        vm.etch(WRAP, address(new MlYesB()).code);
        revertsWith(fx("mlExec1"), PqAccount.BadSig.selector, "replaced wrapper");
        vm.etch(WRAP, wcode);
        // precompile gone: every signature fails, the nonce does not move
        vm.etch(PRECOMPILE, "");
        revertsWith(fx("mlExec1"), PqAccount.BadSig.selector, "precompile removed");
        // precompile accepts everything: a forged all-zero "signature" is accepted. Not a bug of the account:
        // this is the chain-governance risk the docs name.
        vm.etch(PRECOMPILE, address(new MlYesB()).code);
        bytes memory forged = abi.encodePacked(uint16(PK_LEN), pk1, new bytes(SIG_LEN));
        (bool ok, ) = ACCT.call(abi.encodeCall(PqAccount.execute, (9, VU, 9, NOOP, 0, 100_000, "", forged)));
        require(ok && acct().nonce() == 10, "expected the forged signature to pass with an accept-all precompile");
    }

    // ---------------------------------------------------------------- recovery onto an ML-DSA key

    function test_recovery_to_mldsa() public {
        (bool ok, bytes memory ret) = ACCT.call(fx("initRecToMl"));
        require(!ok && bytes4(ret) == PqAccount.BadPop.selector, "recovery onto a dead precompile");
        live();
        (ok, ) = ACCT.call(fx("initRecToMl"));
        require(ok && acct().pendingVerifier() == WRAP, "initiated");
        vm.warp(1_000_000 + 7 days);
        acct().finalizeRecovery();
        require(acct().verifier() == WRAP && acct().root() == keccak256(abi.encodePacked(WRAP, pk2))
                && acct().epoch() == 1 && acct().backupRoot() == 0, "finalized");
        revertsWith(fx("mlExec1"), PqAccount.BadSig.selector, "key 1 on an account owned by key 2");
        require(lands("ml2Exec1") && acct().nonce() == 2, "new ML-DSA key works");
    }

    // ---------------------------------------------------------------- ERC-4337 (EntryPoint v0.7)

    function handle(string memory n) internal returns (bool ok) {
        PqAccount.PackedUserOperation[] memory arr = new PqAccount.PackedUserOperation[](1);
        arr[0] = abi.decode(fx(n), (PqAccount.PackedUserOperation));
        (ok, ) = address(EP).call(abi.encodeCall(IEntryPoint07MlB.handleOps, (arr, payable(address(0xbe)))));
    }

    function test_4337_mldsa() public {
        live();
        require(lands("rotToMl"), "rotate");
        require(!handle("mlUop7Bad") && acct().nonce() == 1, "tampered userOp accepted");
        require(handle("mlUop7") && acct().nonce() == 8, "userOp with sequence 7");
        require(!handle("mlUop7"), "userOp replayed");
    }

    // ---------------------------------------------------------------- gas (cold, CALL included)

    function test_gas_compare() public {
        live();
        MeterMlB m = MeterMlB(address(0x3e7e4));
        vm.etch(address(m), address(new MeterMlB()).code);
        (uint256 g, bool ok) = m.measure(ACCT, fx("wotsExec"));
        require(ok && acct().nonce() == 2, "wots h4");
        emit log_named_uint("[meter] execute, WOTS+C H=4, no-op inner call", g);
        (g, ok) = m.measure(ACCT20, fx("w20Exec"));
        require(ok && PqAccount(ACCT20).nonce() == 2, "wots h20");
        emit log_named_uint("[meter] execute, WOTS+C H=20 (sparse tree), no-op inner call", g);
        require(lands("rotToMl"), "rotate");
        (g, ok) = m.measure(ACCT, fx("mlExec1"));
        require(ok && acct().nonce() == 2, "ml");
        emit log_named_uint("[meter] execute, ML-DSA-65 via wrapper + MOCK 0x71, no-op inner call", g);
    }

    /// What the mock at 0x71 costs (cold account access included): subtracted when estimating the real precompile.
    function test_gas_mock_precompile() public {
        live();
        MeterMlB m = new MeterMlB();
        (uint256 g, bool ok) = m.measureStatic(PRECOMPILE, blob("validInput"));
        require(ok, "mock");
        emit log_named_uint("[meter] MOCK 0x71 alone, cold (real precompile: 9,000 + 100 warm call; PR #743 makes 0x71 warm)", g);
        (g, ok) = m.measureStatic(WRAP, blob("validInput"));
        require(ok, "wrapper");
        emit log_named_uint("[meter] wrapper + MOCK 0x71, both cold", g);
    }

    function test_gas_validate_mldsa() public {
        live();
        require(lands("rotToMl"), "rotate");
        PqAccount.PackedUserOperation memory o = abi.decode(fx("mlUop7"), (PqAccount.PackedUserOperation));
        vm.etch(address(EP), address(new MeterMlB()).code);
        (uint256 g, bool ok) = MeterMlB(address(EP)).measure(ACCT,
            abi.encodeCall(PqAccount.validateUserOp, (o, bytes32(0), 0)));
        require(ok && acct().nonce() == 8, "validated");
        emit log_named_uint("[meter] validateUserOp, ML-DSA-65 via wrapper + MOCK 0x71", g);
    }
}
