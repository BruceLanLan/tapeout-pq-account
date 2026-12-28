// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../src/WotsMlDsa65VerifierBep736.sol";
import "../src/WotsMlDsa65VerifierEip8051.sol";
import "./WotsMlDsa65Verifier.t.sol";

/// Same fixture as test/WotsMlDsa65VerifierEip8051.t.sol (scripts/hybrid_fixtures_eip8051.py: EIP-8051's own ML-DSA-65
/// vector, FIPS 204 pure, empty context, checked by OpenSSL; a TEST WOTS+C half). BEP-736 (PR #743) verifies the same
/// FIPS 204 pure / empty-context signature, only in another input order. forge has no BSC precompile, so a stand-in
/// at 0x71 answers 1 for exactly the bytes BEP-736's order gives (pk ‖ m ‖ sig). Nothing here is judged by the BSC
/// client. The verifier's constructor checks its precompile with that same vector (src/MlDsa65Kat.sol), so the stand-in
/// is armed before every deployment; it is unchanged and still accepts exactly one input.
/// Answers 1 for every input whose keccak256 has a non-zero storage slot, else 0: a stand-in that can be told to
/// accept more than one input (the deploy-time self-check must refuse it when a flipped vector is among them).
contract AcceptSetBep736 {
    fallback(bytes calldata d) external returns (bytes memory) {
        bytes32 k = keccak256(d);
        uint256 r;
        assembly { r := sload(k) }
        return abi.encode(r != 0 ? uint256(1) : uint256(0));
    }
}

contract WotsMlDsa65VerifierBep736Test {
    VmH constant vm = VmH(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant P = address(0x71);                // BEP-736 MLDSA65VERIFY in PR #743
    address constant P8051 = address(0x25);
    address constant XL = 0x786C617965720000000000000000000000000100;
    uint256 constant H = 8;
    uint256 constant O_ROOT = 32;
    uint256 constant O_MLPK = 64;
    uint256 constant O_M = 2016;
    uint256 constant O_LEAF = 2048;
    uint256 constant O_SALT = 2080;
    uint256 constant O_CHAINS = 2112;
    uint256 constant O_AUTH = 4160;
    uint256 constant O_MLSIG = 4416;
    uint256 constant LEN = 7725;

    function _fx() internal view returns (bytes memory d) {
        d = vm.readFileBinary("test/fixtures/wots-mldsa65-eip8051-input.bin");
        require(d.length == LEN, "fixture length");
    }

    function _slice(bytes memory d, uint256 from, uint256 n) internal pure returns (bytes memory s) {
        s = new bytes(n);
        for (uint256 i; i < n; ++i) s[i] = d[from + i];
    }

    function _word(bytes memory d, uint256 at) internal pure returns (bytes32 w) {
        assembly { w := mload(add(add(d, 32), at)) }
    }

    function _flip(bytes memory d, uint256 at) internal pure returns (bytes memory c) {
        c = bytes.concat(d);
        c[at] = bytes1(uint8(c[at]) ^ 1);
    }

    function _q(address v, bytes memory d) internal view returns (uint256 r) {
        (bool ok, bytes memory ret) = v.staticcall(d);
        require(ok && ret.length == 32, "verifier must answer one word, never revert");
        r = abi.decode(ret, (uint256));
    }

    function _bscInput(bytes memory d) internal pure returns (bytes memory) {
        return bytes.concat(_slice(d, O_MLPK, 1952), _slice(d, O_M, 32), _slice(d, O_MLSIG, 3309));
    }

    function _arm(address at, bytes memory input) internal {
        vm.etch(at, address(new ExpectInput()).code);
        vm.store(at, 0, keccak256(input));
    }

    /// "" when the verifier deploys, else the constructor's revert reason ("?" when it is not a string).
    function _why(uint256 h, uint256 cap, address at) internal returns (string memory) {
        try new WotsMlDsa65VerifierBep736(h, cap, at) { return ""; }
        catch Error(string memory r) { return r; }
        catch { return "?"; }
    }

    function _is(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }

    function test_bep736_differential_root_matches_account() public {
        bytes memory d = _fx();
        bytes32[] memory sig = new bytes32[](64);
        bytes32[] memory auth = new bytes32[](H);
        for (uint256 i; i < 64; ++i) sig[i] = _word(d, O_CHAINS + 32 * i);
        for (uint256 i; i < H; ++i) auth[i] = _word(d, O_AUTH + 32 * i);
        RootOkHarness a = new RootOkHarness();
        (bool sumOk, bytes32 node) = a.rootOk(_word(d, 0), _word(d, O_M), uint256(_word(d, O_SALT)),
                                              uint256(_word(d, O_LEAF)), sig, auth);
        require(sumOk && node == _word(d, O_ROOT), "account's inline WOTS+C gives the fixture root");
    }

    function test_bep736_input_order_and_fail_closed() public {
        bytes memory d = _fx();
        require(_bscInput(d).length == 5293, "BEP-736 ML-DSA-65 input is 5293 bytes");
        _arm(P, _bscInput(d));                             // the constructor's self-check needs the stand-in first
        WotsMlDsa65VerifierBep736 v = new WotsMlDsa65VerifierBep736(H, 100_000, P);
        vm.etch(P, "");
        require(_q(address(v), d) == 0, "precompile gone after deployment -> 0");
        // stand-ins armed for the other two orders at 0x71: this verifier's call matches neither
        _arm(P, bytes.concat(_slice(d, O_MLPK, 1952), _slice(d, O_MLSIG, 3309), _slice(d, O_M, 32)));
        require(_q(address(v), d) == 0, "X Layer order (pk sig m) at 0x71 -> 0");
        _arm(P, bytes.concat(_slice(d, O_M, 32), _slice(d, O_MLSIG, 3309), _slice(d, O_MLPK, 1952)));
        require(_q(address(v), d) == 0, "EIP-8051 order (m sig pk) at 0x71 -> 0");
        _arm(P, _bscInput(d));
        require(_q(address(v), d) == 1, "both valid, BEP-736 order -> 1");
        // the other two ports on the same bytes do not call 0x71 in this order
        require(_q(XLayerKat.deploy(H, 100_000), d) == 0, "X Layer verifier -> 0");
        _arm(P8051, bytes.concat(_slice(d, O_M, 32), _slice(d, O_MLSIG, 3309), _slice(d, O_MLPK, 1952)));
        WotsMlDsa65VerifierEip8051 e = new WotsMlDsa65VerifierEip8051(H, 100_000, P8051);
        require(_q(address(e), d) == 1, "EIP-8051 verifier with its own stand-in at 0x25 -> 1");
        vm.etch(P8051, "");
        require(_q(address(e), d) == 0, "EIP-8051 verifier, nothing at 0x25 -> 0 (it does not call 0x71)");
        // the EIP-8051 verifier pointed at 0x71 (wrong order) and this one pointed at 0x72 cannot be deployed
        try new WotsMlDsa65VerifierEip8051(H, 100_000, P) {
            revert("EIP-8051 verifier deployed on the BEP-736 stand-in");
        } catch {}
        require(_is(_why(H, 100_000, address(0x72)), "KAT: valid vector refused"), "0x72 (SLH-DSA): no deploy");

        require(_q(address(v), _flip(d, O_MLSIG + 1000)) == 0, "flipped ML-DSA signature -> 0");
        require(_q(address(v), _flip(d, O_MLPK + 7)) == 0, "flipped ML-DSA pk -> 0");
        require(_q(address(v), _flip(d, O_CHAINS + 32 * 17 + 5)) == 0, "flipped WOTS chain -> 0");
        require(_q(address(v), _flip(d, O_AUTH + 32 * 3 + 9)) == 0, "flipped auth node -> 0");
        require(_q(address(v), _flip(d, O_LEAF + 31)) == 0, "other leaf index -> 0");
        require(_q(address(v), _flip(d, O_SALT + 31)) == 0, "other salt -> 0");
        require(_q(address(v), _flip(d, O_ROOT + 1)) == 0, "other root -> 0");
        require(_q(address(v), _flip(d, 3)) == 0, "other pubSeed -> 0");
        require(_q(address(v), _flip(d, O_M + 4)) == 0, "other message -> 0");
        require(_q(address(v), bytes.concat(d, hex"00")) == 0, "longer -> 0");
        require(_q(address(v), _slice(d, 0, LEN - 1)) == 0, "shorter -> 0");
        require(_q(address(v), "") == 0, "empty -> 0");
        require(_q(address(new WotsMlDsa65VerifierBep736(9, 100_000, P)), d) == 0, "H = 9 verifier -> 0");
        vm.etch(P, hex"600260005260206000f3");
        require(_q(address(v), d) == 0, "2 is not 1");
        vm.etch(P, hex"600160005260406000f3");
        require(_q(address(v), d) == 0, "64 bytes");
        vm.etch(P, hex"60006000fd");
        require(_q(address(v), d) == 0, "revert -> 0");
    }

    function test_bep736_gas_cap_and_zero_address() public {
        bytes memory d = _fx();
        _arm(P, _bscInput(d));
        require(_is(_why(H, 1_000, P), "KAT: valid vector refused"), "a cap the precompile cannot run in: no deploy");
        WotsMlDsa65VerifierBep736 v = new WotsMlDsa65VerifierBep736(H, 20_000, P);
        vm.etch(P, hex"5b600056");                                        // loops until out of gas
        require(_q(address(v), d) == 0, "out of gas inside the cap -> 0, verifier still answers");
        try new WotsMlDsa65VerifierBep736(H, 100_000, address(0)) {
            revert("zero precompile address accepted");
        } catch {}
    }

    /// The constructor's self-check: only something that accepts the known vector in this verifier's order and
    /// refuses it with one bit flipped can sit behind a deployed verifier.
    function test_bep736_deploy_self_check_refuses_bad_precompiles() public {
        bytes memory d = _fx();
        bytes memory good = _bscInput(d);
        string memory refused = "KAT: valid vector refused";
        require(P.code.length == 0, "nothing at the precompile address yet");
        require(_is(_why(H, 100_000, P), refused), "no code at the address -> no deploy");
        vm.etch(P, hex"600160005260206000f3");
        require(_is(_why(H, 100_000, P), "KAT: flipped signature accepted"), "answers 1 to everything -> no deploy");
        vm.etch(P, hex"600060005260206000f3");
        require(_is(_why(H, 100_000, P), refused), "answers 0 to everything -> no deploy");
        vm.etch(P, hex"600260005260206000f3");
        require(_is(_why(H, 100_000, P), refused), "answers 2 -> no deploy");
        vm.etch(P, hex"600160005260406000f3");
        require(_is(_why(H, 100_000, P), refused), "answers 64 bytes -> no deploy");
        vm.etch(P, hex"60006000fd");
        require(_is(_why(H, 100_000, P), refused), "reverts -> no deploy");
        vm.etch(P, hex"5b600056");
        require(_is(_why(H, 100_000, P), refused), "burns the gas cap -> no deploy");
        _arm(P, bytes.concat(_slice(d, O_M, 32), _slice(d, O_MLSIG, 3309), _slice(d, O_MLPK, 1952)));
        require(_is(_why(H, 100_000, P), refused), "armed for EIP-8051's order -> no deploy");

        // accepts the vector AND one flipped copy of it: each negative case is checked on its own
        bytes memory sigFlip = _flip(good, 1984 + 100);
        bytes memory mFlip = _flip(good, 1952);
        vm.etch(P, address(new AcceptSetBep736()).code);
        vm.store(P, keccak256(good), bytes32(uint256(1)));
        require(_is(_why(H, 100_000, P), ""), "accepts exactly the vector -> deploys");
        vm.store(P, keccak256(sigFlip), bytes32(uint256(1)));
        require(_is(_why(H, 100_000, P), "KAT: flipped signature accepted"), "also takes a flipped signature");
        vm.store(P, keccak256(sigFlip), bytes32(0));
        vm.store(P, keccak256(mFlip), bytes32(uint256(1)));
        require(_is(_why(H, 100_000, P), "KAT: flipped message accepted"), "also takes a flipped message");
        vm.store(P, keccak256(good), bytes32(0));
        require(_is(_why(H, 100_000, P), refused), "takes only the flipped message");
    }

    function test_bep736_deploy_self_check_passes_and_behaviour_holds() public {
        bytes memory d = _fx();
        _arm(P, _bscInput(d));
        require(_is(_why(H, 100_000, P), ""), "proper stand-in -> deploys");
        WotsMlDsa65VerifierBep736 v = new WotsMlDsa65VerifierBep736(H, 100_000, P);
        require(_q(address(v), d) == 1, "both valid -> 1");
        require(_q(address(v), _flip(d, O_MLSIG + 100)) == 0, "the self-check's flipped signature bit -> 0");
        require(_q(address(v), _flip(d, O_M)) == 0, "the self-check's flipped message bit -> 0");
        require(_q(address(v), _flip(d, O_CHAINS)) == 0, "flipped WOTS chain -> 0");
        // the check ran once: what the address does later is the chain's business, the verifier still fails closed
        vm.etch(P, "");
        require(_q(address(v), d) == 0, "precompile gone -> 0");
        // and it still never reverts, whatever the address became
        vm.etch(P, hex"60006000fd");
        require(_q(address(v), d) == 0, "precompile reverts -> 0");
    }
}
