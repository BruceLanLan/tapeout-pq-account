// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../src/WotsMlDsa65Verifier.sol";
import "../src/PqAccount.sol";
import "./XLayerMlDsa65Wrapper.t.sol";
import "./XLayerKat.sol";

interface VmH {
    function etch(address, bytes calldata) external;
    function store(address, bytes32, bytes32) external;
    function readFileBinary(string calldata) external view returns (bytes memory);
}

/// PqAccount with its inline WOTS+C root computation exposed: the differential reference for the verifier's copy.
contract RootOkHarness is PqAccount {
    constructor()
        PqAccount(Key(address(0), bytes32(uint256(1)), bytes32(uint256(2))), 8,
                  Key(address(0), bytes32(uint256(3)), bytes32(uint256(4))), 4, 7 days, address(0xEE)) {}

    function rootOk(bytes32 seed, bytes32 m, uint256 salt, uint256 leaf, bytes32[] calldata sig,
                    bytes32[] calldata auth) external pure returns (bool, bytes32) {
        return _rootOk(seed, m, salt, leaf, sig, auth);
    }
}

/// Fixture: scripts/hybrid_fixtures.py (valid WOTS+C signature, H = 8, leaf 5; pseudo-random ML-DSA-65 bytes that
/// the ExpectInput stand-in accepts in the precompile's order pk ‖ sig ‖ m). The stand-in does not verify ML-DSA;
/// the real precompile is checked on the X Layer testnet node (scripts/xlayer_pqc_testnet.py, part 7).
contract WotsMlDsa65VerifierTest {
    VmH constant vm = VmH(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant P = 0x786C617965720000000000000000000000000100;
    uint256 constant H = 8;
    // offsets for H = 8
    uint256 constant O_ROOT = 32;
    uint256 constant O_MLPK = 64;
    uint256 constant O_M = 2016;
    uint256 constant O_LEAF = 2048;
    uint256 constant O_SALT = 2080;
    uint256 constant O_CHAINS = 2112;
    uint256 constant O_AUTH = 4160;
    uint256 constant O_MLSIG = 4416;
    uint256 constant LEN = 7725;

    function _fx() internal view returns (bytes memory) {
        bytes memory d = vm.readFileBinary("test/fixtures/wots-mldsa65-input.bin");
        require(d.length == LEN, "fixture length");
        return d;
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

    function _armStandIn(bytes memory d) internal {
        vm.etch(P, address(new ExpectInput()).code);
        vm.store(P, 0, keccak256(bytes.concat(_slice(d, O_MLPK, 1952), _slice(d, O_MLSIG, 3309), _slice(d, O_M, 32))));
    }

    function test_differential_root_matches_account() public {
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

    function test_and_and_fail_closed() public {
        bytes memory d = _fx();
        WotsMlDsa65Verifier v = WotsMlDsa65Verifier(XLayerKat.deploy(H, 100_000));
        require(_q(address(v), d) == 0, "no precompile -> 0");
        _armStandIn(d);
        require(_q(address(v), d) == 1, "both valid -> 1");

        // ML-DSA half broken, WOTS+C valid
        require(_q(address(v), _flip(d, O_MLSIG + 1000)) == 0, "flipped ML-DSA signature -> 0");
        require(_q(address(v), _flip(d, O_MLPK + 7)) == 0, "flipped ML-DSA pk -> 0");
        // WOTS+C half broken, ML-DSA bytes unchanged (the stand-in would still answer 1 for them)
        require(_q(address(v), _flip(d, O_CHAINS + 32 * 17 + 5)) == 0, "flipped WOTS chain -> 0");
        require(_q(address(v), _flip(d, O_AUTH + 32 * 3 + 9)) == 0, "flipped auth node -> 0");
        require(_q(address(v), _flip(d, O_LEAF + 31)) == 0, "other leaf index -> 0");
        require(_q(address(v), _flip(d, O_SALT + 31)) == 0, "other salt -> 0");
        require(_q(address(v), _flip(d, O_ROOT + 1)) == 0, "other root -> 0");
        require(_q(address(v), _flip(d, 3)) == 0, "other pubSeed -> 0");
        require(_q(address(v), _flip(d, O_M + 4)) == 0, "other message -> 0");
        bytes memory far = bytes.concat(d);
        far[O_LEAF + 30] = bytes1(uint8(1));                              // leaf 256 + 5 >= 2^8
        require(_q(address(v), far) == 0, "leaf out of range -> 0");
        // length
        require(_q(address(v), bytes.concat(d, hex"00")) == 0, "longer -> 0");
        require(_q(address(v), _slice(d, 0, LEN - 1)) == 0, "shorter -> 0");
        require(_q(address(v), "") == 0, "empty -> 0");
        // a verifier built for another height refuses this key's input
        require(_q(XLayerKat.deploy(9, 100_000), d) == 0, "H = 9 verifier -> 0");
        // precompile misbehaving
        vm.etch(P, hex"600260005260206000f3");
        require(_q(address(v), d) == 0, "2 is not 1");
        vm.etch(P, hex"600160005260406000f3");
        require(_q(address(v), d) == 0, "64 bytes");
        vm.etch(P, hex"60006000fd");
        require(_q(address(v), d) == 0, "revert -> 0");
    }

    function test_gas_cap() public {
        bytes memory d = _fx();
        WotsMlDsa65Verifier v = WotsMlDsa65Verifier(XLayerKat.deploy(H, 5_000));
        vm.etch(P, hex"5b600056");                                        // loops until out of gas
        require(_q(address(v), d) == 0, "out of gas inside the cap -> 0, verifier still answers");
    }

    /// "" when the verifier deploys, else the constructor's revert reason ("?" when it is not a string).
    function _why(uint256 cap) internal returns (string memory) {
        try new WotsMlDsa65Verifier(H, cap) { return ""; }
        catch Error(string memory r) { return r; }
        catch { return "?"; }
    }

    function _is(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }

    /// Round 3, R3-E: only something that accepts the known vector in X Layer's order, and refuses it with one bit
    /// flipped, can sit behind a deployed verifier.
    function test_xlayer_deploy_self_check() public {
        string memory refused = "KAT: valid vector refused";
        bytes memory good = XLayerKat.input();
        require(P.code.length == 0 && _is(_why(100_000), refused), "precompile not live -> no deploy");
        vm.etch(P, hex"600160005260206000f3");
        require(_is(_why(100_000), "KAT: flipped signature accepted"), "answers 1 to everything -> no deploy");
        vm.etch(P, hex"600060005260206000f3");
        require(_is(_why(100_000), refused), "answers 0 to everything -> no deploy");
        vm.etch(P, hex"600160005260406000f3");
        require(_is(_why(100_000), refused), "answers 64 bytes -> no deploy");
        vm.etch(P, hex"60006000fd");
        require(_is(_why(100_000), refused), "reverts -> no deploy");
        vm.etch(P, hex"5b600056");
        require(_is(_why(100_000), refused), "burns the gas cap -> no deploy");

        vm.etch(P, type(AcceptSetXLayer).runtimeCode);
        bytes memory bscOrder = bytes.concat(MlDsa65Kat.pk(), MlDsa65Kat.M, MlDsa65Kat.sig());
        vm.store(P, keccak256(bscOrder), bytes32(uint256(1)));
        require(_is(_why(100_000), refused), "takes only BEP-736's order -> no deploy");
        vm.store(P, keccak256(good), bytes32(uint256(1)));
        require(_is(_why(100_000), ""), "accepts the vector -> deploys");
        require(_is(_why(1_000), refused), "a cap the precompile cannot run in -> no deploy");
        bytes memory sigFlip = _flip(good, 1952 + 100);
        bytes memory mFlip = _flip(good, 5261);
        vm.store(P, keccak256(sigFlip), bytes32(uint256(1)));
        require(_is(_why(100_000), "KAT: flipped signature accepted"), "also takes a flipped signature");
        vm.store(P, keccak256(sigFlip), bytes32(0));
        vm.store(P, keccak256(mFlip), bytes32(uint256(1)));
        require(_is(_why(100_000), "KAT: flipped message accepted"), "also takes a flipped message");
    }
}
