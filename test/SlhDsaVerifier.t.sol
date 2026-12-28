// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../src/SlhDsaVerifier.sol";
import "../src/PqAccount.sol";
import "../src/Bep736Wrapper.sol";

interface VmS2 {
    function etch(address, bytes calldata) external;
    function store(address, bytes32, bytes32) external;
    function load(address, bytes32) external view returns (bytes32);
    function deal(address, uint256) external;
    function readFileBinary(string calldata) external view returns (bytes memory);
    function warp(uint256) external;
}

/// CALL + callee gas inside an etched contract (foundry isolate = true; see test/p1/VerifyGas.t.sol).
contract MeterS {
    function measure(address t, bytes calldata cd) external returns (uint256 g, bool ok, uint256 r) {
        bytes memory c = cd;
        assembly {
            g := gas()
            ok := call(gas(), t, 0, add(c, 32), mload(c), 0, 0)
            g := sub(g, gas())
            if and(ok, eq(returndatasize(), 32)) { returndatacopy(0, 0, 32) r := mload(0) }
        }
    }
}

/// P2-1: SLH-DSA-SHA2-128s verifier (EVM code, BEP-736 interface) alone and as a PqAccount v6 key.
/// Fixtures: scripts/slh_fixtures.py (signatures from pq/slhdsa.py, byte-identical to OpenSSL).
contract SlhDsaVerifierTest {
    VmS2 constant vm = VmS2(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant VER = address(0xb5);
    address payable constant A = payable(address(0xa8));
    address payable constant P = payable(address(0xa9));
    address constant METER = address(0x3e7e5);

    bytes[] raw;
    bytes32[3] roots;
    bytes[] pks;
    bytes32[4] wk;      // K root/seed (A's primary), KB root/seed (P's backup)
    bytes init;
    bytes exe;

    event log_named_uint(string key, uint256 val);

    function setUp() public {
        (raw, roots, pks, wk, init, exe) = abi.decode(vm.readFileBinary("test/fixtures/slh-ops.bin"),
                                                      (bytes[], bytes32[3], bytes[], bytes32[4], bytes, bytes));
        vm.etch(VER, address(new SlhDsaSha2_128sVerifier()).code);
        vm.etch(METER, address(new MeterS()).code);
        vm.warp(1_000_000);
    }

    function verify(bytes memory input) internal view returns (bool ok, uint256 r) {
        bytes memory ret;
        (ok, ret) = VER.staticcall(input);
        if (ok && ret.length == 32) r = abi.decode(ret, (uint256));
    }

    function test_valid_signatures() public {
        for (uint256 i; i < raw.length; ++i) {
            (bool ok, uint256 r) = verify(raw[i]);
            require(ok && r == 1, "valid signature rejected");
        }
        (uint256 g, bool ok2, uint256 r2) = MeterS(METER).measure(VER, raw[0]);
        require(ok2 && r2 == 1, "metered");
        emit log_named_uint("[meter] SLH-DSA-SHA2-128s verify (EVM), cold, CALL incl.", g);
    }

    /// One flipped bit anywhere (pk, message, R, every FORS tree, every hypertree layer) must give 0, never revert.
    function test_tampered_rejected() public view {
        bytes memory x = raw[0];
        uint256[] memory pos = new uint256[](24);
        uint256 n;
        pos[n++] = 0; pos[n++] = 17; pos[n++] = 31;                    // PK.seed, PK.root
        pos[n++] = 32; pos[n++] = 63;                                  // message
        pos[n++] = 64; pos[n++] = 79;                                  // R
        for (uint256 i; i < 14; i += 3) pos[n++] = 80 + i * 208 + (i % 13) * 16 + 3;   // FORS sk / auth
        for (uint256 j; j < 7; ++j) pos[n++] = 2992 + j * 704 + (j * 97) % 704;         // each XMSS layer
        pos[n++] = 7919;                                               // last byte
        for (uint256 i; i < n; ++i) {
            bytes memory y = bytes.concat(x);
            y[pos[i]] = bytes1(uint8(y[pos[i]]) ^ 1);
            (bool ok, uint256 r) = verify(y);
            require(ok && r == 0, "tampered input accepted or reverted");
        }
        // wrong signature for the other message
        bytes memory z = bytes.concat(x);
        for (uint256 i = 32; i < 64; ++i) z[i] = raw[1][i];
        (bool ok3, uint256 r3) = verify(z);
        require(ok3 && r3 == 0, "signature reused for another message");
    }

    /// Every 16-byte block of the input (pk, message, R, all FORS and hypertree nodes): one flipped bit -> 0.
    /// Shows that no part of the signature is ignored.
    function test_every_block_matters() public view {
        bytes memory x = raw[1];
        for (uint256 b; b < 7920 / 16; ++b) {
            uint256 at = b * 16 + (b % 16);
            x[at] = bytes1(uint8(x[at]) ^ 0x80);
            (bool ok, uint256 r) = verify(x);
            require(ok && r == 0, "block ignored");
            x[at] = bytes1(uint8(x[at]) ^ 0x80);
        }
        (bool ok2, uint256 r2) = verify(x);
        require(ok2 && r2 == 1, "restored");
    }

    /// Wrapper: dead precompile -> 0; a live one (simulated by etching code that returns 1 / 2 / 64 bytes) -> only
    /// an exact single word 1 counts; wrong input length -> 0 without calling.
    function test_bep736_wrapper() public {
        Bep736Wrapper w = new Bep736Wrapper(address(0x102), 7920, 100_000);
        (bool ok, bytes memory ret) = address(w).staticcall(raw[0]);
        require(ok && abi.decode(ret, (uint256)) == 0, "dead precompile");
        vm.etch(address(0x102), hex"600160005260206000f3");                // returns uint256(1)
        (ok, ret) = address(w).staticcall(raw[0]);
        require(ok && abi.decode(ret, (uint256)) == 1, "live precompile");
        (ok, ret) = address(w).staticcall(bytes.concat(raw[0], hex"00"));
        require(ok && abi.decode(ret, (uint256)) == 0, "length");
        vm.etch(address(0x102), hex"600260005260206000f3");                // returns uint256(2)
        (ok, ret) = address(w).staticcall(raw[0]);
        require(ok && abi.decode(ret, (uint256)) == 0, "2");
        vm.etch(address(0x102), hex"600160005260406000f3");                // returns 64 bytes
        (ok, ret) = address(w).staticcall(raw[0]);
        require(ok && abi.decode(ret, (uint256)) == 0, "64 bytes");
        vm.etch(address(0x102), address(new SlhDsaSha2_128sVerifier()).code);   // too expensive for the cap
        (ok, ret) = address(w).staticcall(raw[0]);
        require(ok && abi.decode(ret, (uint256)) == 0, "gas cap");
    }

    function _wrapperWhy(address p, uint256 len, uint256 cap) internal returns (string memory) {
        try new Bep736Wrapper(p, len, cap) { return ""; }
        catch Error(string memory r) { return r; }
        catch { return "?"; }
    }

    /// Wrapper constructor: zero address, zero input length and zero gas cap are refused; the smallest non-zero
    /// values deploy and are what the getters report.
    function test_bep736_wrapper_constructor() public {
        require(keccak256(bytes(_wrapperWhy(address(0), 7920, 100_000))) == keccak256("precompile"), "zero address");
        require(keccak256(bytes(_wrapperWhy(address(0x102), 0, 100_000))) == keccak256("length"), "zero length");
        require(keccak256(bytes(_wrapperWhy(address(0x102), 7920, 0))) == keccak256("gas cap"), "zero gas cap");
        require(bytes(_wrapperWhy(address(0x102), 7920, 100_000)).length == 0, "usual arguments deploy");
        Bep736Wrapper w = new Bep736Wrapper(address(1), 1, 1);
        require(w.precompile() == address(1) && w.inputLength() == 1 && w.gasCap() == 1, "smallest arguments");
    }

    /// X Layer testnet: SLH-DSA-SHA2-128s precompile at 0x786C…0101, same BEP-736 input (pk ‖ msg ‖ sig, 7,920 bytes,
    /// pure, empty context) and output. Offline regression of the wrapper on that address, with our EVM verifier etched
    /// there as a stand-in (the real precompile is checked against the testnet node by scripts/xlayer_pqc_testnet.py).
    function test_xlayer_wrapper_standin() public {
        address xl = 0x786C617965720000000000000000000000000101;
        Bep736Wrapper w = new Bep736Wrapper(xl, 7920, 2_000_000);
        (bool ok, bytes memory ret) = address(w).staticcall(raw[0]);
        require(ok && abi.decode(ret, (uint256)) == 0, "no precompile -> 0");
        vm.etch(xl, address(new SlhDsaSha2_128sVerifier()).code);
        for (uint256 i; i < raw.length; ++i) {
            (ok, ret) = address(w).staticcall(raw[i]);
            require(ok && abi.decode(ret, (uint256)) == 1, "valid");
        }
        bytes memory y = bytes.concat(raw[0]);
        y[7000] = bytes1(uint8(y[7000]) ^ 1);
        (ok, ret) = address(w).staticcall(y);
        require(ok && abi.decode(ret, (uint256)) == 0, "tampered");
    }

    function test_wrong_lengths() public view {
        bytes memory x = raw[0];
        bytes[4] memory bad = [bytes(""), bytes.concat(x, hex"00"), _trunc(x, 7919), _trunc(x, 64)];
        for (uint256 i; i < bad.length; ++i) {
            (bool ok, uint256 r) = verify(bad[i]);
            require(ok && r == 0, "wrong length accepted or reverted");
        }
    }

    function _trunc(bytes memory x, uint256 n) internal pure returns (bytes memory y) {
        y = new bytes(n);
        for (uint256 i; i < n; ++i) y[i] = x[i];
    }

    // ---------------------------------------------------------------- as PqAccount v6 keys

    function _place(address payable at, PqAccount a) internal {
        vm.etch(at, address(a).code);
        for (uint256 s; s < 26; ++s) vm.store(at, bytes32(s), vm.load(address(a), bytes32(s)));
        vm.deal(at, 1 ether);
    }

    /// Account A: primary WOTS, backup SLH-DSA. The backup signs a recovery to a new WOTS primary and a new
    /// SLH-DSA backup (whose PoP is an SLH-DSA signature too).
    function test_slh_backup_recovery() public {
        _place(A, new PqAccount(PqAccount.Key(address(0), wk[0], wk[1]), 4, PqAccount.Key(VER, roots[0], 0), 4,
                                7 days, address(0)));
        vm.store(A, bytes32(uint256(2)), bytes32(uint256(1) << 160));          // nonce = 1
        require(PqAccount(A).backupVerifier() == VER && PqAccount(A).backupVerifierHash() == VER.codehash, "backup");
        (uint256 g, bool ok, ) = MeterS(METER).measure(A, init);
        require(ok && PqAccount(A).pendingRoot() != 0, "initiateRecovery");
        emit log_named_uint("[meter] initiateRecovery: SLH-DSA backup sig + WOTS PoP + SLH-DSA PoP (calldata excl.)", g);
        vm.warp(1_000_000 + 7 days);
        PqAccount(A).finalizeRecovery();
        require(PqAccount(A).backupRoot() == roots[1] && PqAccount(A).backupVerifier() == VER
                && PqAccount(A).verifier() == address(0) && PqAccount(A).epoch() == 1, "finalized");
    }

    /// Account P: primary SLH-DSA (stateless). execute signed by SLH-DSA.
    function test_slh_primary_execute() public {
        _place(P, new PqAccount(PqAccount.Key(VER, roots[2], 0), 4, PqAccount.Key(address(0), wk[2], wk[3]), 4,
                                7 days, address(0)));
        (uint256 g, bool ok, uint256 r) = MeterS(METER).measure(P, exe);
        require(ok && r == 1 && PqAccount(P).nonce() == 1, "execute");
        emit log_named_uint("[meter] execute signed by SLH-DSA (EVM verifier), no-op (calldata excl.)", g);
        (bool again, ) = P.call(exe);
        require(!again, "replay");
    }
}
