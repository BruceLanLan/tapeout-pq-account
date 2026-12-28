// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../src/PqAccount8141.sol";

interface Vm8141 {
    struct DebugStep {
        uint256[] stack;
        bytes memoryInput;
        uint8 opcode;
        uint64 depth;
        bool isOutOfGas;
        address contractAddr;
    }
    function etch(address, bytes calldata) external;
    function store(address, bytes32, bytes32) external;
    function load(address, bytes32) external view returns (bytes32);
    function deal(address, uint256) external;
    function readFileBinary(string calldata) external view returns (bytes memory);
    function warp(uint256) external;
    function prank(address) external;
    function startDebugTraceRecording() external;
    function stopAndReturnDebugTraceRecording() external returns (DebugStep[] memory);
    function skip(bool) external;
}

struct Fr {
    uint8 mode;
    uint8 flags;
    address target;
    uint64 execLimit;
    uint64 stateLimit;
    uint256 value;
    bytes data;
}

struct Ftx {
    address sender;
    uint256 nonce;
    uint256 maxFee;
    uint256 maxPrio;
    uint256 blobCount;
    Fr[] frames;
}

/// A faithful-enough EIP-8141 frame-transaction state machine ("Behavior" section) plus the introspection
/// opcodes, served from transient storage. Etched at Frame.ENV. Not emulated: fee collection, state gas, receipts,
/// atomic batches (a batched frame aborts the harness), DEFAULT-mode frames other than as plain calls from 0xaa.
contract FrameEnv {
    Vm8141 constant vm = Vm8141(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant EXPIRY = 0x81413f0cF12e9b6a49B1D0439E081c577D57FfFf;
    /// Execution gas the expiry frame needs: the target's cold access is charged inside the frame (8141: "a
    /// resolved_target's warm/cold access is charged at frame entry within the frame's own limits.execution"),
    /// 3,000 under EIP-8038 (COLD_ACCOUNT_ACCESS 2,600 -> 3,000), plus ~51 for the verifier's bytecode 【自算】.
    uint256 constant EXPIRY_GAS = 3_051;
    mapping(address => uint256) public protoNonce;
    bool public recordTrace;
    bytes public lastVerifyRevert;   // what the last failed VERIFY frame returned: tests can ask for the reason
    uint256 public tracedOps;        // opcodes executed by tx.sender's code in its VERIFY frame
    uint256 public bannedOps;        // of which banned in the public mempool's validation prefix
    uint256 public outsideCalls;     // calls of any kind except STATICCALL to a precompile (or to this harness)
    uint256 public badGas;           // GAS not immediately followed by a *CALL
    bool public traceUnavailable;    // forge runs without a tracer unless -vvv (or more) is given

    function _t(uint256 slot, uint256 v) private { assembly { tstore(slot, v) } }

    function _load(Ftx memory t) private {
        _t(0x1000, 6);
        _t(0x1001, t.nonce);
        _t(0x1002, uint160(t.sender));
        _t(0x1003, t.maxPrio);
        _t(0x1004, t.maxFee);
        _t(0x1007, t.blobCount);
        _t(0x1009, t.frames.length);
        for (uint256 i; i < t.frames.length; ++i) {
            Fr memory f = t.frames[i];
            uint256 b = 0x2000 + i * 16;
            _t(b, uint160(f.target));
            _t(b + 1, f.execLimit);
            _t(b + 2, f.mode);
            _t(b + 3, f.flags);
            _t(b + 4, f.data.length);
            _t(b + 6, f.flags & 3);
            _t(b + 7, (f.flags >> 2) & 1);
            _t(b + 8, f.value);
            _t(b + 9, f.stateLimit);
            bytes memory d = f.data;
            for (uint256 w; w * 32 < d.length; ++w) {
                uint256 x;
                assembly { x := mload(add(add(d, 32), mul(w, 32))) }
                if ((w + 1) * 32 > d.length) x &= ~(type(uint256).max >> ((d.length - w * 32) * 8));
                _t(0x100000 + i * 0x10000 + w, x);
            }
        }
    }

    /// Runs one frame transaction. valid = false means the transaction is invalid (cannot be included).
    function exec(bytes calldata enc) external returns (bool valid, uint8[] memory status, uint256 verifyGas) {
        Ftx memory t = abi.decode(enc, (Ftx));
        _load(t);
        status = new uint8[](t.frames.length);
        if (t.nonce != protoNonce[t.sender]) return (false, status, 0);
        if (t.sender.balance == type(uint256).max) revert();   // touch: tx.sender starts warm (8141 / EIP-2929)
        // static rules (8141 "Constraints"): only SENDER frames carry value; at most one expiry verifier frame; PROOF
        // frames come first, with no flags and no state gas
        uint256 expiries;
        for (uint256 i; i < t.frames.length; ++i) {
            if (t.frames[i].mode > 3) return (false, status, 0);
            if (t.frames[i].mode != 2 && t.frames[i].value != 0) return (false, status, 0);
            if (t.frames[i].mode == 3 && ((i > 0 && t.frames[i - 1].mode != 3) || t.frames[i].flags != 0
                || t.frames[i].stateLimit != 0 || t.frames[i].data.length < 66)) return (false, status, 0);
            if (t.frames[i].mode == 1 && t.frames[i].target == EXPIRY && ++expiries > 1) return (false, status, 0);
        }
        bool approved;
        bool payer;
        for (uint256 i; i < t.frames.length; ++i) {
            Fr memory f = t.frames[i];
            require(f.flags & 4 == 0, "harness: atomic batches not emulated");
            _t(0x100A, i);
            _t(0x100B, f.stateLimit);                               // STATE_GAS_LEFT: state gas is not metered here
            if (f.mode == 3) {                                      // taken as proven: no verifier is emulated
                status[i] = 1;
                continue;
            }
            if (f.mode == 1) {
                if (f.target == EXPIRY) {
                    if (f.flags != 0 || f.data.length != 8 || block.timestamp > uint64(bytes8(f.data))
                        || f.execLimit < EXPIRY_GAS || f.stateLimit != 0 || f.value != 0) return (false, status, 0);
                    status[i] = 1;
                    continue;
                }
                bool tracing = recordTrace;
                if (tracing) {
                    try vm.startDebugTraceRecording() { } catch { tracing = false; traceUnavailable = true; }
                }
                vm.prank(address(0xaa));
                uint256 g0 = gasleft();
                (bool ok, bytes memory ret) = f.target.staticcall{gas: f.execLimit}(f.data);
                uint256 g = g0 - gasleft();
                if (tracing) {
                    Vm8141.DebugStep[] memory s = vm.stopAndReturnDebugTraceRecording();
                    for (uint256 j; j < s.length; ++j) {
                        if (s[j].contractAddr != t.sender) continue;
                        uint8 o = s[j].opcode;
                        tracedOps++;
                        if (o == 0x3A || (o >= 0x40 && o <= 0x45) || o == 0x48 || o == 0x4A || o == 0x4B || o == 0xF0
                            || o == 0xF5 || o == 0xF6 || o == 0x3B || o == 0x3C || o == 0x3F || o == 0xFE || o == 0xFF || o == 0x31 || o == 0x47 || o == 0x55)
                            bannedOps++;
                        if (o == 0xF1 || o == 0xF2 || o == 0xF4) outsideCalls++;
                        if (o == 0xFA) {
                            uint160 to = uint160(s[j].stack[1]);
                            if (to != uint160(address(this)) && (to == 0 || to > 0x11)) outsideCalls++;
                        }
                        if (o == 0x5A) {
                            uint8 nx = j + 1 < s.length ? s[j + 1].opcode : 0;
                            if (!(nx == 0xF1 || nx == 0xF2 || nx == 0xF4 || nx == 0xFA)) badGas++;
                        }
                    }
                }
                if (f.target == t.sender) verifyGas = g;
                if (!ok) lastVerifyRevert = ret;
                if (!ok) return (false, status, 0);                 // a failed VERIFY frame invalidates the tx
                if (ret.length == 32 && uint256(bytes32(ret)) >> 232 == 0x8141aa) {
                    uint256 scope = uint256(bytes32(ret)) & 0xff;
                    if (scope == 0 || scope & ~uint256(f.flags & 3) != 0) return (false, status, 0);
                    if (scope & 2 != 0) {
                        if (approved || f.target != t.sender) return (false, status, 0);
                        approved = true;
                    }
                    if (scope & 1 != 0) {
                        if (payer || !approved) return (false, status, 0);
                        payer = true;
                        protoNonce[t.sender]++;                     // the nonce moves at APPROVE
                    }
                }
                status[i] = 1;
            } else if (f.mode == 2) {
                if (!approved) return (false, status, 0);
                vm.prank(t.sender);
                (bool ok, ) = f.target.call{gas: f.execLimit, value: f.value}(f.data);
                status[i] = ok ? 1 : 0;
            } else {
                vm.prank(address(0xaa));
                (bool ok, ) = f.target.call{gas: f.execLimit}(f.data);
                status[i] = ok ? 1 : 0;
            }
        }
        valid = payer;
    }

    function setRecord(bool r) external { recordTrace = r; }


    function resetTrace() external { (tracedOps, bannedOps, outsideCalls, badGas) = (0, 0, 0, 0); }

    function resetNonce(address a) external { protoNonce[a] = 0; }

    /// Emulation overhead of one introspection call, measured on the loaded transaction (see Probe).
    function calibrate(bytes calldata enc, address probe, uint256 bigFrame) external returns (uint256[6] memory c) {
        _load(abi.decode(enc, (Ftx)));
        c = Probe(probe).run(bigFrame);
    }

    /// Emulation overhead of hashing frame i's data, measured on the loaded transaction itself.
    function hashOver(bytes calldata enc, address probe, uint256 i) external returns (uint256) {
        _load(abi.decode(enc, (Ftx)));
        return Probe(probe).hashOver(i);
    }

    /// Introspection opcodes, served from transient storage (op in the first word).
    fallback() external {
        assembly {
            let op := calldataload(0)
            function copyData(i) -> len {
                if eq(tload(add(0x2002, mul(i, 16))), 3) { revert(0, 0) }   // a PROOF frame's data is unreadable
                len := tload(add(0x2000, add(mul(i, 16), 4)))
                let words := div(add(len, 31), 32)
                for { let w := 0 } lt(w, words) { w := add(w, 1) } {
                    mstore(add(0x100, mul(w, 32)), tload(add(0x100000, add(mul(i, 0x10000), w))))
                }
                mstore(add(0x100, mul(words, 32)), 0)
            }
            switch op
            case 0xb0 {
                let p := calldataload(0x20)                             // undefined parameters halt: 0..4, 7, 9, 10, 11
                if or(gt(p, 11), iszero(and(shr(p, 0xe9f), 1))) { revert(0, 0) }
                mstore(0, tload(add(0x1000, p)))
                return(0, 32)
            }
            case 0xb3 {
                let i := calldataload(0x40)
                if iszero(lt(i, tload(0x1009))) { revert(0, 0) }
                mstore(0, tload(add(0x2000, add(mul(i, 16), calldataload(0x20)))))
                return(0, 32)
            }
            case 0xb1 {
                let i := calldataload(0x20)
                if iszero(lt(i, tload(0x1009))) { revert(0, 0) }
                let len := copyData(i)
                mstore(0, mload(add(0x100, calldataload(0x40))))
                return(0, 32)
            }
            case 0xb2 {
                let i := calldataload(0x20)
                if iszero(lt(i, tload(0x1009))) { revert(0, 0) }
                let len := copyData(i)
                return(0x100, len)
            }
            default { revert(0, 0) }
        }
    }
}

/// Measures the emulated introspection calls against their native cost model.
/// c[0] txParam, c[1] frameParam, c[2] frameDataLoad: emulated gas per call minus the opcode's own 2 / 2 / 3.
/// c[3], c[4]: frameDataHash of frame 2 (markLeaf, 36 bytes) and of `big`: emulated gas minus (copy + keccak) done natively.
/// c[5]: data length of `big`.
contract Probe {
    /// Touch memory up to q + len + 32 so neither measurement below pays memory expansion (the real expansion is
    /// in the measured verify gas either way, so it must not be subtracted as overhead).
    function _expand(uint256 len) internal pure {
        assembly { mstore(add(mload(0x40), add(len, 0x20)), 0) }
    }

    /// Native cost of FRAMEDATACOPY + KECCAK256 of len bytes (copy modelled by CALLDATACOPY). The hash is stored so
    /// the optimizer cannot drop it (it did: review 2026-12-05, the 4 KB case missed 798 gas of KECCAK256).
    function _nat(uint256 len) internal view returns (uint256 g) {
        _expand(len);
        uint256 g0 = gasleft();
        assembly {
            let q := mload(0x40)
            calldatacopy(q, 0, len)
            mstore(0, keccak256(q, len))
        }
        g = g0 - gasleft();
    }

    function hashOver(uint256 i) external view returns (uint256) {
        uint256 len = Frame.frameParam(4, i);
        _expand(len);
        uint256 g0 = gasleft();
        Frame.frameDataHash(i, len);
        uint256 emu = g0 - gasleft();
        return emu - _nat(len);
    }

    function run(uint256 big) external view returns (uint256[6] memory c) {
        uint256 g0;
        uint256 N = 20;
        uint256 base;
        g0 = gasleft();
        for (uint256 j; j < N; ++j) { }
        base = g0 - gasleft();
        g0 = gasleft();
        for (uint256 j; j < N; ++j) Frame.txParam(1);
        c[0] = (g0 - gasleft() - base) / N - 2;
        g0 = gasleft();
        for (uint256 j; j < N; ++j) Frame.frameParam(2, 1);
        c[1] = (g0 - gasleft() - base) / N - 2;
        g0 = gasleft();
        for (uint256 j; j < N; ++j) Frame.frameDataLoad(2, 4);
        c[2] = (g0 - gasleft() - base) / N - 3;
        uint256 len = Frame.frameParam(4, big);
        _expand(len);
        g0 = gasleft();
        Frame.frameDataHash(2, 36);
        c[3] = g0 - gasleft() - _nat(36);
        g0 = gasleft();
        Frame.frameDataHash(big, len);
        c[4] = g0 - gasleft() - _nat(len);
        c[5] = len;
    }
}

contract NatCheck is Probe {
    function nat(uint256 len) external view returns (uint256) { return _nat(len); }
}

contract Sink {
    uint256 public calls;
    address public lastSender;
    bytes public lastData;
    fallback() external payable {
        calls++;
        lastSender = msg.sender;
        lastData = msg.data;
    }
}

/// Approves anything (scope 3): isolates the harness's own rules from the account's checks.
contract YesMan8141 {
    fallback() external {
        assembly {
            mstore(0, or(0x8141aa0000000000000000000000000000000000000000000000000000000000, 3))
            return(0, 0x20)
        }
    }
}

contract MockVerifier8141 {
    fallback(bytes calldata input) external returns (bytes memory) {
        if (input.length != 96) return abi.encode(uint256(0));
        return abi.encode(keccak256(input[0:64]) == bytes32(input[64:96]) ? uint256(1) : uint256(0));
    }
}

/// PqAccount8141 under an emulated EIP-8141 (see FrameEnv). Fixtures: scripts/p8141_fixtures.py.
contract PqAccount8141Test {
    Vm8141 constant vm = Vm8141(address(uint160(uint256(keccak256("hevm cheat code")))));
    address payable constant A = payable(address(0xa7));
    address payable constant B = payable(address(0xab));
    address constant SINK = address(0xc0);
    address constant MOCK = address(0xb0);
    FrameEnv constant ENV = FrameEnv(Frame.ENV);
    uint256 constant FEE_CAP = 1e16;
    uint256 constant PRIO_CAP = 3 gwei;

    bytes32[8] keys;
    bytes32 pkM;
    uint256 bBase;
    mapping(bytes32 => bytes) ops;
    Probe probe;

    event log_named_uint(string key, uint256 val);
    event log_named_string(string key, string val);

    function setUp() public {
        string[] memory names;
        bytes[] memory raw;
        (keys, pkM, bBase, names, raw) = abi.decode(vm.readFileBinary("test/fixtures/p8141-ops.bin"),
                                                   (bytes32[8], bytes32, uint256, string[], bytes[]));
        for (uint256 i; i < names.length; ++i) ops[keccak256(bytes(names[i]))] = raw[i];
        vm.etch(Frame.ENV, address(new FrameEnv()).code);
        vm.etch(SINK, address(new Sink()).code);
        vm.etch(MOCK, address(new MockVerifier8141()).code);
        probe = new Probe();
        _place(A, new PqAccount8141(PqAccount.Key(address(0), keys[0], keys[1]), 4,
                                    PqAccount.Key(address(0), keys[2], keys[3]), 4, 7 days, address(0xE7)));
        _place(B, new PqAccount8141(PqAccount.Key(address(0), keys[6], keys[7]), 20,
                                    PqAccount.Key(address(0), keys[2], keys[3]), 4, 7 days, address(0xE7)));
        ENV.resetNonce(A);
        ENV.resetNonce(B);
        vm.warp(1_000_000);
    }

    function _place(address payable at, PqAccount a) internal {
        vm.etch(at, address(a).code);
        for (uint256 s; s < 26; ++s) vm.store(at, bytes32(s), vm.load(address(a), bytes32(s)));
        vm.deal(at, 1 ether);
    }

    function op(string memory n) internal view returns (bytes memory r) {
        r = ops[keccak256(bytes(n))];
        require(r.length > 0, n);
    }

    function acct(address a) internal pure returns (PqAccount8141) { return PqAccount8141(payable(a)); }

    function run(bytes memory e) internal returns (bool valid, uint8[] memory st, uint256 g) {
        return ENV.exec(e);
    }

    function dec(bytes memory e) internal pure returns (Ftx memory) { return abi.decode(e, (Ftx)); }

    function enc(Ftx memory t) internal pure returns (bytes memory) { return abi.encode(t); }

    function mustFail(Ftx memory t, string memory why) internal {
        (bool valid, , ) = run(enc(t));
        require(!valid, why);
    }

    // ---------------------------------------------------------------- happy path

    function test_self_relay() public {
        (bool valid, uint8[] memory st, uint256 g) = run(op("ok"));
        require(valid && st[0] == 1 && st[1] == 1 && st[2] == 1 && st[3] == 1, "ok");
        require(Sink(payable(SINK)).calls() == 1 && Sink(payable(SINK)).lastSender() == A && SINK.balance == 1e15, "user frame ran as A");
        require(acct(A).nonce() == 2 && ENV.protoNonce(A) == 1, "leaf recorded, protocol nonce moved");
        emit log_named_uint("[emulated] verifyFrame, H=4, 4 frames (incl. emulation overhead)", g);
        (valid, , ) = run(op("ok"));
        require(!valid, "replay");
        (valid, , ) = run(op("next"));
        require(valid && acct(A).nonce() == 3, "next");
    }

    /// EIP-8141 "Forward Compatibility" (2026-12-22): a later fork may allow nonce keys, and TXPARAM(0x01) "is not
    /// guaranteed to equal the account nonce". The digest does not know a nonce key, so the same bytes could be sent
    /// again under another key with the same sequence. The leaf counter alone must stop it.
    function test_same_transaction_under_a_second_nonce_key() public {
        (bool valid, , ) = run(op("ok"));
        require(valid, "ok");
        ENV.resetNonce(A);                                          // another key: its sequence is still 0
        (valid, , ) = run(op("ok"));
        require(!valid && bytes4(ENV.lastVerifyRevert()) == PqAccount.Used.selector, "refused by the leaf counter");
        require(Sink(payable(SINK)).calls() == 1, "ran once");
        bytes32 s0 = vm.load(A, bytes32(uint256(2)));               // control: without the recorded leaf it would run
        vm.store(A, bytes32(uint256(2)), bytes32(uint256(s0) - (uint256(1) << 160)));
        (valid, , ) = run(op("ok"));
        require(valid, "control: only the leaf counter stood in the way");
    }

    /// A fee bump within the signed caps reuses the same signature (same message): no second message on the leaf.
    function test_fee_bump_reuses_signature() public {
        Ftx memory t = dec(op("ok"));
        t.maxFee = FEE_CAP;
        t.maxPrio = PRIO_CAP;
        (bool valid, , ) = run(enc(t));
        require(valid, "bumped within caps");
    }

    function test_fee_over_caps() public {
        Ftx memory t = dec(op("ok"));
        t.maxFee = FEE_CAP + 1;
        mustFail(t, "max_fee over cap");
        t = dec(op("ok"));
        t.maxPrio = PRIO_CAP + 1;
        mustFail(t, "priority over cap");
    }

    // ---------------------------------------------------------------- every payload field

    function test_every_frame_field_is_bound() public {
        for (uint256 c; c < 13; ++c) {
            Ftx memory t = dec(op("ok"));                                 // [expiry, verify, mark, user]
            Fr memory u = t.frames[3];
            if (c == 0) u.data = hex"01706f6e67";
            else if (c == 1) u.target = address(0xc1);
            else if (c == 2) u.value = 2e15;
            else if (c == 3) u.execLimit = 150_001;
            else if (c == 4) u.stateLimit = 1;
            else if (c == 5) u.mode = 0;
            else if (c == 6) u.flags = 1;
            else if (c == 7) t.frames[1].execLimit = 300_001;             // own frame's limits are bound too
            else if (c == 8) t.frames[2].execLimit = 30_001;
            else if (c == 9) t.frames[0].execLimit = 3_201;               // expiry frame (still enough gas)
            else if (c == 10) {                                           // drop the user frame
                Fr[] memory f = new Fr[](3);
                (f[0], f[1], f[2]) = (t.frames[0], t.frames[1], t.frames[2]);
                t.frames = f;
            } else if (c == 11) {                                         // append a frame
                Fr[] memory f = new Fr[](5);
                (f[0], f[1], f[2], f[3], f[4]) = (t.frames[0], t.frames[1], t.frames[2], t.frames[3], t.frames[3]);
                t.frames = f;
            } else {                                                      // other sender: our verify in their tx
                t.sender = address(0xbad);
            }
            mustFail(t, "tamper accepted");
        }
        require(Sink(payable(SINK)).calls() == 0 && acct(A).nonce() == 1, "nothing ran");
    }

    function test_proof_frames_and_blobs_refused() public {
        Ftx memory t = dec(op("ok"));
        t.blobCount = 1;
        mustFail(t, "blob");
        // a PROOF frame added in front, unsigned or signed for: frame 0 is no longer the expiry frame
        Fr memory p = dec(op("proofFirst")).frames[0];
        require(p.mode == 3 && p.data.length == 71, "proof frame fixture");
        t = _with(dec(op("ok")), 0, p);
        bytes32 position = keccak256(abi.encodeWithSelector(PqAccount8141.Frame8141.selector, 5));
        mustFail(t, "unsigned PROOF frame in front");
        require(keccak256(ENV.lastVerifyRevert()) == position, "refused by position");
        ENV.exec(op("noMark"));                                            // another reason in between
        require(keccak256(ENV.lastVerifyRevert()) != position, "control: other reason");
        mustFail(dec(op("proofFirst")), "signed PROOF frame in front");
        require(keccak256(ENV.lastVerifyRevert()) == position, "refused by position, signature or not");
        // anywhere else the transaction itself is invalid (harness static rule)
        for (uint256 at = 1; at < 5; ++at) mustFail(_with(dec(op("ok")), at, p), "PROOF frame after another mode");
        // control: the harness lets a leading PROOF frame through when the sender approves
        address y = address(0xee);
        vm.etch(y, address(new YesMan8141()).code);
        Fr[] memory f = new Fr[](2);
        f[0] = p;
        f[1] = Fr(1, 3, y, 100_000, 0, 0, "");
        (bool valid, , ) = run(enc(Ftx(y, 0, 1, 1, 0, f)));
        require(valid, "control");
        require(Sink(payable(SINK)).calls() == 0 && acct(A).nonce() == 1, "nothing ran");
    }

    /// The check of TXPARAM 0x0B (a signature count until 8141 dropped the signature list) refused this one.
    function test_verify_frame_may_have_state_gas() public {
        (bool valid, , ) = run(op("verifyState"));
        require(valid && acct(A).nonce() == 15, "state-gas limit on the verify frame");
    }

    /// Copy of t with frame p inserted at index `at`.
    function _with(Ftx memory t, uint256 at, Fr memory p) internal pure returns (Ftx memory) {
        Fr[] memory f = new Fr[](t.frames.length + 1);
        for (uint256 i; i < f.length; ++i) f[i] = i < at ? t.frames[i] : i == at ? p : t.frames[i - 1];
        t.frames = f;
        return t;
    }

    function test_expiry_frame() public {
        (bool valid, , ) = run(op("okExpiry"));
        require(valid && Sink(payable(SINK)).calls() == 2, "with expiry");
        setUp();
        vm.warp(2_000_001);
        (valid, , ) = run(op("okExpiry"));
        require(!valid, "expired");
        Ftx memory t = dec(op("okExpiry"));
        vm.warp(1_000_000);
        t.frames[0].data = hex"00000000001e8481";                         // deadline + 1: bound by the digest
        mustFail(t, "expiry changed");
    }

    /// The harness's own validity rules, each on its own (review rev3 E1-E3): the sender approves anything, so a
    /// refusal can only come from the rule under test.
    function test_harness_static_rules() public {
        address y = address(0xee);
        vm.etch(y, address(new YesMan8141()).code);
        for (uint256 c; c < 8; ++c) {
            Fr[] memory f = new Fr[](c == 6 ? 3 : 2);
            f[0] = Fr(1, 0, 0x81413f0cF12e9b6a49B1D0439E081c577D57FfFf, 3_051, 0, 0, hex"00000000001e8480");
            f[1] = Fr(1, 3, y, 100_000, 0, 0, "");
            if (c == 1) f[0].execLimit = 3_050;                           // below cold access + bytecode
            else if (c == 2) f[0].stateLimit = 1;
            else if (c == 3) f[0].value = 1;
            else if (c == 4) f[0].flags = 1;
            else if (c == 5) f[0].data = hex"00000000001e848000";         // 9 bytes
            else if (c == 6) f[2] = f[0];                                 // a second expiry frame (E1)
            else if (c == 7) f[1].value = 7;                              // value on a VERIFY frame (E2)
            ENV.resetNonce(y);
            (bool valid, , ) = run(enc(Ftx(y, 0, 1, 1, 0, f)));
            require(valid == (c == 0), c == 0 ? "baseline refused" : "rule not enforced");
        }
    }

    // ---------------------------------------------------------------- leaf state

    /// The signer made the transaction, but the leaf-recording frame is wrong: verifyFrame refuses it.
    function test_leaf_frame_required() public {
        string[5] memory n = ["noMark", "markOtherLeaf", "markBatched", "markLowGas", "markAsDefault"];
        for (uint256 i; i < 5; ++i) {
            (bool valid, , ) = run(op(n[i]));
            require(!valid, n[i]);
        }
    }

    /// One leaf counter for every path: a leaf landed through a frame transaction is spent for execute, and a leaf
    /// below the counter cannot verify.
    function test_counter_shared_with_execute() public {
        (bool valid, , ) = run(op("ok"));
        require(valid, "ok");
        try acct(A).execute(1, type(uint64).max, 1, SINK, 0, 50_000, "", new bytes(2208)) {
            revert("execute accepted a spent leaf");
        } catch (bytes memory e) {
            require(bytes4(e) == PqAccount.Used.selector, "Used");
        }
        setUp();
        vm.store(A, bytes32(uint256(2)), bytes32(uint256(5) << 160));
        (valid, , ) = run(op("okExpiry"));                                  // leaf 3 < 5
        require(!valid, "leaf below counter");
    }

    /// Review 2026-12-05, I-1: a deadline is required (v6 requires validUntil). Signed correctly, no expiry frame.
    function test_expiry_required() public {
        (bool valid, , ) = run(op("noExpiry"));
        require(!valid && Sink(payable(SINK)).calls() == 0 && acct(A).nonce() == 1, "no deadline refused");
    }

    /// Review 2026-12-05, F1: the counter slot is nonzero from deployment, so markLeaf never needs state gas.
    function test_fresh_counter_is_one() public {
        PqAccount8141 a = new PqAccount8141(PqAccount.Key(address(0), keys[0], keys[1]), 4,
                                            PqAccount.Key(address(0), keys[2], keys[3]), 4, 7 days, address(0xE7));
        require(a.nonce() == 1 && vm.load(address(a), bytes32(uint256(2))) >> 160 == bytes32(uint256(1)), "counter 1");
    }

    /// F1 guard: if the counter were ever 0, the verify frame refuses (the mark frame would need state gas and could
    /// halt while the user frames still run).
    function test_counter_zero_refused() public {
        bytes32 w = vm.load(A, bytes32(uint256(2)));
        vm.store(A, bytes32(uint256(2)), w & bytes32(uint256(type(uint160).max)));
        require(acct(A).nonce() == 0, "forced 0");
        (bool valid, , ) = run(op("ok"));
        require(!valid && Sink(payable(SINK)).calls() == 0, "counter 0 refused");
    }

    /// Review 2026-12-05, F2: leaf + 1 must fit the uint96 counter; a huge leaf would have wrapped it backwards.
    function test_markLeaf_bounded() public {
        vm.prank(A);
        try acct(A).markLeaf(1 << 64) { revert("2^64"); } catch (bytes memory e) {
            require(bytes4(e) == PqAccount.Exhausted.selector, "Exhausted");
        }
        vm.prank(A);
        try acct(A).markLeaf(type(uint96).max) { revert("2^96-1 wrapped"); } catch {}
        vm.prank(A);
        acct(A).markLeaf((1 << 64) - 1);
        require(acct(A).nonce() == 1 << 64, "max leaf");
    }

    function test_markLeaf_self_only_and_monotonic() public {
        try acct(A).markLeaf(9) { revert("outsider"); } catch {}
        vm.prank(A);
        acct(A).markLeaf(9);
        require(acct(A).nonce() == 10, "marked");
        vm.prank(A);
        try acct(A).markLeaf(3) { revert("went back"); } catch {}
    }

    // ---------------------------------------------------------------- keys

    function test_rotate_in_a_sender_frame() public {
        (bool valid, uint8[] memory st, ) = run(op("rotKN"));
        require(valid && st[3] == 1 && acct(A).root() == keys[4] && acct(A).epoch() == 1, "rotated");
        (valid, , ) = run(op("oldAfterRot"));
        require(!valid, "old key after rotation");
        (valid, , ) = run(op("afterRotKN"));
        require(valid && acct(A).nonce() == 2, "new key");
    }

    function test_external_key() public {
        (bool valid, uint8[] memory st, ) = run(op("rotMock"));
        require(valid && st[3] == 1 && acct(A).verifier() == MOCK, "rotated to mock");
        uint256 g;
        (valid, , g) = run(op("mockAfter"));
        require(valid, "mock-signed frame tx");
        emit log_named_uint("[emulated] verifyFrame, external (mock) key, 4 frames", g);
    }

    // ---------------------------------------------------------------- 8141 public-mempool rules

    /// The verify path executes no opcode the public mempool bans (TIMESTAMP, BALANCE, SSTORE, …), and GAS only
    /// right before a call. (The emulated introspection calls are STATICCALLs to the harness; a real build has
    /// opcodes there.)
    function test_no_banned_opcodes() public {
        ENV.setRecord(true);
        (bool valid, , ) = run(op("ok"));
        require(valid, "ok");
        if (ENV.traceUnavailable()) {
            emit log_named_string("[trace]", "no tracer: SKIPPED. Run: forge test --match-test test_no_banned_opcodes -vvv");
            vm.skip(true);
        }
        require(ENV.tracedOps() > 1000, "trace recorded");
        require(ENV.bannedOps() == 0, "banned opcode");
        require(ENV.badGas() == 0, "GAS not followed by a call");
        require(ENV.outsideCalls() == 0, "inline WOTS+C calls no other contract");
        emit log_named_uint("[trace] account opcodes in the verify frame", ENV.tracedOps());
    }

    /// Since the pool rules of 2026-12-21 (992090a6) the sender's VERIFY frame may call precompiles only, so a key on
    /// an external verifier CONTRACT (SLH-DSA in the EVM, a precompile wrapper, a combined key) is valid in a block
    /// but does not pass the public pool; the inline WOTS+C key does (test_no_banned_opcodes).
    function test_external_verifier_is_outside_the_public_pool() public {
        (bool valid, , ) = run(op("rotMock"));
        require(valid && acct(A).verifier() == MOCK, "rotated to mock");
        ENV.setRecord(true);
        ENV.resetTrace();
        (valid, , ) = run(op("mockAfter"));
        require(valid, "valid in a block");
        if (ENV.traceUnavailable()) {
            emit log_named_string("[trace]", "no tracer: SKIPPED. Run with -vvv");
            vm.skip(true);
        }
        emit log_named_uint("[trace] external key: banned opcodes (EXTCODEHASH of the pinned verifier)", ENV.bannedOps());
        emit log_named_uint("[trace] external key: calls to a contract", ENV.outsideCalls());
        require(ENV.outsideCalls() == 1 && ENV.bannedOps() == 1, "one call to the verifier, one EXTCODEHASH of it");
    }

    // ---------------------------------------------------------------- gas

    /// Measured verify-frame gas (emulated), and an estimate with the emulation overhead removed:
    /// counts of introspection calls in verifyFrame for n frames: 7 txParam, 8 + 7n frameParam (1 own + 2 expiry +
    /// 6 next + 6n + n-1 data lengths), 2 frameDataLoad, n-1 frameDataHash.
    /// Guard for the estimate: the native baseline equals the gas schedule (CALLDATACOPY 3 + 3/word, KECCAK256
    /// 30 + 6/word, memory pre-expanded) up to a few stack ops. An earlier version let the optimizer drop the
    /// KECCAK256, which made every estimate low (4 KB: by ~1.2k gas).
    function test_native_baseline_matches_schedule() public {
        NatCheck c = new NatCheck();
        uint256[4] memory lens = [uint256(0), 8, 36, 4096];
        for (uint256 i; i < 4; ++i) {
            uint256 w = (lens[i] + 31) / 32;
            uint256 sched = 3 + 3 * w + 30 + 6 * w;
            uint256 got = c.nat(lens[i]);
            require(got >= sched && got <= sched + 30, "native baseline off the schedule");
        }
    }

    function test_gas_h20() public {
        string[5] memory n = ["h20_f1_b0", "h20_f1_b1024", "h20_f1_b4096", "h20_f4_b0", "h20_f8_b0"];
        uint256[5] memory nf = [uint256(4), 4, 4, 7, 11];
        uint256[6] memory c = ENV.calibrate(op("h20_f1_b4096"), address(probe), 3);
        emit log_named_uint("[calibration] txParam overhead per call", c[0]);
        emit log_named_uint("[calibration] frameParam overhead per call", c[1]);
        emit log_named_uint("[calibration] frameDataHash overhead, 36 bytes", c[3]);
        emit log_named_uint("[calibration] frameDataHash overhead, 4096 bytes", c[4]);
        for (uint256 i; i < 5; ++i) {
            bytes memory e = op(n[i]);
            Ftx memory t = dec(e);
            uint256 over = 7 * c[0] + (8 + 7 * nf[i]) * c[1] + 2 * c[2];
            for (uint256 j; j < nf[i]; ++j) {
                if (j == 1) continue;                                // our own frame's data is not hashed
                over += ENV.hashOver(e, address(probe), j);          // measured per frame on this transaction
            }
            ENV.resetNonce(B);                                   // each case is a fresh nonce-0 transaction
            (bool valid, , uint256 g) = run(e);
            require(valid, n[i]);
            emit log_named_string("[case]", n[i]);
            emit log_named_uint("  measured (emulated)", g);
            emit log_named_uint("  emulation overhead", over);
            emit log_named_uint("  estimate with 8141 opcodes", g - over);
        }
    }
}
