// SPDX-License-Identifier: MIT
// TapeOut post-quantum research by @BruceBlue (independent research, MIT). Not audited. Test keys only.
pragma solidity ^0.8.24;

import "./PqAccount.sol";

/// @notice EIP-8141 introspection. EMULATED: forge's EVM does not run 8141, so every function here asks a test
///         harness at ENV (the frame-transaction state machine in test/PqAccount8141.t.sol). The real build,
///         scripts/p8141_native_build.py, replaces each body with the opcode named on it and nothing else; it runs
///         on a local Geth in scripts/p8141_hegota.py. NEVER deploy the plain build: its verifyFrame cannot pass.
///         Spec: ethereum/EIPs master EIPS/eip-8141.md. Written against the text of 2026-12-04 (sha256
///         1c0fe44b…ea16639), compared again with the text of 2026-12-23: the transaction's signature list is gone,
///         signatures that the protocol checks are PROOF frames (mode 3) now, and TXPARAM 0x0B, once the signature
///         count, is the current frame's remaining state gas.
library Frame {
    address internal constant ENV = 0x0000000000000000000000000000000000814100;

    uint256 internal constant TX_NONCE = 0x01;
    uint256 internal constant TX_SENDER = 0x02;
    uint256 internal constant TX_MAX_PRIORITY_FEE_PER_GAS = 0x03;
    uint256 internal constant TX_MAX_FEE = 0x04;
    uint256 internal constant TX_BLOB_COUNT = 0x07;
    uint256 internal constant TX_FRAME_COUNT = 0x09;
    uint256 internal constant TX_CURRENT_FRAME_INDEX = 0x0A;

    uint256 internal constant F_TARGET = 0x00;      // resolved target
    uint256 internal constant F_EXEC_LIMIT = 0x01;
    uint256 internal constant F_MODE = 0x02;
    uint256 internal constant F_FLAGS = 0x03;
    uint256 internal constant F_DATA_LENGTH = 0x04;
    uint256 internal constant F_VALUE = 0x08;
    uint256 internal constant F_STATE_LIMIT = 0x09;

    uint256 internal constant MODE_SENDER = 2;
    uint256 internal constant APPROVE_EXECUTION_AND_PAYMENT = 3;
    /// Emulation only: what the harness reads as "APPROVE(scope) was executed" (APPROVE ends the frame).
    uint256 internal constant APPROVED = 0x8141aa0000000000000000000000000000000000000000000000000000000000;

    /// TXPARAM (0xb0)
    function txParam(uint256 p) internal view returns (uint256 v) {
        assembly ("memory-safe") {
            mstore(0, 0xb0)
            mstore(0x20, p)
            if iszero(staticcall(gas(), 0x814100, 0, 0x40, 0, 0x20)) { revert(0, 0) }
            v := mload(0)
        }
    }

    /// FRAMEPARAM (0xb3)
    function frameParam(uint256 p, uint256 i) internal view returns (uint256 v) {
        assembly ("memory-safe") {
            let q := mload(0x40)
            mstore(q, 0xb3)
            mstore(add(q, 0x20), p)
            mstore(add(q, 0x40), i)
            if iszero(staticcall(gas(), 0x814100, q, 0x60, 0, 0x20)) { revert(0, 0) }
            v := mload(0)
        }
    }

    /// FRAMEDATALOAD (0xb1)
    function frameDataLoad(uint256 i, uint256 off) internal view returns (uint256 v) {
        assembly ("memory-safe") {
            let q := mload(0x40)
            mstore(q, 0xb1)
            mstore(add(q, 0x20), i)
            mstore(add(q, 0x40), off)
            if iszero(staticcall(gas(), 0x814100, q, 0x60, 0, 0x20)) { revert(0, 0) }
            v := mload(0)
        }
    }

    /// keccak256 of frame i's data: FRAMEDATACOPY (0xb2) into free memory, then KECCAK256.
    function frameDataHash(uint256 i, uint256 len) internal view returns (bytes32 h) {
        assembly ("memory-safe") {
            let q := mload(0x40)
            mstore(q, 0xb2)
            mstore(add(q, 0x20), i)
            if iszero(staticcall(gas(), 0x814100, q, 0x40, 0, 0)) { revert(0, 0) }
            if iszero(eq(returndatasize(), len)) { revert(0, 0) }
            returndatacopy(q, 0, len)
            h := keccak256(q, len)
        }
    }

    /// APPROVE (0xaa): ends the frame. Emulated as returning APPROVED | scope.
    function approve(uint256 scope) internal pure {
        assembly {
            mstore(0, or(0x8141aa0000000000000000000000000000000000000000000000000000000000, scope))
            return(0, 0x20)
        }
    }
}

/// @title PqAccount v6 with an EIP-8141 (Frame Transaction) entry point. Research code, EMULATED (see Frame).
/// @notice Supported shape: [expiry_verify] [self_verify → verifyFrame] [SENDER → markLeaf(leaf)] [user frames…]
///         - self_verify only (flags 3, the account pays). No paymaster: a pay frame's signature and ours would
///           each have to cover the other's data.
///         - The digest covers every frame of the transaction (mode, flags, resolved target, both gas limits,
///           value, data hash; the verify frame's own data excluded), the frame count and our index, the
///           protocol nonce, chain, account, verifier and epoch, the leaf, and CAPS on the two fee fields. A fee
///           bump within the caps reuses the same signature (same message); it never needs a second signature on
///           the leaf.
///         - VERIFY frames cannot write, so the leaf is recorded by the frame right after ours: a SENDER frame to
///           this account calling markLeaf(leaf), not batched, with enough gas. The verify frame checks that frame
///           and that leaf >= the stored counter, so a leaf landed through a frame transaction is spent on chain
///           for execute / 4337 as well (same counter).
///         - No blobs are allowed (an unsigned addition), and no PROOF frames: 8141 puts them before every other
///           frame and frame 0 must be our expiry frame, so they need no check of their own (their data could not
///           be hashed into the digest either: no frame can read it).
///         - A deadline is required: frame 0 is the canonical expiry verifier frame (its 8-byte deadline is
///           covered by the digest like any other frame); verifyFrame is frame 1. As v6 requires validUntil.
///         - The leaf counter is never 0 (constructor sets 1; rotate / recovery set 1), so markLeaf is always a
///           nonzero-to-nonzero SSTORE and needs no state gas (EIP-8037): a mark frame with limits.state = 0
///           cannot halt for lack of state gas while the user frames run (review 2026-12-05, F1).
/// @dev    Compact calldata (P1-2): verifyFrame() ‖ leaf:8 ‖ maxFeeCap:16 ‖ maxPriorityFeeCap:16 ‖ proof.
contract PqAccount8141 is PqAccount {
    bytes4 public constant MARK_LEAF = bytes4(keccak256("markLeaf(uint256)"));
    uint256 public constant MARK_GAS = 30_000;       // minimum execution limit of the markLeaf frame
    uint256 internal constant HDR = 44;               // 4 + 8 + 16 + 16

    address public constant EXPIRY_VERIFIER = 0x81413f0cF12e9b6a49B1D0439E081c577D57FfFf;

    error Frame8141(uint256 code);

    /// Leaf 0 is reserved (as after a rotate) and the counter slot is nonzero from the start (see F1 above).
    constructor(Key memory primary, uint256 h_, Key memory backup, uint256 bh_, uint256 recoveryDelay_,
                address entryPoint_) payable PqAccount(primary, h_, backup, bh_, recoveryDelay_, entryPoint_)
    {
        nonce = 1;
    }

    /// Hash of all frames: keccak(h_0 ‖ … ‖ h_{n-1}), h_i = keccak(abi.encode(mode, flags, target, execLimit,
    /// stateLimit, value, dataHash_i)) with dataHash = 0 for the verify frame itself.
    /// Written with one reused 7-word record: this loop runs once per frame, and the verify frame has little to spare
    /// under the public pool's 100,000 gas (docs/P1-2-8141-zh.md, section 10).
    function _framesHash(uint256 n, uint256 me) internal view returns (bytes32 fh) {
        uint256 rec;                                            // 7 words, then n words of h_i
        uint256 hs;
        assembly ("memory-safe") {
            rec := mload(0x40)
            hs := add(rec, 0xe0)
            mstore(0x40, add(hs, shl(5, n)))
        }
        for (uint256 i; i < n; ++i) {
            uint256 v = Frame.frameParam(Frame.F_MODE, i);
            assembly ("memory-safe") { mstore(rec, v) }
            v = Frame.frameParam(Frame.F_FLAGS, i);
            assembly ("memory-safe") { mstore(add(rec, 0x20), v) }
            v = Frame.frameParam(Frame.F_TARGET, i);
            assembly ("memory-safe") { mstore(add(rec, 0x40), v) }
            v = Frame.frameParam(Frame.F_EXEC_LIMIT, i);
            assembly ("memory-safe") { mstore(add(rec, 0x60), v) }
            v = Frame.frameParam(Frame.F_STATE_LIMIT, i);
            assembly ("memory-safe") { mstore(add(rec, 0x80), v) }
            v = Frame.frameParam(Frame.F_VALUE, i);
            assembly ("memory-safe") { mstore(add(rec, 0xa0), v) }
            v = i == me ? 0 : uint256(Frame.frameDataHash(i, Frame.frameParam(Frame.F_DATA_LENGTH, i)));
            assembly ("memory-safe") {
                mstore(add(rec, 0xc0), v)
                mstore(add(hs, shl(5, i)), keccak256(rec, 0xe0))
            }
        }
        assembly ("memory-safe") { fh := keccak256(hs, shl(5, n)) }
    }

    function digest8141(uint256 txNonce, uint256 leaf, uint256 maxFeeCap, uint256 maxPriorityFeeCap, uint256 n,
                        uint256 me, bytes32 framesHash) public view returns (bytes32)
    {
        return keccak256(abi.encode("TAPEOUT-PQ-8141-v1", block.chainid, address(this), verifier, epoch, txNonce,
                                    leaf, maxFeeCap, maxPriorityFeeCap, n, me, framesHash));
    }

    /// The self_verify frame. Reverts (transaction invalid) on any failed check; otherwise APPROVE(3).
    function verifyFrame() external view {
        if (msg.data.length < HDR) revert Frame8141(0);
        uint256 leaf = uint64(bytes8(msg.data[4:12]));
        uint256 feeCap = uint128(bytes16(msg.data[12:28]));
        uint256 prioCap = uint128(bytes16(msg.data[28:44]));
        if (Frame.txParam(Frame.TX_SENDER) != uint160(address(this))) revert Frame8141(1);
        if (Frame.txParam(Frame.TX_BLOB_COUNT) != 0) revert Frame8141(2);
        if (Frame.txParam(Frame.TX_MAX_FEE) > feeCap || Frame.txParam(Frame.TX_MAX_PRIORITY_FEE_PER_GAS) > prioCap)
            revert FeeCap();
        uint256 n = Frame.txParam(Frame.TX_FRAME_COUNT);
        uint256 me = Frame.txParam(Frame.TX_CURRENT_FRAME_INDEX);
        if (Frame.frameParam(Frame.F_FLAGS, me) != Frame.APPROVE_EXECUTION_AND_PAYMENT) revert Frame8141(3);
        // a deadline is required: frame 0 is the expiry verifier frame and we are frame 1
        if (me != 1 || Frame.frameParam(Frame.F_MODE, 0) != 1
            || Frame.frameParam(Frame.F_TARGET, 0) != uint160(EXPIRY_VERIFIER)) revert Frame8141(5);
        // the leaf is recorded by the next frame: SENDER, to this account, not batched, no value, enough gas,
        // data exactly markLeaf(leaf)
        uint256 k = me + 1;
        if (k >= n || Frame.frameParam(Frame.F_MODE, k) != Frame.MODE_SENDER
            || Frame.frameParam(Frame.F_TARGET, k) != uint160(address(this)) || Frame.frameParam(Frame.F_FLAGS, k) != 0
            || Frame.frameParam(Frame.F_VALUE, k) != 0 || Frame.frameParam(Frame.F_EXEC_LIMIT, k) < MARK_GAS
            || Frame.frameParam(Frame.F_DATA_LENGTH, k) != 36
            || bytes4(bytes32(Frame.frameDataLoad(k, 0))) != MARK_LEAF || Frame.frameDataLoad(k, 4) != leaf)
            revert Frame8141(4);
        uint256 cnt = nonce;
        if (cnt == 0) revert Frame8141(6);                      // never 0; would make markLeaf need state gas
        if (leaf < cnt) revert Used();
        if (verifier == address(0) ? leaf >> H != 0 : leaf >= MAX_SEQ) revert Exhausted();
        bytes32 m = digest8141(Frame.txParam(Frame.TX_NONCE), leaf, feeCap, prioCap, n, me, _framesHash(n, me));
        if (!_checkPrimary(m, leaf, msg.data[HDR:])) revert BadSig();
        Frame.approve(Frame.APPROVE_EXECUTION_AND_PAYMENT);
    }

    // ---------------------------------------------------------------- authorisation of self-calls (audit R2-1)
    //
    // v6 requires every self-only call to run under a transient "auth" equal to epoch + 1, set by execute() or by
    // validateUserOp. A SENDER frame calls this account with msg.sender == this and no execute() around it, and
    // 8141 discards transient storage between frames ("Discard the TSTORE and TLOAD transient storage between
    // frames"), so the frame after verifyFrame cannot inherit anything from it (and VERIFY frames cannot write).
    //
    // Rule here: a self-call with auth == 0 is accepted. It can only be a SENDER frame of a frame transaction whose
    // sender is this account, i.e. one that verifyFrame approved: every other self-call goes through execute (sets
    // auth), execute4337 (strict check first, no hook) or multicall (onlySelf first); validateUserOp only pays the
    // EntryPoint; verifier calls and the probe below are STATICCALLs. A NONZERO stale auth is still refused, so the
    // execute / 4337 paths keep the v6 protection.
    //
    // What R2-1 needs on top: no OTHER key may take the primary between verifyFrame and a later frame. Only rotate
    // and finalizeRecovery change the primary, and verifyFrame runs before any SENDER frame. A rotate inside the
    // tx was itself authorised by the verified key, so later SENDER frames of that tx still run at auth 0 after it
    // (unlike v6, where execute(multicall[rotate, X]) stops at X; no privilege is gained, the same key signed
    // every frame; test/audit/R2Review8141.t.sol test_auth0_old_key_frames_after_its_own_rotate_still_run). So finalizeRecovery is refused inside a frame transaction whose sender is this
    // account (_beforeFinalize). A finalize in any other transaction lands before our verify frame runs, bumps
    // epoch, and the old key's frame signature (it binds epoch) no longer verifies.

    /// Gas for the TXPARAM probe. TXPARAM halts outside a frame transaction (8141 "Introspection"), which burns
    /// whatever the probe was given: keep it small. Emulated: a cold STATICCALL to Frame.ENV (~3k).
    uint256 public constant PROBE_GAS = 10_000;

    error FinalizeInOwnFrameTx();

    /// TXPARAM(TX_SENDER). Halts (exceptional halt) when the current transaction is not a frame transaction.
    function frameTxSender() external view returns (uint256) {
        return Frame.txParam(Frame.TX_SENDER);
    }

    function _selfAuthOk() internal view override returns (bool) {
        uint256 a = _auth();
        return a == 0 || a == uint256(epoch) + 1;
    }

    /// Refuses a finalize inside a frame transaction sent by this account (from any frame, at any call depth).
    /// The probe runs in a STATICCALL with exactly PROBE_GAS, so an out-of-gas probe cannot pass for "not a frame
    /// transaction": with less gas than that left, finalize reverts LowGas instead.
    function _beforeFinalize() internal view override {
        if (gasleft() < PROBE_GAS + PROBE_GAS / 63 + 3_000) revert LowGas();
        (bool ok, bytes memory r) = address(this).staticcall{gas: PROBE_GAS}(
            abi.encodeWithSelector(this.frameTxSender.selector));
        if (ok && r.length == 32 && abi.decode(r, (uint256)) == uint160(address(this))) revert FinalizeInOwnFrameTx();
    }

    /// Records a leaf spent by a frame transaction (the frame right after verifyFrame). Self-only.
    /// leaf < 2^64, so leaf + 1 fits the uint96 counter and it can never wrap backwards (review 2026-12-05, F2).
    function markLeaf(uint256 leaf) external onlySelf {
        if (leaf >= MAX_SEQ) revert Exhausted();
        if (leaf < nonce) revert Used();
        nonce = uint96(leaf + 1);
    }
}
