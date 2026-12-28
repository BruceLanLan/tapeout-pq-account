// SPDX-License-Identifier: MIT
// TapeOut post-quantum research by @BruceBlue (independent research, MIT). Not audited. Test keys only.
pragma solidity ^0.8.24;

/// @title WotsAccount (v5) — a smart account authorised only by a hash-based signature.
/// @notice Stateful XMSS-style scheme: 2^H one-time WOTS+C keys (w = 16, n = 32 bytes, keccak256 as a tweakable
///         hash keyed by `pubSeed`) under one Merkle root. Security rests on keccak256 only (no elliptic curves,
///         no pairings).
/// @dev    v4 = v3's account semantics, unchanged, with a cheaper verifier (docs/research/gas-opt.md, v4.md):
///         - WOTS+C: the signer grinds `salt` until the 64 base-16 digits of m' = keccak(digest ‖ salt) sum to
///           TARGET = 560. Any other message with the same digit sum has some digit lower than the signed one, so
///           the 3 checksum chains are dropped (64 chains) and every signature walks exactly 960 - 560 = 400 chain
///           steps (constant gas). `salt` is an input of m', so a relayer that changes it changes every digit;
///         - verification in assembly (one scratch buffer, chain ends hashed in place, no per-level allocation);
///           chain hash F and leaf compression as in src/variants/WotsC.sol, Merkle nodes in v3's format.
///         Kept from v3 (after an adversarial review), none relaxed:
///         - any unused leaf j >= nonce may sign; landing it sets nonce = j + 1, so an operation that was signed but
///           never landed is cancelled by landing a later leaf, never by re-signing its own leaf;
///         - every operation carries `validUntil`;
///         - callGas is capped, so a signed operation can always fit in a block;
///         - self-only `multicall` (rescue several assets in one operation) and `rotate` (move to a new key tree);
///         - Merkle nodes are bound to pubSeed, level and position;
///         - the inner call's return data is not copied back (no return-data bomb).
///         Backup-root recovery (docs/research/recovery.md), for a lost or rolled-back signer state or a lost key:
///         - a second, independent tree (`backupRoot`, own pubSeed and leaf nonce, kept cold) can only *initiate* a
///           move to a new key tree; it lands after `recoveryDelay` (3 * delay once the primary has used up its
///           vetoes), then anyone may finalize. The backup tree never signs `execute`; the primary never signs a
///           recovery (separate domain tags), so neither key can act as the other;
///         - the primary can veto (self-only `cancelRecovery`, through `execute`) at most MAX_VETOES times per
///           backup tree; after that the next recovery cannot be vetoed but waits ESCALATION * recoveryDelay. So a
///           stolen primary cannot lock the backup out forever, and a stolen backup gives the honest primary a
///           window of at least ESCALATION * recoveryDelay to move assets out;
///         - nothing the primary can sign changes the backup commitment: `rotate` keeps it, and keeps a pending
///           recovery. Only a finalized recovery replaces (or voids) it;
///         - the recovery digest binds `backupEpoch` (bumped only when the backup tree changes), not `epoch`, so a
///           stolen primary cannot invalidate an in-flight backup signature by rotating.
contract WotsAccount {
    uint256 public constant W = 16;                   // Winternitz parameter (4-bit digits)
    uint256 public constant LEN = 64;                 // message chains; no checksum chains (WOTS+C)
    uint256 public constant TARGET = 560;             // fixed digit sum; verifier walks 64*15 - 560 = 400 steps
    uint256 public constant MAX_CALL_GAS = 30_000_000;
    uint256 public constant EXEC_SLACK = 40_000;      // gasleft() slack at the inner call (value transfer, cold access)
    uint256 public constant AA_CALL_SLACK = 50_000;   // 4337: callGasLimit >= callGas + callGas/63 + this + copy term
    uint256 public immutable H;                       // tree height
    address public immutable entryPoint;              // ERC-4337 EntryPoint (v0.7); 0 = 4337 disabled
    bytes32 public root;
    bytes32 public pubSeed;
    uint256 public nonce;                             // lowest leaf that may still sign
    uint256 public epoch;                             // increments on rotate and on a finalized recovery

    // ---- backup-root recovery (storage appended after v4's slots 0..3) ----
    uint256 public constant MIN_RECOVERY_DELAY = 3 days;
    uint256 public constant MAX_RECOVERY_DELAY = 90 days;
    uint256 public constant MAX_VETOES = 2;           // primary vetoes per backup tree before escalation
    uint256 public constant ESCALATION = 3;           // escalated (unvetoable) recovery waits 3 * recoveryDelay
    uint256 public immutable BH;                      // backup tree height
    uint256 public immutable recoveryDelay;
    bytes32 public backupRoot;                        // 0 = voided (no recovery path left)
    bytes32 public backupPubSeed;
    uint256 public backupNonce;                       // lowest backup leaf that may still sign
    uint256 public backupEpoch;                       // increments whenever the backup tree changes
    bytes32 public pendingRoot;                       // 0 = no recovery pending
    bytes32 public pendingPubSeed;
    bytes32 public pendingBackupRoot;                 // 0 = void the backup on finalize
    bytes32 public pendingBackupPubSeed;
    uint64 public readyAt;
    bool public escalated;
    uint8 public vetoes;                              // reset only when the backup tree changes

    event Executed(uint256 indexed epoch, uint256 indexed leaf, address indexed target, uint256 value, bool ok);
    event Rotated(uint256 indexed epoch, bytes32 root);
    event RecoveryInitiated(uint256 indexed backupEpoch, uint256 indexed leaf, bytes32 newRoot, bytes32 newBackupRoot,
                            uint256 readyAt, bool escalated);
    event RecoveryCancelled(uint256 indexed backupEpoch, uint256 vetoes);
    event RecoveryFinalized(uint256 indexed epoch, bytes32 root, uint256 indexed backupEpoch, bytes32 backupRoot);

    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    /// One WOTS+C signature with its Merkle path (used for proofs of possession).
    struct Proof {
        uint256 salt;
        bytes32[] sig;
        bytes32[] auth;
    }

    /// ERC-4337 v0.7 PackedUserOperation (account-abstraction/contracts/interfaces/PackedUserOperation.sol).
    struct PackedUserOperation {
        address sender;
        uint256 nonce;
        bytes initCode;
        bytes callData;
        bytes32 accountGasLimits;   // verificationGasLimit (high 128) | callGasLimit (low 128)
        uint256 preVerificationGas;
        bytes32 gasFees;            // maxPriorityFeePerGas (high 128) | maxFeePerGas (low 128)
        bytes paymasterAndData;
        bytes signature;
    }

    error BadSig();
    error Used();
    error Exhausted();
    error Expired();
    error GasCap();
    error LowGas();
    error OnlySelf();
    error CallFailed(uint256 index);
    error NoBackup();
    error Pending();
    error NoPending();
    error NotReady();
    error Escalated();
    error BadRoot();
    error Replaced();
    error BadPop();
    error OnlyEntryPoint();
    error BadNonce();
    error FeeCap();
    error BadCall();
    error Unsupported();
    error StaleAuth();

    /// Transient slot: epoch + 1 of the primary key that authorised the call now running (0 = none). Set by execute
    /// around its inner call and by validateUserOp on a good signature; onlySelf and execute4337 require it to equal
    /// the CURRENT epoch + 1. Audit round 2 (R2-1, ported from v6): without it, a call signed by the old primary
    /// could run finalizeRecovery() (callable by anyone) and then, still as a self-call, rotate() onto the thief's
    /// tree; in a 4337 bundle the same with an op validated before another op finalized. ERC-7562: transient storage
    /// of the account itself is allowed during validation.
    uint256 private constant AUTH_SLOT = uint256(keccak256("TAPEOUT-PQ-AUTH-EPOCH-v5"));

    function _auth() internal view returns (uint256 v) {
        uint256 slot = AUTH_SLOT;
        assembly ("memory-safe") { v := tload(slot) }
    }

    function _setAuth(uint256 v) internal {
        uint256 slot = AUTH_SLOT;
        assembly ("memory-safe") { tstore(slot, v) }
    }

    constructor(bytes32 root_, bytes32 pubSeed_, uint256 h_, bytes32 backupRoot_, bytes32 backupPubSeed_,
                uint256 bh_, uint256 recoveryDelay_, address entryPoint_) payable
    {
        require(h_ > 0 && h_ <= 20, "H");
        // BH >= 3: each landed initiateRecovery spends a backup leaf even if vetoed, and only the attempt after
        // MAX_VETOES = 2 vetoes is escalated, so a backup tree needs 3 usable leaves: BH = 1 (2 leaves) lets a
        // primary-key thief block recovery for good; BH = 2 leaves one spare. Same rule as v6 PqAccount.
        require(bh_ >= 3 && bh_ <= 20, "BH");
        require(recoveryDelay_ >= MIN_RECOVERY_DELAY && recoveryDelay_ <= MAX_RECOVERY_DELAY, "delay");
        require(root_ != 0 && backupRoot_ != 0 && backupRoot_ != root_ && backupPubSeed_ != pubSeed_, "roots");
        root = root_;
        pubSeed = pubSeed_;
        H = h_;
        backupRoot = backupRoot_;
        backupPubSeed = backupPubSeed_;
        BH = bh_;
        recoveryDelay = recoveryDelay_;
        entryPoint = entryPoint_;
    }

    receive() external payable {}

    function digest(uint256 leaf, uint256 validUntil, uint256 maxNonce, address target, uint256 value,
                    uint256 callGas, bytes calldata data) public view returns (bytes32)
    {
        return keccak256(abi.encode("TAPEOUT-PQ-WOTS-v5", block.chainid, address(this), epoch, leaf, validUntil,
                                    maxNonce, target, value, callGas, keccak256(data)));
    }

    /// @param maxNonce the operation lands only while nonce <= maxNonce (= leaf for a normal operation; the
    ///              replaced leaf when it re-signs an operation that never landed)
    /// @param salt  WOTS+C salt: the digits of keccak(digest ‖ salt) must sum to TARGET
    /// @param sig   LEN chain values (32 bytes each)
    /// @param auth  H Merkle siblings, leaf to root
    /// @dev Once the signature verifies, the leaf is spent even if the inner call fails. The gas check runs after
    ///      the nonce write with room for a value transfer and cold access, so a call that proceeds receives the
    ///      full signed callGas; a revert anywhere before the call rolls the nonce back.
    function execute(uint256 leaf, uint256 validUntil, uint256 maxNonce, address target, uint256 value,
                     uint256 callGas, bytes calldata data, uint256 salt, bytes32[] calldata sig,
                     bytes32[] calldata auth) external returns (bool ok)
    {
        uint256 n = nonce;
        if (leaf < n) revert Used();
        if (n > maxNonce) revert Replaced();
        if (leaf >> H != 0) revert Exhausted();
        if (block.timestamp > validUntil) revert Expired();
        if (callGas > MAX_CALL_GAS) revert GasCap();
        if (sig.length != LEN || auth.length != H) revert BadSig();
        if (_root(pubSeed, digest(leaf, validUntil, maxNonce, target, value, callGas, data), salt, leaf, sig, auth)
            != root) revert BadSig();
        uint256 ep = epoch;
        nonce = leaf + 1;
        bytes memory d = data;                       // memory paid for BEFORE the gas check
        uint256 prev = _auth();
        _setAuth(ep + 1);
        if (gasleft() < callGas + callGas / 63 + EXEC_SLACK) revert LowGas();
        ok = _call(target, value, callGas, d);
        _setAuth(prev);
        emit Executed(ep, leaf, target, value, ok);
    }

    // ---------------------------------------------------------------- ERC-4337 (EntryPoint v0.7)

    /// Digest signed for a UserOperation. Binds the whole callData (target, value, callGas, data), the
    /// EntryPoint, and CAPS on every fee and gas field, but not the exact fees: a fee bump changes userOpHash, not
    /// this digest, so the same leaf signature is re-used (never a second message on one leaf).
    /// gasCaps = verificationGasLimit cap (high 128) | callGasLimit cap (low 128);
    /// feeCaps = maxPriorityFeePerGas cap (high 128) | maxFeePerGas cap (low 128).
    function userOpDigest(uint256 leaf, uint256 validUntil, uint256 maxNonce, bytes32 gasCaps, uint256 pvgCap,
                          bytes32 feeCaps, bytes calldata callData) public view returns (bytes32)
    {
        return keccak256(abi.encode("TAPEOUT-PQ-4337-v1", block.chainid, entryPoint, address(this), epoch, leaf,
                                    validUntil, maxNonce, gasCaps, pvgCap, feeCaps, keccak256(callData)));
    }

    /// IAccount.validateUserOp (selector 0x19822f7c). EntryPoint only.
    /// userOp.nonce = leaf << 64 (key = leaf, sequence 0). userOp.signature is a fixed layout of 32-byte words:
    ///   validUntil ‖ maxNonce ‖ gasCaps ‖ preVerificationGas cap ‖ feeCaps ‖ salt ‖ sig[LEN] ‖ auth[H]
    /// Structural errors (leaf used or replaced, caps exceeded, callGasLimit below the floor, wrong layout) revert;
    /// a signature that does not verify returns SIG_VALIDATION_FAILED (1) with nothing written. The leaf is spent
    /// (nonce = leaf + 1) only when the signature verifies; EntryPoint then runs the call in a separate frame, so a
    /// failing call keeps the leaf spent, and any later validation failure reverts the whole handleOps (and this
    /// write with it). Only the account's own storage is touched; no TIMESTAMP / NUMBER / BALANCE / GAS (except
    /// before CALL): validUntil goes back to EntryPoint in validationData (ERC-7562).
    function validateUserOp(PackedUserOperation calldata op, bytes32, uint256 missingAccountFunds)
        external returns (uint256 validationData)
    {
        if (msg.sender != entryPoint || msg.sender == address(0)) revert OnlyEntryPoint();
        // key = leaf; the 64-bit sequence is EntryPoint's and is NOT checked here: EntryPoint never resets it, so
        // after a rotation the same leaf index under the new tree arrives with sequence 1, 2, ... Replay protection
        // is this account's own nonce (and epoch in the signed digest).
        uint256 leaf = op.nonce >> 64;
        uint256 n = nonce;
        if (leaf < n) revert Used();
        uint256 h = H;
        if (leaf >> h != 0) revert Exhausted();
        if (op.initCode.length != 0 || op.paymasterAndData.length != 0) revert Unsupported();
        bytes calldata s = op.signature;
        if (s.length != (6 + LEN + h) * 32) revert BadSig();
        uint256 validUntil = uint256(bytes32(s[0:32]));
        uint256 maxNonce = uint256(bytes32(s[32:64]));
        bytes32 gasCaps = bytes32(s[64:96]);
        uint256 pvgCap = uint256(bytes32(s[96:128]));
        bytes32 feeCaps = bytes32(s[128:160]);
        if (validUntil == 0 || validUntil > type(uint48).max) revert Expired();
        if (n > maxNonce) revert Replaced();
        {
            uint256 agl = uint256(op.accountGasLimits);
            uint256 fees = uint256(op.gasFees);
            uint256 gc = uint256(gasCaps);
            uint256 fc = uint256(feeCaps);
            if (agl >> 128 > gc >> 128 || uint128(agl) > uint128(gc) || op.preVerificationGas > pvgCap
                || fees >> 128 > fc >> 128 || uint128(fees) > uint128(fc)) revert FeeCap();
            bytes calldata cd = op.callData;
            if (cd.length < 132 || bytes4(cd[0:4]) != this.execute4337.selector) revert BadCall();
            uint256 callGas = uint256(bytes32(cd[68:100]));
            if (callGas > MAX_CALL_GAS) revert GasCap();
            // execute4337 copies `data` to memory BEFORE its gasleft() check, and callGasLimit itself is not
            // signed, so the floor must also pay for that copy (audit N-1). data.length <= cd.length - 36 for
            // any ABI encoding the decoder accepts, so with w = words(cd) + 5: the copy is 3 gas/word over
            // <= w words, and memory grows to <= w words (0x80 base, length word, data, one cleanup word):
            // 3w + w^2/512. Their sum is <= 6w + w^2/512. Fixed costs stay inside AA_CALL_SLACK - EXEC_SLACK.
            uint256 floor_;
            unchecked {                                           // callGas <= 3e7; cd.length is real calldata
                uint256 w = (cd.length + 31) / 32 + 5;
                floor_ = callGas + callGas / 63 + AA_CALL_SLACK + 6 * w + w * w / 512;
            }
            if (uint128(agl) < floor_) revert LowGas();
        }
        bytes32[] calldata sig;
        bytes32[] calldata auth;
        assembly {
            sig.offset := add(s.offset, 192)
            sig.length := 64
            auth.offset := add(s.offset, 2240)
            auth.length := h
        }
        bytes32 m = userOpDigest(leaf, validUntil, maxNonce, gasCaps, pvgCap, feeCaps, op.callData);
        (bool sumOk, bytes32 node) = _rootOk(pubSeed, m, uint256(bytes32(s[160:192])), leaf, sig, auth);
        if (sumOk && node == root) {
            nonce = leaf + 1;
            // R2-1 review: a validation left in this transaction under an older epoch must not be refreshed by
            // this one (the older op would then run under the new key's authority)
            uint256 a = _auth();
            if (a != 0 && a != epoch + 1) revert StaleAuth();
            _setAuth(epoch + 1);                                  // checked by execute4337 / onlySelf (R2-1)
            validationData = validUntil << 160;
        } else {
            validationData = 1;                                   // SIG_VALIDATION_FAILED
        }
        if (missingAccountFunds != 0) {
            (bool paid, ) = payable(msg.sender).call{value: missingAccountFunds}("");
            paid;                                                 // EntryPoint checks the deposit (AA21)
        }
    }

    /// The only call a UserOperation may make (EntryPoint only; validateUserOp enforces the selector). The inner
    /// call gets exactly the signed callGas; validateUserOp's callGasLimit floor (which includes the cost
    /// of copying `data`, audit N-1) makes the LowGas branch unreachable through EntryPoint. A failing inner call reverts (EntryPoint reports success = false); the leaf
    /// stays spent. Return data is not copied.
    function execute4337(address target, uint256 value, uint256 callGas, bytes calldata data) external {
        if (msg.sender != entryPoint) revert OnlyEntryPoint();
        if (_auth() != epoch + 1) revert StaleAuth();             // validated under a key that is no longer primary
        bytes memory d = data;                       // memory paid for BEFORE the gas check
        if (gasleft() < callGas + callGas / 63 + EXEC_SLACK) revert LowGas();
        if (!_call(target, value, callGas, d)) revert CallFailed(0);
    }

    /// Low-level call that never copies return data into this frame (a `(ok, ) = x.call(...)` in Solidity still
    /// does, so a target returning megabytes would make the account pay a second memory expansion after the
    /// signed callGas was spent).
    function _call(address target, uint256 value, uint256 gas_, bytes memory d) private returns (bool ok) {
        assembly ("memory-safe") {
            ok := call(gas_, target, value, add(d, 0x20), mload(d), 0, 0)
        }
    }

    /// Self-calls only, and only while the primary tree that authorised them is still the primary (R2-1): after a
    /// finalizeRecovery or rotate inside the same call, further self-only calls revert StaleAuth.
    modifier onlySelf() {
        if (msg.sender != address(this)) revert OnlySelf();
        if (_auth() != epoch + 1) revert StaleAuth();
        _;
    }

    /// Several calls as one signed operation (e.g. move transistors, NFTs, BEM and BNB at once). All or nothing.
    function multicall(Call[] calldata calls) external payable onlySelf {
        for (uint256 i; i < calls.length; ++i) {
            if (!_call(calls[i].target, calls[i].value, gasleft(), calls[i].data)) revert CallFailed(i);   // no gas promise
        }
    }

    /// Proof-of-possession digest: signed by leaf 0 of the NEW tree. kind 0 = rotate (ep = epoch + 1),
    /// kind 1 = recovery (ep = backupEpoch + 1: a stolen primary cannot invalidate it by rotating).
    function popDigest(uint256 kind, uint256 ep, bytes32 newRoot, bytes32 newPubSeed) public view returns (bytes32) {
        return keccak256(abi.encode("TAPEOUT-PQ-POP-v1", kind, block.chainid, address(this), ep, newRoot, newPubSeed));
    }

    function _checkPop(uint256 kind, uint256 ep, bytes32 newRoot, bytes32 newPubSeed, Proof calldata pop)
        internal view
    {
        if (pop.sig.length != LEN || pop.auth.length != H) revert BadPop();
        (bool sumOk, bytes32 node) = _rootOk(newPubSeed, popDigest(kind, ep, newRoot, newPubSeed), pop.salt, 0,
                                             pop.sig, pop.auth);
        if (!sumOk || node != newRoot) revert BadPop();
    }

    /// Move to a new key tree (before exhaustion, or after a key-handling incident). Old signatures stop working.
    /// The backup commitment and any pending recovery are deliberately left untouched.
    ///      Refuses 0, the current root (never re-arm a tree whose leaves were used) the backup root and a pending recovery's new root, and
    ///      a pubSeed equal to the current or backup one (fresh tweaks per tree, no multi-target sharing):
    ///      rotating onto a pending recovery's root would make finalizeRecovery unreachable.
    ///      v5: `pop` = leaf 0 of the new tree signing popDigest(0, epoch + 1, newRoot, newPubSeed); the new tree
    ///      starts at nonce 1.
    function rotate(bytes32 newRoot, bytes32 newPubSeed, Proof calldata pop) external onlySelf {
        if (newRoot == 0 || newRoot == root || newRoot == pendingRoot || newRoot == backupRoot) revert BadRoot();
        if (newPubSeed == pubSeed || newPubSeed == backupPubSeed) revert BadRoot();
        _checkPop(0, epoch + 1, newRoot, newPubSeed, pop);
        _rotate(newRoot, newPubSeed);
    }

    /// Unconditional: finalizeRecovery must have no revert the primary can cause (its proof was checked at
    /// initiation). Leaf 0 of the new tree carried the proof of possession, so the new tree starts at nonce 1.
    function _rotate(bytes32 newRoot, bytes32 newPubSeed) internal {
        root = newRoot;
        pubSeed = newPubSeed;
        nonce = 1;
        uint256 ep = ++epoch;
        emit Rotated(ep, newRoot);
    }

    function recoveryDigest(uint256 leaf, uint256 validUntil, bytes32 newRoot, bytes32 newPubSeed,
                            bytes32 newBackupRoot, bytes32 newBackupPubSeed) public view returns (bytes32)
    {
        return keccak256(abi.encode("TAPEOUT-PQ-RECOVER-v1", block.chainid, address(this), backupEpoch, leaf,
                                    validUntil, newRoot, newPubSeed, newBackupRoot, newBackupPubSeed));
    }

    /// Step 1, signed by one leaf of the backup tree (same one-time / skip rules as the primary tree). Anyone may
    /// relay it. Schedules a move to (newRoot, newPubSeed) and a new backup tree (newBackupRoot = 0 voids the
    /// backup path) for readyAt = now + recoveryDelay, or now + ESCALATION * recoveryDelay once the primary has
    /// vetoed MAX_VETOES times under this backup tree (that one cannot be vetoed).
    /// v5: `pop` = leaf 0 of the new primary tree signing popDigest(1, backupEpoch + 1, newRoot, newPubSeed),
    /// checked here (not at finalize, which keeps no revert the primary can cause).
    function initiateRecovery(uint256 leaf, uint256 validUntil, bytes32 newRoot, bytes32 newPubSeed,
                              bytes32 newBackupRoot, bytes32 newBackupPubSeed, uint256 salt, bytes32[] calldata sig,
                              bytes32[] calldata auth, Proof calldata pop) external
    {
        bytes32 br = backupRoot;
        if (br == 0) revert NoBackup();
        if (leaf < backupNonce) revert Used();
        if (leaf >> BH != 0) revert Exhausted();
        if (block.timestamp > validUntil) revert Expired();
        if (pendingRoot != 0) revert Pending();
        if (newRoot == 0 || newRoot == root || newRoot == br || newBackupRoot == br || newBackupRoot == root
            || (newBackupRoot != 0 && newBackupRoot == newRoot)) revert BadRoot();
        // Seeds are compared with the BACKUP seed only, never the current primary one: a primary thief controls
        // that and could rotate onto a pending recovery's seed (seen in the mempool) to block it (v6 review F1).
        bytes32 bs = backupPubSeed;
        if (newPubSeed == bs
            || (newBackupRoot != 0 && (newBackupPubSeed == newPubSeed || newBackupPubSeed == bs))) revert BadRoot();
        if (sig.length != LEN || auth.length != BH) revert BadSig();
        bytes32 m = recoveryDigest(leaf, validUntil, newRoot, newPubSeed, newBackupRoot, newBackupPubSeed);
        if (_root(backupPubSeed, m, salt, leaf, sig, auth) != br) revert BadSig();
        _checkPop(1, backupEpoch + 1, newRoot, newPubSeed, pop);
        backupNonce = leaf + 1;
        bool esc = vetoes >= MAX_VETOES;
        uint256 at = block.timestamp + (esc ? ESCALATION * recoveryDelay : recoveryDelay);
        pendingRoot = newRoot;
        pendingPubSeed = newPubSeed;
        pendingBackupRoot = newBackupRoot;
        pendingBackupPubSeed = newBackupPubSeed;
        readyAt = uint64(at);
        escalated = esc;
        emit RecoveryInitiated(backupEpoch, leaf, newRoot, newBackupRoot, at, esc);
    }

    /// Primary veto (self-only: an `execute` signed by the primary tree). Not available on an escalated recovery.
    function cancelRecovery() external onlySelf {
        if (pendingRoot == 0) revert NoPending();
        if (escalated) revert Escalated();
        uint8 v = vetoes + 1;
        vetoes = v;
        _clearPending();
        emit RecoveryCancelled(backupEpoch, v);
    }

    /// Step 2, anyone, once readyAt has passed: same effect as rotate (epoch + 1, nonce = 1), and the backup tree
    /// is replaced by the pending one (backupEpoch + 1, backupNonce = 0, vetoes = 0) or voided.
    function finalizeRecovery() external {
        bytes32 nr = pendingRoot;
        if (nr == 0) revert NoPending();
        if (block.timestamp < readyAt) revert NotReady();
        _rotate(nr, pendingPubSeed);
        backupRoot = pendingBackupRoot;
        backupPubSeed = pendingBackupPubSeed;
        backupNonce = 0;
        uint256 be = ++backupEpoch;
        vetoes = 0;
        _clearPending();
        emit RecoveryFinalized(epoch, nr, be, backupRoot);
    }

    function _clearPending() internal {
        pendingRoot = 0;
        pendingPubSeed = 0;
        pendingBackupRoot = 0;
        pendingBackupPubSeed = 0;
        readyAt = 0;
        escalated = false;
    }

    /// @dev Root implied by (m, salt, leaf, sig, auth); reverts BadSig if the salted digits do not sum to TARGET
    ///      (an explicit revert, not a sentinel value, so no stored root can ever match a rejected signature).
    ///      Caller guarantees sig.length == LEN and auth.length == H, and leafIdx < 2^H <= 2^20.
    ///      F(seed, leaf, chain, step, x) = keccak(seed ‖ leaf:4 ‖ chain:1 ‖ step:1 ‖ x)      (70 bytes)
    ///      leaf pk                    = keccak(seed ‖ leaf:4 ‖ end_0 ‖ … ‖ end_63)       (2084 bytes)
    ///      node at level l+1, position pos = idx >> (l+1):
    ///                                   keccak(seed ‖ 0x4e ‖ level:1 ‖ pos:4 ‖ left ‖ right) (102 bytes)
    function _root(bytes32 seed, bytes32 m, uint256 salt, uint256 leafIdx, bytes32[] calldata sig,
                   bytes32[] calldata auth) internal pure returns (bytes32 node)
    {
        bool sumOk;
        (sumOk, node) = _rootOk(seed, m, salt, leafIdx, sig, auth);
        if (!sumOk) revert BadSig();
    }

    /// Same as _root without the revert: (false, 0) when the salted digits miss TARGET. Callers must check sumOk.
    function _rootOk(bytes32 seed, bytes32 m, uint256 salt, uint256 leafIdx, bytes32[] calldata sig,
                     bytes32[] calldata auth) internal pure returns (bool sumOk, bytes32 node)
    {
        assembly ("memory-safe") {
            // scratch past the free-memory pointer (not allocated):
            // q: seed ‖ leaf:4 ‖ ends[64] (2084 bytes)    p = q + 2112: F / Merkle scratch (≤ 102 bytes)
            let q := mload(0x40)
            mstore(q, m)
            mstore(add(q, 32), salt)
            let mm := keccak256(q, 64)                                  // m' = keccak(m ‖ salt)
            let sum := 0
            for { let i := 0 } lt(i, 64) { i := add(i, 1) } { sum := add(sum, and(shr(shl(2, i), mm), 15)) }
            sumOk := eq(sum, TARGET)
            if sumOk {
                let p := add(q, 2112)
                let lf := shl(224, and(leafIdx, 0xffffffff))
                mstore(q, seed)
                mstore(add(q, 32), lf)
                mstore(p, seed)
                let p37 := add(p, 37)
                let p38 := add(p, 38)
                let sp := sig.offset
                let e := add(q, 36)
                for { let i := 0 } lt(i, 64) { i := add(i, 1) } {
                    let d := and(shr(sub(252, shl(2, i)), mm), 15)      // digit i, most significant first
                    mstore(add(p, 32), or(lf, shl(216, i)))
                    let x := calldataload(add(sp, shl(5, i)))
                    // two steps per iteration, then one more if the count was odd
                    for { } lt(d, 14) { d := add(d, 2) } {
                        mstore8(p37, d)
                        mstore(p38, x)
                        x := keccak256(p, 70)
                        mstore8(p37, add(d, 1))
                        mstore(p38, x)
                        x := keccak256(p, 70)
                    }
                    if lt(d, 15) {
                        mstore8(p37, d)
                        mstore(p38, x)
                        x := keccak256(p, 70)
                    }
                    mstore(add(e, shl(5, i)), x)
                }
                node := keccak256(q, 2084)
                // Merkle path; seed stays at p, header 0x4e ‖ level ‖ pos at p+32..p+37, children at p+38 / p+70
                let ap := auth.offset
                for { let l := 0 } lt(l, auth.length) { l := add(l, 1) } {
                    let lv := add(l, 1)
                    let pos := and(shr(lv, leafIdx), 0xffffffff)
                    mstore(add(p, 32), shl(208, or(or(shl(40, 0x4e), shl(32, lv)), pos)))
                    let sib := calldataload(add(ap, shl(5, l)))
                    switch and(shr(l, leafIdx), 1)
                    case 0 { mstore(p38, node) mstore(add(p, 70), sib) }
                    default { mstore(p38, sib) mstore(add(p, 70), node) }
                    node := keccak256(p, 102)
                }
            }
        }
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external pure returns (bytes4)
    {
        return this.onERC1155BatchReceived.selector;
    }

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC721Received.selector;
    }

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == 0x01ffc9a7 || id == 0x4e2312e0; // ERC165, ERC1155Receiver
    }
}
