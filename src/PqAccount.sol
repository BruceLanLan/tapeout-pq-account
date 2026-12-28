// SPDX-License-Identifier: MIT
// TapeOut post-quantum research by @BruceBlue (independent research, MIT). Not audited. Test keys only.
pragma solidity ^0.8.24;

/// @title PqAccount (v6) — WotsAccount v5 with a replaceable signature algorithm per key (P1-3).
/// @notice NOT covered by the 2026-12-04 self-review (docs/audit/SELF-REVIEW.md covers v5, src/WotsAccount.sol).
///         Design: docs/P1-3-zh.md.
/// @dev    A key is (verifier, root, pubSeed):
///         - verifier == 0: keccak-only WOTS+C under a Merkle tree, verified INLINE exactly as in v5 (no extra
///           CALL). root = Merkle root, pubSeed = tweak seed, leaves 0 .. 2^h - 1 (h = H or BH);
///         - verifier != 0: an external stateless verifier CONTRACT with the BEP-736 precompile interface:
///           STATICCALL(verifier, pk ‖ m ‖ sig) must return exactly one 32-byte word equal to 1.
///           root = keccak256(verifier ‖ pk), pubSeed = 0, leaf = a plain sequence number (< 2^64).
///         The verifier's code hash is pinned and re-checked on every use; bare codeless addresses (precompiles)
///         and EIP-7702 delegated EOAs are refused (a precompile is reached through a wrapper contract). Every key
///         installed by rotate or recovery must sign a proof of possession through its own verifier, so a key
///         cannot be installed on a dead verifier (e.g. a wrapper around a precompile before activation). The
///         constructor's two keys carry no proof: the deployer must test them.
///         The verifier address is bound into every signed digest. The primary key changes only by `rotate`
///         (signed by the current primary) or a finalized recovery; the backup key only by a finalized recovery,
///         so nothing the primary signs can change how the backup is verified.
///         Everything else (nonce / maxNonce, validUntil, callGas rules, return-data handling, recovery delays and
///         vetoes, ERC-4337 caps) is v5, unchanged.
contract PqAccount {
    uint256 public constant LEN = 64;                 // WOTS+C message chains
    uint256 public constant TARGET = 560;             // WOTS+C fixed digit sum
    uint256 public constant MAX_CALL_GAS = 30_000_000;
    uint256 public constant EXEC_SLACK = 40_000;
    uint256 public constant AA_CALL_SLACK = 50_000;
    uint256 public constant MIN_RECOVERY_DELAY = 3 days;
    uint256 public constant MAX_RECOVERY_DELAY = 90 days;
    uint256 public constant MAX_VETOES = 2;
    uint256 public constant ESCALATION = 3;
    uint256 public constant MAX_SEQ = 1 << 64;        // leaf bound for an external-verifier key

    uint256 public immutable H;                       // primary WOTS tree height (used while verifier == 0)
    uint256 public immutable BH;                      // backup WOTS tree height (used while backupVerifier == 0)
    uint256 public immutable recoveryDelay;
    address public immutable entryPoint;

    struct Key {
        address verifier;                             // 0 = inline WOTS+C
        bytes32 root;                                 // Merkle root, or keccak256(verifier ‖ pk) (extRoot)
        bytes32 pubSeed;                              // WOTS tweak seed; 0 for an external verifier
    }

    // primary
    bytes32 public root;
    bytes32 public pubSeed;
    address public verifier;                          // packed with nonce: one cold SLOAD for both
    uint96 public nonce;                              // lowest leaf that may still sign (< 2^64 + 1)
    bytes32 public verifierHash;                      // pinned code hash; 0 for WOTS (bare precompiles are refused)
    uint256 public epoch;
    // backup
    bytes32 public backupRoot;                        // 0 = voided
    bytes32 public backupPubSeed;
    address public backupVerifier;
    uint96 public backupNonce;
    bytes32 public backupVerifierHash;
    uint256 public backupEpoch;
    // pending recovery
    bytes32 public pendingRoot;                       // 0 = none
    bytes32 public pendingPubSeed;
    address public pendingVerifier;
    bytes32 public pendingVerifierHash;
    bytes32 public pendingBackupRoot;                 // 0 = void the backup on finalize
    bytes32 public pendingBackupPubSeed;
    address public pendingBackupVerifier;
    bytes32 public pendingBackupVerifierHash;
    uint64 public readyAt;
    bool public escalated;
    uint8 public vetoes;
    // keys that can never be (re)installed: re-installing a used tree would set its counter back to 1 and reopen
    // used leaves (two messages on one leaf). Appended last: no slot above moves.
    mapping(bytes32 => bool) public retired;          // roots that served as primary or backup
    mapping(bytes32 => bytes32) public cancelledPop;  // root of a cancelled pending key => the PoP digest it signed

    event Executed(uint256 indexed epoch, uint256 indexed leaf, address indexed target, uint256 value, bool ok);
    event Rotated(uint256 indexed epoch, bytes32 root, address verifier);
    event RecoveryInitiated(uint256 indexed backupEpoch, uint256 indexed leaf, bytes32 newRoot, bytes32 newBackupRoot,
                            uint256 readyAt, bool escalated);
    event RecoveryCancelled(uint256 indexed backupEpoch, uint256 vetoes);
    event RecoveryFinalized(uint256 indexed epoch, bytes32 root, uint256 indexed backupEpoch, bytes32 backupRoot);

    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    struct PackedUserOperation {
        address sender;
        uint256 nonce;
        bytes initCode;
        bytes callData;
        bytes32 accountGasLimits;
        uint256 preVerificationGas;
        bytes32 gasFees;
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
    error BadKey();
    error Replaced();
    error BadPop();
    error OnlyEntryPoint();
    error FeeCap();
    error BadCall();
    error Unsupported();
    error StaleAuth();

    /// Transient slot: epoch + 1 of the primary key that authorised the call now running (0 = none). Set by execute
    /// around its inner call and by validateUserOp on a good signature; onlySelf and execute4337 require it to equal
    /// the CURRENT epoch + 1. Audit round 2 (R2-1): without it, a call signed by the old primary could run
    /// finalizeRecovery() (callable by anyone) and then, still as a self-call, rotate() onto the thief's key; in a
    /// 4337 bundle the same with an op validated before another op finalized. ERC-7562 OP-070 / STO-010: transient
    /// storage of the account itself is allowed during validation.
    uint256 private constant AUTH_SLOT = uint256(keccak256("TAPEOUT-PQ-AUTH-EPOCH-v6"));

    function _auth() internal view returns (uint256 v) {
        uint256 slot = AUTH_SLOT;
        assembly ("memory-safe") { v := tload(slot) }
    }

    function _setAuth(uint256 v) internal {
        uint256 slot = AUTH_SLOT;
        assembly ("memory-safe") { tstore(slot, v) }
    }

    constructor(Key memory primary, uint256 h_, Key memory backup, uint256 bh_, uint256 recoveryDelay_,
                address entryPoint_) payable
    {
        require(h_ > 0 && h_ <= 20, "H");
        // BH >= 3: each landed initiateRecovery spends a backup leaf even if vetoed, and only the attempt after
        // MAX_VETOES = 2 vetoes is escalated, so a WOTS backup tree needs 3 usable leaves. A backup installed
        // by a recovery has 2^BH - 1 (leaf 0 signed its PoP): BH = 2 would leave exactly 3, BH = 1 only 1.
        require(bh_ >= 3 && bh_ <= 20, "BH");
        require(recoveryDelay_ >= MIN_RECOVERY_DELAY && recoveryDelay_ <= MAX_RECOVERY_DELAY, "delay");
        bytes32 ph = _keyHash(primary);
        bytes32 bhh = _keyHash(backup);
        require(primary.root != 0 && backup.root != 0 && backup.root != primary.root, "roots");
        require(primary.pubSeed == 0 || backup.pubSeed != primary.pubSeed, "seeds");
        require((primary.verifier == address(0) || primary.verifier != entryPoint_)
                && (backup.verifier == address(0) || backup.verifier != entryPoint_), "verifier");  // immutable unset yet
        H = h_;
        BH = bh_;
        recoveryDelay = recoveryDelay_;
        entryPoint = entryPoint_;
        (root, pubSeed, verifier, verifierHash) = (primary.root, primary.pubSeed, primary.verifier, ph);
        (backupRoot, backupPubSeed, backupVerifier, backupVerifierHash) = (backup.root, backup.pubSeed, backup.verifier, bhh);
    }

    receive() external payable {}

    /// Self-calls only, and only while the primary key that authorised them is still the primary (R2-1): after a
    /// finalizeRecovery or rotate inside the same call, further self-only calls revert StaleAuth.
    modifier onlySelf() {
        if (msg.sender != address(this)) revert OnlySelf();
        if (!_selfAuthOk()) revert StaleAuth();
        _;
    }

    /// The auth rule of onlySelf. Virtual only for the EIP-8141 variant, whose SENDER frames make self-calls with
    /// no execute() around them (PqAccount8141). execute4337 does NOT use this hook: its check is always strict.
    function _selfAuthOk() internal view virtual returns (bool) {
        return _auth() == uint256(epoch) + 1;
    }

    // ---------------------------------------------------------------- keys

    /// Validates a key's shape and returns the verifier code hash to pin. Reverts BadKey.
    /// WOTS (verifier 0): pubSeed != 0. External: pubSeed == 0 and the verifier is a contract with code (a
    /// precompile is reached through a small wrapper contract, so the account never trusts a bare address whose
    /// meaning a fork can change: several existing precompiles, e.g. modexp, would accept forged "signatures");
    /// an EIP-7702 delegation designator (0xef0100 ‖ address) is refused: its ECDSA key could re-delegate it.
    function _keyHash(Key memory k) internal view returns (bytes32 hash) {
        if (k.root == 0) revert BadKey();
        address v = k.verifier;
        if (v == address(0)) {
            if (k.pubSeed == 0) revert BadKey();
            return 0;
        }
        if (k.pubSeed != 0 || v == address(this) || v == entryPoint || v.code.length == 0) revert BadKey();
        uint256 head;
        assembly ("memory-safe") {
            mstore(0, 0)
            extcodecopy(v, 0, 0, 3)                                   // scratch space
            head := shr(232, mload(0))
        }
        if (head == 0xef0100) revert BadKey();
        hash = v.codehash;
    }

    /// Commitment of an external key: binds the verifier, so the same pk under another verifier is another key.
    function extRoot(address v, bytes calldata pk) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(v, pk));
    }

    /// One signature check. WOTS proof: salt ‖ sig[64] ‖ auth[h] (32-byte words, exact length).
    /// External proof: pkLen:2 ‖ pk ‖ sig, pkLen > 0, with keccak256(verifier ‖ pk) == root and the verifier's
    /// code hash unchanged. Never reverts on a bad signature.
    function _check(address v, bytes32 vh, bytes32 r, bytes32 seed, uint256 h, bytes32 m, uint256 leaf,
                    bytes calldata proof) internal view returns (bool)
    {
        if (v == address(0)) {
            if (leaf >> h != 0 || proof.length != (1 + LEN + h) * 32) return false;
            bytes32[] calldata sig;
            bytes32[] calldata auth;
            assembly {
                sig.offset := add(proof.offset, 32)
                sig.length := 64
                auth.offset := add(proof.offset, 2080)
                auth.length := h
            }
            (bool sumOk, bytes32 node) = _rootOk(seed, m, uint256(bytes32(proof[0:32])), leaf, sig, auth);
            return sumOk && node == r;
        }
        if (leaf >= MAX_SEQ || proof.length < 2) return false;
        uint256 pkLen = uint16(bytes2(proof[0:2]));
        if (pkLen == 0 || proof.length < 2 + pkLen) return false;
        if (extRoot(v, proof[2:2 + pkLen]) != r) return false;
        if (v.codehash != vh) return false;
        bool ok;
        assembly ("memory-safe") {
            // input = pk ‖ m ‖ sig, built past the free-memory pointer (not allocated)
            let p := mload(0x40)
            let pkOff := add(proof.offset, 2)
            calldatacopy(p, pkOff, pkLen)
            mstore(add(p, pkLen), m)
            let sigLen := sub(proof.length, add(2, pkLen))
            calldatacopy(add(add(p, pkLen), 32), add(pkOff, pkLen), sigLen)
            let inLen := add(add(pkLen, 32), sigLen)
            ok := staticcall(gas(), v, p, inLen, 0, 0)
            if ok {
                ok := and(eq(returndatasize(), 32), 1)
                if ok {
                    returndatacopy(p, 0, 32)
                    ok := eq(mload(p), 1)
                }
            }
        }
        return ok;
    }

    /// WOTS reads root + pubSeed; an external key reads root + verifierHash (verifier shares nonce's slot).
    function _checkPrimary(bytes32 m, uint256 leaf, bytes calldata proof) internal view returns (bool) {
        address v = verifier;
        if (v == address(0)) return _check(address(0), 0, root, pubSeed, H, m, leaf, proof);
        return _check(v, verifierHash, root, 0, H, m, leaf, proof);
    }

    // ---------------------------------------------------------------- direct relay

    function digest(uint256 leaf, uint256 validUntil, uint256 maxNonce, address target, uint256 value,
                    uint256 callGas, bytes calldata data) public view returns (bytes32)
    {
        return keccak256(abi.encode("TAPEOUT-PQ-EXEC-v6", block.chainid, address(this), verifier, epoch, leaf,
                                    validUntil, maxNonce, target, value, callGas, keccak256(data)));
    }

    /// As v5 `execute`, with the signature in one `proof` blob (format depends on the primary key's verifier).
    function execute(uint256 leaf, uint256 validUntil, uint256 maxNonce, address target, uint256 value,
                     uint256 callGas, bytes calldata data, bytes calldata proof) external returns (bool ok)
    {
        uint256 n = nonce;
        if (leaf < n) revert Used();
        if (n > maxNonce) revert Replaced();
        if (block.timestamp > validUntil) revert Expired();
        if (callGas > MAX_CALL_GAS) revert GasCap();
        if (verifier == address(0) ? leaf >> H != 0 : leaf >= MAX_SEQ) revert Exhausted();
        if (!_checkPrimary(digest(leaf, validUntil, maxNonce, target, value, callGas, data), leaf, proof))
            revert BadSig();
        uint256 ep = epoch;
        nonce = uint96(leaf + 1);
        bytes memory d = data;
        uint256 prev = _auth();
        _setAuth(ep + 1);
        if (gasleft() < callGas + callGas / 63 + EXEC_SLACK) revert LowGas();
        ok = _call(target, value, callGas, d);
        _setAuth(prev);
        emit Executed(ep, leaf, target, value, ok);
    }

    // ---------------------------------------------------------------- ERC-4337 (EntryPoint v0.7)

    function userOpDigest(uint256 leaf, uint256 validUntil, uint256 maxNonce, bytes32 gasCaps, uint256 pvgCap,
                          bytes32 feeCaps, bytes calldata callData) public view returns (bytes32)
    {
        return keccak256(abi.encode("TAPEOUT-PQ-4337-v6", block.chainid, entryPoint, address(this), verifier, epoch,
                                    leaf, validUntil, maxNonce, gasCaps, pvgCap, feeCaps, keccak256(callData)));
    }

    /// userOp.nonce: key (high 192 bits) = leaf; the low 64 bits are EntryPoint's own sequence for that key, not
    /// signed and not checked here (it is not reset by a rotation, so a leaf number used through 4337 in an earlier
    /// epoch arrives with sequence >= 1; read it with EntryPoint.getNonce). userOp.signature = validUntil ‖ maxNonce ‖ gasCaps ‖ pvgCap ‖ feeCaps (32-byte
    /// words) ‖ proof. Rules as v5. With an external verifier, ERC-7562 requires that verifier to be a precompile or
    /// code that reads no storage.
    function validateUserOp(PackedUserOperation calldata op, bytes32, uint256 missingAccountFunds)
        external returns (uint256 validationData)
    {
        if (msg.sender != entryPoint || msg.sender == address(0)) revert OnlyEntryPoint();
        uint256 leaf = op.nonce >> 64;
        uint256 n = nonce;
        if (leaf < n) revert Used();
        if (verifier == address(0) ? leaf >> H != 0 : leaf >= MAX_SEQ) revert Exhausted();
        if (op.initCode.length != 0 || op.paymasterAndData.length != 0) revert Unsupported();
        bytes calldata s = op.signature;
        if (s.length < 160) revert BadSig();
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
        bytes32 m = userOpDigest(leaf, validUntil, maxNonce, gasCaps, pvgCap, feeCaps, op.callData);
        if (_checkPrimary(m, leaf, s[160:])) {
            nonce = uint96(leaf + 1);
            // R2-1 review: a validation left in this transaction under an older epoch must not be refreshed by
            // this one (the older op would then run under the new key's authority)
            uint256 a = _auth();
            if (a != 0 && a != uint256(epoch) + 1) revert StaleAuth();
            _setAuth(uint256(epoch) + 1);                         // checked by execute4337 / onlySelf (R2-1)
            validationData = validUntil << 160;
        } else {
            validationData = 1;                                   // SIG_VALIDATION_FAILED
        }
        if (missingAccountFunds != 0) {
            (bool paid, ) = payable(msg.sender).call{value: missingAccountFunds}("");
            paid;
        }
    }

    function execute4337(address target, uint256 value, uint256 callGas, bytes calldata data) external {
        if (msg.sender != entryPoint) revert OnlyEntryPoint();
        if (_auth() != uint256(epoch) + 1) revert StaleAuth();  // validated under a key that is no longer primary
        bytes memory d = data;
        if (gasleft() < callGas + callGas / 63 + EXEC_SLACK) revert LowGas();
        if (!_call(target, value, callGas, d)) revert CallFailed(0);
    }

    function _call(address target, uint256 value, uint256 gas_, bytes memory d) private returns (bool ok) {
        assembly ("memory-safe") { ok := call(gas_, target, value, add(d, 0x20), mload(d), 0, 0) }
    }

    function multicall(Call[] calldata calls) external payable onlySelf {
        for (uint256 i; i < calls.length; ++i) {
            if (!_call(calls[i].target, calls[i].value, gasleft(), calls[i].data)) revert CallFailed(i);
        }
    }

    // ---------------------------------------------------------------- rotate (primary only)

    /// Proof of possession: the NEW key signs this at leaf 0. kind 0 = rotate (ep = epoch + 1), kind 1 = new
    /// primary in a recovery, kind 2 = new backup in a recovery (both ep = backupEpoch + 1).
    function popDigest(uint256 kind, uint256 ep, Key memory k) public view returns (bytes32) {
        return keccak256(abi.encode("TAPEOUT-PQ-POP-v6", kind, block.chainid, address(this), ep, k.verifier, k.root,
                                    k.pubSeed));
    }

    /// The new key must be able to sign through its own verifier: this also proves the verifier is live.
    function _checkPop(uint256 kind, uint256 ep, Key calldata k, bytes32 vh, uint256 h, bytes calldata pop)
        internal view
    {
        bytes32 m = popDigest(kind, ep, k);
        if (!_check(k.verifier, vh, k.root, k.pubSeed, h, m, 0, pop)) revert BadPop();
        // Negative check for an external verifier: the same proof must NOT verify another digest. Catches
        // verifiers that accept everything (e.g. any ERC-165 contract answers 1 to a crafted pk; v6 review 2, D).
        if (k.verifier != address(0) && _check(k.verifier, vh, k.root, 0, h, m ^ bytes32(uint256(1)), 0, pop))
            revert BadPop();
    }

    /// Fresh-key rules for rotate (signed by the primary): the new root differs from every root in use or
    /// pending, and a new WOTS seed differs from every WOTS seed in use.
    /// A retired root never comes back; the root of a cancelled pending key has already signed a recovery PoP at
    /// leaf 0, so a rotate PoP would be a second message on that leaf.
    function _fresh(Key calldata k) internal view {
        bytes32 r = k.root;
        if (r == root || r == backupRoot || r == pendingRoot || r == pendingBackupRoot) revert BadRoot();
        if (retired[r] || cancelledPop[r] != 0) revert BadRoot();
        if (k.pubSeed != 0 && (k.pubSeed == pubSeed || k.pubSeed == backupPubSeed)) revert BadRoot();
    }

    /// Move the primary to a new key: same or different algorithm. Backup and any pending recovery are untouched.
    function rotate(Key calldata k, bytes calldata pop) external onlySelf {
        bytes32 vh = _keyHash(k);
        _fresh(k);
        _checkPop(0, epoch + 1, k, vh, H, pop);
        _rotate(k.root, k.pubSeed, k.verifier, vh);
    }

    function _rotate(bytes32 r, bytes32 seed, address v, bytes32 vh) internal {
        retired[root] = true;
        root = r;
        pubSeed = seed;
        verifier = v;
        verifierHash = vh;
        nonce = 1;
        uint256 ep = ++epoch;
        emit Rotated(ep, r, v);
    }

    // ---------------------------------------------------------------- recovery (backup key)

    function recoveryDigest(uint256 leaf, uint256 validUntil, Key calldata k, Key calldata nb)
        public view returns (bytes32)
    {
        return keccak256(abi.encode("TAPEOUT-PQ-RECOVER-v6", block.chainid, address(this), backupVerifier,
                                    backupEpoch, leaf, validUntil, k.verifier, k.root, k.pubSeed, nb.verifier,
                                    nb.root, nb.pubSeed));
    }

    /// Fresh-key rules for a recovery: compared with the BACKUP key only. Never with the current primary: whoever
    /// stole the primary controls it and could rotate onto a pending recovery's root or seed (seen in the mempool)
    /// to make every recovery revert (v6 review F1). Re-arming the current WOTS tree is not a risk here: its root
    /// is a hash whose preimage only the honest key holder knows, and the backup holder signs the new keys.
    ///      The ROOT is still compared with the current primary (v6 review 2, B/C): otherwise a recovery could
    ///      re-install the current tree (nonce back to 1) or demote it to backup (backupNonce 1), re-opening used
    ///      leaves. That check cannot be abused by a primary thief: making the current root equal an honest new
    ///      root needs a kind-0 PoP from that key, and the mempool only shows kind-1/kind-2 PoPs.
    ///      Retired roots never come back. A cancelled pending key may be proposed again only with the very PoP
    ///      message it already signed (same kind, same backupEpoch): never a second message on its leaf 0.
    function _freshForRecovery(Key calldata k, uint256 kind) internal view {
        if (k.root == root || k.root == backupRoot || (k.pubSeed != 0 && k.pubSeed == backupPubSeed)) revert BadRoot();
        if (retired[k.root]) revert BadRoot();
        bytes32 c = cancelledPop[k.root];
        if (c != 0 && c != popDigest(kind, backupEpoch + 1, k)) revert BadRoot();
    }

    /// Signed by the backup key. nb.root == 0 voids the backup path on finalize (nb must then be all zero and
    /// nbPop empty). `pop` = new primary k signing popDigest(1, backupEpoch + 1, k); `nbPop` = new backup nb signing
    /// popDigest(2, backupEpoch + 1, nb): a backup key can never be installed on a dead verifier.
    function initiateRecovery(uint256 leaf, uint256 validUntil, Key calldata k, Key calldata nb,
                              bytes calldata proof, bytes calldata pop, bytes calldata nbPop) external
    {
        bytes32 br = backupRoot;
        if (br == 0) revert NoBackup();
        if (leaf < backupNonce) revert Used();
        if (backupVerifier == address(0) ? leaf >> BH != 0 : leaf >= MAX_SEQ) revert Exhausted();
        if (block.timestamp > validUntil) revert Expired();
        if (pendingRoot != 0) revert Pending();
        bytes32 vh = _keyHash(k);
        _freshForRecovery(k, 1);
        bytes32 nbh;
        if (nb.root != 0) {
            nbh = _keyHash(nb);
            _freshForRecovery(nb, 2);
            if (nb.root == k.root || (nb.pubSeed != 0 && nb.pubSeed == k.pubSeed)) revert BadRoot();
        } else if (nb.verifier != address(0) || nb.pubSeed != 0 || nbPop.length != 0) {
            revert BadKey();
        }
        bytes32 m = recoveryDigest(leaf, validUntil, k, nb);
        if (!_check(backupVerifier, backupVerifierHash, br, backupPubSeed, BH, m, leaf, proof)) revert BadSig();
        _checkPop(1, backupEpoch + 1, k, vh, H, pop);
        if (nb.root != 0) _checkPop(2, backupEpoch + 1, nb, nbh, BH, nbPop);
        backupNonce = uint96(leaf + 1);
        bool esc = vetoes >= MAX_VETOES;
        uint256 at = block.timestamp + (esc ? ESCALATION * recoveryDelay : recoveryDelay);
        (pendingRoot, pendingPubSeed, pendingVerifier, pendingVerifierHash) = (k.root, k.pubSeed, k.verifier, vh);
        (pendingBackupRoot, pendingBackupPubSeed, pendingBackupVerifier, pendingBackupVerifierHash) =
            (nb.root, nb.pubSeed, nb.verifier, nbh);
        readyAt = uint64(at);
        escalated = esc;
        emit RecoveryInitiated(backupEpoch, leaf, k.root, nb.root, at, esc);
    }

    /// Veto the pending recovery that installs exactly (newRoot, newBackupRoot). Naming it means a signed veto that
    /// lands late can never hit a different recovery (self-review I-5).
    function cancelRecovery(bytes32 newRoot, bytes32 newBackupRoot) external onlySelf {
        if (newRoot == 0 || pendingRoot != newRoot || pendingBackupRoot != newBackupRoot) revert NoPending();
        if (escalated) revert Escalated();
        uint8 v = vetoes + 1;
        vetoes = v;
        uint256 ep = backupEpoch + 1;
        cancelledPop[newRoot] = popDigest(1, ep, Key(pendingVerifier, newRoot, pendingPubSeed));
        if (newBackupRoot != 0) {
            cancelledPop[newBackupRoot] = popDigest(2, ep, Key(pendingBackupVerifier, newBackupRoot,
                                                               pendingBackupPubSeed));
        }
        _clearPending();
        emit RecoveryCancelled(backupEpoch, v);
    }

    function finalizeRecovery() external {
        _beforeFinalize();
        bytes32 nr = pendingRoot;
        if (nr == 0) revert NoPending();
        if (block.timestamp < readyAt) revert NotReady();
        _rotate(nr, pendingPubSeed, pendingVerifier, pendingVerifierHash);
        retired[backupRoot] = true;                                 // also when the backup is voided
        (backupRoot, backupPubSeed, backupVerifier, backupVerifierHash) =
            (pendingBackupRoot, pendingBackupPubSeed, pendingBackupVerifier, pendingBackupVerifierHash);
        backupNonce = 1;                          // leaf 0 of the new backup signed its PoP (v6 review 2, A)
        uint256 be = ++backupEpoch;
        vetoes = 0;
        _clearPending();
        emit RecoveryFinalized(epoch, nr, be, backupRoot);
    }

    /// Hook for PqAccount8141 (refuses a finalize inside the account's own frame transaction). Empty here.
    function _beforeFinalize() internal view virtual {}

    function _clearPending() internal {
        (pendingRoot, pendingPubSeed, pendingVerifier, pendingVerifierHash) = (0, 0, address(0), 0);
        (pendingBackupRoot, pendingBackupPubSeed, pendingBackupVerifier, pendingBackupVerifierHash) =
            (0, 0, address(0), 0);
        readyAt = 0;
        escalated = false;
    }

    // ---------------------------------------------------------------- WOTS+C verifier (v5, unchanged)

    /// (sumOk, root implied by (m, salt, leaf, sig, auth)). Callers check sumOk. leafIdx < 2^auth.length <= 2^20.
    function _rootOk(bytes32 seed, bytes32 m, uint256 salt, uint256 leafIdx, bytes32[] calldata sig,
                     bytes32[] calldata auth) internal pure returns (bool sumOk, bytes32 node)
    {
        assembly ("memory-safe") {
            let q := mload(0x40)
            mstore(q, m)
            mstore(add(q, 32), salt)
            let mm := keccak256(q, 64)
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
                    let d := and(shr(sub(252, shl(2, i)), mm), 15)
                    mstore(add(p, 32), or(lf, shl(216, i)))
                    let x := calldataload(add(sp, shl(5, i)))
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
        return id == 0x01ffc9a7 || id == 0x4e2312e0;
    }
}
