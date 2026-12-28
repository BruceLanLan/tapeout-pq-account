// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "./PqAccount.sol";

/// @title  Signed messages (ERC-1271) for the account. PROTOTYPE, 2026-12-24: not deployed, not part of any release.
/// @notice Contracts and websites ask an account with code "is this signature good for this hash?". A one-time key
///         must not answer that with a signature: every login would spend a leaf the chain never sees, and the
///         counter on chain would no longer say which leaves are gone. So nothing is signed. The owner approves the
///         hash in a normal operation of the account, and the account answers from that record.
///         - Bound to this account and chain by where it is stored, whatever the hash itself names.
///         - Never mixed up with a transaction: no signature over the hash exists.
///         - Ends at `until`, on revoke, and with the key: rotate and a finalized recovery raise `epoch`, and what a
///           lost or stolen key approved is void from then on.
///         The cost is one operation (one leaf, gas) per message, and the record is public. No help for contracts
///         that only know ecrecover, which includes most tokens' `permit`: use `approve` for those.
///         The same module would fit PqAccount8141 once its two hooks are marked virtual; not done.
/// @dev    A wallet MUST compute the hash itself from the typed data it shows; it never approves a bare hash that a
///         site hands over: an approved hash can be a sell order (SIGNER-SPEC-zh.md 6).
abstract contract MessageApprovals is PqAccount {
    mapping(bytes32 => uint256) private _approved;     // hash => (epoch + 1) << 64 | until. Appended: no slot moves

    event MessageApproved(uint256 indexed epoch, bytes32 indexed hash, uint64 until);

    /// `until`: last second at which the approval holds. 0 revokes it.
    function approveMessage(bytes32 hash, uint64 until) external onlySelf {
        if (until != 0 && until < block.timestamp) revert Expired();
        _approved[hash] = until == 0 ? 0 : ((epoch + 1) << 64) | until;
        emit MessageApproved(epoch, hash, until);
    }

    /// The last second at which the approval holds, 0 if there is none (expired and void ones count as none).
    function messageApprovedUntil(bytes32 hash) public view returns (uint64 until) {
        uint256 v = _approved[hash];
        until = uint64(v);
        if (v >> 64 != epoch + 1 || until < block.timestamp) return 0;
    }

    /// ERC-1271. The signature argument is ignored: pass empty bytes.
    function isValidSignature(bytes32 hash, bytes calldata) external view returns (bytes4) {
        return messageApprovedUntil(hash) != 0 ? this.isValidSignature.selector : bytes4(0xffffffff);
    }
}

contract PqAccountMsg is MessageApprovals {
    constructor(Key memory primary, uint256 h_, Key memory backup, uint256 bh_, uint256 recoveryDelay_,
                address entryPoint_) payable PqAccount(primary, h_, backup, bh_, recoveryDelay_, entryPoint_) {}
}
