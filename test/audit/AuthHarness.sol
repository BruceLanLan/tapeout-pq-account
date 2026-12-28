// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../../src/PqAccount.sol";
import "../../src/WotsAccount.sol";

// Test-only plumbing for the R2-1 auth guard (transient "auth" == epoch + 1 on every self-only call and on
// execute4337). foundry.toml has isolate = true: every top-level call of a test is its own transaction, so
// transient storage never survives from one top-level call to the next. Everything here therefore sets the auth
// and makes the guarded call inside ONE external call. Nothing here is in src/: production keeps the strict guard.

/// PqAccount plus one test-only entry: run `cd` as a self-call authorised by the CURRENT primary, exactly as a
/// valid execute() would (minus the signature and the leaf). Revert data of the inner call is bubbled up, so a
/// test can still assert the precise error (a signed execute hides it: the inner call only returns ok = false).
/// Used by etching its code over an existing account (same immutables, see pqHarnessCode); storage is untouched.
contract PqAccountHarness is PqAccount {
    constructor(uint256 h_, uint256 bh_, uint256 delay_, address ep_)
        PqAccount(Key(address(0), bytes32(uint256(1)), bytes32(uint256(2))), h_,
                  Key(address(0), bytes32(uint256(3)), bytes32(uint256(4))), bh_, delay_, ep_) {}

    function asSelf(bytes calldata cd) external payable returns (bytes memory ret) {
        uint256 prev = _auth();
        _setAuth(uint256(epoch) + 1);
        bool ok;
        (ok, ret) = address(this).call(cd);
        _setAuth(prev);
        if (!ok) assembly { revert(add(ret, 32), mload(ret)) }
    }

    /// Several self-calls under ONE authorisation (as a multicall would make them), bubbling the first revert
    /// as-is (multicall would wrap it in CallFailed(i)).
    function asSelfMany(bytes[] calldata cds) external payable {
        uint256 prev = _auth();
        _setAuth(uint256(epoch) + 1);
        for (uint256 i; i < cds.length; ++i) {
            (bool ok, bytes memory ret) = address(this).call(cds[i]);
            if (!ok) assembly { revert(add(ret, 32), mload(ret)) }
        }
        _setAuth(prev);
    }
}

/// Same for v5.
contract WotsAccountHarness is WotsAccount {
    constructor(uint256 h_, uint256 bh_, uint256 delay_, address ep_)
        WotsAccount(bytes32(uint256(1)), bytes32(uint256(2)), h_, bytes32(uint256(3)), bytes32(uint256(4)), bh_,
                    delay_, ep_) {}

    function asSelf(bytes calldata cd) external payable returns (bytes memory ret) {
        uint256 prev = _auth();
        _setAuth(epoch + 1);
        bool ok;
        (ok, ret) = address(this).call(cd);
        _setAuth(prev);
        if (!ok) assembly { revert(add(ret, 32), mload(ret)) }
    }

    /// Several self-calls under ONE authorisation (as a multicall would make them), bubbling the first revert
    /// as-is (multicall would wrap it in CallFailed(i)).
    function asSelfMany(bytes[] calldata cds) external payable {
        uint256 prev = _auth();
        _setAuth(uint256(epoch) + 1);
        for (uint256 i; i < cds.length; ++i) {
            (bool ok, bytes memory ret) = address(this).call(cds[i]);
            if (!ok) assembly { revert(add(ret, 32), mload(ret)) }
        }
        _setAuth(prev);
    }
}

/// Runtime code of a PqAccountHarness with `a`'s immutables (H, BH, recoveryDelay, entryPoint): etch it over `a`.
function pqHarnessCode(PqAccount a) returns (bytes memory) {
    return address(new PqAccountHarness(a.H(), a.BH(), a.recoveryDelay(), a.entryPoint())).code;
}

function wotsHarnessCode(WotsAccount a) returns (bytes memory) {
    return address(new WotsAccountHarness(a.H(), a.BH(), a.recoveryDelay(), a.entryPoint())).code;
}

/// A minimal stand-in for EntryPoint v0.7's two phases, in one call: validateUserOp (which sets the account's
/// auth) and then the op's callData with exactly `execGas` (EntryPoint never gives less than callGasLimit, so a
/// smaller `execGas` reaches checks that a real bundle cannot). Etched at the account's entryPoint address.
contract MiniEntryPoint {
    function run(address acct, PqAccount.PackedUserOperation calldata op, uint256 execGas)
        external returns (bool ok, bytes memory ret, uint256 used)
    {
        uint256 vd = PqAccount(payable(acct)).validateUserOp(op, bytes32(0), 0);
        require(uint160(vd) == 0, "MiniEntryPoint: signature did not validate");
        bytes memory cd = op.callData;
        uint256 g = gasleft();
        (ok, ret) = acct.call{gas: execGas}(cd);
        used = g - gasleft();
    }

    receive() external payable {}
}
