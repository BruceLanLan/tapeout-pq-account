// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../src/PqAccountMsg.sol";
import {MockVerifier} from "./PqAccountV6.t.sol";

interface VmMsg {
    function warp(uint256) external;
    function chainId(uint256) external;
    function prank(address) external;
}

/// A site or market as they are in the field: asks the account, and passes on whatever "signature" it was handed.
contract Shop {
    function ok(address who, bytes32 hash, bytes calldata sig) external view returns (bool) {
        (bool s, bytes memory r) = who.staticcall(abi.encodeWithSignature("isValidSignature(bytes32,bytes)", hash, sig));
        return s && r.length == 32 && abi.decode(r, (bytes32)) == bytes32(bytes4(0x1626ba7e));
    }
}

/// ERC-1271 by approval. Every change goes through execute() with a real proof of the current key (mock scheme).
contract PqAccountMsgTest {
    VmMsg constant vm = VmMsg(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 constant T0 = 1_000_000;
    bytes32 constant PK = keccak256("pk 1");
    bytes32 constant PKB = keccak256("pk backup");
    bytes32 constant PK2 = keccak256("pk 2");
    bytes32 constant HASH = keccak256("order 1");
    address mock;
    Shop shop;
    PqAccountMsg a;
    uint256 leaf;

    function setUp() public {
        vm.warp(T0);
        mock = address(new MockVerifier());
        shop = new Shop();
        a = make();
    }

    function make() internal returns (PqAccountMsg) {
        return new PqAccountMsg(key(PK), 4, key(PKB), 4, 7 days, address(0xe7));
    }

    function key(bytes32 pk) internal view returns (PqAccount.Key memory) {
        return PqAccount.Key(mock, keccak256(abi.encodePacked(mock, pk)), 0);
    }

    function proof(bytes32 pk, bytes32 m) internal pure returns (bytes memory) {
        return abi.encodePacked(uint16(32), pk, keccak256(abi.encodePacked(pk, m)));
    }

    function run(bytes32 pk, bytes memory cd) internal returns (bool) {
        uint256 l = leaf++;
        bytes32 m = a.digest(l, T0 * 2, l, address(a), 0, 300_000, cd);
        return a.execute(l, T0 * 2, l, address(a), 0, 300_000, cd, proof(pk, m));
    }

    function approve(bytes32 h, uint256 until) internal returns (bool) {
        return run(PK, abi.encodeCall(a.approveMessage, (h, uint64(until))));
    }

    function good(bytes32 h) internal view returns (bool) { return shop.ok(address(a), h, ""); }

    function test_approve_answers_until_the_last_second() public {
        require(!good(HASH), "nothing approved yet");
        require(approve(HASH, T0 + 100), "approve");
        require(good(HASH) && shop.ok(address(a), HASH, new bytes(65)), "good, any signature bytes");
        require(!good(bytes32(uint256(HASH) ^ 1)) && !good(0), "no other hash");
        require(a.messageApprovedUntil(HASH) == T0 + 100, "until");
        vm.warp(T0 + 100);
        require(good(HASH), "last second");
        vm.warp(T0 + 101);
        require(!good(HASH) && a.messageApprovedUntil(HASH) == 0, "over");
    }

    function test_revoke_and_past_dates() public {
        approve(HASH, T0 + 100);
        require(run(PK, abi.encodeCall(a.approveMessage, (HASH, 0))) && !good(HASH), "revoked");
        require(!approve(HASH, T0 - 1) && !good(HASH), "a date in the past is refused");
        require(approve(HASH, type(uint64).max) && good(HASH), "far date");
    }

    function test_only_the_account_itself() public {
        try a.approveMessage(HASH, uint64(T0 + 100)) { revert("anyone"); } catch {}
        vm.prank(address(a));                                   // msg.sender alone is not an authorisation (R2-1)
        try a.approveMessage(HASH, uint64(T0 + 100)) { revert("no auth"); } catch {}
        require(!good(HASH), "nothing written");
    }

    function test_not_valid_for_another_account_of_the_same_key() public {
        approve(HASH, T0 + 100);
        require(good(HASH) && !shop.ok(address(make()), HASH, ""), "per account");
    }

    function test_void_after_rotate_and_new_key_can_approve_again() public {
        approve(HASH, T0 + 100);
        PqAccount.Key memory k = key(PK2);
        require(run(PK, abi.encodeCall(a.rotate, (k, proof(PK2, a.popDigest(0, 1, k))))) && a.epoch() == 1, "rotate");
        require(!good(HASH), "the old key's approval is void");
        leaf = 1;
        require(run(PK2, abi.encodeCall(a.approveMessage, (HASH, uint64(T0 + 100)))) && good(HASH), "again");
    }

    function test_void_after_a_recovery() public {
        approve(HASH, type(uint64).max);                         // a thief's approval with no end
        PqAccount.Key memory k = key(PK2);
        PqAccount.Key memory none;
        a.initiateRecovery(0, T0 * 2, k, none, proof(PKB, a.recoveryDigest(0, T0 * 2, k, none)),
                           proof(PK2, a.popDigest(1, 1, k)), "");
        require(good(HASH), "not before it is final");
        vm.warp(T0 + 7 days);
        a.finalizeRecovery();
        require(a.epoch() == 1 && !good(HASH), "void");
    }

    /// Slots 0-25 are the deployed account's; the new mapping is the only thing after them.
    function test_the_plain_account_is_unchanged() public {
        PqAccount p = new PqAccount(key(PK), 4, key(PKB), 4, 7 days, address(0xe7));
        require(p.digest(1, 2, 3, address(1), 4, 5, "x") != 0 && !shop.ok(address(p), HASH, ""), "v6 has no ERC-1271");
        require(address(a).code.length < 24_576 && address(p).code.length < address(a).code.length, "size");
    }
}
