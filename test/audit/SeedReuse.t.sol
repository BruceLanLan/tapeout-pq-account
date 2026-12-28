// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../../src/WotsAccount.sol";
import "./TestWots.sol";
import "./AuthHarness.sol";

interface VmS {
    function prank(address) external;
    function expectRevert(bytes4) external;
    function etch(address, bytes calldata) external;
}

/// rotate refuses a new pubSeed equal to the current or backup one; initiateRecovery refuses the backup one only
/// (comparing with the current primary let a primary thief block recovery: v6 review F1). Checked before the PoP.
contract SeedReuseTest {
    using TestWots for TestWots.Key;

    VmS constant vm = VmS(address(uint160(uint256(keccak256("hevm cheat code")))));
    WotsAccount acc;
    TestWots.Key p;
    TestWots.Key b;

    function setUp() public {
        p = TestWots.keygen(bytes32(uint256(1)), bytes32(uint256(2)), 2);
        b = TestWots.keygen(bytes32(uint256(3)), bytes32(uint256(4)), 3);
        acc = new WotsAccount(p.root(), p.seed, 2, b.root(), b.seed, 3, 3 days, address(0));
    }

    function _emptyPop() internal pure returns (WotsAccount.Proof memory pop) {
        pop.sig = new bytes32[](64);
        pop.auth = new bytes32[](2);
    }

    /// rotate called as the account itself (R2-1 guard: through the test-only harness, one transaction).
    function _rotateAsSelf(bytes32 seed) internal {
        vm.etch(address(acc), wotsHarnessCode(acc));
        bytes memory cd = abi.encodeCall(WotsAccount.rotate, (bytes32(uint256(99)), seed, _emptyPop()));
        vm.expectRevert(WotsAccount.BadRoot.selector);
        WotsAccountHarness(payable(address(acc))).asSelf(cd);
    }

    function test_rotate_refusesCurrentSeed() public {
        _rotateAsSelf(p.seed);
    }

    function test_rotate_refusesBackupSeed() public {
        _rotateAsSelf(b.seed);
    }

    function test_recovery_refusesBackupSeed() public {
        bytes32[] memory sig = new bytes32[](64);
        bytes32[] memory a = new bytes32[](1);
        vm.expectRevert(WotsAccount.BadRoot.selector);
        acc.initiateRecovery(0, block.timestamp + 1, bytes32(uint256(99)), b.seed, bytes32(uint256(98)),
                             bytes32(uint256(97)), 0, sig, a, _emptyPop());
    }

    function test_recovery_refusesNewBackupSeedEqualNewSeed() public {
        bytes32[] memory sig = new bytes32[](64);
        bytes32[] memory a = new bytes32[](1);
        vm.expectRevert(WotsAccount.BadRoot.selector);
        acc.initiateRecovery(0, block.timestamp + 1, bytes32(uint256(99)), bytes32(uint256(96)), bytes32(uint256(98)),
                             bytes32(uint256(96)), 0, sig, a, _emptyPop());
    }

    /// F1 regression: a new seed equal to the CURRENT primary seed (which a primary thief can set by rotating) must
    /// not be refused by the freshness check; the call gets as far as the signature check.
    function test_recovery_ignoresCurrentPrimarySeed() public {
        bytes32[] memory sig = new bytes32[](64);
        bytes32[] memory a = new bytes32[](1);
        vm.expectRevert(WotsAccount.BadSig.selector);
        acc.initiateRecovery(0, block.timestamp + 1, bytes32(uint256(99)), p.seed, bytes32(uint256(98)),
                             bytes32(uint256(97)), 0, sig, a, _emptyPop());
    }
}
