// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "../src/PqAccount.sol";

interface VmJ {
    function readFile(string calldata) external view returns (string memory);
    function toString(uint256) external pure returns (string memory);
    function keyExistsJson(string calldata, string calldata) external view returns (bool);
    function parseJsonBool(string calldata, string calldata) external pure returns (bool);
    function parseJsonUint(string calldata, string calldata) external pure returns (uint256);
    function parseJsonBytes32(string calldata, string calldata) external pure returns (bytes32);
    function parseJsonBytes(string calldata, string calldata) external pure returns (bytes memory);
    function parseJsonString(string calldata, string calldata) external pure returns (string memory);
}

/// The contract's own check against test/fixtures/wotsc.json (docs/WOTSC-FORMAT-zh.md), the file that pq/pqsig.py and
/// scripts/wotsc_verify.mjs are run on.
contract CheckHarness is PqAccount {
    constructor(Key memory k, Key memory b) PqAccount(k, 4, b, 4, 3 days, address(0xe7)) {}

    function check(bytes32 r, bytes32 seed, uint256 h, bytes32 m, uint256 leaf, bytes calldata proof) external view returns (bool) {
        return _check(address(0), bytes32(0), r, seed, h, m, leaf, proof);
    }
}

contract WotscVectorsTest {
    VmJ constant vm = VmJ(address(uint160(uint256(keccak256("hevm cheat code")))));

    function test_vectors() public {
        CheckHarness c = new CheckHarness(PqAccount.Key(address(0), bytes32(uint256(1)), bytes32(uint256(2))),
                                          PqAccount.Key(address(0), bytes32(uint256(3)), bytes32(uint256(4))));
        string memory j = vm.readFile("test/fixtures/wotsc.json");
        uint256 n;
        uint256 good;
        while (vm.keyExistsJson(j, string.concat("$[", vm.toString(n), "].note"))) {
            string memory p = string.concat("$[", vm.toString(n++), "].");
            bool want = vm.parseJsonBool(j, string.concat(p, "valid"));
            bool got = c.check(vm.parseJsonBytes32(j, string.concat(p, "root")), vm.parseJsonBytes32(j, string.concat(p, "pubSeed")),
                               vm.parseJsonUint(j, string.concat(p, "h")), vm.parseJsonBytes32(j, string.concat(p, "digest")),
                               vm.parseJsonUint(j, string.concat(p, "leaf")), vm.parseJsonBytes(j, string.concat(p, "proof")));
            require(got == want, vm.parseJsonString(j, string.concat(p, "note")));
            if (got) good++;
        }
        require(n == 27 && good == 8, "count");
    }
}
