// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// In-Solidity WOTS+C signer for tests only (small trees). Mirrors the encodings that WotsAccount._rootOk verifies:
///   F(seed, leaf, chain, step, x) = keccak(seed ‖ leaf:4 ‖ chain:1 ‖ step:1 ‖ x)
///   leaf pk                    = keccak(seed ‖ leaf:4 ‖ end_0 ‖ … ‖ end_63),  end_i = F^15(sk_i)
///   node(level, pos)           = keccak(seed ‖ 0x4e ‖ level:1 ‖ pos:4 ‖ left ‖ right)
///   m' = keccak(m ‖ salt); the 64 nibbles of m' (most significant first) must sum to 560.
/// Secrets are keccak(skSeed ‖ leaf ‖ chain): test keys, never for real use.
library TestWots {
    uint256 internal constant TARGET = 560;

    struct Key {
        bytes32 seed;
        bytes32 skSeed;
        uint256 h;
        bytes32[][] levels;   // levels[0] = leaf pks, levels[h] = [root]
    }

    function f(bytes32 seed, uint256 leaf, uint256 chain, uint256 step, bytes32 x) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(seed, uint32(leaf), uint8(chain), uint8(step), x));
    }

    function sk(Key memory k, uint256 leaf, uint256 chain) internal pure returns (bytes32) {
        return keccak256(abi.encode(k.skSeed, leaf, chain));
    }

    function leafPk(Key memory k, uint256 leaf) internal pure returns (bytes32) {
        bytes memory buf = abi.encodePacked(k.seed, uint32(leaf));
        for (uint256 i; i < 64; ++i) {
            bytes32 x = sk(k, leaf, i);
            for (uint256 s; s < 15; ++s) x = f(k.seed, leaf, i, s, x);
            buf = bytes.concat(buf, x);
        }
        return keccak256(buf);
    }

    function node(bytes32 seed, uint256 level, uint256 pos, bytes32 l, bytes32 r) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(seed, uint8(0x4e), uint8(level), uint32(pos), l, r));
    }

    function keygen(bytes32 seed, bytes32 skSeed, uint256 h) internal pure returns (Key memory k) {
        k.seed = seed;
        k.skSeed = skSeed;
        k.h = h;
        k.levels = new bytes32[][](h + 1);
        uint256 n = 1 << h;
        k.levels[0] = new bytes32[](n);
        for (uint256 j; j < n; ++j) k.levels[0][j] = leafPk(k, j);
        for (uint256 l = 1; l <= h; ++l) {
            uint256 m = n >> l;
            k.levels[l] = new bytes32[](m);
            for (uint256 p; p < m; ++p) {
                k.levels[l][p] = node(seed, l, p, k.levels[l - 1][2 * p], k.levels[l - 1][2 * p + 1]);
            }
        }
    }

    function root(Key memory k) internal pure returns (bytes32) {
        return k.levels[k.h][0];
    }

    function auth(Key memory k, uint256 leaf) internal pure returns (bytes32[] memory a) {
        a = new bytes32[](k.h);
        for (uint256 l; l < k.h; ++l) a[l] = k.levels[l][(leaf >> l) ^ 1];
    }

    function digitSum(bytes32 mm) internal pure returns (uint256 s) {
        for (uint256 i; i < 64; ++i) s += (uint256(mm) >> (4 * i)) & 15;
    }

    function grind(bytes32 m) internal pure returns (uint256 salt) {
        while (digitSum(keccak256(abi.encode(m, salt))) != TARGET) ++salt;
    }

    function sign(Key memory k, uint256 leaf, bytes32 m) internal pure returns (uint256 salt, bytes32[] memory sig) {
        salt = grind(m);
        bytes32 mm = keccak256(abi.encode(m, salt));
        sig = new bytes32[](64);
        for (uint256 i; i < 64; ++i) {
            uint256 d = (uint256(mm) >> (252 - 4 * i)) & 15;
            bytes32 x = sk(k, leaf, i);
            for (uint256 s; s < d; ++s) x = f(k.seed, leaf, i, s, x);
            sig[i] = x;
        }
    }
}
