// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {R3Base} from "./R3Lifecycle.t.sol";
import "../../src/PqAccount.sol";

// Internal review round 3 (AI agent; no third-party review). What the SUBMITTER controls: gas and call context.

/// Any vault / pool with a reentrancy lock and a callback to its caller (flash loan, ERC-777 hook, ...).
contract R3Pool {
    uint256 locked = 1;
    uint256 public hits;
    modifier lock() { require(locked == 1, "locked"); locked = 2; _; locked = 1; }
    function flash(bytes calldata d) external lock { R3Attacker(msg.sender).onFlash(d); }
    function withdraw() external lock { ++hits; }
}

contract R3Attacker {
    address target;
    function go(R3Pool p, address t, bytes calldata d) external { target = t; p.flash(d); }
    function onFlash(bytes calldata d) external {
        (bool ok, bytes memory r) = target.call(d);
        if (!ok) assembly { revert(add(r, 32), mload(r)) }
    }
}

contract R3SubmitterTest is R3Base {
    PqAccount acc;
    R3Pool pool;
    R3Attacker atk;
    event log_named_uint(string key, uint256 val);

    function setUp() public {
        _r3();
        acc = new PqAccount(_wkey(PRIM), 3, _key(BACK), 3, 3 days, EP);
        vm.deal(address(acc), 10 ether);
        pool = new R3Pool();
        atk = new R3Attacker();
    }

    function _execCd(uint256 leaf, address t, uint256 cg, bytes memory d) internal view returns (bytes memory) {
        return abi.encodeCall(PqAccount.execute, (leaf, VU, leaf, t, 0, cg, d,
                              _sig(PRIM, acc.digest(leaf, VU, leaf, t, 0, cg, d))));
    }

    function _handleCd(PqAccount.PackedUserOperation memory op) internal pure returns (bytes memory) {
        PqAccount.PackedUserOperation[] memory ops = new PqAccount.PackedUserOperation[](1);
        ops[0] = op;
        return abi.encodeWithSignature(
            "handleOps((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)[],address)", ops, address(0xbe));
    }

    /// R3-C: submit the owner's operation from inside a callback of the operation's own target.
    function test_R3C_submit_inside_target_lock_spends_leaf_direct() public {
        bytes memory cd = _execCd(0, address(pool), 100_000, abi.encodeCall(R3Pool.withdraw, ()));
        atk.go(pool, address(acc), cd);
        require(acc.nonce() == 1 && pool.hits() == 0, "leaf spent, call failed");
        (bool ok, bytes memory r) = address(acc).call(cd);
        require(!ok && bytes4(r) == PqAccount.Used.selector, "signature gone");
        (ok, r) = address(acc).call(_execCd(1, address(pool), 100_000, abi.encodeCall(R3Pool.withdraw, ())));
        require(ok && abi.decode(r, (bool)) && pool.hits() == 1, "control: same call, normal submission");
    }

    function test_R3C_submit_inside_target_lock_spends_leaf_4337() public {
        bytes memory c = abi.encodeCall(PqAccount.execute4337, (address(pool), 0, 100_000, abi.encodeCall(R3Pool.withdraw, ())));
        atk.go(pool, EP, _handleCd(_op6(address(acc), PRIM, 0, c)));
        require(acc.nonce() == 1 && pool.hits() == 0, "leaf spent, call failed");
        (bool ok,) = EP.call(_handleCd(_op6(address(acc), PRIM, 1, c)));
        require(ok && pool.hits() == 1, "control");
    }

    // ------------------------------------------------------------------ gas sweeps: each probe rolls itself back

    /// 0 = reverted (nothing spent), 1 = landed and the call ran, 2 = leaf spent and the call did not run.
    function probe(address t, bytes calldata cd, uint256 g) external {
        (bool ok,) = t.call{gas: g}(cd);
        uint256 res = !ok ? 0 : (pool.hits() == 1 ? 1 : 2);
        if (!ok && acc.nonce() != 0) res = 2;
        assembly { mstore(0, res) revert(0, 32) }
    }

    function _probe(address t, bytes memory cd, uint256 g) internal returns (uint256) {
        (, bytes memory r) = address(this).call(abi.encodeCall(this.probe, (t, cd, g)));
        require(r.length == 32, "probe");
        return abi.decode(r, (uint256));
    }

    function test_gas_sweep_execute() public {
        bytes memory cd = _execCd(0, address(pool), 60_000, abi.encodeCall(R3Pool.withdraw, ()));
        uint256[3] memory n;
        for (uint256 g = 5_000; g < 300_000; g += 311) ++n[_probe(address(acc), cd, g)];
        require(n[0] > 50 && n[1] > 50 && n[2] == 0, "gas choice spent a leaf");
    }

    /// Bundler lowers verificationGasLimit (unsigned below its cap) and the gas of handleOps itself.
    function test_gas_sweep_4337() public {
        bytes memory c = abi.encodeCall(PqAccount.execute4337, (address(pool), 0, 60_000, abi.encodeCall(R3Pool.withdraw, ())));
        PqAccount.PackedUserOperation memory op = _op6(address(acc), PRIM, 0, c);
        uint256 cgl = 60_000 + uint256(60_000) / 63 + 50_000 + 200;
        uint256[3] memory n;
        for (uint256 vgl = 5_000; vgl < 260_000; vgl += 997) {
            op.accountGasLimits = bytes32((vgl << 128) | cgl);
            ++n[_probe(EP, _handleCd(op), 3_000_000)];
        }
        require(n[0] > 10 && n[1] > 50 && n[2] == 0, "verification gas spent a leaf");
        op.accountGasLimits = bytes32((uint256(200_000) << 128) | cgl);
        uint256[3] memory q;
        for (uint256 g = 50_000; g < 600_000; g += 797) ++q[_probe(EP, _handleCd(op), g)];
        require(q[0] > 50 && q[1] > 50 && q[2] == 0, "handleOps gas spent a leaf");
    }

    function probeRec(bytes calldata cd, uint256 g) external {
        (bool ok,) = address(acc).call{gas: g}(cd);
        bool set = acc.pendingRoot() != 0;
        uint256 res = ok == set && ok == (acc.backupNonce() == 1) ? (ok ? 1 : 0) : 2;
        assembly { mstore(0, res) revert(0, 32) }
    }

    /// initiateRecovery is all or nothing at any gas; an accept-all wrapper key never slips through the negative check.
    function test_gas_sweep_recovery() public {
        PqAccount.Key memory k = _wkey(NP);
        PqAccount.Key memory nb = _wkey(NB);
        bytes memory cd = abi.encodeCall(PqAccount.initiateRecovery, (0, VU, k, nb,
            _sig(BACK, acc.recoveryDigest(0, VU, k, nb)), _sig(NP, acc.popDigest(1, 1, k)), _sig(NB, acc.popDigest(2, 1, nb))));
        for (uint256 mode; mode < 2; ++mode) {
            if (mode == 1) vm.etch(PRE, ACCEPT_ALL);
            uint256[3] memory n;
            for (uint256 g = 10_000; g < 700_000; g += 1_499) {
                (, bytes memory r) = address(this).call(abi.encodeCall(this.probeRec, (cd, g)));
                ++n[abi.decode(r, (uint256))];
            }
            require(n[2] == 0 && (mode == 0 ? n[1] > 50 : n[1] == 0), "partial recovery or accept-all installed");
        }
    }

    // ------------------------------------------------------------------ calldata shapes

    /// Head: leaf, validUntil, maxNonce, target, value, callGas, off(data), off(proof).
    function _raw(uint256 target, uint256 offData, uint256 offProof, bytes memory tail) internal pure returns (bytes memory) {
        return bytes.concat(abi.encodePacked(PqAccount.execute.selector, uint256(0), VU, uint256(0), target, uint256(0),
                            uint256(60_000)), abi.encodePacked(offData, offProof), tail);
    }

    function test_calldata_offsets() public {
        // data and proof share the same bytes: digest binds the decoded data, so the proof cannot cover itself
        bytes32 m0 = acc.digest(0, VU, 0, address(pool), 0, 60_000, "");
        bytes memory pf = _sig(PRIM, m0);
        bytes memory tail = abi.encodePacked(pf.length, pf, new bytes(30));
        uint256 t = uint256(uint160(address(pool)));
        (bool ok, bytes memory r) = address(acc).call(_raw(t, 256, 256, tail));
        require(!ok && bytes4(r) == PqAccount.BadSig.selector, "overlap");
        uint256[5] memory bad = [uint256(1 << 64), type(uint256).max, type(uint256).max - 35, 256 + tail.length, 100_000];
        for (uint256 i; i < 5; ++i) {
            (ok,) = address(acc).call(_raw(t, 256, bad[i], tail));
            require(!ok, "proof offset");
            (ok,) = address(acc).call(_raw(t, bad[i], 256, tail));
            require(!ok, "data offset");
        }
        (ok,) = address(acc).call(_raw(t | (1 << 200), 256, 256, tail));
        require(!ok, "dirty target");
        // declared proof length past the end of calldata; pkLen past the end of the proof
        (ok,) = address(acc).call(_raw(t, 256, 256, abi.encodePacked(uint256(10_000), pf, new bytes(30))));
        require(!ok, "long proof");
        pf[0] = 0xff;
        (ok, r) = address(acc).call(_raw(t, 384, 256, abi.encodePacked(pf.length, pf, new bytes(30), uint256(0))));
        require(!ok && bytes4(r) == PqAccount.BadSig.selector && acc.nonce() == 0, "pkLen past end");
        // a 200 KB proof: exact-length wrapper answers 0, no memory corruption, nothing spent
        bytes memory big = bytes.concat(_sig(PRIM, m0), new bytes(200_000));
        (ok, r) = address(acc).call(abi.encodeCall(PqAccount.execute, (0, VU, 0, address(pool), 0, 60_000, "", big)));
        require(!ok && bytes4(r) == PqAccount.BadSig.selector && acc.nonce() == 0, "big proof");
        // control: non-canonical but in-range layout (proof before data) of a correctly signed call lands
        bytes memory good = _sig(PRIM, m0);
        (ok, r) = address(acc).call(_raw(t, 384, 256, abi.encodePacked(good.length, good, new bytes(30), uint256(0))));
        require(ok && acc.nonce() == 1, "control layout");
    }
}
