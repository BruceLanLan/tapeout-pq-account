#!/usr/bin/env python3
"""PqAccount8141 with the REAL EIP-8141 opcodes, for a client that runs them (docs/P1-2-8141-zh.md, section 10).

solc 0.8.24 cannot emit TXPARAM & co from Solidity (no `verbatim` in inline assembly), so the Solidity source keeps
calling the emulator. This script takes solc's own Yul for src/PqAccount8141.sol, replaces the BODIES of the five
Frame.* helpers with `verbatim` opcodes, and compiles that Yul with the same settings as foundry.toml. Nothing else
changes, and two checks say so on every run:
  control  the unpatched Yul compiles to exactly the bytes solc gives for the Solidity source;
  patch    each helper is found once, and no call to the emulator (0x814100) is left.
Operand order (top of stack first): TXPARAM(param), FRAMEPARAM(frameIndex, param), FRAMEDATALOAD(offset, frameIndex),
FRAMEDATACOPY(memOffset, dataOffset, length, frameIndex), APPROVE(offset, length, scope). scripts/p8141_hegota.py
checks that order against a client with a contract that logs every value.
Usage: python3 scripts/p8141_native_build.py        # prints sizes and hashes
"""
import hashlib, json, os, re, subprocess
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SETTINGS = ["--optimize", "--optimize-runs", "200", "--evm-version", "cancun"]

BODIES = {                       # helper -> (parameters, results) and the new body; {0} {1} are parameters, {r} the result
    "txParam": (1, 1, '{r} := verbatim_1i_1o(hex"b0", {0})'),
    "frameParam": (2, 1, '{r} := verbatim_2i_1o(hex"b3", {1}, {0})'),
    "frameDataLoad": (2, 1, '{r} := verbatim_2i_1o(hex"b1", {1}, {0})'),
    "frameDataHash": (2, 1, 'let q := mload(0x40) verbatim_4i_0o(hex"b2", q, 0, {1}, {0}) {r} := keccak256(q, {1})'),
    "approve": (1, 0, 'verbatim_3i_0o(hex"aa", 0, 0, {0}) invalid()'),
}


def solc() -> str:
    for p in (os.environ.get("SOLC", ""), os.path.expanduser("~/Library/Application Support/svm/0.8.24/solc-0.8.24"),
              os.path.expanduser("~/.svm/0.8.24/solc-0.8.24")):
        if p and os.path.exists(p):
            return p
    raise SystemExit("solc 0.8.24 not found: run forge build once, or set SOLC")


def _hex_after(text: str, marker: str) -> str:
    m = re.search(re.escape(marker) + r"\s*\n([0-9a-f]+)", text)
    assert m, f"no '{marker}' in solc output"
    return m.group(1)


def yul(src: str) -> bytes:
    """Creation code of a Yul object, same settings as the account."""
    r = subprocess.run([solc(), "--strict-assembly", *SETTINGS, "--bin", "-"], input=src, capture_output=True,
                       text=True, cwd=ROOT)
    assert r.returncode == 0, r.stderr[-2000:]
    return bytes.fromhex(_hex_after(r.stdout, "Binary representation:"))


def patch(ir: str) -> str:
    for name, (ni, no, body) in BODIES.items():
        heads = list(re.finditer(rf"function fun_{name}_\d+\(([^)]*)\)(?: -> (\S+))? {{", ir))
        assert len(heads) == 1, f"{name}: {len(heads)} definitions"
        h = heads[0]
        args = [a.strip() for a in h.group(1).split(",")]
        res = [h.group(2)] if h.group(2) else []
        assert len(args) == ni and len(res) == no, name
        i, depth = h.end(), 1
        while depth:                                    # solc's comments quote source with unbalanced braces
            if ir.startswith("//", i):
                i = ir.index("\n", i)
            depth += {"{": 1, "}": -1}.get(ir[i], 0)
            i += 1
        assert "0x814100" in ir[h.end():i] or "0x8141aa" in ir[h.end():i], f"{name}: not the emulated body"
        ir = ir[:h.end()] + " " + body.format(*args, r=res[0] if res else "") + " " + ir[i - 1:]
    code = re.sub(r"///[^\n]*", "", ir)
    assert "0x814100" not in code and "0x8141aa" not in code, "emulator call left"
    return ir


def build(info: dict = None) -> bytes:
    """Creation code (without constructor arguments) of PqAccount8141 with native opcodes. The result is kept in out/
    under a hash of the sources, this script and the compiler, so both checks run again whenever one changes.
    info["checks"] says whether they ran now or for the cached copy."""
    info = {} if info is None else info
    info["checks"] = "cached: ran when this copy was built"
    hs = hashlib.sha256()
    for p in ("src/PqAccount.sol", "src/PqAccount8141.sol", "scripts/p8141_native_build.py", solc()):
        with open(os.path.join(ROOT, p), "rb") as f:
            hs.update(hashlib.sha256(f.read()).digest())
    cache = os.path.join(ROOT, "out", f"p8141-native-{hs.hexdigest()[:16]}.bin")
    if os.path.exists(cache):
        return open(cache, "rb").read()
    r = subprocess.run([solc(), "--via-ir", *SETTINGS, "--ir", "--bin", "src/PqAccount8141.sol"], capture_output=True,
                       text=True, cwd=ROOT)
    assert r.returncode == 0, r.stderr[-2000:]
    out = r.stdout[r.stdout.index("======= src/PqAccount8141.sol:PqAccount8141 ======="):]
    direct = bytes.fromhex(_hex_after(out, "Binary:"))
    ir = out[out.index("IR:") + 3:]
    ir = ir[ir.index("/// @use-src"):] if "/// @use-src" in ir else ir
    with ThreadPoolExecutor(2) as ex:
        control, native = ex.map(yul, (ir, patch(ir)))
    assert control == direct, "control failed: solc's Yul does not compile to solc's bytecode"
    assert native != direct
    os.makedirs(os.path.dirname(cache), exist_ok=True)
    tmp = f"{cache}.{os.getpid()}"
    with open(tmp, "wb") as f:
        f.write(native)
    os.replace(tmp, cache)
    info["checks"] = "ran now"
    return native


if __name__ == "__main__":
    from eth_hash.auto import keccak
    info = {}
    b = build(info)
    print(json.dumps({"checks": info["checks"], "creationBytes": len(b), "keccak": keccak(b).hex()}, indent=1))
