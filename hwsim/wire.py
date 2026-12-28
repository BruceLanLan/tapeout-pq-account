"""Message format between host and device (README-zh.md section 2). EXPERIMENT, UNREVIEWED, TEST KEYS ONLY.

frame = "HS" | version 1 byte | type 1 byte | seq 4 bytes | body length 4 bytes | body | crc32 4 bytes, big-endian.
A reply has type | 0x80 and the request's seq; an error is type 0xFF with body = code 1 byte | text."""
from __future__ import annotations

import zlib

from pq import account_v6 as V6

VERSION, MAX_BODY = 1, 65536
INFO, SETUP, LEAVES, COMMIT, SIGN = 1, 2, 3, 4, 5
REPLY, ERROR = 0x80, 0xFF
E_FRAME, E_REQUEST, E_STATE, E_PATH, E_USER, E_SPENT, E_FLIP, E_STALE, E_AGAIN, E_BURNED, E_UNLOCKED, E_LEAF, E_USED_UP \
    = range(1, 14)
OP_POP, OP_EXEC = 0, 1


class BadFrame(Exception):
    pass


class Refused(Exception):
    def __init__(self, code: int, text: str):
        super().__init__(f"error {code}: {text}")
        self.code, self.text = code, text


def frame(typ: int, seq: int, body: bytes) -> bytes:
    if len(body) > MAX_BODY:
        raise BadFrame("body too long")
    b = b"HS" + bytes([VERSION, typ]) + seq.to_bytes(4, "big") + len(body).to_bytes(4, "big") + body
    return b + zlib.crc32(b).to_bytes(4, "big")


def read_frame(f):
    """(type, seq, body); None at a clean end of stream. A cut or damaged frame is BadFrame: drop the link."""
    def need(n):
        b = b""
        while len(b) < n:
            c = f.read(n - len(b))
            if not c:
                raise BadFrame("stream ended inside a frame")
            b += c
        return b
    one = f.read(1)
    if not one:
        return None
    head = one + need(11)
    n = int.from_bytes(head[8:12], "big")
    if head[:2] != b"HS" or head[2] != VERSION or n > MAX_BODY:
        raise BadFrame("not a frame of this version")
    body = need(n)
    if zlib.crc32(head + body).to_bytes(4, "big") != need(4):
        raise BadFrame("checksum")
    return head[3], int.from_bytes(head[4:8], "big"), body


class Reader:
    """Fixed-length fields; anything left over or missing is refused, so a request has one reading only."""
    def __init__(self, b: bytes):
        self.b, self.i = b, 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.i + n > len(self.b):
            raise Refused(E_REQUEST, "request too short")
        self.i += n
        return self.b[self.i - n:self.i]

    def num(self, n: int) -> int:
        return int.from_bytes(self.take(n), "big")

    def end(self) -> None:
        if self.i != len(self.b):
            raise Refused(E_REQUEST, "bytes left over")


def _n(x: int, size: int) -> bytes:
    return int(x).to_bytes(size, "big")


def pack_pop(chain_id: int, account: str, kind: int, epoch: int) -> bytes:
    """Proof of possession of the device's OWN key: it fills in the key itself."""
    return bytes([OP_POP]) + _n(chain_id, 8) + bytes.fromhex(account[2:]) + bytes([kind]) + _n(epoch, 8)


def pack_op(op: V6.ExecOp) -> bytes:
    if type(op) is not V6.ExecOp or op.verifier != V6.ZERO:
        raise ValueError("only a v6 ExecOp of a WOTS key")
    return (bytes([OP_EXEC]) + _n(op.chain_id, 8) + bytes.fromhex(op.account[2:]) + _n(op.epoch, 8)
            + _n(op.valid_until, 8) + _n(op.max_nonce, 4) + bytes.fromhex(op.target[2:]) + _n(op.value, 32)
            + _n(op.call_gas, 8) + _n(len(op.data), 4) + bytes(op.data))


def read_op(r: Reader, leaf: int):
    """("pop", chain, account, kind, epoch) or an ExecOp whose leaf is the request's leaf."""
    addr = lambda: "0x" + r.take(20).hex()
    kind = r.num(1)
    if kind == OP_POP:
        out = ("pop", r.num(8), addr(), r.num(1), r.num(8))
        if out[3] > 2:
            raise Refused(E_REQUEST, "unknown proof kind")
        return out
    if kind != OP_EXEC:
        raise Refused(E_REQUEST, "unknown operation")
    chain, account, epoch, until, mn, target, value, gas = (r.num(8), addr(), r.num(8), r.num(8), r.num(4), addr(),
                                                            r.num(32), r.num(8))
    return V6.ExecOp(chain, account, epoch, leaf, until, target, value, gas, r.take(r.num(4)), mn)


def pack_path(path) -> bytes:
    return bytes([len(path)]) + b"".join(path)


def read_path(r: Reader) -> list:
    return [r.take(32) for _ in range(r.num(1))]
