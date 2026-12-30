"""Multi-witness remote high-water mark (SIGNER-SPEC 5.4b item 3; REMOTE-HIGHWATER-zh.md section 5). PROTOTYPE.

One RemoteHighWater server stops a rolled-back LOCAL state, but not a rolled-back or lying SERVER seen by a client
with no pin (a new device). This client spreads the same mark over n independent witnesses (independent operators
and rollback domains, each with its own secret and its own pin file) and uses quorums:

  write: the record (gen, next, mac) must be accepted by at least w witnesses before Signer may release anything;
  read : at least r witnesses must answer; every record any of them shows must agree (one value per gen, `next`
         never falls as gen rises); the head is the answer with the highest gen.

With at most f witnesses rolled back or lying (each still with a valid MAC key), the parameters must satisfy
  2w > n + f   two conflicting records at the same gen cannot both reach w (honest witnesses accept one each), and
  r + w > n + f   every read meets at least one honest witness that accepted the last quorum write.
Example: n = 4, w = 3, r = 3, f = 1. A witness that answers with a log that does not extend what this client pinned
(RemoteHighWater raises ReceiptRejected) is counted as not answering.

Witnesses may lag: a witness that missed writes is caught up directly to the new record (its compare-and-swap
expects ITS OWN head, which must be a record of the agreed history). A write that reached fewer than w witnesses
releases nothing (RemoteUnavailable); the per-witness "in flight" notes make every later call re-send exactly that
record first, so it either completes or collides with itself, as with one server.

A read never returns a head that fewer than w witnesses hold: it first completes the head on the lagging witnesses
(review F1, 2026-12-06). Records are compared as (gen, mac, next): a witness that serves the right mac with another
`next` is a disagreement (review F2).

Disagreement between witnesses (two values for one gen) means two copies of the state raced, or a witness lies.
It is fail-closed: StateLost, and the message says which witnesses disagree. The prototype does not repair it: the
key goes to the backup root, as when a single server loses its log.

Interface = FileHighWater / RemoteHighWater: get, cas, sync, locked, path, settle, unsettled.
"""
from __future__ import annotations

import contextlib
import fcntl
import ipaddress
import json
import os
import socket
import threading
from typing import Dict, List, Optional, Tuple

from .remote_hw import (PinError, ReceiptRejected, RemoteHighWater, RemoteHighWaterError, RemoteUnavailable, _fsync_dir,
                        _full_fsync, _write_all)


class QuorumError(RemoteHighWaterError):
    """Not enough witnesses answered (or accepted) to decide: nothing was signed."""


def _lost(msg: str):
    from .pqsig import StateLost
    return StateLost(msg)


def _endpoints(x: RemoteHighWater) -> set:
    """Where witness x's requests go: every (address, port) its host name resolves to (audit round 2 C-F2: the URL
    strings 127.0.0.1:P, localhost:P and 127.1:P are one server). A name that does not resolve now is kept as the
    lower-cased name, so two spellings of an unresolvable name still differ only if the names differ."""
    out = set()
    try:
        for *_, sa in socket.getaddrinfo(x._host, x._port, proto=socket.IPPROTO_TCP):
            ip = ipaddress.ip_address(sa[0].split("%", 1)[0])
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            out.add((str(ip), x._port))
    except (OSError, ValueError, UnicodeError):
        pass
    return out or {("name:" + x._host.lower().rstrip("."), x._port)}


class MultiHighWater:
    _tlock = threading.RLock()
    _held: Dict[str, int] = {}

    def __init__(self, path: str, witnesses: List[RemoteHighWater], w: int, r: int, f: int):
        n = len(witnesses)
        if not (1 <= w <= n and 1 <= r <= n and f >= 0 and 2 * w > n + f and r + w > n + f):
            raise ValueError(f"need 2w > n + f and r + w > n + f (n={n}, w={w}, r={r}, f={f})")
        paths = [os.path.realpath(x.path) for x in witnesses]
        if len(set(paths)) != n or len({x.url for x in witnesses}) != n:
            raise ValueError("each witness needs its own server and its own pin file")
        # C-F2: n entries must be n servers. Two entries whose addresses overlap after resolving the host name, or
        # that share a MAC secret (then a receipt of one verifies as the other's), are one witness counted twice.
        eps = [_endpoints(x) for x in witnesses]
        for i in range(n):
            for j in range(i + 1, n):
                if eps[i] & eps[j]:
                    raise ValueError(f"witnesses {i} ({witnesses[i].url}) and {j} ({witnesses[j].url}) are the same "
                                     f"server (same address and port): each witness must be its own server")
        if len({bytes(x._secret) for x in witnesses}) != n:
            raise ValueError("two witnesses share a MAC secret: each witness needs its own secret (new_secret()), "
                             "else one server's receipts verify as another's")
        for x in witnesses:                                 # C-F1: a witness completed from an orphan head of a
            x.monotone_next = False                         # higher `next` holds a lower one next (server stores it)
        if not os.path.isfile(path):
            raise FileNotFoundError(f"{path} does not exist: create it once with MultiHighWater.create()")
        self.path, self.witnesses, self.n, self.w, self.r, self.f = os.path.abspath(path), witnesses, n, w, r, f

    @classmethod
    def create(cls, path: str, witnesses: List[RemoteHighWater], w: int, r: int, f: int) -> "MultiHighWater":
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            _write_all(fd, json.dumps({"v": 1, "seen": {}}).encode())
            _full_fsync(fd)
        finally:
            os.close(fd)
        _fsync_dir(os.path.dirname(os.path.abspath(path)))
        try:
            return cls(path, witnesses, w, r, f)
        except ValueError:                                  # refused configuration: leave no multi file behind
            os.unlink(path)
            raise

    # -- local record of every (gen -> mac, next) this client has seen from any witness, per key id
    def _read_doc(self) -> dict:
        with open(self.path) as fh:
            d = json.load(fh)
        if type(d) is not dict or d.get("v") != 1 or type(d.get("seen")) is not dict:
            raise ValueError(f"{self.path} is not a multi-witness file")
        return d

    def _write_doc(self, d: dict) -> None:
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            _write_all(fd, json.dumps(d, sort_keys=True).encode())
            _full_fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.path)
        _fsync_dir(os.path.dirname(self.path))

    @contextlib.contextmanager
    def locked(self):
        lp = self.path + ".lock"
        with MultiHighWater._tlock:
            if MultiHighWater._held.get(lp):
                MultiHighWater._held[lp] += 1
                try:
                    yield
                finally:
                    MultiHighWater._held[lp] -= 1
                return
            fd = os.open(lp, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                MultiHighWater._held[lp] = 1
                yield
            finally:
                MultiHighWater._held[lp] = 0
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

    def sync(self) -> None:
        for x in self.witnesses:
            x.sync()
        fd = os.open(self.path, os.O_RDONLY)
        try:
            _full_fsync(fd)
        finally:
            os.close(fd)

    # -- quorum read
    def _ask(self, fp: str) -> Tuple[Dict[int, Optional[tuple]], Dict[int, str]]:
        """Per witness index: its head (gen, mac, next) or None (empty log); failures by index."""
        heads, fails, seen_new = {}, {}, {}
        for i, x in enumerate(self.witnesses):
            try:
                x._settle(fp)                                   # a write of ours this witness never answered
                rc = x._call(fp, "get")
            except (RemoteUnavailable, ReceiptRejected, PinError, OSError) as e:   # its pin here is damaged: not used
                fails[i] = f"{type(e).__name__}: {e}"
                continue
            heads[i] = None if rc["seq"] == 0 else (rc["gen"], rc["mac"], rc["next"])
            for g, m, nx in rc["chain"]:
                seen_new.setdefault(i, []).append((g, m, nx))
            if heads[i] is not None:
                seen_new.setdefault(i, []).append(heads[i])
        return heads, fails, seen_new

    def _merge(self, fp: str, seen_new: Dict[int, list]) -> Dict[int, Tuple[str, int]]:
        """Add what the witnesses showed to the agreed history; StateLost on any disagreement."""
        doc = self._read_doc()
        hist = {int(g): (m, nx) for g, (m, nx) in doc["seen"].get(fp, {}).items()}
        changed = False
        for i, recs in sorted(seen_new.items()):
            for g, m, nx in recs:
                if g in hist and hist[g] != (m, nx):           # review F2: `next` is part of the record
                    raise _lost(f"witnesses disagree on gen {g} for key {fp[:16]}…: two copies of this state raced, "
                                f"or witness {i} lies. Nothing was signed; use the backup root")
                if g not in hist:
                    hist[g] = (m, nx)
                    changed = True
        last = -1
        for g in sorted(hist):
            if hist[g][1] < last:
                raise _lost(f"the agreed history for key {fp[:16]}… is not monotonic at gen {g}: nothing was signed")
            last = hist[g][1]
        if changed:
            doc["seen"][fp] = {str(g): [m, nx] for g, (m, nx) in hist.items()}
            self._write_doc(doc)
        return hist

    def _quorum_read(self, fp: str):
        """Quorum read, then make the head durable on at least w witnesses before anyone acts on it (review F1).
        A head that only k < w witnesses hold may be a write that never completed; Signer would roll its pending state
        forward on it and release a signature while another copy can still win a write quorum elsewhere. So the read
        completes the head on the lagging witnesses (each from its own head) or fails with QuorumError."""
        heads, fails, seen_new = self._ask(fp)
        if len(heads) < self.r:
            raise QuorumError(f"only {len(heads)} of {self.n} witnesses answered, {self.r} needed: nothing was "
                              f"signed ({'; '.join(f'{i}: {v}' for i, v in fails.items())})")
        hist = self._merge(fp, seen_new)
        top = max((h for h in heads.values() if h is not None), default=None, key=lambda h: h[0])
        if top is None:
            return heads, None
        for h in heads.values():                                # answers are all records of one history (_merge)
            if h is not None and hist.get(h[0]) != (h[1], h[2]):
                raise _lost("a witness head is not in the agreed history: nothing was signed")
        holders, conflicts = 0, []
        for i, h in sorted(list(heads.items())):
            if h == top:
                holders += 1
                continue
            try:                                                # h is an older record of the same history, or None
                self.witnesses[i].cas(fp, None if h is None else (h[0], h[1]), top[0], top[2], top[1])
                heads[i] = top
                holders += 1
            except (RemoteUnavailable, ReceiptRejected, OSError) as e:
                # its head is unknown now (the repair may have landed): treat it as not answering for the rest of
                # this call, so cas() does not write to it with a stale expect (round-2 review R2-c)
                del heads[i]
                fails[i] = f"repair: {type(e).__name__}: {e}"
            except Exception as e:  # noqa: BLE001  (StateLost / badgen from a witness: it moved meanwhile)
                if type(e).__name__ in ("StateLost", "ValueError"):
                    conflicts.append(i)
                else:
                    raise
        if conflicts:
            raise _lost(f"witnesses {conflicts} moved to another record while the head was being completed: two "
                        f"copies of this state raced. Nothing was signed")
        if holders < self.w:
            raise QuorumError(f"the head is held by {holders} of {self.n} witnesses after repair, {self.w} needed: "
                              f"not adopted, nothing was signed ({'; '.join(f'{i}: {v}' for i, v in fails.items())})")
        return heads, top

    # -- the interface Signer uses
    def get(self, fp: str) -> dict | None:
        with self.locked():
            _, top = self._quorum_read(fp)
        return None if top is None else {"fp": fp, "gen": top[0], "next": top[2], "mac": top[1]}

    def cas(self, fp: str, expect: tuple | None, gen: int, nxt: int, mac: str) -> None:
        """Record (gen, nxt, mac) on at least w witnesses, if the quorum head is `expect` (or already this record).
        StateLost if the head is another record or a witness reports a conflicting write; QuorumError if fewer than
        w witnesses accepted (nothing may be released; the record stays in flight on the others and is re-sent)."""
        expect = None if expect is None else tuple(expect)
        with self.locked():
            heads, top = self._quorum_read(fp)
            cur = None if top is None else (top[0], top[1])
            if cur != expect and cur != (gen, mac):
                raise _lost(f"multi-witness high-water mark is {cur}, this state expects {expect}: another copy wrote "
                            f"first, or this file is old; do not sign; use Signer.recover()")
            if gen <= (expect[0] if expect else 0):
                raise ValueError("high-water gen must increase")
            done, conflicts, fails = 0, [], {}
            for i, x in enumerate(self.witnesses):
                h = heads.get(i, "absent")
                if h == "absent":                               # did not answer the read: do not guess its head
                    fails[i] = "did not answer the read"
                    continue
                if h is not None and h == (gen, mac, nxt):
                    done += 1
                    continue
                if h is not None and h[0] >= gen:
                    conflicts.append(i)
                    continue
                try:                                            # catch up from this witness's own head
                    x.cas(fp, None if h is None else (h[0], h[1]), gen, nxt, mac)
                    done += 1
                except (RemoteUnavailable, ReceiptRejected, OSError) as e:
                    fails[i] = f"{type(e).__name__}: {e}"
                except Exception as e:  # noqa: BLE001  (StateLost / badgen from a witness: it holds something else)
                    if type(e).__name__ in ("StateLost", "ValueError"):
                        conflicts.append(i)
                    else:
                        raise
            if done >= self.w:
                return
            if conflicts:
                raise _lost(f"witnesses {conflicts} hold another record for this key: another copy of the state "
                            f"wrote; nothing was signed; use Signer.recover()")
            raise QuorumError(f"record accepted by {done} of {self.n} witnesses, {self.w} needed: nothing was signed "
                              f"({'; '.join(f'{i}: {v}' for i, v in fails.items())}). The next call re-sends it")

    def settle(self, fp: str) -> None:
        for x in self.witnesses:
            try:
                x.settle(fp)
            except (RemoteUnavailable, ReceiptRejected, OSError):
                pass

    def unsettled(self, fp: str, pending_path: str) -> None:
        for x in self.witnesses:
            x.unsettled(fp, pending_path)


class RobustMultiHighWater(MultiHighWater):
    """Read rule that one lying witness cannot use to stop the key. PROTOTYPE.
    (REMOTE-HIGHWATER-zh.md section 5, "新读取规则")

    MultiHighWater fails closed on ANY disagreement, so a single lying witness (f = 1) can stop every signature
    (availability traps A1, A2, A5). This rule counts SUPPORT instead.

    Parameters: 2w > n + f, r + w > n + 2f, and w, r <= n - f (else f silent witnesses stop the key); e.g.
    n = 5, w = 4, r = 4, f = 1. Safety rests on one rule, as in MultiHighWater: a head is returned, and a write
    succeeds, only once w witnesses hold the record as their head; two records of one gen cannot both reach w
    (2w > n + f), and every record is written as gen + 1 on a returned head, so released records form one chain.
    The support rule below decides only WHICH record to try to complete, and keeps a liar's inventions off honest
    witnesses.

      - support(X) = number of answering witnesses (a of them) whose whole log contains X = (gen, mac, next), the
        whole triple (audit round 2 C-F1; servers store `next` exactly as written).
        X is SUPPORTED when support >= w - f - (n - a). A record that reached w witnesses has at least w - f honest
        holders, at most n - a of them silent now, so it is always supported; and with r + w > n + 2f the bar is
        never below f + 1, so a liar alone supports nothing. With every witness answering, an orphan on one honest
        witness plus a liar's echo (2) stays below a committed record (>= w - f = 3) (review 2026-12-07 F1).
      - per gen the supported record with the most support wins; a tie is QuorumError (never StateLost: a liar
        echoing a lost record must not be able to stop the key). The chosen records must keep `next` monotonic.
      - head = the chosen record with the highest gen; it is completed on lagging witnesses, each from its own
        head; a witness whose head is unsupported but of a lower gen is completed too (it can still move up), one
        at or above the head's gen is SET ASIDE for this call (also one with the head's (gen, mac) and another
        `next`). Holders hold the whole triple. Fewer than w holders -> QuorumError.
      - `next` returned is never below the one really written: it is the `next` of a record with an honest holder
        (support >= f + 1), or of this device's own noted write.
      - nothing supported: the empty answer counts only if w witnesses have an empty log (else QuorumError).
      - cas: writes only to witnesses that hold the head. Before the first witness is written, the write is noted
        in the multi file ("inflight"); every later call of this device first completes that noted write if the
        head is still its `expect`, inside the read (its holders count, they are not set aside), so a client killed
        half-way through its writes leaves no orphan behind (review F1); the note is dropped once another record
        holds that place. Fewer than w accept -> QuorumError.
        StateLost comes only from comparing the head with `expect`.

    Every read asks each witness for its WHOLE log (RemoteHighWater full=True: hash-checked from genesis and
    through this client's pin), so nothing beyond the pins is kept on the device. Cost: one log per witness per
    read; a production version would page or checkpoint it.
    """

    @staticmethod
    def _check(n: int, w: int, r: int, f: int) -> None:
        if not (f >= 0 and 1 <= w <= n - f and 1 <= r <= n - f and 2 * w > n + f and r + w > n + 2 * f):
            raise ValueError(f"need 2w > n + f, r + w > n + 2f, w <= n - f, r <= n - f (n={n}, w={w}, r={r}, f={f})")

    def __init__(self, path: str, witnesses: List[RemoteHighWater], w: int, r: int, f: int):
        self._check(len(witnesses), w, r, f)
        super().__init__(path, witnesses, w, r, f)

    @classmethod
    def create(cls, path: str, witnesses: List[RemoteHighWater], w: int, r: int, f: int) -> "RobustMultiHighWater":
        cls._check(len(witnesses), w, r, f)
        return super().create(path, witnesses, w, r, f)

    def _ask(self, fp: str):
        """Per answering witness: its head and its whole log (asked from entry 0 every time, hash-checked from
        genesis and through this client's pin). Failures by index."""
        heads, logs, fails = {}, {}, {}
        for i, x in enumerate(self.witnesses):
            try:
                x._settle(fp)                                   # a write of ours this witness never answered
                rc = x._call(fp, "get", full=True)
            except (RemoteUnavailable, ReceiptRejected, PinError, OSError) as e:   # its pin here is damaged: not used
                fails[i] = f"{type(e).__name__}: {e}"
                continue
            log = [tuple(e) for e in rc["chain"]]
            if len(log) != rc["seq"] or (log and log[-1] != (rc["gen"], rc["mac"], rc["next"])):
                fails[i] = "its answer is not one whole log"
                continue
            heads[i] = log[-1] if log else None
            logs[i] = log
        return heads, logs, fails

    def _choose(self, fp: str, heads: dict, logs: dict, bar: int):
        """The head under support bar `bar`, and the witnesses set aside for it.
        Records are counted as the whole triple (gen, mac, next) (audit round 2 C-F1). Servers store `next` exactly as
        written, a Signer writes one `next` per (gen, mac) (the MAC covers the state, `next` and `limit` included), and
        honest witnesses are only ever written records of this rule, so every supported record (>= f + 1 holders, one
        of them honest) carries the `next` that was really written. A liar's raised or lowered `next` is a record of
        its own with support 1. (Until C-F1 records were counted by (gen, mac) with the plurality `next`, ties to the
        higher: a liar plus one honest holder made the liar's inflated `next` win and be copied onto the others.)"""
        support: Dict[tuple, int] = {}
        for log in logs.values():
            for rec in set(log):
                support[rec] = support.get(rec, 0) + 1
        per_gen: Dict[int, List[tuple]] = {}
        for rec, c in support.items():
            if c >= bar:
                per_gen.setdefault(rec[0], []).append(rec)
        chain = []
        for g in sorted(per_gen):
            recs = sorted(per_gen[g], key=lambda x: -support[x])
            if len(recs) > 1 and support[recs[0]] == support[recs[1]]:
                raise QuorumError(f"two records for gen {g} of key {fp[:16]}… have equal support "
                                  f"({support[recs[0]]} witnesses each): two copies of this state raced, or a witness "
                                  f"echoes a write that never completed. Nothing was signed. If this persists, the "
                                  f"witnesses holding the minority record must be restored, or use the backup root")
            rec = recs[0]
            if chain and rec[2] < chain[-1][2]:
                raise QuorumError(f"the supported records of key {fp[:16]}… are not monotonic at gen {g}: nothing "
                                  f"was signed")
            chain.append(rec)
        inchain = set(chain)
        top = chain[-1] if chain else None
        aside = {}
        for i, h in heads.items():
            if h is None:
                continue
            if h in inchain:
                continue                                        # a record of the chain
            if top is not None and h[0] < top[0]:
                continue                                        # unsupported but lower: it can still be completed
            aside[i] = f"holds {h[0]}/{h[1][:8]}…/{h[2]}, not the supported record"
        return top, aside

    def _read_rule(self, fp: str, mine: dict | None = None, note_first: list | None = None):
        """mine: this device's noted write in flight. If the chosen head is its `expect`, the noted record is
        completed instead (its holders are not set aside): the write simply finishes."""
        heads, logs, fails = self._ask(fp)
        a = len(heads)
        if a < self.r:
            raise QuorumError(f"only {a} of {self.n} witnesses answered, {self.r} needed: nothing was "
                              f"signed ({'; '.join(f'{i}: {v}' for i, v in fails.items())})")
        # strict bar first (a committed record always meets it); if the witnesses it sets aside leave fewer than w,
        # fall back to f + 1: a record on >= f + 1 witnesses (one honest) may be a write that succeeded, and
        # completing it is safe because nothing is returned before w witnesses hold it
        top, aside = self._choose(fp, heads, logs, max(self.f + 1, self.w - self.f - (self.n - a)))
        if a - len(aside) < self.w:
            top2, aside2 = self._choose(fp, heads, logs, self.f + 1)
            if len(aside2) < len(aside):
                top, aside = top2, aside2
        if mine is not None and (None if top is None else (top[0], top[1])) == \
                (None if mine["expect"] is None else tuple(mine["expect"])):
            top = (mine["gen"], mine["mac"], mine["next"])     # this device wrote it: its `next` is the true one
            for i in [i for i in aside if heads[i] == top]:     # whole triple: a liar's variant stays aside (C-F1)
                del aside[i]
            if note_first is not None:                          # an un-noted write: note it before it goes out
                self._note(fp, mine)
                note_first[0] = True
        for i in aside:
            del heads[i]
        if top is None:                                         # nothing supported: nothing was committed
            if len(heads) < self.w:
                why = "; ".join(f"{i}: {v}" for i, v in sorted({**fails, **aside}.items()))
                raise QuorumError(f"no record is supported and only {len(heads)} witnesses have an empty log, "
                                  f"{self.w} needed: nothing was signed ({why})")
            return heads, None
        holders = 0
        for i, h in sorted(list(heads.items())):
            if h == top:                                        # whole triple (C-F1)
                holders += 1
                continue
            try:                                                # from this witness's own head (lower gen)
                self.witnesses[i].cas(fp, None if h is None else (h[0], h[1]), top[0], top[2], top[1])
                heads[i] = top
                holders += 1
            except (RemoteUnavailable, ReceiptRejected, OSError) as e:
                del heads[i]                                    # its head is unknown now (round-2 review R2-c)
                fails[i] = f"repair: {type(e).__name__}: {e}"
            except Exception as e:  # noqa: BLE001  (StateLost / badgen: it moved meanwhile, or lies)
                if type(e).__name__ not in ("StateLost", "ValueError"):
                    raise
                del heads[i]
                aside[i] = f"repair refused: {e}"
        if holders < self.w:
            why = "; ".join(f"{i}: {v}" for i, v in sorted({**fails, **aside}.items()))
            raise QuorumError(f"the head is held by {holders} of {self.n} witnesses after repair, {self.w} needed: "
                              f"not adopted, nothing was signed ({why})")
        return heads, top

    # -- this device's write in flight (review 2026-12-07 F1)
    def _note(self, fp: str, w: dict | None) -> None:
        doc = self._read_doc()
        notes = doc.setdefault("inflight", {})
        if notes.get(fp) == w or (w is None and fp not in notes):
            return
        if w is None:
            del notes[fp]
        else:
            notes[fp] = w
        self._write_doc(doc)

    def _send(self, fp: str, heads: dict, expect, gen: int, nxt: int, mac: str) -> None:
        """Write (gen, nxt, mac) to every witness that holds the head `expect`; QuorumError below w."""
        self._note(fp, {"expect": None if expect is None else list(expect), "gen": gen, "next": nxt, "mac": mac})
        done, fails = 0, {}
        for i, x in enumerate(self.witnesses):
            if i not in heads:
                fails[i] = "not answering or set aside"
                continue
            try:
                x.cas(fp, expect, gen, nxt, mac)
                done += 1
            except (RemoteUnavailable, ReceiptRejected, OSError) as e:
                fails[i] = f"{type(e).__name__}: {e}"
            except Exception as e:  # noqa: BLE001
                if type(e).__name__ not in ("StateLost", "ValueError"):
                    raise
                fails[i] = f"refused: {e}"                      # moved meanwhile, or lies: not StateLost here
        if done < self.w:
            raise QuorumError(f"record accepted by {done} of {self.n} witnesses, {self.w} needed: nothing was signed "
                              f"({'; '.join(f'{i}: {v}' for i, v in fails.items())}). The next call re-sends it")
        self._note(fp, None)

    def _quorum_read(self, fp: str, intent: dict | None = None):
        """The read rule, after completing (or dropping) this device's noted write in flight. intent: a write
        about to be made (cas); used as `mine` only when no other write is noted, and noted only if it is sent."""
        w = self._read_doc().get("inflight", {}).get(fp)
        sent = [False]
        heads, top = self._read_rule(fp, w if w is not None else intent, None if w is not None else sent)
        if w is not None or sent[0]:                            # finished now, or another record took its place
            self._note(fp, None)
        return heads, top

    def cas(self, fp: str, expect: tuple | None, gen: int, nxt: int, mac: str) -> None:
        expect = None if expect is None else tuple(expect)
        if gen <= (expect[0] if expect else 0):
            raise ValueError("high-water gen must increase")   # before anything is noted (N2 fix review F6)
        with self.locked():
            # this write is offered to the read rule as `mine`: if the head is `expect`, the rule completes it like
            # a noted write in flight, so a witness that already holds it (an earlier attempt of the same write,
            # re-sent by Signer._roll_forward on another device) counts as a holder instead of being set aside
            # (N2 fix 2026-12-07). It is noted only when the rule is about to send it (N2 fix review F5).
            heads, top = self._quorum_read(fp, {"expect": None if expect is None else list(expect), "gen": gen,
                                                "next": nxt, "mac": mac})
            cur = None if top is None else (top[0], top[1])
            if top == (gen, mac, nxt):
                return                                          # already recorded and held by >= w
            if cur == (gen, mac):                               # same state, another `next`: cannot come from a
                raise QuorumError(f"the witnesses hold this record (gen {gen}) with next {top[2]}, this write says "
                                  f"{nxt}: not adopted, nothing was signed")   # Signer; never act on it (C-F1)
            if cur != expect:
                raise _lost(f"multi-witness high-water mark is {cur}, this state expects {expect}: another copy wrote "
                            f"first, or this file is old; do not sign; use Signer.recover()")
            if gen <= (expect[0] if expect else 0):
                raise ValueError("high-water gen must increase")
            self._send(fp, heads, expect, gen, nxt, mac)

    def settle(self, fp: str) -> None:
        with self.locked():
            try:
                self._quorum_read(fp)
            except (QuorumError, RemoteHighWaterError):
                pass

    def unsettled(self, fp: str, pending_path: str) -> None:
        """Refuse a recovery onto a new path while THIS device's write (the multi note) is in flight and the
        pending file is not it (as RemoteHighWater.unsettled, re-review N1). Per-witness notes are not checked:
        a witness that never answers writes would otherwise block every recovery (review 2026-12-07 F2); they are
        re-sent to that witness alone and cannot complete a record by themselves."""
        from .remote_hw import WriteInFlight
        with self.locked():
            w = self._read_doc().get("inflight", {}).get(fp)
        if w is None:
            return
        try:
            with open(pending_path) as fh:
                st = json.load(fh)
            same = (st.get("gen"), st.get("mac")) == (w["gen"], w["mac"])
        except (OSError, ValueError, AttributeError, RecursionError):
            same = False
        if not same:
            raise WriteInFlight(f"a write for this key (gen {w['gen']}) was sent and never completed, and "
                                f"{pending_path} is not the state it belongs to. Nothing was counted or signed. Run "
                                f"recover() again with the SAME path, or open the state file that wrote it first; only "
                                f"if that state is gone for good call high_water.settle(fp), then recover")
