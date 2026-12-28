"""Walks through EVERY sequence of requests, faults, copies and restores up to a bound, on the real store and flip code.
EXPERIMENT, UNREVIEWED, TEST KEYS ONLY. Breadth first, so the first bad sequence found is a shortest one.

One action is one power-up: load, one request (any leaf, one of two messages, one of two host shares), power-down, with
every fault at every step of it. The oracle is outside the device: the set of (leaf, message, salt) that left it."""
from __future__ import annotations

import functools
from collections import namedtuple

from eth_hash.auto import keccak

from . import chip as C, device as D, store as S, wire as W

BASE = 1000
M = [keccak(b"hwsim message 1"), keccak(b"hwsim message 2")]
HS = [keccak(b"hwsim host 1"), keccak(b"hwsim host 2")]
ASKS = [(0, 0), (1, 0), (0, 1)]                             # (message, host share)

NV = 7                                                      # the first fields: chip, flash, what is on the wires
World = namedtuple("World", "value weak slots flash zone old cmds held out cuts errs ops copies restores")
Result = namedtuple("Result", "states signed_twice dead stops")


class FastKey(D.Key):
    """The real key with its pure functions remembered: the walk asks for the same few values all the time."""
    salt = functools.lru_cache(None)(D.Key.salt)
    flip_share = functools.lru_cache(None)(D.Key.flip_share)
    sign_salted = functools.lru_cache(None)(D.Key.sign_salted)
    __hash__ = object.__hash__
    __eq__ = object.__eq__


KEY = FastKey(keccak(b"hwsim test sk"), keccak(b"hwsim test pub"), 2)


class Walk(D.Device):
    COUNTER = BASE

    @staticmethod
    def verify(key, st, leaf, m, sig, path):
        return True                                         # the path and the signature are tested elsewhere


def _parts(w: World, plan=(), sees_new=True):
    f = C.Faults(plan)
    ch, fl = C.CounterChip(faults=f), C.Flash(faults=f)
    ch.value, ch.weak, ch.slots, ch.locked, ch.sees_new = w.value, w.weak, list(w.slots), True, sees_new
    ch.zone, ch.old, ch.cmds = w.zone, w.old, w.cmds
    fl.areas = dict(w.flash)
    return ch, fl, f


def _freeze(ch, fl):
    return dict(value=ch.value, weak=ch.weak, slots=tuple(ch.slots), flash=tuple(sorted(fl.areas.items())),
                zone=ch.zone, old=ch.old, cmds=ch.cmds)


@functools.lru_cache(None)
def _session(cls, nv, ask, plan, sees_new=True):
    """One power-up from the non-volatile content nv. Returns (new content, trace of steps, result, what left the
    device or None). It depends on nothing else, so it is run once per distinct input."""
    ch, fl, f = _parts(World(*nv, *[None] * (len(World._fields) - NV)), plan, sees_new)
    dev = getattr(cls, "DEVICE", Walk)(ch, fl)
    store = cls(ch, fl, KEY.sk_seed)
    store.base = BASE
    left, res = None, "ok"
    try:
        st = store.load()
        leaf, (mi, hi) = (st.next, ask[1]) if ask[0] is None else ask
        if leaf >> KEY.h:
            res = "full"
        else:
            r = dev.flip(KEY, store, st, leaf, M[mi], HS[hi])
            cut = f.hit("reply")
            left = (leaf, mi, r[32:64])
            f.after(cut)
    except (C.PowerCut, W.Refused, S.Again, S.Stale, C.ChipError) as e:
        res = type(e).__name__
    return tuple(_freeze(ch, fl).values()), tuple(f.trace), res, left


@functools.lru_cache(None)
def _plans(cls, nv, ask, kinds, cuts, errs, sees_new):
    """Every fault plan within the budget, with its outcome. Steps before a fault do not depend on it, so the trace
    of the shorter plan says which steps come next."""
    todo, out, kinds = [((), cuts, errs)], {}, dict(kinds)
    while todo:
        plan, c, e = todo.pop(0)
        got, trace, res, left = _session(cls, nv, ask, plan, sees_new)
        out.setdefault((got, left, c, e), (plan, trace, res))     # different faults, same end: one is enough
        for i in range(plan[-1][0] + 1 if plan else 0, len(trace)):
            for o in kinds.get(trace[i], ()):
                if (c if o.startswith("cut") else e) > 0:
                    todo.append((plan + ((i, o),), c - o.startswith("cut"), e - (not o.startswith("cut"))))
    return tuple(out.items())


def twice(out) -> bool:
    return len({x[0] for x in out}) < len(out)


def explore(cls, cuts=2, errs=0, ops=4, copies=0, restores=0, kinds=(C.CUTS, C.ERRS), what=("flash",),
            limit=10 ** 7):
    """cuts, errs, ops, copies, restores: how many in one sequence, all together. what: the parts a restore puts back,
    of "flash", "slots", "counter" (only an unlocked counter can be). Every copy is kept, any one can be put back.
    "zone": the counter's data, written without a count. "flash lost" empties the flash (not the seed and the root, which
    are written once), "wipe" erases one slot, a kept command (chip.MITM) reaches the chip; each counts as a restore.
    Result: a shortest sequence that signed one leaf twice; one after which the key cannot sign although nothing was
    put back; one after which it cannot sign once something was. None = there is none within the bounds."""
    kind = {}
    for k in kinds:
        for a, b in k.items():
            kind[a] = kind.get(a, ()) + b
    ch, fl = C.CounterChip(), C.Flash()
    ch.value = BASE
    s = cls(ch, fl, KEY.sk_seed)
    s.base = BASE
    s.commit(None, S.State(1, 0, bytes(32), KEY.h, BASE))
    w0 = World(held=(), out=frozenset(), cuts=cuts, errs=errs, ops=ops, copies=copies, restores=restores, **_freeze(ch, fl))
    kinds = tuple(sorted(kind.items()))
    parts = [x for x in what if x in ("flash", "slots", "zone", "counter")]
    seen, layer, bad, dead, stops = {w0: None}, [w0], None, None, None

    def path(w):
        t = []
        while seen[w]:
            w, step = seen[w]
            t.append(step)
        return t[::-1]
    while layer and bad is None and len(seen) < limit:
        nxt = []

        def add(w, frm, step):
            if w not in seen:
                seen[w] = (frm, step)
                nxt.append(w)
        for w in layer:
            if twice(w.out):
                bad = path(w)
                break
            back = w.restores < restores                    # after a restore a store may refuse; before, never
            if (stops if back else dead) is None:
                if not any(_session(cls, w[:NV], (None, (0, 0)), (), sn)[2] in ("ok", "full")
                           for sn in ((True, False) if w.weak else (True,))):
                    if back:
                        stops = path(w)
                    else:
                        dead = path(w)
            if w.ops:
                for ask in [(lf, a) for lf in range(3) for a in ASKS]:
                    for sn in (True, False) if w.weak else (True,):
                        for (got, left, c, e), (plan, trace, res) in _plans(cls, w[:NV], ask, kinds, w.cuts, w.errs, sn):
                            step = (f"leaf {ask[0]} message {ask[1][0] + 1} host share {ask[1][1] + 1}"
                                    + "".join(f", {o} at step {i} ({trace[i]})" for i, o in plan) + f" -> {res}")
                            add(World(*got, w.held, w.out | {left} if left else w.out, c, e, w.ops - 1, w.copies,
                                      w.restores), w, step)
            if w.copies:
                add(w._replace(held=w.held + ((w.flash, w.slots, w.value, w.zone),), copies=w.copies - 1), w,
                    "copy " + " and ".join(parts))
            if w.restores:
                r = w._replace(restores=w.restores - 1)
                for i, (fl_, sl_, va_, zo_) in enumerate(w.held if parts else ()):
                    add(r._replace(flash=fl_ if "flash" in what else w.flash, slots=sl_ if "slots" in what else w.slots,
                                   zone=zo_ if "zone" in what else w.zone,
                                   value=va_ if "counter" in what else w.value), w,
                        f"put back copy {i + 1} of " + " and ".join(parts))
                if "wipe" in what:
                    for i in (0, 1):
                        add(r._replace(slots=tuple(b"" if j == i else b for j, b in enumerate(w.slots))), w,
                            f"slot {i} wiped")
                if "flash lost" in what:
                    add(r._replace(flash=tuple(a for a in w.flash if a[0] == "root")), w, "flash lost")
                if w.cmds:
                    ch, fl, _ = _parts(r)
                    ch.deliver()
                    add(r._replace(**_freeze(ch, fl)), w, f"kept {w.cmds[0][0]} reaches the chip")
                    if "zone" in what and w.cmds[0][0] == "decrement":
                        add(r._replace(zone=w.cmds[0][1], cmds=w.cmds[1:]), w, "data of the kept command written alone")
        layer = nxt
    if len(seen) >= limit and bad is None:
        raise RuntimeError("walk not finished")
    return Result(len(seen), bad, dead, stops)
