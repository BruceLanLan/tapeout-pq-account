"""Simulated parts of the board: counter chip, microcontroller flash, and the faults that hit them.
EXPERIMENT, UNREVIEWED, TEST KEYS ONLY. A model of what we THINK such chips do, not of any real part.

Every step that touches non-volatile memory or the chip asks Faults.hit(kind) first. A fault plan {step number:
outcome} makes exactly those steps go wrong, so a test can walk through every step and every outcome."""
from __future__ import annotations

import base64
import json
import os

CUTS = {        # what a power cut can leave behind at each kind of step
    "flash.write": ("cut_before", "cut_torn", "cut_after"),
    "slot.erase": ("cut_before", "cut_after"),
    "slot.write": ("cut_before", "cut_torn", "cut_after"),
    "update": ("cut_before", "cut_during_old", "cut_during_new", "cut_after"),
    "decrement": ("cut_before", "cut_during_old", "cut_during_new", "cut_after"), "zone.get": ("cut_before",),
    "counter.get": ("cut_before",), "slot.read": ("cut_before",), "reply": ("cut_before", "cut_after"),
}
ERRS = {        # one wrong answer of the chip, power stays on
    "slot.erase": ("err_done", "err_not"),
    "slot.write": ("err_done", "err_not", "ok_not"),
    "update": ("err_done", "err_not", "ok_not"),            # err_done: reports failure but happened
    "counter.get": ("err_not", "wrong+1", "wrong-1"), "slot.read": ("err_not", "wrong"),
    "decrement": ("err_done", "err_not", "ok_not"),
    "zone.get": ("err_not", "wrong", "wrong+1", "wrong-1", "old"),      # old: one answer is the one before
}
STUCK = {"counter.get": ("stuck+1", "stuck-1"), "zone.get": ("stuck+1", "stuck-1")}             # every counter read from here to the next power-up is off

# A cut that leaves the last counter bit half written: some later power-ups read the old value, some the new one.
# "decrement": counter and data flip together, as one step would have it.
WEAK = {"update": ("cut_weak",), "decrement": ("cut_weak",)}
# The step is not one step after all: a cut leaves one half new and the other old or torn, or one half unsteady.
SPLIT = {"decrement": ("cut_zone_only", "cut_count_only", "cut_zone_torn", "cut_count_torn")}
SPLIT_WEAK = {"decrement": ("cut_weak_count", "cut_weak_zone")}
# Somebody on the wires: keeps a command back (the device sees an error), copies it, delivers the oldest one later.
MITM = {k: ("late", "twice") + (("deliver",) if k in ("update", "decrement") else ())
        for k in ("update", "decrement", "slot.erase", "slot.write")}
MITM.update({"counter.get": ("deliver",), "zone.get": ("deliver",)})
REPLAY = {"zone.get": ("replay_until_write", "replay_always")}          # and plays old answers of the chip


class PowerCut(Exception):
    pass


class ChipError(Exception):
    """The chip reported a failure. Says nothing about whether the command took effect."""


class Faults:
    def __init__(self, plan=()):
        self.plan, self.trace, self.off, self.replay = dict(plan), [], 0, None

    def hit(self, kind: str):
        out = self.plan.get(len(self.trace))
        self.trace.append(kind)
        if out == "cut_before":
            raise PowerCut(kind)
        if out == "err_not":
            raise ChipError(kind)
        return out

    @staticmethod
    def after(out):
        if out and out.startswith("cut"):
            raise PowerCut(out)
        if out == "err_done":
            raise ChipError(out)


class _Part:
    """Content that survives power loss; kept in a file if a path is given."""
    path = None

    def _save(self):
        if self.path:
            with open(self.path + ".tmp", "w") as f:
                json.dump(self._dump(), f)
            os.replace(self.path + ".tmp", self.path)

    def _open(self, path):
        self.path = path
        if path and os.path.exists(path):
            with open(path) as f:
                self._fill(json.load(f))
        else:
            self._save()


def _torn(new: bytes) -> bytes:
    return new[:len(new) // 2] + b"\xff" * (len(new) - len(new) // 2)


class Flash(_Part):
    """The microcontroller's own flash: named areas, each written as a whole. It can be copied and put back."""
    def __init__(self, path=None, faults=None):
        self.areas, self.faults = {}, faults or Faults()
        self._open(path)

    def _dump(self): return {k: base64.b64encode(v).decode() for k, v in self.areas.items()}
    def _fill(self, d): self.areas = {k: base64.b64decode(v) for k, v in d.items()}

    def read(self, name: str) -> bytes:
        return self.areas.get(name, b"")

    def write(self, name: str, data: bytes) -> None:
        out = self.faults.hit("flash.write")
        self.areas[name] = _torn(data) if out == "cut_torn" else data
        self._save()
        self.faults.after(out)


class CounterChip(_Part):
    """One count-DOWN counter. init() sets the counter again, any number of times, until lock() forbids it for good.
    Beside it, either two small data slots (a slot must be erased before it is written; the two are separate steps), or
    64 bytes of data that belong to the counter: decrement(data) changes both in ONE step, read_zone() returns both in
    one answer. That one step is a claim about ST's STSAFE-A120 which ST has not confirmed.
    old and cmds are not in the chip: they are what somebody on the wires has recorded."""
    SLOT, ZONE = 444, 64                                     # bytes

    def __init__(self, path=None, faults=None, chip_id: bytes = b"\0" * 16):
        self.chip_id, self.value, self.locked, self.slots, self.zone = chip_id, None, False, [b"", b""], b""
        self.old = None                                      # the last (value, zone) before the present one
        self.cmds = ()                                       # commands kept back or copied, oldest first
        self.weak, self.sees_new = False, True               # sees_new: how this power-up reads what is half written
        self.faults = faults or Faults()
        self._open(path)

    def _dump(self):
        return {"id": self.chip_id.hex(), "value": self.value, "locked": self.locked,
                "slots": [s.hex() for s in self.slots], "zone": self.zone.hex()}

    def _fill(self, d):
        self.chip_id, self.value, self.locked = bytes.fromhex(d["id"]), d["value"], d["locked"]
        self.slots, self.zone = [bytes.fromhex(s) for s in d["slots"]], bytes.fromhex(d.get("zone", ""))

    # ---- commands that change something; run() is what the chip does when one arrives, from whomever and whenever
    def run(self, cmd) -> None:
        kind, *a = cmd
        if kind in ("update", "decrement"):
            if not self.value:
                raise ChipError("counter used up")
            was = self._pair()
            if not self.weak or self.weak == "zone" or self.sees_new:
                self.value -= 1                              # else: it counts from the old value it sees
            self.weak = False                                # what is written now is firm
            if kind == "decrement":
                self.zone, self.old = a[0], was
        elif kind == "slot.erase":
            self.slots[a[0]] = b""
        else:
            if self.slots[a[0]]:
                raise ChipError("slot not empty")
            self.slots[a[0]] = a[1]
        self._save()

    def deliver(self) -> None:
        """The oldest recorded command reaches the chip now. The chip has no way to tell (its session would have to)."""
        if self.cmds:
            cmd, self.cmds = self.cmds[0], self.cmds[1:]
            try:
                self.run(cmd)
            except ChipError:
                pass

    def _send(self, *cmd):
        """A command from the device, on wires that may keep it back ("late") or copy it ("twice")."""
        out = self.faults.hit(cmd[0])
        if out == "deliver":
            self.deliver()
        if out in ("late", "twice"):
            self.cmds += (cmd,)
        if out == "late":
            raise ChipError("no answer")
        return out

    def init(self, value: int) -> None:
        if self.locked:
            raise ChipError("counter init is locked for good")
        out = self.faults.hit("flash.write")                 # same outcomes as any write; torn = garbage value
        self.value, self.zone = value // 2 if out == "cut_torn" else value, b""
        self._save()
        self.faults.after(out)

    def lock(self) -> None:
        self.faults.hit("counter.get")                       # a single bit: before or done
        self.locked = True
        self._save()

    def get(self) -> int:
        out = self.faults.hit("counter.get")
        if out == "deliver":
            self.deliver()
        if out and out.startswith("stuck"):
            self.faults.off = int(out[5:])
        if self.value is None:
            raise ChipError("counter was never initialised")
        off = self.faults.off + (int(out[5:]) if out and out.startswith("wrong") else 0)
        # counts down: "+1" means one write too many
        return self.value - off + (self.weak in (True, "count") and not self.sees_new)

    def update(self) -> None:
        out = self._send("update")
        if out not in ("ok_not", "cut_during_old"):
            self.run(("update",))
            self.weak = out == "cut_weak"
            self._save()
        elif not self.value:
            raise ChipError("counter used up")
        self.faults.after(out)

    # ---- counter with data
    def _pair(self):
        """(value, zone) as this power-up sees them."""
        v, z = self.value, self.zone
        if self.weak and not self.sees_new:
            if self.old and self.weak in (True, "count"):
                v = self.old[0]
            if self.old and self.weak in (True, "zone"):
                z = self.old[1]
        return v, z

    def read_zone(self):
        out = self.faults.hit("zone.get")
        if out == "deliver":
            self.deliver()
        if out and out.startswith("stuck"):
            self.faults.off = int(out[5:])
        if out and out.startswith("replay"):                 # an old answer, once, up to the next decrement, or always
            self.faults.replay = out
        if self.value is None:
            raise ChipError("counter was never initialised")
        v, z = self._pair()
        if self.old and (self.faults.replay or out == "old"):
            v, z = self.old
        if out == "wrong" and z:
            z = bytes([z[0] ^ 1]) + z[1:]
        return v - self.faults.off - (int(out[5:]) if out in ("wrong+1", "wrong-1") else 0), z

    def decrement(self, data: bytes) -> None:
        if len(data) != self.ZONE:
            raise ChipError("64 bytes")
        out = self._send("decrement", data)
        if out in ("ok_not", "cut_during_old"):
            self.faults.after(out)
            return
        value, zone = self.value, self.zone
        self.run(("decrement", data))
        if out in ("cut_zone_only", "cut_zone_torn"):        # NOT atomic: one half arrived
            self.value = value
        if out == "cut_count_only":
            self.zone = zone
        if out in ("cut_zone_torn", "cut_count_torn"):
            self.zone = _torn(data)
        self.weak = {"cut_weak": True, "cut_weak_count": "count", "cut_weak_zone": "zone"}.get(out, False)
        if self.faults.replay == "replay_until_write":
            self.faults.replay = None
        self._save()
        self.faults.after(out)

    # ---- slots
    def slot_read(self, i: int) -> bytes:
        out, b = self.faults.hit("slot.read"), self.slots[i]
        return bytes([b[0] ^ 1]) + b[1:] if out == "wrong" and b else b

    def slot_erase(self, i: int) -> None:
        out = self._send("slot.erase", i)
        self.run(("slot.erase", i))
        self.faults.after(out)

    def slot_write(self, i: int, data: bytes) -> None:
        if len(data) > self.SLOT:
            raise ChipError("data too long")
        out = self._send("slot.write", i, data)
        if out != "ok_not":
            self.run(("slot.write", i, _torn(data) if out == "cut_torn" else data))
        elif self.slots[i]:
            raise ChipError("slot not empty")
        self.faults.after(out)
