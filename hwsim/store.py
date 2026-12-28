"""Storage orders for the device state over one counter and two chip slots, or a counter with data. EXPERIMENT, UNREVIEWED, TEST KEYS ONLY.

gen = base - counter value = number of state writes that count. All stores have load() -> State and commit(old, new).
commit() returns only when `new` is THE state of its gen; nothing may leave the device before that.

ChipStore (the device's default): the whole state is one MAC'd record in a chip slot, slot number = gen mod 2.
  load():   read gen; slot[gen mod 2] must hold a valid record of exactly this gen, else refuse and change nothing.
            If the OTHER slot holds a valid record of gen + 1, a commit was cut short: increment, finish it.
  commit(): load() has run, so no valid record of gen + 1 exists.  1. erase the other slot  2. write the new record
            3. read it back  4. increment  5. read the counter: exactly gen + 1.
  The increment is the last step and the only one that decides. Before it the old record is untouched; after it
  nothing is left to do. A complete record that load() sees is finished, never replaced.
  ASSUMPTION, the whole argument rests on it: nobody but the device can write or erase the slots. Whoever wipes a
  complete record of gen + 1 gets a second one for the same gen, and the counter cannot tell them apart (README 4).

SketchStore: the sketch in docs/reports/2026-12-25-hardware.md, 4c, literally: SIGNER-SPEC 5.4c with its record log in flash, plus one slot
  with (gen + 1, MAC, next) written before the increment; roll forward only if the slot matches the pending state.
AtomicStore: for a chip that changes the counter and 64 bytes in one step; rests on that promise (README 7).
TwoSlotStore: the sketch without the log: the state in flash, (gen, MAC, next) in slot gen mod 2.
OneSlotStore: the sketch without the log and with one slot (loose / strict): wrong, kept as the counterexample.
SpecStore: SIGNER-SPEC 5.4c as written, no slot: safe, but a cut after the increment ends the key."""
from __future__ import annotations

from dataclasses import dataclass

from eth_hash.auto import keccak

from .chip import ChipError, CounterChip, Flash

NONE = 0xFFFFFFFF


class Stale(Exception):
    """Counter and records do not belong together. Refuse; nothing was changed."""


class Again(Exception):
    """The chip gave an error or an unclear answer. Nothing left the device: ask the same thing again."""


@dataclass(frozen=True)
class State:
    gen: int
    next: int                       # lowest leaf never bound to a message
    root: bytes
    h: int
    base: int                       # counter value the key began with
    leaf: int = NONE                # the last leaf bound, with its one flip
    burned: bool = False
    digest: bytes = bytes(32)
    host: bytes = bytes(32)
    salt: int = 0

    def body(self) -> bytes:
        u = lambda x: x.to_bytes(4, "big")
        return (b"HWS0" + u(self.gen) + u(self.next) + u(self.base) + u(self.leaf) + bytes([self.h, self.burned])
                + self.root + self.digest + self.host + self.salt.to_bytes(32, "big"))

    @classmethod
    def parse(cls, b: bytes) -> "State":
        u = lambda i: int.from_bytes(b[i:i + 4], "big")
        return cls(u(4), u(8), b[22:54], b[20], u(12), u(16), bool(b[21]), b[54:86], b[86:118],
                   int.from_bytes(b[118:150], "big"))


class Store:
    BODY = 150

    def __init__(self, chip: CounterChip, flash: Flash, sk_seed: bytes):
        self.chip, self.flash = chip, flash
        self.key = keccak(b"TAPEOUT-PQ-HWSIM-MAC-v0" + sk_seed)

    # ---- records
    def mac(self, body: bytes) -> bytes:
        return keccak(self.key + self.chip.chip_id + body)

    def seal(self, st: State) -> bytes:
        return st.body() + self.mac(st.body())

    def unseal(self, b: bytes):
        if len(b) != self.BODY + 32 or self.mac(b[:self.BODY]) != b[self.BODY:]:
            return None
        return State.parse(b[:self.BODY])

    def note(self, st: State) -> bytes:
        """(gen, MAC of the state, next) with a MAC of its own: what the sketch keeps in the chip."""
        b = st.gen.to_bytes(4, "big") + self.seal(st)[-32:] + st.next.to_bytes(4, "big")
        return b + self.mac(b"note" + b)

    def note_gen(self, b: bytes):
        return int.from_bytes(b[:4], "big") if len(b) == 72 and self.mac(b"note" + b[:40]) == b[40:] else None

    # ---- chip access
    def count(self, base: int) -> int:
        """gen. Two readings in a row must agree: one wrong answer is harmless."""
        last = None
        for _ in range(5):
            try:
                v = self.chip.get()
            except ChipError:
                v = None
            if v is not None and v == last:
                return base - v
            last = v
        raise Again("counter does not give two equal readings")

    def slot(self, i: int, valid):
        """The slot's bytes if valid(bytes), else b"". Read again before a slot is called bad: calling a good one bad
        is what would let it be replaced."""
        for _ in range(3):
            try:
                b = self.chip.slot_read(i)
            except ChipError:
                continue
            if valid(b):
                return b
        return b""

    def put(self, i: int, b: bytes) -> None:
        try:
            self.chip.slot_erase(i)
            self.chip.slot_write(i, b)
        except ChipError as e:
            raise Again(f"slot write: {e}") from e
        if self.slot(i, lambda x: x == b) != b:
            raise Again("slot does not read back")

    def step(self, base: int, want: int) -> None:
        """One increment, wanted to give `want`. On any doubt stop: load() looks at the facts next time."""
        try:
            self.chip.update()
        except ChipError as e:
            raise Again(f"increment: {e}") from e
        g = self.count(base)
        if g != want:
            raise (Again if g == want - 1 else Stale)(f"counter gives gen {g}, wanted {want}")


class ChipStore(Store):
    base = None                                             # set by the device: the counter's start value

    def _rec(self, i: int):
        return self.unseal(self.slot(i, lambda b: self.unseal(b) is not None))

    def load(self) -> State:
        g = self.count(self.base)
        cur, other = self._rec(g % 2), self._rec((g + 1) % 2)
        if g and (cur is None or cur.gen != g or cur.base != self.base):
            raise Stale(f"no record for gen {g} in the chip")
        if other is not None and other.gen == g + 1:
            self.step(self.base, g + 1)
            return other
        if not g:
            raise Stale("no key was finished on this chip")
        return cur

    def commit(self, old: State, new: State) -> None:
        self.put(new.gen % 2, self.seal(new))
        self.step(self.base, new.gen)


class _FlashStore(Store):
    """State in two flash areas, area number = gen mod 2, so a write never touches the state in force."""
    base = None

    def bank(self, g: int):
        st = self.unseal(self.flash.read(f"state{g % 2}"))
        return st if st is not None and st.gen == g and st.base == self.base else None

    def match(self, g: int, note: bytes):
        """The state of gen g if this note names it."""
        st = self.bank(g)
        return st if st is not None and self.note(st) == note else None

    def save(self, st: State) -> None:
        self.flash.write(f"state{st.gen % 2}", self.seal(st))


class TwoSlotStore(_FlashStore):
    def load(self) -> State:
        g = self.count(self.base)
        st = self.match(g, self.slot(g % 2, lambda b: self.note_gen(b) is not None))
        if st is None:
            raise Stale(f"no state in flash for the chip's record of gen {g}")
        return st

    def commit(self, old: State, new: State) -> None:
        self.save(new)
        self.put(new.gen % 2, self.note(new))
        self.step(self.base, new.gen)


class SpecStore(_FlashStore):
    """5.4c. The log is one flash area per gen parity; a real one is append-only, the effect is the same here."""
    USE_SLOT = False

    def load(self) -> State:
        g = self.count(self.base)
        st = self.match(g, self.flash.read(f"log{g % 2}"))
        if st is None and self.USE_SLOT:
            st = self.match(g, self.slot(0, lambda b: self.note_gen(b) is not None))
            if st is not None:
                self.flash.write(f"log{g % 2}", self.note(st))
        if st is None:
            raise Stale(f"no record for gen {g}")
        return st

    def commit(self, old: State, new: State) -> None:
        self.save(new)
        if self.USE_SLOT:
            self.put(0, self.note(new))
        self.step(self.base, new.gen)
        self.flash.write(f"log{new.gen % 2}", self.note(new))


class SketchStore(SpecStore):
    USE_SLOT = True


class OneSlotStore(_FlashStore):
    LOOSE = True

    def load(self) -> State:
        g = self.count(self.base)
        b = self.slot(0, lambda x: self.note_gen(x) is not None)
        st = self.match(g, b)
        if st is None and self.LOOSE and self.note_gen(b) != g:
            st = self.bank(g)                               # the slot already names gen + 1, or is empty
        if st is None:
            raise Stale(f"no record for gen {g}")
        return st

    def commit(self, old: State, new: State) -> None:
        self.save(new)
        self.put(0, self.note(new))
        self.step(self.base, new.gen)


class OneSlotStrictStore(OneSlotStore):
    LOOSE = False


class AtomicStore(_FlashStore):
    """One command changes the counter AND 64 bytes. The record lies in flash, the 64 bytes say which record counts:
        MAC of the record (32) | next (4) | MAC over gen, base and the first 36 bytes, cut to 28.
    The gen inside the second MAC ties the data to the counter value it was stored with; the first 32 bytes tie the
    record, wherever it was found, to the data; next lets the key go on when the record is lost. h and root are in a
    flash area of their own that is written once and shares the fate of the seed.
      commit(): 1. record of gen + 1 to the other flash area  2. read it back  3. decrement with the 64 bytes
                4. read counter and data together: exactly what was sent, exactly gen + 1.
      load():   the data must fit the counter, else refuse and change nothing. A complete record of gen + 1 in flash is
                finished (only an unsteady counter needs this). Then the record the data name, or, if it is lost, a
                state with only next: the last leaf cannot be released again, the next one works."""
    def zone_for(self, g: int, head: bytes) -> bytes:
        return head + self.mac(b"zone" + g.to_bytes(4, "big") + self.base.to_bytes(4, "big") + head)[:28]

    def zone_of(self, st: State) -> bytes:
        return self.zone_for(st.gen, self.seal(st)[-32:] + st.next.to_bytes(4, "big"))

    def pair(self):
        """(gen, data). Two equal answers in a row."""
        last = None
        for _ in range(5):
            try:
                p = self.chip.read_zone()
            except ChipError:
                p = None
            if p is not None and p == last:
                return self.base - p[0], p[1]
            last = p
        raise Again("counter does not give two equal readings")

    def load(self) -> State:
        g, z = self.pair()
        # gen 0 has no data yet; data of gen 1 there mean the count was read wrong
        if self.zone_for(g, z[:36]) != z if g else self.zone_for(1, z[:36]) == z:
            raise Stale(f"the chip's data do not belong to gen {g}")
        nxt = int.from_bytes(z[32:36], "big") if g else 0
        pend = self.bank(g + 1)
        if pend is not None and pend.next >= nxt:
            self.turn(pend)
            return pend
        if not g:
            raise Stale("no key was finished on this chip")
        st = self.bank(g)
        if st is not None and self.seal(st)[-32:] == z[:32]:
            return st
        k = self.unseal(self.flash.read("root"))
        if k is None or k.base != self.base:
            raise Stale("the root is lost")
        return State(g, nxt, k.root, k.h, self.base)

    def turn(self, st: State) -> None:
        z = self.zone_of(st)
        try:
            self.chip.decrement(z)
        except ChipError as e:
            raise Again(f"decrement: {e}") from e
        g, got = self.pair()
        if (g, got) != (st.gen, z):
            raise (Again if g == st.gen - 1 else Stale)(f"chip holds gen {g}, wanted {st.gen} with our data")

    def commit(self, old: State, new: State) -> None:
        if old is None:
            self.flash.write("root", self.seal(State(0, 0, new.root, new.h, self.base)))
        self.save(new)
        if self.bank(new.gen) != new:
            raise Again("record does not read back")
        self.turn(new)


STORES = {"chip": ChipStore, "two-slot": TwoSlotStore, "sketch": SketchStore, "spec-5.4c": SpecStore,
          "one-slot-loose": OneSlotStore, "one-slot-strict": OneSlotStrictStore, "atomic": AtomicStore}
