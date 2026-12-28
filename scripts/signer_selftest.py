"""Offline checks of the stateful signer's key ledger (SIGNER-SPEC 2.2a / 2.2b). TEST keys only.
Usage: python3 scripts/signer_selftest.py   (exit 0 = all checks passed)"""
from __future__ import annotations

import os
import sys
import tempfile
import warnings

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pq import pqsig as PQ  # noqa: E402

PQ.UNPROTECTED_TEST_MODE = True     # most checks below build unprotected test keys on purpose; the default is checked last

ok = 0


def check(cond: bool, what: str) -> None:
    global ok
    if not cond:
        raise SystemExit(f"FAIL: {what}")
    ok += 1
    print(f"ok  {what}")


def raises(exc, fn, what: str) -> None:
    try:
        fn()
    except exc:
        check(True, what)
        return
    raise SystemExit(f"FAIL (no {exc.__name__}): {what}")


with tempfile.TemporaryDirectory() as d:
    ledger = PQ.KeyLedger.create(os.path.join(d, "keys.jsonl"))
    big = PQ.WotsKey.test("ledger-big", 5)
    # the review R3-1 shape: the same seeds at height 4 are a subtree of `big` (same leaves, different root)
    sub = PQ.WotsKey(big.sk_seed, big.pub_seed, 4)
    sub._build()
    check(sub.root != big.root and sub.leaf_pk(1) == big.leaf_pk(1), "subtree: different root, same leaf keys")
    check(PQ.node(big.pub_seed, 5, 0, sub.root, big.levels[4][1]) == big.root, "subtree root is a node of the big tree")

    s1 = PQ.Signer.new(big, os.path.join(d, "big.json"), ledger=ledger)
    raises(PQ.KeyReuse, lambda: PQ.Signer.new(sub, os.path.join(d, "sub.json"), reserve=0, ledger=ledger, role="backup"),
           "subtree of a registered key refused (2.2a)")
    check(not os.path.exists(os.path.join(d, "sub.json")), "no state file created for the refused key")
    other_sk = PQ.WotsKey(PQ.keccak(b"another sk"), big.pub_seed, 4)
    other_sk._build()
    raises(PQ.KeyReuse, lambda: PQ.Signer.new(other_sk, os.path.join(d, "o.json"), ledger=ledger),
           "same pub_seed with another sk refused")
    # same sk_seed under a NEW pub_seed: different leaf keys and root, but the chain starts are the same secrets
    # (a digit-0 signature element reveals the start itself), so only the sk_seed fingerprint can catch it
    same_sk = PQ.WotsKey(big.sk_seed, PQ.keccak(b"a new pub seed"), 5)
    same_sk._build()
    check(same_sk.root != big.root and same_sk._sk(1, 0) == big._sk(1, 0), "same sk_seed, new pub_seed: same secrets")
    raises(PQ.KeyReuse, lambda: PQ.Signer.new(same_sk, os.path.join(d, "s.json"), ledger=ledger),
           "same sk_seed under a new pub_seed refused (fingerprint)")
    raises(FileExistsError, lambda: PQ.Signer.new(big, os.path.join(d, "big.json"), ledger=ledger),
           "existing state file is never overwritten (and the ledger is not consulted twice)")
    fresh = PQ.WotsKey.test("ledger-fresh", 4)
    PQ.Signer.new(fresh, os.path.join(d, "fresh.json"), reserve=0, ledger=ledger, role="backup")
    check(ledger.find(fresh) is not None and ledger.find(big) is not None, "fresh key registered alongside")
    check(len(ledger._entries()) == 2, "refused keys left no ledger entry")
    check(big.sk_seed.hex() not in open(ledger.path).read(), "ledger holds a fingerprint, never the sk_seed")

    # 2.2b: leaf 0 (the PoP) signs one message only, and a second PoP is never handed out
    leaf = s1.allocate("pop")
    s1.sign(leaf, b"\x01" * 32)
    raises(PQ.LeafReuse, lambda: s1.sign(0, b"\x02" * 32), "leaf 0 never signs a second PoP message (2.2b)")
    raises(PQ.LeafReuse, lambda: s1.allocate("pop"), "a second PoP leaf is never allocated (2.2b)")

    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        PQ.Signer.new(PQ.WotsKey.test("no-ledger", 3), os.path.join(d, "nl.json"))
        check(any(issubclass(x.category, PQ.LedgerUnchecked) for x in w), "Signer.new without a ledger warns")
        check(any("key without salt_prf" in str(x.message) for x in w), "Signer.new warns about a test key's salt (2.3)")
        w.clear()
        PQ.Signer.new(PQ.WotsKey.generate(3), os.path.join(d, "gen.json"), ledger=ledger)
        check(not any("salt_prf" in str(x.message) for x in w), "and not about a generated key")

# ---- SIGNER-SPEC 5.4: a copied / snapshotted / restored state file is caught by the external high-water mark
import json  # noqa: E402
import shutil  # noqa: E402

with tempfile.TemporaryDirectory() as d:
    warnings.simplefilter("ignore")
    led = PQ.KeyLedger.create(os.path.join(d, "keys.jsonl"))
    hw = PQ.FileHighWater.create(os.path.join(d, "hw.jsonl"))   # in production: another rollback domain
    k = PQ.WotsKey.test("hw", 4)
    st = os.path.join(d, "s.json")
    s = PQ.Signer.new(k, st, ledger=led, high_water=hw)
    snap = os.path.join(d, "snapshot.json")
    shutil.copy(st, snap)                                 # a snapshot taken at next = 0
    l1 = s.allocate()
    s.sign(l1, b"\x11" * 32)
    shutil.copy(snap, st)                                 # state rolled back to the snapshot
    raises(PQ.StateLost, lambda: PQ.Signer(k, st, high_water=hw), "rolled-back state refused on open (high-water)")
    shutil.copy(snap, os.path.join(d, "clone.json"))      # a clone: same content, other path
    raises(PQ.StateLost, lambda: PQ.Signer(k, os.path.join(d, "clone.json"), high_water=hw), "clone refused (high-water)")
    # a file written with a mark refuses to open without it (otherwise dropping the mark would bypass 5.4)
    raises(PQ.StateLost, lambda: PQ.Signer(k, st), "marked state refused when opened without its mark")

    # ---- SIGNER-SPEC 3.4a: the state file carries a MAC; an edit is refused
    raw = json.load(open(snap))
    raw["next"] = 9
    json.dump(raw, open(os.path.join(d, "edited.json"), "w"))
    raises(PQ.StateLost, lambda: PQ.Signer(k, os.path.join(d, "edited.json")), "edited state refused (MAC)")
    # the file the mark expects, with one digest taken out: gen and mac still match the mark, only the MAC itself can tell
    ke = PQ.WotsKey.test("edited", 4)
    se = PQ.Signer.new(ke, os.path.join(d, "e.json"), ledger=led, high_water=hw)
    raises(PQ.LeafReuse, lambda: se.sign(0, b"\x12" * 32), "a leaf nobody allocated does not sign")
    se.sign(se.allocate(), b"\x12" * 32)
    cur = json.load(open(se.path))
    cur["used"]["0"].update(digest=None, salt=None)
    json.dump(cur, open(se.path, "w"))
    raises(PQ.StateLost, lambda: PQ.Signer(ke, se.path, high_water=hw), "a digest taken out of the current state: refused (MAC)")
    probe = PQ.Signer.__new__(PQ.Signer)
    probe.key = PQ.WotsKey(PQ.keccak(b"somebody else's sk"), k.pub_seed, 4)
    check(probe._mac(raw) != s._mac(raw), "the state MAC needs the secret seed: nobody else can make one")

    # ---- SIGNER-SPEC 3.6: a faulty signature is never released and burns the leaf
    k2 = PQ.WotsKey.test("fault", 4)
    s = PQ.Signer.new(k2, os.path.join(d, "f.json"), ledger=led, high_water=hw)
    lf = s.allocate()
    good = k2.sign_salted
    k2.sign_salted = lambda leaf, m, salt: (lambda r: (r[0], [r[1][0][:-1] + bytes([r[1][0][-1] ^ 1])] + r[1][1:], r[2]))(
        good(leaf, m, salt))                              # simulated glitch: one chain value flipped
    raises(PQ.SignatureFault, lambda: s.sign(lf, b"\x22" * 32), "faulty signature not released")
    k2.sign_salted = good
    raises(PQ.SignatureFault, lambda: PQ.Signer(k2, os.path.join(d, "f.json"), high_water=hw).sign(lf, b"\x22" * 32),
           "burned leaf stays burned after reopening")
    lf2, mn = PQ.Signer(k2, os.path.join(d, "f.json"), high_water=hw).replace(lf)
    check(lf2 == lf + 1 and mn == lf, "operation re-signed on a new leaf with maxNonce = burned leaf")

    # ---- SIGNER-SPEC 5.2a: recovery k uses reserved leaf 2^h - R + k only, counted in the ledger
    k3 = PQ.WotsKey.test("recover", 4)
    PQ.Signer.new(k3, os.path.join(d, "r.json"), ledger=led)
    first = 16 - PQ.RESERVE
    r0 = PQ.Signer.recover(k3, os.path.join(d, "r0.json"), chain_nonce=3, reserve=PQ.RESERVE, ledger=led)
    check(r0.allocate("rotate") == first, "recovery 0 gets the first reserved leaf")
    raises(PQ.ReserveOnly, lambda: r0.allocate("rotate"), "recovery 0 gets no second leaf")
    # recovery 0's rotate did not land; a second recovery must NOT reuse leaf `first` for a new digest
    r1 = PQ.Signer.recover(k3, os.path.join(d, "r1.json"), chain_nonce=3, reserve=PQ.RESERVE, ledger=led)
    check(r1.allocate("rotate") == first + 1, "recovery 1 gets the next reserved leaf, never the same one")
    raises(PQ.StateLost, lambda: PQ.Signer.recover(k3, os.path.join(d, "r2.json"), chain_nonce=3, reserve=PQ.RESERVE,
                                                   ledger=led), "no recovery once every reserved leaf has served")
    # recovery advances the high-water mark too: the "lost" state file, found again later, is refused
    k4 = PQ.WotsKey.test("found-again", 4)
    s4 = PQ.Signer.new(k4, os.path.join(d, "lost.json"), ledger=led, high_water=hw)
    s4.sign(s4.allocate(), b"\x33" * 32)
    PQ.Signer.recover(k4, os.path.join(d, "rec4.json"), chain_nonce=1, reserve=PQ.RESERVE, ledger=led,
                      high_water=hw).allocate("rotate")
    raises(PQ.StateLost, lambda: PQ.Signer(k4, os.path.join(d, "lost.json"), high_water=hw),
           "lost state found again after a recovery is refused (high-water)")
    stranger = PQ.WotsKey.test("not-in-ledger", 4)
    raises(PQ.KeyReuse, lambda: PQ.Signer.recover(stranger, os.path.join(d, "x.json"), chain_nonce=0,
                                                  reserve=PQ.RESERVE, ledger=led), "unknown key: no recovery count")

# ---- review rev3 (2026-12-05): ledger / high-water / legacy-format holes
with tempfile.TemporaryDirectory() as d:
    warnings.simplefilter("ignore")
    lp = os.path.join(d, "keys.jsonl")
    raises(FileNotFoundError, lambda: PQ.KeyLedger(lp), "missing ledger is an error, not an empty ledger (L2)")
    raises(FileNotFoundError, lambda: PQ.FileHighWater(os.path.join(d, "hw.jsonl")), "missing high-water file is an error")
    led = PQ.KeyLedger.create(lp)
    raises(FileExistsError, lambda: PQ.KeyLedger.create(lp), "create() never truncates an existing ledger")
    check(os.stat(lp).st_mode & 0o777 == 0o600, "ledger file is 0600 (L8)")
    big = PQ.WotsKey.test("rev3-big", 5)
    PQ.Signer.new(big, os.path.join(d, "big.json"), ledger=led)
    sub = PQ.WotsKey(big.sk_seed, big.pub_seed, 4)
    sub._build()
    raises(PQ.KeyReuse, lambda: PQ.Signer.recover(sub, os.path.join(d, "sub-rec.json"), chain_nonce=0, reserve=2,
                                                  ledger=led), "recover() of a subtree of a registered key refused (L1)")
    check(not os.path.exists(os.path.join(d, "sub-rec.json")), "no state file for the refused recovery")
    check(PQ.KeyLedger(lp).exact(big) is not None and led.exact(sub) is None, "exact() matches root and height too")
    # L5: a last line without newline (hand edit, other tool) does not glue the next entry onto it
    with open(lp, "rb+") as f:
        f.seek(-1, 2)
        f.truncate()
    k2 = PQ.WotsKey.test("rev3-k2", 3)
    led.register(k2, "primary")
    check(led.exact(k2) is not None and led.exact(big) is not None, "entry after an unterminated line still parses (L5)")
    # L6: a torn last append (power loss) is ignored on read and cut before the next append
    with open(lp, "a") as f:
        f.write('{"fp": "ab12')
    check(led.exact(big) is not None, "torn last line ignored on read (L6)")
    k3 = PQ.WotsKey.test("rev3-k3", 3)
    led.register(k3, "primary")
    check(led.exact(k3) is not None and "ab12" not in open(lp).read(), "torn fragment cut before the next append")
    # L7: the lock is per file, not per path string
    alias = os.path.join(d, "alias.jsonl")
    os.symlink(lp, alias)
    check(PQ._lock_path(alias) == PQ._lock_path(lp), "symlink alias takes the same lock (L7)")
    raises(PQ.KeyReuse, lambda: PQ.KeyLedger(alias).register(big, "primary"), "alias path sees the same entries")
    # L10: old formats open only on request; a format-5 file relabelled as format 4 cannot skip the MAC
    st5 = json.load(open(os.path.join(d, "big.json")))
    st5["version"], st5["next"] = 4, 9
    del st5["mac"]
    json.dump(st5, open(os.path.join(d, "down.json"), "w"))
    raises(PQ.LegacyFormat, lambda: PQ.Signer(big, os.path.join(d, "down.json")), "downgrade to format 4 refused (MAC bypass)")
    json.dump({"next": 0, "used": {}}, open(os.path.join(d, "v1.json"), "w"))
    raises(PQ.LegacyFormat, lambda: PQ.Signer(PQ.WotsKey.test("anyone", 3), os.path.join(d, "v1.json")),
           "unbound format-1 file does not open for an arbitrary key (L10)")

# ---- review rev4 (2026-12-05): the high-water mark is a write counter with compare-and-swap; recovery reads it
from pq import account as A  # noqa: E402
import multiprocessing as mp  # noqa: E402

ACCT = "0x" + "11" * 20


def _state_values() -> None:
    """SIGNER-SPEC 3.2, 3.4, 5.2a: checks that no other test reached (docs/SPEC-COVERAGE-zh.md, 2026-12-25)."""
    import errno
    import json
    with tempfile.TemporaryDirectory() as d:
        # 3.4: the values themselves, under a valid MAC (a faulty writer, not an editor: the MAC cannot tell)
        k = PQ.WotsKey.test("state-values", 4)
        s = PQ.Signer.new(k, os.path.join(d, "s.json"))
        s.sign(s.allocate(), b"\1" * 32)
        good = json.load(open(s.path))

        def opened(**change):
            st = {**good, **change}
            st["mac"] = s._mac(st)
            json.dump(st, open(os.path.join(d, "bad.json"), "w"))
            return PQ.Signer(k, os.path.join(d, "bad.json"))
        check(opened().next == 1, "the same file under a new MAC opens (control)")
        for change in ({"mode": "Normal"}, {"reserve": 1}, {"reserve": 5}, {"reserve": 8}, {"reserve": True}, {"next": 17},
                       {"next": -1}, {"next": 1.0}, {"next": 0}, {"mode": "recovery"}):
            raises(ValueError, lambda: opened(**change), f"a state with {change} is refused, valid MAC or not (3.4)")
    with tempfile.TemporaryDirectory() as d:
        # 3.2: a write that failed leaves the signer as it was
        led, hw, k, s = _env(d, "write-fails", h=4)
        leaf = s.allocate()
        before, real = (s.next, dict(s.used), s.gen), PQ._write_all

        def full(fd, b):
            raise OSError(errno.ENOSPC, "injected")
        PQ._write_all = full
        try:
            raises(OSError, lambda: s._persist(s.next + 1, {**s.used, s.next: {}}), "a failed write is reported")
            check((s.next, s.used, s.gen) == before, "a failed write changes nothing in memory (3.2)")
            raises(OSError, lambda: s.sign(leaf, b"\1" * 32), "no signature when its record cannot be written")
        finally:
            PQ._write_all = real
        s.sign(leaf, b"\2" * 32)
        check(s.used[leaf]["digest"] == "02" * 32, "nothing was signed, so the leaf is still free")
        # 5.2a: a ledger line without the reserve (older than that field) says so, and no recovery is counted
        lines = [json.loads(x) for x in open(led.path)]
        open(led.path, "w").write("".join(json.dumps({a: b for a, b in x.items() if a != "reserve"}) + "\n" for x in lines))
        try:
            PQ.Signer.recover(k, os.path.join(d, "r.json"), chain_nonce=0, reserve=2, ledger=led, high_water=hw)
            why = ""
        except ValueError as e:
            why = str(e)
        check("no recorded reserve" in why and led.recoveries(k) == 0, "a ledger entry without a reserve: no recovery (5.2a)")


def _randomness_and_nonce() -> None:
    """SIGNER-SPEC 2.1 and 5.3 (docs/SPEC-COVERAGE-zh.md, 2026-12-25)."""
    import secrets
    from pq import keytree
    real, drawn = secrets.token_bytes, []
    secrets.token_bytes = lambda n=None: drawn.append(real(n)) or drawn[-1]
    try:
        for make in (PQ.WotsKey.generate, keytree.new_key):
            drawn.clear()
            k = make(2)
            check([k.sk_seed, k.pub_seed] == drawn and [len(x) for x in drawn] == [32, 32],
                  f"{make.__name__}: two separate draws of 32 bytes from the system's generator (2.1)")
    finally:
        secrets.token_bytes = real
    with tempfile.TemporaryDirectory() as d:
        led, hw, k, s = _env(d, "no-nonce")
        for nonce, want in ((None, True), (0, False)):
            with warnings.catch_warnings(record=True) as w:
                warnings.simplefilter("always")
                PQ.Signer(k, s.path, chain_nonce=nonce, high_water=hw)
            got = any(issubclass(x.category, PQ.RollbackUnchecked) and "without chain_nonce" in str(x.message) for x in w)
            check(got == want, f"opened with chain_nonce={nonce}: {'a' if want else 'no'} warning (5.3)")


def _env(d, label, h=3, reserve=2):
    led = PQ.KeyLedger.create(os.path.join(d, "keys.jsonl"))
    hw = PQ.FileHighWater.create(os.path.join(d, "hw.jsonl"))
    k = PQ.WotsKey.test(label, h)
    return led, hw, k, PQ.Signer.new(k, os.path.join(d, "s.json"), reserve=reserve, ledger=led, high_water=hw)


def _rot(sg, tag):
    leaf = sg.allocate("rotate")
    op = A.ExecOp(1, ACCT, 0, leaf, 2**32, ACCT, 0, 100000, A.rotate_data(PQ.keccak(tag), PQ.keccak(b"seed/" + PQ.keccak(tag)), (0, [bytes(32)] * 64, [bytes(32)] * 4)))
    sg.sign(leaf, op.digest(), op=op)
    return leaf


def _racer(args):
    path, hwp, tag, bar = args
    warnings.simplefilter("ignore")
    k = PQ.WotsKey.test("race", 3)
    try:
        sg = PQ.Signer(k, path, high_water=PQ.FileHighWater(hwp))
        bar.wait()
        leaf = sg.allocate()
        m = PQ.keccak(tag)
        return leaf, m, sg.sign(leaf, m)
    except Exception as e:  # noqa: BLE001
        return type(e).__name__


# ---- audit N-2 (2026-12-05): restricted-leaf and content checks (SIGNER-SPEC 4.2 / 6.1) on v6 operations
def _v6_checks():
    from pq import account_v6 as V
    OTHER, VU, CG = "0x" + "22" * 20, 2**32, 400_000
    nk = V.Key(V.ZERO, PQ.keccak(b"new root"), PQ.keccak(b"new seed"))
    rot6 = V.rotate_data(nk, b"\x01" * 64)                               # v6 rotate(Key, pop)
    rot5 = A.rotate_data(nk.root, nk.pub_seed, (0, [bytes(32)] * 2, [bytes(32)] * 3))
    resc = V.multicall_data([(OTHER, 1, b"")])
    veto = V.cancel_data(nk.root, bytes(32))
    caps = V.Caps(2_000_000, 600_000, 100_000, 10**9, 5 * 10**9)
    v6 = PQ.RESTRICTED_BY_ABI["v6"]
    check(PQ.ROTATE_SIG_V6 == V.ROTATE_SIG and PQ.ROTATE_SIG_V5 == A.ROTATE_SIG
          and v6["rotate"] == PQ.keccak(V.ROTATE_SIG.encode())[:4] == rot6[:4] and v6["rotate"].hex() == "1d30daa7"
          and PQ.SEL_ROTATE == rot5[:4] and v6["rescue"] == resc[:4] == PQ.SEL_MULTICALL,
          "v6 selectors come from the v6 signatures (rotate = 1d30daa7); the v5 names keep their v5 values")
    x = V.ExecOp(56, ACCT, 3, 6, VU, ACCT, 0, CG, rot6, 5, OTHER)
    check(x.digest() == V.exec_digest(56, ACCT, OTHER, 3, 6, VU, 5, ACCT, 0, CG, rot6)
          and V.ExecOp(56, ACCT, 3, 6, VU, ACCT, 0, CG, rot6).digest()
          == V.exec_digest(56, ACCT, V.ZERO, 3, 6, VU, 6, ACCT, 0, CG, rot6) != x.digest(),
          "v6 ExecOp recomputes the account_v6 exec digest (maxNonce defaults to the leaf, verifier to zero)")
    u = V.UserOpIntent(56, A.EP07, ACCT, 3, 6, VU, caps, ACCT, 0, CG, rot6, 5, OTHER)
    check(u.digest() == V.user_op_digest(56, A.EP07, ACCT, OTHER, 3, 6, VU, 5, caps,
                                         V.execute4337_data(ACCT, 0, CG, rot6)),
          "v6 UserOpIntent recomputes the account_v6 4337 digest over execute4337(inner call)")
    with tempfile.TemporaryDirectory() as d, warnings.catch_warnings():
        warnings.simplefilter("ignore")
        k = PQ.WotsKey.test("n2", 3)                                     # 8 leaves: 0..5 normal, 6 and 7 reserved
        sg = PQ.Signer.new(k, os.path.join(d, "s.json"))
        for _ in range(6):
            sg.allocate()
        lr = sg.allocate("rotate")
        check(lr == 6 == sg.first_reserved, "N-2 setup: the rotate leaf is the first reserved leaf")
        e6 = lambda tgt, value, data, cls=V.ExecOp: cls(56, ACCT, 0, lr, VU, tgt, value, CG, data)
        good = e6(ACCT, 0, rot6)

        def no(op, what, m=None, exc=PQ.ReserveOnly):
            raises(exc, lambda: sg.sign(lr, op.digest() if m is None else m, op=op), what)
            check(sg.used[lr]["digest"] is None, "  ... and the leaf is still unsigned")

        # each refused op differs from `good` (which signs below) in one thing
        no(e6(ACCT, 0, resc), "v6: a multicall rescue on a rotate-reserved leaf is refused")
        no(e6(ACCT, 0, veto), "v6: another self-call (cancelRecovery) on a rotate-reserved leaf is refused")
        no(e6(ACCT, 0, rot5), "v6 digest with the v5 rotate selector is refused")
        no(e6(ACCT, 0, rot6, A.ExecOp), "v5 digest with the v6 rotate selector is refused")
        no(e6(OTHER, 0, rot6), "v6: rotate calldata sent to another target is refused")
        no(e6(ACCT, 1, rot6), "v6: a rotate with value is refused")
        no(good, "v6: digest that does not match the fields is refused (v5 digest of the same fields)",
           m=e6(ACCT, 0, rot6, A.ExecOp).digest())
        no(good, "v6: digest that does not match the fields is refused (another callGas)",
           m=V.exec_digest(56, ACCT, V.ZERO, 0, lr, VU, lr, ACCT, 0, CG + 1, rot6))
        raises(PQ.ReserveOnly, lambda: sg.sign(lr, good.digest()), "v6: rotate-reserved leaf without fields is refused")

        class V7(V.ExecOp):
            ABI = "v99"
        no(V7(56, ACCT, 0, lr, VU, ACCT, 0, CG, rot6), "an op with an unknown ABI is refused on a reserved leaf")
        rcv = V.RecoveryOp(56, ACCT, 0, lr, VU, nk, V.Key(V.ZERO, bytes(32), bytes(32)))
        no(rcv, "v6: a recovery digest on a reserved leaf is refused (ReserveOnly, not a crash)")
        check(PQ.verify(k.pub_seed, k.root, lr, good.digest(), *sg.sign(lr, good.digest(), op=good)),
              "v6: a rotate on a rotate-reserved leaf signs and verifies")
        lq = sg.allocate("rescue")
        raises(PQ.ReserveOnly, lambda: sg.sign(lq, V.ExecOp(56, ACCT, 0, lq, VU, ACCT, 0, CG, rot6).digest(),
                                               op=V.ExecOp(56, ACCT, 0, lq, VU, ACCT, 0, CG, rot6)),
               "v6: a rotate on a rescue-reserved leaf is refused")
        rs = V.ExecOp(56, ACCT, 0, lq, VU, ACCT, 0, CG, resc)
        check(lq == 7 and PQ.verify(k.pub_seed, k.root, lq, rs.digest(), *sg.sign(lq, rs.digest(), op=rs)),
              "v6: a multicall rescue on a rescue-reserved leaf signs")

        # 4337, replacement and v5 on a second tree (purpose "rotate" is restricted on a normal leaf too)
        k2 = PQ.WotsKey.test("n2-b", 3)
        s2 = PQ.Signer.new(k2, os.path.join(d, "t.json"))
        lu = s2.allocate("rotate")
        i6 = lambda data, cls=V.UserOpIntent: cls(56, A.EP07, ACCT, 0, lu, VU, caps, ACCT, 0, CG, data)
        raises(PQ.ReserveOnly, lambda: s2.sign(lu, i6(resc).digest(), op=i6(resc)),
               "v6 4337: a multicall inside a rotate leaf's user op is refused")
        raises(PQ.ReserveOnly, lambda: s2.sign(lu, i6(rot6, A.UserOpIntent).digest(), op=i6(rot6)),
               "v6 4337: digest that does not match the fields is refused (v5 4337 digest)")
        raises(PQ.ReserveOnly, lambda: s2.sign(lu, i6(rot6, A.UserOpIntent).digest(), op=i6(rot6, A.UserOpIntent)),
               "v5 4337 digest with the v6 rotate selector is refused")
        check(PQ.verify(k2.pub_seed, k2.root, lu, i6(rot6).digest(), *s2.sign(lu, i6(rot6).digest(), op=i6(rot6))),
              "v6 4337: a rotate user op on a rotate leaf signs and verifies")
        lb, mn = s2.replace(lu, "rotate")
        fresh = V.ExecOp(56, ACCT, 0, lb, VU, ACCT, 0, CG, rot6)          # forgot maxNonce
        try:
            s2.sign(lb, fresh.digest(), op=fresh)
            raise SystemExit("FAIL: v6 replacement signed without the inherited maxNonce")
        except PQ.LeafReuse as e:
            check(type(e) is PQ.LeafReuse, "v6: a replacement must carry the replaced leaf as maxNonce")
        repl = V.ExecOp(56, ACCT, 0, lb, VU, ACCT, 0, CG, rot6, mn)
        check(mn == lu and PQ.verify(k2.pub_seed, k2.root, lb, repl.digest(), *s2.sign(lb, repl.digest(), op=repl)),
              "v6: the replacement rotate with maxNonce = replaced leaf signs")
        l5 = s2.allocate("rotate")
        e5 = lambda data: A.ExecOp(56, ACCT, 0, l5, VU, ACCT, 0, CG, data)
        raises(PQ.ReserveOnly, lambda: s2.sign(l5, e5(resc).digest(), op=e5(resc)),
               "v5 as before: a multicall on a rotate leaf is refused")
        raises(PQ.ReserveOnly, lambda: s2.sign(l5, e5(rot5).digest()[::-1], op=e5(rot5)),
               "v5 as before: digest that does not match the fields is refused")
        check(PQ.verify(k2.pub_seed, k2.root, l5, e5(rot5).digest(), *s2.sign(l5, e5(rot5).digest(), op=e5(rot5))),
              "v5 as before: a v5 rotate on a rotate leaf signs and verifies")
        # an op object without the ABI constant (written before v6) is read as v5
        from types import SimpleNamespace
        lt = s2.allocate("rotate")
        bare = lambda cls, data: SimpleNamespace(digest=e5t(cls, data).digest, leaf=lt, max_nonce=lt, account=ACCT,
                                                 target=ACCT, value=0, data=data)
        e5t = lambda cls, data: cls(56, ACCT, 0, lt, VU, ACCT, 0, CG, data)
        raises(PQ.ReserveOnly, lambda: s2.sign(lt, e5t(V.ExecOp, rot6).digest(), op=bare(V.ExecOp, rot6)),
               "an op without an ABI constant is read as v5: a v6 rotate is refused")
        check(len(s2.sign(lt, e5t(A.ExecOp, rot5).digest(), op=bare(A.ExecOp, rot5))) == 3,
              "an op without an ABI constant is read as v5: a v5 rotate signs")
        # the backup key signs initiateRecovery on a normal leaf of its own tree (reserve = 0): nothing restricts it
        kb = PQ.WotsKey.test("n2-backup", 3)
        sb = PQ.Signer.new(kb, os.path.join(d, "b.json"), reserve=0, role="backup")
        lv = sb.allocate()
        rv = V.RecoveryOp(56, ACCT, 0, lv, VU, nk, V.Key(V.ZERO, bytes(32), bytes(32)))
        check(rv.digest() == V.recovery_digest(56, ACCT, V.ZERO, 0, lv, VU, rv.k, rv.nb)
              and PQ.verify(kb.pub_seed, kb.root, lv, rv.digest(), *sb.sign(lv, rv.digest(), op=rv)),
              "v6: a backup tree signs the recovery digest on a normal leaf")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        warnings.simplefilter("ignore")
        first = 8 - 2
        # F1: normal leaves used up, rotate fell back to reserved leaf `first` (never landed), state lost
        led, hw, k, s = _env(d, "f1")
        for _ in range(first):
            s.sign(s.allocate(), PQ.keccak(b"op"))
        lA = _rot(s, b"A")
        os.remove(s.path)
        rec = PQ.Signer.recover(k, os.path.join(d, "rec.json"), chain_nonce=first, reserve=2, ledger=led, high_water=hw)
        check(lA == first and _rot(rec, b"B") == first + 1, "recovery skips a reserved leaf the lost state used (F1)")
    with tempfile.TemporaryDirectory() as d:
        # F5 + F3-shape: recover() while the normal file still exists; the normal file is dead afterwards
        led, hw, k, s = _env(d, "f5")
        PQ.Signer.recover(k, os.path.join(d, "rec.json"), chain_nonce=0, reserve=2, ledger=led, high_water=hw)
        raises(PQ.StateLost, lambda: PQ.Signer(k, s.path, high_water=hw), "normal file refused after a recovery (F5)")
        raises(PQ.StateLost, lambda: s.allocate(), "open Signer object refused at its next write too")
        # F4: a copy of the recovery state, taken before its allocate, is refused
        shutil.copy(os.path.join(d, "rec.json"), os.path.join(d, "rec-copy.json"))
        PQ.Signer(k, os.path.join(d, "rec.json"), high_water=hw).allocate("rotate")
        raises(PQ.StateLost, lambda: PQ.Signer(k, os.path.join(d, "rec-copy.json"), high_water=hw),
               "copy of a recovery state refused once the original wrote (F4)")
    with tempfile.TemporaryDirectory() as d:
        # F2: snapshot taken after allocate, before sign; the original signs; the snapshot is refused (copy, restore)
        led, hw, k, s = _env(d, "f2")
        leaf = s.allocate()
        shutil.copy(s.path, os.path.join(d, "snap.json"))
        s.sign(leaf, PQ.keccak(b"pay alice"))
        raises(PQ.StateLost, lambda: PQ.Signer(k, os.path.join(d, "snap.json"), high_water=hw),
               "snapshot between allocate and sign refused after the original signed (F2)")
        shutil.copy(os.path.join(d, "snap.json"), s.path)
        raises(PQ.StateLost, lambda: PQ.Signer(k, s.path, high_water=hw), "same snapshot restored in place refused")
    with tempfile.TemporaryDirectory() as d:
        # F3, deterministic: two copies both loaded (both match the mark); one writes; the other then writes from
        # its stale view (the window between load and write) and must lose the compare-and-swap
        led, hw, k, s = _env(d, "f3")
        shutil.copy(s.path, os.path.join(d, "twin.json"))
        twin = PQ.Signer(k, os.path.join(d, "twin.json"), high_water=hw)
        s.sign(s.allocate(), PQ.keccak(b"A"))
        raises(PQ.StateLost, lambda: twin._persist(twin.next + 1, dict(twin.used)),
               "write from a stale view loses the compare-and-swap (F3)")
    with tempfile.TemporaryDirectory() as d:
        # F6: ledger restored from a copy older than recovery 0: the mark still moves the leaf on
        led, hw, k, s = _env(d, "f6")
        os.remove(s.path)
        shutil.copy(led.path, led.path + ".bak")
        lA = _rot(PQ.Signer.recover(k, os.path.join(d, "r1.json"), chain_nonce=0, reserve=2, ledger=led,
                                    high_water=hw), b"A")
        shutil.copy(led.path + ".bak", led.path)
        lB = _rot(PQ.Signer.recover(k, os.path.join(d, "r2.json"), chain_nonce=0, reserve=2, ledger=led,
                                    high_water=hw), b"B")
        check(lA != lB, "old ledger copy: second recovery still gets a new leaf (F6)")
        # F7: the reserve is recorded with the key
        k2 = PQ.WotsKey.test("f7", 4)
        PQ.Signer.new(k2, os.path.join(d, "k2.json"), reserve=2, ledger=led, high_water=hw)
        raises(ValueError, lambda: PQ.Signer.recover(k2, os.path.join(d, "k2r.json"), chain_nonce=0, reserve=4,
                                                     ledger=led, high_water=hw), "recover with another reserve refused (F7)")
        # L1: failed recover() calls do not use up recoveries
        k3 = PQ.WotsKey.test("l1", 3)
        PQ.Signer.new(k3, os.path.join(d, "k3.json"), ledger=led, high_water=hw)
        raises(FileExistsError, lambda: PQ.Signer.recover(k3, os.path.join(d, "k3.json"), chain_nonce=0, reserve=2,
                                                          ledger=led, high_water=hw), "recover onto an existing path")
        raises(PQ.StateLost, lambda: PQ.Signer.recover(k3, os.path.join(d, "x.json"), chain_nonce=8, reserve=2,
                                                       ledger=led, high_water=hw), "recover past the chain nonce")
        check(led.recoveries(k3) == 0, "failed recover() calls counted no recovery (L1)")
        # a key that ever wrote with this mark cannot start again at leaf 0
        raises(PQ.StateLost, lambda: PQ.Signer.new(k3, os.path.join(d, "again.json"), high_water=hw),
               "Signer.new refused for a key the mark already knows")
        # N1: a short write is completed, never left torn behind a normal return
        real = os.write
        os.write = lambda fd, b: real(fd, b[:max(1, len(b) // 2)])
        try:
            k4 = PQ.WotsKey.test("n1", 3)
            PQ.Signer.new(k4, os.path.join(d, "k4.json"), ledger=led, high_water=hw)
        finally:
            os.write = real
        check(led.exact(k4) is not None and hw.get(PQ.KeyLedger.fingerprint(k4))["gen"] == 1,
              "short writes: ledger entry and mark complete (N1)")
    with tempfile.TemporaryDirectory() as d:
        # rev4 round 2
        led, hw, k, s = _env(d, "m1")
        for _ in range(6):
            s.sign(s.allocate(), PQ.keccak(b"op"))
        _rot(s, b"A")                                   # rotate fell back to reserved leaf 6 (never landed)
        os.remove(hw.path)
        hw2 = PQ.FileHighWater.create(os.path.join(d, "hw2.jsonl"))   # the mark was lost and recreated
        raises(PQ.StateLost, lambda: PQ.Signer.recover(k, os.path.join(d, "rec.json"), chain_nonce=6, reserve=2,
                                                       ledger=led, high_water=hw2),
               "mark lost: recovery of a mark-protected key refused, backup root only (M1)")
        raises(PQ.StateLost, lambda: PQ.Signer.recover(k, os.path.join(d, "rec.json"), chain_nonce=6, reserve=2,
                                                       ledger=led), "same without any mark (M1)")
        check(led.recoveries(k) == 0, "no recovery counted by the refused calls")
    with tempfile.TemporaryDirectory() as d:
        led, hw, k, s = _env(d, "m1b")
        for _ in range(2):
            raises(FileNotFoundError, lambda: PQ.Signer.recover(k, os.path.join(d, "no", "rec.json"), chain_nonce=0,
                                                                reserve=2, ledger=led, high_water=hw),
                   "recover into a missing directory fails before counting (M2)")
        check(led.recoveries(k) == 0, "failed calls into a missing directory counted no recovery (M2)")
        _rot(PQ.Signer.recover(k, os.path.join(d, "r0.json"), chain_nonce=0, reserve=2, ledger=led, high_water=hw),
             b"A")
        e = [x for x in led._entries() if x.get("recoveryOf")]
        check(e and e[-1]["leaf"] == 6, "ledger records the leaf a recovery was given (M1b)")
    with tempfile.TemporaryDirectory() as d:
        # M3: a mark file from before format 6 ({fp, next}) is a floor, not discarded
        k = PQ.WotsKey.test("m3", 3)
        fp = PQ.KeyLedger.fingerprint(k)
        open(os.path.join(d, "hw.jsonl"), "w").write(json.dumps({"fp": fp, "next": 2}) + "\n")
        hw = PQ.FileHighWater(os.path.join(d, "hw.jsonl"))
        st = {"version": 5, "root": k.root.hex(), "pubSeed": k.pub_seed.hex(), "h": k.h, "saltPrf": k.salt_prf,
              "mode": "normal", "reserve": 2, "next": 1, "limit": None, "used": {"0": {"digest": None, "salt": None,
                                                                                   "maxNonce": 0, "purpose": "op"}}}
        probe = PQ.Signer.__new__(PQ.Signer)
        probe.key = k
        st["mac"] = probe._mac(st)
        json.dump(st, open(os.path.join(d, "old.json"), "w"))
        raises(PQ.StateLost, lambda: PQ.Signer(k, os.path.join(d, "old.json"), high_water=hw, legacy=True),
               "an old-format file the mark knows is not the current state (M3, fresh F1)")
        raises(PQ.StateLost, lambda: PQ.Signer.new(k, os.path.join(d, "n.json"), high_water=hw),
               "old-format mark entry still blocks a restart at leaf 0")
    with tempfile.TemporaryDirectory() as d:
        # rev4 r3 A1: a key created without a mark is never adopted by one later
        led = PQ.KeyLedger.create(os.path.join(d, "keys.jsonl"))
        hw = PQ.FileHighWater.create(os.path.join(d, "hw.jsonl"))
        k = PQ.WotsKey.test("a1", 3)
        PQ.Signer.new(k, os.path.join(d, "s.json"), ledger=led)
        raises(PQ.ModeMismatch, lambda: PQ.Signer(k, os.path.join(d, "s.json"), high_water=hw),
               "unmarked state refused under a mark: protection fixed at creation (A1)")
        check(hw.get(PQ.KeyLedger.fingerprint(k)) is None, "the refused open left no mark entry")
        raises(PQ.ModeMismatch, lambda: PQ.Signer.recover(k, os.path.join(d, "r.json"), chain_nonce=0, reserve=2,
                                                          ledger=led, high_water=hw),
               "unmarked key: a mark given only to recover() is refused (R1)")
        check(led.recoveries(k) == 0, "the refused recover() counted nothing")
    # fresh review 2026-12-05
    with tempfile.TemporaryDirectory() as d:
        led = PQ.KeyLedger.create(os.path.join(d, "keys.jsonl"))
        hw = PQ.FileHighWater.create(os.path.join(d, "hw.jsonl"))
        k = PQ.WotsKey.test("fresh", 3)
        PQ.UNPROTECTED_TEST_MODE = False
        try:
            raises(PQ.Unprotected, lambda: PQ.Signer.new(k, os.path.join(d, "x.json"), ledger=led),
                   "default: Signer.new without a mark refused (F3, F4)")
            raises(PQ.Unprotected, lambda: PQ.Signer.new(k, os.path.join(d, "x.json"), high_water=hw),
                   "default: Signer.new without a ledger refused")
            check(not os.path.exists(os.path.join(d, "x.json")) and led.find(k) is None,
                  "refused calls left no state and no ledger entry")
            s = PQ.Signer.new(k, os.path.join(d, "s.json"), ledger=led, high_water=hw)
            s.sign(s.allocate(), PQ.keccak(b"one"))
            raises(PQ.Unprotected, lambda: PQ.Signer(k, s.path), "default: opening without the mark refused")
            raises(PQ.Unprotected, lambda: PQ.Signer.recover(k, os.path.join(d, "r.json"), chain_nonce=0, reserve=2,
                                                             high_water=hw), "default: recover without a ledger refused")
            check(led.recoveries(k) == 0, "refused recover counted nothing")
            # F6 / F7: crash after the compare-and-swap, before the rename
            real = os.replace
            def boom(a, b):
                if a.endswith(".pending"):
                    raise OSError("simulated crash before rename")
                return real(a, b)
            os.replace = boom
            try:
                leaf = s.allocate()
            except OSError:
                pass
            finally:
                os.replace = real
            check(os.path.exists(s.path + ".pending"), "pending file kept once the mark moved (F6)")
            s2 = PQ.Signer(k, s.path, high_water=hw)
            check(s2.next == 2 and not os.path.exists(s.path + ".pending"),
                  "next open rolls the pending write forward instead of locking the key out (F6, F7)")
            leaf2 = s2.allocate()
            check(leaf2 == 1 and s2.allocate() == 2,
                  "the crashed allocate() never returned its leaf: the retry gets it back once, then the next leaf "
                  "(N2 fix re-review: unclaimed leaves; signing binds it, so a second message is still LeafReuse)")
            # a pending file the mark does not record is ignored (not rolled forward)
            import json as _j
            old = open(s2.path).read()                     # a genuine, MAC-valid but older state
            s2.allocate()
            open(s2.path + ".pending", "w").write(old)
            s3 = PQ.Signer(k, s2.path, high_water=hw)
            check(s3.next == 4 and os.path.exists(s2.path + ".pending"),
                  "older MAC-valid pending file the mark does not record: not rolled forward")
            os.unlink(s2.path + ".pending")
            # F1: an unmarked / legacy file for a key the mark knows is StateLost, not "open it without the mark"
            st = _j.load(open(s3.path))
            st["marked"] = False
            st["mac"] = s3._mac(st)
            _j.dump(st, open(os.path.join(d, "unm.json"), "w"))
            raises(PQ.StateLost, lambda: PQ.Signer(k, os.path.join(d, "unm.json"), high_water=hw),
                   "unmarked file of a key the mark knows: StateLost (F1)")
        finally:
            PQ.UNPROTECTED_TEST_MODE = True
        # F2: a key the mark knows is treated as marked by recover() even if a ledger line says unmarked
        led2 = PQ.KeyLedger.create(os.path.join(d, "keys2.jsonl"))
        k2 = PQ.WotsKey.test("fresh-f2", 3)
        t = PQ.Signer.new(k2, os.path.join(d, "t.json"), ledger=led2, high_water=hw)
        t.sign(t.allocate(), PQ.keccak(b"t"))
        t.allocate(); t.allocate()
        led3 = PQ.KeyLedger.create(os.path.join(d, "keys3.jsonl"))
        led3.register(k2, "primary", 2, marked=False)      # a ledger that wrongly says unmarked
        r = PQ.Signer.recover(k2, os.path.join(d, "t.rec"), chain_nonce=0, reserve=2, ledger=led3, high_water=hw)
        check(r.allocate("rotate") >= 3, "recover with a ledger saying unmarked still respects the mark (F2)")
        # F8: the ledger line is written only after the state and its mark exist
        k3 = PQ.WotsKey.test("fresh-f8", 3)
        os.makedirs(os.path.join(d, "ro"))
        os.chmod(os.path.join(d, "ro"), 0o500)
        try:
            PQ.Signer.new(k3, os.path.join(d, "ro", "s.json"), ledger=led2, high_water=hw)
        except OSError:
            pass
        os.chmod(os.path.join(d, "ro"), 0o700)
        check(led2.find(k3) is None, "state write failed: no ledger entry left behind (F8)")
    # re-review 2026-12-05 (after the fresh-review fixes)
    with tempfile.TemporaryDirectory() as d:
        led = PQ.KeyLedger.create(os.path.join(d, "keys.jsonl"))
        hw = PQ.FileHighWater.create(os.path.join(d, "hw.jsonl"))
        k = PQ.WotsKey.test("rr", 3)
        s = PQ.Signer.new(k, os.path.join(d, "s.json"), ledger=led, high_water=hw)
        s.sign(s.allocate(), PQ.keccak(b"rr"))
        os.remove(s.path)
        # N1: a mark that cannot be written is found before a recovery is counted
        os.chmod(hw.path, 0o400)
        raises(PermissionError, lambda: PQ.Signer.recover(k, os.path.join(d, "f.json"), chain_nonce=1, reserve=2,
                                                          ledger=led, high_water=hw), "unwritable mark refused first (N1)")
        os.chmod(hw.path, 0o600)
        check(led.recoveries(k) == 0, "the refused call counted no recovery (N1)")
        # third review F1: a failure after the ledger line costs that leaf; it is never handed out again, even
        # though the mark never reached it (the ledger floor must hold if the mark later loses a line)
        real_cas = PQ.FileHighWater.cas
        def no_cas(self, *a):
            raise OSError("mark write failed")
        PQ.FileHighWater.cas = no_cas
        try:
            PQ.Signer.recover(k, os.path.join(d, "f0.json"), chain_nonce=1, reserve=2, ledger=led, high_water=hw)
        except OSError:
            pass
        finally:
            PQ.FileHighWater.cas = real_cas
        raises(PQ.RecoveryInFlight, lambda: PQ.Signer.recover(k, os.path.join(d, "r.json"), chain_nonce=1, reserve=2,
                                                              ledger=led, high_water=hw),
               "recovery count order: the counted recovery can still be finished on f0.json, so a NEW path is refused "
               "(it would count and lose another reserved leaf)")
        check(led.recoveries(k) == 1, "and nothing more was counted")
        os.remove(os.path.join(d, "f0.json.pending"))   # that pending is lost (disk): the counted leaf cannot be finished
        r = PQ.Signer.recover(k, os.path.join(d, "r.json"), chain_nonce=1, reserve=2, ledger=led, high_water=hw)
        check(r.allocate("rotate") == 7, "a recorded recovery leaf is never handed out again (third review F1)")
        # third review F3: a pending the mark does not record is cleared, and the same path can be used again
        check(not os.path.exists(os.path.join(d, "f0.json")), "the failed recovery left no state")
        k5 = PQ.WotsKey.test("rr5b", 3)
        s5 = PQ.Signer.new(k5, os.path.join(d, "g.json"), ledger=led, high_water=hw)
        os.remove(s5.path)
        PQ.FileHighWater.cas = no_cas
        try:
            PQ.Signer.recover(k5, os.path.join(d, "g.rec"), chain_nonce=0, reserve=2, ledger=led, high_water=hw)
        except OSError:
            pass
        finally:
            PQ.FileHighWater.cas = real_cas
        check(os.path.exists(os.path.join(d, "g.rec.pending")), "a failed recovery can leave a pending the mark lacks")
        g = PQ.Signer.recover(k5, os.path.join(d, "g.rec"), chain_nonce=0, reserve=2, ledger=led, high_water=hw)
        check(g.allocate("rotate") == 6 and not os.path.exists(g.path + ".pending"),
              "same path again: the failed recovery's pending is still a child of the mark's head, so its takeover "
              "write is finished and the leaf it counted is used, not wasted (N2 fix 2026-12-07)")
        # N2: recover() killed after the mark moved, before the rename: re-running it finishes that recovery
        k2 = PQ.WotsKey.test("rr2", 3)
        s = PQ.Signer.new(k2, os.path.join(d, "t.json"), ledger=led, high_water=hw)
        os.remove(s.path)
        real = os.replace
        def boom(a, b):
            if a.endswith(".pending"):
                raise OSError("killed before rename")
            return real(a, b)
        os.replace = boom
        try:
            PQ.Signer.recover(k2, os.path.join(d, "t.rec"), chain_nonce=0, reserve=2, ledger=led, high_water=hw)
        except OSError:
            pass
        finally:
            os.replace = real
        t = PQ.Signer.recover(k2, os.path.join(d, "t.rec"), chain_nonce=0, reserve=2, ledger=led, high_water=hw)
        check(t.mode == "recovery" and led.recoveries(k2) == 1 and t.allocate("rotate") == 6,
              "re-running recover() on the same path rolls the cut-off recovery forward, no leaf burned (N2)")
        # N3: new() cut off after the mark, before the ledger line: re-running new() finishes it
        k3 = PQ.WotsKey.test("rr3", 3)
        real_reg = PQ.KeyLedger.register
        def no_reg(self, *a, **kw):
            raise OSError("ledger full")
        PQ.KeyLedger.register = no_reg
        try:
            PQ.Signer.new(k3, os.path.join(d, "u.json"), ledger=led, high_water=hw)
        except OSError as e:
            check("run Signer.new again" in str(e), "a failed ledger write says how to finish (N3)")
        finally:
            PQ.KeyLedger.register = real_reg
        u = PQ.Signer.new(k3, os.path.join(d, "u.json"), ledger=led, high_water=hw)
        check(led.exact(k3) is not None and u.next == 0, "re-running new() finishes the registration (N3)")
        u.sign(u.allocate(), PQ.keccak(b"u"))
        os.remove(os.path.join(d, "u.json"))
        raises(PQ.StateLost, lambda: PQ.Signer.new(k3, os.path.join(d, "u.json"), ledger=led, high_water=hw),
               "a key that allocated a leaf never restarts through new()")
        k4 = PQ.WotsKey.test("rr4", 3)
        w = PQ.Signer.new(k4, os.path.join(d, "w.json"), ledger=led, high_water=hw)
        w.sign(w.allocate(), PQ.keccak(b"w"))
        led4 = PQ.KeyLedger.create(os.path.join(d, "keys4.jsonl"))      # a ledger that does not know the key
        try:
            PQ.Signer.new(k4, os.path.join(d, "w.json"), ledger=led4, high_water=hw)
            resumed = True
        except (PQ.StateLost, FileExistsError):
            resumed = False
        check(not resumed and led4.find(k4) is None, "a used state is never taken as a cut-off new() (N3)")
        # S2: a mark that cannot be made durable is not trusted: no open, no signature
        k6 = PQ.WotsKey.test("rr6", 3)
        s6 = PQ.Signer.new(k6, os.path.join(d, "x6.json"), ledger=led, high_water=hw)
        real_ff = PQ._full_fsync
        def eio(fd):
            raise OSError("EIO on fsync")
        PQ._full_fsync = eio
        try:
            raises(OSError, lambda: PQ.Signer(k6, s6.path, high_water=hw), "mark fsync fails: open refused (S2)")
            raises(OSError, lambda: s6.sign(0, PQ.keccak(b"x6")), "mark fsync fails: no signature released (S2)")
        finally:
            PQ._full_fsync = real_ff
        check(PQ.Signer(k6, s6.path, high_water=hw).next == 0, "after the fault clears the state opens unchanged")
        # final review F1: a directory that can be written but not opened (0300) is refused before counting
        k7 = PQ.WotsKey.test("rr7", 3)
        s7 = PQ.Signer.new(k7, os.path.join(d, "x7.json"), ledger=led, high_water=hw)
        os.remove(s7.path)
        os.makedirs(os.path.join(d, "wo"))
        os.chmod(os.path.join(d, "wo"), 0o300)
        try:
            raises(FileNotFoundError, lambda: PQ.Signer.recover(k7, os.path.join(d, "wo", "r.json"), chain_nonce=0,
                                                                reserve=2, ledger=led, high_water=hw),
                   "write-only state directory refused before counting (final F1)")
        finally:
            os.chmod(os.path.join(d, "wo"), 0o700)
        check(led.recoveries(k7) == 0, "no recovery counted by the refused call (final F1)")
        # final review F3: a pending that belongs to another key is never deleted
        k8 = PQ.WotsKey.test("rr8", 3)
        s8 = PQ.Signer.new(k8, os.path.join(d, "x8.json"), ledger=led, high_water=hw)
        foreign = os.path.join(d, "shared.json")
        import shutil as _sh
        _sh.copy(s8.path, foreign + ".pending")
        raises(FileExistsError, lambda: PQ.Signer.recover(k7, foreign, chain_nonce=0, reserve=2, ledger=led,
                                                          high_water=hw), "another key's pending is not touched (final F3)")
        check(os.path.exists(foreign + ".pending") and led.recoveries(k7) == 0, "the foreign pending is still there")
        # N5: falsy arguments are missing arguments
        PQ.UNPROTECTED_TEST_MODE = False
        try:
            raises(PQ.Unprotected, lambda: PQ.Signer(k, os.path.join(d, "r.json"), high_water=False),
                   "high_water=False is refused (N5)")
            raises(PQ.Unprotected, lambda: PQ.Signer._create(PQ.WotsKey.test("rr5", 3), os.path.join(d, "v.json"),
                                                             {"next": 0, "mode": "normal", "reserve": 2}),
                   "the private _create also requires a mark (N5)")
        finally:
            PQ.UNPROTECTED_TEST_MODE = True
    # final review F2: a mark and ledger given by a bare filename work like any other path
    with tempfile.TemporaryDirectory() as d:
        here = os.getcwd()
        os.chdir(d)
        try:
            hw = PQ.FileHighWater.create("hw.jsonl")
            led = PQ.KeyLedger.create("keys.jsonl")
            k9 = PQ.WotsKey.test("rr9", 3)
            s9 = PQ.Signer.new(k9, "s.json", ledger=led, high_water=hw)
            s9.sign(s9.allocate(), PQ.keccak(b"rel"))
            check(PQ.Signer(k9, "s.json", high_water=hw).next == 1, "bare-filename mark and ledger work (final F2)")
        finally:
            os.chdir(here)
    _v6_checks()
    _state_values()
    _randomness_and_nonce()
    # F3: two copies, two processes, released together: never one leaf with two digests
    hits = 0
    k = PQ.WotsKey.test("race", 3)
    ctx = mp.get_context("fork")                    # spawn would re-run this whole script in each worker
    with ctx.Manager() as m, ctx.Pool(2) as pool:
        for i in range(20):
            with tempfile.TemporaryDirectory() as d:
                led = PQ.KeyLedger.create(os.path.join(d, "keys.jsonl"))
                hw = PQ.FileHighWater.create(os.path.join(d, "hw.jsonl"))
                s = PQ.Signer.new(k, os.path.join(d, "s.json"), ledger=led, high_water=hw)
                c = os.path.join(d, "copy.json")
                shutil.copy(s.path, c)
                bar = m.Barrier(2)
                a, b = pool.map(_racer, [(s.path, hw.path, b"A", bar), (c, hw.path, b"B", bar)])
                if isinstance(a, tuple) and isinstance(b, tuple) and a[0] == b[0] and a[1] != b[1]:
                    hits += 1
    check(hits == 0, "two copies in two processes: no leaf signs two digests in 20 races (F3)")

    print(f"{ok} checks passed")
