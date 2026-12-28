#!/usr/bin/env python3
"""The owner's whole journey with a PqAccount, on a local anvil: deploy, accept, pay, notice a failure behind a good
transaction, veto a thief's recovery, rotate, lose the signer's state, lose the key, recover. It doubles as the example
for docs/OWNER-GUIDE-zh.md. Then one wrong thing at a time: each must be refused with the signer untouched.
Usage: python3 scripts/owner_v6_selftest.py      (needs forge build, anvil, OpenSSL >= 3.5). TEST keys, about 5 minutes."""
import dataclasses, errno, functools, json, os, shutil, socket, stat, subprocess, sys, tempfile, threading, time, urllib.error, warnings  # noqa: E401
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.dirname(os.path.dirname(os.path.abspath(__file__)))]
import accept_account as A  # noqa: E402
import local_relay as L  # noqa: E402
import owner_v6 as O  # noqa: E402
from pq import account_v6 as V, backup_key as B, keyfile as KF, pqsig as PQ  # noqa: E402

warnings.simplefilter("ignore")
B.derive = functools.lru_cache(None)(B.derive)                     # deterministic, about 2 s each: the test asks often
n, H, DAY, CID = 0, 4, 86400, 31337
SHOP, REVERTER, NO_TOKEN = "0x" + "50" * 20, "0x" + "60" * 20, "0x" + "70" * 20


def ok(c, what):
    global n
    if not c:
        print("FAILED:", what)
        sys.exit(1)
    n += 1


def raises(kind, says, f, *a, **kw):
    try:
        f(*a, **kw)
    except Exception as e:  # noqa: BLE001                             another kind of error is a failure of this check, not a crash
        ok(isinstance(e, kind) and says in str(e), f"wanted {getattr(kind, '__name__', kind)} {says!r}: {type(e).__name__}: {e}")
        return e
    ok(False, f"not refused: {says}")


def works(what, f, *a, **kw):
    try:
        return f(*a, **kw)
    except (O.Refuse, O.WouldFail, PQ.LeafReuse, PQ.SignatureFault) as e:
        ok(False, f"{what}: {type(e).__name__}: {e}")


if len(sys.argv) == 1:                                             # the five accounts are independent: side by side
    ps = [subprocess.Popen([sys.executable, __file__, x]) for x in ("first", "second", "third", "fourth", "fifth")]
    sys.exit(max([q.wait() for q in ps]))
FIRST, THIRD = sys.argv[1] == "first", sys.argv[1] == "third"
s_ = socket.socket()
s_.bind(("127.0.0.1", 0))
port = s_.getsockname()[1]
s_.close()
url = f"http://127.0.0.1:{port}"
p = subprocess.Popen(["anvil", "--port", str(port), "--silent"])
tmp = tempfile.TemporaryDirectory()
try:
    for _ in range(100):
        try:
            A.rpc(url, "eth_chainId", [])
            break
        except OSError:
            time.sleep(0.1)
    urls = [url, L.relay(url)]
    relayer = A.rpc(url, "eth_accounts", [])[0]
    last = {}                                                      # leaf -> transaction

    def now():
        """The chain's time, not this machine's: the test moves the one, and a busy computer lets the other run ahead."""
        return int(A.rpc(url, "eth_getBlockByNumber", ["latest", False])["timestamp"], 16)

    def send(data, to=None, value=0, gas=15_000_000):
        tx = {"from": relayer, "data": "0x" + data.hex(), "gas": hex(gas), "value": hex(value)}
        h = A.rpc(url, "eth_sendTransaction", [{**tx, "to": to} if to else tx])
        while not (rc := A.rpc(url, "eth_getTransactionReceipt", [h])):
            time.sleep(0.02)
        return rc

    def relay(x):
        """Anybody may send it. Two answers: the transaction's own status, and what really happened."""
        rc = send(x.data, x.to, gas=x.gas)
        last[x.leaf] = rc["transactionHash"]
        early = O.landed(x, rc["transactionHash"], urls)
        A.rpc(url, "anvil_mine", [hex(80)])                        # anvil calls a block final after 64 more; 1 s each
        return int(rc["status"], 16), early, O.landed(x, rc["transactionHash"], urls)

    def forged(x, change=lambda r: None, node=lambda u, m, q, r: r, tx="0x01"):
        """landed() when the receipt of x's transaction, or an answer of one node, is another."""
        def rpc(u, m, q):
            v = node(u, m, q, A.rpc(u, m, q))
            if m == "eth_getTransactionReceipt" and v:
                change(v)
            return v
        return O.landed(x, tx, urls, rpc)

    GOOD = (1, "done, not final yet", "done")
    get = lambda name: O.look(urls, acct)[0][name]  # noqa: E731
    bal = lambda a: int(A.rpc(url, "eth_getBalance", [a, "latest"]), 16)  # noqa: E731
    A.rpc(url, "anvil_setCode", [O.EP, "0x" + open(os.path.join(A.ROOT, "test/fixtures/entrypoint-v07.bin"), "rb").read().hex()])
    A.rpc(url, "anvil_setCode", [REVERTER, "0x5f5ffd"])
    verifier = send(A.artifact(O.VERIFIER)[0])["contractAddress"]

    # ---- 1. keys, on the owner's devices
    led, hw = PQ.KeyLedger.create(os.path.join(tmp.name, "ledger")), PQ.FileHighWater.create(os.path.join(tmp.name, "mark"))
    seed = os.urandom(32)

    def new_signer(name):
        k = PQ.WotsKey.generate(H)
        return PQ.Signer.new(k, os.path.join(tmp.name, name), ledger=led, high_water=hw)

    pay = [(SHOP, 10**17, b"")]
    WORDS = "correct horse battery staple test"

    def save(sg):
        """What the owner does before a new key is installed. The proof for rotate() and recover()."""
        path = sg.path + ".key"
        if not os.path.exists(path):
            KF.save_key(sg.key, path, WORDS)
        return path, WORDS

    def no_rpc(*a):
        ok(False, "the network was asked before the saved key was checked")

    def unsaved(f, new):
        """Every bad proof is refused before anything else: no RPC, no leaf, no line in the ledger. f(new, **kw)."""
        before = [open(q, "rb").read() for q in (led.path, new.path)]
        good, other, bare = save(new), save(new_signer(os.path.basename(new.path) + "-other")), new.path + ".typo"
        KF.save_key(new.key, bare, "corect horse battery staple test")             # mistyped when it was saved: the head is right
        forged = new.path + ".forged"                                              # right head, right passphrase, another secret
        KF._write(forged, WORDS, os.urandom(64), kind="everyday", h=new.key.h, joint=new.key.joint, root=new.key.root.hex())
        cut = new.path + ".cut"
        open(cut, "w").write(open(good[0]).read()[:-9])
        before[0] = open(led.path, "rb").read()                                    # new_signer() wrote its own line
        for says, proof in (("is not saved", None), ("is not saved", True), ("is not saved", good[0]), ("is not saved", (good[0], None)),
                            ("cannot be read back", (new.path + ".none", WORDS)), ("SAME signer", (bare, WORDS)), ("cannot be read back", (good[0], WORDS + "x")),
                            ("cannot be read back", (cut, WORDS)), ("another key", other), ("another key", (forged, WORDS)), ("signer's state", (new.path, WORDS))):
            raises(O.Refuse, says, f, new, saved=proof, rpc=no_rpc)
        raises(O.Refuse, "is not saved", f, new, rpc=no_rpc)
        ok([open(q, "rb").read() for q in (led.path, new.path)] == before and new.next == 0, "no leaf and no binding before the proof")
        ok("same disk" in O._saved(new, good) and O._saved(new, O.THROWAWAY, CID) == "", "one disk for both is worth a warning")
        for cid in (56, 97, None):
            raises(O.Refuse, "local test chain only", O._saved, new, O.THROWAWAY, cid)
        ok(not getattr(new.key, "imported", False) and KF.open_key(*good).root == new.key.root, "the file opens to the same key")

    # ---- what needs no chain
    for a in ("0x52908400098527886E0F7030069857D2E4169EE7", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
              "0x5AAEB6053F3E94C9B9A09F33669435E7EF1BEAED", SHOP):
        ok(O.check_address(a) == a, "an address")
    for a in ("0x52908400098527886E0F7030069857D2E4169Ee7", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1Beaed"):
        raises(O.Refuse, "mistyped", O.check_address, a)
    raises(O.Refuse, "zero address", O.check_address, "0x" + "00" * 20)
    raises(O.Refuse, "not an address", O.check_address, SHOP[:-1])
    ok(O._root(5) == O._root("0x5") == O._root("0x" + "0" * 63 + "5") == 5, "a root as the watcher prints it, zeros or not")
    for bad in ("5", "ab" * 32, "0x", "0x" + "1" * 65, "0x_1", "0x1\n", -1, 1.0, True, None, b"1"):
        raises(O.Refuse, "is not a root", O._root, bad)
    ok(O._code("0x" + "AB" * 32) == O._code("ab" * 32) == "ab" * 32, "a code hash with or without 0x")
    for bad in ("ab" * 31, "0x" + "ab" * 33, None, "zz" * 32):
        raises(O.Refuse, "is not a code hash", O._code, bad)
    ran = subprocess.run([sys.executable, O.__file__, "veto"], capture_output=True, text=True)
    ok(ran.returncode == 2 and "scripts/owner.py" in ran.stderr and "NOTHING" in ran.stderr, "run as a program it says that it did nothing")

    if FIRST:
        # ---- 2. deploy and accept
        s1 = new_signer("s1")
        data, exp = O.deployment(CID, s1.key, B.derive(seed, 0)[1], verifier, 7 * DAY)
        rc = send(data, value=5 * 10**18)
        acct = rc["contractAddress"]
        raises(O.Refuse, "not final yet", O.accept, exp, acct, rc["transactionHash"], seed, 0, urls)
        A.rpc(url, "anvil_mine", [hex(80)])
        raises(O.Refuse, "not the backup key", O.accept, exp, acct, rc["transactionHash"], seed, 1, urls)
        code = O.accept(exp, acct, rc["transactionHash"], seed, 0, urls)
        me = (urls, CID, acct, code)
        raises(O.Refuse, "adopt() it first", O.prepare, s1, *me, pay, now=now())
        ok(O.adopt(s1, led, *me) == 0, "adopted in epoch 0")

        # ---- 3. pay: directly, several calls at once, through ERC-4337
        x = O.prepare(s1, *me, pay, now=now())
        ok(relay(x) == GOOD and bal(SHOP) == 10**17, "payment")
        ok(O.landed(x, rc["transactionHash"], urls) == "not in this transaction", "another transaction proves nothing")
        ok(O.landed(x, "0x" + "ab" * 32, urls) == "waiting", "an unknown transaction")
        x2 = O.prepare(s1, *me, pay * 2, now=now())
        ok(relay(x2) == GOOD and bal(SHOP) == 3 * 10**17, "batch")
        ok(O.landed(x2, rc["transactionHash"], urls) == "not in this transaction", "batch: other transaction")
        x3 = O.prepare(s1, *me, pay, now=now(), beneficiary=relayer)
        ok(relay(x3) == GOOD and bal(SHOP) == 4 * 10**17, "4337 payment")
        NOT, one = "not in this transaction", urls[1]

        def topic(i, v):
            def f(rc):
                for g in rc["logs"]:
                    if g["topics"][0] in (O.EXECUTED, O.USEROP):
                        g["topics"][i] = v
            return f

        def emitter(rc):
            for g in rc["logs"]:
                g["address"] = SHOP
        h1, h3 = last[x.leaf], last[x3.leaf]
        ok(forged(x, tx=h1) == "done" and forged(x3, tx=h3) == "done", "unchanged receipts")
        for i in (1, 2, 3):
            ok(forged(x, topic(i, "0x" + "00" * 31 + "77"), tx=h1) == NOT, f"another epoch, leaf or target ({i})")
        ok(forged(x3, topic(2, "0x" + "00" * 31 + "77"), tx=h3) == NOT, "another account's UserOperation")
        ok(O.landed(dataclasses.replace(x3, expect=[x3.expect[0], x3.expect[1] + 1]), h3, urls) == NOT, "another nonce")
        ok(forged(x, emitter, tx=h1) == NOT and forged(x3, emitter, tx=h3) == NOT, "another contract's event")
        ok(forged(x, lambda rc: rc.update(status="0x0"), tx=h1) == NOT, "a reverted transaction")
        ok(forged(x, lambda rc: rc.update(blockHash="0x" + "11" * 32), tx=h1) == "waiting", "a block that is gone")
        ok(forged(x, node=lambda u, m, q, v: None if u == one and m == "eth_getTransactionReceipt" else v, tx=h1) == "waiting", "one node does not know it")
        for m_, gone_ in (("eth_getTransactionReceipt", "logs"), ("eth_getTransactionReceipt", "blockNumber"), ("eth_getBlockByNumber", "hash")):
            cut = lambda u, m, q, v: {k: w for k, w in v.items() if k != gone_} if u == one and m == m_ else v  # noqa: E731,B023
            e = raises(O.Refuse, O._name(one), forged, x, node=cut, tx=h1)
            ok("leave it out" in str(e) and "nobody knows yet" in str(e), "a malformed answer names the server and the way out")
        early = lambda u, m, q, v: {**v, "number": "0x1"} if u == one and q[0] == "finalized" else v  # noqa: E731
        ok(forged(x, node=early, tx=h1) == "done, not final yet", "final on one node only")

        def not_ok(rc):
            for g in rc["logs"]:
                if g["topics"][0] == O.EXECUTED:
                    g["data"] = g["data"][:-1] + "0"
        ok(forged(x, not_ok, early, h1) == "FAILED INSIDE, not final yet", "a failure that is not final")
        seen_by = []                                               # one node says done, the other failed

        def one_says_failed(rc):
            seen_by.append(1)
            if len(seen_by) == 2:
                not_ok(rc)
        ok(forged(x, one_says_failed, tx=h1) == "waiting", "the nodes contradict each other")
        raises(O.Refuse, "two RPCs", O.landed, x, h1, urls[:1])

        # ---- 4. a transaction with status 1 that did nothing
        x = O.prepare(s1, *me, [(SHOP, 4 * 10**18, b"")], now=now())
        A.rpc(url, "anvil_setBalance", [acct, hex(10**18)])            # the money left between signing and landing
        ok(relay(x) == (1, "FAILED INSIDE, not final yet", "FAILED INSIDE") and bal(SHOP) == 4 * 10**17, "status 1, nothing paid, and it says so")
        A.rpc(url, "anvil_setBalance", [acct, hex(5 * 10**18)])
        x = O.prepare(s1, *me, [(SHOP, 3 * 10**18, b"")], now=now(), beneficiary=relayer)
        A.rpc(url, "anvil_setBalance", [acct, hex(10**18)])
        ok(relay(x) == (1, "FAILED INSIDE, not final yet", "FAILED INSIDE"), "the same through 4337")
        A.rpc(url, "anvil_setBalance", [acct, hex(50 * 10**18)])
        e = raises(O.WouldFail, "retry with replaces=", O.prepare, s1, *me, [(SHOP, 1, b""), (REVERTER, 0, b"\1")], now=now())
        ok(s1.next == e.leaf + 1, "a failing batch costs one leaf")
        ok("replaces=" in str(e), "it says how to retry")
        raises(O.Refuse, f"what leaf {e.leaf} signed earlier can still land", O.prepare, s1, *me, pay, now=now())
        raises(O.Refuse, "has signed nothing", O.prepare, s1, *me, pay, now=now(), replaces=e.leaf + 1)
        x = O.prepare(s1, *me, pay, now=now(), replaces=e.leaf)
        ok(x.op.max_nonce == e.leaf and x.leaf == e.leaf + 1 and relay(x) == GOOD, "the retry excludes the failed attempt")
        raises(O.Refuse, "has LANDED", O.prepare, s1, *me, pay, now=now(), replaces=e.leaf)

        a = O.prepare(s1, *me, pay, now=now())                     # the program dies here: the operation is out, the owner has nothing
        raises(O.Refuse, f"what leaf {a.leaf} signed", O.prepare, s1, *me, pay, now=now())
        again = O.load(s1, a.leaf)
        ok(again.data == a.data and again.to == a.to and O.check(again, urls).leaf == a.leaf, "but the file beside the state has it")
        raises(O.Refuse, f"what leaf {a.leaf} signed", O.rotate, s1, new_signer("unused"), led, *me, now=now(), saved=O.THROWAWAY)
        b = O.prepare(s1, *me, pay, now=now(), also=True)
        raises(O.Refuse, f"what leaf {a.leaf} signed", O.prepare, s1, *me, pay, now=now(), replaces=b.leaf)
        ok(O.load(s1, a.leaf).data == a.data and O.load(s1, b.leaf).data == b.data, "one file per leaf")
        kept_file = O._file(s1, a.leaf)
        was = open(kept_file).read()
        for old, new in ((acct, SHOP), (a.data.hex()[:64], "00" * 32), (f'"leaf": {a.leaf}', f'"leaf": {b.leaf}'), ('"mac": "', '"mac": "0'), (was, "[]")):
            ok(old in was, "the change changes something")
            open(kept_file, "w").write(was.replace(old, new))
            raises(O.Refuse, "do not send it", O.load, s1, a.leaf)
        open(kept_file, "w").write(open(O._file(s1, b.leaf)).read())
        raises(O.Refuse, "do not send it", O.load, s1, a.leaf)     # another leaf's file under this name
        c, had = O.prepare(s1, *me, pay, now=now(), replaces=a.leaf), bal(SHOP)
        for y in (c, b, a):
            send(y.data, y.to, gas=y.gas)
        ok(bal(SHOP) == had + 10**17, "whatever order they arrive in, the replacement excludes both")
        lost = s1.allocate("op")                                   # died between taking a leaf and signing
        x = O.prepare(s1, *me, pay, now=now())
        ok(x.leaf == lost and relay(x) == GOOD, "that leaf is used, not lost")

        # ---- 5. a thief has the backup key: see it, veto it, rotate
        t1 = new_signer("thief1")                                      # stands for the thief's own wallet
        y = O.recover(seed, t1, led, *me, new_backup=O.NO_BACKUP, now=now(), saved=O.THROWAWAY)
        ok(relay(y) == GOOD, "the thief's recovery is pending")
        evil = get("pendingRoot")
        ok(evil == int.from_bytes(t1.key.root, "big"), "seen")
        raises(O.Refuse, "is pending. If it is not yours", O.prepare, s1, *me, pay, now=now())
        raises(O.Refuse, "is pending", O.veto, s1, *me, evil + 1, now=now())
        wrong = [(acct, 0, O.CANCEL + O.b32(evil) + O.b32(7))]         # the second root is not in the monitor's first lines
        raises(O.Refuse, "not the pending one", O.prepare, s1, *me, wrong, now=now(), pending=evil)
        for bad in (hex(evil)[2:], str(evil)):
            raises(O.Refuse, "is not a root", O.veto, s1, *me, bad, now=now())
        raises(O.Refuse, "pending already, to root " + hex(evil), O.recover, seed, new_signer("late"), led, *me, new_backup=3, now=now(), saved=O.THROWAWAY)
        O.prepare(s1, *me, pay, now=now(), pending=hex(evil))          # signed and not sent: a veto need not wait for it
        x = works("a veto while an earlier payment is open", O.veto, s1, *me, hex(evil), now=now())
        ok(abs(x.valid_until - now() - DAY) < 60 and x.op.call_gas == 300_000 and x.gas < 1_000_000, "a veto lives a day and asks for little gas")
        ok(x.op.data == O.V.cancel_data(O.b32(evil), O.b32(get("pendingBackupRoot"))), "both roots")
        ok(x.note == "", "an open payment cannot spoil a veto")
        ok(relay(x) == GOOD and get("pendingRoot") == 0 and get("vetoes") == 1, "vetoed")
        raises(O.Refuse, "no recovery is pending", O.veto, s1, *me, evil, now=now())
        s2 = new_signer("s2")
        unsaved(lambda new, **kw: O.rotate(s1, new, led, *me, now=now(), **kw), s2)
        raises(O.Refuse, "code is not the accepted", O.rotate, s1, s2, led, *me[:3], "00" * 32, now=now(), saved=save(s2))
        raises(O.Refuse, "lifetime", O.rotate, s1, s2, led, *me, now=now(), ttl=300, saved=save(s2))
        ok(s2.next == 0, "a refused rotation does not use the new key")
        raises(O.Refuse, "at least 30,000", O.rotate, s1, s2, led, *me, now=now(), call_gas=29_999, saved=save(s2))
        ok(s2.next == 0, "refused late, and still nothing signed with the new key")
        x = O.rotate(s1, s2, led, *me[:3], "0x" + code, now=now(), saved=save(s2))
        ok("same disk" in x.note and O.load(s1, x.leaf).note == x.note, "the warning is in the result")
        raises(O.Refuse, "not (yet)", O.adopt, s2, led, *me)
        ok(relay(x) == GOOD and O.adopt(s2, led, *me) == 1, "rotated")
        raises(O.Refuse, "not the account's everyday key", O.prepare, s1, *me, pay, now=now())
        ok(relay(O.prepare(s2, *me, pay, now=now())) == GOOD, "the new key pays")
        x = works("4337 on a leaf number of the last epoch", O.prepare, s2, *me, pay, now=now(), beneficiary=relayer)
        ok(x.leaf == x3.leaf and x.user_op[1] == (x.leaf << 64) | 1 and relay(x) == GOOD, "a leaf number that went through 4337 in the last epoch: sequence 1")

        # ---- 6. the signer's state is lost while another recovery of the thief runs: one reserved leaf does both
        t2 = new_signer("thief2")
        relay(O.recover(seed, t2, led, *me, new_backup=5, now=now(), saved=O.THROWAWAY))
        evil = get("pendingRoot")
        os.remove(os.path.join(tmp.name, "s2"))
        s2r = PQ.Signer.recover(s2.key, os.path.join(tmp.name, "s2r"), get("nonce"), s2.reserve, ledger=led, high_water=hw)
        raises(PQ.ReserveOnly, "", O.prepare, s2r, *me, pay, now=now(), pending=evil)
        raises(PQ.ReserveOnly, "", O.veto, s2r, *me, evil, now=now())
        s3 = new_signer("s3")
        s2r.used, kept, s2r.next, at = {**s2r.used, s2r.next: {"digest": None, "purpose": "rotate", "maxNonce": s2r.next}}, s2r.used, s2r.next + 1, s2r.next
        raises(O.Refuse, "a rotation alone", O._leaf, s2r, 0, "rescue", None)
        s2r.used, s2r.next = kept, at
        held = s2r.allocate("rescue")                              # died after taking the only leaf this signer may use
        ok(relay(O.rotate(s2r, s3, led, *me, now=now(), pending=hex(evil), first=pay, saved=save(s3))) == GOOD and last[held], "assets moved, veto and rotation from one reserved leaf")
        ok(get("pendingRoot") == 0 and get("vetoes") == 2 and O.adopt(s3, led, *me) == 2, "all three happened")

        # ---- 7. the third recovery is escalated: no veto, but the assets can leave
        t3 = new_signer("thief3")
        relay(O.recover(seed, t3, led, *me, new_backup=O.NO_BACKUP, now=now(), saved=O.THROWAWAY, escalate=True))
        evil = get("pendingRoot")
        raises(O.Refuse, "escalated", O.veto, s3, *me, evil, now=now())
        s4 = new_signer("s4x")
        raises(O.Refuse, "cannot stop it", O.rotate, s3, s4, led, *me, now=now(), pending=evil, saved=O.THROWAWAY)
        raises(O.Refuse, "cannot be vetoed", O.recover, seed, s4, led, *me, new_backup=7, now=now(), saved=O.THROWAWAY)
        ok(s4.next == 0, "the new key is untouched")
        ok(relay(O.prepare(s3, *me, [(SHOP, bal(acct), b"")], now=now(), pending=evil)) == GOOD and bal(acct) == 0, "everything moved out in time")

    if sys.argv[1] == "second":
        # ---- 8. a second account: everyday key lost for good, recovery with the backup key
        s4, s5 = new_signer("s4"), new_signer("s5")
        data, exp = O.deployment(CID, s4.key, B.derive(seed, 1)[1], verifier, 7 * DAY)
        rc = send(data, value=10**18)
        acct = rc["contractAddress"]
        A.rpc(url, "anvil_mine", [hex(80)])
        acc = (exp, acct, rc["transactionHash"], seed, 1, urls)
        me = (urls, CID, acct, O.accept(*acc))
        A_VERDICT, A.verdict = A.verdict, lambda *a: ([], [], {me[3]})     # the long check has just passed: only what comes after it
        raises(O.Refuse, "different code", O.accept, *acc, lambda u, m, q: "0x00" if u == urls[1] else A.rpc(u, m, q))
        A.verdict = A_VERDICT
        real = B.openssl_sign
        B.openssl_sign = lambda sk, msg: bytes(7856)
        raises(O.Refuse, "implementations disagree", O.accept, *acc)
        B.openssl_sign = real

        class Missing(RuntimeError):
            pass

        def absent():
            raise Missing("OpenSSL 3.5 or later is needed")
        had = {k: getattr(B, k) for k in ("need_openssl", "OpenSSLMissing") if hasattr(B, k)}
        B.need_openssl, B.OpenSSLMissing = absent, Missing
        raises(O.Refuse, "3.5", O.accept, *acc)
        raises(O.Refuse, "3.5", O.recover, seed, s5, led, *me, new_backup=2, now=now(), saved=O.THROWAWAY)
        del B.need_openssl, B.OpenSSLMissing
        vars(B).update(had)
        for days, warned in ((29, 1), (30, 0)):
            with warnings.catch_warnings(record=True) as w:
                warnings.simplefilter("always")
                O.deployment(CID, s4.key, bytes(32), verifier, days * DAY)
            ok(len([q for q in w if "never be changed" in str(q.message) and "87 days) and cannot be stopped" in str(q.message)]) == warned, f"a delay of {days} days")
        unsaved(lambda new, **kw: O.recover(seed, new, led, *me, new_backup=2, now=now(), **kw), s5)
        raises(O.Refuse, "is not saved", O.recover, seed, s5, led, *me, new_backup=O.NO_BACKUP, now=now())
        for off in (200, -200):
            raises(O.Refuse, "differ", O.recover, seed, s5, led, *me, new_backup=2, now=now() + off, saved=save(s5))
        for ttl in (359, 86_401, 3600.0):
            raises(O.Refuse, "lifetime", O.recover, seed, s5, led, *me, new_backup=2, now=now(), ttl=ttl, saved=save(s5))
        raises(TypeError, "new_backup", O.recover, seed, s5, led, *me, now=now())
        raises(O.Refuse, "below 32", O.recover, seed, s5, led, *me, new_backup=32, now=now(), saved=save(s5))
        raises(O.Refuse, "accepted one", O.recover, seed, s5, led, *me[:3], "00" * 32, new_backup=2, now=now(), saved=save(s5))
        raises(O.Refuse, "3 to 90 days", O.deployment, CID, s4.key, bytes(32), verifier, 3 * DAY - 1)
        raises(O.Refuse, "3 to 90 days", O.deployment, CID, s4.key, bytes(32), verifier, 90 * DAY + 1)
        raises(O.Refuse, "accepted one", O.adopt, s4, led, *me[:3], "00" * 32)
        raises(O.Refuse, "wrong chain", O.adopt, s4, led, urls, 56, *me[2:])
        raises(O.Refuse, "wrong chain", O.recover, seed, s5, led, urls, 56, *me[2:], new_backup=2, now=now(), saved=save(s5))
        ok(s4.binding is None and s5.binding is None, "bound to no wrong chain")
        raises(O.Refuse, "above 1", O.recover, seed, s5, led, *me, new_backup=1, now=now(), saved=save(s5))
        O.MAX_INDEX, real = 4, O.MAX_INDEX                         # 4 indexes tried instead of 32, to save time
        raises(O.Refuse, "KEEP THE SEED", O.recover, os.urandom(32), s5, led, *me, new_backup=2, now=now(), saved=save(s5))
        O.MAX_INDEX = real
        ok(s5.next == 0, "no refusal used the new key")
        y = O.recover(seed, s5, led, *me, new_backup=2, now=now() - 100, saved=save(s5))
        ok(y.valid_until >= now() + 3600, "recover: a clock that is behind does not shorten the deadline")
        os.rename(save(s5)[0], s5.path + ".gone")
        raises(O.Refuse, "SAME signer", O.recover, seed, s5, led, *me, new_backup=2, now=now(), saved=(s5.path + ".key", WORDS))
        os.rename(s5.path + ".gone", s5.path + ".key")
        ok(O.recover(seed, s5, led, *me, new_backup=2, now=now(), saved=save(s5)).leaf is None, "asked again with the same signer")
        y = O.load(s5, None)
        ok(y.new_backup == 2 and "same disk" in y.note, "the index to write down is in the result")
        ok(relay(y) == GOOD, "recovery started, from the saved file")
        other = dataclasses.replace(y, expect=y.expect[:2] + [s4.key.root.hex() + y.expect[2][64:]])
        ok(O.landed(other, last[None], urls) == "not in this transaction", "a recovery to another key is not ours")
        raises(O.Refuse, "it is this one", O.recover, seed, s5, led, *me, new_backup=2, now=now(), saved=save(s5))
        ok(int(send(O.finalize_data(), acct)["status"], 16) == 0, "not before the delay")
        A.rpc(url, "evm_increaseTime", [7 * DAY])
        A.rpc(url, "anvil_mine", ["0x1"])
        ok(int(send(O.finalize_data(), acct)["status"], 16) == 1 and O.adopt(s5, led, *me) == 1, "final, adopted")
        ok(B.find_index(seed, verifier, O.b32(get("backupRoot"))) == 2, "the next backup key is in place")
        ok(relay(O.prepare(s5, *me, pay, now=now())) == GOOD, "the recovered account pays")

        # ---- 9. one wrong thing at a time
        A.rpc(url, "anvil_setCode", [NO_TOKEN, "0x60205ff3"])          # answers every call with one zero word
        def refuses(says, *a, kind=O.Refuse, lie=None, **kw):
            before = open(os.path.join(tmp.name, "s5"), "rb").read()

            def rpc(u, m, q):
                r = A.rpc(u, m, q)
                return lie(u, m, q, r) if lie else r
            raises(kind, says, O.prepare, s5, *(a or (*me, pay)), **{"now": now(), "rpc": rpc, **kw})
            ok(open(os.path.join(tmp.name, "s5"), "rb").read() == before, "signer untouched: " + says)

        def field(name, v, who=(0, 1)):
            sel = "0x" + O.F.sel(name + "()").hex()
            return lambda u, m, q, r: "0x" + O.b32(v).hex() if m == "eth_call" and q[0]["data"] == sel and u in [urls[i] for i in who] else r
        for says, name, v in (("leaf counter is 9", "nonce", 9), ("in epoch 7", "epoch", 7), ("everyday key", "root", 1), ("everyday key", "pubSeed", 1),
                              ("everyday key", "verifier", 1), ("height 9", "H", 9), ("is pending", "pendingRoot", 9)):
            refuses(says, lie=field(name, v))
            refuses("disagree on " + name, lie=field(name, v, (1,)))
            refuses("disagree on " + name, lie=field(name, v, (0,)))
        refuses("two RPCs", urls[:1], *me[1:], pay)
        refuses("not bound to this chain", urls, 56, *me[2:], pay)
        refuses("not the accepted one", *me[:3], "00" * 32, pay)
        refuses("no contract", urls, CID, SHOP, me[3], pay)
        twin = "0x" + "77" * 20                                        # shows the same contract and the same key, and is not ours
        raises(O.Refuse, "not bound to this chain", O.prepare, s5, urls, CID, twin, me[3], pay, now=now(),
               rpc=lambda u, m, q: A.rpc(u, m, json.loads(json.dumps(q).replace(twin, acct))))
        refuses("differ", now=now() + 200)
        refuses("differ", now=now() - 200)
        refuses("lifetime", ttl=359)
        refuses("lifetime", ttl=86_401)
        refuses("not an address", *me, [(None, 5, b"")])
        refuses("zero address", *me, [("0x" + "00" * 20, 5, b"")])
        refuses("mistyped", *me, pay + [("0x52908400098527886E0F7030069857D2E4169Ee7", 5, b"")])
        refuses("beneficiary is the zero", beneficiary="0x" + "00" * 20)
        refuses("beneficiary is mistyped", beneficiary="0x52908400098527886E0F7030069857D2E4169Ee7")
        refuses("wrong chain", lie=lambda u, m, q, r: "0x38" if m == "eth_chainId" else r)
        refuses("another EntryPoint", beneficiary=relayer, lie=field("entryPoint", 1))
        refuses("nothing to do", *me, [])
        refuses("is below", *me, [(SHOP, 10**19, b"")])
        refuses("has no code", *me, [(SHOP, 0, b"\1\2\3\4")])
        refuses("would fail", *me, [(REVERTER, 0, b"\1\2\3\4")])
        refuses("bytes", *me, [(SHOP, -1, b"")])
        refuses("callGas", call_gas=30_000_001)
        refuses("ceiling", beneficiary=relayer, lie=lambda u, m, q, r: hex(10**12) if m == "eth_gasPrice" else r)
        refuses("prefund", *me, [(SHOP, bal(acct), b"")], beneficiary=relayer)
        refuses("not the pending one", *me, [(acct, 0, O.CANCEL + bytes(64))])

        # one RPC alone says something worse: it is believed, or nobody is
        def only(i, method, change, match=lambda q: True):
            return lambda u, m, q, r: change(r) if u == urls[i] and m == method and match(q) else r
        ask = lambda sig: lambda q: q[0].get("data", "").startswith("0x" + O.F.sel(sig).hex())  # noqa: E731
        for i in (0, 1):
            refuses("is below", lie=only(i, "eth_getBalance", lambda r: "0x1"))
            for off in (200, -200):
                refuses("differ", lie=only(i, "eth_getBlockByNumber", lambda r: {**r, "timestamp": hex(int(r["timestamp"], 16) + off)}))
            refuses("has no code", *me, [(NO_TOKEN, 0, b"\1\2\3\4")], lie=only(i, "eth_getCode", lambda r: "0x", lambda q: q[0] == NO_TOKEN))
            refuses("ceiling", beneficiary=relayer, lie=only(i, "eth_gasPrice", lambda r: hex(10**12)))
            refuses("prefund", *me, [(SHOP, bal(acct), b"")], beneficiary=relayer,
                    lie=only(i, "eth_call", lambda r: hex(10**20), ask("balanceOf(address)")))
            refuses("sequence", beneficiary=relayer, lie=only(i, "eth_call", lambda r: hex(int(r, 16) + 1), ask("getNonce(address,uint192)")))
        for method in ("eth_gasPrice", "eth_estimateGas"):             # trouble after look(): still nothing spent
            for err, says in ((RuntimeError("rate limit"), "rate limit"), (urllib.error.URLError("down"), "leave this server out")):
                def breaks(r):
                    raise err
                refuses(says, beneficiary=relayer, lie=only(1, method, breaks))

        # new keys that cannot be installed
        rot = lambda new, **kw: O.rotate(s5, new, led, *me, now=now(), saved=O.THROWAWAY, **kw)  # noqa: E731
        used, popped = new_signer("used"), new_signer("popped")
        used.allocate("op")
        popped.sign(popped.allocate("pop"), b"\7" * 32)
        joint = PQ.Signer.new(PQ.WotsKey.generate(H, joint=True), os.path.join(tmp.name, "joint"), ledger=led, high_water=hw)
        at = s5.next
        for says, new in (("current key", s5), ("already been used", used), ("another step", popped), ("joint-salt", joint)):
            raises(O.Refuse, says, rot, new)
        ok(s5.next == at, "no leaf for them")
        raises(O.Refuse, "height", O.rotate, s5, PQ.Signer.new(PQ.WotsKey.generate(3), os.path.join(tmp.name, "s6"), ledger=led, high_water=hw), led, *me, now=now(), saved=O.THROWAWAY)

        refuses("answers false", *me, [(NO_TOKEN, 0, O.TOKEN[0] + bytes(64))])

        # an RPC that fails after the signature: the same signed bytes are checked again, no second leaf
        def dies(u, m, q):
            if m == "eth_call" and q[0].get("from") == O.ANYONE:
                raise OSError("connection reset")
            return A.rpc(u, m, q)
        at = s5.next
        e = raises(O.Unchecked, "connection reset", O.prepare, s5, *me, pay, now=now(), rpc=dies)
        null = lambda u, m, q: None if m == "eth_call" and q[0].get("from") == O.ANYONE else A.rpc(u, m, q)  # noqa: E731
        raises(O.Unchecked, "no usable answer", O.check, e.signed, urls, null)

        # one server is down. `third` is a third server; down(…) makes some of them silent, from their n-th request on
        third = L.relay(url)
        three, asked = urls + [third], []

        def down(*who, after=0, err=urllib.error.URLError("down")):
            asked.clear()

            def rpc(u, m, q):
                asked.append(u)
                if u in who and asked.count(u) > after:
                    raise err
                return A.rpc(u, m, q)
            return rpc
        blocks = set()                                                 # a block may arrive in the middle of a look: all from one, or the values do not fit

        def noted(u, m, q):
            if m in ("eth_call", "eth_getCode", "eth_getBalance"):
                blocks.add(q[1])
            return A.rpc(u, m, q)
        O.look(urls, acct, noted)
        ok(blocks == {A.rpc(url, "eth_blockNumber", [])}, f"one look reads one block: {blocks}")
        for err in (urllib.error.URLError("down"), TimeoutError("slow"), O.http.client.IncompleteRead(b""), json.JSONDecodeError("html", "<", 0)):
            for u in three:
                ok(O.look(three, acct, down(u, err=err))[0] == O.look(three, acct)[0] and asked.count(u) == 1, "one of three is down: asked once")
        ok(O._look(three, acct, down(url, after=4))[2] == three[1:] and asked.count(url) == 5, "half a look is thrown away")
        raises(O.Refuse, "at most one may be silent", O.look, three, acct, down(url, third))
        raises(O.Refuse, O._name(urls[1]) + ": URLError", O.look, urls, acct, down(urls[1]))
        raises(O.Refuse, "at most one may be silent", O.look, three + [L.relay(url)], acct, down(url, third))
        twice = [url, url + "/?again", urls[1], third]
        ok(O._look(twice, acct, down(*twice[:2]))[2] == three[1:] and asked.count(twice[1]) == 0, "one dead server with two URLs is one, and not asked twice")
        raises(O.Refuse, "two different servers", O.look, [url, url + "/?again", third], acct, down(third))
        raises(O.Refuse, "two different servers", O.look, [url, url + "/?again", urls[1]], acct, down(url + "/?again"))
        for u in three:                                                # two against one, a majority is no proof
            lie = lambda v, w, m, q: field("pendingRoot", 9, (0, 1))(urls[0], m, q, A.rpc(v, m, q)) if v == w else A.rpc(v, m, q)  # noqa: E731
            e2 = raises(O.Refuse, "disagree on pendingRoot", O.look, three, acct, lambda v, m, q: lie(v, u, m, q))
            ok(f"{O._name(u)}: 0x9" in str(e2), "it says who says what")
            raises(O.Refuse, "answers with an error", O.look, three, acct, down(u, err=RuntimeError("rate limit")))
            raises(O.Refuse, "answers with an error", O.look, three, acct, down(u, after=2, err=RuntimeError("rate limit")))
        raises(O.Refuse, "every RPC must answer", O.adopt, s5, led, three, *me[1:], down(third))
        ok(O.adopt(s5, led, three, *me[1:]) == 1, "adopt() when all answer")

        # the same for check(), without another leaf
        def says(answers):
            def rpc(u, m, q):
                v = answers.get(u)
                if isinstance(v, Exception):
                    raise v
                return v or A.rpc(u, m, q)
            return rpc
        off, no, reverted = urllib.error.URLError("down"), "0x" + "00" * 32, RuntimeError("execution reverted")
        for u in three:
            rest = [v for v in three if v != u]
            ok(O.check(e.signed, three, says({u: off})) is e.signed, "two of three say it works")
            raises(O.Unchecked, "down", O.check, e.signed, three, says({v: off for v in rest}))
            for bad in (no, reverted):
                raises(O.WouldFail, "would fail", O.check, e.signed, three, says({u: bad}))
                raises(O.WouldFail, "would fail", O.check, e.signed, three, says({u: bad, rest[0]: off, rest[1]: RuntimeError("busy")}))
            raises(O.Unchecked, "busy", O.check, e.signed, three, says({u: RuntimeError("busy")}))
            for odd in ("0x", "0x01", "0x" + "00" * 31 + "02", "0x" + "00" * 64):          # no word that says "it fails": sign nothing instead of it
                raises(O.Unchecked, "no usable answer", O.check, e.signed, three, says({u: odd}))
        raises(O.Unchecked, "down", O.check, e.signed, urls, says({url: off}))
        raises(O.Unchecked, "two RPCs", O.check, e.signed, [url, url + "/?again"])

        # what was signed is on the disk before anybody sees it: the file, its name, then the folder
        order, sync, move = [], O._full_fsync, os.replace
        O._full_fsync = lambda fd: (order.append("folder" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file"), sync(fd))
        os.replace = lambda a, b: (order.append("name"), move(a, b))
        O._keep(e.signed, s5)
        O._full_fsync, os.replace = sync, move
        ok(order == ["file", "name", "folder"], f"{order}")
        if sys.platform == "darwin":
            real = O.fcntl.fcntl
            for code_, fine in ((errno.ENOTSUP, True), (errno.EINVAL, True), (errno.EIO, False)):
                def refuses_full(fd, op, *a):
                    raise OSError(code_, "x")
                O.fcntl.fcntl = refuses_full
                try:
                    with open(os.path.join(tmp.name, "f"), "w") as f:
                        O._full_fsync(f.fileno()) if fine else raises(OSError, "x", O._full_fsync, f.fileno())
                finally:
                    O.fcntl.fcntl = real
        ok(relay(O.check(e.signed, urls)) == GOOD and s5.next == at + 1, "checked later, landed, one leaf")
        x, h = e.signed, last[e.signed.leaf]
        for u in three:
            rest = [v for v in three if v != u]
            ok(O.landed(x, h, three, down(u)) == "done" and asked.count(u) == 1, "landed: one of three is down")
            ok(O.landed(x, h, three, down(u, after=1)) == "done", "landed: down in the middle")
            ok(O.landed(x, h, three, down(*rest)) == "waiting", "landed: one alone proves nothing")
            raises(O.Refuse, "nobody knows yet", O.landed, x, h, three, down(u, err=RuntimeError("busy")))
        ok(O.landed(x, h, urls, down(url)) == "waiting", "landed: one of two is down")

        # a whole payment while one server is down: it is asked once and never again
        x = O.prepare(s5, three, *me[1:], pay, now=now() - 100, rpc=down(third))
        ok(x.valid_until >= now() + 600, "a clock that is behind does not shorten the deadline")
        ok(asked.count(third) == 1 and relay(x) == GOOD, "paid with one of three down")
        at = s5.next
        raises(O.Unchecked, "down", O.prepare, s5, three, *me[1:], pay, now=now(),
               rpc=lambda u, m, q: says({third: off, **({url: off} if m == "eth_call" and q[0].get("from") == O.ANYONE else {})})(u, m, q))
        ok(relay(O.check(O.load(s5, at), three)) == GOOD, "a second one goes down after the signature")

        # leaf L was taken by a call that died, L+1 has landed since: L comes back and must be passed over
        gone, nxt = s5.allocate("op"), s5.allocate("op")
        ok(relay(O.prepare(s5, *me, pay, now=now())) == GOOD and get("nonce") == nxt + 1, "a later leaf has landed")
        with s5._locked():
            s5._unclaimed_write({str(gone): ["op", gone]})
        x = works("a handed-back leaf", O.prepare, s5, *me, pay, now=now(), beneficiary=relayer)
        ok(x.leaf == nxt + 1 and relay(x) == GOOD, "a handed-back leaf below the account's counter is not used")

        # the veto's defaults fit the caps of ERC-4337 too
        relay(O.recover(seed, new_signer("thief"), led, *me, new_backup=3, now=now(), saved=O.THROWAWAY))
        x = O.veto(s5, *me, hex(get("pendingRoot")), now=now(), beneficiary=relayer)
        ok(relay(x) == GOOD and get("pendingRoot") == 0, "vetoed through 4337")
    if THIRD:
        # ---- 10. the program dies at every point, and leaves that an interrupted call took for something else
        s1 = new_signer("s1")
        rc = send(O.deployment(CID, s1.key, B.derive(seed, 0)[1], verifier, 7 * DAY)[0], value=50 * 10**18)
        acct = rc["contractAddress"]
        A.rpc(url, "anvil_mine", [hex(80)])
        me = (urls, CID, acct, get("codeHash"))
        O.adopt(s1, led, *me)
        ok(relay(O.prepare(s1, *me, pay, now=now())) == GOOD, "payment")

        def dies(where, name, f, *a, nth=1, **kw):
            """f(…) when the nth call of where.name never comes back."""
            real, seen = getattr(where, name), []

            def dead(*b, **k):
                seen.append(1)
                if len(seen) == nth:
                    raise KeyboardInterrupt
                return real(*b, **k)
            setattr(where, name, dead)
            try:
                f(*a, **kw)
            except KeyboardInterrupt:
                return
            except O.Refuse as e:
                ok(False, f"{name} was not reached: {e}")
            finally:
                delattr(where, name) if isinstance(where, PQ.Signer) else setattr(where, name, real)
            ok(False, f"{name} was not reached")

        # two programs, one idle leaf: one signs, the other is told; and what is on disk is what was signed
        lost, got = s1.allocate("op"), []
        gate = threading.Barrier(2)

        def one(to):
            mine = PQ.Signer(s1.key, s1.path, high_water=hw)
            real = mine.sign
            mine.sign = lambda *a, **kw: (time.sleep(0.5), real(*a, **kw))[1]
            gate.wait()
            try:
                got.append(O.prepare(mine, *me, [(to, 1, b"")], now=now()))
            except Exception as e:  # noqa: BLE001
                got.append(e)
        ts = [threading.Thread(target=one, args=(to,)) for to in (SHOP, NO_TOKEN)]
        [t.start() for t in ts], [t.join() for t in ts]
        won, told = sorted(got, key=lambda g: isinstance(g, Exception))
        ok(isinstance(won, O.Signed) and isinstance(told, O.Refuse) and won.leaf == lost, f"two programs, one leaf: {told!r}")
        ok(O.load(s1, lost).data == won.data and relay(won) == GOOD, "the file holds what the leaf signed")

        homes = 0

        def restored(take=None):
            """The signer's state is lost: a copy of the folder, one Signer.recover() there, and perhaps its leaf taken."""
            global homes, home, hled, hhw
            homes += 1
            home = os.path.join(tmp.name, f"home{homes}")
            shutil.copytree(tmp.name, home, ignore=shutil.ignore_patterns("home*"))
            os.remove(os.path.join(home, "s1"))
            hled, hhw = PQ.KeyLedger(os.path.join(home, "ledger")), PQ.FileHighWater(os.path.join(home, "mark"))
            sg = PQ.Signer.recover(s1.key, os.path.join(home, "s1r"), get("nonce"), s1.reserve, ledger=hled, high_water=hhw)
            if take:
                ok(sg.allocate(take) == sg.first_reserved, "the leaf is taken")
            return sg, PQ.Signer.new(PQ.WotsKey.generate(H), os.path.join(home, "new"), ledger=hled, high_water=hhw)

        def again(sg):
            return PQ.Signer(sg.key, sg.path, high_water=hhw)              # as a new process opens it

        def rot(sg, new, **kw):
            return O.rotate(sg, new, hled, *me, now=now(), saved=O.THROWAWAY, **kw)

        for via in ({}, {"beneficiary": relayer}):                     # one reserved leaf, the program dies on it
            sg, new = restored()
            leaf = sg.first_reserved
            dies(O, "_store", rot, sg, new, first=pay, **via)              # before the plan is on the disk
            sg = again(sg)
            ok(sg.used[leaf]["digest"] is None, "no plan, no signature")
            dies(sg, "sign", rot, sg, new, first=pay, **via)
            sg = again(sg)
            raises(O.Refuse, "has signed nothing", O.load, sg, leaf)
            ok(sg.used[leaf]["digest"] is None, "load() does not sign what was never signed")
            dies(sg, "_release", rot, sg, new, first=pay, **via)           # the digest is recorded, no signature came out
            sg = again(sg)
            digest = sg.used[leaf]["digest"]
            ok(digest is not None, "recorded")
            a = works("load() after a death while signing", O.load, sg, leaf)
            ok(a.leaf == leaf and sg.used[leaf]["digest"] == digest and O.check(a, urls) is a, "the recorded operation, and it works")

            sg, new = restored()
            dies(O, "_keep", rot, sg, new, first=pay, **via)               # signed, and the result never reached the disk
            sg = again(sg)
            digest, plan = sg.used[leaf]["digest"], O._stored(sg, leaf)
            for kw in ({"replaces": leaf}, {"also": True}):
                raises(PQ.LeafReuse, "", rot, sg, new, first=pay, **kw, **via)
            raises(O.Refuse, f"load(signer, {leaf})", rot, sg, new, first=pay * 2, **via)
            O._store(sg, leaf, {**plan, "plan": {**plan["plan"], "until": plan["plan"]["until"] + 1}})
            raises(O.Refuse, "something else", O.load, sg, leaf)
            O._store(sg, leaf, plan)
            b = works("the same call again", rot, sg, new, first=pay, **via)
            ok(b.leaf == leaf and b.reserved and again(sg).used[leaf]["digest"] == digest and O.load(sg, leaf).data == b.data, "finished: same leaf, same digest, on disk")
            O._store(sg, leaf, plan)
            c = O.load(again(sg), leaf)
            ok((c.data, c.to, c.gas, c.expect, c.valid_until) == (b.data, b.to, b.gas, b.expect, b.valid_until), "load() finishes it too, to the same bytes")
            snap = A.rpc(url, "evm_snapshot", [])
            ok(relay(c) == GOOD and get("epoch") == 1, "and it lands")
            A.rpc(url, "evm_revert", [snap])

        # every purpose an idle reserved leaf can have, against everything its owner may need now
        open_ = O.rotate(s1, new_signer("given-up"), led, *me, now=now(), saved=O.THROWAWAY)     # signed, somebody may have it
        for stage in ("quiet", "pending", "escalated"):
            if stage != "quiet":
                thief = new_signer("thief-" + stage)
                start = lambda: O.recover(seed, thief, led, *me, new_backup=3, now=now(), saved=O.THROWAWAY, escalate=True)  # noqa: E731
                if stage == "pending":                                     # recover() dies at each point; the same signer goes on
                    for where, name, nth in ((None, "bind", 1), (B, "sign_checked", 1), (B, "sign_checked", 2), (O, "_pop", 1), (None, "allocate", 1),
                                             (None, "sign", 1), (None, "_release", 1), (O, "_store", 1), (O, "check", 1)):
                        dies(where or thief, name, start, nth=nth)
                        ok(set(thief.used) <= {0}, "one leaf of the new key at most")
                        thief = PQ.Signer(thief.key, thief.path, high_water=hw)
                    ok(relay(O.load(thief, None)) == GOOD, "recovery: nothing was lost, the file has it")
                else:
                    relay(start())
            evil = get("pendingRoot")
            ok(bool(get("escalated")) == (stage == "escalated") and bool(evil) == (stage != "quiet"), "stage " + stage)
            if stage == "pending":                                         # planned on a quiet day, finished on another
                sg, new, hled, hhw = early
                sg = again(sg)
                e = raises(O.Refuse, f"load(signer, {sg.next - 1})", rot, sg, new, pending=evil, first=pay)
                ok("STILL PENDING" in str(e) and "veto() with the new key" in str(e), "the refusal says what the stored rotation does not do")
                plan = O._stored(sg, sg.next - 1)
                ok("cancels no recovery" in O.load(sg, sg.next - 1).note, "load() asks no server, and says so")
                O._store(sg, sg.next - 1, plan)
                ok("STILL PENDING" in works("the same call, now with pending=", rot, sg, new, pending=evil).note, "the note is of today")
            for take in (None, "rotate", "rescue"):
                for first in ([], pay):
                    what = f"{stage}, leaf taken for {take}, first={bool(first)}"
                    sg, new = restored(take)
                    if take:                                               # it signs neither a payment nor a bare veto, and says what it does
                        for f, a in ((O.prepare, (pay,)), *(((O.veto, (evil,)),) if stage == "pending" else ())):
                            raises(O.Refuse, "call rotate()", f, sg, *me, *a, now=now(), **({"pending": evil} if f is O.prepare else {}))
                    if take == "rotate" and first:
                        raises(O.Refuse, "without first=", rot, sg, new, pending=evil, first=first)
                        first = []                                         # the way out that the message names
                    elif stage == "escalated" and take != "rotate" and not first:
                        raises(O.Refuse, "cannot stop it", rot, sg, new, pending=evil)
                        first = pay
                    elif take == "rotate" and evil:                        # it dies once more, this time after the signature
                        dies(O, "_keep", rot, sg, new, pending=evil)
                        sg = again(sg)
                        ok(sg.used[sg.next - 1]["digest"] is not None, "signed, not stored")
                    ok(new.next == (0 if sg.used.get(sg.next - 1, {}).get("digest") is None else 1), "untouched: " + what)
                    snap, had = A.rpc(url, "evm_snapshot", []), bal(SHOP)
                    x = works(what, rot, sg, new, pending=evil, first=first)
                    ok(relay(x) == GOOD and bal(SHOP) == had + 10**17 * len(first) and O.adopt(new, hled, *me) == 1, "landed: " + what)
                    left = stage == "escalated" or (stage == "pending" and take == "rotate")
                    ok(bool(get("pendingRoot")) == left and ("STILL PENDING" in x.note) == (take == "rotate" and left), "the note is right: " + what)
                    if take == "rotate" and left:                          # what the note says, done
                        ok(("veto() with the new key" in x.note) == (stage == "pending"), x.note)
                        y = O.veto(new, *me, evil, now=now()) if stage == "pending" else O.prepare(new, *me, [(SHOP, bal(acct), b"")], now=now(), pending=evil)
                        ok(relay(y) == GOOD and (get("pendingRoot") == 0 if stage == "pending" else bal(acct) == 0), "and it helps: " + what)
                    A.rpc(url, "evm_revert", [snap])
            if stage == "quiet":
                sg, new = restored()
                dies(O, "_keep", rot, sg, new, ttl=DAY)
                early = sg, new, hled, hhw
            if stage == "pending":
                real, PQ.verify = PQ.verify, lambda *a, **kw: False         # the signature comes out wrong: the leaf is burned
                raises(PQ.SignatureFault, "burned", O.veto, s1, *me, evil, now=now())
                PQ.verify = real
                x = works("the veto again after a burned leaf", O.veto, s1, *me, evil, now=now())
                ok(s1.used[x.leaf - 1].get("burned"), "on the next leaf")
                ok(f"Leaf {open_.leaf} signed a rotation" in x.note and O.load(s1, x.leaf).note == x.note, "a veto that an open rotation can spoil says so")
                snap = A.rpc(url, "evm_snapshot", [])
                ok(relay(open_) == GOOD, "somebody relays the rotation first")
                raises(O.WouldFail, "would fail", O.check, x, urls)
                A.rpc(url, "evm_revert", [snap])
                ok(relay(x) == GOOD, "first veto")
                relay(O.recover(seed, new_signer("thief-again"), led, *me, new_backup=3, now=now(), saved=O.THROWAWAY))
                O.rotate(s1, new_signer("given-up-2"), led, *me, now=now(), pending=get("pendingRoot"), saved=O.THROWAWAY)
                x = O.veto(s1, *me, get("pendingRoot"), now=now())
                ok("is not needed" in x.note and "NEW key" not in x.note, "the open rotation cancels this recovery itself")
                ok(relay(x) == GOOD, "second veto")

        # a normal signer whose last reserved leaf was taken to replace another one, or beside it
        s1.used = {**s1.used, 14: {"digest": "aa", "purpose": "rotate", "maxNonce": 14}, 15: {"digest": None, "purpose": "rotate", "maxNonce": 14}}
        s1.next = 16
        raises(O.Refuse, "give replaces=14", O._leaf, s1, 5, "rotate", None)
        ok(O._leaf(s1, 5, "rotate", 14) == (15, 14), "as it says")
        s1.used[15]["maxNonce"] = 15
        raises(O.Refuse, "also=True and no replaces=", O._leaf, s1, 5, "rotate", 14)
        ok(O._leaf(s1, 5, "rotate", None) == (15, 15), "as it says")
    if sys.argv[1] == "fourth":
        # ---- 11. a thief has the everyday key: the one last rotation (SIGNER-SPEC 5.1a)
        s1 = new_signer("s1")
        rc = send(O.deployment(CID, s1.key, B.derive(seed, 0)[1], verifier, 7 * DAY)[0], value=50 * 10**18)
        acct, since = rc["contractAddress"], int(rc["blockNumber"], 16)
        A.rpc(url, "anvil_mine", [hex(80)])
        me = (urls, CID, acct, get("codeHash"))
        O.adopt(s1, led, *me)
        ok(relay(O.prepare(s1, *me, pay, now=now())) == GOOD, "payment")
        TOP, EVIL, homes = 2**H - 1, "0x" + "66" * 20, 0
        raises(O.Refuse, "nobody else has used the key", O.last_rotation, s1, new_signer("calm"), led, *me, saved=O.THROWAWAY, denied=[], now=now(), since=since)
        ok(O.foreign(s1, urls, since=since) == [] and s1.next == 1, "nothing foreign on a calm day")

        def steal(leaf, to=EVIL, value=10**16, data=b""):
            """The thief has the bare key, needs no state file, and signs on any leaf he likes."""
            op = V.ExecOp(CID, acct, get("epoch"), leaf, now() + 3600, to, value, 3_000_000, data, max_nonce=leaf)
            m = op.digest()
            return send(op.calldata(V.wots_proof(*s1.key.sign_salted(leaf, m, s1.key.grind(m)[0]))), acct)

        def owner():
            """The owner's original folder, a fresh copy for each story (the chain goes back with it), and a new key."""
            global homes, hled, hhw
            homes += 1
            home = os.path.join(tmp.name, f"home{homes}")
            shutil.copytree(tmp.name, home, ignore=shutil.ignore_patterns("home*"))
            hled, hhw = PQ.KeyLedger(os.path.join(home, "ledger")), PQ.FileHighWater(os.path.join(home, "mark"))
            return PQ.Signer(s1.key, os.path.join(home, "s1"), high_water=hhw), \
                PQ.Signer.new(PQ.WotsKey.generate(H), os.path.join(home, "new"), ledger=hled, high_water=hhw)

        def last_(sg, new, denied=None, **kw):
            denied = O.foreign(sg, urls, since=since) if denied is None else denied
            return O.last_rotation(sg, new, hled, *me, **{"saved": O.THROWAWAY, "now": now(), "since": since, "denied": denied, **kw})

        def disk(sg):
            return [open(q, "rb").read() for q in (sg.path, hled.path, hhw.path)]

        def finished(sg, new, x):
            """Nothing signs with the old key again, and asking again gives the same bytes."""
            shut = O.Folder(sg.key, sg.path, hhw)
            ok(x.leaf == TOP and x.op is None and x.data == last_(shut, new, []).data == last_(sg, new, []).data, "a repeat: the same bytes")
            had = disk(sg)
            last_(shut, new, [])
            ok(disk(sg) == had and hled.retired(sg.key), "a repeat writes nothing; the key is retired")
            raises(O.Refuse, "another key", last_, shut, PQ.Signer.new(PQ.WotsKey.generate(H), new.path + "2", ledger=hled, high_water=hhw), [])
            for path in (sg.path, sg.path + O.LAST):
                raises(PQ.StateLost, "", PQ.Signer, sg.key, path, high_water=hhw)
            raises(PQ.KeyReuse, "retired", PQ.Signer.recover, sg.key, sg.path + "r", TOP, sg.reserve, ledger=hled, high_water=hhw)
            for f, a in ((O.prepare, (pay,)), (O.veto, (1,))):
                raises((PQ.StateLost, O.Refuse), "", f, sg, *me, *a, now=now())
            raises(PQ.StateLost, "", O.rotate, sg, new, hled, *me, now=now(), saved=O.THROWAWAY)

        def dies(where, name, f, *a, nth=1, **kw):
            real, seen = getattr(where, name), []

            def dead(*b, **k):
                seen.append(1)
                if len(seen) == nth:
                    raise KeyboardInterrupt
                return real(*b, **k)
            setattr(where, name, dead)
            try:
                f(*a, **kw)
            except KeyboardInterrupt:
                return
            except O.Refuse as e:
                ok(False, f"{name} was not reached: {e}")
            finally:
                setattr(where, name, real)
            ok(False, f"{name} was not reached")

        def thief_pays_by_4337():
            home = os.path.join(tmp.name, f"home-thief{homes}")
            shutil.copytree(tmp.name, home, ignore=shutil.ignore_patterns("home*"))
            t = PQ.Signer(s1.key, os.path.join(home, "s1"), high_water=PQ.FileHighWater(os.path.join(home, "mark")))
            relay(O.prepare(t, *me, [(EVIL, 7, b"")], now=now(), beneficiary=relayer))

        base = A.rpc(url, "evm_snapshot", [])

        def story():
            """Back to the calm chain."""
            global base
            A.rpc(url, "evm_revert", [base])
            base = A.rpc(url, "evm_snapshot", [])
            return owner()

        # what the thief did, in every way he can: one leaf, a jump over many, all ordinary leaves, a reserved one, ERC-4337
        multi = O.MULTI + O.encode([O.CALLS_T], [[(EVIL, 5, b"")]])
        for what, acts, want in (("one leaf", lambda: steal(1), [(1, EVIL, 10**16)]), ("all ordinary leaves", lambda: [steal(1), steal(2), steal(13)],
                                 [(1, EVIL, 10**16), (2, EVIL, 10**16), (13, EVIL, 10**16)]),
                                 ("a reserved leaf", lambda: steal(14, acct, 0, multi), [(14, acct.lower(), 0)]), ("ERC-4337", thief_pays_by_4337, [(1, EVIL, 7)])):
            sg, new = story()
            acts()
            ops = works("foreign(): " + what, O.foreign, sg, urls, since=since, step=7)
            ok([x[:3] for x in ops] == want and all(len(x.tx) == 66 for x in ops), f"listed: {what}: {ops}")
            had = disk(sg)
            raises(O.Refuse, "state is behind the chain", O.rotate, sg, new, hled, *me, now=now(), saved=O.THROWAWAY)
            for bad in ([], ops[:-1], ops + [ops[0]], [ops[0]._replace(value=1), *ops[1:]], [ops[0]._replace(tx="0x"), *ops[1:]], [1], [x.leaf for x in ops]):
                raises(O.Refuse, "must name exactly", last_, sg, new, bad)
            ok(disk(sg) == had and new.next == 0, "refused: nothing written")
            x = works(what, last_, sg, new, [list(q) for q in ops])
            d = x.data
            op = O.decode(["uint256", "uint256", "uint256", "address", "uint256", "uint256", "bytes", "bytes"], d[4:])
            ok(op[0] == op[2] == TOP and op[3] == acct.lower() and op[4] == 0 and op[6][:4] == V.rotate_data(V.Key.wots(new.key), b"")[:4]
               and abs(op[1] - now() - DAY) < 100, "a bare rotate(), value 0, maxNonce = the top leaf, 24 hours")
            finished(sg, new, x)
            if what != "a reserved leaf":
                steal(14, acct, 0, multi)                                  # he goes on while ours is on its way
            ok(relay(x) == GOOD and O.adopt(new, hled, *me) == 1, "it lands: " + what)
            ok(steal(TOP)["status"] == "0x0" and relay(O.prepare(new, *me, pay, now=now())) == GOOD, "the thief is out, the new key pays")

        # the epoch after a rotation: older operations are not this epoch's; a late since= is told
        sg, new = story()
        relay(O.rotate(sg, new, hled, *me, now=now(), saved=O.THROWAWAY, beneficiary=relayer))
        O.adopt(new, hled, *me)
        new.allocate("op"), new.allocate("op")                             # leaf 1 stays unsigned; the old key's leaf 1 did the rotation
        ok(relay(O.prepare(new, *me, pay, now=now())) == GOOD and get("nonce") == 3, "the new key pays on leaf 2")
        ok(O.foreign(new, urls, since=since) == [], "a rotation through ERC-4337 is of the epoch before")
        late = int(A.rpc(url, "eth_blockNumber", []), 16)                  # after the rotation and one payment: the next one alone looks complete
        ok(relay(O.prepare(new, *me, pay, now=now())) == GOOD, "another payment")
        raises(O.Refuse, "shows no start of epoch 1", O.foreign, new, urls, since=late)
        sg, new = story()                                                  # a payment and the rotation in one block
        y = O.prepare(sg, *me, pay, now=now(), beneficiary=relayer)
        x = O.rotate(sg, new, hled, *me, now=now(), saved=O.THROWAWAY, also=True)
        A.rpc(url, "evm_setAutomine", [False])
        hs = [A.rpc(url, "eth_sendTransaction", [{"from": relayer, "to": q.to, "data": "0x" + q.data.hex(), "gas": hex(q.gas)}]) for q in (y, x)]
        A.rpc(url, "evm_mine", []), A.rpc(url, "evm_setAutomine", [True])
        ok(len({A.rpc(url, "eth_getTransactionReceipt", [h])["blockNumber"] for h in hs}) == 1 and O.adopt(new, hled, *me) == 1, "one block, both done")
        new.allocate("op"), new.allocate("op")
        ok(relay(O.prepare(new, *me, pay, now=now())) == GOOD and O.foreign(new, urls, since=since) == [], "a payment before the rotation, in its block")
        sg, new = story()
        steal(1)
        A.rpc(url, "anvil_mine", ["0x5"])
        raises(O.Refuse, "the account was there before", O.foreign, sg, urls, since=since + 1)
        ok(len(O.foreign(sg, urls, since=0)) == 1, "0 needs no proof")
        raises(O.Refuse, "history is incomplete", O.foreign, sg, urls, since=since, rpc=lambda u, m, q: [] if m == "eth_getLogs" else A.rpc(u, m, q))

        def hides(u, m, q):
            r = A.rpc(u, m, q)
            return r[:-1] if m == "eth_getLogs" and u == urls[1] else r
        e = raises(O.Refuse, "disagree on what", O.foreign, sg, urls, since=since, rpc=hides)
        ok(O._name(urls[1]) + " shows 1 operations" in str(e) and O._name(url) + " shows 2" in str(e) and "leave it out" in str(e), f"who shows what: {e}")

        def silent(u, m, q):
            if m == "eth_getLogs" and u == urls[1]:
                raise urllib.error.URLError("down")
            return A.rpc(u, m, q)
        raises(O.Refuse, "two different servers", O.foreign, sg, urls, since=since, rpc=silent)

        # conditions, one at a time: nothing is written
        sg, new = story()
        steal(1)
        ops = O.foreign(sg, urls, since=since)
        had = disk(sg)
        raises(O.Refuse, "is not saved", last_, sg, new, ops, saved=None)
        raises(O.Refuse, "accepted one", O.last_rotation, sg, new, hled, *me[:3], "00" * 32, saved=O.THROWAWAY, denied=ops, now=now(), since=since)
        raises(O.Refuse, "differ", last_, sg, new, ops, now=now() - 1000)
        raises(O.Refuse, "current key", last_, sg, sg, ops)
        used = PQ.Signer.new(PQ.WotsKey.generate(H), new.path + "-used", ledger=hled, high_water=hhw)
        used.allocate("op")
        had = disk(sg)
        raises(O.Refuse, "already been used", last_, sg, used, ops)
        raises(O.Refuse, "give the signer itself", last_, O.Folder(sg.key, sg.path, hhw), new, ops)
        raises(O.Refuse, "local test chain only", O.last_rotation, sg, new, hled, urls, 56, *me[2:], saved=O.THROWAWAY, denied=ops, now=now(), since=since)
        raises(O.Refuse, "do not fit each other", O.last_rotation, sg, new, PQ.KeyLedger.create(new.path + "-ledger"), *me, saved=O.THROWAWAY, denied=ops, now=now(), since=since)
        ok(disk(sg) == had, "refused: nothing written")
        old = O.Folder(sg.key, sg.path + "-copy", hhw)                      # a copy, and the original goes on
        shutil.copy(sg.path, old.path)
        copy = PQ.Signer(sg.key, old.path, high_water=hhw)
        sg.allocate("op")
        raises(O.Refuse, "not the current one", last_, copy, new, ops)

        sg, new = story()                                                  # it was restored before
        r = PQ.Signer.recover(sg.key, sg.path + "r", get("nonce"), sg.reserve, ledger=hled, high_water=hhw)
        steal(14, acct, 0, multi)
        raises(O.Refuse, "restored with Signer.recover() before", last_, r, new)

        sg, new = story()                                                  # the top leaf, on the chain and in the owner's own books
        steal(TOP, acct, 0, multi)
        raises(O.Refuse, "was used on the chain", last_, sg, new)
        sg, new = story()
        while sg.next <= TOP:
            sg.allocate("op" if sg.next < 14 else "rotate")
        raises(O.Refuse, "handed out before", last_, sg, new, [])

        sg, new = story()                                                  # the thief was faster
        steal(1)
        x = last_(sg, new)
        thiefs = new_signer(f"thiefs{homes}")
        k = V.Key.wots(thiefs.key)
        turn = V.rotate_data(k, O._pop(thiefs, V.pop_digest(CID, acct, V.POP_ROTATE, 1, k)))
        ok(steal(2, acct, 0, turn)["status"] == "0x1" and get("epoch") == 1, "the thief rotates while ours is on its way")
        e = raises(O.WouldFail, "recovery with the backup key now", last_, sg, new, [])
        ok(e.signed and e.signed.data == x.data and relay(x)[0] == 0, "ours is dead, and still the same bytes")
        sg, new = story()
        steal(1), steal(2, acct, 0, turn)
        raises(O.Refuse, "changed the key already", last_, sg, new, [])

        for times in (1, 2):                                               # somebody made the .last state by hand, with a lower leaf or the top one
            sg, new = story()
            steal(1)
            ops = O.foreign(sg, urls, since=since)
            for i in range(times):
                hand = PQ.Signer.recover(sg.key, sg.path + (O.LAST if i == times - 1 else ".x"), get("nonce"), sg.reserve, ledger=hled, high_water=hhw)
            for denied in ([], ops):
                raises(O.Refuse, "not the state of the top leaf" if times == 1 else "was not made by last_rotation", last_, O.Folder(sg.key, sg.path, hhw), new, denied)
            ok(not PQ.Signer(hand.key, hand.path, high_water=hhw).used and new.next == 0, "nothing signed")

        # the call inside fails: the old key is dead for both
        sg, new = story()
        steal(1)
        real, O.SELF_GAS = O.SELF_GAS, PQ.MIN_ROTATE_GAS
        e = raises(O.WouldFail, "recovery with the backup key now", last_, sg, new)
        O.SELF_GAS = real
        ok(relay(e.signed)[2] == "FAILED INSIDE" and get("epoch") == 0 and get("nonce") == TOP + 1, "failed inside")
        ok(all(steal(leaf)["status"] == "0x0" for leaf in (2, 14, TOP)), "the thief cannot pay any more")
        ok(relay(O.recover(seed, new_signer(f"after{homes}"), led, *me, new_backup=1, now=now(), saved=O.THROWAWAY)) == GOOD, "the backup key can")

        # too late: it expires, and is never signed again
        sg, new = story()
        steal(1)
        x = last_(sg, new)
        A.rpc(url, "evm_increaseTime", [DAY + 60]), A.rpc(url, "anvil_mine", ["0x1"])
        ok(raises(O.WouldFail, "recovery with the backup key now", last_, sg, new, []).signed.data == x.data, "expired: the same bytes")

        # a recovery that is not the owner's: the new key acts against it
        for escalated in (False, True):
            sg, new = story()
            if escalated:                                                  # two vetoes by the owner, then the third cannot be vetoed
                for i in range(2):
                    relay(O.recover(seed, new_signer(f"evil{homes}-{i}"), led, *me, new_backup=3, now=now(), saved=O.THROWAWAY))
                    relay(O.veto(sg, *me, get("pendingRoot"), now=now()))
            steal(sg.next)
            relay(O.recover(seed, new_signer(f"evil{homes}"), led, *me, new_backup=3, now=now(), saved=O.THROWAWAY, escalate=True))
            evil = get("pendingRoot")
            ok(bool(get("escalated")) == escalated, "the third one is escalated")
            x = last_(sg, new)
            ok("STILL PENDING" in x.note and "if it is not yours" in x.note and ("cannot be vetoed" in x.note) == escalated, "the note says what comes next")
            ok(relay(x) == GOOD and O.adopt(new, hled, *me) == 1 and get("pendingRoot") == evil, "landed, and the recovery is still there")
            y = O.prepare(new, *me, [(SHOP, bal(acct), b"")], now=now(), pending=evil) if escalated else O.veto(new, *me, evil, now=now())
            ok(relay(y) == GOOD and (bal(acct) == 0 if escalated else get("pendingRoot") == 0), "the new key acts")

        sg, new = story()                                                  # the note is of the last call, not of the first
        steal(1)
        x = last_(sg, new)
        ok("PENDING" not in x.note and "take back what the thief approved" in x.note, "nothing is pending yet")
        relay(O.recover(seed, new_signer(f"evil{homes}"), led, *me, new_backup=3, now=now(), saved=O.THROWAWAY))
        y = last_(sg, new, [])
        ok("STILL PENDING" in y.note and y.data == x.data and y.note.count("take back") == 1, "asked again: a recovery has appeared")

        def deaf(u, m, q):
            if m == "eth_getBlockByNumber":
                raise RuntimeError("busy")
            return A.rpc(u, m, q)
        ok("could not be seen just now" in last_(sg, new, [], rpc=deaf).note, "the bytes come even if nobody can look")

        # the program dies at every step; a new process goes on, and the top leaf signs one message
        real_sign, digests = PQ.WotsKey.sign_salted, set()

        def noted(key, leaf, m, salt):
            if key.root == s1.key.root and leaf == TOP:
                digests.add(m)
            return real_sign(key, leaf, m, salt)
        for where, name, nth, lost in ((PQ.KeyLedger, "start_recovery", 1, 0), (PQ.Signer, "recover", 1, 0), (PQ.KeyLedger, "start_recovery", 2, 0),
                                       (PQ.Signer, "_create", 1, 1), (PQ.FileHighWater, "cas", 1, 0), (O, "_signed", 1, 0), (PQ.Signer, "allocate", 1, 0),
                                       (O, "_pop", 1, 0), (O, "_store", 1, 0), (O, "_finish", 1, 0), (PQ.Signer, "_release", 2, 0), (O, "_keep", 1, 0),
                                       (PQ.KeyLedger, "retire", 1, 0), (PQ.KeyLedger, "find", 1, 0), (O, "check", 1, 0)):
            sg, new = story()
            steal(1)
            ops = O.foreign(sg, urls, since=since)
            digests.clear()
            PQ.WotsKey.sign_salted = noted
            was = PQ.Signer.__dict__.get(name) if where is PQ.Signer else None
            dies(where, name, last_, sg, new, ops, nth=nth)
            if was is not None:
                setattr(PQ.Signer, name, was)                              # a classmethod goes back as one
            what = f"died at {name} {nth}"
            if os.path.exists(sg.path + O.LAST) and not hled.retired(sg.key):
                one = PQ.Signer(sg.key, sg.path + O.LAST, high_water=hhw) if hhw.get(PQ.KeyLedger.fingerprint(sg.key))["mac"] != PQ.RETIRED_MAC else None
                if one:
                    for f, a in ((O.prepare, (pay,)), (O.veto, (1,))):
                        raises(O.Refuse, "one last rotation", f, one, *me, *a, now=now())
            if name == "find":
                ok(hhw.get(PQ.KeyLedger.fingerprint(sg.key))["mac"] == PQ.RETIRED_MAC and not hled.retired(sg.key), "half retired")
            new = PQ.Signer(new.key, new.path, high_water=hhw)
            try:
                sg = PQ.Signer(sg.key, sg.path, high_water=hhw)
            except PQ.StateLost:
                sg = O.Folder(sg.key, sg.path, hhw)
            if lost:
                raises(O.Refuse, "handed out before", last_, sg, new, ops)
                ok(not digests, "the leaf is lost and unsigned")
            else:
                if name in ("_signed", "allocate", "_store"):              # begun and not signed: the owner is asked again, with what is there now
                    steal(2)
                    raises(O.Refuse, "must name exactly", last_, sg, new, ops)
                    raises(O.Refuse, "must name exactly", last_, sg, new, [])
                    ops = O.foreign(sg, urls, since=since)
                    ok([q.leaf for q in ops] == [1, 2], "foreign() works on a Folder")
                x = works(what, last_, sg, new, ops)
                ok(len(digests) == 1 and x.data == last_(sg, new, ops).data and relay(x) == GOOD, f"{what}: one message, {len(digests)}")
                ok(hled.retired(sg.key) and O.adopt(new, hled, *me) == 1, what)
            PQ.WotsKey.sign_salted = real_sign

        # begun, not signed: the top leaf is used on the chain meanwhile, or the signature comes out wrong
        sg, new = story()
        steal(1)
        dies(O, "_signed", last_, sg, new)
        steal(TOP, acct, 0, multi)
        raises(O.Refuse, "was used on the chain", last_, sg, new, [])
        ok(new.next == 0, "nothing signed")
        sg, new = story()
        steal(1)
        dies(O, "_store", last_, sg, new)
        ops, real = O.foreign(sg, urls, since=since), PQ.verify
        PQ.verify = lambda pk, root, leaf, *a, **kw: leaf != TOP and real(pk, root, leaf, *a, **kw)
        raises(PQ.SignatureFault, "burned", last_, sg, new, ops)
        PQ.verify = real
        raises(O.Refuse, "is burned. This key is finished", last_, sg, new, ops)
    if sys.argv[1] == "fifth":
        # ---- 12. the backup key is stolen: a copy of the owner's recovery with another backup key, and how to get rid of the thief
        s1, seed2, his = new_signer("s1"), os.urandom(32), os.urandom(32)
        B.sign_checked = lambda sk, msg: B.openssl_sign(sk, msg)           # without the slow second implementation: the other accounts use both
        rc = send(O.deployment(CID, s1.key, B.derive(seed, 0)[1], verifier, 7 * DAY)[0], value=50 * 10**18)
        acct, homes = rc["contractAddress"], 0
        A.rpc(url, "anvil_mine", [hex(80)])
        me = (urls, CID, acct, get("codeHash"))
        O.adopt(s1, led, *me)
        ok(relay(O.prepare(s1, *me, pay, now=now())) == GOOD, "payment")
        KEYS = ["uint256", "uint256", V.KEY_T, V.KEY_T, "bytes", "bytes", "bytes"]
        state = lambda: O.look(urls, acct)[0]  # noqa: E731
        LAST_SEQ = 2**64 - 1

        def thief(copy=None, seq=None, backup=his):
            """A recovery of the thief: his own everyday key, or the owner's key and proof as seen in the mempool; and his own backup key."""
            s, until = state(), now() + 3600
            be, ver = s["backupEpoch"] + 1, verifier
            if copy:
                q = O.decode(KEYS, copy[4:])
                k, pop = V.Key(*q[2]), q[5]
            else:
                t = new_signer(f"evil{os.urandom(4).hex()}")
                k = V.Key.wots(t.key)
                pop = O._pop(t, V.pop_digest(CID, acct, V.POP_RECOVER, be, k))
            nsk, npk = B.derive(backup, 0)
            nb = V.Key.ext(ver, npk)
            op = V.RecoveryOp(CID, acct, s["backupEpoch"], s["backupNonce"] if seq is None else seq, until, k, nb, ver)
            sk, pk = B.derive(seed, 0)
            rc = send(op.calldata(V.ext_proof(pk, B.sign_checked(sk, op.digest())), pop,
                                  V.ext_proof(npk, B.sign_checked(nsk, V.pop_digest(CID, acct, V.POP_NEW_BACKUP, be, nb)))), acct)
            ok(rc["status"] == "0x1", "the thief's recovery is accepted")
            A.rpc(url, "anvil_mine", [hex(80)])
            return rc["transactionHash"]

        base = A.rpc(url, "evm_snapshot", [])

        def story():
            global base, homes, hled, hhw
            A.rpc(url, "evm_revert", [base])
            base = A.rpc(url, "evm_snapshot", [])
            homes += 1
            home = os.path.join(tmp.name, f"home{homes}")
            shutil.copytree(tmp.name, home, ignore=shutil.ignore_patterns("home*", "evil*"))
            hled, hhw = PQ.KeyLedger(os.path.join(home, "ledger")), PQ.FileHighWater(os.path.join(home, "mark"))
            return PQ.Signer(s1.key, os.path.join(home, "s1"), high_water=hhw), \
                PQ.Signer.new(PQ.WotsKey.generate(H), os.path.join(home, "new"), ledger=hled, high_water=hhw)

        both = lambda: (get("pendingRoot"), hex(get("pendingBackupRoot")))  # noqa: E731

        def rec(new, sg=None, **kw):
            if sg:
                kw = {"pending": both(), **kw}
            return O.recover(seed, new, hled, *me, **{"new_backup": 0, "new_backup_seed": seed2, "everyday": sg, "now": now(), "saved": O.THROWAWAY, **kw})

        def wait(days):
            A.rpc(url, "evm_increaseTime", [days * DAY]), A.rpc(url, "anvil_mine", ["0x1"])

        def dies(where, name, f, *a, nth=1, **kw):
            real, seen = getattr(where, name), []

            def dead(*b, **k):
                seen.append(1)
                if len(seen) == nth:
                    raise KeyboardInterrupt
                return real(*b, **k)
            setattr(where, name, dead)
            try:
                f(*a, **kw)
            except KeyboardInterrupt:
                return
            except O.Refuse as e:
                ok(False, f"{name} was not reached: {e}")
            finally:
                setattr(where, name, real)
            ok(False, f"{name} was not reached")
        HERS = O.b32(int(V.Key.ext(verifier, B.derive(seed2, 0)[1]).root.hex(), 16))

        # nothing pending: the plain recovery, its next backup from the new seed
        sg, new = story()
        for bad in (seed, seed2[:31], seed2.hex()):
            raises(O.Refuse, "32 new random bytes", rec, new, new_backup_seed=bad)
        raises(O.Refuse, "32 new random bytes", rec, new, new_backup=O.NO_BACKUP)
        raises(O.Refuse, "above -1", rec, new, new_backup=-1)
        raises(O.Refuse, "above 0", rec, new, new_backup_seed=None)
        raises(O.Refuse, "no recovery is pending", O.finalize, new, *me)
        ok(new.next == 0 and O.asked(new) is None and O.whose(new, state()) == "none", "nothing asked yet")
        x = works("a recovery to a new seed", rec, new)
        a = O.asked(new)
        ok(x.kind == "recovery" and a.backup_root == HERS and a.root == new.key.root and a.valid_until == x.valid_until, "what it asks for")
        raises(O.Refuse, "names another next backup key", rec, new, new_backup=1)
        ok(relay(x) == GOOD and O.whose(new, state()) == "mine", "pending, and mine")
        raises(O.Refuse, "it is this one", rec, new)
        raises(O.Refuse, "it is this one", rec, new, sg)
        ok(O.whose(new_signer(f"evil-other{homes}"), state()) == "other", "seen from another signer")
        raises(O.Refuse, "is not yours", O.finalize, new_signer(f"evil-other2{homes}"), *me)
        raises(O.Refuse, "not before", O.finalize, new, *me)
        raises(O.Refuse, "accepted one", O.finalize, new, *me[:3], "00" * 32)
        raises(O.Refuse, "wrong chain", O.finalize, new, urls, 56, *me[2:])
        wait(8)
        ok(send(O.finalize(new, *me), acct)["status"] == "0x1" and O.adopt(new, hled, *me) == 1, "finished and adopted")
        ok(get("backupRoot") == int(HERS.hex(), 16) and relay(O.prepare(new, *me, pay, now=now())) == GOOD, "the thief's backup key is out")

        # the splice: the owner's new key, the thief's backup key
        for nb in (0, O.NO_BACKUP):
            sg, new = story()
            x = rec(new, new_backup=nb, new_backup_seed=None if nb else seed2)
            h = thief(copy=x.data)
            ok(get("pendingRoot") == int(new.key.root.hex(), 16) and O.whose(new, state()) == "SPLICED", "the same first root, and noticed")
            ok(O.landed(x, h, urls) == "not in this transaction", "his is not mine")
            e = raises(O.Refuse, "NOT the backup key you asked for", rec, new, new_backup=nb, new_backup_seed=None if nb else seed2)
            ok("everyday=" in str(e) and "Without the old everyday key nothing can stop it" in str(e), "what can be done now")
            snap = A.rpc(url, "evm_snapshot", [])
            wait(8)
            raises(O.Refuse, "NOT the backup key you asked for", O.finalize, new, *me)
            send(O.finalize_data(), acct)
            had = open(new.path, "rb").read()
            e = raises(O.Refuse, "NOT the one you asked for", O.adopt, new, hled, *me)
            ok("lost_backup=True" in str(e) and "at once" in str(e) and open(new.path, "rb").read() == had, "not adopted, and what to do")
            os.rename(new.path + ".signed.recovery", new.path + ".away")
            raises(O.Refuse, "nothing stored beside", O.adopt, new, hled, *me)
            ok(O.adopt(new, hled, *me, lost_backup=True) == 1 and relay(O.prepare(new, *me, [(SHOP, bal(acct), b"")], now=now())) == GOOD and bal(acct) == 0,
               "the owner knows, and moves everything out")
            A.rpc(url, "evm_revert", [snap])
            ok(O.whose(new, state()) == "unproven", "no record, no claim")
            raises(O.Refuse, "nothing stored beside this signer", rec, new)
            os.rename(new.path + ".away", new.path + ".signed.recovery")
        sg, new = story()                                                  # noticed in time: the same new key again, in one operation
        h = thief(copy=rec(new).data)
        x = works("after a splice", rec, new, sg)
        ok(x.kind == "direct" and x.leaf == 1 and x.new_backup == 0 and "ask whose()" in x.note, "one operation of the everyday key")
        ok(relay(x) == GOOD and O.whose(new, state()) == "mine" and get("vetoes") == 1 and not get("escalated"), "his is gone, mine is pending")
        ok(O.landed(O.load(new, None), last[1], urls) == "done", "the recovery inside is found too")
        wait(8)
        ok(send(O.finalize(new, *me), acct)["status"] == "0x1" and O.adopt(new, hled, *me) == 1 and get("backupRoot") == int(HERS.hex(), 16), "finished")

        # his copy is gone, the owner's own recovery has the same first root: one root is not enough to name what is vetoed
        sg, new = story()
        thief(copy=rec(new).data)
        old = both()
        ok(relay(rec(new, sg)) == GOOD and both()[0] == old[0] and both()[1] != old[1], "the same first root again")
        had = open(sg.path, "rb").read()
        e = raises(O.Refuse, "cancelled before", O.veto, sg, *me, hex(old[0]), now=now())
        ok(both()[1] in str(e) and "do NOT veto it" in str(e), "it shows the second root")
        raises(O.Refuse, "another recovery is pending", O.veto, sg, *me, old, now=now())
        raises(O.Refuse, "by both roots", O.veto, sg, *me, (old[0],), now=now())
        nxt = PQ.Signer.new(PQ.WotsKey.generate(H), new.path + "-next", ledger=hled, high_water=hhw)
        rot = lambda p: O.rotate(sg, nxt, hled, *me, saved=O.THROWAWAY, pending=p, now=now())  # noqa: E731
        e = raises(O.Refuse, "cancelled before", rot, hex(old[0]))
        ok(both()[1] in str(e), "a rotation that cancels asks the same, and shows the second root")
        raises(O.Refuse, "another recovery is pending", rot, old)
        raises(O.Refuse, "by both roots", rot, (old[0],))
        ok(open(sg.path, "rb").read() == had and nxt.next == 0, "no leaf taken, of either key")
        snap = A.rpc(url, "evm_snapshot", [])
        home = shutil.copytree(os.path.dirname(sg.path), os.path.dirname(sg.path) + "-rot")
        hw2 = PQ.FileHighWater(os.path.join(home, "mark"))
        sg2, nx2 = (PQ.Signer(x.key, os.path.join(home, os.path.basename(x.path)), high_water=hw2) for x in (sg, nxt))
        ok(relay(O.rotate(sg2, nx2, PQ.KeyLedger(os.path.join(home, "ledger")), *me, saved=O.THROWAWAY, pending=both(), now=now())) == GOOD
           and get("pendingRoot") == 0 and get("root") == int(nxt.key.root.hex(), 16), "both roots: cancelled and rotated")
        A.rpc(url, "evm_revert", [snap])
        ok(relay(O.veto(sg, *me, both(), now=now())) == GOOD and get("pendingRoot") == 0, "both roots: the owner's word is enough")
        raises(O.Refuse, "no recovery is pending any more", O.veto, sg, *me, old, now=now())

        # after the finish the new key's state is lost, and with it what was asked for
        sg, new = story()
        thief(copy=rec(new).data)
        wait(8)
        send(O.finalize_data(), acct)
        r = PQ.Signer.recover(new.key, new.path + "r", get("nonce"), new.reserve, ledger=hled, high_water=hhw)
        raises(O.Refuse, "or may have, and nothing stored", O.adopt, r, hled, *me)
        ok(r.binding is None or "epoch" not in r.binding, "not adopted")
        ok(O.adopt(r, hled, *me, lost_backup=True) == 1, "the owner knows")
        sg, new = story()
        r = PQ.Signer.recover(sg.key, sg.path + "r", get("nonce"), sg.reserve, ledger=hled, high_water=hhw)
        ok(works("a restored state", O.adopt, r, hled, *me) == 0, "no recovery ever happened: a restored state is adopted")

        # the owner's own recovery, made with another signer, is not cancelled by mistake
        sg, new = story()
        mine = PQ.Signer.new(PQ.WotsKey.generate(H), new.path + "-first", ledger=hled, high_water=hhw)
        relay(rec(mine))
        had = open(sg.path, "rb").read()
        raises(O.Refuse, "by both roots", rec, new, sg, pending=None)
        raises(O.Refuse, "another recovery is pending", rec, new, sg, pending=(both()[0], 5))
        raises(O.Refuse, "another recovery is pending", rec, new, sg, pending=(5, both()[1]))
        ok(open(sg.path, "rb").read() == had and O.whose(mine, state()) == "mine", "still there")
        raises(O.Refuse, "no recovery is pending any more", rec, story()[1], pending=(5, 6))

        # a recovery whose sequence was used can never land: another next backup key may be asked for
        sg, new = story()
        rec(new)
        thief()
        relay(O.veto(sg, *me, both(), now=now()))
        x = works("the old one is dead", rec, new, new_backup=1)
        ok(relay(x) == GOOD and O.whose(new, state()) == "mine", "with another next backup key")

        # an earlier veto is still out: it could make the owner's recovery the third
        sg, new = story()
        thief()
        y = O.veto(sg, *me, both(), now=now())
        had = open(sg.path, "rb").read()
        raises(O.Refuse, f"Give replaces={y.leaf}", rec, new, sg, also=True)
        ok(open(sg.path, "rb").read() == had, "no leaf taken")
        os.rename(O._file(sg, y.leaf), O._file(sg, y.leaf) + ".away")
        raises(O.Refuse, f"leaf {y.leaf} signed a veto", rec, new, sg, also=True)
        os.rename(O._file(sg, y.leaf) + ".away", O._file(sg, y.leaf))
        snap = A.rpc(url, "evm_snapshot", [])
        ok(rec(new, sg, also=True, escalate=True).leaf == y.leaf + 1, "the owner knows")
        A.rpc(url, "evm_revert", [snap])
        x = works("instead of the veto", rec, new, sg, replaces=y.leaf)
        ok(x.op.max_nonce == y.leaf and relay(x) == GOOD and get("vetoes") == 1 and not get("escalated"), "one veto only")
        sg, new = story()
        O.prepare(sg, *me, pay, now=now())
        thief()
        ok(relay(works("a payment is out, no veto", rec, new, sg, also=True)) == GOOD, "also=True as before")

        # a foreign recovery is pending: what is refused, with nothing signed and no leaf taken
        sg, new = story()
        thief()
        evil = get("pendingRoot")

        def untouched(says, *a, **kw):
            had = open(sg.path, "rb").read()
            e = raises(O.Refuse, says, rec, *a, **kw)
            ok(open(sg.path, "rb").read() == had, "no everyday leaf: " + says)
            return e
        untouched("pending already, to root", new)
        untouched("must come from a new seed", new, sg, new_backup=1, new_backup_seed=None)
        untouched("is not saved", new, sg, saved=None)
        untouched("not bound to this chain", new, new_signer(f"evil-x{homes}"))
        untouched("lifetime", new, sg, ttl=60)
        untouched("differ", new, sg, now=now() + 500)
        ignores = lambda u, m, q: A.rpc(u, m, q[:2] if m == "eth_call" else q)  # noqa: E731
        untouched("would fail inside", new, sg, rpc=ignores)
        ok(O.asked(new) is None, "nothing was sent out")
        moved = lambda u, m, q: "0x" + "00" * 32 if m == "eth_getStorageAt" else A.rpc(u, m, q)  # noqa: E731
        untouched("keeps it elsewhere", new, sg, rpc=moved)
        O.EVICT_GAS, real = 2_000_000, O.EVICT_GAS
        untouched("would fail inside", new, sg)
        O.EVICT_GAS = real
        ok(O.EVICT_GAS >= 3_500_000, "gas for three SLH-DSA checks")

        # it dies at every step, and the same call goes on with the same leaf and one message
        real_sign, digests = PQ.WotsKey.sign_salted, set()

        def noted(key, leaf, m, salt):
            if key.root == s1.key.root:
                digests.add((leaf, m))
            return real_sign(key, leaf, m, salt)
        for where, name, nth in ((O, "_would_start", 1), (O, "_keep", 1), (O, "_operate", 1), (O, "_store", 2), (O, "_finish", 1), (O, "_keep", 2), (O, "check", 1)):
            sg, new = story()
            thief()
            digests.clear()
            PQ.WotsKey.sign_salted = noted
            dies(where, name, rec, new, sg, nth=nth)
            A.rpc(url, "evm_increaseTime", [30]), A.rpc(url, "anvil_mine", ["0x1"])   # the next call has another clock, and must still be the same one
            sg, new = PQ.Signer(sg.key, sg.path, high_water=hhw), PQ.Signer(new.key, new.path, high_water=hhw)
            if name == "check":                                            # it was stored: load() has it
                raises(O.Refuse, "leaf 1 signed earlier can still land", rec, new, sg)
                x = O.check(O.load(sg, 1), urls)
            else:
                x = works(f"died at {name} {nth}", rec, new, sg)
            PQ.WotsKey.sign_salted = real_sign
            ok(x.leaf == 1 and len(digests) == 1 and relay(x) == GOOD and O.whose(new, state()) == "mine", f"died at {name} {nth}: one message")

        # only a reserved leaf is left
        sg, new = story()
        thief()
        r = PQ.Signer.recover(sg.key, sg.path + "r", get("nonce"), sg.reserve, ledger=hled, high_water=hhw)
        ok(relay(works("a reserved leaf", rec, new, r)) == GOOD and O.whose(new, state()) == "mine", "from a reserved leaf")

        # one veto used: the owner must know that his own comes out escalated. Then a third one, which nobody can cancel
        sg, new = story()
        thief()
        relay(O.veto(sg, *me, get("pendingRoot"), now=now()))
        thief()
        e = untouched("come out ESCALATED", new, sg)
        ok("21 days instead of 7" in str(e), "how long")
        x = rec(new, sg, escalate=True)
        ok("escalated" in x.note and relay(x) == GOOD and get("escalated") == 1 and O.whose(new, state()) == "mine", "the owner wanted it")
        sg, new = story()
        for i in range(2):
            thief()
            relay(O.veto(sg, *me, get("pendingRoot"), now=now()))
        ok("21 days instead of 7" in str(raises(O.Refuse, "comes out ESCALATED", rec, new)) and new.next == 0, "after two vetoes a plain recovery is escalated too")
        x = rec(new, escalate=True)
        ok("escalated" in x.note, "and says so")
        thief(copy=x.data)
        ok("It is escalated: nobody can cancel it" in str(raises(O.Refuse, "NOT the backup key", rec, new)), "a splice that cannot be cancelled")
        untouched("nobody can cancel it. Move the assets out", new, sg)

        # the thief used the last sequence: a veto works, a recovery never again
        sg, new = story()
        thief(seq=LAST_SEQ)
        ok("veto() alone still" in str(untouched("no backup key for good", new, sg)), "with his pending")
        ok(relay(O.veto(sg, *me, get("pendingRoot"), now=now())) == GOOD, "the veto works")
        ok("veto()" not in str(untouched("no backup key for good", new)), "with nothing pending")
        ok(relay(O.prepare(sg, *me, pay, now=now())) == GOOD, "and the account still pays")
finally:
    p.terminate()
    p.wait()
    tmp.cleanup()
print(f"owner v6 selftest ({sys.argv[1]} account): {n} checks passed")
