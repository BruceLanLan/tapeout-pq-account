#!/usr/bin/env python3
"""Self-test of the checks taken over from anthropics/crypto-notes 000011 (2026-12-23): owner's acceptance of a
deployed account, fixed backup derivation, seed leak through the salt. Local anvil only, test keys. About 30 s; OpenSSL >= 3.5.
Usage: python3 scripts/owner_checks_selftest.py      (needs forge build)
"""
import contextlib, io, json, os, socket, subprocess, sys, tempfile, time  # noqa: E401
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "scripts")]
from eth_hash.auto import keccak  # noqa: E402
import local_relay as L  # noqa: E402
import accept_account as A  # noqa: E402
from pq import account_v6 as V, backup_key as B, hostcheck as HC, pqsig as PQ, slhdsa as S  # noqa: E402,E401

n = 0
def ok(c, what):  # noqa: E302
    global n
    if not c:
        print("FAILED:", what); sys.exit(1)  # noqa: E702
    n += 1


def raises(f, exc=ValueError):
    try:
        f()
    except exc:
        return True
    return False


openssl_sign = B.openssl_sign

# ---- 1. backup derivation
seed = keccak(b"owner checks: test backup seed")
ACC, chal = "0x" + "11" * 20, keccak(b"challenge")
VEC = []
for idx in (0, 1, 258):                                                # 258: byte order of the index
    sk, pk = B.derive(seed, idx)
    sig0 = B.rehearse(sk, 97, ACC, chal)
    ok(sig0 == openssl_sign(sk, B.rehearsal_digest(97, ACC, chal)), "OpenSSL gives the same signature, byte for byte")
    VEC.append({"seed": seed.hex(), "index": idx, "pk": pk.hex(), "chainId": 97, "account": ACC,
                "challenge": chal.hex(), "sigKeccak": keccak(sig0).hex()})
sk, pk = B.derive(seed, 0)
ok(B.slh_seed(seed, 1)[:16] != sk[:16] and B.slh_seed(seed, 1)[32:] != pk[:16], "another index: no shared secrets")
ok(raises(lambda: B.derive(seed[:16], 0)), "a 12-word seed is refused")
ok(raises(lambda: B.derive(bytes(32), 0)), "a zero seed is refused")
ok(raises(lambda: B.derive(seed, -1)) and raises(lambda: B.derive(seed, 1 << 32)), "index out of range refused")
ok(B.find_index(seed, ACC, keccak(b"\x11" * 20 + B.derive(seed, 1)[1]), 3) == 1
   and B.find_index(seed, ACC, bytes(32), 2) is None, "a restore finds its index from the account's backupRoot")
ok(len({B.rehearsal_digest(*a) for a in ((97, ACC, chal), (56, ACC, chal), (97, "0x" + "12" * 20, chal),
                                         (97, ACC, bytes(32)))}) == 4, "rehearsal names chain, account and challenge")
vp = os.path.join(ROOT, "test/fixtures/backup-key-vectors.json")
if "--write" in sys.argv:
    json.dump(VEC, open(vp, "w"), indent=1)
ok(json.load(open(vp)) == VEC, "published vectors: key AND deterministic signature")   # the key alone hides a wrong FORS

# ---- 2. the salt can carry the seed; the flip stops it
k = PQ.WotsKey.test("owner-checks leak", 3)
m = keccak(b"an honest operation")
pad = keccak(b"attacker's key")[:30]
stolen = bytes(a ^ b for a, b in zip(k.sk_seed[:30], pad))
low = next(i for i in range(1 << 16) if PQ.digit_sum(PQ.salted(m, int.from_bytes(stolen, "big") << 16 | i)) == k.target)
salt = int.from_bytes(stolen, "big") << 16 | low
_, sig, auth = k.sign_salted(2, m, salt)
ok(PQ.verify(k.pub_seed, k.root, 2, m, salt, sig, auth), "the leaking signature is VALID (this is the gap)")
ok(bytes(a ^ b for a, b in zip((salt >> 16).to_bytes(30, "big"), pad)) == k.sk_seed[:30], "30 of 32 seed bytes read back")
d, h = keccak(b"device share"), keccak(b"host share")
good = PQ.grind(m, HC.start(d, h, k.pub_seed, 2, m))[0]
_, gsig, gauth = k.sign_salted(2, m, good)
chk = lambda **o: HC.check(**{**dict(commitment=HC.commit(d), device_share=d, host_share=h, pub_seed=k.pub_seed,  # noqa: E731
                                     root=k.root, h=3, expect_leaf=2, leaf=2, m=m, salt=good, sig=gsig, auth=gauth), **o})
ok(chk(), "honest flip accepted")
ok(not chk(salt=salt, sig=sig, auth=auth), "leaking salt refused")
ok(not chk(commitment=HC.commit(h)), "another commitment refused")
nxt = PQ.grind(m, good + 1)[0]
_, s2, a2 = k.sign_salted(2, m, nxt)
ok(not chk(salt=nxt, sig=s2, auth=a2), "second hit refused: no choice left in the salt")
ok(not chk(device_share=keccak(b"other")), "a share other than the committed one refused")
ok(not chk(expect_leaf=1), "a leaf the host did not ask for refused")
ok(not chk(host_share=b"short") and not chk(device_share=b""), "short shares refused, not an exception")
ok(not chk(sig=[bytes(32)] + gsig[1:]), "right salt, wrong signature refused")
ok(len({HC.start(*x) for x in ((d, h, k.pub_seed, 2, m), (h, h, k.pub_seed, 2, m), (d, d, k.pub_seed, 2, m),
                               (d, h, d, 2, m), (d, h, k.pub_seed, 3, m), (d, h, k.pub_seed, 2, d))}) == 6,
   "the salt depends on both shares, the key, the leaf and the message")
# the exchange itself, its books and crashes: scripts/joint_signer_selftest.py

# ---- 3. one seed under two parameter sets signs two digit strings for ONE message: the ledger must refuse it
k640 = PQ.WotsKey(k.sk_seed, k.pub_seed, 3, target=640)
k640._build()
d1, d2 = (PQ.digits(PQ.salted(m, x.sign(1, m)[0])) for x in (k, k640))
ok(k640.root == k.root and d1 != d2, "same root, two digit strings")
with tempfile.TemporaryDirectory() as t:
    led = PQ.KeyLedger.create(os.path.join(t, "l"))
    led.register(k, "primary")
    ok(raises(lambda: led.register(k640, "primary"), PQ.KeyReuse), "ledger refuses the same seed with other parameters")
    led.register(PQ.WotsKey.test("another", 3), "primary")             # and takes a different key

# ---- 4. acceptance of a deployed account
s_ = socket.socket(); s_.bind(("127.0.0.1", 0)); port = s_.getsockname()[1]; s_.close()  # noqa: E702
url = f"http://127.0.0.1:{port}"
p = subprocess.Popen(["anvil", "--port", str(port), "--silent"])
try:
    for _ in range(100):
        try:
            A.rpc(url, "eth_chainId", []); break  # noqa: E702
        except OSError:
            time.sleep(0.1)
    dev = A.rpc(url, "eth_accounts", [])[0]

    def send(data, to=None):
        tx = {"from": dev, "data": "0x" + data.hex(), "gas": hex(12_000_000)}
        h_ = A.rpc(url, "eth_sendTransaction", [{**tx, "to": to} if to else tx])
        for _ in range(100):                       # anvil mines a moment later
            rc_ = A.rpc(url, "eth_getTransactionReceipt", [h_])
            if rc_:
                return h_, rc_
            time.sleep(0.05)
        raise RuntimeError("not mined")

    slh = A.artifact("SlhDsaVerifier.sol/SlhDsaSha2_128sVerifier")[0]
    ver = send(slh)[1]["contractAddress"]
    # a "verifier" that says 1 to everything: PUSH1 1 PUSH0 MSTORE PUSH1 32 PUSH0 RETURN
    yes = send(bytes.fromhex("6008600c60003960086000f3" + "60015f5260205ff3"))[1]["contractAddress"]
    ok(A.rpc(url, "eth_getCode", [yes, "latest"]) == "0x60015f5260205ff3", "accept-all verifier in place")
    creation, runtime, _ = A.artifact("PqAccount.sol/PqAccount")
    EP, DAY = f"0x{A.ENTRYPOINT:040x}", 86400
    A.rpc(url, "anvil_setCode", [EP, "0x" + open(os.path.join(ROOT, "test/fixtures/entrypoint-v07.bin"), "rb").read().hex()])
    prim = ("0x" + "00" * 20, k.root, k.pub_seed)
    ext = lambda v, key: (v, keccak(bytes.fromhex(v[2:]) + key), bytes(32))  # noqa: E731
    args = lambda b=ext(ver, pk), pr=prim, delay=7 * DAY, ep=EP: A.encode(A.ARGS, [pr, 3, b, 3, delay, ep])  # noqa: E731
    exp = {"chainId": 31337, "primary": {"verifier": "0x0", "root": k.root.hex(), "pubSeed": k.pub_seed.hex()}, "H": 3,
           "backup": {"artifact": "SlhDsaVerifier.sol/SlhDsaSha2_128sVerifier", "verifier": ver, "pk": pk.hex()},
           "BH": 3, "recoveryDelay": 7 * DAY, "entryPoint": EP}

    def deploy(data, final=True, **over):
        h_, rc = send(data)
        ok(rc["status"] == "0x1", "deployed")
        if final:
            A.rpc(url, "anvil_mine", [hex(80)])                        # anvil calls a block final after 64 more
        return {**exp, "address": rc["contractAddress"], "tx": h_, **over}

    def primary_op_works(e):
        """MIGRATION step 2: the owner signs one harmless operation with the everyday key."""
        op = V.ExecOp(31337, e["address"], 0, 1, 1 << 40, dev, 0, 50_000, b"")
        return send(op.calldata(V.wots_proof(*k.sign(1, op.digest()))), e["address"])[1]["status"] == "0x1"

    early = deploy(creation + args(), final=False)
    ok(raises(lambda: A.accept(early, url), A.NotYet), "no verdict before the deployment is final")
    good_ = deploy(creation + args())
    ch = keccak(b"fresh challenge")
    good_["rehearsal"] = {"challenge": ch.hex(), "sig": B.rehearse(sk, 31337, good_["address"], ch).hex()}
    ok(A.accept(good_, url) == [], f"the owner's account is accepted: {A.accept(good_, url)}")

    def cli(e, *urls, again=False):
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f, contextlib.redirect_stdout(io.StringIO()) as out:
            json.dump(e, f); f.flush()  # noqa: E702
            return A.main([f.name] + [x for u in urls for x in ("--rpc", u)] + ["--again"] * again), out.getvalue()

    url2, sent = L.relay(url), []
    real = A.rpc
    A.rpc = lambda u, me, pa: (sent.append(json.dumps(pa)), real(u, me, pa))[1]
    ok(cli(good_, url, url2) [0] == 0, "ACCEPT from the command line")
    A.rpc = real
    ok(sent and not any(good_["rehearsal"]["sig"][:64] in x or good_["rehearsal"]["sig"][-64:] in x for x in sent),
       "the rehearsal signature is never sent to an RPC")
    ok(cli(good_, url)[0] == 2 and cli(good_, url, url.replace("127.0.0.1", "localhost"))[0] == 2, "one RPC: not decided")
    ok(cli({x: y for x, y in good_.items() if x != "rehearsal"}, url, url2)[0] == 2, "no rehearsal: not decided")
    ok(cli(good_, url, "http://127.0.0.1:1")[0] == 2, "a dead RPC: not decided")
    for what, sg in (("challenge", B.rehearse(sk, 31337, good_["address"], m)), ("chain", B.rehearse(sk, 56, good_["address"], ch)),
                     ("account", B.rehearse(sk, 31337, ACC, ch))):
        c_, o_ = cli({**good_, "rehearsal": {"challenge": ch.hex(), "sig": sg.hex()}}, url, url2)
        ok(c_ == 1 and "rehearsal" in o_, f"a valid rehearsal for another {what} refused")
    ok(A.stale_sources("PqAccount.sol/PqAccount") == [], "the build matches the source")
    fresh, A.stale_sources = A.stale_sources, lambda n_: ["src/PqAccount.sol"]
    ok(cli(good_, url, url2)[0] == 2, "an old build: not decided")
    A.stale_sources = fresh
    A.rpc = lambda u, me, pa: {**real(u, me, pa), "hash": "0x" + "ab" * 32} if me == "eth_getBlockByNumber" and pa[0] != "finalized" else real(u, me, pa)
    ok(any("not in the chain" in w for w in A.accept(good_, url)), "a receipt from a dropped block refused")
    A.rpc = real
    ok(any("did not create" in w for w in A.accept({**good_, "tx": deploy(creation + args())["tx"]}, url)),
       "the deployment of another, identical account refused")

    # the host's own EntryPoint: the account pays it although the signature is bad
    evil = A.rpc(url, "eth_accounts", [])[1]
    e_ = deploy(creation + args(ep=evil), entryPoint=evil)
    ok(A.accept(e_, url) == ["the EntryPoint is not the genuine ERC-4337 v0.7 one: it could take the coins with no signature"],
       "a false EntryPoint refused even when the owner was told it is right")
    A.rpc(url, "anvil_setBalance", [e_["address"], hex(5 * 10**18)])
    pay = lambda who, acc: A.rpc(url, "eth_sendTransaction", [{"from": who, "to": acc, "gas": hex(3_000_000), "data": "0x" + (  # noqa: E731
        keccak(b"validateUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32,uint256)")[:4]
        + A.encode(["(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)", "bytes32", "uint256"], [
            (acc, 0, b"", keccak(b"execute4337(address,uint256,uint256,bytes)")[:4]
             + A.encode(["address", "uint256", "uint256", "bytes"], [dev, 0, 0, b""]),
             (200_000).to_bytes(16, "big") * 2, 0, bytes(32), b"",
             A.encode(["uint256"] * 2, [1 << 40, 0]) + (200_000).to_bytes(16, "big") * 2 + bytes(64) + bytes(68 * 32)),
            bytes(32), 5 * 10**18])).hex()}])
    pay(evil, e_["address"]); time.sleep(0.5)  # noqa: E702
    ok(int(A.rpc(url, "eth_getBalance", [e_["address"], "latest"]), 16) == 0, "why it matters: 5 coins gone, no signature")

    host_pk = B.derive(keccak(b"host's own backup seed"), 0)[1]
    swapped = deploy(creation + args(ext(ver, host_pk)))
    why = A.accept(swapped, url)
    ok("the backup key is NOT the owner's" in why, "swapped backup refused")
    ok(primary_op_works(swapped), "the everyday test operation does NOT notice the swapped backup")
    ok(A.accept(deploy(creation + args(ext(yes, pk))), url) != [], "accept-all verifier refused (owner names the real one)")
    trick = deploy(creation + args(ext(yes, pk)))
    trick["backup"] = {**exp["backup"], "verifier": yes}               # the host even talked the owner into its address
    ok(any("not this build" in w for w in A.accept(trick, url)), "accept-all verifier refused by its code")
    ok(any("recovery delay" in w for w in A.accept(deploy(creation + args(delay=3 * DAY)), url)), "shorter recovery delay refused")
    real_ep = A.rpc(url, "eth_getCode", [EP, "latest"])
    A.rpc(url, "anvil_setCode", [EP, "0x00"]); A.rpc(url, "anvil_mine", [hex(80)])  # noqa: E702
    ok(any("EntryPoint" in w for w in A.accept(good_, url)), "right EntryPoint address, wrong code there: refused")
    A.rpc(url, "anvil_setCode", [EP, real_ep]); A.rpc(url, "anvil_mine", [hex(80)])  # noqa: E702
    # genuine hybrid verifier code built over a "precompile" of the host's own
    art = "WotsMlDsa65VerifierBep736.sol/WotsMlDsa65VerifierBep736"
    _, run_, refs = A.artifact(art)
    hyb, imm_ = bytearray(run_), [3, 64 + 1952 + 32 + 69 * 32 + 3309, 200_000, int(yes, 16)]
    for aid, val in zip(sorted(refs, key=int), imm_):
        for sp in refs[aid]:
            hyb[sp["start"]:sp["start"] + 32] = val.to_bytes(32, "big")
    hy, hpk = "0x" + keccak(b"hybrid")[:20].hex(), bytes(2016)
    A.rpc(url, "anvil_setCode", [hy, "0x" + hyb.hex()])
    he = deploy(creation + args(pr=ext(hy, hpk)), primary={"artifact": art, "verifier": hy, "pk": hpk.hex(), "immutables": imm_})
    w_ = A.accept(he, url)
    ok(len(w_) == 1 and "not a precompile known" in w_[0], f"a false precompile refused even when the owner was told it: {w_}")
    he["primary"]["immutables"] = imm_[:3] + [0x71]
    ok(any("other settings" in w for w in A.accept(he, url)), "verifier settings compared")
    ok(A.accept(deploy(creation + args(pr=(prim[0], keccak(b"x"), prim[2]))), url) != [], "swapped primary refused")

    # genuine runtime code and genuine-looking keys, but a constructor of the host's own
    a_ = good_["address"]
    live = A.hx(A.rpc(url, "eth_getCode", [a_, "latest"]))
    init = b""
    for slot in range(24):
        v_ = A.hx(A.rpc(url, "eth_getStorageAt", [a_, hex(slot), "latest"]))
        if any(v_):
            init += b"\x7f" + v_ + b"\x60" + bytes([slot]) + b"\x55"
    init += b"\x7f" + b"\xaa" * 32 + b"\x61\x12\x34\x55"               # and one hidden slot more
    tail = lambda off: b"\x61" + len(live).to_bytes(2, "big") + b"\x61" + off.to_bytes(2, "big") + b"\x5f\x39\x61" \
        + len(live).to_bytes(2, "big") + b"\x5f\xf3"  # noqa: E731
    init += tail(len(init) + len(tail(0)))
    why = A.accept(deploy(init + live), url)
    ok(why == ["the deployment is not this build with the owner's keys"], f"hidden storage found only by the deployment: {why}")

    # true chain values, wrong digit sum: only the sum check stands between this and a forgery
    bad_salt = lambda d_: next(x for x in range(9999) if PQ.digit_sum(PQ.salted(d_, x)) < k.target)  # noqa: E731

    def raw(leaf, d_, salt_):
        mm = PQ.salted(d_, salt_)
        return [PQ._chain(k.pub_seed, leaf, i_, k._sk(leaf, i_), 0, x) for i_, x in enumerate(PQ.digits(mm))], k.auth(leaf)

    op = V.ExecOp(31337, good_["address"], 0, 2, 1 << 40, dev, 0, 50_000, b"")
    sd = op.digest()
    txd = lambda sl: {"from": dev, "to": good_["address"], "data": "0x" + op.calldata(V.wots_proof(sl, *raw(2, sd, sl))).hex()}  # noqa: E731
    A.rpc(url, "eth_call", [txd(k.grind(sd)[0]), "latest"])
    n += 1
    ok(raises(lambda: A.rpc(url, "eth_call", [txd(bad_salt(sd)), "latest"]), RuntimeError), "PqAccount refuses a wrong digit sum")
    for name, vals, pre in (("WotsMlDsa65Verifier", (), "0x786c617965720000000000000000000000000100"),
                            ("WotsMlDsa65VerifierBep736", (0x71,), None), ("WotsMlDsa65VerifierEip8051", (0x25,), None)):
        _, run_, refs = A.artifact(f"{name}.sol/{name}")
        code, size = bytearray(run_), 64 + 1952 + 32 + (2 + 64 + 3) * 32 + 3309
        for aid, val in zip(sorted(refs, key=int), (3, size, 200_000) + vals):
            for sp in refs[aid]:
                code[sp["start"]:sp["start"] + 32] = val.to_bytes(32, "big")
        at_ = "0x" + keccak(name.encode())[:20].hex()
        A.rpc(url, "anvil_setCode", [at_, "0x" + code.hex()])
        A.rpc(url, "anvil_setCode", [pre or f"0x{vals[0]:040x}", "0x60015f5260205ff3"])   # ML half: always yes

        def says(sl):
            sg_, au_ = raw(2, m, sl)
            d_ = k.pub_seed + k.root + bytes(1952) + m + (2).to_bytes(32, "big") + sl.to_bytes(32, "big") + b"".join(sg_ + au_) + bytes(3309)
            return A.word(A.rpc(url, "eth_call", [{"to": at_, "data": "0x" + d_.hex()}, "latest"]))
        ok(says(k.grind(m)[0]) == 1, f"{name}: control, a right WOTS+C half passes")
        ok(says(bad_salt(m)) == 0, f"{name} refuses a wrong digit sum")
    ok(primary_op_works(good_) and A.rpc(url, "anvil_mine", [hex(80)]) is None and A.accept(good_, url) == ["not a fresh account: nonce is set"], "used account is not fresh")
    ok(cli(good_, url, url2)[0] == 1 and cli(good_, url, url2, again=True)[0] == 0 and A.accept(good_, url, True) == [] and A.accept(swapped, url, True) != [],
       "the check before a later transfer allows a used leaf and nothing else")
    # the EIP-8141 account: same script, same promises. (Its frame opcodes cannot run here; its getters can.)
    import p8141_native_build as NB
    import preflight_8141 as P8
    native, emu = NB.build(), A.artifact("PqAccount8141.sol/PqAccount8141")[0]
    f8 = lambda code=native, **kw: deploy(code + args(**kw), account="8141")  # noqa: E731

    def rehearsed(e):
        return {**e, "rehearsal": {"challenge": ch.hex(), "sig": B.rehearse(sk, 31337, e["address"], ch).hex()}}
    g8 = rehearsed(f8())
    code_, out_ = cli(g8, url, url2)
    h8 = keccak(A.hx(A.rpc(url, "eth_getCode", [g8["address"], "latest"]))).hex()
    ok(code_ == 0 and f"code hash for signing: {h8}" in out_ and P8.accepted([url, url2], g8) == h8, "8141 account accepted")
    no8 = lambda e, says, urls=(url, url2): raises(lambda: P8.accepted(list(urls), e), P8.Refuse) and says in cli(e, *urls)[1]  # noqa: E731
    ok(no8(rehearsed(f8(b=ext(ver, host_pk))), "the backup key is NOT the owner's"), "8141: swapped backup refused")
    ok(no8(rehearsed(f8(pr=(prim[0], keccak(b"x"), prim[2]))), "the primary key is NOT the owner's"), "8141: swapped primary refused")
    ok(no8(rehearsed(f8(delay=3 * DAY)), "recovery delay"), "8141: shorter delay refused")
    ok(no8({**rehearsed(f8(ep=evil)), "entryPoint": evil}, "not the genuine"), "8141: a false EntryPoint refused")
    e8 = rehearsed(f8(emu))
    ok(A.accept(e8, url) == ["the deployment is not this build with the owner's keys"], "8141: the emulator build refused, by the deployment only")
    ok(no8({x: y for x, y in g8.items() if x != "rehearsal"}, "no backup rehearsal"), "8141: no rehearsal, no code hash")
    ok(no8({**g8, "rehearsal": good_["rehearsal"]}, "rehearsal signature"), "8141: another account's rehearsal refused")
    ok(no8(g8, "only one RPC", (url,)), "8141: one RPC is not enough")
    v6_ = {x: y for x, y in g8.items() if x != "account"}
    ok(raises(lambda: P8.accepted([url, url2], v6_), P8.Refuse) and cli(v6_, url, url2)[0] == 1, "8141 account refused as a v6 one")
    ok(cli({**rehearsed(deploy(creation + args())), "account": "8141"}, url, url2)[0] == 1, "v6 account refused as an 8141 one")
    ok(raises(lambda: cli({**g8, "account": 8141}, url, url2)), "a mistyped account type is an error, not v6")
    A.rpc(url, "anvil_setStorageAt", [g8["address"], "0x2", "0x" + (5).to_bytes(32, "big").hex()]); A.rpc(url, "anvil_mine", [hex(80)])  # noqa: E702
    ok(A.accept(g8, url) != [] , "8141: storage changed: refused")
finally:
    p.terminate(); p.wait()  # noqa: E702

# ---- a new computer: the wrong file, a mistyped address, a terminal in another language
import owner as W  # noqa: E402
with tempfile.TemporaryDirectory() as t:
    for name, text in (("account.json", '{"format": 1, "address": "0x1"}'), ("day.key", json.dumps({"format": "x", "kind": "everyday"}))):
        f = os.path.join(t, name)
        open(f, "w").write(text)
        asked = []
        W.secret = lambda *a: asked.append(1) or "a passphrase of words"
        try:
            W.unlock(None, "backup", "", f, lambda w: W.KF.open_backup(f, w), W.LOST_BACKUP)
            ok(False, "a wrong file opened")
        except W.Stop as e:
            ok("这不是备份种子文件" in e.why and "口令没有试" in e.why and len(asked) == 1 and "backup new" not in e.then, f"{name}: named as the wrong file, asked once")
    code, why, then = W.explain(V6.Refuse("a.example: no contract at 0x1")) if (V6 := W.O) else None
    ok("地址抄错" in why and "恢复卡" in then, "a mistyped address without a checksum")
    f = os.path.join(t, "zh.json")
    run = f"import sys; sys.path[:0] = {sys.path[:4]!r}; import owner as W; W.write({f!r}, W.json.dumps({{'名': '我的账户'}}, ensure_ascii=False)); assert W.read_json({f!r})['名'] == '我的账户'; W.main(['card', '--account', {t!r}])"
    for enc in ("gb18030", "iso8859-1", "ascii"):
        r = subprocess.run([sys.executable, "-W", "ignore", "-c", run], capture_output=True, env={**os.environ, "PYTHONIOENCODING": enc, "LC_ALL": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"})
        ok(b"Traceback" not in r.stderr and r.stdout + r.stderr, f"{enc} terminal: {r.stderr[-200:]!r}")
print(f"owner checks selftest: {n} checks passed")
