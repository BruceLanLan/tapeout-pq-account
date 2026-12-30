#!/usr/bin/env python3
"""scripts/owner.py as an owner uses it: the real command line in subprocesses, on a local anvil, the printed `cast` lines
and the command in the alert run as they are. "journey": open, pay, a failure inside, a thief, a rotation, a lost state, a
lost computer. "kills": the program is killed at each step of rotate and recover, then started again. "stolen": a thief has
used the everyday key, or copies the owner's recovery; and two accounts. "evict": the backup key is
stolen, the everyday key is not. "evict2" is the other half of its kills. "nft": ERC-721 and ERC-1155 out of the account.
"witness": the everyday key needs four of five witnesses, each a process of its own: gone, killed, set back, replaced, an old folder.
"witness2": files about them damaged, two gone for good, the thief at work, cut off half way through telling them.
"dead_ends": folders lost, copied or damaged in the middle of the owner's own recovery. Three at a time. At the end all output and every file is searched for the seeds and passphrases.
Usage: python3 scripts/owner_selftest.py   (needs forge build, anvil, cast, OpenSSL >= 3.5). TEST keys, about 10 minutes."""
import glob, http.server, json, os, pty, re, select, shlex, shutil, signal, site, socket, stat, subprocess, sys, tempfile, threading, time  # noqa: E401
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]
import accept_account as A  # noqa: E402
import local_relay as L  # noqa: E402
import owner  # noqa: E402
import owner_v6 as O  # noqa: E402
from pq import backup_key as B, keyfile as KF, pqsig as PQ  # noqa: E402

if len(sys.argv) == 1:
    part = lambda x: subprocess.Popen([sys.executable, "-W", "ignore", __file__, x])  # noqa: E731
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(3) as pool:                                            # three at a time: each part uses a core
        sys.exit(max(pool.map(lambda x: abs(part(x).wait()), ("stolen", "evict", "journey", "kills", "evict2", "nft", "witness", "witness2", "dead_ends"))))
PART, OWNER = sys.argv[1], os.path.join(HERE, "owner.py")
HOOK, H, CID = "TAPEOUT_PQ_TEST_31337_PASSPHRASES", 4, 31337
W = {"k": "everyday one two three four", "k2": "second key five six seven", "b": "backup seed eight nine ten", "b2": "another seed eleven twelve"}
WRONG = "this is the wrong passphrase"
SHOP, TOKEN, REVERTER, SAFE = "0x" + "50" * 20, "0x" + "70" * 20, "0x" + "60" * 20, "0x" + "5a" * 20
n, LOG = 0, []


def ok(c, what):
    global n
    if not c:
        print(f"FAILED ({PART}): {what}\n---- the last output:\n{LOG[-1] if LOG else ''}")
        raise SystemExit(1)
    n += 1


def words(new="k2", old="k", **kw):
    return {"everyday": W[old], "new": W[new], "new-again": W[new], "backup": W["b"], "backup-again": W["b"], "new-seed": W["b2"], **kw}


def env(home, secrets):
    e = {k: v for k, v in os.environ.items() if not k.startswith("TAPEOUT_PQ")}
    e.update(HOME=home, XDG_CONFIG_HOME=home + "/.config", PYTHONWARNINGS="ignore", PYTHONUSERBASE=site.getuserbase(), **({} if secrets is None else {HOOK: json.dumps(secrets)}))
    return e


def own(*args, code=0, has=(), home=None, secrets=None, stdin="yes\n", cmd=None):
    if time.time() - int(A.rpc(url, "eth_getBlockByNumber", ["latest", False])["timestamp"], 16) > 60:
        mine(1)                                                                   # a busy computer: a chain that stands still for two minutes is refused
    r = subprocess.run(cmd or [sys.executable, OWNER, *map(str, args)], input=stdin, capture_output=True, text=True, env=env(home or HOME, secrets or words()))
    LOG.append(f"$ {' '.join(map(str, args))}\n{r.stdout}{r.stderr}[exit {r.returncode}]\n")
    ok(r.returncode == code, f"{args[:2]}: exit {code} expected")
    for x in [has] if isinstance(has, str) else has:
        ok(x in r.stdout, f"{args[:2]}: should say {x!r}")
    ok("Traceback" not in r.stdout + r.stderr and not r.stderr.strip(), f"{args[:2]}: nothing on stderr")
    if code in (1, 3) and "停下了" in r.stdout:
        ok("这次运行" in r.stdout and "下一步" in r.stdout, f"{args[:2]}: a refusal says whether anything was signed, and what next")
    return r.stdout


def cast(text, home=None, code=0):
    """Runs the printed line; only the placeholder for the sender's account is replaced."""
    line = [x for x in text.splitlines() if x.startswith("cast send ")][-1]
    ok("--account 你的付款账户名" in line, "a placeholder for the sender")
    r = subprocess.run(line.replace("--account 你的付款账户名", f"--json --unlocked --from {RICH}"), shell=True, capture_output=True, text=True, env=env(home or HOME, None))
    LOG.append(f"$ {line}\n{r.stdout[:3000]}{r.stderr}")
    ok(r.returncode == code, "the printed cast line works")
    return json.loads(r.stdout)


def mine(k=3):
    A.rpc(url, "anvil_mine", [hex(k)])


def send(text, home=None):
    """Sends what was printed, asks landed before and after it is final."""
    tx = cast(text, home)["transactionHash"]
    return tx


LAST = []


def settled(text, has="成了", code=0, home=None, secrets=None):
    tx = send(text, home)
    LAST[:] = [tx]
    mine()
    return own("landed", tx, has=has, code=code, home=home, secrets=secrets)


def data_of(text):
    return re.findall(r"^data  (0x[0-9a-f]+)$", text, re.M)


def leaf_of(text):
    return int(re.search(r"用的是第 (\d+) 片叶子", text)[1])


def acct(home=None):
    return json.load(open(os.path.join(home or HOME, "tapeout-pq-owner/account.json")))


def state(home=None):
    return json.load(open(acct(home)["signer"]))


def bal(a):
    return int(A.rpc(url, "eth_getBalance", [a, "latest"]), 16)


def get(name):
    return O.look(urls, acct()["address"])[0][name]


def open_account(home, delay=7, more=()):
    """init, the verifier, deploy-data, accept, by the printed lines. Returns the account's address."""
    usb = os.path.join(TMP, os.path.basename(home) + "-usb")
    os.makedirs(home)
    os.makedirs(usb)
    seed = usb + "/seed.json"
    own("init", "--chain", CID, "--rpc", urls[0], "--rpc", urls[1], "--height", H, "--backup-file", usb + "/none/seed.json", *more, home=home, code=1, has="没有文件夹")   # no USB stick: nothing is kept, the next line starts afresh
    own("init", "--chain", CID, "--rpc", urls[0], "--rpc", urls[1], "--height", H, "--backup-file", seed, *more, home=home, secrets=words("k"), has="读回来核对过")
    own("init", home=home, has="读回来核对过")                                    # started again: nothing new
    for opt, val in (("--backup-file", seed + "2"), ("--chain", "1"), ("--height", "9"), ("--backup-index", "3"), ("--witness", "/none.json")):
        own("init", opt, val, home=home, code=2, has=("和这次不同", opt, "什么都没改"))      # an option that would have been ignored is refused
    v = cast(own("deploy-data", home=home, has="验证备份钥匙的合约"), home)["contractAddress"]
    d = cast(own("deploy-data", "--delay-days", delay, "--verifier", v, home=home, has=(f"建议 {O.SHORT_DELAY // 86400} 天以上", f"3 倍时间（{3 * delay} 天）", "谁也挡不住")), home)
    if home == HOME:
        own("accept", d["contractAddress"], d["transactionHash"], home=home, code=3, has="等几分钟")
    mine()
    own("accept", d["contractAddress"], d["transactionHash"], "--safe", SAFE, "--sender", RICH, home=home, has=("验收通过", "默认位置"))
    A.rpc(url, "anvil_setBalance", [d["contractAddress"], hex(5 * 10**18)])
    return d["contractAddress"], seed


def liar(rule):
    """A server that answers as the chain does, but for what rule(method, params) gives: {"result": …}, {"error": …}, or "drop"."""
    class Liar(http.server.BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            q.setdefault("params", [])
            r = rule(q["method"], q["params"])
            if r == "drop":
                self.close_connection = True
                return
            try:
                r = r or {"result": A.rpc(url, q["method"], q["params"])}
            except RuntimeError as e:
                r = {"error": str(e)}
            r = json.dumps({"jsonrpc": "2.0", "id": 1, **r}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(r)))
            self.end_headers()
            self.wfile.write(r)

        def log_message(self, *a):
            pass
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Liar)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{s.server_address[1]}"


def mute(answer=None):
    """Lies only about the run of signed bytes: with `answer`, or no answer at all."""
    return liar(lambda m, p: ({"result": answer} if answer else "drop") if m == "eth_call" and p[0].get("from") == O.ANYONE else None)


def thief(seed_file, name, new_backup=O.NO_BACKUP):
    """A recovery started by somebody else who has the backup seed."""
    d = acct()
    folder = os.path.join(TMP, name)
    os.makedirs(folder)
    led, hw = PQ.KeyLedger.create(folder + "/ledger"), PQ.FileHighWater.create(folder + "/mark")
    sg = PQ.Signer.new(PQ.WotsKey.generate(H), folder + "/s", ledger=led, high_water=hw)
    x = O.recover(KF.open_backup(seed_file, W["b"]), sg, led, urls, CID, d["address"], d["codeHash"], new_backup=new_backup, now=int(time.time()), saved=O.THROWAWAY, escalate=get("vetoes") >= 2)
    A.rpc(url, "eth_sendTransaction", [{"from": RICH, "to": x.to, "data": "0x" + x.data.hex(), "gas": hex(x.gas)}])
    mine()
    ok(get("pendingRoot") == int.from_bytes(sg.key.root, "big"), "the thief's recovery is pending")
    return get("pendingRoot")


def splice(addr, seed, home_):
    """His recovery with the owner's new key and proof, taken from the transaction data, and a backup key of his own."""
    his, d = KF.open_backup(seed, W["b"]), acct(home_)
    raw = json.load(open(json.load(open(home_ + "/tapeout-pq-owner/recover.json"))["signer"] + ".signed.recovery"))["data"]
    k, _, _, pop = O.decode(["uint256", "uint256", O.V.KEY_T, O.V.KEY_T, "bytes", "bytes", "bytes"], bytes.fromhex(raw)[4:])[2:6]
    k, now_, own_seed = O.V.Key(*k), O.look(urls, addr)[0], os.urandom(32)
    sk, pk = B.derive(his, d["backupIndex"])
    nsk, npk = B.derive(own_seed, 0)
    nb = O.V.Key.ext(d["verifier"], npk)
    op = O.V.RecoveryOp(CID, addr, now_["backupEpoch"], now_["backupNonce"], int(time.time()) + 3000, k, nb, d["verifier"])
    body = op.calldata(O.V.ext_proof(pk, B.sign_checked(sk, op.digest())), pop,
                       O.V.ext_proof(npk, B.sign_checked(nsk, O.V.pop_digest(CID, addr, O.V.POP_NEW_BACKUP, now_["backupEpoch"] + 1, nb))))
    A.rpc(url, "eth_sendTransaction", [{"from": RICH, "to": addr, "data": "0x" + body.hex(), "gas": hex(8_000_000)}])
    mine()
    ok(get("pendingRoot") == int.from_bytes(k.root, "big") and get("pendingBackupRoot") == int.from_bytes(nb.root, "big"), "the splice is pending")


def this_python(line):
    """The printed `python3`, run by the Python that runs this test: the one on PATH may be another, without the packages."""
    return line.replace("python3 ", shlex.quote(sys.executable) + " ", 1)


def at_terminal(line, answers, home):
    """`line` typed in a new terminal, no variable of ours set. answers: [(part of the prompt, what is typed)]."""
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(os.path.dirname(HERE))
        os.execvpe("/bin/sh", ["/bin/sh", "-c", this_python(line)], env(home, None))
    out, todo, end = b"", list(answers), time.time() + 120
    while time.time() < end:
        if select.select([fd], [], [], 0.2)[0]:
            try:
                got = os.read(fd, 65536)
            except OSError:
                break
            if not got:
                break
            out += got
        if todo and todo[0][0].encode() in out.split(b"\x00")[-1]:
            time.sleep(0.3)                                                       # getpass flushes what was typed too early
            os.write(fd, todo.pop(0)[1].encode() + b"\n")
            out += b"\x00"                                                        # each prompt is answered once
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) if hasattr(os, "waitstatus_to_exitcode") else os.WEXITSTATUS(os.waitpid(pid, 0)[1])
    text = out.replace(b"\x00", b"").decode(errors="replace").replace("\r\n", "\n")
    LOG.append(f"$ {line}   (terminal)\n{text}[exit {code}]\n")
    ok(not todo, f"asked for {[t for t, _ in todo]}")
    return code, text


KILLER = """
import os, signal, sys
sys.path.insert(0, %r)
target, when, nth = sys.argv[1], sys.argv[2], int(sys.argv[3])
sys.argv = ["owner.py"] + sys.argv[4:]
import owner
where, name = target.rsplit(".", 1)
where = eval(where, {"owner": owner, "O": owner.O, "PQ": owner.PQ, "RH": owner.RH, "KF": owner.KF, "T": owner.T, "os": os})
real, seen, last = getattr(where, name), [], owner.O.last_rotation
on = [not when.startswith("last ")]                       # "last before": counted from the moment last_rotation() is called
when = when.split()[-1]
def begin(*a, **kw):
    on[0] = True
    return last(*a, **kw)
owner.O.last_rotation = begin
def f(*a, **kw):
    if on[0]:
        seen.append(1)
    die = lambda: (sys.stdout.flush(), os.kill(os.getpid(), signal.SIGKILL))
    if when == "before" and len(seen) == nth:
        die()
    out = real(*a, **kw)
    if when == "after" and len(seen) == nth:
        die()
    return out
setattr(where, name, f)
sys.exit(owner.main(sys.argv[1:]))
""" % HERE


def killed(at, *args, home=None, secrets=None, stdin="yes\n"):
    target, when, nth = at
    return own(*args, home=home, secrets=secrets, stdin=stdin, code=-signal.SIGKILL, cmd=[sys.executable, "-c", KILLER, target, when, str(nth), *map(str, args)])


def private(home):
    """Files 0600, folders 0700."""
    for d, _, fs in os.walk(os.path.join(home, "tapeout-pq-owner")):
        ok(stat.S_IMODE(os.stat(d).st_mode) == 0o700, f"{d} is 0700")
        for f in fs:                                                              # watch.json is recovery_watch.py's own, no secret
            ok(f == "watch.json" or stat.S_IMODE(os.stat(os.path.join(d, f)).st_mode) == 0o600, f"{f} is 0600")


def no_secret():
    """Everything that was printed and every file, except inside the encrypted files, which are opened here."""
    secrets, sealed = {("passphrase", w.encode()) for w in [*W.values(), WRONG]}, 0
    for d, _, fs in os.walk(TMP):
        for f in fs:
            p = os.path.join(d, f)
            for w in W.values():
                try:
                    s = KF.read_everyday(p, w)[1][:32] if f.endswith(".key") else KF.open_backup(p, w) if f == "seed.json" else None
                except KF.BadKeyFile:
                    continue
                if s:
                    sealed += 1
                    secrets |= {("seed", s), ("seed", s.hex().encode()), ("seed", s.hex().upper().encode())}
                    break
    ok(sealed >= 4, f"the test opened the key files ({sealed})")
    text = "\n".join(LOG).encode()
    ok(len(text) > 10_000 and all(s not in text for _, s in secrets), "no seed and no passphrase in what was printed")
    files = 0
    for d, _, fs in os.walk(TMP):
        for f in fs:
            p = os.path.join(d, f)
            raw = open(p, "rb").read() if stat.S_ISREG(os.stat(p).st_mode) else b""
            files += 1
            ok(all(s not in raw for _, s in secrets), f"no secret in {p}")
    ok(files > 30, "files were searched")


def delay_over(addr):
    ready = get("readyAt")
    for i in range(40):                                                           # instead of the wait: readyAt is moved in storage
        slot = hex(i)
        v = int(A.rpc(url, "eth_getStorageAt", [addr, slot, "latest"]), 16)
        if any((v >> sh_) & (2**64 - 1) == ready for sh_ in range(0, 200, 8)):
            sh_ = next(k for k in range(0, 200, 8) if (v >> k) & (2**64 - 1) == ready)
            A.rpc(url, "anvil_setStorageAt", [addr, "0x" + i.to_bytes(32, "big").hex(), "0x" + (v - ((ready - int(time.time()) + 60) << sh_)).to_bytes(32, "big").hex()])
            break
    ok(get("readyAt") < time.time(), "the delay is over")


def token():
    """A coin with 6 decimals; the account has 7.5 of it."""
    A.rpc(url, "anvil_setCode", [TOKEN, "0x" + "5f3560e01c" + "8063313ce56714602a57" + "806370a0823114603357" + "8063a9059cbb14603c57" + "5f5ffd" + "00" * 4
                                 + "5b60065f5260205ff3" + "5b5f545f5260205ff3" + "5b6024355f54035f5560015f5260205ff3"])
    A.rpc(url, "anvil_setStorageAt", [TOKEN, "0x" + "00" * 32, "0x" + (7_500_000).to_bytes(32, "big").hex()])


def journey():
    # ---- a calm day
    HOME_ = HOME
    addr, seed = open_account(HOME_)
    d = acct()
    ok(d["format"] == "TAPEOUT-PQ-ACCOUNT-v1" and d["address"] == addr and d["root"] == open(d["keyFile"]).read().split('"root": "')[1][:64], "account.json")
    own("status", has=("默认位置", "没有要做的事", "用了 0 / 14"))
    before = state()
    for args, says in ((("0x52908400098527886E0F7030069857D2E4169Ee7", "1"), "大小写校验不对"), (("0x" + "00" * 20, "1"), "零地址"), ((SHOP, "9"), "余额不够"), ((REVERTER, "1"), "会失败"),
                       ((addr, "1"), "账户自己")):
        own("pay", *args, code=1, has=(says, "没有签任何东西"))
    for bad in ("0", "1e3", "-1", "0.0000000000000000001", "x", "NaN"):
        own("pay", SHOP, *(["--", bad] if bad == "-1" else [bad]), code=2, has="金额")
    own("pay", SHOP, "1", code=1, stdin="no\n", has="没有得到确认")
    own("pay", SHOP, "1", code=1, stdin="", has="没有得到确认")
    own("pay", SHOP, "1", code=1, secrets=words(everyday=WRONG), has=("日常钥匙文件打不开", "口令不对"))
    own("pay", SHOP, "1", "--minutes", "5", code=1, has="6 到 1440")
    out = own("pay", SHOP, "9", "--minutes", "5", "--replaces", "3", code=1, has=("有 3 个原因", "6 到 1440", "余额不够", "没有签过东西"))
    ok("将要签名" not in out, "all the reasons, before the yes and the passphrase")
    ok(state() == before, "no refusal used a leaf")
    code, t = at_terminal(f"python3 scripts/owner.py pay {SHOP} 0.1", [("输入 yes", "yes"), ("文件的口令", WRONG), ("文件的口令", W["k"])], HOME)
    ok(code == 0 and "还可以试 2 次" in t and "签好了" in t, "a second try at the passphrase")
    A.rpc(url, "anvil_setBalance", [addr, hex(5 * 10**18)])
    late = lambda: liar(lambda m, p: {"result": {**(b := A.rpc(url, m, p)), "timestamp": hex(int(b["timestamp"], 16) + 7200)}} if m == "eth_getBlockByNumber" else None)  # noqa: E731
    other = A.rpc(url, "eth_sendTransaction", [{"from": RICH, "to": SHOP, "value": "0x0"}])
    mine()
    own("landed", other, "--rpc", late(), "--rpc", late(), code=1, has=("到此为止", "--replaces 0"))
    own("resend")
    t = own("pay", SHOP, "0.1", "--replaces", "0", has=("将要签名", "付 0.1 币给 " + SHOP, "第 1 片", "landed"))
    tx = send(t)
    own("landed", tx, code=3, has="还没最终确认")
    mine()
    own("landed", tx, has="成了，已最终确认")
    ok(bal(SHOP) == 10**17, "paid")
    own("landed", "0x" + "ab" * 32, code=3, has="还不知道")
    own("landed", "0xab", code=2, has="交易哈希")
    other = A.rpc(url, "eth_sendTransaction", [{"from": RICH, "to": SHOP, "value": "0x0"}])
    mine()
    own("landed", other, code=1, has=("没有这个操作", "以前已经确认上链", "不用再发"))

    # ---- signed twice only when the owner says so
    a = own("pay", SHOP, "0.1")
    at = state()["next"]
    own("pay", SHOP, "0.1", code=1, has=("以前签过一笔", f"resend {leaf_of(a)}", "没有签任何东西"))
    b = own("resend")
    ok(data_of(b) == data_of(a) and state()["next"] == at, "resend: the same bytes, no leaf")
    c = own("pay", SHOP, "0.2", "--replaces", leaf_of(a), has="两笔最多成一笔")
    had = bal(SHOP)
    settled(c)
    ok(bal(SHOP) == had + 2 * 10**17, "the replacement")
    own("resend", leaf_of(a), code=1, has="已经上链")

    # ---- a transaction with status 1 that did nothing
    t = own("pay", SHOP, "4")
    A.rpc(url, "anvil_setBalance", [addr, hex(10**18)])
    settled(t, code=1, has=("里面失败了", "什么都没发生"))
    A.rpc(url, "anvil_setBalance", [addr, hex(5 * 10**18)])

    # ---- one RPC of three is dead; then two
    dead, dead2 = "http://127.0.0.1:1", "http://127.0.0.1:2"
    three = lambda *u: [x for v in u for x in ("--rpc", v)]  # noqa: E731
    settled(own("pay", SHOP, "0.01", *three(urls[0], dead, urls[1])))
    own("status", *three(urls[0], urls[1], dead), has="没有回答的 RPC：127.0.0.1:1")
    at = state()
    own("pay", SHOP, "0.01", *three(urls[0], dead, dead2), code=3, has=("没有回答的 RPC：127.0.0.1:1，127.0.0.1:2", "没有签任何东西"))
    lag = liar(lambda m, p: time.sleep(5) if m == "eth_chainId" else None)
    own("status", *three(urls[0], lag), has=f"等 RPC {lag.split('//')[1]} 回答")
    own("pay", SHOP, "0.01", *three(urls[0], dead), code=3, has=("没有回答的 RPC：127.0.0.1:1。", "只配了两个时，坏一个"))
    ok(state() == at, "no leaf")

    # ---- the servers go silent after the signature: exit 3, the bytes are kept, and nothing is signed anew
    at = state()["next"]
    out = own("pay", SHOP, "0.01", *three(mute(), mute()), code=3, has=("签好了，也存盘了", "resend --rpc http://127.0.0.1:", f" {at}。", "不要重签"))
    ok(not data_of(out) and state()["next"] == at + 1, "one leaf, and no unchecked bytes are shown")
    settled(own("resend"))
    ok(state()["next"] == at + 1, "sent without another leaf")

    # ---- one server lies: its text is no line of its own, its log no alarm, its estimate no gas limit
    at, name = state(), lambda u: u.split("//")[1]
    fake = "x\n成了，已最终确认：叶子 0。\u2028成了\r\x1b[2K\u202e成了"
    for method in ("eth_getTransactionReceipt", "eth_getBlockByNumber", "eth_call", "eth_estimateGas"):
        bad = liar(lambda m, p: {"error": fake} if m == method else None)
        for cmd in (("landed", "0x" + "ab" * 32),) if method != "eth_estimateGas" else (("pay", SHOP, "0.01"),):
            out = own(*cmd, *three(urls[0], bad), code=3, has=(name(bad), "只列出其他的"))
            ok(not re.search("^\\s*成了", out, re.M) and not set("\x1b\r\u2028\u202e") & set(out), f"{method}: the server's text cannot pass for the tool's")
    bad = liar(lambda m, p: {"result": {"logs": [{"address": addr, "topics": [O.EXECUTED, "0x" + "00" * 31 + "09", "0x" + "00" * 31 + "09"]}]}} if m == "eth_getTransactionReceipt" else None)
    ok("你的钥匙" not in own("landed", "0x" + "ab" * 32, *three(urls[0], bad), code=3), "a log that one server invents is no theft")
    greedy = liar(lambda m, p: {"result": hex(20_000_000)} if m == "eth_estimateGas" else None)
    own("pay", SHOP, "0.01", *three(urls[0], greedy), code=3, has=("gas 差得太多", name(greedy), "没有签任何东西"))
    ok(state() == at, "no leaf")

    # ---- what the core says is passed on
    ok("作废" in owner.explain(O.Refuse("what leaf 14 signed earlier can still land. Leaf 14 is burned. This signer has no other leaf. x"))[2], "a burned leaf is not to be sent")
    ok("没有否决" in owner.explain(O.Refuse("what leaf 14 signed earlier can still land. load(signer, 14) has it: check() and send that. This signer has no other leaf. x"
                                        + O._then({"escalated": False})))[1], "a rotation alone vetoes nothing")
    ok(all(len(owner.notes(x)) == 1 and not re.search("[A-Z]{4}|rotation", owner.notes(x)[0]) for x in (
        O._then({"escalated": False}), O._then({"escalated": True}), " Leaf 3 signed a rotation that cancels this recovery too. If it lands first, this veto fails and is not needed.",
        " This rotation cancels no recovery. Look now: if one is pending that is not yours, the new key must act against it as soon as this has landed and adopt() is done.")), "in Chinese")

    # ---- the run after the signature says it would fail: the leaf is spent, and the advice names it
    at, no = state()["next"], "0x" + "00" * 32
    own("pay", SHOP, "0.01", *three(mute(no), mute(no)), code=1, has=("结果会失败", f"叶子 {at} 已经用掉", f"--replaces {at}", "这次运行签过叶子"))
    settled(own("pay", SHOP, "0.01", "--replaces", at))
    e = O.WouldFail("x", 14, True)
    ok("保留叶子" in owner.explain(e)[2] and "--replaces" not in owner.explain(e)[2], "a reserved leaf is not replaced")

    # ---- somebody else's leaf has landed: theft is named
    real_state = open(d["signer"]).read()
    lie = json.loads(real_state)
    json.dump({**lie, "next": 1}, open(d["signer"], "w"))
    own("status", code=1, has=("！！", "被偷了", "rotate --stolen", "restored"))
    open(d["signer"], "w").write(real_state)
    ok("被偷了" in owner.explain(PQ.StateLost("state is behind the chain (next 1 < 2)"))[2], "and where signing is refused")

    # ---- tests' aids are for the test chain only
    real = os.path.join(TMP, "real")
    os.makedirs(real)
    json.dump({**d, "chainId": 56}, open(real + "/account.json", "w"))
    own("pay", SHOP, "1", "--yes", "--account", real, code=2, has="--yes 只能用在")
    own("backup", "new", "--backup-file", real + "/s", "--account", real, code=2, has="只能用在本机测试链")
    r = subprocess.run([sys.executable, OWNER, "backup", "new", "--backup-file", real + "/s", "--account", real], input="x\n" * 9, capture_output=True, text=True,
                       env=env(HOME, None), start_new_session=True)
    LOG.append(r.stdout + r.stderr)
    ok(r.returncode == 2 and "没有终端" in r.stdout and not os.path.exists(real + "/s"), "a passphrase from a pipe is refused")

    # ---- the alert, and the command in it, typed as it is
    w = own("watch", "--name", "t")
    accept = [x for x in w.splitlines() if x.startswith("python3 scripts/recovery_watch.py")][0]
    sh = lambda line: subprocess.run(this_python(line), shell=True, cwd=os.path.dirname(HERE), capture_output=True, text=True, env=env(HOME, None))  # noqa: E731
    r = sh(accept)
    ok(r.returncode == 0 and "baseline saved" in r.stdout, "the watch takes the printed values: " + r.stdout + r.stderr)
    evil = thief(seed, "thief1")
    own("status", code=1, has=("有人用备份钥匙发起了恢复", "veto --pending"))
    own("pay", SHOP, "0.01", code=1, has="恢复正在等待")
    r = sh(accept.split(" --accept")[0])
    ok(r.returncode == 1 and "RECOVERY PENDING" in r.stdout, "the watch alerts")
    line = re.search(r"python3 scripts/owner\.py veto --pending 0x[0-9a-f]+", r.stdout)[0]
    own("veto", "--pending", hex(evil + 1), code=1, has="不是这一个")
    own("veto", "--pending", "123", code=1, has="--pending 要写 0x")
    code, t = at_terminal(line, [("输入 yes", "yes"), ("口令", W["k"])], HOME)
    ok(code == 0 and "签好了" in t and "默认位置" in t, "the literal command from the alert, in a new terminal")
    at = state()["next"]
    code, t2 = at_terminal(line, [("口令", W["k"])], HOME)
    ok(code == 0 and data_of(t2) == data_of(t) and state()["next"] == at, "typed again: the same veto, no second leaf")
    settled(t2, has=("恢复被否决了", "新的备份种子"))
    ok(get("pendingRoot") == 0 and get("vetoes") == 1, "vetoed")
    own("status", code=1, has=("备份钥匙在别人手里", "开一个新账户", "evacuate"))
    own("veto", "--pending", hex(evil), code=1, has="没有等待中的恢复")

    # ---- a new everyday key; the second passphrase is wrong at first
    root, at = acct()["root"], state()["next"]
    own("rotate", code=1, secrets=words(**{"new-again": WRONG}), has=("没有用它签任何东西", "同一把钥匙"))
    j = json.load(open(HOME + "/tapeout-pq-owner/rotate.json"))
    ok(state()["next"] == at and json.load(open(j["signer"]))["next"] == 0, "nothing signed with either key")
    own("rotate", "--new-key", code=1, secrets=words(**{"new-again": WRONG}), has="没有用它签任何东西")
    ok(json.load(open(HOME + "/tapeout-pq-owner/rotate.json"))["keyFile"] != j["keyFile"], "--new-key: nothing was signed with the first one, so it may go")
    j = json.load(open(HOME + "/tapeout-pq-owner/rotate.json"))
    t = own("rotate")
    j2 = json.load(open(HOME + "/tapeout-pq-owner/rotate.json"))
    ok(j2["keyFile"] == j["keyFile"] and state()["next"] == at + 1, "the same new key, one leaf")
    ok(acct()["root"] == root, "account.json still names the old key")
    again = own("rotate", has="已经签过，还有效")
    ok(data_of(again) == data_of(t) and state()["next"] == at + 1, "asked again: the same bytes")
    own("rotate", "--new-key", code=1, has="还可能上链")
    own("rotate", "--first", SHOP, "0.01", code=1, has=("内容和这次写的不同", f"resend {at}", "--again", "没有签任何东西"))
    snap = A.rpc(url, "evm_snapshot", [])                                          # a recovery appears after it was signed
    evil = thief(seed, "thief-between")
    own("rotate", "--pending", hex(evil), code=1, has=("内容和这次写的不同", "--again"))
    again = own("rotate", has=("换成新的日常钥匙 0x" + j2["root"], "挡不住它", f"veto --pending 0x{evil:064x}"))
    ok(data_of(again) == data_of(t) and state()["next"] == at + 1, "the same bytes, and what they do not do")
    A.rpc(url, "evm_revert", [snap])
    t2 = own("rotate", "--again", "--first", SHOP, "0.01", has=("内容：付 0.01 币给 " + SHOP, "换成新的日常钥匙"))
    own("rotate", code=1, has=("内容和这次写的不同", "付 0.01 币"))
    ok(leaf_of(t2) == at + 1 and json.load(open(HOME + "/tapeout-pq-owner/rotate.json")) == j2 and j2["root"] in data_of(t2)[0], "--again: another leaf, the same new key")
    snap, before = A.rpc(url, "evm_snapshot", []), acct()
    cast(t2)
    for cmd in ("rotate", "landed"):                                               # in a block, not final; then the block goes away
        own(cmd, *(["0x" + "ab" * 32] if cmd == "landed" else []), code=3)
    own("rotate", code=3, has=("还没最终确认", "旧钥匙文件都留着"))
    ok(acct() == before and os.path.exists(HOME + "/tapeout-pq-owner/rotate.json"), "the new key is not installed before that")
    A.rpc(url, "evm_revert", [snap])
    mine()
    own("resend", has="签好了")
    settled(t2, has="现在用新的日常钥匙")
    ok(acct()["root"] == j2["root"] and get("epoch") == 1 and not os.path.exists(HOME + "/tapeout-pq-owner/rotate.json"), "installed")
    new = words("k", "k2")
    settled(own("pay", SHOP, "0.01", secrets=new), secrets=new)

    # ---- once a year; paper
    own("backup", "check", "--backup-file", seed, has="就是这个账户的备份种子")
    own("backup", "check", "--backup-file", seed, code=1, secrets=words(backup=WRONG), has=("备份种子文件打不开", "口令不对"))
    at = state()
    own("drill", secrets=new, has=("日常钥匙文件能打开", "备份种子能打开"))
    ok(state()["next"] == at["next"], "a drill uses no leaf")
    fake = TMP + "/openssl"                                                       # lists the algorithm, and signs something else
    open(fake, "w").write("#!/bin/sh\ncase $1 in list) echo SLH-DSA-SHA2-128s;; *) head -c 7856 /dev/zero;; esac\n")
    os.chmod(fake, 0o700)
    os.environ["OPENSSL"] = fake
    out = own("drill", secrets=new, code=1, has=("两套签名程序的结果不同", "没有交出来", "换一台"))
    del os.environ["OPENSSL"]
    folder = HOME + "/tapeout-pq-owner"
    other = own("status", "--account", folder, code=1)                                     # another account: its commands must name it
    own("restored", "--account", folder, has="（或 2、3）")
    for x in (own("drill", "--account", folder, code=1, secrets=words(everyday=WRONG)), own("card", "--account", folder), own("watch", "--account", folder), other):
        ok(all("--account " + folder in x_ or "新文件夹" in x_ or "--address " in x_ for x_ in x.splitlines() if "python3 scripts/owner.py" in x_), "the printed commands name the account")
    ok("--rpc" not in out, "that is no trouble with an RPC")
    folder_ = HOME + "/tapeout-pq-owner"                     # the variable, from another home
    r = subprocess.run([sys.executable, OWNER, "status"], capture_output=True, text=True, env={**env(real, None), "TAPEOUT_PQ_ACCOUNT": folder_})
    ok(r.returncode == 1 and "（$TAPEOUT_PQ_ACCOUNT）" in r.stdout and addr in r.stdout, "$TAPEOUT_PQ_ACCOUNT")
    r = subprocess.run([sys.executable, OWNER, "restored"], capture_output=True, text=True, env={**env(real, None), "TAPEOUT_PQ_ACCOUNT": folder_})
    ok(f"owner.py rotate --account {folder_}/account.json --from-reserve" in r.stdout, "a new terminal may not have the variable: the commands name the account")
    for x in ("init backup deploy-data accept status pay resend landed veto evacuate rotate restored recover finalize drill watch card").split():
        own(x, "--help", has=f"例子：\n  python3 scripts/owner.py {x}")
    own("card", "--out", TMP + "/card.txt", has=(owner.checksum(addr), "备份公钥      " + acct()["backupPk"], "第一个小时", "被偷、被人看过", "最多否决两次"))
    own("restored", has=("第 1 种", "第 2 种", "第 3 种"))
    ok(own("restored") and not os.path.exists(HOME + "/tapeout-pq-owner/DO-NOT-SIGN.json"), "explaining changes nothing")

    # ---- account.json is gone, in a folder that has been used
    os.rename(folder + "/account.json", TMP + "/away.json")
    for cmd in (("status",), ("accept", addr, "0x" + "ab" * 32)):
        out = own(*cmd, code=1, has=("已经签过东西", "把另存的 account.json 放回"))
        ok("运行 accept" not in out, "accept is not the way back")
    os.rename(TMP + "/away.json", folder + "/account.json")

    # ---- a copy of the folder, and the folder put back from a copy
    folder = HOME + "/tapeout-pq-owner"
    shutil.copytree(folder, TMP + "/copy")
    own("pay", SHOP, "0.01", "--account", TMP + "/copy", code=1, secrets=new, has=("拷贝来的", "restored"))
    os.rename(folder, TMP + "/original")
    shutil.copytree(TMP + "/copy", folder)
    own("pay", SHOP, "0.01", code=1, secrets=new, has=("拷贝来的", "restored"))
    shutil.rmtree(folder)
    os.rename(TMP + "/original", folder)
    settled(own("pay", SHOP, "0.01", secrets=new), secrets=new)

    # ---- the assets out, while a second recovery is pending
    evil = thief(seed, "thief2")
    token()
    own("pay", SHOP, "0.01", "--pending", hex(evil), secrets=new)
    other = liar(lambda m, p: {"result": "0x" + (7_500_001).to_bytes(32, "big").hex()} if m == "eth_call" and p[0].get("to") == TOKEN and p[0]["data"].startswith("0x70a08231") else None)
    t = own("evacuate", "--token", TOKEN, "--token", "0x" + "77" * 20, *three(urls[0], other), code=1, secrets=new,
            has=("以前签过、现在还能上链的", "付 0.01 币给 " + SHOP, "说法不同", "没有合约", "币（全部）", "这些没有搬"))
    ok(len(data_of(t)) == 1, "the coins move although the servers disagree on a token")
    t = own("evacuate", "--token", TOKEN, secrets=new, has=("7.5 个代币", "搬走"))
    lines, was = [x for x in t.splitlines() if x.startswith("cast send ")], state()["next"]
    ok(len(lines) == 2, "one operation for each asset")
    own("landed", "0x" + "cd" * 32, code=3, secrets=new, has=("说不准", "好几笔"))
    t2 = own("evacuate", "--token", TOKEN, secrets=new)
    ok(data_of(t2) == data_of(t) and state()["next"] == was, "asked again: the same two")
    for x in lines:
        settled(x, has="成了", secrets=new)
    own("evacuate", "--token", TOKEN, code=1, secrets=new, has=(f"不搬代币 {TOKEN}：余额是 0", "没有可以搬的"))
    ok(bal(addr) == 0 and bal(SAFE) > 0 and int(A.rpc(url, "eth_getStorageAt", [TOKEN, "0x0", "latest"]), 16) == 0, "everything is at the safe address")

    # ---- the state file is lost while that recovery is pending: one reserved leaf vetoes and rotates
    os.remove(acct()["signer"])
    own("veto", "--pending", hex(evil), code=1, secrets=new, has="restored")
    own("restored", "--case", "2", has="记下了")
    out = own("status", code=1, has=("第 2 种情况", "rotate --from-reserve --pending"))
    ok("evacuate" not in out and "veto" not in out, "status advises only what is not refused")
    own("veto", "--pending", hex(evil), code=1, secrets=new, has="第 2 种")
    own("rotate", "--from-reserve", "--pending", hex(evil), code=1, secrets=new, has="没有得到确认")
    reserve = "台账和高水位都是原件 别处也没有人再用这把钥匙\nyes\n"
    ok("k2.r1" not in acct()["signer"], "nothing taken without the sentence")
    killed(("PQ.Signer.recover", "after", 1), "rotate", "--from-reserve", "--pending", hex(evil), secrets=new, stdin=reserve)
    t = own("rotate", "--from-reserve", "--pending", hex(evil), secrets=new, stdin=reserve)
    ok(leaf_of(t) == 14, "the first reserved leaf, although the first call died after taking it")
    settled(t, secrets=new, has="现在用新的日常钥匙")
    ok(get("pendingRoot") == 0 and get("epoch") == 2 and not os.path.exists(folder + "/DO-NOT-SIGN.json"), "vetoed and rotated in one")
    A.rpc(url, "anvil_setBalance", [addr, hex(5 * 10**18)])
    settled(own("pay", SHOP, "0.01"))

    # ---- the whole computer is lost: a new one, account.json and the backup seed from elsewhere
    paper = TMP + "/usb-account.json"
    shutil.copy(folder + "/account.json", paper)
    home2 = os.path.join(TMP, "home2")
    os.makedirs(home2)
    base = ("recover", "--from", paper, "--backup-file", seed)
    own(*base, home=home2, code=2, has="--new-backup 1")
    own(*base, "--no-backup", home=home2, code=1, stdin="yes\nyes\n", has=("永远拿不回来", "没有得到确认"))
    ok(not glob.glob(home2 + "/tapeout-pq-owner/keys/*"), "no key before the sentence is typed")
    out = own(*base, "--new-backup", "1", home=home2, code=1, secrets=words(backup=WRONG), has="口令不对")
    ok(-1 < out.find("你自己的监控也会报警") < out.find("将要签名"), "his own monitor will raise the alarm: said before the yes")
    home3 = os.path.join(TMP, "home3")
    os.makedirs(home3)
    there = home3 + "/tapeout-pq-owner"                      # the old folder is still in the default place: what is printed must not open that one
    t = own(*base, "--no-backup", "--account", there, stdin="我放弃备份钥匙 以后丢了日常钥匙就永远失去这个账户\nyes\n", has="以后的备份钥匙：没有")
    ok(json.load(open(home3 + "/tapeout-pq-owner/recover.json"))["newBackup"] is None and len(data_of(t)[0]) < 2 * 12_000, "signed without a next backup key, and not sent")
    ok(f"owner.py landed --account {there}/account.json 交易哈希" in t, "the next step names the new folder")
    own("recover", "--new-backup", "1", home=home3, code=1, has="不是这个")
    out = own(*base, "--new-backup", "1", *three(mute(), mute()), home=home2, code=3, has=("谁也取消不了，包括你自己", "等 3 倍时间", "签好了，也存盘了", "resend --rpc http://", " recovery。", "0（新钥匙的"))
    ok("没有签任何东西" not in out, "a recovery that was signed but not checked is not called unsigned")
    t = own("resend", "recovery", home=home2, has="已经签过，还有效")
    settled(t, home=home2, has=("恢复已经发起", "finalize"))
    own("recover", home=home2, code=3, has="不用再签")
    own("finalize", home=home2, code=3, has="还没到时候")
    own("status", home=home2, code=1, has=("你自己发起的恢复", "！！记录过备份种子泄露"))      # the thief of before had the same seed
    own("watch", home=home2, has="--expect 0x")
    own("finalize", code=1, has="不是这个文件夹发起的")
    delay_over(addr)
    own("finalize", *three(urls[0], greedy), home=home2, code=3, has=("gas 差得太多", name(greedy)))
    cast(own("finalize", home=home2, has="等待期已满"), home2)
    mine()
    own("finalize", home=home2, has="现在用新的日常钥匙")
    own("finalize", home=home2, has=("早就完成了", "status"))
    own("status", code=1, has=("只有两种可能", "备份钥匙也换了"))
    e = acct(home2)
    ok(e["backupIndex"] == 1 and get("backupRoot") == int.from_bytes(O.V.Key.ext(e["verifier"], bytes.fromhex(e["backupPk"])).root, "big"), "the next backup key")
    settled(own("pay", SHOP, "0.01", home=home2, secrets=words("k", "k2")), home=home2)
    own("drill", "--backup-file", seed, home=home2, secrets=words("k", "k2"), has="备份种子能打开")
    own("pay", SHOP, "0.01", code=1, has="不是账户现在的钥匙")

    # ---- nothing is left but the printed card and the backup seed: its own command, in an empty home
    own("card", "--out", TMP + "/card2.txt", home=home2)
    line = [x for x in open(TMP + "/card2.txt").read().splitlines() if "recover --address" in x][0]
    os.rename(home2, TMP + "/gone")
    home4 = os.path.join(TMP, "home4")
    os.makedirs(home4)
    args = shlex.split(line.replace("种子文件", shlex.quote(seed)))[2:]
    typo = lambda i, f: [f(x) if k and args[k - 1] == i else x for k, x in enumerate(args)]  # noqa: E731
    own(*typo("--code-hash", lambda x: "0" * 64), home=home4, code=1, has="代码哈希不同")
    own(*typo("--address", lambda x: x.swapcase().replace("0X", "0x")), home=home4, code=1, has="大小写校验不对")
    own(*typo("--backup-file", lambda x: TMP + "/no.json"), home=home4, code=1, has="找不到备份种子文件")
    own(*args, home=home4, code=1, stdin="no\n", has="没有得到确认")
    ok(not os.path.exists(home4 + "/tapeout-pq-owner/account.json"), "nothing is written before the yes")
    t = own(*args, home=home4, stdin="yes\nyes\n", has=("代码和恢复卡一致", "现在的备份序号是 1", "签好了"))
    settled(t, home=home4, has=("恢复已经发起", "finalize"))
    own(*args, home=home4, code=3, has="不用再签")
    delay_over(addr)
    cast(own("finalize", home=home4, has="等待期已满"), home4)
    mine()
    own("finalize", home=home4, has="现在用新的日常钥匙")
    settled(own("pay", SHOP, "0.01", home=home4, secrets=words("k", "k2")), home=home4)
    private(home4)
    os.rename(TMP + "/gone", home2)
    private(HOME)
    private(home2)


def kills():
    addr, seed = open_account(HOME)
    folder = HOME + "/tapeout-pq-owner"
    old, new = "k", "k2"
    # ---- a payment, killed between the signature and the file that keeps it
    killed(("O._keep", "before", 1), "pay", SHOP, "0.1")
    at = state()["next"]
    t = own("resend", has="付 0.1 币")
    ok(state()["next"] == at and at == 1, "the same signature again, no second leaf")
    settled(t)
    ok(bal(SHOP) == 10**17, "and it pays")
    # ---- rotate: (where, was the new key saved by then). Each second start uses the same key and one leaf in all
    points = [(("T.build", "before", 1), False), (("PQ.Signer.new", "after", 1), False), (("KF.save_key", "after", 1), False), (("os.rename", "after", 1), True),
              (("O._saved", "after", 1), True), (("O._leaf", "after", 1), True), (("O._pop", "after", 1), True), (("O._keep", "before", 1), True),
              (("O._keep", "after", 1), True), (("owner.show", "after", 1), True)]
    for at, saved in points:
        who = words(new, old)
        leaf, had = state()["next"], set(glob.glob(folder + "/keys/*.key"))
        killed(at, "rotate", secrets=who)
        made = set(glob.glob(folder + "/keys/*.key")) - had
        ok(len(made) == saved, f"{at}: saved or not")
        t = own("rotate", secrets=who)
        after = set(glob.glob(folder + "/keys/*.key")) - had
        ok(len(after) == 1 and (not saved or after == made), f"{at}: the second start goes on with the same key")
        ok(state()["next"] == leaf + 1 and leaf_of(t) == leaf if "用的是第" in t else state()["next"] == leaf + 1, f"{at}: one leaf in all")
        for f in glob.glob(folder + "/keys/k*"):                                  # a key that was never saved has never signed
            if re.fullmatch(r".*/k\d+", f) and not os.path.exists(f + ".key"):
                ok(json.load(open(f))["next"] == 0, f"{at}: the lost key signed nothing")
        tx = send(t)
        mine()
        if at[0] == "O._saved":                                                   # and at the last step: the binding, and account.json
            killed(("O.adopt", "after", 1), "landed", tx, secrets=who)
        if at[0] == "O._leaf":
            killed(("owner.Ctx.save", "after", 1), "landed", tx, secrets=who)
        own("landed", tx, secrets=who, has="现在用新的日常钥匙")
        ok(not os.path.exists(folder + "/rotate.json") and acct()["root"] == O.b32(get("root")).hex(), f"{at}: installed")
        old, new = new, old
    ok(get("epoch") == len(points), "every rotation landed")
    settled(own("pay", SHOP, "0.1", secrets=words(new, old)), secrets=words(new, old))
    # ---- the state is lost, the reserved leaf was taken for a bare rotation, and then a thief starts a recovery
    os.remove(acct()["signer"])
    sure = "台账和高水位都是原件 别处也没有人再用这把钥匙\nyes\n"
    killed(("O._leaf", "after", 1), "rotate", "--from-reserve", secrets=words(new, old), stdin=sure)
    evil = thief(seed, "thief")
    own("rotate", "--pending", hex(evil), "--first", SHOP, "0.1", secrets=words(new, old), code=1, has=("只能单独换钥匙", "去掉 --first"))
    t = own("rotate", "--pending", hex(evil), secrets=words(new, old), has=("恢复还在等待！", "没有否决"))
    own("rotate", "--again", "--pending", hex(evil), secrets=words(new, old), code=1, has=("保留叶子", "resend"))
    settled(t, secrets=words(new, old), has=("现在用新的日常钥匙", "还有一个恢复在等待", "veto --pending"))
    old, new = new, old
    settled(own("veto", "--pending", hex(evil), secrets=words(new, old)), has="恢复被否决了")
    shown = "\n".join(owner.notes("something new that owner_v6.py says"))
    ok(shown == "something new that owner_v6.py says", "a note nobody translated is shown as it is")
    rotation = [x for x in open(O.__file__).read().splitlines() if "signed a rotation that anybody" in x]
    ok(rotation and "否决就失败" in owner.notes(" Leaf 3 signed a rotation that anybody who has it can still send. If … and ask landed().")[0], "the note on an open rotation")
    # ---- recover, on a new computer each time; the chain does not change, since nothing is sent
    paper = TMP + "/usb-account.json"
    shutil.copy(folder + "/account.json", paper)
    for i, (at, saved) in enumerate([(("PQ.FileHighWater.create", "after", 1), False), (("PQ.Signer.new", "after", 1), False), (("os.rename", "after", 1), True), (("O._pop", "after", 1), True),
                                     (("O._keep", "before", 1), True), (("O._keep", "after", 1), True)]):
        home = f"{TMP}/new{i}"
        os.makedirs(home)
        base = ("recover", "--from", paper, "--backup-file", seed, "--new-backup", "1")
        killed(at, *base, home=home)
        made = glob.glob(home + "/tapeout-pq-owner/keys/*.key")
        ok(len(made) == saved, f"{at}: saved or not")
        t = own(*(("recover", "--backup-file", seed) if saved else base), home=home)
        after = glob.glob(home + "/tapeout-pq-owner/keys/*.key")
        ok(len(after) == 1 and (not saved or after == made), f"{at}: the same key")
        j = json.load(open(home + "/tapeout-pq-owner/recover.json"))
        ok(j["root"] in data_of(t)[0] and j["newBackup"] == 1 and json.load(open(j["signer"]))["next"] == 1, f"{at}: it is the one to be installed")
        private(home)
    # ---- recover in the account's own folder: the everyday key is lost, the computer is not
    who = words(new, old)
    t = own("recover", "--backup-file", seed, "--new-backup", "3", secrets=who)
    settled(t, has="恢复已经发起", secrets=who)
    key = json.load(open(folder + "/recover.json"))["keyFile"]
    settled(own("veto", "--pending", hex(get("pendingRoot")), secrets=words(new, old)), has="恢复被否决了")      # as a thief of the everyday key would
    own("finalize", code=1, has="recover")
    own("resend", "recovery", code=1, secrets=who, has="没有还能用的恢复签名")
    t2 = own("recover", "--backup-file", seed, secrets=who, has=("后来被否决了", "同一把新钥匙重签"))
    ok(data_of(t2) != data_of(t) and json.load(open(folder + "/recover.json"))["keyFile"] == key, "a new signature at once, with the same new key")
    settled(t2, has="恢复已经发起", secrets=who)
    delay_over(addr)
    cast(own("finalize", secrets=who, has="等待期已满"))
    mine()
    own("finalize", secrets=who, has="现在用新的日常钥匙")
    ok(acct()["backupIndex"] == 3 and get("epoch") == len(points) + 2, "recovered in place")
    settled(own("pay", SHOP, "0.1", secrets=words(old, new)))
    private(HOME)


def stolen():
    addr, seed = open_account(HOME)
    folder, now = HOME + "/tapeout-pq-owner", lambda: int(time.time())
    settled(own("pay", SHOP, "0.1"))
    home, snap = {}, [None]

    def keep():
        """From here each story starts: the chain and the folder go back, the files in place."""
        home.clear()
        for d, _, fs in os.walk(folder):
            home.update({os.path.join(d, f): open(os.path.join(d, f), "rb").read() for f in fs})
        snap[0] = A.rpc(url, "evm_snapshot", [])

    def story():
        A.rpc(url, "evm_revert", [snap[0]])
        snap[0] = A.rpc(url, "evm_snapshot", [])
        for d, _, fs in os.walk(folder):
            for f in fs:
                if os.path.join(d, f) not in home:
                    os.remove(os.path.join(d, f))
        for f, raw in home.items():
            with open(f, "wb") as out:                                            # the same inode: `mark` knows its own
                out.write(raw)
        A.rpc(url, "anvil_setBalance", [addr, hex(5 * 10**18)])
        mine(1)

    def steal(leaf, to=SHOP, wei=10**17, data=b"", word="k"):
        """The thief has the key and a program of his own: any leaf, any content. Returns the transaction."""
        key, ep = KF.open_key(acct()["keyFile"], W[word]), get("epoch")
        op = O.V.ExecOp(CID, addr, ep, leaf, now() + 3000, to, wei, 3_000_000, data, max_nonce=leaf)
        m = op.digest()
        raw = op.calldata(O.V.wots_proof(*key.sign_salted(leaf, m, key.grind(m)[0])))
        tx = A.rpc(url, "eth_sendTransaction", [{"from": RICH, "to": addr, "data": "0x" + raw.hex(), "gas": hex(5_000_000)}])
        mine()
        ok(get("nonce") == leaf + 1 or get("epoch") == ep + 1, f"the thief's leaf {leaf} has landed")
        return tx

    def files():
        return {f: open(f, "rb").read() for f in (acct()["signer"], acct()["ledger"], acct()["mark"])}

    def answers(k, last="yes"):
        return "no\n" * (k + 2) + last + "\n"
    keep()
    far = lambda: liar(lambda m, p: {"result": {**(b := A.rpc(url, m, p)), "timestamp": hex(int(b["timestamp"], 16) + 90_000)}} if m == "eth_getBlockByNumber" else None)  # noqa: E731

    # ---- nothing foreign: nothing is signed, whatever is on the chain
    own("status", has="没有要做的事")
    settled(own("pay", SHOP, "0.2"))
    at = files()
    own("rotate", "--stolen", code=1, has=("没有失窃的迹象", "没有签任何东西"))
    ok(files() == at, "a calm day")

    # ---- two payments that the balance does not cover together; the old passphrase for a new key
    story()
    A.rpc(url, "anvil_setBalance", [addr, hex(99 * 10**16)])
    own("pay", SHOP, "0.6")
    own("pay", SHOP, "0.7", "--also", has=("余额 0.99 币", "要付 0.6 币", "叶子 1"))
    story()
    own("rotate", code=1, secrets=words("k", "k"), has=("旧钥匙文件的口令", "没有签任何东西"))
    ok("旧钥匙文件的口令" not in own("rotate"), "another passphrase")

    # ---- two leaves used, one of them reserved, one a call: every command names the one that helps
    story()
    first = steal(1)
    steal(14, TOKEN, 0, b"\x09\x5e\xa7\xb3" + b"\x00" * 64)
    at = files()
    own("status", code=1, has=("！！", "在别处用这把日常钥匙签过名", "rotate --stolen", "restored"))
    for cmd in (("pay", SHOP, "0.1"), ("evacuate",), ("rotate",), ("evacuate", "--to", SAFE)):
        own(*cmd, code=1, has=("rotate --stolen", "没有签任何东西"))
    own("landed", first, code=1, has=("不是这个文件夹签的", "rotate --stolen"))
    out = own("card", has=("evacuate --to 安全地址 --token 代币合约 --nft 电路合约:编号,编号 --erc1155 晶体管合约:编号,编号", "要搬走的资产（自己填", "编号 ____"))
    ok("完整地址" not in out and out.count(urls[0]) == 2, "an RPC address without a path is printed whole")
    keep_, d_ = open(folder + "/account.json").read(), acct()
    with open(folder + "/account.json", "w") as f:
        json.dump({**d_, "rpcs": [urls[0], "https://rpc.example/v2/my-access-key"]}, f)
    out = own("card", has=("第 2 个：rpc.example，完整地址：____", "可能带着你的访问密钥，所以没有印出来", f"--rpc {urls[0]} --rpc 第2个RPC的完整地址 ", "不能照这几个字输入"))
    ok("my-access-key" not in out and "你的RPC地址" not in out, "the key in an RPC address is not printed, and the paper says what is missing")
    with open(folder + "/account.json", "w") as f:
        f.write(keep_)
    own("card", has=("rotate --stolen", "没被人控制过", "普通钱包"))
    own("restored", has="rotate --stolen")
    for stdin, says in (("yes\n", "看第 3 种"), ("no\nyes\n", "看第 3 种"), ("no\nno\nyes\n", "从备份恢复过"), ("no\nno\nno\nyes\n", "第二份文件夹"), ("no\nno\nno\nno\nno\n", "没有得到确认"), ("", "没有确认是失窃")):
        own("rotate", "--stolen", code=1, stdin=stdin, has=(says, "没有签任何东西"))
    own("rotate", "--stolen", "--first", SAFE, "1", code=2, has="只换钥匙")
    blind = liar(lambda m, p: {"error": {"code": -32000, "message": "no archive"}} if m == "eth_getLogs" else None)
    own("rotate", "--stolen", "--rpc", urls[0], "--rpc", blind, code=1, has=("eth_getLogs", "没有签任何东西"))
    ok(files() == at and not glob.glob(folder + "/keys/k2*"), "no refusal changed or made anything")
    small = lambda: liar(lambda m, p: {"error": {"code": -32005, "message": "range"}} if m == "eth_getLogs" and int(p[0]["toBlock"], 16) - int(p[0]["fromBlock"], 16) > 999 else None)  # noqa: E731
    A.rpc(url, "anvil_mine", [hex(1500), "0x0"])
    t = own("rotate", "--stolen", "--rpc", small(), "--rpc", small(), stdin=answers(2), has=("第 2 笔，共 2 笔", "多半是调用合约", "第 15 片，最后一片", "手续费给高", "不带转账", "另一台干净设备"))
    ok(leaf_of(t) == 15, "the top leaf")
    ok(data_of(own("rotate", "--stolen", stdin="", has="同一份")) == data_of(t), "asked again: the same bytes, no question")
    own("status", code=1, has=("最后一次换钥匙已经开始", "rotate --stolen"))
    for cmd in (("pay", SHOP, "0.1"), ("evacuate",), ("rotate",), ("resend",)):
        own(*cmd, code=1, has="没有签任何东西")
    other = A.rpc(url, "eth_sendTransaction", [{"from": RICH, "to": SHOP, "value": "0x0"}])
    mine()
    own("landed", other, code=3, has=("没有最后那次换钥匙", "rotate --stolen"))
    own("landed", other, "--rpc", far(), "--rpc", far(), code=1, has=("过期了", "recover"))
    own("status", "--rpc", far(), "--rpc", far(), code=1, has=("已经不能上链", "recover"))
    settled(t, has=("最后一次换钥匙", "现在用新的日常钥匙", "授权", TOKEN, "evacuate --to"))
    ok(get("epoch") == 1 and not os.path.exists(folder + "/stolen.json") and acct()["sinceBlock"] > 1500, "installed")
    own("status", has="没有要做的事", secrets=words("k", "k2"))
    settled(own("pay", SHOP, "0.1", secrets=words("k", "k2")), secrets=words("k", "k2"))

    # ---- the new key is stolen as well: its own history is read, not the old key's
    steal(5, word="k2")
    t = own("rotate", "--stolen", stdin=answers(1), secrets=words("k", "k2"), has="第 1 笔，共 1 笔：叶子 5")
    settled(t, secrets=words("k", "k2"), has="现在用新的日常钥匙")
    ok(get("epoch") == 2, "again")

    # ---- too late: the top leaf is used; the thief has rotated; both leave only the backup key
    story()
    steal(15)
    own("rotate", "--stolen", code=1, stdin=answers(1), has=("已经用掉了", "recover --backup-file", "没有签任何东西"))
    story()
    led, hw = PQ.KeyLedger.create(TMP + "/t-ledger"), PQ.FileHighWater.create(TMP + "/t-mark")
    his = PQ.Signer.new(PQ.WotsKey.generate(H), TMP + "/t-key", ledger=led, high_water=hw)
    k = O.V.Key.wots(his.key)
    grab = O.V.rotate_data(k, O._pop(his, O.V.pop_digest(CID, addr, O.V.POP_ROTATE, get("epoch") + 1, k)))
    steal(1, addr, 0, grab)
    own("rotate", "--stolen", code=1, has=("已经不是这一把", "recover"))
    own("status", code=1, has=("被别人接管", "recover"))

    # ---- signed, then the thief is first after all: no other bytes, and only the backup key is left
    for spoil in (lambda: steal(15), lambda: steal(2, addr, 0, grab)):
        story()
        steal(1)
        t = own("rotate", "--stolen", stdin=answers(1))
        spoil()
        out = own("rotate", "--stolen", code=1, has="recover")
        ok(not data_of(out) or data_of(out) == data_of(t), "no other bytes")
        own("status", code=1, has="recover")
    settled(own("recover", "--backup-file", seed, "--new-backup", "1"), has="恢复已经发起")      # the way that is left
    story()
    steal(1)
    no = "0x" + "00" * 32
    t = own("rotate", "--stolen", "--rpc", mute(no), "--rpc", mute(no), code=1, stdin=answers(1), has=("试跑会失败", "不会再签第二份", "recover", "这次运行签过叶子"))
    ok(data_of(t) == data_of(own("rotate", "--stolen")), "the bytes of the failed run are those on the disk")
    story()
    steal(1)
    own("rotate", "--stolen", "--rpc", mute(), "--rpc", mute(), code=3, stdin=answers(1), has=("还没试跑", "--stolen，它给出同一份", "这次运行签过叶子"))
    settled(own("rotate", "--stolen"), has="现在用新的日常钥匙")

    # ---- the thief used the very leaf that this folder has signed, for something else or for the same payment
    for wei in (2 * 10**17, 10**17):
        story()
        own("pay", SHOP, "0.1")
        tx = steal(1, wei=wei)
        own("status", has=("还没确认是不是你那笔", "rotate --stolen"))
        own("landed", tx, code=1, has="rotate --stolen")
        own("rotate", "--stolen", code=1, stdin="yes\n", has=("这里也用叶子 1 签过", "不是失窃"))
        t = own("rotate", "--stolen", stdin=answers(1), has=("没有落后", "不用动最后那片"))
        ok(leaf_of(t) == 2, "an ordinary rotation")
        settled(t, has=("现在用新的日常钥匙", "授权"))

    # ---- the same, with a recovery pending that this folder did not begin: it may be the owner's own
    story()
    own("pay", SHOP, "0.1")
    steal(1)
    evil = thief(seed, "thief-o")
    at = files()
    own("rotate", "--stolen", code=1, stdin="no\nno\nno\nyes\n", has=("别的文件夹或别的电脑上发起的吗", "不要否决它", "没有签任何东西"))
    ok(files() == at, "nothing signed")
    settled(own("rotate", "--stolen", stdin=answers(2), has=f"否决等待中的恢复（新根 0x{evil:064x}，新备份根 0x{0:064x}）"), has="现在用新的日常钥匙")
    ok(get("pendingRoot") == 0, "vetoed in the same operation")

    # ---- a recovery of the thief is pending too; the leaked seed is not forgotten after a recovery of the owner's
    story()
    steal(1)
    evil = thief(seed, "thief-s")
    t = own("rotate", "--stolen", stdin=answers(1), has="恢复还在等待！")
    settled(t, has=("现在用新的日常钥匙", "不是你发起的", "veto --pending"))
    late = words("k", "k2")
    settled(own("veto", "--pending", hex(evil), secrets=late), has="恢复被否决了", secrets=late)
    own("status", code=1, has="备份钥匙在别人手里")
    settled(own("recover", "--backup-file", seed, "--new-backup", "1", secrets=late, has="小偷照样能算出来"), has="恢复已经发起", secrets=late)
    delay_over(addr)
    cast(own("finalize", secrets=late, has="等待期已满"))
    mine()
    own("finalize", secrets=late, has="现在用新的日常钥匙")
    ok(get("vetoes") == 0, "the chain has forgotten")
    own("status", code=1, has=("！！记录过备份种子泄露", "backup new"))
    steal(3)                                                                      # and a stolen key after a recovery: the history begins there
    settled(own("rotate", "--stolen", stdin=answers(1), secrets=words("k2", "k"), has="第 1 笔，共 1 笔：叶子 3"), has="现在用新的日常钥匙", secrets=words("k2", "k"))
    story()
    own("backup", "leaked", has="记下了")
    own("status", code=1, has=("！！记录过备份种子泄露", "backup new"))

    # ---- killed at each step of the last rotation: one message in all, or none and only the backup key
    for where, nth, lost in (("PQ.KeyLedger.start_recovery", 1, 0), ("PQ.Signer.recover", 1, 0), ("PQ.KeyLedger.start_recovery", 2, 0), ("PQ.Signer._create", 1, 1), ("PQ.FileHighWater.cas", 1, 0),
                             ("O._signed", 1, 0), ("PQ.Signer.allocate", 1, 0), ("O._pop", 1, 0), ("O._store", 1, 0), ("O._finish", 1, 0), ("O._keep", 1, 0), ("PQ.KeyLedger.retire", 1, 0),
                             ("PQ.KeyLedger.find", 1, 0), ("O.check", 1, 0), ("owner.show", 1, 0)):
        story()
        steal(1)
        killed((where, "last before", nth), "rotate", "--stolen", stdin=answers(1))
        plan = glob.glob(folder + "/keys/k1.last.signed.15")
        was = json.load(open(plan[0])) if plan else {}
        if lost:
            own("rotate", "--stolen", code=1, stdin=answers(1), has=("已经交出去过", "recover --backup-file", "没有签任何东西"))
            ok(not plan, f"{where}: lost and unsigned")
            continue
        own("status", code=1, has="rotate --stolen")
        t = own("rotate", "--stolen", stdin=answers(1))
        ok(data_of(own("rotate", "--stolen", stdin="")) == data_of(t) and leaf_of(t) == 15, f"{where}: the same bytes")
        ok("data" not in was or "plan" in was or data_of(t) == ["0x" + was["data"]], f"{where}: one message")
        ok(len(glob.glob(folder + "/keys/k*.key")) == 2, f"{where}: one new key")
        settled(t, has="现在用新的日常钥匙")

    # ---- a second account: which one is meant, not yet accepted, and whose seed it is
    story()
    new, seed2 = HOME + "/tapeout-pq-new", TMP + "/home-usb/seed2.json"
    own("init", "--account", new, "--chain", CID, "--rpc", urls[0], "--rpc", urls[1], "--height", H, "--backup-file", seed2, secrets=words("k"))
    d = cast(own("deploy-data", "--account", new, "--delay-days", 60, "--verifier", acct()["verifier"]))
    mine()
    b = d["contractAddress"]
    own("evacuate", "--to", b, code=1, stdin="no\n", has=("还没有验收过", "accept " + b, "--account " + new))
    own("accept", d["contractAddress"], d["transactionHash"], "--account", new, has="验收通过")
    ok("还没有验收过" not in own("evacuate", "--to", b, code=1, stdin="no\n", has=("不止一个账户", f"用的是 {addr}", new)), "accepted")
    own("backup", "check", "--backup-file", seed2, code=1, has=("另一个账户", b, "backup check --account " + new))
    own("backup", "check", "--backup-file", seed2, "--account", new, has="好的")
    os.rename(new, TMP + "/elsewhere")

    # ---- the thief has the backup key, copies the owner's recovery and names a backup key of his own: one root is not enough
    paper = TMP + "/usb-account.json"
    shutil.copy(folder + "/account.json", paper)
    new_home = TMP + "/new"
    os.makedirs(new_home)
    for home_, args in ((HOME, ("--backup-file", seed)), (new_home, ("--from", paper, "--backup-file", seed))):
        story()
        t = own("recover", *args, "--new-backup", "1", home=home_)
        own("finalize", home=home_, code=1, has="没有等待中的恢复")
        if home_ == HOME:                                                         # his lands first: the owner's own fails
            splice(addr, seed, home_)
            raw = {"from": RICH, "to": addr, "data": data_of(t)[0], "gas": hex(8_000_000)}
            tx = A.rpc(url, "eth_sendTransaction", [raw])
            mine()
        else:                                                                     # the owner's was pending, somebody cancelled it, then his
            tx = send(t, home_)
            mine()
            own("landed", tx, home=home_, has="恢复已经发起")
            own("status", home=home_, has="你自己发起的恢复正在等待")
            settled(own("veto", "--pending", hex(get("pendingRoot"))), has="恢复被否决了")
            splice(addr, seed, home_)
        bad = "新备份钥匙却是别人的"
        own("landed", tx, home=home_, code=1, has=bad)
        own("status", home=home_, code=1, has=("！！有人用备份钥匙发起了恢复", bad, "veto --pending"))
        own("recover", "--backup-file", seed, home=home_, code=1, has=bad)
        own("finalize", home=home_, code=1, has=(bad, "veto --pending"))
        if home_ == HOME:
            t = own("veto", "--pending", hex(get("pendingRoot")), has=bad)
            ok("你自己在这个文件夹里发起" not in t, "not the owner's")
            mid = A.rpc(url, "evm_snapshot", [])
            settled(t, has="恢复被否决了")
            own("status", code=1, has="备份钥匙在别人手里")
            A.rpc(url, "evm_revert", [mid])
        delay_over(addr)
        if home_ == HOME:
            t = own("finalize", code=1, has=(bad, "veto --pending", "没有得到确认"))
            ok(not data_of(t), "yes is not enough while the old key file is there")
            cast(own("finalize", stdin="这把日常钥匙我用不了\n", has=("等待期已满", bad)))      # its passphrase is forgotten
        else:                                                                     # no everyday key: this is the only way back in
            own("finalize", home=home_, code=1, stdin="no\n", has=(bad, "没有得到确认"))
            cast(own("finalize", home=home_, has=("等待期已满", bad)), home_)
        mine()
        bound = acct(home_)["root"]
        for cmd in (("finalize",), ("recover", "--backup-file", seed)):
            own(*cmd, home=home_, code=1, has=("不是你选的那把", "只能用来搬走资产", "finalize --lost-backup", "evacuate --to"))
        ok(acct(home_)["root"] == bound, "not bound without the flag")
        own("finalize", "--lost-backup", home=home_, has=("现在用新的日常钥匙", "不是你选的那把", "evacuate --to"))
        out = own("status", home=home_, code=1, has=("随时能发起恢复", "backup new"))
        ok(acct(home_)["backupIndex"] == -1 and "序号 1" not in out, "the thief's backup key is not called the owner's")
        settled(own("evacuate", "--to", SAFE, home=home_, secrets=words("k", "k2")), home=home_)
    story()
    settled(own("recover", "--backup-file", seed, "--new-backup", "1"), has="恢复已经发起")
    kept = json.load(open(folder + "/recover.json"))["signer"] + ".signed.recovery"
    os.rename(kept, TMP + "/kept")
    for cmd in ("status", "finalize", "recover"):
        own(cmd, code=1, has="证明不了新备份钥匙也是你的")
    os.rename(TMP + "/kept", kept)
    d = json.load(open(kept))
    json.dump({**d, "valid_until": d["valid_until"] + 1}, open(kept, "w"))
    delay_over(addr)
    own("finalize", code=1, has=("存下的签名被改过", "没有签任何东西"))
    json.dump(d, open(kept, "w"))
    cast(own("finalize", has="等待期已满"))
    private(HOME)


KILL_AT = [("T.build", "before", 1), ("KF.save_key", "after", 1), ("os.rename", "after", 1), ("O._saved", "after", 1), ("O._pop", "after", 1), ("O._keep", "before", 1),
           ("O._keep", "after", 1), ("O._leaf", "after", 1), ("O._store", "before", 1), ("O._store", "after", 1), ("O._keep", "after", 2), ("owner.show", "after", 1)]


def evict():
    addr, seed = open_account(HOME)
    folder, usb2 = HOME + "/tapeout-pq-owner", TMP + "/usb2"
    os.makedirs(usb2)
    seed2 = usb2 + "/seed.json"
    own("backup", "new", "--backup-file", seed2, secrets=words(backup=W["b2"], **{"backup-again": W["b2"]}), has="读回来核对过")
    settled(own("pay", SHOP, "0.2"))
    home = {f: open(f, "rb").read() for f in glob.glob(folder + "/**", recursive=True) if os.path.isfile(f)}
    snap, k = [A.rpc(url, "evm_snapshot", [])], [0]
    base, late = ("evict", "--new-seed", seed2, "--backup-file", seed), words("k2", "k2")

    def story():
        A.rpc(url, "evm_revert", [snap[0]])
        snap[0] = A.rpc(url, "evm_snapshot", [])
        for d, _, fs in os.walk(folder):
            for f in fs:
                if os.path.join(d, f) not in home:
                    os.remove(os.path.join(d, f))
        for f, raw in home.items():
            with open(f, "wb") as out:                                            # the same inode: `mark` knows its own
                out.write(raw)
        mine(1)

    def files():
        return {f: open(f, "rb").read() for f in glob.glob(folder + "/keys/*") if ".signing" not in f}

    def robber():
        k[0] += 1
        return thief(seed, f"robber{k[0]}")

    def finished(home_seed=seed2, retired=False):
        """The owner's own recovery takes effect; the thief's seed is worth nothing, the new one is."""
        ok(get("pendingRoot") == int(json.load(open(folder + "/recover.json"))["root"], 16) and acct()["leaked"], "the owner's own is pending")
        own("status", has="你自己发起的恢复正在等待")
        own(*base, code=3, has=("已经在链上等待", "不要否决它"))
        if not get("escalated") and not retired:
            at_ = files()
            own("veto", "--pending", hex(get("pendingRoot")), code=1, has=("你自己在这个文件夹里发起", "赶走小偷", "没有得到确认"))      # "yes" is not enough
            ok(files() == at_, "nothing signed")
        w = own("watch", "--name", "t")
        ok(re.search(rf"--expect 0x{json.load(open(folder + '/recover.json'))['root']} 0x{get('pendingBackupRoot'):064x}\b", w), "the monitor is told of both new roots")
        ok("重做第 1 步，再加 --expect" in w and "不要照做" in w, "after a veto the baseline comes first")
        sys.path.insert(0, HERE)
        import watch_notify as WN
        accept = re.search(r"recovery_watch\.py .*--accept (0x\w+) (0x\w+)", w)
        cmd = [sys.executable, "-W", "ignore", HERE + "/recovery_watch.py", addr, *re.findall(r"--rpc|(?<=--rpc )\S+", accept[0]), "--state", TMP + f"/watch{len(LOG)}.json"]
        first = subprocess.run(cmd + ["--accept", accept[1], accept[2]], capture_output=True, text=True)
        seen = subprocess.run(cmd, capture_output=True, text=True)
        want = re.search(r"--expect (0x\w+) (0x\w+)", w)
        why, _ = WN.expected({}, seen.stdout + seen.stderr, [want[1], want[2]], time.time())
        ok("PENDING" in seen.stdout + seen.stderr and why is None, f"the monitor knows it as the owner's: {why} {first.stdout[-300:]} {first.stderr[-300:]} {seen.stdout[-600:]}")
        delay_over(addr)
        cast(own("finalize", has="等待期已满"))
        mine()
        own("finalize", has="现在用新的日常钥匙")
        d = acct()
        t_ = own("landed", *LAST, secrets=late)
        ok("不要再否决" not in t_ and "1970" not in t_, "asked again after it took effect: no old advice")
        ok(d["backupFile"] == home_seed and d["backupIndex"] == 0 and d["leaked"] is False and get("vetoes") == 0, "the folder uses the new seed")
        own("status", secrets=late, has="没有要做的事")
        own("backup", "check", secrets=words(backup=W["b2"]), has="就是这个账户的备份种子")
        own("backup", "check", "--backup-file", seed, code=1, has="不是这个账户的备份种子")
        settled(own("pay", SHOP, "0.1", secrets=late), secrets=late)
        try:
            robber()
        except O.Refuse as e:
            ok("this seed does not hold" in str(e), "the thief's seed is dead")
        else:
            ok(False, "the thief's seed is dead")

    def kills_():
        """Killed at each step, then the same command again: one new key, one operation, one veto."""
        story()
        leaf = state()["next"]
        for at in KILL_AT[1::2] if PART == "evict2" else KILL_AT[::2]:
            story()
            robber()
            killed(at, *base)
            had = {f: open(f, "rb").read() for f in glob.glob(folder + "/keys/*.key") + glob.glob(folder + f"/keys/k1.signed.{leaf}")}
            t = own(*base)
            ok(len(glob.glob(folder + "/keys/k*.key")) == 2 and all(open(f, "rb").read() == x for f, x in had.items() if f.endswith(".key")), f"{at}: one new key")
            ok(state()["next"] == leaf + 1 and leaf_of(t) == leaf, f"{at}: one leaf in all")
            done = [d for f, x in had.items() if not f.endswith(".key") for d in [json.loads(x)] if "plan" not in d]
            ok(all(data_of(t) == ["0x" + d["data"]] for d in done), f"{at}: the same bytes")
            settled(t, has="你自己的恢复已经发起")
            ok(get("vetoes") == 1 and not get("escalated"), f"{at}: one veto")
        finished()
        private(HOME)

    if PART == "evict2":
        return kills_()
    # ---- refused before anything is signed
    at = files()
    own("evict", "--new-seed", usb2 + "/none", code=1, has=("找不到新的备份种子文件", "backup new"))
    own("evict", "--new-seed", seed, code=1, has="同一个文件")
    own(*base, code=1, stdin="no\n", has="没有得到确认")
    ok(not acct().get("leaked"), "a no is not noted as a stolen seed")
    own(*base, code=1, secrets=words(**{"new-seed": WRONG}), has=("备份种子文件打不开", "口令不对"))
    shutil.copy(seed, usb2 + "/copy.json")
    own("evict", "--new-seed", usb2 + "/copy.json", code=1, secrets=words(**{"new-seed": W["b"]}), has="口令和旧的一样")
    ok(files() == at, "nothing made, nothing signed")

    # ---- the seed is known to be stolen, the thief has not come yet
    story()
    own("backup", "leaked", has="记下了")
    t = own(*base, has=("现在没有恢复在等待", "发起你自己的恢复", "7.0 天后生效"))
    ok(data_of(own("resend", "recovery")) == data_of(t), "the same bytes again")
    own("recover", "--backup-file", seed, "--new-backup", "1", code=1, has=("赶走小偷", "evict --new-seed"))
    settled(t, has="恢复已经发起")
    finished()

    # ---- the everyday key may not sign here any more: with nothing to veto it is not needed
    story()
    own("restored", "--case", "3", has="记下了")
    settled(own(*base, has="现在没有恢复在等待"), has="恢复已经发起")
    finished(retired=True)

    # ---- his recovery is pending: one operation
    story()
    evil = robber()
    own("status", code=1, has="veto --pending")
    own("recover", "--backup-file", seed, "--new-backup", "1", code=1, has=("不是这个文件夹发起的", "evict --new-seed"))
    t = own(*base, has=(f"否决等待中的恢复（新根 0x{evil:064x}", "用备份钥匙发起恢复，换成新的日常钥匙 0x"))
    ok(leaf_of(t) == state()["next"] - 1 and data_of(own(*base, has="已经签过这一步")) == data_of(t), "asked again: the same operation, no new leaf")
    own("evict", "--new-seed", usb2 + "/copy.json", "--backup-file", seed, code=1, has=("另一个新种子", "evict --new-seed " + seed2))
    settled(t, has=("小偷的恢复被否决了", "你自己的恢复已经发起", "不要再否决"))
    ok(get("vetoes") == 1 and not get("escalated"), "one veto used, the usual delay")
    finished()

    # ---- his copy of the owner's evict lands first: the owner's new root, already public, with a backup key of his own
    for alone in (False, True):
        story()
        t = own(*base, has="现在没有恢复在等待")
        root, bad = int(json.load(open(folder + "/recover.json"))["root"], 16), "新备份钥匙却是别人的"
        splice(addr, seed, HOME)
        his = get("pendingBackupRoot")
        ok(get("pendingRoot") == root, "the root alone looks like the owner's")
        tx = A.rpc(url, "eth_sendTransaction", [{"from": RICH, "to": addr, "data": data_of(t)[0], "gas": hex(8_000_000)}])
        mine()
        ok(get("pendingBackupRoot") == his, "the owner's own came too late")
        own("landed", tx, code=1, has=(bad, "evict --new-seed"))
        out = own("status", code=1, has=("！！有人用备份钥匙发起了恢复", bad, "veto --pending"))
        ok("你自己发起的恢复正在等待" not in out and "finalize" not in out, "status does not call it the owner's")
        own("finalize", code=1, has=(bad, "veto --pending"))
        at_ = files()
        out = own(*base, code=1, stdin="no\n", has=(f"有一个不是你的恢复在等待（新根 0x{root:064x}，新备份根 0x{his:064x}）", "不是写错", "没有得到确认"))
        ok(-1 < out.find("你自己的监控也会报警") < out.find("将要签名"), "evict: his own monitor will raise the alarm, said before the yes")
        ok(files() == at_, "nothing signed")
        if alone:                                                                 # a veto alone, as status offers; evict afterwards
            settled(own("veto", "--pending", hex(root), has=bad), has="恢复被否决了")
            settled(own(*base, has="现在没有恢复在等待"), has="恢复已经发起")
        else:
            t = own(*base, has=f"否决等待中的恢复（新根 0x{root:064x}，新备份根 0x{his:064x}）")
            settled(t, has=("小偷的恢复被否决了", "你自己的恢复已经发起", "不要再否决"))
        own_backup = O.V.Key.ext(acct()["verifier"], B.derive(KF.open_backup(seed2, W["b2"]), 0)[1]).root
        ok(get("pendingRoot") == root and get("pendingBackupRoot") == int.from_bytes(own_backup, "big") != his, "the same new key, and the backup key of the new seed")
        ok(len(glob.glob(folder + "/keys/k*.key")) == 2 and get("vetoes") == 1 and not get("escalated"), "one new key, one veto, the usual delay")
        finished()

    # ---- one veto was used before: the owner's own recovery comes out escalated, and he must say that he knows
    story()
    robber()
    settled(own("veto", "--pending", hex(get("pendingRoot"))), has="恢复被否决了")
    robber()
    own(*base, code=1, has=("没有得到确认",), stdin="yes\n")
    t = own(*base, stdin="我知道这次恢复要等三倍时间 而且谁也取消不了\nyes\n", has=("21.0 天", "谁也取消不了"))
    settled(t, has="你自己的恢复已经发起")
    ok(get("escalated") == 1, "nobody can cancel it, the thief neither")
    finished()

    # ---- it lands and fails inside: another recovery is pending by then than the one it names
    story()
    robber()
    t = own(*base)
    leaf, was = leaf_of(t), get("pendingRoot")
    put = lambda x: A.rpc(url, "anvil_setStorageAt", [addr, "0x" + O.PENDING_SLOT.to_bytes(32, "big").hex(), "0x" + x.to_bytes(32, "big").hex()])  # noqa: E731
    put(was ^ 1)
    tx = send(t)
    mine()
    ok(get("nonce") == leaf + 1 and get("vetoes") == 0 and get("pendingRoot") == was ^ 1, "the leaf is spent and nothing happened")
    own("landed", tx, code=1, has=("里面失败了", "还在", "再运行一次 evict"))
    put(was)
    settled(own(*base), has="你自己的恢复已经发起")

    # ---- his third recovery cannot be cancelled: only the assets can be saved
    story()
    for _ in range(2):
        robber()
        settled(own("veto", "--pending", hex(get("pendingRoot"))), has="恢复被否决了")
    robber()
    own(*base, code=1, has=("已经不能否决", "evacuate --to"))

    kills_()


def asm(text):
    """A small assembler, so that the two contracts below need no compiler. A number is pushed, `name:` is a place to jump to, `@name` pushes it."""
    ops = dict(stop=0, add=1, sub=3, lt=0x10, eq=0x14, iszero=0x15, **{"or": 0x17}, shl=0x1b, shr=0x1c, caller=0x33, calldataload=0x35, extcodesize=0x3b,
               mload=0x51, mstore=0x52, sload=0x54, sstore=0x55, jump=0x56, jumpi=0x57, gas=0x5a, dup1=0x80, dup2=0x81, call=0xf1, **{"return": 0xf3}, revert=0xfd)
    out, at, use = bytearray(), {}, []
    for w in re.sub(r"#.*", "", text).split():
        if w.endswith(":"):
            at[w[:-1]] = len(out)
            out.append(0x5b)
        elif w.startswith("@"):
            use.append((len(out) + 1, w[1:]))
            out += b"\x61\0\0"
        elif w in ops:
            out.append(ops[w])
        else:
            v = int(w, 0)
            k = max(1, (v.bit_length() + 7) // 8)
            out += bytes([0x5f + k]) + v.to_bytes(k, "big")
    for k, name in use:
        out[k:k + 2] = at[name].to_bytes(2, "big")
    return "0x" + out.hex()


# ERC-721: the owner of an id is in slot id. 800: says yes and moves nothing. 900: frozen. The plain transferFrom does not ask the recipient
ERC721 = asm("""0 calldataload 224 shr
  dup1 0x6352211e eq @owner jumpi   dup1 0x42842e0e eq @safe jumpi   dup1 0x23b872dd eq @plain jumpi   no: 0 0 revert
  owner: 4 calldataload sload dup1 iszero @no jumpi 0 mstore 32 0 return
  plain: 0 @move jump
  safe: 1
  move: 0x44 calldataload 800 eq @end jumpi   0x44 calldataload 900 eq @no jumpi
    0x44 calldataload sload caller eq iszero @no jumpi   4 calldataload caller eq iszero @no jumpi
    0x24 calldataload 0x44 calldataload sstore
    iszero @end jumpi   0x24 calldataload extcodesize iszero @end jumpi
    0x150b7a02 224 shl 0 mstore  caller 4 mstore  4 calldataload 0x24 mstore  0x44 calldataload 0x44 mstore  0x80 0x64 mstore  0 0x84 mstore
    32 0 0xa4 0 0 0x24 calldataload gas call iszero @no jumpi   0 mload 0x150b7a02 224 shl eq iszero @no jumpi
  end: stop""")
# ERC-1155: the balance is in slot address << 40 | id
ERC1155 = asm("""0 calldataload 224 shr
  dup1 0x00fdd58e eq @balance jumpi   dup1 0xf242432a eq @safe jumpi   no: 0 0 revert
  balance: 4 calldataload 40 shl 0x24 calldataload or sload 0 mstore 32 0 return
  safe: 4 calldataload caller eq iszero @no jumpi
    0x64 calldataload 4 calldataload 40 shl 0x44 calldataload or sload lt @no jumpi
    0x64 calldataload 4 calldataload 40 shl 0x44 calldataload or sload sub  4 calldataload 40 shl 0x44 calldataload or sstore
    0x64 calldataload 0x24 calldataload 40 shl 0x44 calldataload or sload add  0x24 calldataload 40 shl 0x44 calldataload or sstore
    0x24 calldataload extcodesize iszero @end jumpi
    0xf23a6e61 224 shl 0 mstore  caller 4 mstore  4 calldataload 0x24 mstore  0x44 calldataload 0x44 mstore  0x64 calldataload 0x64 mstore  0xa0 0x84 mstore  0 0xa4 mstore
    32 0 0xc4 0 0 0x24 calldataload gas call iszero @no jumpi   0 mload 0xf23a6e61 224 shl eq iszero @no jumpi
  end: stop""")


def nft():
    addr, _ = open_account(HOME)
    safe, _ = open_account(TMP + "/home2")                                        # another account of this kind: it takes NFTs, by its own code
    circ, trans, other = "0x" + "c1" * 20, "0x" + "e1" * 20, "0x" + "99" * 20
    put = lambda at, slot, v: A.rpc(url, "anvil_setStorageAt", [at, f"0x{slot:064x}", f"0x{v:064x}"])  # noqa: E731
    slot = lambda at, k: int(A.rpc(url, "eth_getStorageAt", [at, hex(k), "latest"]), 16)  # noqa: E731
    owns, count = lambda i: f"0x{slot(circ, i):040x}", lambda who, i: slot(trans, int(who, 16) << 40 | i)
    A.rpc(url, "anvil_setCode", [circ, ERC721])
    A.rpc(url, "anvil_setCode", [trans, ERC1155])
    token()
    for i in (1, 2, 3, 4, 800, 900, *range(10, 18)):
        put(circ, i, int(addr, 16))
    put(circ, 99, int(other, 16))
    for i, k in ((0, 10), (1, 5)):
        put(trans, int(addr, 16) << 40 | i, k)
    c_, t_ = lambda ids: f"{circ}:{ids}", lambda ids: f"{trans}:{ids}"

    # ---- refused before anything is signed
    at = state()
    for args, code, says in (((SHOP, "1", "--nft", c_(99)), 1, "现在的主人是 " + other), ((SHOP, "1", "--nft", c_(98)), 1, "查不到编号 98"), ((SHOP, "2", "--nft", c_(1)), 2, "只有 1 个"),
                             ((SHOP, "1", "--nft", c_("1,2")), 2, "一次只转一样"), ((SHOP, "1", "--nft", c_(1), "--token", TOKEN), 2, "一次只转一样"),
                             ((SHOP, "1", "--nft", c_("1;2")), 2, "写得不对"), ((SHOP, "1", "--nft", circ), 2, "写得不对"), ((SHOP, "1", "--nft", c_(1 << 256)), 2, "写得不对"),
                             ((REVERTER, "1", "--nft", c_(1)), 1, "会失败"), ((SHOP, "1", "--nft", c_(900)), 1, "会失败"), ((REVERTER, "1", "--erc1155", t_(0)), 1, "会失败"),
                             ((SHOP, "11", "--erc1155", t_(0)), 1, "只有 10 个"), ((SHOP, "0.5", "--erc1155", t_(0)), 2, "金额"), ((addr, "1", "--nft", c_(1)), 1, "账户自己"),
                             ((SHOP, "1", "--nft", other + ":1"), 1, "没有合约"), ((SHOP, "1", "--nft", addr + ":1"), 1, "就是这个账户自己"), ((SHOP, "1", "--nft", t_(0)), 1, "不是 ERC-721"),
                             ((SHOP, "1", "--erc1155", c_(1)), 1, "不是 ERC-1155"), ((SHOP, "1", "--token", circ), 1, "--nft 合约:编号")):
        own("pay", *args, code=code, has=says)
    lie = liar(lambda m, p: {"result": f"0x{int(addr, 16):064x}"} if m == "eth_call" and p[0].get("to") == circ else None)
    own("pay", SHOP, "1", "--nft", c_(99), "--rpc", urls[0], "--rpc", lie, code=3, has="说法不同")
    own("evacuate", "--to", REVERTER, "--nft", c_(1), "--erc1155", t_(0), code=1, has=("会失败", "这些没有搬", f"NFT（ERC-721）{circ} 编号 1", f"ERC-1155 {trans} 编号 0"))
    ok(state()["used"] == at["used"] and state()["next"] == at["next"], "no refusal used a leaf")

    # ---- one NFT, some of an ERC-1155
    t = own("pay", SHOP, "1", "--nft", c_(1), has=("将要签名", f"转 NFT（ERC-721）{circ} 编号 1，给 {SHOP}"))
    own("status", has=("没看到上链", f"转 NFT（ERC-721）{circ} 编号 1，给 {SHOP}"))
    ok(data_of(own("resend", has=f"编号 1，给 {SHOP}")) == data_of(t), "resend: the same bytes")
    settled(t, has=("成了", "编号 1，给 " + SHOP, "还有 0 个"))
    ok(owns(1) == SHOP, "the NFT is at the shop")
    settled(own("pay", SHOP, "3", "--erc1155", t_(0), has=(f"转 ERC-1155 {trans} 编号 0，3 个（账户里有 10 个），给 {SHOP}",)), has=("成了", "编号 0，3 个，给 " + SHOP, "这一笔转出 3 个", "还有 7 个"))
    ok((count(SHOP, 0), count(addr, 0)) == (3, 7), "three of them are at the shop")
    settled(own("pay", SHOP, "1", "--nft", c_(800)), code=1, has=("成了", "还在这个账户里", "不要反复重签"))
    t = own("pay", SHOP, "1", "--nft", c_(2))
    put(circ, 2, int(other, 16))                                                  # gone before it lands
    settled(t, code=1, has=("里面失败了", "编号 2"))

    # ---- everything out. The second run names more: what was signed first must still be sent first, or it is void
    first = own("evacuate", "--to", safe, "--nft", c_(3), has=("币（全部）", f"搬走 NFT（ERC-721）{circ} 编号 3", "没有列出的不会搬"))
    ok(len(data_of(first)) == 2, "one operation for each asset")
    t = own("evacuate", "--to", safe, "--token", TOKEN, "--nft", c_("3,4,4,900"), "--nft", c_(99), "--erc1155", t_("0,1,7"), "--erc1155", other + ":5", code=1,
            has=("7 个（全部）", "5 个（全部）", f"不搬 NFT {circ} 编号 99：它不在这个账户里，现在的主人是 {other}", f"不搬 ERC-1155 {trans} 编号 7：余额是 0", f"不搬 ERC-1155 {other} 编号 5"))
    left = t.split("这些没有搬")[1]
    ok(all(x in left for x in (f"{circ} 编号 900", f"{circ} 编号 99", f"{other} 编号 5")) and "编号 4" not in left, "what stays behind is named at the end")
    lines = [x for x in t.splitlines() if x.startswith("cast send ")]
    ok(len(lines) == 6 and data_of(t)[:2] == data_of(first), "six assets; the two signed before come first, the same bytes")
    for x in lines:
        settled(x, has="成了")
    ok([owns(i) for i in (3, 4, 900, 99)] == [safe.lower(), safe.lower(), addr.lower(), other], "the NFTs")
    ok([count(safe, 0), count(safe, 1), count(addr, 0), count(addr, 1), bal(addr), slot(TOKEN, 0)] == [7, 5, 0, 0, 0, 0], "and all the rest are at the safe address")
    own("evacuate", "--to", safe, "--nft", c_("3,4"), "--erc1155", t_("0"), code=1, has=("已经在安全地址", "余额是 0", "没有可以搬的"))

    # ---- signed to replace an earlier leaf: void once that one has landed, so it is not handed out behind it
    one = own("pay", safe, "1", "--nft", c_(16))
    two = own("pay", safe, "1", "--nft", c_(17), "--replaces", str(state()["next"] - 1))
    t = own("evacuate", "--to", safe, "--nft", c_("16,17"), has=("注意：以前签过", "编号 17"))
    ok(data_of(t)[0] == data_of(one)[0] and data_of(two)[0] not in data_of(t), "the first is handed out again, the replacement is signed anew")
    for x in [x for x in t.splitlines() if x.startswith("cast send ")]:
        settled(x, has="成了")
    ok(owns(16) == owns(17) == safe.lower(), "both moved in the printed order")

    # ---- more assets than ordinary leaves
    room = 14 - state()["next"]
    ok(0 < room < 6, "few leaves are left")
    t = own("evacuate", "--to", safe, "--nft", c_("10,11,12,13,14,15"), code=1, has=(f"只剩 {room} 片，这次要签 6 笔", "这些没有搬", "只剩保留叶子"))
    ok(len(data_of(t)) == room and "编号 15" in t.split("这些没有搬")[1], "as many as there are leaves")
    for x in [x for x in t.splitlines() if x.startswith("cast send ")]:
        settled(x, has="成了")
    ok([owns(i) for i in range(10, 16)] == [safe.lower()] * room + [addr.lower()] * (6 - room), "they moved")
    t = own("evacuate", "--to", safe, "--nft", c_(15), code=1, has=("只剩保留叶子", "rotate"))
    ok("将要签名" not in t, "said before the yes")


class Five:
    """Witnesses as processes of their own, by the command line their owners use."""
    def __init__(self, k):
        self.dirs, self.pairs, self.procs = [], [], []
        for i in range(k):
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                port_ = s.getsockname()[1]
            self.dirs.append(f"{TMP}/w{i}")
            self.cli("setup", self.dirs[i], "--name", f"m{i}", "--port", port_)
            self.pairs.append(f"{TMP}/m{i}.pair.json")
            open(self.pairs[i], "w").write(self.cli("pair", self.dirs[i]))
            self.procs.append(None)
            self.up(i)

    def cli(self, *a):
        r = subprocess.run([sys.executable, os.path.join(HERE, "witness.py"), *map(str, a)], capture_output=True, text=True)
        ok(r.returncode == 0, f"witness.py {a}: {r.stderr}")
        return r.stdout

    def up(self, *which):
        for i in which:
            self.procs[i] = subprocess.Popen([sys.executable, os.path.join(HERE, "witness.py"), "run", self.dirs[i]], stdout=subprocess.PIPE, text=True)
            ok("上运行" in self.procs[i].stdout.readline(), "a witness runs")

    def down(self, *which):
        for i in which:
            self.procs[i].kill()
            self.procs[i].wait()

    def args(self, *which):
        return [x for i in which for x in ("--witness", self.pairs[i])]


def tree(folder):
    """What the files hold, but for locks."""
    return {os.path.relpath(os.path.join(d, f), folder): open(os.path.join(d, f), "rb").read() for d, _, fs in os.walk(folder) for f in fs if "lock" not in f and not f.endswith(".signing")}


def witnesses():
    w = Five(7)
    try:
        (_witnesses if PART == "witness" else _trouble)(w)
    finally:
        w.down(*range(7))


def _trouble(w):
    """Each story starts from the same day: the chain, the owner's folder (in place) and the witnesses go back together."""
    addr, seed = open_account(HOME, more=w.args(0, 1, 2, 3, 4))
    settled(own("pay", SHOP, "0.1"))
    box, k1, home, snap = HOME + "/tapeout-pq-owner", acct()["signer"], {}, [A.rpc(url, "evm_snapshot", [])]
    here = lambda: {os.path.join(d, f): open(os.path.join(d, f), "rb").read() for x in [box, *w.dirs] for d, _, fs in os.walk(x) for f in fs}  # noqa: E731

    def put(files):
        for f in set(here()) - set(files):
            os.remove(f)
        for f, raw in files.items():
            os.makedirs(os.path.dirname(f), 0o700, exist_ok=True)
            with open(f, "wb") as out:                                            # the same inode: `mark` knows its own
                out.write(raw)
            os.chmod(f, 0o600)
    home.update(here())

    def story(chain=True):
        w.down(*range(7))
        for x in glob.glob(box + "/witness*"):
            if x != box + "/witness1":
                shutil.rmtree(x)
        put(home)
        w.up(*range(7))
        if chain:
            A.rpc(url, "evm_revert", [snap[0]])
            snap[0] = A.rpc(url, "evm_snapshot", [])
            mine(1)

    def write(f, text):
        with open(f, "w") as out:
            out.write(text)

    # ---- signed, not sent, and the folder goes back: only the witnesses can know
    old = {f: raw for f, raw in here().items() if f.startswith(box)}
    own("pay", SHOP, "0.2")
    now_ = {f: raw for f, raw in here().items() if not f.startswith(box)}
    put({**now_, **old})
    own("pay", SAFE, "0.3", code=1, has=("没有签任何东西", "restored"))

    # ---- files about the witnesses are damaged: named, never "the RPC", never a fall back
    story()
    write(box + "/witness1/seen.json", "{")
    own("status", code=1, has=("日常钥匙不能签名", "recover", "--no-witness"))
    own("pay", SHOP, "0.1", code=1, has=("见证机器的文件夹", "备份钥匙"))
    story()
    write(box + "/witness1/pin2.json", "{")
    own("status", code=1, has=("4 台正常", "m2（这台电脑上记它的文件坏了）"))
    settled(own("pay", SHOP, "0.1"))                                              # as good as one that is gone
    t = own("rotate", *w.args(0, 1, 2, 3, 4), has="签好了")
    settled(t)
    ok(acct()["witness"] == "witness2", "the same five again, with new pins: not in the damaged folder")
    own("status", has="5 台都正常")
    for text in ("{}", '{"set": 5}', '{"set": "../x"}', "x"):
        story()
        write(k1 + ".witness", text)
        own("status", code=1, has=("日常钥匙不能签名", "坏了"))
        own("pay", SHOP, "0.1", code=1, has=("坏了", "没有签任何东西"))

    # ---- the folder or the note is lost: a new key without witnesses only if the owner says so
    more = ("--backup-file", seed, "--new-backup", 1)
    for gone in (box + "/witness1", k1 + ".witness"):
        story()
        os.rename(gone, TMP + "/gone")
        own("status", code=1, has="日常钥匙不能签名")
        own("recover", *more, code=1, has=("新钥匙不能沿用", "--no-witness", "没有签任何东西"))
        if gone.endswith(".witness"):                                             # an account.json that does not say it either: the folder does
            write(box + "/account.json", json.dumps({k: v for k, v in acct().items() if k != "witness"}))
            own("recover", *more, code=1, has="新钥匙不能沿用")
        (shutil.rmtree if os.path.isdir(TMP + "/gone") else os.remove)(TMP + "/gone")
    own("recover", *more, *w.args(0, 1, 2, 3, 6), has="签好了")

    # ---- two are gone for good: the way out is named, and it works at once
    story()
    w.down(3, 4)
    own("status", code=1, has=("3 台正常", "recover", "--no-witness"))
    own("recover", *more, code=3, has=("只有 3 台正常", "五个 --witness", "--no-witness"))
    own("recover", *more, *w.args(0, 1, 2, 3, 5), code=3, has=("m3 没有回应", "换成另一台"))
    ok(not glob.glob(box + "/keys/k2*"), "no half a key was left")
    t = own("recover", *more, "--no-witness", has=("没有见证机器", "签好了"))
    own("recover", *more, *w.args(0, 1, 2, 5, 6), code=1, has="以后不能改")
    ok(data_of(own("recover", *more)) == data_of(t), "the same recovery again")
    cast(t)
    mine()
    delay_over(addr)
    cast(own("finalize"))
    mine()
    own("finalize", has="完成")
    ok(acct()["witness"] is None, "no witnesses, as he said")
    settled(own("pay", SHOP, "0.1", secrets=words("k", "k2")), secrets=words("k", "k2"))

    # ---- the backup key is stolen: evict has the same choice, and a veto needs four
    story()
    pend = thief(seed, "thief-w")
    settled(own("veto", "--pending", f"0x{pend:064x}"))
    story()
    thief(seed, "thief-w2")
    os.makedirs(TMP + "/usb2")
    own("backup", "new", "--backup-file", TMP + "/usb2/seed.json", secrets={**words(), "backup": W["b2"], "backup-again": W["b2"]})
    w.down(4)
    t = own("evict", "--new-seed", TMP + "/usb2/seed.json", has="签好了")
    w.down(3)
    own("evict", "--new-seed", TMP + "/usb2/seed.json", code=3, has=("没有凑够 4 台", "以前签好了（否决恢复"))
    ok(json.load(open(json.load(open(box + "/recover.json"))["signer"] + ".witness")) == {"set": "witness1"}, "the new key keeps the five")

    # ---- too few witnesses while a stranger's recovery runs: each answer has the deadline and what still helps, never `recover`
    new = ("evict", "--new-seed", TMP + "/usb2/seed.json")
    for gone in ((3, 4), (2, 3, 4)):
        story()
        pend = thief(seed, f"thief-r{len(gone)}")
        w.down(*gone)
        late = ("见证机器坏了，它照样计时", f"还剩 7.0 天，期限是 {owner.when(get('readyAt'))}", "让至少 4 台见证机器恢复", "备份钥匙现在帮不上", "没有别的办法")
        for cmd, code in ((("status",), 1), (("veto", "--pending", hex(pend)), 3), (("evacuate", "--to", SAFE), 3), (new, 3), ((*new, "--no-witness"), 3)):
            t = own(*cmd, code=code, has=late)
            ok("就用备份钥匙" not in t and "马上用备份钥匙" not in t and "等不及" not in t, f"{cmd}: no way that is closed")
        own("recover", *more, "--no-witness", code=1, has=("账户不接受第二个", owner.when(get("readyAt"))))
    for i in (2, 3, 4):                                                           # the old disk in another machine, at the old address
        shutil.move(w.dirs[i], w.dirs[i] + "-moved")
        w.dirs[i] += "-moved"
        w.up(i)
    delay_over(addr)                                                              # and too late is only when somebody has finalized it
    settled(own("veto", "--pending", hex(pend)), has="恢复被否决了")
    w.down(2, 3, 4)
    for i in (2, 3, 4):
        shutil.move(w.dirs[i], w.dirs[i][:-6])
        w.dirs[i] = w.dirs[i][:-6]
    w.up(2, 3, 4)

    story()                                                                       # a veto that was signed before needs no witness
    pend = thief(seed, "thief-s")
    own("veto", "--pending", hex(pend))
    w.down(3, 4)
    t = own("status", code=1, has=("以前签好了（否决恢复", "不用见证机器"))
    ok(data_of(own("veto", "--pending", hex(pend), code=3, has="以前签好了（否决恢复")) == [], "nothing new is handed out")
    cast(t)
    mine()
    ok(get("vetoes") == 1 and not get("pendingRoot"), "the printed line has cancelled it")
    own("status", code=1, has=("趁现在没有别人的恢复在等待", "evict --new-seed"))
    settled(own(*new, "--no-witness", has="签好了"), has="恢复已经发起")
    own("status", code=1, has=("你自己发起的恢复正在等待", "等你自己的恢复期满"))

    story()                                                                       # his copy of the owner's recovery: that key comes back to the owner
    w.down(3, 4)
    own("recover", *more, "--no-witness", has="签好了")
    splice(addr, seed, HOME)
    own("status", code=1, has=("见证机器坏了，它照样计时", "等到期限运行", "日常钥匙会是你的"))

    # ---- the everyday key is stolen and used: the last rotation, and again when two are gone
    story()
    key, d = KF.open_key(acct()["keyFile"], W["k"]), acct()
    leaf = get("nonce") + 2
    op = O.V.ExecOp(CID, addr, get("epoch"), leaf, int(time.time()) + 3000, SHOP, 1, 3_000_000, b"", max_nonce=leaf)
    m = op.digest()
    A.rpc(url, "eth_sendTransaction", [{"from": RICH, "to": addr, "data": "0x" + op.calldata(O.V.wots_proof(*key.sign_salted(leaf, m, key.grind(m)[0]))).hex(), "gas": hex(5_000_000)}])
    mine()
    ok(get("nonce") == leaf + 1, "the thief has used a leaf")
    w.down(3)
    yes = "no\n" * 3 + "yes\n"
    t = own("rotate", "--stolen", stdin=yes, has="现在就发")
    w.down(4)
    ok(data_of(own("rotate", "--stolen", has="以前就签好了")) == data_of(t), "what is signed is shown without the witnesses")
    w.up(3, 4)
    settled(t)
    ok(acct()["witness"] == "witness1" and acct()["root"] != d["root"], "the new key is in place")

    # ---- cut off while it tells the witnesses (two of five know), and then the state is lost: one reserved leaf, nothing twice
    for nth in (1, 2, 3, 5):
        story()
        killed(("RH.RemoteHighWater.cas", "after", nth), "pay", SHOP, "0.1")
        settled(own("pay", SHOP, "0.1"))
    story()
    killed(("RH.RemoteHighWater.cas", "after", 2), "pay", SHOP, "0.1")
    for f in glob.glob(k1 + "*"):
        if f in (k1, k1 + ".pending"):
            os.remove(f)
    settled(own("rotate", "--from-reserve", stdin="台账和高水位都是原件 别处也没有人再用这把钥匙\nyes\n", has="签好了"))
    own("status", has="5 台都正常")
    ok(d["witness"] == "witness1", "account.json names the set")


def _witnesses(w):
    box = HOME + "/tapeout-pq-owner"
    first = ["init", "--chain", CID, "--rpc", urls[0], "--rpc", urls[1], "--height", H, "--backup-file", TMP + "/no.json"]
    own(*first, *w.args(0, 1, 2, 3), home=TMP + "/home9", code=2, has="正好 5 台")
    own(*first, *w.args(0, 1, 2, 3, 3), home=TMP + "/home9", code=2, has="一样")
    addr, seed = open_account(HOME, more=w.args(0, 1, 2, 3, 4))
    k1, folder = acct()["signer"], box + "/witness1"
    ok(json.load(open(k1 + ".witness")) == {"set": "witness1"} and os.path.isdir(folder) and not open(acct()["mark"]).read(), "the key was born with five witnesses; the local mark knows nothing")
    ok(not any(json.load(open(p))["secret"] in open(box + "/account.json").read() + "\n".join(LOG) for p in w.pairs), "their secrets are neither printed nor in account.json")
    own("status", has=("见证机器：5 台都正常", "没有要做的事"))
    own("card", has=("见证机器", "m0，m1，m2，m3，m4", "五个 --witness"))
    settled(own("pay", SHOP, "0.1"))

    # ---- one gone: goes on. Two gone: nothing is signed, no leaf is lost, and never a word about `recover` as the next step
    w.down(1)
    own("status", code=1, has=("4 台正常", "m1（没有回应）", "再坏一台就不能了"))
    settled(own("pay", SHOP, "0.1"))
    w.down(2)
    own("status", code=1, has=("3 台正常", "不能付款"))
    was = state()
    for cmd in (("pay", SHOP, "0.1"), ("evacuate", "--to", SAFE), ("rotate",), ("drill", "--backup-file", seed)):
        t = own(*cmd, code=3, has=("没有凑够 4 台", "没有签任何东西", "同一条命令"))
        ok("restored" not in t.split("停下")[-1] and "recover" not in t, f"{cmd}: no wrong advice")
    ok(state() == was, "nothing was used")
    w.up(1, 2)
    own("status", has="5 台都正常")

    # ---- they go away in the middle of an evacuation: the same bytes afterwards, no leaf lost
    token()
    at = state()["next"]
    killed(("PQ.Signer.sign", "before", 2), "evacuate", "--to", SAFE, "--token", TOKEN)
    signed = {k: v["digest"] for k, v in state()["used"].items() if v["digest"]}
    t = own("evacuate", "--to", SAFE, "--token", TOKEN)
    ok(all(state()["used"][k]["digest"] == v for k, v in signed.items()) and state()["next"] == at + 2, "cut off, run again: two leaves for two assets")
    ok(data_of(own("evacuate", "--to", SAFE, "--token", TOKEN)) == data_of(t), "and the same bytes again")
    for x in [x for x in t.splitlines() if x.startswith("cast send ")]:
        settled(x)
    A.rpc(url, "anvil_setBalance", [addr, hex(5 * 10**18)])

    # ---- an old copy of the whole folder put back in place: every local file fits, the witnesses say no
    old = tree(box)
    settled(own("pay", SHOP, "0.2"))
    true = tree(box)
    for name, raw in old.items():                                                 # the same files (inodes) hold the old bytes: the hint in_place() sees nothing
        with open(os.path.join(box, name), "r+b") as f:
            f.write(raw)
            f.truncate()
    out = own("pay", SHOP, "0.3", code=1)
    ok("没有签任何东西" in out, "an old folder signs nothing")
    for name, raw in true.items():
        p = os.path.join(box, name)
        if os.path.exists(p):
            with open(p, "r+b") as f:
                f.write(raw)
                f.truncate()
    for name in set(tree(box)) - set(true):
        os.unlink(os.path.join(box, name))
    own("status", has=("5 台都正常", "没有要做的事"))

    # ---- the note is taken away, or names a set that is gone: the key does not fall back to the file here
    note = open(k1 + ".witness").read()
    os.unlink(k1 + ".witness")
    ok("没有签任何东西" in own("pay", SHOP, "0.1", code=1), "no note: refused")
    open(k1 + ".witness", "w").write(note)
    os.chmod(k1 + ".witness", 0o600)
    os.rename(folder, folder + "x")
    own("pay", SHOP, "0.1", code=1, has=("缺了文件", "备份钥匙"))
    own("status", code=1, has="日常钥匙不能签名")
    os.rename(folder + "x", folder)

    # ---- a witness set back to its backup is outvoted and named; it is replaced by a rotation, one that names five
    w.down(4)
    shutil.copytree(w.dirs[4], w.dirs[4] + "-backup")
    w.up(4)
    settled(own("pay", SHOP, "0.1"))
    w.down(4)
    shutil.rmtree(w.dirs[4])
    shutil.move(w.dirs[4] + "-backup", w.dirs[4])
    w.up(4)
    own("status", code=1, has=("4 台正常", "m4（", "五个 --witness"))
    settled(own("pay", SHOP, "0.1"))
    w.down(5)
    own("rotate", *w.args(0, 1, 2, 3, 5), code=3, has=("m5 没有回应", "没有签任何东西"))
    w.up(5)
    t = own("rotate", *w.args(0, 1, 2, 3, 5), has="签好了")
    own("rotate", *w.args(0, 1, 2, 3, 4), code=1, has="以后不能改")
    ok(data_of(own("rotate", *w.args(0, 1, 2, 3, 5))) == data_of(t), "started again: the same bytes")
    settled(t)
    k2 = acct()["signer"]
    ok(k2 != k1 and json.load(open(k2 + ".witness")) == {"set": "witness2"} and json.load(open(k1 + ".witness")) == {"set": "witness1"}, "a new key, a new set; the old key keeps its own")
    new = words("k", "k2")
    own("status", has="5 台都正常")
    settled(own("pay", SHOP, "0.1", secrets=new), secrets=new)

    # ---- the state file is lost: one reserved leaf, counted by the witnesses; cut off, it is not counted twice
    os.rename(k2, k2 + "-lost")
    own("pay", SHOP, "0.1", code=1, secrets=new)
    w.down(0, 1)
    own("rotate", "--from-reserve", code=3, secrets=new, stdin="台账和高水位都是原件 别处也没有人再用这把钥匙\nyes\n", has="没有凑够 4 台")
    w.up(0, 1)
    settled(own("rotate", "--from-reserve", secrets=new, stdin="台账和高水位都是原件 别处也没有人再用这把钥匙\nyes\n", has="签好了"), secrets=new)
    ok(json.load(open(acct()["signer"] + ".witness")) == {"set": "witness2"}, "without --witness the new key keeps the set")
    ledger = [json.loads(x) for x in open(acct()["ledger"])]
    ok(sum("recovery" in json.dumps(e) for e in ledger) <= 1, "one recovery counted")
    settled(own("pay", SHOP, "0.1"))

    # ---- the computer is gone: account.json, the seed and five witnesses, one of them new
    other = TMP + "/home3"
    os.makedirs(other)
    shutil.copy(box + "/account.json", TMP + "/saved.json")
    t = own("recover", "--from", TMP + "/saved.json", "--account", other + "/tapeout-pq-owner", "--backup-file", seed, "--new-backup", 1, *w.args(1, 2, 3, 5, 6), home=other, has="签好了")
    send(t, other)
    mine()
    delay_over(addr)
    cast(own("finalize", home=other), other)
    mine()
    own("finalize", home=other, has="完成")
    own("status", home=other, has="5 台都正常")
    settled(own("pay", SHOP, "0.1", home=other, secrets=words("k", "k2")), home=other, secrets=words("k", "k2"))
    private(other)
    private(HOME)


def dead_ends():
    """What the random sequences of 2026-12-31 found: places from which no printed command led on."""
    box, h3, h4 = HOME + "/tapeout-pq-owner", TMP + "/home3", TMP + "/home4"

    # ---- his own recovery is pending, and the computer that started it is lost
    addr, seed = open_account(HOME)
    shutil.copy(box + "/account.json", TMP + "/saved.json")
    os.makedirs(h3), os.makedirs(h4)
    rec = lambda h, i: ("recover", "--from", TMP + "/saved.json", "--account", h + "/tapeout-pq-owner", "--backup-file", seed, "--new-backup", i)  # noqa: E731
    settled(own(*rec(h3, 1), home=h3), has="恢复已经发起", home=h3)
    shutil.rmtree(h3)
    own(*rec(h4, 1), home=h4, code=1, has=("不要否决", "finalize", "--lost-folder"))
    late = ("finalize", "--lost-folder", "--backup-file", seed)
    own(*late, home=h4, code=1, has=("不要否决", owner.when(get("readyAt"))))
    delay_over(addr)
    own("finalize", home=h4, code=1, has="--lost-folder")
    ok(data_of(own(*late, home=h4, code=1, has=("还没有生效", "第 1 号"))) == [], "a plain yes is not the sentence")
    own("backup", "new", "--backup-file", TMP + "/other-seed.json", home=h4, secrets=words(backup=W["b"]))
    own("finalize", "--lost-folder", "--backup-file", TMP + "/other-seed.json", home=h4, code=1, stdin=owner.LOST_FOLDER + "\n", has=("不是这个种子的", "到还有日常钥匙的那个文件夹去运行"))
    cast(own(*late, home=h4, stdin=owner.LOST_FOLDER + "\n", has=("再恢复一次", "--new-backup 2", owner.h64(get("pendingRoot")))), h4)
    mine()
    own("status", home=h4, code=1, has=("那个文件夹没了", "再恢复一次"))
    settled(own("recover", "--backup-file", seed, "--new-backup", 2, home=h4), has="恢复已经发起", home=h4)
    delay_over(addr)
    cast(own("finalize", home=h4), h4)
    mine()
    own("finalize", home=h4, has="完成")
    settled(own("pay", SHOP, "0.1", home=h4, secrets=words("k", "k2")), home=h4, secrets=words("k", "k2"))

    # ---- the lost folder's recovery named no backup key: to let it take effect would close the account for ever
    shutil.rmtree(HOME), shutil.rmtree(HOME + "-usb"), shutil.rmtree(h3, ignore_errors=True)
    addr, seed = open_account(HOME)
    shutil.copy(box + "/account.json", TMP + "/saved.json")
    os.makedirs(h3)
    settled(own(*rec(h3, 1)[:-2], "--no-backup", home=h3, stdin=owner.NO_BACKUP_WORDS + "\nyes\n"), has="恢复已经发起", home=h3)
    for cmd in (("finalize",), ("recover",)):                                       # its passphrase is forgotten: waiting would close the account
        ok("等到期满" not in own(*cmd, home=h3, code=1, secrets=words(**{"new-again": WRONG}), has=("不要等", "搬走资产")), "not told to wait")
    gone = glob.glob(h3 + "/tapeout-pq-owner/keys/k*.key")
    gone = max(gone)
    os.rename(gone, TMP + "/gone.key")
    own("recover", home=h3, code=1, has=("永远拿不出来", "先放回原处"))
    os.rename(TMP + "/gone.key", gone)
    delay_over(addr)
    ok(data_of(own("finalize", "--lost-folder", "--backup-file", seed, code=1, stdin=owner.LOST_FOLDER + "\n", has=("永远拿不出来", "现在的日常钥匙搬走资产"))) == [], "nothing to send")
    os.remove(gone)
    ok(data_of(own("finalize", home=h3, code=1, has=("永远拿不出来", "哪里都没有这把钥匙了"))) == [], "nor in the folder that made it")
    settled(own("evacuate", "--to", SAFE))

    # ---- his own recovery, and the new key's file is gone, or its passphrase forgotten
    shutil.rmtree(HOME), shutil.rmtree(HOME + "-usb"), shutil.rmtree(h3)
    addr, seed = open_account(HOME)
    settled(own("recover", "--backup-file", seed, "--new-backup", 1), has="恢复已经发起")
    os.rename(box + "/keys/k2.key", TMP + "/k2.key")
    own("recover", code=3, has="你的恢复已经在链上等待")
    delay_over(addr)
    own("finalize", has=("先放回原处", "再恢复一次", "cast send"))
    os.rename(TMP + "/k2.key", box + "/keys/k2.key")
    own("finalize", code=1, secrets=words(**{"new-again": WRONG}), has=("真的想不起来", "--lost-folder"))
    cast(own("finalize", "--lost-folder", "--backup-file", seed, stdin=owner.LOST_FOLDER + "\n", has="第 1 号"))
    mine()
    own("finalize", code=1, secrets=words(**{"new-again": WRONG}), has=("真的想不起来", "新文件夹", "--new-backup 2"))
    own("finalize", has="完成")                                                    # it is there after all
    cast(own("rotate", secrets=words("k", "k2"), has="签好了"))                      # an ordinary rotation: the backup key is still his
    mine()
    ok("小偷" not in own("rotate", code=1, secrets=words(**{"new-again": WRONG}), has=("真的想不起来", "用备份钥匙")), "nobody has robbed him")
    own("rotate", secrets=words("k", "k"), has="完成")

    # ---- a restored folder: `status` says what `pay` will say
    shutil.rmtree(HOME), shutil.rmtree(HOME + "-usb")
    addr, seed = open_account(HOME)
    own("status")
    os.rename(box, TMP + "/orig")
    shutil.copytree(TMP + "/orig", box, symlinks=True)
    ok("没有要做的事" not in own("status", code=1, has=("恢复、拷贝来的", "restored")), "a copy is not in order")
    own("pay", SHOP, "0.1", code=1, has="restored")

    # ---- witness files of the wrong shape, or gone
    w = Five(5)
    try:
        five = w.args(0, 1, 2, 3, 4)
        shutil.rmtree(HOME), shutil.rmtree(HOME + "-usb")
        addr, seed = open_account(HOME, more=five)
        rec = ("recover", "--backup-file", seed, "--new-backup", 1)
        for f, text in (("seen.json", "[]"), ("set.json", "5"), ("set.json", "{}")):
            f = f"{box}/witness1/{f}"
            with open(f) as x:
                old = x.read()
            with open(f, "w") as x:
                x.write(text)
            for cmd in (("status",), ("pay", SHOP, "0.1")):
                ok("程序出错" not in own(*cmd, code=1, has=("坏了", "recover")), f"{f} is {text}")
            with open(f, "w") as x:
                x.write(old)
        killed(("O._pop", "after", 1), *rec)                                       # the new key exists, nothing is sent
        os.rename(box + "/witness1/pin2.json", TMP + "/pin2")
        own(*rec, code=1, has=("还没上链", "--new-key"))
        settled(own(*rec, "--new-key", *five), has="恢复已经发起")
        for f in glob.glob(box + "/keys/k1*"):
            os.remove(f)                                                           # the everyday key is gone: why he recovers
        with open(max(glob.glob(box + "/keys/k*.witness"))) as x:
            os.remove(f"{box}/{json.load(x)['set']}/seen.json")
        t = own("status", code=1, has="你自己发起的恢复正在等待")
        ok("recover" not in t.split("下一步")[-1], "no second recovery while his own is pending")
        own(*rec, code=3, has="你的恢复已经在链上等待")
        delay_over(addr)
        cast(own("finalize", has=("恢复照样能生效", "再恢复一次")))
        mine()
        t = own("finalize", code=1, has=("用不了", "新文件夹", "--new-backup 2"))
        shutil.copy(box + "/account.json", TMP + "/saved.json")
        shutil.rmtree(h3, ignore_errors=True)
        os.makedirs(h3)
        t = own("recover", "--from", box + "/account.json", "--account", h3 + "/tapeout-pq-owner", "--backup-file", seed, "--new-backup", 2, *five, home=h3)
        settled(t, has="恢复已经发起", home=h3)
        delay_over(addr)
        cast(own("finalize", home=h3), h3)
        mine()
        own("finalize", home=h3, has="完成")
        settled(own("pay", SHOP, "0.1", home=h3, secrets=words("k", "k2")), home=h3, secrets=words("k", "k2"))

        shutil.rmtree(HOME), shutil.rmtree(HOME + "-usb")                          # signed, not sent, and then the files are lost
        addr, seed = open_account(HOME, more=five)
        own(*rec, has="签好了")
        with open(max(glob.glob(box + "/keys/k*.witness"))) as x:
            os.remove(f"{box}/{json.load(x)['set']}/pin2.json")
        ok(data_of(own(*rec, code=1, has=("恢复不要发", "--new-key"))) == [], "it is not handed out again")
    finally:
        w.down(*range(5))


s_ = socket.socket()
s_.bind(("127.0.0.1", 0))
port = s_.getsockname()[1]
s_.close()
url = f"http://127.0.0.1:{port}"
node = subprocess.Popen(["anvil", "--port", str(port), "--silent", "--slots-in-an-epoch", "1"])
tmp = tempfile.TemporaryDirectory()
TMP = os.path.realpath(tmp.name)
HOME = TMP + "/home"
began = time.time()
try:
    for _ in range(200):
        try:
            A.rpc(url, "eth_chainId", [])
            break
        except OSError:
            time.sleep(0.1)
    urls = [url, L.relay(url)]
    RICH = A.rpc(url, "eth_accounts", [])[0]
    A.rpc(url, "anvil_setCode", [O.EP, "0x" + open(os.path.join(A.ROOT, "test/fixtures/entrypoint-v07.bin"), "rb").read().hex()])
    A.rpc(url, "anvil_setCode", [REVERTER, "0x5f5ffd"])
    {"journey": journey, "kills": kills, "stolen": stolen, "evict": evict, "evict2": evict, "nft": nft, "witness": witnesses, "witness2": witnesses, "dead_ends": dead_ends}[PART]()
    no_secret()
finally:
    node.terminate()
    node.wait()
    if os.environ.get("KEEP_LOG"):
        open(f"{os.environ['KEEP_LOG']}-{PART}.log", "w").write("\n".join(LOG))
    tmp.cleanup()
print(f"owner selftest ({PART}): {n} checks passed, {time.time() - began:.0f} s")
