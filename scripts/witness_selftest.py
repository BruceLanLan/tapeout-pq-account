#!/usr/bin/env python3
"""scripts/witness.py as it is used on the five computers: the real command line in processes of their own. What the owner's
commands do with five of them: `owner_selftest.py witness`. Usage: python3 scripts/witness_selftest.py   (about 20 s)"""
import json, os, plistlib, shutil, signal, socket, stat, subprocess, sys, tempfile, time  # noqa: E401
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path[:0] = [HERE, ROOT]
import witness as W  # noqa: E402
from pq import remote_hw as R  # noqa: E402

n, FP = 0, "ab" * 32


def ok(c, what):
    global n
    if not c:
        print("FAILED:", what)
        raise SystemExit(1)
    n += 1


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def cli(*a, code=0, has=(), where=ROOT):
    r = subprocess.run([sys.executable, "-I", "-S", os.path.join(where, "scripts/witness.py"), *map(str, a)], capture_output=True, text=True)
    out = r.stdout + r.stderr
    ok(r.returncode == code and "Traceback" not in out, f"{a}: exit {code} expected, got {r.returncode}\n{out}")
    for x in [has] if isinstance(has, str) else has:
        ok(x in out, f"{a}: should say {x!r}\n{out}")
    return r.stdout


def run(d, where=ROOT):
    p = subprocess.Popen([sys.executable, "-I", "-S", os.path.join(where, "scripts/witness.py"), "run", d], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    ok("上运行" in p.stdout.readline(), "it says that it runs")
    return p


tmp = tempfile.TemporaryDirectory()
T, procs = os.path.realpath(tmp.name), []
try:
    # ---- a bare copy: these files and Python, nothing installed (-I -S: no site-packages, no user folder)
    bare = T + "/bare copy"
    os.makedirs(bare + "/scripts"), os.makedirs(bare + "/pq")
    for f in ("scripts/witness.py", "pq/remote_hw.py", "pq/multi_hw.py"):
        shutil.copy(os.path.join(ROOT, f), os.path.join(bare, f))
    d = [f"{T}/w {i}" for i in range(6)]
    for i, x in enumerate(d):
        cli("setup", x, "--name", f"m{i}", "--port", free(), where=bare, has=("设置好了", "绝不能从备份或快照恢复"))
        ok(stat.S_IMODE(os.stat(x).st_mode) == 0o700 and all(stat.S_IMODE(os.stat(os.path.join(a, f)).st_mode) == 0o600 for a, _, fs in os.walk(x) for f in fs), "nobody else can read it")
    cli("setup", d[0], "--name", "again", code=2, has="已经存在")
    cli("setup", T + "/new/folder/w", "--name", "deep")
    cli("setup", d[0] + "/witness.json/w", "--name", "x", code=2, has="不能建文件夹")
    for bad, says in ((["--listen", "0.0.0.0"], "具体的"), (["--listen", "8.8.8.8"], "公网"), (["--listen", "host"], "IP"), (["--port", "80"], "1024"), (["--url", "https://a:1"], "配对"), (["--url", "http://a:1/x"], "配对")):
        cli("setup", T + "/no", "--name", "x", *bad, code=2, has=says)
        ok(not os.path.exists(T + "/no"), "a refusal leaves nothing")
    pairs = []
    for i, x in enumerate(d):
        pairs.append(f"{T}/m{i}.pair.json")
        open(pairs[-1], "w").write(cli("pair", x, where=bare))
    cli("pair", d[0], "--out", T + "/out.json", has="只有您能读")
    ok(open(T + "/out.json").read() == open(pairs[0]).read() and stat.S_IMODE(os.stat(T + "/out.json").st_mode) == 0o600, "--out: 0600")
    cli("pair", d[0], "--out", T + "/out.json", code=2, has="不能写")
    ok(not [f for f in os.listdir(T) if ".part" in f], "setup leaves nothing half made")
    cli("check", *pairs, code=1, has="没有回应")
    procs = [run(x, bare) for x in d]
    ok(cli("check", *pairs).count("正常") == 6, "all six answer")
    cli("run", d[0], code=2, has="已经在运行")
    j = json.load(open(pairs[0]))
    open(T + "/wrong.json", "w").write(json.dumps({**j, "secret": "00" * 32}))
    cli("check", T + "/wrong.json", code=1, has="密钥不对")
    for text in ("{}", "x", json.dumps({**j, "url": "http://127.0.0.1"}), json.dumps({**j, "name": "a\nb"}), json.dumps({**j, "secret": 5})):
        open(T + "/bad.json", "w").write(text)
        cli("check", T + "/bad.json", code=2, has="不是见证机器的配对文件")
    os.chmod(d[0] + "/witness.json", 0o644)
    cli("pair", d[0], code=2, has="别人也能读")
    os.chmod(d[0] + "/witness.json", 0o600)

    # ---- the files that keep it running
    p = plistlib.loads(cli("service", d[1]).encode())
    ok(p["ProgramArguments"][1:] == [os.path.join(ROOT, "scripts/witness.py"), "run", d[1]] and p["KeepAlive"] and p["RunAtLoad"], "launchd")
    if shutil.which("plutil"):
        ok(subprocess.run(["plutil", "-lint", "-"], input=plistlib.dumps(p), capture_output=True).returncode == 0, "plutil takes it")
    u = cli("service", d[1], "--systemd")
    ok(f'"run" "{d[1]}"' in u and "Restart=always" in u and "WantedBy=default.target" in u, "systemd")

    # ---- five of them as one mark
    five = [W.load(x) for x in pairs[:5]]
    W.new_set(T + "/set", five)
    m = W.open_set(T + "/set")
    ok(m.get(FP) is None, "empty")
    m.cas(FP, None, 1, 1, "aa" * 32)
    ok(m.get(FP)["next"] == 1 and all(not w for _, w in W.look_all(five, T + "/set")), "all five have it")
    for bad, says in ((five[:4], "正好 5"), (five[:4] + [five[0]], "名字"), (five[:4] + [{**five[0], "name": "z"}], "密钥"), (five[:4] + [{**five[4], "url": five[0]["url"]}], "地址"),
                      (five[:4] + [{**five[4], "url": five[0]["url"].replace("127.0.0.1", "localhost")}], "同一台")):
        try:
            W.new_set(T + "/no", bad)
            ok(False, "must be refused")
        except W.Bad as e:
            ok(says in e.args[0] and not os.path.exists(T + "/no"), f"{says}: {e.args}")
    before = {p: open(os.path.join(T, "set", p), "rb").read() for p in os.listdir(T + "/set") if not p.endswith(".lock")}
    shutil.copytree(d[2], T + "/old2")                                            # what a backup of one witness would hold
    m.cas(FP, (1, "aa" * 32), 2, 2, "bb" * 32)
    procs[2].send_signal(signal.SIGKILL), procs[2].wait()
    ok([w for _, w in W.look_all(five, T + "/set")] == ["", "", "没有回应", "", ""], "one is gone, and named")
    m.cas(FP, (2, "bb" * 32), 3, 3, "cc" * 32)                                    # four are enough
    procs[2] = run(d[2], bare)
    ok(m.get(FP)["next"] == 3 and all(not w for _, w in W.look_all(five, T + "/set")), "back: it has caught up")
    procs[2].send_signal(signal.SIGKILL), procs[2].wait()
    shutil.move(d[2], T + "/true2"), shutil.move(T + "/old2", d[2])               # restored from the backup: what must never be done
    procs[2] = run(d[2], bare)
    got = [w for _, w in W.look_all(five, T + "/set")]
    ok(got[2] and not any(got[:2] + got[3:]), f"a witness that went back in time is named: {got}")
    ok(m.get(FP)["next"] == 3, "and outvoted")
    m.cas(FP, (3, "cc" * 32), 4, 4, "dd" * 32)
    procs[3].send_signal(signal.SIGKILL), procs[3].wait()
    try:
        m.cas(FP, (4, "dd" * 32), 5, 5, "ee" * 32)
        ok(False, "three good ones are not enough")
    except R.RemoteHighWaterError:
        ok(True, "refused")
    procs[3] = run(d[3], bare)
    m2 = W.open_set(T + "/set")
    ok(m2.get(FP)["next"] == 4, "nothing was written with three")
    m2.cas(FP, (4, "dd" * 32), 5, 5, "ee" * 32)
    ok(m2.get(FP)["next"] == 5, "four again: it goes on")
    # an old copy of the owner's folder, against witnesses that went on
    os.makedirs(T + "/oldset", 0o700)
    for p, b in before.items():
        W.write_new(os.path.join(T, "oldset", p), b.decode())
    o = W.open_set(T + "/oldset")
    try:
        o.cas(FP, (1, "aa" * 32), 2, 2, "ff" * 32)
        ok(False, "an old copy must not write")
    except Exception as e:  # noqa: BLE001
        ok(type(e).__name__ in ("StateLost", "QuorumError"), f"an old copy is refused: {e!r}")
    web = subprocess.Popen([sys.executable, "-m", "http.server", str(k := free()), "--bind", "127.0.0.1", "-d", bare], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append(web)
    for _ in range(100):
        with socket.socket() as c:
            if c.connect_ex(("127.0.0.1", k)) == 0:
                break
        time.sleep(0.1)
    ok("不是见证机器" in W.look({**five[0], "url": f"http://127.0.0.1:{k}"}), "another server on that port")
    open(T + "/set/seen.json", "w").write("{")
    try:
        W.open_set(T + "/set")
        ok(False, "damaged")
    except ValueError:
        ok(True, "said at once")
    slow = time.time()
    ok(W.look({**five[0], "url": "http://127.0.0.1:1"}) == "没有回应" and time.time() - slow < 6, "bounded")
finally:
    for p in procs:
        p.kill()
        p.wait()
    tmp.cleanup()
print(f"witness selftest: {n} checks passed")
