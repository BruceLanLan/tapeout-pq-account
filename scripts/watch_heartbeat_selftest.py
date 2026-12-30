#!/usr/bin/env python3
"""Self-test of scripts/watch_heartbeat.py: beats that arrive, stop, come late, come twice, or carry a wrong time; the text
for schedulers; and watch_notify.py's real --heartbeat into it. Fake clock, no network, no real notification."""
import contextlib, io, json, os, plistlib, shlex, stat, sys, tempfile  # noqa: E401
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
import watch_heartbeat as R, watch_notify as N  # noqa: E402,E401

n = 0
def ok(c, what):  # noqa: E302
    global n
    if not c:
        print("FAILED:", what); sys.exit(1)  # noqa: E702
    n += 1


H = 3600
with tempfile.TemporaryDirectory() as d:
    p = lambda x: os.path.join(d, x)  # noqa: E731
    def script(name, body):  # noqa: E302
        with open(p(name), "w") as f:
            f.write(body)
        os.chmod(p(name), stat.S_IRWXU)
        return p(name)

    hook = script("hook", f"#!{sys.executable}\nimport os,sys\nt=sys.stdin.read()\nif os.path.exists({p('down')!r}): sys.exit(1)\nopen({p('out')!r},'a').write(t)\n")
    clock = [1_800_000_000.0]
    R.time.time = lambda: clock[0]                       # the same module as N.time

    def call(*a):
        with contextlib.redirect_stdout(io.StringIO()) as o:
            c = R.main(list(a))
        return c, o.getvalue()

    told = []

    def check(hours=0.0, *more):
        clock[0] += hours * H
        if os.path.exists(p("out")):
            os.remove(p("out"))
        c, _ = call("--check", "--state", p("b"), "--name", "Savings", "--notify", hook, *more)
        told.append(open(p("out")).read() if os.path.exists(p("out")) else "")
        return c, told[-1]

    beat = lambda: ok(call("--beat", "--state", p("b"))[0] == 0, "a beat is noted")  # noqa: E731
    c, m = check()
    ok(c == 0 and "NO BEAT YET" in m and m.startswith("[Savings]"), "first check: listening, no beat yet")
    ok(check(11) == (0, ""), "waits N hours for the first beat")
    c, m = check(2)
    ok(c == 1 and "NO HEARTBEAT YET" in m, "it never came: alarm")
    beat()
    ok("HEARTBEAT IS BACK" in check()[1] and check(1) == (0, ""), "back, once")
    said = []
    for i in range(48):                                  # an hourly beat and an hourly check
        beat(); beat()  # noqa: E702  (repeated: changes nothing)
        said.append(check(1))
    ok(all(c == 0 for c, _ in said) and [m for _, m in said if m] and all("STILL LISTENING" in m for _, m in said if m)
       and sum(bool(m) for _, m in said) == 2, "beats arrive: one sign of life a day")
    beat()
    ok(check(11.9) == (0, "") or check()[0] == 0, "late, within N hours: fine")
    beat()
    said = [check(1) for _ in range(48)]
    ok([i for i, (_, m) in enumerate(said) if "NO HEARTBEAT for" in m] == list(range(12, 48, 6)) and all(c == 1 for c, _ in said[12:])
       and all(c == 0 for c, _ in said[:12]), f"lost: after 12 hours, then every 6: {[i for i, x in enumerate(said) if x[1]]}")
    ok("Look at the account yourself" in said[12][1], "it says what to do")
    beat()
    ok("BACK" in check()[1], "back")
    ok(check(3, "--hours", "2")[0] == 1, "--hours")
    beat(); check()  # noqa: E702
    # delivery fails
    open(p("down"), "w").close()
    ok(check(13)[0] == 3 and check(1)[0] == 3, "alarm not delivered: exit 3, and again")
    os.remove(p("down"))
    ok(check(1)[0] == 1 and check(1) == (1, ""), "delivered on the next run, then 6 hours of rest")
    beat()
    open(p("down"), "w").close()
    ok(check()[0] == 3, "'back' not delivered")
    os.remove(p("down"))
    ok("BACK" in check()[1], "'back' is tried again")
    # a bad file is never good news, and never a crash
    for bad in ("", "{", "[]", "null", '{"beat": null}', '{"beat": "x"}', '{"beat": NaN}', '{"beat": Infinity}', '{"beat": true}', '{"beat": 1' + "0" * 400 + "}",
                json.dumps({"beat": clock[0] + 1e9})):
        beat(); check()  # noqa: E702
        with open(p("b"), "w") as f:
            f.write(bad)
        ok(check(1)[0] == 0 and check(12)[0] == 1, f"a damaged or future beat does not keep it quiet: {bad[:30]}")
    beat(); check()  # noqa: E702
    for bad in ("{", json.dumps({"good": clock[0] + 1e9, "alarm": clock[0] + 1e9, "alive": clock[0] + 1e9}), json.dumps({"since": clock[0] + 1e9})):
        os.remove(p("b"))
        with open(p("b.check"), "w") as f:
            f.write(bad)
        check()
        ok(check(13)[0] == 1, "memory lost or from the future: the alarm still comes")
        beat()
    check()
    # real: watch_notify's --heartbeat, through the program an owner would write
    send = script("send", f"#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(os.path.abspath(R.__file__))} --beat --state {shlex.quote(p('b2'))}\n")
    N.WATCH = script("watch", f"exec(open({p('next')!r}).read())\n")
    for body, comes in (("print('quiet: x')", True), ("print('ALERT: root changed')\nsys.exit(1)", False), ("sys.exit(2)", False)):
        with open(p("next"), "w") as f:
            f.write("import sys\n" + body)
        if os.path.exists(p("b2")):
            os.remove(p("b2"))
        with contextlib.redirect_stdout(io.StringIO()):
            N.main(["0x" + "ab" * 20, "--rpc", "https://a", "--rpc", "https://b", "--state", p("s"), "--name", "x", "--notify", hook, "--heartbeat", send])
        ok(os.path.exists(p("b2")) == comes and (not comes or "beat" in R.read(p("b2"))), f"a beat only after a quiet look: {body!r}")
    # commands
    CHECK = ("--check", "--state", "rel/b", "--name", "My savings", "--notify", hook)
    want = [sys.executable, os.path.abspath(R.__file__), "--check", "--state", os.path.abspath("rel/b"), "--name", "My savings", "--notify", hook]
    ok(call(*CHECK, "--test", "--plist")[0] == 2 and call(*CHECK, "--plist", "or", "--cron")[0] == 2, "two modes at once, or a stray word: refused")
    ok(plistlib.loads(call(*CHECK, "--plist")[1].encode())["ProgramArguments"] == want, "launchd text")
    ok(shlex.split(call(*CHECK, "--cron")[1].splitlines()[-1][11:])[:-3] == want, "crontab text")
    t = call(*CHECK, "--systemd")[1]
    ok(shlex.split(next(x for x in t.splitlines() if x.startswith("ExecStart="))[10:]) == want and ".timer" in t, "systemd text")
    ok(not os.path.exists("rel") and call(*CHECK[:5], "--cron")[0] == 2, "nothing is written; --cron without --notify is refused")
    m = check(0, "--test")[1]
    ok(m.startswith("[Savings] 测试消息") and "\n\nTEST:" in m, "--test sends, Chinese first")
    ok(told and not any("没有中文说法" in x for x in told), "every message has its Chinese")
    for bad in ((), ("--beat",), ("--beat", "--state", "x", "y"), ("--check", "--state", p("b")), (*CHECK, "--hours", "0"), (*CHECK, "--hours", "x"), (*CHECK, "--hours", "72.1"), (*CHECK, "--hours", "9999"), (*CHECK, "--beat")):
        c, o = call(*bad)
        ok(c == 2 and "WHAT IT CANNOT DETECT" in o, f"refused: {bad}")
print(f"watch heartbeat selftest: {n} checks passed")
