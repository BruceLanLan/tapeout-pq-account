#!/usr/bin/env python3
"""Runs scripts/recovery_watch.py once and tells a PERSON when it matters. For a scheduler, hourly. 2026-12-23.

Usage: python3 scripts/watch_notify.py ADDRESS --rpc URL --rpc URL2 --state FILE --name LABEL [--notify PROGRAM]
                                    [--heartbeat PROGRAM] [--expect ROOT [BACKUPROOT]] [--max-leaves N]
       … --test      send one test message now (do this first, and see it arrive)
       … --plist     print a macOS launchd file for this command (it installs nothing)
       … --cron      the same as a crontab line, … --systemd as a service and a timer file (both need --notify)
Make the baseline by hand first: recovery_watch.py --accept. This program never accepts, vetoes, signs or sends a
transaction, and holds no key.
Without --notify: a macOS notification on this computer. PROGRAM is one executable of yours; it gets the text on
standard input and must exit 0 only if the message was handed over. Give it for a phone: a notification on a computer
nobody looks at is no alert.
When it speaks: ALERT at once, again when it shows something new, every 6 hours, and on every run in the last 24 hours
before a recovery can take effect. A node that comes and goes is nothing new. CANNOT TELL once it has lasted 6 hours, then daily. All clear after either. And STILL
WATCHING once a day: a dead computer cannot say that it is dead, so NO DAILY MESSAGE IS ITSELF THE ALARM. Better: run it
on a second computer too, or give --heartbeat, a program of yours run (without any text) after every QUIET look and only
then; something on another machine must raise the alarm when it stops (scripts/watch_heartbeat.py).
--max-leaves N (default 20): alert when the everyday key used more than N leaves between two looks. You hardly ever pay?
Give 0: then every payment is reported, and one that is not yours is seen within the hour.
--expect is for a recovery YOU start: ROOT is your new everyday key, BACKUPROOT your new backup root (0x0 for none), both
from your own devices. One message when it starts, one a day, one when it can be finalized, and the heartbeat goes on.
Another root, a time that moved, a veto, any other change, a baseline that cannot be read and every completion alarm as
always. Without BACKUPROOT the new backup key is not checked: the message says so, every 6 hours. After the finalize:
--accept by hand, and take --expect away. If it stays, it is refused: the watch goes on as without it and says so.
The message carries LABEL and, in an alert, the pending root, which the veto must name (whoever reads it can find the
account on chain); never the address, a hash of your present keys or an RPC path (which may hold an API key): push
services can read it. The full text is printed, so send the scheduler's output to a local log.
Exit 0 quiet, 1 alert, 2 cannot tell, 3 the message could not be delivered (tried again on the next run).
"""
from __future__ import annotations

import fcntl
import itertools
import json
import math
import os
import plistlib
import re
import shlex
import shutil
import subprocess
import sys
import time
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
WATCH = os.path.join(HERE, "recovery_watch.py")
HOUR = 3600
REPEAT, GRACE, UNSURE_REPEAT, ALIVE = 6 * HOUR, 6 * HOUR, 24 * HOUR, 24 * HOUR
SLACK = 600                                              # a run a few minutes early still counts as due
TIMEOUT = 180                                            # a hung RPC must not hang the watch
MOVED = 1800                                             # seconds: "in 70.0 hours" is rounded, and a node may be 900 s behind
PENDING = re.compile(r"ALERT: RECOVERY PENDING, (?:takes effect in ([\d.]+) hours|can be finalized NOW by anyone); "
                     r"new root (0x[0-9a-f]{1,64}), new backup root (0x[0-9a-f]{1,64})\.")


COUNTER = re.compile(r"leaf counter: (\d{1,78}) to (\d{1,78})")
MAX_LEAVES = 20


def clean(s: str, addr: str) -> str:
    s = re.sub(r"(?i)(?:https?|wss?)://(?:[^/\s@]*@)?([^/\s:?#]+)\S*", r"\1", s)
    return re.sub(re.escape(addr[2:]), "(this account)", re.sub(re.escape(addr), "(this account)", s, flags=re.I), flags=re.I)


def outside(msg: str) -> str:
    """What may leave this computer: alerts first, and no long hex, since a key hash finds the account on chain. Only the
    pending root stays: the owner cannot veto without it. The line with the command is written anew from its checked parts,
    and what a node answered stays here: nobody but this program puts words on the owner's phone."""
    head, _, rest = msg.partition("\n")
    body = sorted(rest.splitlines(), key=lambda x: not x.startswith("ALERT:"))
    out = [head]
    for x in body:
        if x.startswith("  on chain now:"):
            continue
        m = PENDING.match(x)
        if m:
            when = f"takes effect in {m[1]} hours" if m[1] else "can be finalized NOW by anyone"
            out.append(f"ALERT: RECOVERY PENDING, {when}; new root {m[2]}, new backup root {'none' if m[3] == '0x0' else '(value in the local log)'}. "
                       "If it is not yours: " + ("it can no longer be vetoed, move the assets out NOW" if "no longer be vetoed" in x else
                                                 f"veto it with the everyday key: python3 scripts/owner.py veto --pending {m[2]} (on the "
                                                 "computer with your signer, inside the repository folder), ask owner.py landed whether it really "
                                                 "happened, and move the assets out"))
            continue
        if x.startswith("ALERT: RECOVERY PENDING"):
            m = re.match(r"ALERT: RECOVERY PENDING, (takes effect in [\d.]+ hours|can be finalized NOW by anyone)", x)
            x = (m[0] if m else "ALERT: RECOVERY PENDING") + "; the rest is not as it should be: see the local log"
        x = re.sub(r"^(CANNOT TELL from \S+ \w+): .*", r"\1 (its words are in the local log)", x)
        out.append(re.sub(r"0x[0-9a-fA-F]{9,}|\b[0-9a-fA-F]{40,}\b", "(value in the local log)", x))
    return "\n".join(out)


FIELD = {"root": "日常钥匙", "pubSeed": "日常钥匙的种子", "verifier": "日常钥匙的验证器", "epoch": "日常钥匙的换届次数",
         "backupRoot": "备份钥匙", "backupPubSeed": "备份钥匙的种子", "backupVerifier": "备份钥匙的验证器",
         "backupEpoch": "备份钥匙的换届次数", "backupNonce": "备份钥匙用过的次数", "vetoes": "否决次数", "vetoCommit": "纸上的否决码",
         "code": "账户代码", "chainId": "链"}
SAY = [                                                  # what the owner reads first; the English under it stays the reference
    (r"ALERT", "警报"),
    (r"ALERT: this is not the recovery you announced: (.*)", "这不是你预告的那次恢复。不要当成自己的处理"),
    (r"ALERT: this may not be the recovery you announced.*", "这可能不是你预告的那次恢复：监控的记忆坏了。请自己核对新钥匙和时间"),
    (r"ALERT: leaf counter jumped by (\d+), .*", "日常钥匙一次用掉了 {1} 个序号，超过你设的上限。不是你付的款，就当日常钥匙被偷：马上在签名电脑上运行 owner.py status。它说链上用过的叶子比这里多，就用 rotate --stolen 换钥匙，再 evacuate；没有这样说，就直接 evacuate。不要先 recover"),
    (r"ALERT: RECOVERY PENDING.*", "有人发起了恢复，但这一行内容不正常。去看这台电脑上的本地日志"),
    (r"CANNOT TELL for (\d+) hours.*", "已经 {1} 小时查不清账户状态。没有消息不等于安全，请自己去看"),
    (r"CANNOT TELL from every node for (\d+) hours.*", "已经 {1} 小时有节点答不上来，请自己去看"),
    (r"CANNOT TELL from (\S+) .*", "这个节点没有给出能用的回答：{1}"),
    (r"CANNOT TELL.*", "这次查不清，原因见下面的英文"),
    (r"ALL CLEAR.*", "警报解除：账户又和你的基准一致了"),
    (r"STILL WATCHING.*", "监控正常，没有异常。哪天收不到这条消息，就是监控停了"),
    (r"YOUR RECOVERY can be finalized now.*", "你的恢复可以完成了。完成后手工用 --accept 做新基准，再去掉 --expect"),
    (r"YOUR RECOVERY is pending as announced, about (\d+) hours.*", "你预告的恢复正在等待，还有约 {1} 小时。如果不是你发起的，当警报处理"),
    (r"THE RECOVERY to your announced root can be finalized now.*", "换成你预告的那把日常钥匙的恢复可以完成了。完成后手工用 --accept 做新基准，再去掉 --expect"),
    (r"THE RECOVERY to your announced root is pending, about (\d+) hours.*", "换成你预告的那把日常钥匙的恢复正在等待，还有约 {1} 小时。如果不是你发起的，当警报处理"),
    (r"Its new backup key was NOT checked.*", "它的新备份钥匙没有核对过，可能是小偷的：请自己比对，或者用 --expect 写明两个根"),
    (r"--expect is REFUSED.*", "--expect 不起作用：那已经是账户现在的钥匙。请把它去掉"),
    (r"NO HEARTBEAT for (\d+) hours\..*", "已经 {1} 小时没收到监控电脑的平安信号：它可能关机、断网，或者正看到警报。现在就自己去看账户"),   # watch_heartbeat.py
    (r"NO HEARTBEAT YET, (\d+) hours.*", "开始等了 {1} 小时，监控电脑一次平安信号都没来：多半没装好。现在就自己去看账户"),
    (r"HEARTBEAT IS BACK.*", "平安信号恢复了：监控电脑又报告一切正常"),
    (r"STILL LISTENING: NO BEAT YET.*", "第二台机器在正常等待，但还没收到过平安信号。哪天收不到这条消息，就是第二台机器停了"),
    (r"STILL LISTENING: last beat (\d+) hours ago.*", "第二台机器正常，上次平安信号在 {1} 小时前。哪天收不到这条消息，就是第二台机器停了"),
    (r"TEST:.*", "测试消息：你在随身的设备上看到这句，警报就能送到"),
]


def home(p: str) -> str:
    """A full path that can be pasted, without the owner's user name in a message that leaves this computer."""
    h = os.path.expanduser("~") + os.sep
    return "~/" + shlex.quote(p[len(h):]) if p.startswith(h) else shlex.quote(p)


def chinese(msg: str) -> str:
    """The message of outside(), line by line. A line without a translation is announced as such, never left out."""
    out = []
    for x in msg.splitlines():
        m, c = PENDING.match(x), re.fullmatch(r"ALERT: (\w+) changed(?:: .*)?", x)
        if not m:                                        # outside() has rewritten the backup root
            m = re.match(r"ALERT: RECOVERY PENDING, (?:takes effect in ([\d.]+) hours|can be finalized NOW by anyone); new root (0x[0-9a-f]{1,64}), "
                         r"new backup root (none|\(value in the local log\))\. If it is not yours: ", x)
        if m:
            root = f"0x{int(m[2], 16):064x}"                # as owner.py and the key files show it: the watcher drops leading zeros
            when = f"约 {m[1]} 小时后生效" if m[1] else "现在谁都可以让它生效"
            do = (f"已经不能否决，马上到有签名器的那台电脑上把资产搬走（下面是本机的路径）：\ncd {home(os.path.dirname(HERE))} && python3 scripts/owner.py evacuate --to 安全地址" if "no longer be vetoed" in x else
                  f"到有签名器的那台电脑上（下面是本机的路径；账户文件夹要是不在默认位置，每条都要加 --account 文件夹）：\ncd {home(os.path.dirname(HERE))}\n"
                  "1. 先看还剩多久：python3 scripts/owner.py status\n"
                  "2. 能搬走就先搬：python3 scripts/owner.py evacuate --to 安全地址\n"
                  f"3. 暂时搬不走，再否决（一共只有两次）：python3 scripts/owner.py veto --pending {root}\n"
                  "4. 一定要留住这个地址：不要先否决，用 evict，见 docs/OWNER-GUIDE-zh.md 第 2 节\n"
                  "每一步发出后都用 python3 scripts/owner.py landed 交易哈希 确认真的生效")
            out.append(f"有人用备份钥匙发起了恢复，{when}。新的日常钥匙：{root}；新的备份钥匙："
                       f"{'没有' if m[3] in ('none', '0x0') else '见本机日志'}。\n如果不是你发起的：{do}")
            continue
        if c and c[1] in FIELD:
            out.append(f"{FIELD[c[1]]}变了。不是你自己做的，就当钥匙被偷处理")
            continue
        for pat, say in SAY:
            m = re.fullmatch(pat, x)
            if m:
                out.append(say.replace("{1}", m[1]) if "{1}" in say else say)
                break
        else:
            out.append("有一行没有中文说法，请看下面的英文")
    return "\n".join(out)


def look(args: list) -> tuple:
    """(code, text). An uncaught Python error also exits 1, so an alert counts only with its ALERT line."""
    try:
        r = subprocess.run([sys.executable, "-W", "ignore", WATCH, *args], capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return 2, f"CANNOT TELL: no answer within {TIMEOUT} s"
    lines = [x for x in r.stdout.splitlines() if x.strip()]
    if any(x.startswith("ALERT:") for x in lines):
        return 1, "\n".join(lines)
    if r.returncode == 0 and any(x.startswith("quiet:") for x in lines):
        return 0, "\n".join(lines)
    return 2, "\n".join(x for x in lines if x.startswith("CANNOT TELL")) or "CANNOT TELL: the check itself failed"


def facts(text: str, now: float) -> dict:
    """What is alarming, without what differs on every look: {ALERT line, no hours: when it takes effect, or None}. Two
    nodes a block apart say the same thing, and a node that does not answer says nothing."""
    out = {}
    for x in text.splitlines():
        if x.startswith("ALERT:"):
            h = re.search(r"takes effect in ([\d.]+) hours", x)
            out[re.sub(r"in [\d.]+ hours", "in … hours", x)] = now + float(h[1]) * HOUR if h else None
    return out


def counter(st: dict, text: str, limit: int) -> tuple:
    """(alert line or None, what to remember). The nodes may differ: the highest answer raises the alarm, the lowest is
    remembered, so a node that lies hides nothing; and one number is reported once. A new key starts again near 0."""
    m = COUNTER.search(text)
    if not m:
        return None, {}
    low, high, old = int(m[1]), int(m[2]), st.get("leaf")
    keep = {"leaf": low, "leaf_told": st.get("leaf_told")}
    if type(old) is not int or high - old <= limit or high == st.get("leaf_told"):
        return None, keep
    return (f"ALERT: leaf counter jumped by {high - old}, from {old} to {high}: more than {limit} everyday leaves since the last look. "
            "If you did not pay that often, treat the everyday key as stolen"), {**keep, "leaf_told": high}


def moved(a: "float | None", b: "float | None") -> bool:
    return a is not None and b is not None and abs(a - b) > MOVED


def expected(own: dict, text: str, want: list, now: float) -> tuple:
    """(why this is not the owner's announced recovery or None, what to remember of it). A restart always shows as a
    changed veto count or backup nonce, so a time within MOVED of the old one hides none."""
    own = dict(own) if own.get("want") == want else {"want": want}
    pending = 0
    for x in text.splitlines():
        if not x.startswith("ALERT:"):
            continue
        m, n = PENDING.match(x), re.fullmatch(r"ALERT: backupNonce changed: \S+ -> (\S+)", x)
        if m:
            pending += 1
            if int(m[2], 16) != int(want[0], 16):
                return "its new everyday root is another one", own
            if int(m[3], 16) != int(own.setdefault("backup", want[1] if len(want) > 1 else m[3]), 16):
                return "its new backup root is another one", own
            at = now + float(m[1]) * HOUR if m[1] else now
            first = own.setdefault("ready", at)
            if not math.isfinite(first):
                raise ValueError("damaged memory")
            if abs(at - first) > MOVED if m[1] else at < first - MOVED:
                return "the time it takes effect has moved", own
        elif n:                                          # starting it uses one backup leaf: once, not again
            if own.setdefault("nonce", n[1]) != n[1]:
                return "the backup key was used again", own
        else:
            return "something else changed, or it is complete (if you finalized it: --accept by hand, take --expect away)", own
    if any(x.startswith("CANNOT TELL") and not x.startswith("CANNOT TELL from ") for x in text.splitlines()):
        return "without a good baseline nobody can say whether a key changed", own
    return (None if pending else "it is not pending"), own


def decide(st: "dict | None", code: int, text: str, now: float, want: "list | None" = None) -> tuple:
    """(message or None, new state). The new state is saved only if the message was delivered. st None: the memory is damaged.
    That only means that it speaks again, but a time that moved can no longer be seen, so nothing counts as announced."""
    try:
        if st is not None:
            return _decide(st, code, text, now, want)
    except (TypeError, ValueError, KeyError, AttributeError):
        pass
    if code == 1 and want:
        text = "ALERT: this may not be the recovery you announced: what was remembered of it is damaged. Compare root and time yourself\n" + text
    return _decide({}, code, text, now, None)


def _decide(st: dict, code: int, text: str, now: float, want: "list | None") -> tuple:
    due = lambda k, every: not 0 <= now - st.get(k, -1e18) < every - SLACK  # noqa: E731  (a clock set back: due)
    new = dict(st)
    if any(type(st.get(k, 0)) not in (int, float) for k in ("sent", "alive", "unsure_since")):
        raise ValueError("damaged memory")
    if code == 1 and want:
        why, new["own"] = expected(st.get("own", {}), text, want, now)
        if why is None:
            return announced(st, new, text, now, due)
        text = f"ALERT: this is not the recovery you announced: {why}\n" + text
    if code == 1:
        got, told = facts(text, now), st.get("told")
        told = told if isinstance(told, dict) and st.get("mode") in ("alert", "own") else {}
        hours = [float(x) for x in re.findall(r"takes effect in ([\d.]+) hours", text)]
        last_day = "NOW by anyone" in text or any(h <= 24 for h in hours)       # the earliest that any node shows
        news = any(k not in told or moved(told[k], at) for k, at in got.items())
        new.update(mode="alert", told={**told, **got})
        new.pop("unsure_since", None)
        if not news and not last_day and not due("sent", REPEAT):
            return None, {**new, "told": told}           # as told: a time that creeps must add up
        if not news:
            new["told"] = got                            # what no node shows any more is news if it returns
        return "ALERT\n" + text, {**new, "sent": now, "alive": now}
    if code == 2:
        since = min(st.get("unsure_since", now), now)
        new["unsure_since"] = since
        if now - since < GRACE - SLACK:
            return None, new
        if st.get("mode") == "unsure" and not due("sent", UNSURE_REPEAT):
            return None, new
        return (f"CANNOT TELL for {(now - since) / HOUR:.0f} hours. Silence is not safety: look yourself\n" + text,
                {**new, "mode": "alert+unsure" if st.get("mode", "").startswith("alert") else "unsure", "sent": now, "alive": now})
    new.pop("unsure_since", None)
    if st.get("mode", "quiet") != "quiet":
        return "ALL CLEAR: the account matches your baseline again", {"mode": "quiet", "sent": now, "alive": now}
    if due("alive", ALIVE):
        return "STILL WATCHING: nothing unusual. If this daily message stops, the watch is down", {**new, "mode": "quiet", "alive": now}
    return None, new


def announced(st: dict, new: dict, text: str, now: float, due) -> tuple:
    """The owner's own recovery and nothing else: at the start, daily, and when it can be finalized."""
    ready = any(m and not m[1] for m in map(PENDING.match, text.splitlines()))
    blind = "\n".join(x for x in text.splitlines() if x.startswith("CANNOT TELL"))
    since = min(st.get("unsure_since", now), now)
    new.update(mode="own", unsure_since=since)
    if not blind:
        del new["unsure_since"]
    long = bool(blind) and now - since >= GRACE - SLACK
    same = st.get("own_said") == [new["own"]["want"], ready, long]
    every = ALIVE if len(new["own"]["want"]) > 1 else REPEAT                         # half checked: as often as an alert
    if same and st.get("mode") != "unsure" and not due("alive", every):             # also the daily sign of life
        return None, new
    left = max(0, new["own"]["ready"] - now) / HOUR
    msg = ("YOUR RECOVERY can be finalized now. Then make the new baseline with --accept, and take --expect away" if ready else
           f"YOUR RECOVERY is pending as announced, about {left:.0f} hours to go. If you did not start one, treat this as an ALERT")
    if len(new["own"]["want"]) < 2:
        msg = msg.replace("YOUR RECOVERY", "THE RECOVERY to your announced root").replace(" as announced", "") + (
            "\nIts new backup key was NOT checked and may be a thief's: compare it, or give --expect ROOT BACKUPROOT")
    if long:
        msg += f"\nCANNOT TELL from every node for {(now - since) / HOUR:.0f} hours: look yourself\n" + blind
    return msg, {**new, "own_said": [new["own"]["want"], ready, long], "alive": now}


def deliver(msg: str, name: str, program: "str | None") -> bool:
    msg = outside(msg)
    msg = chinese(msg) + "\n\n" + msg
    try:
        if program:
            r = subprocess.run([program], input=f"[{name}] {msg}\n", text=True, timeout=60, capture_output=True)
        else:                                            # the text goes in as an argument, never as script source
            r = subprocess.run(["osascript", "-e", "on run a", "-e",
                                "display notification (item 2 of a) with title (item 1 of a) sound name \"Sosumi\"",
                                "-e", "end run", f"{name}: account watch", msg], capture_output=True, timeout=60)
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def absolute(argv: list, flag: str, paths: list, script: str) -> list:
    """This command for a scheduler: without `flag`, and with full paths, since it starts in another folder."""
    full = lambda i, a: os.path.abspath((argv[i - 1] in ("--notify", "--heartbeat") and shutil.which(a)) or a) if a in paths else a  # noqa: E731
    return [sys.executable, os.path.abspath(script)] + [full(i, a) for i, a in enumerate(argv) if a != flag]      # a bare NAME: where it was found


def schedule(kind: str, cmd: list, name: str, log: str) -> str:
    """The text for a scheduler, hourly. It is printed for the owner to read and install; nothing here installs it."""
    label = "account-watch-" + re.sub(r"[^A-Za-z0-9]+", "-", name) + ("" if name.isascii() else f"-{zlib.crc32(name.encode()):08x}")
    if kind == "--cron":                                 # cron turns a bare % into a line break
        line = " ".join(shlex.quote(x) for x in cmd) + f" >> {shlex.quote(log)} 2>&1"
        return ("# add with: crontab -e     (cron does not catch up on hours the computer slept or was off)\n17 * * * * "
                + line.replace("%", "\\%") + "\n")
    q = lambda x: '"' + x.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$") + '"'  # noqa: E731
    return f"""# ~/.config/systemd/user/{label}.service
[Unit]
Description=Account watch

[Service]
Type=oneshot
ExecStart={" ".join(q(x) for x in cmd)}
SuccessExitStatus=1 2
StandardOutput=append:{log.replace("%", "%%")}
StandardError=inherit

# ~/.config/systemd/user/{label}.timer
[Unit]
Description=Account watch, hourly

[Timer]
OnCalendar=*-*-* *:17:00
Persistent=true

[Install]
WantedBy=timers.target

# then: systemctl --user daemon-reload && systemctl --user enable --now {label}.timer
#       loginctl enable-linger          (so that it also runs while nobody is logged in)

"""


def stray(argv: list, pairs: tuple, alone: tuple) -> bool:
    """A word that belongs to nothing, or two modes at once: scheduled, such a command prints or tests and never looks."""
    i, modes = 0, 0
    while i < len(argv):
        if argv[i] in pairs:
            i += 2
        elif argv[i] == "--expect":                      # its values are checked in main()
            i += 1
            while i < len(argv) and not argv[i].startswith("--"):
                i += 1
        elif argv[i] in alone:
            modes, i = modes + (argv[i] in MODES), i + 1
        else:
            return True
    return modes > 1


MODES = ("--test", "--plist", "--cron", "--systemd")
WRONG = "CANNOT TELL: the watch command is wrong and looks at nothing"


def main(argv: list) -> int:
    val = lambda f: [argv[i + 1] for i, x in enumerate(argv[:-1]) if x == f]  # noqa: E731
    path, name, program, beat = val("--state"), val("--name"), val("--notify"), val("--heartbeat")
    if (not argv or not re.fullmatch(r"0x[0-9a-fA-F]{40}", argv[0]) or len(path) != 1 or len(name) != 1
            or len(val("--max-leaves")) > 1 or not all(re.fullmatch(r"\d{1,9}", x) for x in val("--max-leaves"))
            or argv.count("--max-leaves") != len(val("--max-leaves")) or len(val("--rpc")) < 2 or len(program) > 1 or len(beat) > 1
            or stray(argv[1:], ("--rpc", "--state", "--name", "--notify", "--heartbeat", "--max-leaves"), MODES)):
        print(__doc__)
        if not any(k in argv for k in MODES) and (len(program) == 1 or path and sys.platform == "darwin" and not sys.stdin.isatty()):       # scheduled: nobody reads what is printed
            deliver(WRONG, name[0] if len(name) == 1 else "watch", program[0] if len(program) == 1 else None)
        return 2
    want = None
    if "--expect" in argv:
        want = list(itertools.takewhile(lambda x: not x.startswith("--"), argv[argv.index("--expect") + 1:]))
        good = all(re.fullmatch(r"0x[0-9a-fA-F]{1,64}|[0-9a-fA-F]{64}", x) for x in want)
        if argv.count("--expect") > 1 or not 1 <= len(want) <= 2 or not good or int(want[0], 16) == 0:
            print("--expect ROOT [BACKUPROOT]: once, as hex, from your own devices")
            if not any(k in argv for k in MODES) and (program or sys.platform == "darwin" and not sys.stdin.isatty()):
                deliver(WRONG, name[0], program[0] if program else None)
            return 2
        want = [hex(int(x, 16)) for x in want]
    addr, program = argv[0], program[0] if program else None
    for x in [program, *beat]:
        if x and any(k in argv for k in MODES) and not shutil.which(x):
            print(f"no such program / 没有这个通知程序，或者它不能运行：{x} 。在当前文件夹里的，要写成 ./名字", file=sys.stderr)
            return 2
    if "--plist" in argv:
        cmd = absolute(argv, "--plist", [path[0], *[x for x in [program, *beat] if x]], __file__)
        label = f"local.account-watch.{zlib.crc32((addr.lower() + name[0]).encode()):08x}"    # two accounts, or two names, never share one
        sys.stdout.write(plistlib.dumps({"Label": label,
                                         "ProgramArguments": cmd, "RunAtLoad": True, # not StartInterval: its firings are lost while the Mac sleeps, this one runs once on wake
                                         "StartCalendarInterval": {"Minute": 17},
                                         "StandardOutPath": os.path.abspath(path[0]) + ".log",
                                         "StandardErrorPath": os.path.abspath(path[0]) + ".log"}).decode())
        f = f"~/Library/LaunchAgents/{label}.plist"
        print(f"把上面的内容存成 {f} ，然后运行：\n  launchctl bootstrap gui/$(id -u) {f}\n装好会马上看一次，第一次安装，几分钟内应当收到“监控正常”；以前装过的，看日志里有没有新的一行。都没有，就是没装好："
              f"看 {home(os.path.abspath(path[0]) + '.log')} 。\n以后每小时看一次。这台 Mac 要登录着、不睡眠；以后不要移动仓库文件夹。"
             
              f"要停掉：launchctl bootout gui/$(id -u) {f}\n以前装过旧的（文件名是 local.account-watch.名字），先停掉它，不然两个一起跑：launchctl bootout gui/$(id -u)/local.account-watch.名字", file=sys.stderr)
        return 0
    for kind in ("--cron", "--systemd"):
        if kind in argv:
            if program is None or any(ord(c) < 32 for a in argv for c in a):
                print(f"{kind} needs --notify PROGRAM (the built-in notification is for a Mac's own session: --plist), and no "
                      "line breaks in the command")
                return 2
            sys.stdout.write(schedule(kind, absolute(argv, kind, [path[0], program, *beat], __file__), name[0], os.path.abspath(path[0]) + ".log"))
            return 0
    if "--test" in argv:
        ok = deliver("TEST: if you can read this on the device you carry, alerts will reach you", name[0], program)
        print("test message handed over: now check that it arrived" if ok else "NOT DELIVERED")
        return 0 if ok else 3
    args = [addr, "--state", path[0]] + [x for u in val("--rpc") for x in ("--rpc", u)]
    mem = path[0] + ".notify"
    with open(mem + ".lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            with open(mem) as f:
                st = json.load(f)
            st = st if isinstance(st, dict) else None
        except FileNotFoundError:
            st = {}                                      # the first run
        except (OSError, ValueError):
            st = None
        stale = ""
        if want:
            try:
                with open(path[0]) as f:
                    if int(json.load(f)["root"], 16) == int(want[0], 16):
                        stale = "--expect is REFUSED: that root is already the account's root. This watch runs as without it: take it away"
                        want = None                      # not an exit: a scheduled watch that stops here would be silent
            except (OSError, ValueError, KeyError, TypeError):
                pass                                     # no usable baseline: nothing counts as announced anyway
        code, text = look(args)
        text = clean(text, addr)
        line, leaves = counter(st or {}, text, int((val("--max-leaves") or [MAX_LEAVES])[0]))
        msg, new = decide(st, code, COUNTER.sub("", text).strip("\n"), time.time(), want)
        if line:                                         # beside whatever else there is to say
            text, code = line + "\n" + text, 1
            msg = (msg if msg and msg.startswith("ALERT") else "ALERT" + ("\n" + msg if msg else "")).replace("ALERT", "ALERT\n" + line, 1)
        new = {**{x: y for x, y in new.items() if x not in ("leaf", "leaf_told")},
               **(leaves or {x: y for x, y in (st or {}).items() if x in ("leaf", "leaf_told")})}
        if stale:
            print(stale)
            msg = msg and msg + "\n" + stale
        print(text)
        fine = code == 0 or (not line and new.get("mode") == "own" and "CANNOT TELL" not in text)
        if msg is not None and not deliver(msg, name[0], program):
            print("NOT DELIVERED: the message will be tried again on the next run")
            new = {**(st or {}), **({"unsure_since": new["unsure_since"]} if "unsure_since" in new else {})}
            code = 3
        with open(mem + ".tmp", "w") as f:
            json.dump(new, f)
        os.replace(mem + ".tmp", mem)
        if fine and code != 3 and beat:
            try:
                bad = subprocess.run([beat[0]], stdin=subprocess.DEVNULL, capture_output=True, timeout=60).returncode
            except (OSError, subprocess.SubprocessError):
                bad = 1
            if bad:
                print("heartbeat not sent")              # its absence is the alarm, on the other machine
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
