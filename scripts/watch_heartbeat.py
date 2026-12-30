#!/usr/bin/env python3
"""The other end of watch_notify.py --heartbeat, on a SECOND machine: it tells a person when the beats stop. 2026-12-25.

Usage: python3 scripts/watch_heartbeat.py --beat  --state FILE                     a good look was reported: note the time
       python3 scripts/watch_heartbeat.py --check --state FILE --name LABEL [--hours N] [--notify PROGRAM]
                                                                                   from a scheduler here, hourly
       … --test, --plist, --cron, --systemd  with the --check command: as in watch_notify.py (printed, never installed)
Needs this file and watch_notify.py, nothing else: no account address, no key, no open port. The beats come over ssh.
On the second machine, one line in ~/.ssh/authorized_keys, so that the watching computer can do this and nothing more:
    restrict,command="python3 /path/scripts/watch_heartbeat.py --beat --state /path/beat" ssh-ed25519 AAAA…
On the watching computer, the program for --heartbeat (a key without passphrase, used for nothing else):
    #!/bin/sh
    exec ssh -o BatchMode=yes -o ConnectTimeout=20 -i /path/key second-machine
It speaks when no beat came for N hours (12 unless given: a laptop sleeps at night; at
most 72, the shortest recovery delay), every 6 hours while that lasts, once
when the beats are back, and once a day that it is still listening: NO DAILY MESSAGE MEANS THIS MACHINE IS DOWN.

WHAT IT CANNOT DETECT
- A lie. A beat says "the watching computer saw nothing unusual". If its RPCs hide a recovery, or somebody controls that
  computer or its ssh key, the beats go on. This program never looks at the chain. A second full watch_notify.py with
  other RPCs does, and is better than this.
- Why the beats stopped: off, asleep, offline, an RPC down, an ALERT there, or a message that could not be sent.
- Anything sooner than N hours after the last beat. Keep N far below the recovery delay: 72 is the limit, not advice.
- Its own death, or both machines failing together (one house, one network, one push service).
- The owner's own recovery announced with --expect: the beats go on through it.
Exit 0 good, 1 no beat for N hours, 2 wrong command or the beat was not noted, 3 the message could not be delivered.
"""
from __future__ import annotations

import fcntl
import json
import math
import os
import plistlib
import re
import sys
import time

sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
import watch_notify as N  # noqa: E402


def write(path: str, d: dict) -> None:
    tmp = f"{path}.{os.getpid()}.tmp"                    # two beats at once must not mix
    with open(tmp, "w") as f:
        json.dump(d, f)
    os.replace(tmp, path)


def read(path: str) -> dict:
    """Only finite numbers and nothing else: a damaged file is an empty one, and never good news."""
    try:
        with open(path) as f:
            d = json.load(f)
        return {k: v for k, v in d.items() if type(v) in (int, float) and math.isfinite(v)}
    except (OSError, ValueError, AttributeError, OverflowError):
        return {}


def decide(mem: dict, beat: "float | None", now: float, hours: float) -> tuple:
    """(message or None, new memory, exit code). Times are this machine's clock: the sender's is not asked."""
    late = lambda k, every: not 0 <= now - mem.get(k, -1e18) < every - N.SLACK  # noqa: E731  (a clock set back: due)
    new = dict(mem)
    if beat is not None and beat <= now + N.SLACK:
        new["good"] = max(beat, mem.get("good", beat)) if mem.get("good", beat) <= now + N.SLACK else beat
    elif mem.get("good", mem.get("since", now)) > now + N.SLACK:
        new.pop("good", None)                            # a time in the future would keep it quiet for ever
        new["since"] = now
    new.setdefault("since", now)                         # no beat yet: count from the first check
    age = now - new.get("good", new["since"])
    if age > hours * N.HOUR:
        if not late("alarm", N.REPEAT):
            return None, new, 1
        what = f"NO HEARTBEAT for {age / N.HOUR:.0f} hours" if "good" in new else f"NO HEARTBEAT YET, {age / N.HOUR:.0f} hours after the first check"
        return (f"ALERT\n{what}. The watching computer is off, asleep, offline, cannot tell, or sees an ALERT. Look at the "
                "account yourself now", {**new, "alarm": now, "alive": now}, 1)
    if "alarm" in mem:
        new.pop("alarm")
        return "HEARTBEAT IS BACK: the watching computer reports a quiet look again", {**new, "alive": now}, 0
    if late("alive", N.ALIVE):
        seen = f"last beat {age / N.HOUR:.0f} hours ago" if "good" in new else "NO BEAT YET"
        return f"STILL LISTENING: {seen}. If this daily message stops, the second machine is down", {**new, "alive": now}, 0
    return None, new, 0


def main(argv: list) -> int:
    val = lambda f: [argv[i + 1] for i, x in enumerate(argv[:-1]) if x == f]  # noqa: E731
    path, name, program, hours = val("--state"), val("--name"), val("--notify"), val("--hours") or ["12"]
    if "--beat" in argv and len(argv) == 3 and len(path) == 1:
        write(path[0], {"beat": time.time()})
        return 0
    if ("--check" not in argv or "--beat" in argv or len(path) != 1 or len(name) != 1 or len(program) > 1 or len(hours) != 1
            or not re.fullmatch(r"\d{1,4}(\.\d+)?", hours[0]) or not 1 <= float(hours[0]) <= 72
            or N.stray(argv, ("--state", "--name", "--notify", "--hours"), ("--check", *N.MODES))):
        print(__doc__)
        return 2
    program = program[0] if program else None
    for kind in ("--plist", "--cron", "--systemd"):
        if kind in argv:
            if any(ord(c) < 32 for a in argv for c in a) or (kind != "--plist" and program is None):
                print(f"{kind}: --cron and --systemd need --notify PROGRAM; no line breaks in the command")
                return 2
            cmd, log = N.absolute(argv, kind, [path[0], program], __file__), os.path.abspath(path[0]) + ".log"
            sys.stdout.write(N.schedule(kind, cmd, name[0] + "-heartbeat", log) if kind != "--plist" else plistlib.dumps(
                {"Label": "local.account-heartbeat." + re.sub(r"\W+", "-", name[0]), "ProgramArguments": cmd, "RunAtLoad": True,
                 "StartCalendarInterval": {"Minute": 47}, "StandardOutPath": log, "StandardErrorPath": log}).decode())
            return 0
    if "--test" in argv:
        sent = N.deliver("TEST: if you can read this on the device you carry, a missing heartbeat will reach you", name[0], program)
        print("test message handed over: now check that it arrived" if sent else "NOT DELIVERED")
        return 0 if sent else 3
    mem = path[0] + ".check"                             # not the beat's own file: neither may undo the other's write
    with open(mem + ".lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        old = read(mem)
        msg, new, code = decide(old, read(path[0]).get("beat"), time.time(), float(hours[0]))
        print(time.strftime("%Y-%m-%d %H:%M"), (msg or ("no heartbeat, as already said" if code else "beats arrive")).replace("\n", ": "))
        if msg is not None and not N.deliver(msg, name[0], program):
            print("NOT DELIVERED: the message will be tried again on the next run")
            new = {**{k: v for k, v in new.items() if k in ("good", "since")}, **{k: old[k] for k in ("alarm", "alive") if k in old}}
            code = 3
        write(mem, new)
    return code


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except OSError as e:
        print(f"{type(e).__name__}: {e}")
        sys.exit(2)
