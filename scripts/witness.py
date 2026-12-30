#!/usr/bin/env python3
"""A witness: a small program on ANOTHER computer that remembers which leaves of an everyday key were handed out. 2026-12-30.

On each of the five computers (Python 3.9+, nothing to install; docs/WITNESS-zh.md):
  python3 scripts/witness.py setup DIR --name NAME [--listen ADDRESS] [--port 8461] [--url URL]
  python3 scripts/witness.py run DIR                   answer until stopped
  python3 scripts/witness.py service DIR [--systemd]   print a file that keeps it running (installs nothing)
  python3 scripts/witness.py pair DIR --out FILE       the pairing file for the owner
On the owner's computer:
  python3 scripts/witness.py check PAIR [PAIR …]       does each one answer, with the right secret?

The pairing file is secret: with it one can block the key (never sign with it). Five different secrets; no two witnesses on
one computer, one disk or one account of a hosting company: two that go back in time together are more than the scheme bears.
NEVER restore DIR from a backup or a snapshot. A witness that lost its memory is replaced (owner.py rotate --witness …).
No TLS: every request and every answer carries a keyed hash (HMAC-SHA256) with a fresh number, which does not depend on
elliptic curves. Who listens in sees that a key signs and how often. --listen needs a private network (VPN) or a firewall.
Research code, reviewed by AI agents only, no third-party audit.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import plistlib
import re
import shlex
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE)]
from pq import remote_hw as R  # noqa: E402
from pq.multi_hw import RobustMultiHighWater  # noqa: E402

N, W, F = 5, 4, 1                                         # five witnesses; four must answer; one may lie or be gone
TIMEOUT = 4.0
PROBE = "0" * 64                                          # no key has this id: asking for it changes nothing


class Bad(Exception):
    """(what, what next), in Chinese, for a person."""


# ---------------------------------------------------------------- files

def write_new(path: str, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        R._write_all(fd, text.encode())
        R._full_fsync(fd)
    finally:
        os.close(fd)
    R._fsync_dir(os.path.dirname(os.path.abspath(path)))


def pair_of(d: dict, where: str) -> dict:
    """{"name", "url", "secret"}, checked: it may come from a mail or a USB stick."""
    try:
        name, url, secret = d["name"], d["url"], d["secret"]
        u = urlsplit(url)
        good = d.get("witness") == 1 and type(name) is str and 0 < len(name) <= 32 and name.isprintable() and R._is_hex(secret, 64) \
            and url.isprintable() and u.scheme == "http" and u.hostname and u.port and u.path in ("", "/") and not (u.query or u.fragment or u.username)
    except (KeyError, TypeError, ValueError, AttributeError):
        good = False
    if not good:
        raise Bad(f"{where} 不是见证机器的配对文件", "在那台机器上运行 witness.py pair 文件夹，重新存一份")
    return {"witness": 1, "name": name, "url": url, "secret": secret}


def load(path: str) -> dict:
    try:
        with open(os.path.expanduser(path)) as f:
            return pair_of(json.load(f), path)
    except OSError as e:
        raise Bad(f"读不到 {path}（{e.strerror}）", "核对文件的位置，或者用另一个 U 盘上的那份。都没有，就到那台见证机器上重新取：python3 scripts/witness.py pair 它的文件夹 --out 名字.pair.json") from None
    except ValueError:
        raise Bad(f"{path} 不是见证机器的配对文件", "在那台机器上运行 witness.py pair 文件夹，重新存一份") from None


# ---------------------------------------------------------------- the owner's side: a set of five

def client(folder: str, i: int, p: dict, make: bool = False) -> R.RemoteHighWater:
    f = R.RemoteHighWater.create if make else R.RemoteHighWater
    return f(os.path.join(folder, f"pin{i}.json"), p["url"], bytes.fromhex(p["secret"]), timeout=TIMEOUT)


def check_five(pairs: list) -> None:
    if len(pairs) != N:
        raise Bad(f"要正好 {N} 台见证机器，现在是 {len(pairs)} 台", "每台写一个 --witness 配对文件")
    for what, zh in (("name", "名字"), ("secret", "密钥"), ("url", "地址")):
        if len({p[what] for p in pairs}) != N:
            raise Bad(f"有两台见证机器的{zh}一样", "每台机器单独运行一次 witness.py setup，名字也要不同；不要拷贝文件夹")


def new_set(folder: str, pairs: list) -> None:
    """A folder for these five. Built under another name first, so a cut-off call leaves nothing that looks whole."""
    check_five(pairs)
    part = folder + ".part"
    if os.path.isdir(part):                               # nothing was ever signed through it
        for f in os.listdir(part):
            os.unlink(os.path.join(part, f))
        os.rmdir(part)
    os.makedirs(part, mode=0o700)
    ws = [client(part, i, p, True) for i, p in enumerate(pairs)]
    try:
        RobustMultiHighWater.create(os.path.join(part, "seen.json"), ws, W, W, F)
    except ValueError as e:
        raise Bad("有两台见证机器其实是同一台（地址和端口相同）" if "same server" in str(e) else f"这五台不能用：{e}", "核对每份配对文件里的地址") from None
    write_new(os.path.join(part, "set.json"), json.dumps(pairs))
    os.rename(part, folder)
    R._fsync_dir(os.path.dirname(os.path.abspath(folder)))


def pairs_in(folder: str) -> list:
    with open(os.path.join(folder, "set.json")) as f:
        d = json.load(f)
    if type(d) is not list:
        raise ValueError(f"{folder}/set.json is not a list")
    pairs = [pair_of(p, folder) for p in d]
    check_five(pairs)
    return pairs


def open_set(folder: str) -> RobustMultiHighWater:
    m = RobustMultiHighWater(os.path.join(folder, "seen.json"), [client(folder, i, p) for i, p in enumerate(pairs_in(folder))], W, W, F)
    m._read_doc()                                         # damaged: say so now, not in the middle of a signature
    return m


def look(p: dict, folder: str = "", i: int = 0) -> str:
    """'' if this witness answers with the right secret and still has all that this computer saw it record. Changes nothing."""
    u, x = urlsplit(p["url"]), object.__new__(R.RemoteHighWater)
    x._host, x._port, x._secret, x.timeout, x.path, x.url = u.hostname, u.port, bytes.fromhex(p["secret"]), TIMEOUT, "", p["url"]
    try:
        pins = client(folder, i, p)._read_doc()["pins"] if folder else {}
    except R.PinError:
        return "这台电脑上记它的文件坏了"
    for fp, pin in (pins or {PROBE: {"seq": 0, "head": R.genesis(PROBE), "gen": 0, "next": 0}}).items():
        nonce = R.new_secret().hex()
        body = {"v": 1, "fp": fp, "nonce": nonce, "op": "get", "since": pin["seq"],
                "tag": R.request_tag(R.mac_key(x._secret, fp), fp, nonce, "get", pin["seq"], None, 0, 0, "")}
        try:
            x._verify(x._post(json.dumps(body).encode()), fp, nonce, "get", pin)
        except R.ReceiptRejected as e:
            return "回答的密钥不对" if "MAC" in str(e) else "记录不对：它忘了或改了以前记过的"
        except (R.RemoteHighWaterError, OSError) as e:
            code = re.search(r" refused \(HTTP (\d+): ", str(e))
            return "没有回应" if not code else "密钥不对" if code[1] == "403" else f"它自己出错了，或者那个地址上不是见证机器（HTTP {code[1]}）"
    return ""


def look_all(pairs: list, folder: str = "") -> list:
    """[(name, '' or what is wrong)]"""
    with ThreadPoolExecutor(len(pairs)) as pool:
        return [(p["name"], why) for p, why in zip(pairs, pool.map(lambda x: look(x[1], folder, x[0]), enumerate(pairs)))]


# ---------------------------------------------------------------- the witness's side

def conf(d: str) -> dict:
    p = os.path.join(d, "witness.json")
    try:
        if os.stat(p).st_mode & 0o077:
            raise Bad(f"{p} 别人也能读", f"先运行 chmod 600 {shlex.quote(p)}")
        with open(p) as f:
            c = json.load(f)
        return {**pair_of(c, p), "listen": str(ipaddress.ip_address(c["listen"])), "port": int(c["port"])}
    except (OSError, ValueError, KeyError, TypeError):
        raise Bad(f"{d} 里没有设置好的见证机器", "先运行 witness.py setup 文件夹 --name 名字") from None


def cmd_setup(a) -> int:
    d = os.path.abspath(os.path.expanduser(a.dir))
    try:
        ip = ipaddress.ip_address(a.listen)
    except ValueError:
        raise Bad("--listen 要写 IP 地址", "例如这台机器在 VPN 里的地址") from None
    if ip.is_unspecified or ip.version != 4:
        raise Bad("--listen 要写这台机器的一个具体的 IPv4 地址，不能是 0.0.0.0", "写它在 VPN 或内网里的地址")
    if not 1024 <= a.port <= 65535:
        raise Bad("--port 是 1024 到 65535", "不写就是 8461")
    if ip.is_global and not a.public:
        raise Bad(f"{ip} 是公网地址，谁都连得上", "最好用 VPN 里的地址；确实要这样，再加 --public")
    if os.path.lexists(d):
        raise Bad(f"{d} 已经存在", "换一个新的文件夹名字。旧的不要删，也不要覆盖")
    p = {"witness": 1, "name": a.name, "url": a.url or f"http://{ip}:{a.port}", "secret": R.new_secret().hex()}
    pair_of(p, "--name 或 --url")
    try:
        os.makedirs(os.path.dirname(d), exist_ok=True)
    except OSError as e:
        raise Bad(f"不能建文件夹 {os.path.dirname(d)}（{e.strerror}）", "换一个位置") from None
    part = tempfile.mkdtemp(prefix=os.path.basename(d) + ".part", dir=os.path.dirname(d))      # 0700; whole, or not under its name
    R.LogStore.create(os.path.join(part, "log"), bytes.fromhex(p["secret"])).close()
    write_new(os.path.join(part, "witness.json"), json.dumps({**p, "listen": str(ip), "port": a.port}))
    os.rename(part, d)
    R._fsync_dir(os.path.dirname(d))
    me = f"python3 {shlex.quote(os.path.abspath(__file__))}"
    print(f"设置好了：{d}\n\n接下来：\n1. 让它一直运行：{me} service {shlex.quote(d)}" + ("" if sys.platform == "darwin" else " --systemd") +
          f"\n2. 配对文件存到 U 盘，带到主人的电脑：{me} pair {shlex.quote(d)} --out {shlex.quote(a.name + '.pair.json')}\n"
          "   它是秘密：拿到它的人不能替您签名，但能让您签不了名。\n\n"
          "要记住：这个文件夹绝不能从备份或快照恢复。它坏了、丢了，就换一台新的，不要修。")
    return 0


def cmd_run(a) -> int:
    d = os.path.abspath(os.path.expanduser(a.dir))
    c = conf(d)
    try:
        srv = R.HighWaterServer(os.path.join(d, "log"), bytes.fromhex(c["secret"]), host=c["listen"], port=c["port"], allow_remote=True)
    except FileNotFoundError:
        raise Bad("记录文件夹不见了", "不要重建它：在主人的电脑上换掉这台见证机器") from None
    except RuntimeError:
        raise Bad("它已经在运行了", "一个文件夹只能运行一个") from None
    except OSError as e:
        raise Bad(f"不能在 {c['listen']}:{c['port']} 上监听（{e.strerror}）", "VPN 连上了吗？端口被别的程序占了吗？") from None
    print(f"见证机器 {c['name']} 在 {srv.url} 上运行。研究代码，未经第三方审计。", flush=True)
    try:
        srv.httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.httpd.server_close()
        srv.store.close()
    return 0


def cmd_pair(a) -> int:
    c = conf(os.path.abspath(os.path.expanduser(a.dir)))
    text = json.dumps({k: c[k] for k in ("witness", "name", "url", "secret")})
    if not a.out:
        print(text)
        return 0
    try:
        write_new(os.path.abspath(os.path.expanduser(a.out)), text + "\n")
    except OSError as e:
        raise Bad(f"不能写 {a.out}（{e.strerror}）", "换一个文件名或位置") from None
    print(f"已写到 {a.out}，只有您能读。它是秘密，用 U 盘带到主人的电脑。")
    return 0


def cmd_service(a) -> int:
    d = os.path.abspath(os.path.expanduser(a.dir))
    conf(d)
    label, args = "pq-witness", [sys.executable, os.path.abspath(__file__), "run", d]
    if a.systemd:
        if any(ch in x for x in args for ch in "\n\r"):
            raise Bad("路径里有换行", "换一个文件夹")
        q = lambda x: '"' + x.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$") + '"'  # noqa: E731
        print(f"""# 存成 ~/.config/systemd/user/{label}.service ，然后依次运行：
#   systemctl --user daemon-reload
#   systemctl --user enable --now {label}
#   loginctl enable-linger          （没有人登录时也运行）
[Unit]
Description=Witness for a post-quantum account

[Service]
ExecStart={" ".join(map(q, args))}
Restart=always
RestartSec=10

[Install]
WantedBy=default.target""")
        return 0
    f = f"~/Library/LaunchAgents/{label}.plist"
    print(plistlib.dumps({"Label": label, "ProgramArguments": args, "RunAtLoad": True, "KeepAlive": True, "ThrottleInterval": 10,
                          "StandardOutPath": os.path.join(d, "run.log"), "StandardErrorPath": os.path.join(d, "run.log")}).decode())
    print(f"把上面的内容存成 {f} ，然后运行：\n  launchctl bootstrap gui/$(id -u) {f}\n登录以后才会运行；这台 Mac 要设成不睡眠、停电后自动开机。", file=sys.stderr)
    return 0


def cmd_check(a) -> int:
    pairs = [load(p) for p in a.pair]
    got = look_all(pairs)
    for p, (name, why) in zip(pairs, got):
        print(f"{name}（{p['url']}）：{why or '正常'}")
    return 1 if any(why for _, why in got) else 0


def main(argv: list) -> int:
    for f in (sys.stdout, sys.stderr):
        f.reconfigure(errors="backslashreplace")
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    sub = ap.add_subparsers(dest="cmd", required=True)
    q = sub.add_parser("setup", allow_abbrev=False)
    q.add_argument("dir")
    q.add_argument("--name", required=True, help="给人看的名字，例如 home-nas")
    q.add_argument("--listen", default=R.LOOPBACK, help="这台机器在 VPN 或内网里的 IP；不写就只有本机能连（配合 ssh 隧道）")
    q.add_argument("--port", type=int, default=8461)
    q.add_argument("--url", help="主人的电脑用什么地址连它；不写就是 --listen 和 --port")
    q.add_argument("--public", action="store_true", help="明知是公网地址也要用")
    q.set_defaults(run=cmd_setup)
    for name, f in (("run", cmd_run), ("pair", cmd_pair), ("service", cmd_service)):
        q = sub.add_parser(name, allow_abbrev=False)
        q.add_argument("dir")
        q.set_defaults(run=f)
        if name == "service":
            q.add_argument("--systemd", action="store_true", help="Linux")
        if name == "pair":
            q.add_argument("--out", metavar="FILE", help="写到这个新文件，只有自己能读")
    q = sub.add_parser("check", allow_abbrev=False)
    q.add_argument("pair", nargs="+")
    q.set_defaults(run=cmd_check)
    a = ap.parse_args(argv)
    try:
        return a.run(a)
    except Bad as e:
        print(f"停下了：{e.args[0]}。\n下一步：{e.args[1]}。", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
