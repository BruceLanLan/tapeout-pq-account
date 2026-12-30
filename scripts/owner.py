#!/usr/bin/env python3
"""The owner's commands for a PqAccount (v6). A thin layer over scripts/owner_v6.py, which does the checking and signing.

  init  backup  deploy-data  accept                                 open an account, on a calm day
  status  pay  resend  landed                                       every day
  veto  evacuate  rotate  restored  recover  finalize               when something is wrong
  drill  watch  card                                                once a year; what to run hourly; what to print
Each has --help with an example. Nothing here sends a transaction, and nobody is asked for a sender's private key.

Which account: --account PATH (account.json or its folder), then $TAPEOUT_PQ_ACCOUNT, then ~/tapeout-pq-owner. One folder per
account, and it stays where it was made: a copy or a restored backup of it must never sign (`restored`, SIGNER-SPEC 5.1).
  account.json  public facts (after `accept`); setup.json before that      ledger, mark   which keys and leaves were used
  keys/kN       state of the N-th everyday key: kN.key the encrypted key, kN.tree a cache, kN.op.L what leaf L was asked to
                sign, kN.signed.L the signed bytes        rotate.json, recover.json   a change under way
  out/          call data for `cast`
  witnessN/     five witnesses on other computers (scripts/witness.py) with their secrets; keys/kN.witness says which set key N was
                born with. That never changes: to replace a witness, rotate to a new key (rotate --witness ... five times)
Exit 0 done, 1 refused or failed, 2 wrong command or no terminal, 3 waiting, or nobody can tell yet.
NOT here: ERC-4337, evacuations signed days ahead, factory accounts, accounts whose keys are not WOTS+C and SLH-DSA (EVM).
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import getpass
import glob
import http.client
import json
import os
import re
import shlex
import sys
import tempfile
import threading
import time
import types
import unicodedata
import urllib.error
import warnings
from decimal import Decimal, InvalidOperation

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "scripts")]
try:
    from eth_abi import decode, encode

    import account_roots as R
    import doctor
    import owner_v6 as O
    import witness as W
    from pq import backup_key as B, keyfile as KF, keytree as T, pqsig as PQ, remote_hw as RH
except ImportError as e_:
    print(f"缺少 Python 包（{e_.name}），什么都没做。下一步：python3 scripts/doctor.py 会说明怎么安装", file=sys.stderr)
    sys.exit(1)

ACC, V, F = O.ACC, O.V, O.F
FORMAT, DEFAULT, ENV = "TAPEOUT-PQ-ACCOUNT-v1", "~/tapeout-pq-owner", "TAPEOUT_PQ_ACCOUNT"
TEST = 31337                                              # anvil. The two test aids below work on this chain id only
HOOK = "TAPEOUT_PQ_TEST_31337_PASSPHRASES"                # {"everyday": …, "new": …, "new-again": …, "backup": …, "backup-again": …}
ME = "python3 scripts/owner.py"
NO_BACKUP_WORDS = "我放弃备份钥匙 以后丢了日常钥匙就永远失去这个账户"
RESERVE_WORDS = "台账和高水位都是原件 别处也没有人再用这把钥匙"
DEAD = 900                                                # seconds after its deadline that a signed operation counts as dead
ROTATE = F.sel(V.ROTATE_SIG)
INIT = F.sel(V.INIT_SIG)
OWN_VETO_WORDS = "否决的是我自己的恢复 小偷还拿着旧备份钥匙"
SLOW_WORDS = "我知道这次恢复要等三倍时间 而且谁也取消不了"
NFT, MULTI_TOKEN = F.sel("safeTransferFrom(address,address,uint256)"), F.sel("safeTransferFrom(address,address,uint256,uint256,bytes)")
RESTORED = "从备份恢复的、或拷贝来的签名文件夹，绝不能拿来签名，即使它能打开：同一片叶子会签两次，钥匙就可能被人伪造"
SLOW = 4                                                  # seconds until the owner is told which server is awaited
SIGNED = []                                               # leaves that signed in this run: every refusal must say so
WHERE = [""]                                             # the folder with the signed data
SEEN = [None]                                             # the account as last seen, for the explanation of an error
WHICH = ["", ""]                                          # " --account PATH" unless it is the default place, " --rpc URL …" if given
CD = f"先到工具的文件夹：cd {shlex.quote(ROOT)}"


class Stop(Exception):
    def __init__(self, code: int, why: str, then: str = ""):
        super().__init__(why)
        self.code, self.why, self.then = code, why, then


class SetLost(Stop):
    """The files of a key's five witnesses, or of the new key itself, are gone or damaged: that key signs nothing any more."""


def clean(text, most: int = 600) -> str:
    """Text that may come from a server, in one line: without what moves the cursor, breaks a line or turns the writing round."""
    t = " ".join("".join(" " if unicodedata.category(ch)[0] == "C" or ch in "\u2028\u2029" else ch for ch in str(text)).split())
    return t if len(t) <= most else t[:most] + "…"


def cmds(text: str, rpc: bool = True) -> str:
    """The commands in a text, with the --account and --rpc of this run: pasted in a new terminal, they must act on the same account.
    Not in a line that is for another computer."""
    def full(m):
        return m[0] + ("" if " --account " in m.string[m.end():].partition("。")[0].partition("；")[0].partition(ME)[0] else WHICH[0]) + (WHICH[1] if rpc and m[1] not in ("restored", "card", "init") else "")
    return "\n".join(t if "--address " in t or "--account 新文件夹" in t else re.sub(re.escape(ME) + r" ([a-z][a-z-]*)", full, t) for t in text.split("\n"))


def say(*x):
    print("\n".join(re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]", " ", t) for t in cmds(" ".join(map(str, x))).split("\n")), flush=True)


# ---------------------------------------------------------------- files

def read_json(path: str):
    try:
        with open(path, encoding="utf-8") as f:       # whatever the terminal's language is
            d = json.load(f)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:
        raise Stop(1, f"读不了 {path}（{type(e).__name__}）", "不要手工改这个文件；用你另存的副本对照") from None
    if not isinstance(d, dict):
        raise Stop(1, f"{path} 的内容不对", "用你另存的副本对照")
    return d


def write(path: str, text: str) -> None:
    """Whole or not at all, and on the disk when this returns. mkstemp makes it 0600."""
    folder = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=folder)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        O._full_fsync(f.fileno())
    os.replace(tmp, path)
    settle(folder)


def settle(folder: str) -> None:
    fd = os.open(folder, os.O_RDONLY)
    try:
        O._full_fsync(fd)
    finally:
        os.close(fd)


def write_json(path: str, d: dict) -> None:
    write(path, json.dumps(d, indent=1, ensure_ascii=False) + "\n")


def others(c) -> list:
    """[(folder, account.json, or setup.json before accept)]: the other accounts beside this folder and beside the default one."""
    home = os.path.abspath(os.path.expanduser(DEFAULT))
    out, seen = [], {os.path.realpath(c.dir)}
    for up in dict.fromkeys((os.path.dirname(c.dir), os.path.dirname(os.path.dirname(home) if home.endswith(".json") else home))):
        for f in [x for name in ("account.json", "setup.json") for x in sorted(glob.glob(os.path.join(glob.escape(up), "*", name)))]:
            if os.path.realpath(os.path.dirname(f)) in seen:
                continue
            try:
                x = read_json(f)
                if x and isinstance(x.get("root"), str) and (f.endswith("setup.json") or x.get("format") == FORMAT):
                    out.append((os.path.dirname(f), x))
                    seen.add(os.path.realpath(os.path.dirname(f)))
            except (Stop, OSError, ValueError, AttributeError):
                continue
    return out


class Ctx:
    """The folder of one account. `d`: account.json, or None before accept()."""

    def __init__(self, a, need: bool = True):
        self.a, self.seed = a, None
        for how, p in (("--account", a.account), ("$" + ENV, os.environ.get(ENV)), ("默认位置", DEFAULT)):
            if p:
                break
        p = os.path.abspath(os.path.expanduser(p))
        self.path = p if p.endswith(".json") else os.path.join(p, "account.json")
        self.dir = os.path.dirname(self.path)
        WHERE[0] = os.path.join(self.dir, "out")
        WHICH[:] = [f" --account {shlex.quote(self.path)}" if how != "默认位置" else "", "" if getattr(a, "address", None) and a.cmd == "recover" else
                    "".join(f" --rpc {shown(u)}" for u in getattr(a, "rpc", None) or [])]
        say(f"账户文件（{how}）：{self.path}")
        self.d = read_json(self.path)
        self.setup = read_json(self.at("setup.json"))
        if self.d:
            facts(self.d, self.path)
            if more := [f"{x['address']}（{f}）" for f, x in others(self) if x.get("address")]:
                if all(x.get("address") == self.d["address"] for _, x in others(self) if x.get("address")):
                    say(f"！这个账户在这台电脑上有不止一个文件夹。这条命令用的是 {self.dir}，别的：" + "，".join(f for f, x in others(self) if x.get("address")) + "。做过恢复的，只用恢复以后的那个（加 --account 它的文件夹）")
                else:
                    say(f"！这台电脑上不止一个账户。这条命令用的是 {self.d['address']}。别的：" + "，".join(more) + "。要用别的，加 --account 它的文件夹")
        elif need:
            self.used()
            raise Stop(1, f"没有 {self.path}", "用 --account 指出账户文件夹；新账户先 init，部署后 accept。电脑和 account.json 都没了：照恢复卡上的整条 recover --address 命令" if not self.setup else
                       "这个账户还没有验收：部署以后运行 accept")
        self.cid = (self.d or self.setup or {}).get("chainId", getattr(a, "chain", None))
        if getattr(a, "yes", False) and self.cid != TEST:
            raise Stop(2, "--yes 只能用在本机测试链（31337）", "去掉 --yes，亲自输入 yes")
        self.urls = getattr(a, "rpc", None) or (self.d or self.setup or {}).get("rpcs", [])

    def used(self) -> None:
        """account.json is gone, but operations were signed here: then `accept` would write down the key of the first day."""
        if any(glob.glob(os.path.join(glob.escape(self.dir), x)) for x in ("keys/*.op.*", "keys/*.signed.*", "rotate.json*", "recover.json*")):
            raise Stop(1, f"{self.path} 不见了，而这个文件夹里已经签过东西", "把另存的 account.json 放回这个位置（换过钥匙的，要换以后存的那份）。不要再运行 init 或 accept")

    def at(self, *p) -> str:
        return os.path.join(self.dir, *p)

    def lock(self):
        fd = os.open(self.at(".lock"), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Stop(3, "另一个 owner.py 正在用这个文件夹", "等它结束再运行") from None
        self._fd = fd                                     # held until the program ends

    def save(self, **new):
        self.d = {**self.d, **new}
        write_json(self.path, self.d)


def facts(d: dict, path: str) -> None:
    try:
        ok = d["format"] == FORMAT and all(type(d[k]) is int for k in ("chainId", "backupIndex", "reserve", "recoveryDelay", "H"))
        O.check_address(d["address"])
        O.check_address(d["verifier"])
        O._code(d["codeHash"])
        ok = ok and all(re.fullmatch("[0-9a-f]{64}", d[k]) for k in ("root", "pubSeed")) and all(isinstance(u, str) for u in d["rpcs"])
    except (KeyError, TypeError, O.Refuse) as e:
        raise Stop(1, f"{path} 里有一项缺了或不对：{e}", "不要手工改这个文件；用你另存的副本对照") from None
    if not ok:
        raise Stop(1, f"{path} 不是这个工具的 account.json", "用你另存的副本对照")


# ---------------------------------------------------------------- the person at the keyboard

def secret(c: Ctx, label: str, prompt: str) -> str:
    """A passphrase: typed without echo at a terminal, never from an argument, a pipe or (but for the test chain) the environment."""
    if HOOK in os.environ:
        if c.cid != TEST:
            raise Stop(2, f"{HOOK} 只能用在本机测试链（31337）", "清除这个环境变量，亲自输入口令")
        return json.loads(os.environ[HOOK])[label]
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt + "：")
        except getpass.GetPassWarning:
            raise Stop(2, "这里没有终端，不能安全地输入口令", "在终端窗口里直接运行") from None


def new_secret(c: Ctx, label: str, what: str, old: str = None) -> str:
    """`old`: the key file that is being replaced. Whoever knows its passphrase must not know the new one."""
    say(f"给{what}定一个新口令：至少 {KF.MIN_PASSPHRASE} 个字符，最好是 6 个随机单词。先写在纸上。口令丢了等于钥匙丢了。")
    for _ in range(3):
        w = secret(c, label, f"{what}的新口令")
        if len(w) < KF.MIN_PASSPHRASE:
            say(f"太短：至少 {KF.MIN_PASSPHRASE} 个字符")
            continue
        if not (old and os.path.isfile(old)):
            return w
        try:
            KF.read_everyday(old, w)
        except (KF.BadKeyFile, OSError):
            return w
        say("这是旧钥匙文件的口令。旧口令可能已经有人知道，换一个新的")
    raise Stop(1, "没有得到能用的新口令：太短，或者和旧的一样", "想好一个新口令再运行")


def typed(c: Ctx, words: str = "yes", ask: str = "确认就输入 yes") -> None:
    if words == "yes" and getattr(c.a, "yes", False):     # Ctx has checked that this is the test chain
        return
    if c.cid != TEST and not sys.stdin.isatty():
        raise Stop(2, "这一步要本人在终端里确认", "在终端窗口里直接运行")
    try:
        got = input(ask + "：")
    except EOFError:
        got = ""
    if " ".join(got.split()) != words:
        raise Stop(1, "没有得到确认", "看清楚上面的内容，再运行一次")


def coins(wei: int, dec: int = 18) -> str:
    s = f"{Decimal(wei).scaleb(-dec):f}"
    return (s.rstrip("0").rstrip(".") if "." in s else s) or "0"


def amount(text: str, dec: int = 18) -> int:
    try:
        x = Decimal(text)
        n = x.scaleb(dec)
        if not re.fullmatch(r"\d+(\.\d+)?", text) or n != n.to_integral_value() or n <= 0:
            raise InvalidOperation
    except InvalidOperation:
        raise Stop(2, f"金额 {text!r} 不对：写成 0.5 这样的正数，最多 {dec} 位小数", "改好金额再运行") from None
    return int(n)


def when(t: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(t))


def span(s: float) -> str:
    return f"{s / 86400:.1f} 天" if s >= 2 * 86400 else f"{s / 3600:.1f} 小时" if s >= 5400 else f"{max(0, s) / 60:.0f} 分钟"


def h64(x: int) -> str:
    return f"0x{x:064x}"


# ---------------------------------------------------------------- chain, signer

def now() -> int:
    return int(time.time())


def ask(u: str, method: str, params: list):
    """accept_account.rpc, but an exception knows which server it came from."""
    slow = threading.Timer(SLOW, lambda: say(f"等 RPC {O._name(u)} 回答 …（最多 30 秒）"))
    slow.daemon = True
    slow.start()
    try:
        return ACC.rpc(u, method, params)
    except Exception as e:
        e.server = O._name(u)
        raise
    finally:
        slow.cancel()


def steady():
    """ask(), for one operation: the printed gas limit grows with the largest estimate, so no server may stand out."""
    seen = []

    def f(u, method, params):
        r = ask(u, method, params)
        if method == "eth_estimateGas":
            seen.append((ACC.word(r), O._name(u)))
            if max(seen)[0] > 2 * min(seen)[0]:
                raise Stop(3, f"RPC 估的 gas 差得太多（{max(seen)[1]}：{max(seen)[0]}，{min(seen)[1]}：{min(seen)[0]}），有一个不对",
                           "再运行一次。还是这样，就查清是哪个，用 --rpc 只列出其他的（至少两个不同运营方）")
        return r
    return f


def see(c: Ctx):
    """The account as two servers show it: (state, [(time, balance)], the servers that answered)."""
    got = O._look(c.urls, c.d["address"], ask)
    if got[0]["chainId"] != c.d["chainId"] or got[0]["codeHash"] != O._code(c.d["codeHash"]):
        raise Stop(1, "链不对，或者账户的代码不是验收过的那份", "核对 --account 和 RPC 地址")
    c.s, SEEN[0] = got[0], c
    return got


def in_place(c: Ctx) -> bool:
    """False if the folder was plainly copied, moved or restored. A hint only: a restored disk image passes."""
    try:
        return os.stat(c.d["mark"]).st_ino == c.d["markInode"] and os.path.realpath(c.dir) == c.d["home"]
    except (OSError, KeyError, TypeError):
        return False


def last_of(c: Ctx) -> str:
    """The state file of the last rotation (SIGNER-SPEC 5.1a) if it was begun, else ''. From then on the old state is closed."""
    f = os.path.realpath(c.d["signer"]) + O.LAST if c.d.get("signer") else ""
    return f if f and (os.path.exists(f) or os.path.exists(f + ".pending")) else ""


def last_over(c: Ctx, s: dict, t: int) -> bool:
    """The last rotation can no longer land: its leaf is used up on the chain, or its time has passed."""
    top = (1 << c.d["H"]) - 1
    return s["nonce"] > top or (read_json(f"{last_of(c)}.signed.{top}") or {}).get("valid_until", t) < t


def our_backup(c: Ctx, j: dict) -> int:
    """The backup root that the recovery of this journal names."""
    return 0 if j.get("newBackup") is None else backup_root(c, bytes.fromhex(j["newBackupPk"]))


NEW_SEED = f"用新的备份种子开一个新账户（{ME} backup new --backup-file 新文件，再 init --account 另一个文件夹），验收以后把资产全部搬过去：{ME} evacuate --to 新账户地址"


def leak(c: Ctx) -> None:
    """The backup seed is in other hands. True for this account until evict() has put a key of a new seed in its place: install()."""
    if not c.d.get("leaked"):
        c.save(leaked=True)


def foreign_vetoes(c: Ctx, s: dict) -> bool:
    """Vetoes that were not all of this folder's own recoveries: somebody else has the backup key."""
    return s["vetoes"] > len((read_json(c.at("recover.json")) or {}).get("pending") or [])


def pending_is(c: Ctx, s: dict, new=None) -> str:
    """Whose recovery is pending, in the words of owner_v6.whose(): none, mine, SPLICED (a thief with the backup key copied the
    owner's new everyday key and named a backup key of his own), unproven or other. With `new`, the signer of the new key, it is
    whose() itself. Without the key, as in `status`: the same comparison, on the stored recovery and the journal, whose seals
    cannot be checked then."""
    j = read_json(c.at("recover.json")) or {}
    if new is not None and (w := O.whose(new, s)) != "mine":
        return w
    if not s["pendingRoot"]:
        return "none"
    if j.get("root") != O.b32(s["pendingRoot"]).hex():
        return "other"
    if s["pendingBackupRoot"] != our_backup(c, j):
        return "SPLICED"
    d = read_json(j["signer"] + ".signed.recovery")
    try:
        k, nb = decode(["uint256", "uint256", O.V.KEY_T, O.V.KEY_T, "bytes", "bytes", "bytes"], bytes.fromhex(d["data"])[4:])[2:4]
        if d["expect"][0] != s["backupEpoch"] or k[1].hex() != j["root"]:
            return "unproven"
    except Exception:  # noqa: BLE001                     no file, or a damaged one
        return "unproven"
    return "mine" if int.from_bytes(nb[1], "big") == s["pendingBackupRoot"] else "SPLICED"


def new_signer_of(c: Ctx, j: dict, s: dict):
    """The signer of the key that the recovery in the journal installs."""
    if not os.path.isfile(j["keyFile"]):
        raise SetLost(1, f"新日常钥匙的文件 {j['keyFile']} 找不到", "有另一份拷贝，就先放回原处再运行。真的没有了：")
    try:
        key = everyday_key(c, j["keyFile"], tree_of(c, j["signer"]), "new-again", "新日常钥匙的口令")
    except Stop as e:
        if "文件打不开" not in e.why:
            raise
        if O.b32(s["root"]).hex() == j["root"]:
            then = replaced(c, j, s, SetLost(1, "", "")).then if "newBackup" in j else f"用备份钥匙：{ME} recover，{NEW_SET}"
        elif s["pendingRoot"] and not s["pendingBackupRoot"]:
            then = "这次恢复没有备份钥匙，它一生效，账户就只剩这把打不开的新钥匙，永远锁死，谁都可以让它生效。不要等。" + doomed(c).then
        elif s["pendingRoot"]:
            then = f"等到期满，{ME} finalize --lost-folder --backup-file {shlex.quote(j['newBackupFile']) if j.get('newBackupFile') else '种子文件'}"
        else:
            then = f"{ME} recover 加 --new-key，从头来"
        raise Stop(e.code, e.why, "用另一份拷贝换掉这个文件再试。口令真的想不起来：" + then) from None
    return signer(c, key, j["signer"], s)


def replaced(c: Ctx, j: dict, s: dict, e: Stop) -> Stop:
    """The new key of this journal can never be used: its witness files or its own file are gone. How to go on without it."""
    first = "不要用旧的拷贝补上。" if "缺了文件" in e.why else e.then
    if j.get("root") != O.b32(s["root"]).hex():
        return Stop(1, e.why, f"{first}这把新钥匙还没上链，不要它了：同一条命令加 --new-key，{NEW_SET}")
    if not s["backupRoot"]:
        return Stop(1, e.why, f"{first}这把新钥匙已经上链，但用不了，账户也没有备份钥匙：这个工具没有办法了")
    if s["backupRoot"] != our_backup(c, j):
        return Stop(1, e.why, f"{first}这把新钥匙已经上链，但用不了；链上的备份钥匙又是小偷的：这个工具没有办法了。马上告诉别人不要再往这个地址付款；别的账户用同一个备份种子的，现在就搬走资产")
    return Stop(1, e.why, f"{first}这把新钥匙已经上链，但用不了，要在新文件夹里再恢复一次：{ME} recover --from {shlex.quote(c.path)} --account 新文件夹 "
                f"--backup-file {shlex.quote(j['newBackupFile']) if j.get('newBackupFile') else '种子文件'} --new-backup {max(j['newBackup'], c.d['backupIndex']) + 1}，{NEW_SET}")


def doomed(c: Ctx, j: "dict | None" = None, e: "Stop | None" = None) -> Stop:
    """A recovery without a backup key, whose new everyday key is gone: from the moment it takes effect nobody can move anything."""
    move = f"{ME} evacuate --to 安全地址"
    first = "" if e is None or os.path.isfile(j["keyFile"]) else e.then
    return Stop(1, (e.why + "。" if e else "") + "等待中的恢复没有新的备份钥匙。它一生效，账户就只剩那把拿不到、用不了的新日常钥匙，里面的东西永远拿不出来。谁都可以让它生效，所以要快",
                first + (f"马上用现在的日常钥匙搬走资产：{move}" if c.d.get("signer") and os.path.isfile(c.d.get("keyFile") or "") else
                f"到还有现在这把日常钥匙的文件夹去，马上搬走资产：{move}。哪里都没有这把钥匙了：这个工具没有办法"))


ALIEN = {"SPLICED": "它的新日常钥匙抄的是你的，新备份钥匙却是别人的：这是盗窃，不是你的恢复。备份钥匙已经在小偷手里",
         "unproven": "它的新日常钥匙是你的，但这里没有存下你签的那份恢复，证明不了新备份钥匙也是你的：当成盗窃处理"}


def theft(c: Ctx, s: dict, kind: str = None) -> Stop:
    """What to do about a recovery that is not the owner's."""
    kind = kind or pending_is(c, s)
    ours = kind in ALIEN
    return Stop(1, f"等待中的恢复（新根 {h64(s['pendingRoot'])}）不是这个文件夹发起的，{when(s['readyAt'])} 起可以生效，账户不接受第二个" + (f"。{ALIEN[kind]}" if ours else ""),
                "不是你发起的话，只有日常钥匙能挡：" + (f"已经不能否决，在 {when(s['readyAt'])} 前搬走资产：{ME} evacuate --to 安全地址" if s["escalated"] else
                f"{ME} veto --pending {h64(s['pendingRoot'])}，再用新的备份种子开新账户，把资产搬过去" + ("" if s["vetoes"] or s["backupNonce"] >= 1 << 64 else f"；想留住这个账户，就不要单独否决，用 {ME} evict --new-seed 新种子文件，一次否决他并发起你自己的恢复"))
                + "；日常钥匙没有了，或者忘了口令用不了，这个工具就"
                + (f"只能等 {when(s['readyAt'])} 它生效：运行 {ME} finalize，它会说你那把新日常钥匙还能不能用；能用，绑定以后马上把资产搬走" if ours else "帮不上了")
                + ("" if ours else f"。\n是你自己发起的，就不要否决，到发起它的那个文件夹去做。那个文件夹没了，就等到 {when(s['readyAt'])}，运行 {ME} finalize --lost-folder --backup-file 种子文件"))


def act(s: dict) -> str:
    """What the everyday key can do against a recovery that is not the owner's."""
    return f"{ME} evacuate --to 安全地址" + ("（已经不能否决）" if s["escalated"] else f"，或者 {ME} veto --pending {h64(s['pendingRoot'])}"
                                         + ("" if s["vetoes"] or s["backupNonce"] >= 1 << 64 else f"。想留住这个账户，就不要单独否决，用 {ME} evict --new-seed 新种子文件"))


TICKS = "见证机器坏了，它照样计时"
FOUR = "让至少 4 台见证机器恢复：开机、联网、见证程序在运行。机器坏了而硬盘是好的，就把原来的硬盘（不能是备份）接到别的机器上，用原来的地址运行"


def stuck(c: "Ctx | None", first: str = FOUR) -> str:
    """The everyday key cannot sign for want of witnesses while a recovery that is not the owner's runs: how long is left, and what
    still helps. '' if no such recovery is pending. The account takes no second recovery, so the backup key is no way out here."""
    s = c and getattr(c, "s", None)
    if not s or O.b32(s["root"]).hex() != c.d["root"] or (kind := pending_is(c, s)) in ("none", "mine"):
        return ""
    left, sg, out = s["readyAt"] - now(), c.d.get("signer") or "", []
    out.append(f"有一个恢复在等待，不是这个文件夹发起的。{TICKS}。" + (f"还剩 {span(left)}，期限是 {when(s['readyAt'])}" if left > 0 else "等待期已经过了，谁都可以让它生效；它还没有生效，现在还来得及"))
    for leaf, op in history(sg).items():                  # only what was handed out before: its file is in out/
        f = c.at("out", f"epoch{s['epoch']}-leaf{leaf}.data")
        if op and op.epoch == s["epoch"] and leaf >= s["nonce"] and op.max_nonce >= s["nonce"] and op.valid_until > now() and os.path.exists(f) \
                and not any(d[:4] == O.CANCEL and (s["escalated"] or d != O._cancel(s)) for _, _, d in calls_of(op)):
            gas = (read_json(f"{sg}.signed.{leaf}") or {}).get("gas", "上次打印的数")
            out.append(f"叶子 {leaf} 以前签好了（{tell(c, op)}），{when(op.valid_until)} 前有效，不用见证机器。是否决或者搬资产，现在就发：\n{cast_line(c, c.d['address'], f, gas)}")
    out.append(("期限以前，" if left > 0 else "现在就") + f"{first}。一恢复就马上：{act(s)}")
    out.append("备份钥匙现在帮不上：账户一次只接受一个恢复，recover 会被拒绝，加 --no-witness 也一样")
    at = set_of((read_json(c.at("recover.json")) or {}).get("signer") or "") if kind in ALIEN else ""
    if kind in ALIEN and (not at or at != set_of(sg)):
        out.append(f"见证机器真的回不来：你那次恢复的新钥匙不用见证机器，或者它那五台里至少 4 台正常，才可以等到期限运行 {ME} finalize，日常钥匙会是你的，照它说的绑定，马上搬走资产。否则到了期限，账户就归发起恢复的人")
    else:
        out.append("到期限还是不够 4 台，账户就归发起恢复的人，没有别的办法：告诉别人不要再往这里付款；别的账户用同一个备份种子的，现在就搬走资产")
    if kind == "other":
        out.append(f"是你自己在别的文件夹发起的，就不要否决：到那个文件夹，等期满运行 {ME} finalize")
    return "\n".join(f"  （{i}）{x}" for i, x in enumerate(out, 1)).lstrip()


def guard(c: Ctx, reserve: bool = False) -> None:
    if not in_place(c):
        raise Stop(1, f"这个文件夹不在原来的位置，或者里面的文件是恢复、拷贝来的。{RESTORED}", f"{ME} restored，看属于哪种情况")
    m = read_json(c.at("DO-NOT-SIGN.json"))
    if m and not (reserve and m.get("case") == 2):
        raise Stop(1, f"你说过这个文件夹是第 {m.get('case')} 种情况（restored），这把日常钥匙在这里不再签名", f"{ME} restored，照那种情况做")
    if last_of(c):
        raise Stop(1, "按失窃处理的最后一次换钥匙已经开始，这把日常钥匙不再签别的", f"{ME} rotate --stolen，它给出同一份数据，或者告诉你只剩备份钥匙")


def tree_of(c: Ctx, state: str) -> str:
    return c.at("keys", os.path.basename(state).split(".")[0] + ".tree")


def open_key(path: str, word: str, tree: str):
    try:
        return KF.open_key(path, word, tree)
    except T.BadTree:
        say("树的缓存没有了，重新计算，可能要几分钟")
        return T.build(KF.open_key(path, word), tree)


LOST_EVERYDAY = f"用另一份拷贝换掉这个文件再试。口令真的想不起来，就用备份钥匙：{ME} recover"
LOST_BACKUP = (f"用另一份种子文件再试。口令真的想不起来：趁日常钥匙还能用，{ME} backup new --backup-file 新文件 做一个新种子，用它开一个新账户，再用 evacuate 把资产搬过去")


def unlock(c: Ctx, label: str, prompt: str, path: str, use, then: str):
    """(use(passphrase), passphrase), with three tries at the passphrase."""
    for left in (2, 1, 0):
        word = secret(c, label, prompt)
        try:
            return use(word), word
        except KF.BadKeyFile as e:
            if " is not a " in str(e):
                raise Stop(1, f"这不是{'备份种子' if label in ('backup', 'new-seed') else '日常钥匙'}文件，是别的文件（{path}）。口令没有试", "核对文件的位置，换成对的那个") from None
            if not left:
                raise Stop(1, f"{'备份种子' if label in ('backup', 'new-seed') else '日常钥匙'}文件打不开：口令不对，或者文件坏了（{path}）", then) from None
            say(f"打不开：口令不对，或者文件坏了。还可以试 {left} 次。")


def everyday_key(c: Ctx, path: str, tree: str, label: str = "everyday", prompt: str = "日常钥匙文件的口令"):
    return unlock(c, label, prompt, path, lambda w: open_key(path, w, tree), LOST_EVERYDAY)[0]


def recorded(sg):
    """Notes beside the state what each leaf is asked to sign, so that `status` and `landed` can say it without the key. Only
    for reading: the bytes to send come from owner_v6.load(), which checks its own file."""
    real = sg.sign

    def sign(leaf, m, op=None):
        old = (sg.used.get(leaf) or {}).get("digest")
        if op is not None and old in (None, m.hex()):
            write_json(f"{sg.path}.op.{leaf}", {**vars(op), "data": op.data.hex()})
        out = real(leaf, m, op=op)
        SIGNED.append(str(leaf) if op is not None else "0（新钥匙的，证明它能签）")
        return out
    sg.sign = sign
    return sg


def set_of(state: str) -> str:
    """The folder of the five witnesses the key of this state file was born with, or ''. If the note is lost, the local mark has
    no record of the key and nothing is signed (SIGNER-SPEC 5.4)."""
    f = re.sub(r"\.r\d+$", "", state) + ".witness" if state else ""
    if not f or not os.path.lexists(f):
        return ""
    note = None
    with contextlib.suppress(Stop, OSError, ValueError):
        note = read_json(f)
    if not isinstance(note, dict) or not re.fullmatch(r"witness[1-9]\d*", str(note.get("set"))):
        raise Stop(1, f"{f} 坏了：它记着这把日常钥匙用哪五台见证机器", '内容应该是 {"set": "witness1"} 这样的一行，数字照这个文件夹里的 witness 文件夹填；说不清就用备份钥匙')
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(state))), note["set"])


NEW_SET = "加五个 --witness（五台都要能连上，可以有新的）；一时凑不齐，就加 --no-witness，以后再换"


def mark_of(d: dict, state: str):
    """The high-water mark of the key of this state file: five witnesses, or the file in this folder."""
    where = set_of(state)
    if not where:
        return PQ.FileHighWater(d["mark"])
    try:
        return W.open_set(where)
    except (W.Bad, OSError, RH.PinError, ValueError) as e:
        if "same server" in str(e):                       # a name server that gives every name one address
            raise Stop(3, "几台见证机器的名字现在指向同一个地址，多半是 VPN 或域名解析出了问题", "修好网络，再运行同一条命令") from None
        raise SetLost(1, f"见证机器的文件夹 {where} 缺了文件，或者坏了（{clean(e, 200)}）。这把日常钥匙离开它不能签名",
                   f"不要用旧的拷贝补上。用备份钥匙：{ME} recover，{NEW_SET}") from None


def choose_set(c: Ctx, d: dict) -> str:
    """The witnesses of a key that is about to be made: those named now, else those of the present key, else none. A key that
    had witnesses never gets a successor without them unless the owner says so."""
    named = getattr(c.a, "witness", None) or ((c.setup or {}).get("witnesses") if not c.d else None)
    if getattr(c.a, "no_witness", False):
        say("！！这把新钥匙没有见证机器：文件夹被恢复成旧的，程序就不一定看得出来。")
        return ""
    if not named:
        where = set_of(d.get("signer") or "")
        had = d["witness"] if "witness" in d else glob.glob(glob.escape(c.at("witness")) + "[0-9]*")
        if not where and not had:
            if c.d and not d.get("signer"):
                say("注意：这把新钥匙没有见证机器。以前用过、现在也要用，就停下（Ctrl-C），同一条命令加上五个 --witness。")
            return ""
        try:
            W.open_set(where)
            up = sum(not why for _, why in W.look_all(W.pairs_in(where), where))
        except (W.Bad, OSError, ValueError, RH.RemoteHighWaterError):
            raise Stop(1, "以前的日常钥匙有见证机器，但这里没有它们的文件，或者文件坏了，新钥匙不能沿用", f"同一条命令{NEW_SET}") from None
        if up < W.W:
            raise Stop(3, f"原来的五台见证机器现在只有 {up} 台正常，新钥匙不能沿用", stuck(c) or f"等它们恢复，再运行同一条命令。等不及：同一条命令{NEW_SET}")
        return where
    pairs = [W.load(p) for p in named]
    W.check_five(pairs)
    say("正在问五台见证机器 …")
    for name, why in W.look_all(pairs):
        if why:
            raise Stop(3, f"见证机器 {name} {why}。新配对时五台都要在", "修好它，或者换成另一台，再运行同一条命令")
    for x in sorted(glob.glob(glob.escape(c.at("witness")) + "[0-9]*"), reverse=True):
        with contextlib.suppress(W.Bad, OSError, ValueError, RH.RemoteHighWaterError):       # a damaged one is not used again
            if not x.endswith(".part") and W.pairs_in(x) == pairs and W.open_set(x) and not any(why for _, why in W.look_all(pairs, x)):
                return x
    i = 1
    while os.path.exists(c.at(f"witness{i}")):
        i += 1
    W.new_set(c.at(f"witness{i}"), pairs)
    return c.at(f"witness{i}")


def same_set(c: Ctx, j: "dict | None") -> None:
    """A new key that was begun has its witnesses, or none: refuse a command that names others."""
    if not j or not os.path.isfile(j["keyFile"]):         # none was finished: the next one takes what this command says
        return
    named, at = getattr(c.a, "witness", None), set_of(j["signer"])
    if named and (not at or W.pairs_in(at) != [W.load(p) for p in named]) or at and getattr(c.a, "no_witness", False):
        raise Stop(1, "上次开始的那把新钥匙，见证机器和这次写的不同。这在做钥匙时就定了，以后不能改", "不写 --witness 就接着用那一把；要换，加 --new-key")


def witnesses(c: Ctx, then: list) -> int:
    """What status says about them. Reads only; 1 if something is wrong."""
    try:
        where = set_of(c.d.get("signer") or "")
        if not where and not (c.d.get("witness") and c.d.get("signer")):
            return 0
        W.open_set(where)
        got = W.look_all(W.pairs_in(where), where)
    except (Stop, W.Bad, OSError, ValueError, RH.RemoteHighWaterError) as e:
        if "same server" in str(e):
            say("！！见证机器的名字现在指向同一个地址，多半是 VPN 或域名解析出了问题。日常钥匙暂时不能签名。")
            then.append("修好网络")
            return 1
        say("！！见证机器的文件夹或记录缺了，或者坏了：日常钥匙不能签名。" + (f"{e.why}。{e.then}。" if isinstance(e, Stop) else ""))
        if pending_is(c, c.s) != "mine":                  # the owner's own recovery is under way already
            what = stuck(c, "把见证机器的文件夹原件找回来，不能是旧的拷贝") or (f"用备份钥匙：{ME} recover，{NEW_SET}" if not c.s["pendingRoot"] else "")
            then[:0] = [what] if what else []
        return 1
    bad = [f"{name}（{why}）" for name, why in got if why]
    if not bad:
        say("见证机器：5 台都正常。")
        return 0
    say(f"！！见证机器：{5 - len(bad)} 台正常。不正常的：" + "，".join(bad) + "。" + ("还能签名，但再坏一台就不能了。" if len(bad) == 1 else "少于 4 台，现在不能付款、不能否决、不能搬资产。"))
    s = c.s
    if len(bad) > 1 and ((race := stuck(c)) or O.b32(s["root"]).hex() != c.d["root"]):      # another key is on the chain: status says what to do
        then[:0] = [race] if race else []
        return 1
    own = "等你自己的恢复期满" if pending_is(c, s) == "mine" else "趁现在没有别人的恢复在等待，马上用备份钥匙：" + (
        f"{ME} evict --new-seed 新种子文件" if c.d.get("leaked") or s["vetoes"] and foreign_vetoes(c, s) else f"{ME} recover") + f"，{NEW_SET}"
    then.append((f"不要修它，也不要从备份恢复它，换一台新的" if "记录不对" in bad[0] else "修好它。修不好就换一台") + f"：{ME} rotate，用五个 --witness 写上四台原来的和一台新的" if len(bad) == 1 else
                f"让至少 4 台恢复。做不到就{own}")
    return 1


def signer(c: Ctx, key, path: str, s: dict):
    fd = os.open(path + ".signing", os.O_RDWR | os.O_CREAT, 0o600)     # owner_v6.py waits for this lock without a word
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        say("另一个程序正在用这把钥匙签名，等它结束 …（可以按 Ctrl-C 放弃，什么都没签）")
    finally:
        os.close(fd)
    on = O.b32(s["root"]) == key.root                     # a new key has no business with the old key's counter
    with warnings.catch_warnings():
        if not on:
            warnings.simplefilter("ignore", PQ.RollbackUnchecked)
        return recorded(PQ.Signer(key, path, s["nonce"] if on else None, high_water=mark_of(c.d, path)))


def everyday(c: Ctx, s: dict, reserve: bool = False):
    """The signer of the account's present key."""
    guard(c, reserve)
    if not c.d.get("signer") or not c.d.get("keyFile"):
        raise Stop(1, "这个文件夹里没有日常钥匙", "日常钥匙没了就用备份钥匙：recover")
    key = everyday_key(c, c.d["keyFile"], tree_of(c, c.d["signer"]))
    if key.root != O.b32(s["root"]):
        raise Stop(1, "这把日常钥匙不是账户现在的钥匙", f"{ME} status，看是不是有一次换钥匙或恢复刚生效")
    return signer(c, key, c.d["signer"], s)


def op_at(state: str, leaf: int, digest: str):
    """What `leaf` signed, or None if the note is missing or does not give the recorded digest."""
    d = read_json(f"{state}.op.{leaf}")
    try:
        op = d and V.ExecOp(**{**d, "data": bytes.fromhex(d["data"])})
        return op if op and op.digest().hex() == digest else None
    except Exception:  # noqa: BLE001                     a damaged note is no note
        return None


def history(state: str) -> dict:
    """{leaf: what it signed or None}, read from the public state file, without the key."""
    st = read_json(state) if state else None
    return {int(k): op_at(state, int(k), v["digest"]) for k, v in sorted((st or {}).get("used", {}).items(), key=lambda x: int(x[0]))
            if v.get("digest") and v.get("purpose") != "pop"}


def tell(c: Ctx, op) -> str:
    if op is None:
        return "（没有记录内容）"
    if op.target.lower() != c.d["address"].lower():
        return call(op.target, op.value, op.data)
    if op.data[:4] == O.MULTI:
        return "；".join(call(*x) if x[0].lower() != c.d["address"].lower() else tell(c, types.SimpleNamespace(target=x[0], value=x[1], data=x[2]))
                         for x in decode([O.CALLS_T], op.data[4:])[0])
    return {O.CANCEL: "否决恢复 0x" + op.data[4:36].hex(), ROTATE: "换成新的日常钥匙 0x" + op.data[36:68].hex(),
            INIT: "用备份钥匙发起恢复，换成新的日常钥匙 0x" + op.data[100:132].hex()}.get(op.data[:4], "账户自己的操作")


def calls_of(op) -> list:
    """[(to, wei, data)] of an operation, a batch taken apart."""
    if op.data[:4] == O.MULTI:
        return [(to.lower(), v, d) for to, v, d in decode([O.CALLS_T], op.data[4:])[0]]
    return [(op.target.lower(), op.value, op.data)]


def send_nft(kind: str, at: str, me: str, to: str, i: int, n: int) -> tuple:
    """The `safe` form: a contract that does not take NFTs refuses, instead of keeping one that it can never send on."""
    return (at, 0, NFT + encode(["address", "address", "uint256"], [me, to, i])) if kind == "nft" else \
        (at, 0, MULTI_TOKEN + encode(["address", "address", "uint256", "uint256", "bytes"], [me, to, i, n, b""]))


def nft_in(at: str, value: int, data: bytes) -> "tuple | None":
    """(kind, id, how many, recipient) if this is exactly a call that send_nft() makes."""
    w = [int.from_bytes(data[k:k + 32], "big") for k in range(4, len(data), 32)]
    kind = {(NFT, 3): "nft", (MULTI_TOKEN, 6): "erc1155"}.get((data[:4], len(w)))
    if not kind or max(w[:2]) >> 160:
        return None
    me, to, n = f"0x{w[0]:040x}", f"0x{w[1]:040x}", w[3] if kind == "erc1155" else 1
    return (kind, w[2], n, to) if send_nft(kind, at, me, to, w[2], n) == (at, value, data) else None


def thing(kind: str, at: str, i: int, n: int) -> str:
    return f"NFT（ERC-721）{at} 编号 {i}" if kind == "nft" else f"ERC-1155 {at} 编号 {i}，{n} 个"


def call(to: str, value: int, data: bytes) -> str:
    if data[:4] == O.TOKEN[0] and len(data) == 68:
        return f"付代币 {to}：最小单位 {int.from_bytes(data[36:], 'big')} 个，给 0x{data[16:36].hex()}"
    if x := nft_in(to, value, data):
        return f"转 {thing(x[0], to, x[1], x[2])}，给 {x[3]}"
    return f"付 {coins(value)} 币给 {to}" + (f"，带 {len(data)} 字节数据" if data else "")


def fetch(sg, leaf: int):
    """The bytes signed on `leaf`; owner_v6.py makes them again, identical, if the program died while it signed."""
    try:
        return O.load(sg, leaf)
    except FileNotFoundError:
        raise Stop(1, f"叶子 {leaf} 签过什么，这里没有存", f"{ME} status") from None


def alive(c: Ctx, s: dict, live: list, match, queued: bool = False) -> "int | None":
    """The newest leaf whose operation fits match(op), can still land and has not run out. queued: also after every leaf
    before it has landed (one signed with --replaces cannot)."""
    t = max(t for t, _ in live)
    return max((x for x, op in history(c.d.get("signer")).items() if op and x >= s["nonce"] and op.max_nonce >= (x if queued else s["nonce"])
                and op.epoch == s["epoch"] and op.valid_until > t and match(op)), default=None)


# ---------------------------------------------------------------- showing

def free(c: Ctx, s: dict) -> tuple:
    """(the leaf that signs next, how many ordinary leaves are left with it)"""
    st = read_json(c.d.get("signer") or "") or {"next": 0, "reserve": c.d["reserve"]}
    n, last = st["next"], (st.get("used") or {}).get(str(st["next"] - 1), {})
    if last and last.get("digest") is None and n > s["nonce"]:
        n -= 1                                            # taken by an interrupted call, nothing signed: it is used up first
    return n, max(0, (1 << c.d["H"]) - st["reserve"] - n)


def confirm(c: Ctx, s: dict, what: list, minutes: int, backup: bool = False) -> None:
    say("\n将要签名：")
    for x in what:
        say("  做什么    " + x)
    say(f"  账户      {c.d['address']}（链 {c.d['chainId']}）")
    if backup:
        say("  用什么签  备份钥匙，加上新日常钥匙的第 0 片叶子")
    else:
        n, room = free(c, s)
        say(f"  叶子      第 {n} 片（普通叶子还剩 {room} 片，签一次少一片）")
    say(f"  有效期    签名后 {span(minutes * 60)}，约到 {when(now() + minutes * 60)}")
    typed(c)


def shown(u: str) -> str:
    """An RPC address for a line that may be passed on: one with a path may hold an access key."""
    return shlex.quote(u) if re.fullmatch(r"https?://[^/@?#]+/?", u) else "你的RPC地址"


def precheck(c: Ctx, s: dict, live: list, up: list, *, minutes=None, pending=None, calls=(), a=None) -> None:
    """Everything that would be refused later and shows without the key: before the yes and the passphrase, and all of it at once.
    owner_v6.py checks it all again."""
    bad, st, t = [], read_json(c.d.get("signer") or ""), now()
    no = lambda e: bad.append(explain(e))  # noqa: E731
    if O.b32(s["root"]).hex() != c.d["root"]:
        no(O.Refuse("this key is not the account's everyday key"))
    elif not st:
        no(PQ.StateLost("no state file") if c.d.get("signer") else Stop(1, "这个文件夹里没有日常钥匙", "日常钥匙没了就用备份钥匙：recover"))
    elif st["next"] < s["nonce"] and st["mode"] == "normal":
        raise Stop(1, *BEHIND)                            # nothing else matters now
    elif a:
        open_ = {int(k): min(int(k), v["maxNonce"]) for k, v in st["used"].items() if v.get("digest") and v.get("purpose") != "pop"}
        open_ = {k: v for k, v in open_.items() if v >= s["nonce"]}
        if a.replaces is not None and a.replaces not in open_:
            no(O.Refuse("has LANDED" if st["used"].get(str(a.replaces), {}).get("digest") else "has signed nothing"))
        elif open_ and a.replaces is None and not a.also and not any("plan" in (read_json(f"{c.d['signer']}.signed.{k}") or {}) for k in open_):
            no(O.Refuse(f"what leaf {min(open_, key=lambda k: (open_[k], -k))} signed earlier can still land"))
        if a.cmd == "pay" and st["mode"] == "normal" and st["next"] >= (1 << c.d["H"]) - st["reserve"]:
            no(PQ.ReserveOnly(""))
    if pending is not None and pending != s["pendingRoot"]:
        no(O.Refuse(f"a recovery to root {s['pendingRoot']:#x} is pending. If it is not yours" if s["pendingRoot"] else "no recovery is pending"))
    if O._late(up, live, t):
        no(O.Refuse("the chain's time and this machine's differ"))
    if minutes is not None and not O.MIN_TTL <= minutes * 60 <= O.MAX_TTL:
        no(O.Refuse("the lifetime must be"))
    if calls:
        early = [x for x in history(c.d.get("signer")).items() if a and a.also and x[0] >= s["nonce"] and x[1] and x[1].max_nonce >= s["nonce"] and x[1].valid_until > max(t for t, _ in live)]
        before = sum(v for _, op in early for to, v, _ in calls_of(op) if to.lower() != c.d["address"].lower())
        if before and (have := min(b for _, b in live)) < before + sum(v for _, v, _ in calls):
            say(f"！注意：余额 {coins(have)} 币，不够全部付：以前签过、还能上链的要付 {coins(before)} 币（叶子 {'、'.join(str(k) for k, _ in early)}），这次 {coins(sum(v for _, v, _ in calls))} 币。"
                "后上链的那笔会在里面失败，叶子也用掉。")
        if min(b for _, b in live) < sum(v for _, v, _ in calls):
            no(O.Refuse("balance"))
        else:
            try:
                O._precheck(up, c.d["address"], calls, s, steady())
            except (Stop, O.Refuse, RuntimeError, *O.SILENT) as e:
                no(e)
    if len(bad) == 1:
        raise Stop(*bad[0])
    if bad:
        raise Stop(3 if all(x[0] == 3 for x in bad) else 1, f"有 {len(bad)} 个原因：\n" + "\n".join(f"  {i}. {why}。下一步：{then}" for i, (_, why, then) in enumerate(bad, 1)),
                   "一条一条解决，再运行同一条命令")


def rpc_text(c: Ctx) -> str:
    return next((x for x in map(shown, c.urls) if x != "你的RPC地址"), "你的RPC地址")


def cast_line(c: Ctx, to: str, file: str, gas: int) -> str:
    return f"cast send {to} \"$(cat {shlex.quote(file)})\" --gas-limit {gas} --rpc-url {rpc_text(c)} --account 你的付款账户名"


def out_file(c: Ctx, name: str, data: bytes) -> str:
    os.makedirs(c.at("out"), mode=0o700, exist_ok=True)
    f = c.at("out", name)
    write(f, "0x" + data.hex())
    return f


def show(c: Ctx, name: str, to: str, data: bytes, gas: int, until: int = None) -> None:
    f = out_file(c, name, data)                           # before it is shown
    say(f"\n数据在 {f}" + (f"\n最晚 {when(until)} 前要上链" if until else ""))
    say(f"to    {to}\ngas   {gas}\ndata  0x{data.hex()}\n")
    say("哪个有币的普通地址都能发，发的人改不了内容。这个工具不发交易，也不要告诉它付款地址的私钥。例如：")
    say(cast_line(c, to, f, gas))
    if c.d.get("sender"):
        try:
            have = ACC.word(ask(c.urls[0], "eth_getBalance", [c.d["sender"], "latest"]))
            need = gas * ACC.word(ask(c.urls[0], "eth_gasPrice", []))
            say(f"付款地址 {c.d['sender']} 有 {coins(have)} 币，这笔最多要 {coins(need)} 币" + ("：不够，先充值" if have < need else ""))
        except Exception:  # noqa: BLE001                 only a convenience: the bytes are out already
            pass


def notes(text: str) -> list:
    """What owner_v6.py wants the owner to know, in Chinese where the sentence is known, and always all of it."""
    out = []
    for part, zh in (
            (r"\S.* is on the same disk as the signer's state: keep a copy on another medium", "新钥匙文件和签名状态在同一块盘上。请再拷一份到别的介质"),
            (r"Leaf (\d+) signed a rotation that .*?ask landed\(\)\.", r"叶子 \1 签过一次换钥匙，谁拿着它都还能发。它要是先上链，这个否决就失败，得用新钥匙再否决。所以先发这个否决，再用 landed 确认"),
            (r"Leaf (\d+) signed a rotation that cancels .*?is not needed\.", r"叶子 \1 签过一次换钥匙，里面也带着这个否决。它要是先上链，这个否决会失败，也就不需要了"),
            (r"After it has landed: adopt\(\), then take back what the thief approved\.", f"这笔上链以后：{ME} landed 交易哈希，它会绑定新钥匙，并说明小偷可能留下的授权怎么办"),
            (r"Whether a recovery is pending could not be seen just now.*look again\.", f"现在看不到有没有恢复在等待：过一会儿运行 {ME} status"),
            (r"Cancels the pending recovery and starts yours\. .*?adopt\(\)\.(?: It comes out escalated: .*?cancel it\.)?", f"这一笔同时否决小偷的恢复、发起你自己的。上链以后不要再否决。先 {ME} landed 交易哈希"),
            (r"This rotation cancels no recovery\..*?adopt\(\) is done\.", f"这次换钥匙不带否决。先看 {ME} status：要是有不是你发起的恢复在等待，这笔一上链就要马上用新钥匙 veto 或 evacuate"),
            (r"THE RECOVERY IS STILL PENDING.*?(?:replace that key too\.|with the new key\.)",
             f"恢复还在等待！这片叶子只能换钥匙，没有否决。换钥匙一上链就马上：{ME} landed 交易哈希，再用新钥匙 veto；已经不能否决的话用 evacuate 搬走资产")):
        m = re.search(part, text)
        if m:
            out.append(m.expand(zh) if "\\" in zh else zh)
            text = text[:m.start()] + text[m.end():]
    return out + ([text.strip()] if text.strip() else [])


def handout(c: Ctx, x, up: list, checked: bool = False, what: str = None) -> int:
    if not checked:
        O.check(x, up, ask)
    say(f"\n签好了，已经存盘。" + (f"用的是第 {x.leaf} 片叶子。" if x.leaf is not None else ""))
    if x.leaf is None:
        j = read_json(c.at("recover.json")) or {}
        say(f"内容：用备份钥匙发起恢复，换成新的日常钥匙 0x{j.get('root')}，以后的备份钥匙" + ("没有" if j.get("newBackup") is None else f"序号 {j['newBackup']}"))
    else:
        op = history(c.d.get("signer")).get(x.leaf)
        say(f"内容：{what or tell(c, op)}")
        foreign = pending_is(c, c.s) not in ("none", "mine")
        if foreign and op and O.PENDING not in x.note and (kinds := [d[:4] for _, _, d in calls_of(op)]) and ROTATE in kinds and O.CANCEL not in kinds:
            say(f"！！有一个不是你发起的恢复在等待，这次换钥匙挡不住它，新钥匙也会被它换掉。这笔一上链就马上：{ME} landed 交易哈希，再用新钥匙 "
                + ("evacuate（已经不能否决）" if c.s["escalated"] else f"veto --pending {h64(c.s['pendingRoot'])}"))
    if x.note:
        say("\n".join("注意：" + t for t in notes(x.note)))
    show(c, "recovery.data" if x.leaf is None else f"epoch{x.epoch}-leaf{x.leaf}.data", x.to, x.data, x.gas, x.valid_until)
    say(f"发出以后运行：{ME} landed 交易哈希\n（不要只看交易状态：里面失败了，交易也显示成功）")
    return 0


# ---------------------------------------------------------------- a new everyday key

def make_key(c: Ctx, d: dict, what: str, **extra):
    """(signer of the new key, (file, passphrase), journal). Generated, given a signer, saved, opened again with the passphrase
    typed a second time: only then may anything be signed. Started again it goes on with the same key. Until the
    key file has its name the key exists nowhere but in that process and has signed nothing, so then a new one is made."""
    path = c.at(what + ".json")
    j = read_json(path)
    if j and not os.path.isfile(j["keyFile"]):
        if (read_json(j["signer"]) or {}).get("next", 0):
            raise Stop(1, f"找不到新钥匙的文件 {j['keyFile']}，而这把钥匙已经签过东西", "把文件放回原处，再运行同一条命令")
        say(f"上次在新钥匙存盘之前中断了，它（{os.path.basename(j['signer'])}）什么都没签过，作废，重新生成一把。")
        j = None
    same_set(c, j)
    led, sg = PQ.KeyLedger(d["ledger"]), None
    if j is None:
        where = choose_set(c, d)
        word = new_secret(c, "new", "新的日常钥匙", d.get("keyFile"))
        i = 1
        while glob.glob(glob.escape(c.at("keys", f"k{i}")) + "*"):
            i += 1
        name = c.at("keys", f"k{i}")
        j = {"signer": name, "keyFile": name + ".key", **extra}
        write_json(path, j)
        if where:                                         # before the key exists: it is never without its witnesses
            write_json(name + ".witness", {"set": os.path.basename(where)})
        say(f"正在生成高度 {d['H']} 的新日常钥匙 …")
        key = T.build(T.new_key(d["H"]), name + ".tree")
        sg = recorded(PQ.Signer.new(key, name, reserve=d["reserve"], ledger=led, high_water=mark_of(d, name)))
        KF.save_key(key, name + ".key.part", word)        # under its own name only when it is whole
        os.rename(name + ".key.part", name + ".key")
        settle(c.at("keys"))
        say(f"新钥匙已加密存盘：{name}.key。现在再输入一次口令，证明能打开它。")
    for left in (2, 1, 0):
        word = secret(c, "new-again", "再输入一次新钥匙的口令")
        try:
            if sg is None:
                key = open_key(j["keyFile"], word, tree_of(c, j["signer"]))
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", PQ.RollbackUnchecked)     # not on the chain yet: nothing to compare with
                    sg = recorded(PQ.Signer(key, j["signer"], high_water=mark_of(d, j["signer"])))
            O._saved(sg, (j["keyFile"], word))
            break
        except (KF.BadKeyFile, O.Refuse):
            if not left:
                raise Stop(1, "这个口令打不开刚存的新钥匙，没有用它签任何东西", "想起口令后再运行同一条命令，会接着用同一把钥匙。"
                           "真的想不起来，加 --new-key 换一把（init 除外：删掉整个新文件夹重来）") from None
            say(f"打不开，还可以试 {left} 次")
    if "root" not in j:
        j.update(root=sg.key.root.hex(), pubSeed=sg.key.pub_seed.hex())
        write_json(path, j)
    return sg, (j["keyFile"], word), j


def can_land(was: "dict | None", s: dict) -> bool:
    """A signed recovery, but for its deadline: its backup key is still in place and its leaf not used. One that landed and was
    vetoed cannot land again; the contract takes the same new key once more, with the next leaf."""
    x = (was or {}).get("expect") or [None, -1]
    return x[0] == s["backupEpoch"] and x[1] >= s["backupNonce"]


def drop_key(c: Ctx, what: str, s: dict, live: list) -> None:
    """--new-key: only while nothing signed with the present new key can still land."""
    path = c.at(what + ".json")
    j = read_json(path)
    if not j:
        return
    root, t = j.get("root", "-"), min(t for t, _ in live)
    if root != "-" and int(root, 16) in (s["root"], s["pendingRoot"]):
        raise Stop(1, "链上已经有这把新钥匙，不能丢掉", f"{ME} status")
    if what == "rotate":                                  # also of a state that is gone
        ops = [o for o in (read_json(f) for f in glob.glob(glob.escape(c.at("keys")) + "/*.op.*")) if root in o.get("data", "") and o.get("epoch") == s["epoch"]]
    else:                                                 # a recovery does not depend on the everyday key's epoch
        ops = [o for o in [read_json(j["signer"] + ".signed.recovery")] if can_land(o, s)]
    ends = [o.get("valid_until", 0) for o in ops]
    if any(t <= e + DEAD for e in ends):
        raise Stop(1, f"用这把新钥匙签过的操作在 {when(max(ends) + DEAD)} 之前还可能上链，不能换掉它", "不加 --new-key 再运行，会接着用它；或者等到那以后")
    i = 1
    while os.path.exists(f"{path}.dropped{i}"):
        i += 1
    os.rename(path, f"{path}.dropped{i}")
    settle(c.dir)


def block_now(up: list) -> int:
    return min(ACC.word(ask(u, "eth_blockNumber", [])) for u in up)


def note_block(c: Ctx, what: str, up: list) -> None:
    """A block before the new key can be installed: its epoch begins later, so `rotate --stolen` need not read further back."""
    j = read_json(c.at(what + ".json"))
    if "block" not in j:
        write_json(c.at(what + ".json"), {**j, "block": block_now(up)})


def settled_root(c: Ctx, root: str) -> bool:
    """Two servers show this everyday key at their finalized block, none that answers shows another: no reorganisation brings the old one back."""
    def one(u):
        b = ask(u, "eth_getBlockByNumber", ["finalized", False])
        r = b and ask(u, "eth_call", [{"to": c.d["address"], "data": "0x" + F.sel("root()").hex()}, b["number"]])
        return bool(r) and r[2:].lower() == root
    got, silent = O._ask_all(c.urls, one)
    return bool(O._speaking(got, silent)) and all(v for _, v in got)


def install(c: Ctx, what: str, s: dict) -> int:
    """The chain shows the new key: bind its signer to the epoch, and only then make it the account's key here."""
    j = read_json(c.at(what + ".json"))
    lost = what == "recover" and s["backupRoot"] != our_backup(c, j)      # a thief finalized his copy: the everyday key is ours, the backup is his
    if c.d["root"] != j["root"] or c.d["signer"] != j["signer"]:
        if not settled_root(c, j["root"]):
            raise Stop(3, "链上已经是新钥匙，但还没最终确认，可能退回旧钥匙。现在还不换，这里的旧钥匙文件都留着", "过几分钟再运行同一条命令。新旧钥匙这时都先不要签")
        say("链上已经是新钥匙，也最终确认了。现在把它绑定到账户。")
        moving = getattr(c.a, "lost_backup", False)
        if lost and not moving:
            raise Stop(1, f"恢复已经生效，日常钥匙是你的，但链上的备份钥匙（{h64(s['backupRoot'])}）不是你选的那把：小偷换上了他自己的。他随时能发起恢复，拿走账户",
                       f"这个账户只能用来搬走资产。马上：{ME} finalize --lost-backup 绑定新钥匙，再 {ME} evacuate --to 安全地址。他发起恢复，新钥匙最多否决两次")
        try:
            new = new_signer_of(c, j, s)
        except SetLost as e:
            raise (replaced(c, j, s, e) if what == "recover" else Stop(1, e.why, ("不要用旧的拷贝补上。" if "缺了文件" in e.why else e.then) + f"用备份钥匙：{ME} recover，{NEW_SET}")) from None
        O.adopt(new, PQ.KeyLedger(c.d["ledger"]), c.urls, c.d["chainId"], c.d["address"], c.d["codeHash"], ask, lost_backup=moving)
        new = {**{k: j[k] for k in ("root", "pubSeed", "signer", "keyFile")}, "witness": os.path.basename(set_of(j["signer"])) or None, "seen": None, "sinceBlock": j.get("block", c.d.get("sinceBlock"))}
        if what == "recover":
            new.update(recovered=j["root"], backupIndex=-1 if lost or j["newBackup"] is None else j["newBackup"], backupPk=None if lost else j["newBackupPk"])
            if j.get("newBackupFile") and not lost:       # evict: the stolen seed has no say any more
                new.update(backupFile=j["newBackupFile"], leaked=False)
        c.save(**new)
    robbed = read_json(c.at("stolen.json"))
    for f in (what + ".json", "DO-NOT-SIGN.json", "stolen.json", "rotate.json"):      # they concerned the old key
        if os.path.exists(c.at(f)):
            os.unlink(c.at(f))
    say(f"完成：账户现在用新的日常钥匙。旧钥匙不要再用。\n还要做：（1）把 {j['keyFile']} 和 {c.path} 拷到另一个介质；"
        f"（2）监控的基准要重做，命令看 {ME} watch；（3）恢复过的，重新打印恢复卡：{ME} card"
        + ("；（4）换过见证机器的，把新的五份配对文件拷到存着旧的那份的每个 U 盘，删掉退役那台的。" if set_of(j["signer"]) else "。"))
    if lost:
        say(f"！！日常钥匙是你的，但链上的备份钥匙不是你选的那把：小偷用你原来的备份钥匙换上了他的。他随时能再发起恢复。\n"
            f"马上用新的备份种子开一个新账户，把资产全部搬过去：{ME} evacuate --to 新账户地址")
    if pending_is(c, s) == "mine":
        say(f"你自己发起的恢复还在等待，不受影响。{when(s['readyAt'])} 以后：{ME} finalize")
    elif s["pendingRoot"]:
        say(f"！！还有一个恢复在等待，不是你发起的，新钥匙也会被它换掉。马上：{ME} " + ("evacuate --to 安全地址（已经不能否决）" if s["escalated"] else f"veto --pending {h64(s['pendingRoot'])}"))
    if robbed:
        called = sorted({to for _, to, v, _ in robbed["ops"] if not v and to})
        say("小偷用旧钥匙不能再签了。他以前可能留下授权（让别的地址从这个账户拿代币），换钥匙不会取消它。"
            + ("他那几笔调用过的合约：" + "，".join(called) + "。" if called else "")
            + f"\n这个工具不能撤销授权。有授权没撤销，就把资产搬到一个新地址：{ME} evacuate --to 安全地址 --token 代币地址")
    return 0


# ---------------------------------------------------------------- open an account

def cmd_init(a) -> int:
    c = Ctx(a, need=False)
    if c.d:
        raise Stop(1, "这个文件夹里已经有一个账户", "另一个账户用另一个文件夹：--account 新文件夹")
    st = c.setup
    if st is None:
        if a.chain is None or not a.backup_file or ACC.distinct(a.rpc or []) < 2:
            raise Stop(2, "第一次运行要给 --chain、--backup-file 和两个不同运营方的 --rpc", f"{ME} init --help")
        if not 2 <= a.height <= 20 or not 0 <= a.backup_index < O.MAX_INDEX:
            raise Stop(2, f"--height 是 2 到 20，--backup-index 是 0 到 {O.MAX_INDEX - 1}", f"{ME} init --help")
        if re.search(r"Mobile Documents|CloudStorage|Dropbox|OneDrive|Google Drive|iCloud", os.path.realpath(c.dir)):
            raise Stop(1, "这个文件夹会被自动同步，签名状态不能放在这里", "用 --account 选本机硬盘上不同步的文件夹")
        if os.path.isdir(c.dir) and set(os.listdir(c.dir)) - {".lock", ".DS_Store"}:
            raise Stop(1, f"{c.dir} 里已经有别的东西", "用 --account 选一个新的空文件夹")
        if a.witness:                                     # before the folder is made
            W.check_five([W.load(p) for p in a.witness])
    else:                                                 # started before: what was typed then counts, so say so when it is not the same now
        full = lambda p: os.path.abspath(os.path.expanduser(p))  # noqa: E731
        now = [("--chain", a.chain, st["chainId"]), ("--rpc", a.rpc, st["rpcs"]), ("--backup-file", a.backup_file and full(a.backup_file), st["backupFile"]),
               ("--height", a.height if a.height != 12 else None, st["H"]), ("--backup-index", a.backup_index or None, st["backupIndex"]),
               ("--witness", a.witness and [full(p) for p in a.witness], st.get("witnesses"))]
        bad = [f"{k}（上次是 {'没有写' if old is None else ' '.join(map(str, old)) if isinstance(old, list) else old}）" for k, new, old in now if new and new != old]
        if bad:
            raise Stop(2, f"{c.dir} 里已经开始建一个账户，上次写的和这次不同：" + "；".join(bad) + "。这次什么都没改",
                       f"想用上次的：直接运行 {ME} init，后面什么都不写。想用这次的：--account 换一个新的空文件夹，从头再来")
    usb = os.path.dirname(st["backupFile"] if st else os.path.abspath(os.path.expanduser(a.backup_file)))
    if "backupPk" not in (st or {}) and not os.path.isdir(usb):          # before a key is made, and before setup.json keeps this path
        raise Stop(1, f"没有文件夹 {usb}", "插上介质，或者先建好文件夹，再运行同一条命令")
    os.makedirs(c.at("keys"), mode=0o700, exist_ok=True)
    os.chmod(c.dir, 0o700)
    c.lock()
    for f in (doctor.packages, doctor.openssl, lambda: doctor.state_dir(c.dir)):
        got, text = f()
        if got != doctor.OK:
            raise Stop(1, f"这台电脑还没准备好：{text}", "装好以后再运行；全面检查用 python3 scripts/doctor.py")
    if st is None:
        st = {"chainId": a.chain, "rpcs": a.rpc, "H": a.height, "reserve": PQ.RESERVE, "backupFile": os.path.abspath(os.path.expanduser(a.backup_file)),
              "backupIndex": a.backup_index, "ledger": c.at("ledger"), "mark": c.at("mark"), "home": os.path.realpath(c.dir)}
        if a.witness:
            st["witnesses"] = [os.path.abspath(os.path.expanduser(p)) for p in a.witness]
        write_json(c.at("setup.json"), st)
        c.setup, c.cid = st, a.chain
    if "root" not in st:
        for k, kind in (("ledger", PQ.KeyLedger), ("mark", PQ.FileHighWater)):
            if not os.path.exists(st[k]):
                kind.create(st[k])
        _, _, j = make_key(c, st, "init")
        st.update({k: j[k] for k in ("root", "pubSeed", "signer", "keyFile")}, witness=os.path.basename(set_of(j["signer"])) or None, markInode=os.stat(st["mark"]).st_ino)
        write_json(c.at("setup.json"), st)
    if "backupPk" not in st:
        seed = open_seed(c, st["backupFile"]) if os.path.exists(st["backupFile"]) else new_seed(c, st["backupFile"])
        st["backupPk"] = B.derive(seed, st["backupIndex"])[1].hex()
        write_json(c.at("setup.json"), st)
    if os.path.exists(c.at("init.json")):
        os.unlink(c.at("init.json"))
    if os.stat(st["backupFile"]).st_dev == os.stat(c.dir).st_dev:
        say("注意：备份种子文件和日常钥匙在同一块盘上。把它移到 U 盘之类的介质，离线保存，这台电脑上不要留。")
    say(f"钥匙都建好了，也都读回来核对过。\n日常钥匙  {st['keyFile']}（请再拷一份到别的介质）\n备份种子  {st['backupFile']}，序号 {st['backupIndex']}\n"
        f"以后要记住：{RESTORED}。\n下一步：{ME} deploy-data")
    return 0


def open_seed(c: Ctx, path: str) -> bytes:
    if not path or not os.path.isfile(path):
        raise Stop(1, f"找不到备份种子文件 {path}", "插上存放它的介质，用 --backup-file 指出位置")
    if c.seed and c.seed[0] == path:                      # asked for once in a run
        return c.seed[1]
    c.seed = path, unlock(c, "backup", "备份种子文件的口令", path, lambda w: KF.open_backup(path, w), LOST_BACKUP)[0]
    return c.seed[1]


def new_seed(c: Ctx, path: str) -> bytes:
    if os.path.exists(path):
        raise Stop(1, f"{path} 已经存在，可能是另一个种子的唯一一份", "换一个文件名")
    if not os.path.isdir(os.path.dirname(path)):
        raise Stop(1, f"没有文件夹 {os.path.dirname(path)}", "插上介质，或者先建好文件夹")
    word = new_secret(c, "backup", "备份种子（和日常钥匙的口令要不同）")
    seed, part = os.urandom(32), path + ".part"
    if os.path.exists(part):                              # from an interrupted call: that seed was never used
        os.unlink(part)
    KF.save_backup(seed, part, word)
    try:
        for left in (2, 1, 0):
            try:
                again = KF.open_backup(part, secret(c, "backup-again", "再输入一次备份种子的口令"))
                break
            except KF.BadKeyFile:
                if not left:
                    raise Stop(1, "两次口令对不上，这个种子没有用过，已经丢掉", "再运行一次") from None
                say(f"打不开，还可以试 {left} 次")
        if again != seed:
            raise Stop(1, "读回来的种子不对，已经丢掉", "换一个介质再运行")
        os.rename(part, path)
        settle(os.path.dirname(path))
    finally:
        if os.path.exists(part):
            os.unlink(part)
    return seed


def cmd_backup(a) -> int:
    c = Ctx(a, need=False)
    path = os.path.abspath(os.path.expanduser(a.backup_file or (c.d or c.setup or {}).get("backupFile") or ""))
    if a.what == "new":
        if not a.backup_file:
            raise Stop(2, "用 --backup-file 指出新种子放在哪里", f"{ME} backup --help")
        new_seed(c, path)
        say(f"新的备份种子已存盘，也读回来核对过：{path}\n它还不属于任何账户。用它开新账户：{ME} init --backup-file {shlex.quote(path)} …")
        return 0
    if not (c.d or c.setup):
        raise Stop(1, "没有账户可以对照", "用 --account 指出账户文件夹")
    if a.what == "leaked":
        if not c.d:
            raise Stop(1, "这个账户还没有验收", "不要用这个种子：删掉这个文件夹，用新种子重新 init")
        c.lock()
        leak(c)
        say(f"记下了：这个账户的备份种子泄露过。{ME} status 会一直提醒，直到不再用这个账户。\n下一步：{NEW_SEED}")
        return 0
    seed = open_seed(c, path)
    if c.d is None:
        good = B.derive(seed, c.setup["backupIndex"])[1].hex() == c.setup.get("backupPk")
    else:
        s, _, _ = see(c)
        if not s["backupRoot"]:
            raise Stop(1, "这个账户在链上没有备份钥匙", "尽快搬到一个有备份钥匙的新账户")
        good = c.d["backupIndex"] >= 0 and backup_root(c, B.derive(seed, c.d["backupIndex"])[1]) == s["backupRoot"]
    for f, x in [] if good else others(c):
        if x.get("backupPk") and x.get("backupIndex", -1) >= 0 and B.derive(seed, x["backupIndex"])[1].hex() == x["backupPk"]:
            raise Stop(1, f"文件能打开，它是另一个账户 {x.get('address') or '（还没验收）'} 的备份种子，不是这个账户的", f"核对那个账户：{ME} backup check --account {shlex.quote(f)} --backup-file {shlex.quote(path)}")
    if not good:
        raise Stop(1, "文件能打开，但它不是这个账户的备份种子（或者序号变了）", "找另一份种子文件；找不到就趁日常钥匙还在，搬到新账户")
    say("好的：文件能打开，口令对，就是这个账户的备份种子。")
    return 0


def backup_root(c: Ctx, pk: bytes) -> int:
    return int.from_bytes(R.backup_root(c.d["verifier"], pk), "big")


def cmd_deploy(a) -> int:
    c = Ctx(a, need=False)
    st = c.setup
    if c.d or not st or "backupPk" not in st:
        raise Stop(1, "这里没有等待部署的新账户", "先 init（没做完就再运行一次）")
    got, text = doctor.build()
    if got != doctor.OK:
        raise Stop(1, f"合约的编译结果不能用：{text}", "运行 forge build")
    if not a.verifier:
        f = out_file(c, "verifier.create", ACC.artifact(O.VERIFIER)[0])
        say(f"账户要用一个验证备份钥匙的合约（SLH-DSA）。这条链上还没有的话，先部署它：\n"
            f"cast send --rpc-url {rpc_text(c)} --account 你的付款账户名 --create \"$(cat {shlex.quote(f)})\"\n"
            f"再运行：{ME} deploy-data --delay-days 30 --verifier 得到的合约地址\n已经有地址也可以直接用，验收时会核对它的代码。")
        return 0
    O.check_address(a.verifier, "the verifier")
    if a.delay_days is None:
        raise Stop(2, "用 --delay-days 给出恢复的等待期（3 到 90 天）。部署后不能改", "它要比你最长一次离开签名电脑的时间再多一周；拿不准就用 30")
    key = types.SimpleNamespace(root=bytes.fromhex(st["root"]), pub_seed=bytes.fromhex(st["pubSeed"]), h=st["H"])
    if a.delay_days * 86400 < O.SHORT_DELAY:
        say(f"注意：等待期只有 {a.delay_days} 天，以后不能改。小偷发起恢复后，你要在这么短的时间里发现并否决。建议 {O.SHORT_DELAY // 86400} 天以上。")
    say(f"等待期是 {a.delay_days} 天。最多否决两次：第三次发起的恢复要等 3 倍时间（{3 * a.delay_days} 天），谁也挡不住，只能在到期前把资产搬走。")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)      # the same warning, said above
        data, exp = O.deployment(st["chainId"], key, bytes.fromhex(st["backupPk"]), a.verifier, a.delay_days * 86400)
    write_json(c.at("expected.json"), exp)
    f = out_file(c, "account.create", data)
    say(f"部署数据：{f}\n应有的内容：{c.at('expected.json')}\n哪个有币的普通地址都能部署：\n"
        f"cast send --rpc-url {rpc_text(c)} --account 你的付款账户名 --create \"$(cat {shlex.quote(f)})\"\n"
        f"等几分钟，再运行：{ME} accept 合约地址 交易哈希\n验收通过之前，不要往这个地址转任何东西。")
    return 0


def deployed_at(c: Ctx) -> int:
    got, _ = O._ask_all(c.urls, lambda u: ask(u, "eth_getTransactionReceipt", [c.d["deployTx"]]))
    if ACC.distinct([u for u, x in got if x]) < 2:
        raise Stop(3, "两个 RPC 没有都给出部署交易，不知道从哪个区块查起", "过一分钟再运行，或者用 --rpc 换上别的")
    return min(ACC.word(x["blockNumber"]) for _, x in got if x)


def cmd_accept(a) -> int:
    c = Ctx(a, need=False)
    st, exp = c.setup, read_json(c.at("expected.json"))
    if c.d or not st or not exp:
        raise Stop(1, "这个账户已经验收过了" if c.d else "这里没有等待验收的账户", f"{ME} status" if c.d else "先 init，再 deploy-data")
    c.used()
    c.lock()
    O.check_address(a.address, "the account")
    for x in (a.safe, a.sender):
        x and O.check_address(x)
    hash_of(a.tx)
    say("验收：两个 RPC 都要回答，还会用备份钥匙做一次演练（签名不发出，也不保存）。大约一分钟。")
    d = {"format": FORMAT, **{k: st[k] for k in ("chainId", "rpcs", "backupIndex", "reserve", "root", "pubSeed", "H", "signer", "keyFile", "ledger", "mark",
         "markInode", "home", "backupFile", "backupPk")}, "address": a.address, "verifier": exp["backup"]["verifier"], "recoveryDelay": exp["recoveryDelay"],
         "witness": st.get("witness"), "deployTx": a.tx, "safeAddress": a.safe, "sender": a.sender}
    seed = open_seed(c, os.path.abspath(os.path.expanduser(a.backup_file or st["backupFile"])))
    try:
        d["codeHash"] = O.accept(exp, a.address, a.tx, seed, st["backupIndex"], c.urls, ask)
    except O.Refuse as e:
        text, zhs = clean(e, 2000), []
        for u in c.urls:                                  # the reasons name the RPC in full, and its path may hold an access key
            text = text.replace(u, O._name(u))
        for en, zh in (("the deployment is not final yet: wait and run again", "部署还没最终确认"), ("does not have the deployment", "还查不到这笔部署"),
                       ("the EntryPoint is not the genuine ERC-4337 v0.7 one: it could take the coins with no signature", "这条链上的 EntryPoint 不是真的 ERC-4337 v0.7，它可以不用签名就拿走币")):
            zhs.append((en, zh))
        wait = all("not final yet" in x or "could not finish" in x or "does not have the deployment" in x for x in text.split("; "))
        for en, zh in zhs:
            text = text.replace(en, zh)
        raise Stop(3 if wait else 1, f"验收没有通过，不要往里转任何东西：{text}", "等几分钟再运行同一条命令" if wait else "原因不清楚就不要用这个账户，重新部署") from None
    c.d = d
    guard(c)
    s, _, _ = O._look(c.urls, a.address, ask)
    O.adopt(everyday(c, s), PQ.KeyLedger(d["ledger"]), c.urls, d["chainId"], a.address, d["codeHash"], ask)
    c.d["sinceBlock"] = deployed_at(c)
    c.save()
    say(f"验收通过，日常钥匙已绑定。\n把 {c.path} 和 {d['keyFile']} 拷到另一个介质，其他文件不要拷。\n"
        "  account.json：整台电脑没了时，和备份种子一起用来恢复。\n  .key 文件：只在这个文件夹完好、单单这个文件丢了或坏了时放回原处；换了电脑，它不能签名。")
    if not a.account and not os.environ.get(ENV):
        say(f"这个账户在默认位置，告警里的命令在新开的终端里能用。{CD}")
    else:
        say(f"重要：它不在默认位置。告警里的 veto 命令要能直接用，请把这一行加进 ~/.zshrc（或 ~/.bashrc）：\nexport {ENV}={shlex.quote(c.path)}\n用告警里的命令时，{CD}")
    say(f"接下来：{ME} watch（监控，一定要装），{ME} card（打印恢复卡），{ME} drill（演练）。")
    return 0


# ---------------------------------------------------------------- every day

def cmd_status(a) -> int:
    c = Ctx(a)
    s, live, up = see(c)
    d, t = c.d, max(t for t, _ in live)
    say(f"账户 {d['address']}（链 {d['chainId']}），余额 {coins(min(b for _, b in live))} 币。{len(up)} 个 RPC 说法一致。")
    if len(up) < len(c.urls):
        say("没有回答的 RPC：" + "，".join(O._name(u) for u in c.urls if u not in up))
    st, then, wrong = read_json(d.get("signer") or ""), [], 0
    mine = O.b32(s["root"]).hex() == d["root"]
    gone, behind = last_of(c), False
    if gone and mine:
        wrong = 1
        over = last_over(c, s, t)
        say("！！日常钥匙按失窃处理：" + ("最后一次换钥匙已经不能上链。" if over else "最后一次换钥匙已经开始，这把钥匙不再签别的。"))
        then.append(ONLY_BACKUP if over else f"{ME} rotate --stolen，给出同一份数据；发出以后 {ME} landed 交易哈希")
    elif st and mine:
        if not in_place(c) and not read_json(c.at("DO-NOT-SIGN.json")):
            wrong = 1
            say("！！这个文件夹不在原来的位置，或者里面的文件是恢复、拷贝来的：日常钥匙在这里不能照常签名。")
            then.append(f"{ME} restored，看属于哪种情况")
        cap = (1 << d["H"]) - st["reserve"]
        say(f"日常钥匙：第 {s['epoch']} 期，普通叶子用了 {min(st['next'], cap)} / {cap} 片" + ("。只剩保留叶子" + ("" if read_json(c.at("DO-NOT-SIGN.json")) else "，尽快 rotate") if st["next"] >= cap or st["mode"] == "recovery" else ""))
        if st["next"] < s["nonce"] and st["mode"] == "normal":
            wrong, behind = 1, True
            say("！！" + BEHIND[0] + "。")
            then.append(BEHIND[1])
        elif (last := (st["used"].get(str(s["nonce"] - 1)) or {})) and last.get("purpose") != "pop" and d.get("seen") != [s["epoch"], s["nonce"] - 1]:
            then.append(f"叶子 {s['nonce'] - 1} 在链上用掉了，这里还没确认是不是你那笔：{ME} landed 交易哈希。你没有发过它，就是别人用了你的钥匙：{ME} rotate --stolen")
        elif st["next"] * 10 >= cap * 8:
            then.append(f"叶子快用完了：{ME} rotate")
    elif not mine and not any((read_json(c.at(w + ".json")) or {}).get("root") == O.b32(s["root"]).hex() for w in ("rotate", "recover")):
        wrong = 1
        same = d["backupIndex"] >= 0 and d.get("backupPk") and s["backupRoot"] == backup_root(c, bytes.fromhex(d["backupPk"]))
        say("！！链上的日常钥匙不是这个文件夹记录的那把。只有两种可能：\n  （1）你自己在别的文件夹或别的电脑上换过钥匙、做过恢复：用那一个，这个文件夹不要再用。\n"
            "  （2）不是你做的：账户已经被别人接管。")
        then.append("是你自己做的：到那个文件夹去运行，这里不用管")
        if s["backupRoot"]:
            then.append(f"是你自己恢复的，而那个文件夹没了：在这里再恢复一次，{ME} recover --backup-file 种子文件 --new-backup 比那次再大一的序号")
        then.append(f"不是你做的：备份钥匙还是你的，马上 {ME} recover" if same else "不是你做的：备份钥匙也换了，这个工具拿不回来。马上通知别人不要再往这个地址付款；你的其他账户要是用同一个种子，也赶快搬走")
    elif not mine:
        say("链上已经是新的日常钥匙。")
    elif d.get("signer"):
        then.append(f"签名状态文件不见了：{ME} restored")
    else:
        say("这个文件夹里没有日常钥匙。")
    wrong = max(wrong, witnesses(c, then))
    known = d["backupIndex"] >= 0 and d.get("backupPk") and s["backupRoot"] == backup_root(c, bytes.fromhex(d["backupPk"]))
    if s["backupRoot"] and mine and not known:
        wrong = 1
        say("！！备份钥匙：链上的那把不是这个文件夹记录的。不是你换的，就在小偷手里，他随时能发起恢复。")
        then.append(NEW_SEED)
    else:
        say("备份钥匙：" + (f"序号 {d['backupIndex']}" if s["backupRoot"] else "没有。日常钥匙丢了就没有任何办法"))
    for leaf, op in history(d.get("signer")).items():
        if leaf >= s["nonce"] and mine:
            say(f"叶子 {leaf} 签过、没看到上链：{tell(c, op)}" + ("" if not op else f"。{'已过期' if op.valid_until < t else '到 ' + when(op.valid_until) + ' 前有效'}"))
    if d.get("sender"):
        try:
            if not ACC.word(ask(up[0], "eth_getBalance", [d["sender"], "latest"])):
                say(f"付款地址 {d['sender']} 没有币：出事时会发不出交易，先存一点。")
        except Exception:  # noqa: BLE001                 only a convenience
            pass
    if s["vetoes"] and not s["pendingRoot"] and mine:
        wrong = 1
        if foreign_vetoes(c, s):
            say(f"！！有人用备份钥匙发起过恢复，已经否决了 {s['vetoes']} 次。备份钥匙在别人手里，他还会再来；" + ("下一次就不能否决了。" if s["vetoes"] >= 2 else "第三次就不能否决了。"))
            then.append(NEW_SEED)
        else:
            say("！！你发起的恢复上过链，后来被否决了。能否决的只有日常钥匙：不是你自己否决的，就是它被偷了。")
    if d.get("leaked") and mine and s["backupRoot"] and known and not (pending_is(c, s) == "mine" and read_json(c.at("recover.json")).get("newBackupFile")):
        wrong = 1
        say("！！记录过备份种子泄露，而现在的备份钥匙还是那个种子的：换序号、做过恢复都没有用，拿着种子的人能算出每一个序号。")
        if NEW_SEED not in then:
            then.append(NEW_SEED)
    if s["pendingRoot"]:
        kind = pending_is(c, s)
        own = kind == "mine"
        left = s["readyAt"] - t
        say(("你自己发起的恢复正在等待" if own else "！！有人用备份钥匙发起了恢复，不是在这个文件夹里发起的" + (f"。{ALIEN[kind]}" if kind in ALIEN else "")) + f"：新根 {h64(s['pendingRoot'])}，"
            + (f"{span(left)}后（{when(s['readyAt'])}）可以生效" if left > 0 else "现在谁都可以让它生效"))
        wrong = wrong if own else 1
        if (gone or behind) and mine:
            then.append(f"你自己的恢复等期满：{ME} finalize" if own else "等待中的恢复不是你的话，换好日常钥匙以后，马上用新钥匙否决它，不能否决就搬走资产")
        elif own:
            then.insert(0, f"{ME} finalize" if left <= 0 else f"{when(s['readyAt'])} 以后运行：{ME} finalize")
        elif not mine or not d.get("signer"):
            then.insert(0, theft(c, s).then)
        elif not any(TICKS in x for x in then):           # with too few witnesses each of these would be refused: witnesses() has said it
            then.insert(0, ("" if kind in ALIEN else "不是你就") + f"马上：{act(s)}")
    for what in ("rotate", "recover"):
        j = read_json(c.at(what + ".json"))
        if j and (what == "rotate" or not s["pendingRoot"]) and not (what == "rotate" and (gone or behind) and mine):
            on = j.get("root") == O.b32(s["root"]).hex()
            then.insert(0 if on else len(then), (f"{what} 已在链上生效，还差绑定新钥匙：" if on else f"有一次 {what} 没做完，再运行会接着用同一把新钥匙：")
                        + f"{ME} {'finalize' if on and what == 'recover' else what if not j.get('newBackupFile') else 'evict --new-seed ' + shlex.quote(j['newBackupFile'])}")
    mark = read_json(c.at("DO-NOT-SIGN.json"))
    if mark:                                              # nothing that needs this everyday key: it would be refused
        then = [x for x in then if x.endswith((f"{ME} finalize", f"{ME} recover"))]
        if not mine and any(x.endswith(f"{ME} finalize") for x in then):      # done here: only the binding is left
            pass
        elif not mine:                                    # most likely the recovery it was told to do, done in another folder
            then = [x for x in then if not x.endswith(f"{ME} recover")] + ["链上已经换了钥匙。你在别的文件夹做过恢复，就只用那个文件夹，加 --account 指出它；这里什么都不要做。那个文件夹也没了：在这里再恢复一次，recover 加 --new-backup，写比那次再大一的序号。没有做过，才是别人换的：用备份钥匙恢复"]
        else:
            then.append(f"这个文件夹标为第 {mark.get('case')} 种情况，日常钥匙不能照常签名：" + {1: "删掉这个副本，用原来那台", 2: f"{ME} rotate --from-reserve"
                    + (f" --pending {h64(s['pendingRoot'])}" if s["pendingRoot"] and not s["escalated"] else "")}.get(mark.get("case"), f"用备份钥匙，{ME} recover"))
    say("下一步：" + ("\n  ".join([""] + then) if then else "没有要做的事。（这里不打开钥匙；钥匙文件和签名记录是否完好，运行 drill 才知道）"))
    return wrong


def token_info(c: Ctx, token: str, up: list):
    """(decimals, the account's balance), as every server that answers says."""
    O.check_address(token, "the token")
    if any(ask(u, "eth_getCode", [token, "latest"]) in ("0x", None) for u in up):
        raise Stop(1, f"{token} 这个地址上没有合约", "核对代币地址，也核对是不是这条链")
    read = lambda data: {ACC.word(ask(u, "eth_call", [{"to": token, "data": "0x" + data.hex()}, "latest"])) for u in up}  # noqa: E731
    try:
        dec, bal = read(F.sel("decimals()")), read(F.sel("balanceOf(address)") + encode(["address"], [c.d["address"]]))
    except (RuntimeError, ValueError):
        raise Stop(1, f"{token} 不像一个代币", "核对代币地址。电路这样的 NFT 用 --nft 合约:编号，晶体管这样的 ERC-1155 用 --erc1155 合约:编号") from None
    if len(dec) != 1 or len(bal) != 1 or max(dec) > 36:
        raise Stop(3, f"RPC 对代币 {token} 的说法不同", "等一分钟再试")
    return dec.pop(), bal.pop()


def send_token(token: str, to: str, n: int):
    return token, 0, O.TOKEN[0] + encode(["address", "uint256"], [to, n])


def listed(a) -> list:
    """[(kind, contract, id)] from --nft and --erc1155, each once. A mistake in the writing stops before anything is signed."""
    out = {}
    for kind, opt, texts in ("nft", "--nft", a.nft), ("erc1155", "--erc1155", a.erc1155):
        for text in texts or []:
            m = re.fullmatch(r"([^:]+):([0-9]{1,78}(?:,[0-9]{1,78})*)", text)
            if not m or max(ids := [int(x) for x in m[2].split(",")]) >> 256:
                raise Stop(2, f"{opt} {clean(text, 100)!r} 写得不对", f"写成 {opt} 0x合约地址:编号，几个编号用逗号隔开，中间没有空格")
            O.check_address(m[1], "the contract")
            for i in ids:
                out.setdefault((kind, m[1].lower(), i), (kind, m[1], i))
    return list(out.values())


def holding(c: Ctx, kind: str, at: str, i: int, up: list) -> tuple:
    """(how many of `i` the account holds, the owner of an ERC-721), as every server that answers says."""
    me, got = c.d["address"].lower(), set()
    if at.lower() == me or any(ask(u, "eth_getCode", [at, "latest"]) in ("0x", None) for u in up):
        raise Stop(1, f"{at} " + ("就是这个账户自己，不是 NFT 合约" if at.lower() == me else "这个地址上没有合约"), "核对合约地址，也核对是不是这条链")
    data = F.sel("ownerOf(uint256)") + encode(["uint256"], [i]) if kind == "nft" else F.sel("balanceOf(address,uint256)") + encode(["address", "uint256"], [me, i])
    for u in up:
        r, no = O._ask(ask, u, "eth_call", [{"to": at, "data": "0x" + data.hex()}, "latest"])
        ok = not no and isinstance(r, str) and len(ACC.hx(r)) == 32 and not (kind == "nft" and ACC.word(r) >> 160)
        got.add(ACC.word(r) if ok else None)
    if len(got) != 1:
        raise Stop(3, f"RPC 对 {at} 编号 {i} 的说法不同", "等一分钟再试")
    x = got.pop()
    if x is None:
        raise Stop(1, f"{at} 里查不到编号 {i}：没有这个编号，或者它不是 " + ("ERC-721" if kind == "nft" else "ERC-1155") + " 合约", "核对合约地址和编号；电路用 --nft，晶体管用 --erc1155")
    return (int(x == int(me, 16)), f"0x{x:040x}") if kind == "nft" else (x, None)


def cmd_pay(a) -> int:
    c = Ctx(a)
    c.lock()
    O.check_address(a.to)
    items = listed(a)
    if len(items) + bool(a.token) > 1:
        raise Stop(2, "pay 一次只转一样：一种代币，或者一个编号", "一个一个转；要全部搬走就用 evacuate")
    guard(c)
    s, live, up = see(c)
    if a.to.lower() == c.d["address"].lower():
        raise Stop(1, "收款地址就是这个账户自己", "核对收款地址")
    if a.token:
        dec, bal = token_info(c, a.token, up)
        n = amount(a.amount, dec)
        if bal < n:
            raise Stop(1, f"代币余额只有 {coins(bal, dec)}", "改小金额")
        one, text = send_token(a.token, a.to, n), f"付 {coins(n, dec)} 个代币（合约 {a.token}，{dec} 位小数）给 {a.to}"
    elif items:
        [(kind, at, i)], n = items, amount(a.amount, 0)
        if kind == "nft" and n != 1:
            raise Stop(2, "NFT 一个编号只有 1 个", "金额写 1")
        have, owner = holding(c, kind, at, i, up)
        if have < n:
            raise Stop(1, f"{at} 编号 {i} " + (f"不在这个账户里，现在的主人是 {owner}" if owner else f"账户里只有 {have} 个"), "核对合约、编号和数量")
        one, text = send_nft(kind, at, c.d["address"], a.to, i, n), f"转 {thing(kind, at, i, n)}" + ("" if owner else f"（账户里有 {have} 个）") + f"，给 {a.to}"
    else:
        n = amount(a.amount)
        one, text = (a.to, n, b""), f"付 {coins(n)} 币给 {a.to}（账户里有 {coins(min(b for _, b in live))} 币）"
    what = [text] + ([f"代替叶子 {a.replaces} 签过的那笔，两笔最多成一笔"] if a.replaces is not None else []) \
        + (["以前签过、还没上链的也都算数，可能各付一次"] if a.also else [])
    precheck(c, s, live, up, minutes=a.minutes, pending=O._root(a.pending or 0), calls=[one], a=a)
    confirm(c, s, what, a.minutes)
    x = O.prepare(everyday(c, s), up, c.d["chainId"], c.d["address"], c.d["codeHash"], [one], now=now(), ttl=a.minutes * 60,
                  pending=a.pending or 0, replaces=a.replaces, also=a.also, rpc=steady())
    return handout(c, x, up, True)


def cmd_resend(a) -> int:
    c = Ctx(a)
    c.lock()
    s, live, up = see(c)
    if a.leaf == "recovery":
        return cmd_recover(argparse.Namespace(**{**vars(a), "source": None, "address": None, "new_backup": None, "no_backup": False, "new_key": False, "backup_file": None}), c)
    if a.leaf is not None and not a.leaf.isdecimal():
        raise Stop(2, "LEAF 是叶子号，或者 recovery", f"{ME} resend --help")
    opened = {x: op for x, op in history(c.d.get("signer")).items() if x >= s["nonce"]}
    leaf = int(a.leaf) if a.leaf is not None else max(opened, default=None)
    if leaf is None:
        raise Stop(1, "没有签过、还没上链的操作", f"{ME} status")
    if leaf not in opened:
        raise Stop(1, f"叶子 {leaf} 没有签过东西，或者它（或更后面的一片）已经上链", f"有交易哈希就问 {ME} landed 交易哈希")
    op = opened[leaf]
    if op and op.valid_until < max(t for t, _ in live):
        raise Stop(1, f"叶子 {leaf} 签的（{tell(c, op)}）已经过期，发了也没用", f"还要做就重签，代替它：pay 加 --replaces {leaf}；veto、rotate 加 --again")
    say(f"叶子 {leaf}：{tell(c, op)}")
    return handout(c, fetch(everyday(c, s, reserve=True), leaf), up)      # the same bytes again: no leaf is used


def hash_of(tx: str) -> str:
    if not re.fullmatch("0x[0-9a-fA-F]{64}", tx):
        raise Stop(2, "交易哈希是 0x 加 64 个十六进制字符", "从 cast 的输出里拷 transactionHash")
    return tx


def stored(c: Ctx) -> list:
    """What this folder signed, newest first. Without the key its MAC cannot be checked: good for asking, not for sending."""
    out = []
    for f in sorted(glob.glob(glob.escape(c.at("keys")) + "/*.signed.*"), key=os.path.getmtime, reverse=True):
        d = read_json(f)
        if "plan" in d:                                   # cut off while it signed: nobody has these bytes, `resend` finishes them
            continue
        try:
            d.pop("mac")
            out.append((f, O.Signed(**{**d, "data": bytes.fromhex(d["data"])})))
        except (KeyError, TypeError, ValueError):
            say(f"注意：{f} 坏了，跳过")
    return out


def events(c: Ctx, tx: str) -> dict:
    """{(kind, first, second number): the servers that show it} for this account's operations in the transaction."""
    out = {}
    for u in c.urls:
        try:
            for g in (ask(u, "eth_getTransactionReceipt", [tx]) or {}).get("logs", []):
                if g["address"].lower() == c.d["address"].lower() and g["topics"][0] in (O.EXECUTED, O.INITIATED):
                    out.setdefault(("direct" if g["topics"][0] == O.EXECUTED else "recovery", *map(ACC.word, g["topics"][1:3])), []).append(u)
        except (RuntimeError, LookupError, TypeError, ValueError, AttributeError, *O.SILENT):
            continue
    return out


def mark_own(c: Ctx, s: dict) -> None:
    """This folder has seen its own recovery pending, with both roots: if it is vetoed later, it was that one."""
    if pending_is(c, s) == "mine":
        j = read_json(c.at("recover.json"))
        write_json(c.at("recover.json"), {**j, "pending": sorted({*(j.get("pending") or []), s["readyAt"]})})


def cmd_landed(a) -> int:
    c = Ctx(a)
    c.lock()
    tx, files = hash_of(a.tx), stored(c)
    s, live, up = see(c)
    j = read_json(c.at("recover.json"))
    if j and j.get("root") == O.b32(s["root"]).hex():
        return install(c, "recover", s)
    seen = events(c, tx)
    hit = [(f, x) for f, x in files if x.account.lower() == c.d["address"].lower() and (x.kind, *x.expect[:2]) in seen]
    if not hit and any(ACC.distinct(us) >= 2 for us in seen.values()):      # one server alone could invent it
        raise Stop(1, "这笔交易里有这个账户的操作，但不是这个文件夹签的。要是别处也没有你自己签的，就是别人也有你的钥匙", f"马上：{ME} rotate --stolen，它把这样的操作逐条列给你看"
                   if any(k[0] == "direct" for k in seen) and in_place(c) and O.b32(s["root"]).hex() == c.d["root"] else f"{ME} status")
    if not (hit or files):
        raise Stop(1, "这个文件夹还没有签过东西", "核对 --account")
    hit.sort(key=lambda y: y[1].kind != "direct")         # one operation may carry a recovery inside: ask about the operation
    f, x = (hit or files)[0]
    op = op_at(f.rsplit(".signed.", 1)[0], x.leaf, (read_json(f.rsplit(".signed.", 1)[0]) or {}).get("used", {}).get(str(x.leaf), {}).get("digest")) \
        if x.leaf is not None else None
    if x.kind == "recovery" and pending_is(c, s) not in ("none", "mine"):
        raise theft(c, s)
    final = f.rsplit(".signed.", 1)[0].endswith(O.LAST)   # the last message of a stolen key
    what = "发起恢复" if x.kind == "recovery" else f"叶子 {x.leaf}：" + ("最后一次换钥匙" if final else tell(c, op))
    try:
        got = O.landed(x, tx, c.urls, ask)
    except O.Refuse:
        raise
    except (LookupError, TypeError, ValueError, AttributeError):       # a receipt that is none: owner_v6.py does not say whose
        raise Stop(3, "有一个 RPC 的回答不像样，说不准", "过一分钟再问。还是这样，就用 --rpc 只列出另外的（至少两个不同运营方），一个一个换着试") from None
    base = got.split(",")[0]
    if final and (base == "FAILED INSIDE" and not got.endswith("not final yet") or base == "not in this transaction"):
        if base == "FAILED INSIDE" or last_over(c, s, min(t for t, _ in live)):
            raise Stop(1, "最后一次换钥匙没有成，也不能再签：" + ("那片叶子在链上已经用掉了，小偷同样不能再签" if s["nonce"] >> c.d["H"] else "它过期了"), ONLY_BACKUP)
        raise Stop(3, "这笔交易里没有最后那次换钥匙：交易回退了，或者哈希不对", f"同一份还能发，手续费给高一点，也可以换一个 RPC 发：{ME} rotate --stolen")
    if base == "not in this transaction" and x.kind == "direct" and x.epoch == s["epoch"] and x.leaf < s["nonce"] and O.b32(s["root"]).hex() == c.d["root"]:
        if c.d.get("seen") == [x.epoch, x.leaf]:
            say(f"这笔交易里没有这个操作（{what}）。它以前已经确认上链了，用的是另一笔交易。\n下一步：核对哈希。不用再发。")
            return 1
        say(f"这笔交易里没有这个操作（{what}），而链上已经用到第 {s['nonce'] - 1} 片叶子，它不会再上链了。\n"
            f"下一步：要是它在你的另一笔交易里，或者你自己后来签的一笔先上了链，就没有事，还要付就重新签。都不是，就是别人用了你的钥匙：{ME} rotate --stolen，它会到链上逐条核对。")
        return 1
    if not final and not hit and sum(1 for k in history(c.d.get("signer")) if k >= s["nonce"]) > 1 and base in ("waiting", "not in this transaction"):
        say("说不准：这笔交易里看不到这个账户的操作，而你有好几笔签过、没看到上链的。交易可能还没进区块、已经回退，或者哈希不对。\n"
            f"下一步：过一分钟再问；还是这样就看 {ME} status，找到是哪片叶子，再 {ME} resend 叶子号。不要另签一笔。")
        return 3
    if got == "waiting":
        say(f"还不知道：RPC 查不到这笔交易，或说法不同（{what}）。\n下一步：过一分钟再问同一条命令。{when(x.valid_until)} 之前不要另签一笔。")
        return 3
    if base == "not in this transaction":
        dead = x.valid_until < min(t for t, _ in live)
        say(f"这笔交易里没有这个操作（{what}）：交易回退了，或者哈希不对。" + (f"这个操作已经过期，不会再上链，这件事到此为止，什么都没付。\n下一步：还要做就重签" + (f"，加 --replaces {x.leaf}（veto、rotate 加 --again）。"
            if x.leaf is not None else "：再运行 recover。") if dead else f"\n下一步：先核对哈希。{when(x.valid_until)} 前原来的数据还能上链：{ME} resend "
            + ("recovery" if x.leaf is None else str(x.leaf)) + "，再发一次。"))
        return 1 if dead else 3
    if got.endswith("not final yet"):
        say(f"已经进了区块，但还没最终确认，结果还可能变（现在看是{'成了' if base == 'done' else '里面失败了'}；{what}）。\n下一步：过一分钟再问，先不要重签。")
        return 3
    if x.kind == "direct" and any(t and x.data.hex() not in t for t in inputs(up, tx)):       # landed() knows the leaf and the recipient, not the amount
        raise Stop(1, f"这笔交易用掉了叶子 {x.leaf}，但内容不是这个文件夹签的那份（这里签的是：{tell(c, op)}）：别人也有你的钥匙", ONLY_BACKUP if final else f"马上：{ME} rotate --stolen，它把这样的操作逐条列给你看")
    if x.kind == "direct" and not final:
        c.save(seen=[x.epoch, max([x.leaf] + [n for e, n in [c.d.get("seen") or [None, 0]] if e == x.epoch])])
    if base != "done" and op and INIT in [d[:4] for _, _, d in calls_of(op)]:
        say(f"里面失败了：什么都没发生，叶子 {x.leaf} 已经用掉。" + (f"等待中的恢复（新根 {h64(s['pendingRoot'])}）还在，{when(s['readyAt'])} 可以生效。" if s["pendingRoot"] else "")
            + f"多半是链上的恢复换成了另一个，或者已经不在了。\n下一步：马上看 {ME} status，再运行一次 evict（同一把新钥匙，再用一片叶子）；来不及就先 veto。")
        return 1
    if base != "done":
        say(f"里面失败了：交易显示成功，但什么都没发生，叶子 {x.leaf} 已经用掉（{what}）。\n下一步：查清原因（多半是余额不够或对方合约拒收），再重新签一笔。")
        return 1
    begun = x.kind == "recovery" or op and INIT in [d[:4] for _, _, d in calls_of(op)]
    if begun and pending_is(c, s) != "mine":              # asked again later
        j = read_json(c.at("recover.json")) or {}
        if s["pendingRoot"]:
            raise theft(c, s)
        if j.get("root") == O.b32(s["root"]).hex():
            return install(c, "recover", s)
        say(f"这笔交易当时发起了你的恢复，但现在没有恢复在等待：已经生效，或者被否决了。\n下一步：{ME} status。")
        return 1 if j else 0
    if x.kind == "recovery":
        mark_own(c, s)
        say(f"成了：恢复已经发起，{when(s['readyAt'])} 可以生效。这段时间旧钥匙还能用" + ("，但谁也不能再否决。" if s["escalated"] else "，也能否决。") + f"\n下一步：等期满，运行 {ME} finalize。"
            f"监控会报警，说明这是你自己的：命令看 {ME} watch。")
        return 0
    say(f"成了，已最终确认：{what}。")
    j = read_json(c.at("rotate.json"))
    if j and j.get("root") == O.b32(s["root"]).hex():
        return install(c, "rotate", s)
    if op and INIT in [d[:4] for _, _, d in calls_of(op)]:
        mark_own(c, s)
        say(f"小偷的恢复被否决了，你自己的恢复已经发起，{when(s['readyAt'])} 可以生效。在那以前小偷还拿着旧备份钥匙，但账户一次只接受一个恢复。\n"
            f"！！不要再否决：否决的会是你自己的，而小偷下一次就谁也挡不住了。现在就运行 {ME} watch，照它最后一段重做监控的基准；没做完以前，监控会叫你否决，不要照做。\n下一步：到时候运行 {ME} finalize。")
        return 0
    if op and O.CANCEL in (op.data[:4],):
        say(f"恢复被否决了，但对方还有你的备份钥匙，可以再来，第三次就不能否决。\n下一步：马上用新的备份种子开一个新账户，把资产搬过去（{ME} evacuate）。"
            + (f"想留住这个账户，就马上 {ME} evict --new-seed 新种子文件，抢在他再来以前。" if s["vetoes"] < 2 and s["backupNonce"] < 1 << 64 and not s["pendingRoot"] else ""))
    elif op and op.data[:4] == O.TOKEN[0]:
        say("下一步：看一眼代币余额。有的代币失败时不回退。")
    elif op and (y := nft_in(op.target, op.value, op.data)):
        try:                                              # a contract may say yes and move nothing
            left = holding(c, y[0], op.target, y[1], up)[0]
        except (Stop, RuntimeError, ValueError, *O.SILENT):
            say("下一步：现在查不到它在谁手里，过一会儿到区块浏览器上看一眼。")
            return 0
        if left and y[0] == "nft":
            say("！！但这个 NFT 现在还在这个账户里：合约没有报错，也没有转走它（或者后来又转了回来）。\n下一步：查清这个合约，不要反复重签。")
            return 1
        say(f"这一笔转出 {y[2]} 个，账户里这个编号现在还有 {left} 个。" + ("数目和你想的不一样，就查清这个合约，不要反复重签。" if left else ""))
    return 0


# ---------------------------------------------------------------- when something is wrong

def cmd_veto(a) -> int:
    c = Ctx(a)
    c.lock()
    want = O._root(a.pending)
    s, live, up = see(c)
    if not s["pendingRoot"]:
        raise Stop(1, "链上现在没有等待中的恢复：可能已经否决、已经生效，或者账户不对", f"{ME} status")
    if want != s["pendingRoot"]:
        raise Stop(1, f"等待中的恢复不是这一个。链上现在的新根是 {h64(s['pendingRoot'])}", f"不是你发起的就运行：{ME} veto --pending {h64(s['pendingRoot'])}")
    left = s["readyAt"] - max(t for t, _ in live)
    if s["escalated"]:
        raise Stop(1, f"这次恢复已经不能否决，{span(left)}后可以生效", f"马上搬走资产：{ME} evacuate --to 安全地址")
    guard(c)
    kind = pending_is(c, s)
    say(f"等待中的恢复：新根 {h64(want)}，" + (f"{span(left)}后（{when(s['readyAt'])}）可以生效" if left > 0 else "现在谁都可以让它生效，要快"))
    if kind in ALIEN:
        say(f"！！{ALIEN[kind]}。")
    if kind == "mine":
        say("注意：这是你自己在这个文件夹里发起的恢复！否决了就白等了。")
        if (read_json(c.at("recover.json")) or {}).get("newBackupFile"):
            say("！！它是用来赶走小偷的。" + ("否决它就用掉了第二次机会：小偷下一次发起的恢复谁也挡不住。" if s["vetoes"] else "否决它就用掉一次机会，小偷还拿着旧备份钥匙。") + "监控报的就是它，不用理会。")
            typed(c, OWN_VETO_WORDS, f"确实要否决自己的恢复，就输入这句话 “{OWN_VETO_WORDS}”")
    leaf = None if a.again else alive(c, s, live, lambda op: op.data == O._cancel(s))
    if leaf is not None:
        say(f"叶子 {leaf} 已经签过这个否决，还有效。下面是同一份，不再用新叶子。")
        return handout(c, fetch(everyday(c, s), leaf), up)
    precheck(c, s, live, up)
    say("只有确定不是你或家人发起的，才否决。")
    confirm(c, s, [f"否决这次恢复（新根 {h64(want)}，新备份根 {h64(s['pendingBackupRoot'])}）"], O.MAX_TTL // 60)
    if kind != "mine":
        leak(c)
    x = O.veto(everyday(c, s), up, c.d["chainId"], c.d["address"], c.d["codeHash"], (want, s["pendingBackupRoot"]), now=now(), rpc=ask)
    return handout(c, x, up, True)


def unaccepted(c: Ctx, to: str, up: list) -> str:
    """A warning if `to` is an account of this kind that has not passed accept() on this computer."""
    known = others(c)
    if any((x.get("address") or "").lower() == to.lower() for _, x in known):
        return ""
    try:
        r = ask(up[0], "eth_call", [{"to": to, "data": "0x" + F.sel("root()").hex()}, "latest"])
    except (RuntimeError, *O.SILENT):                     # a contract without root(), or no answer: nothing to say
        return ""
    if not isinstance(r, str) or len(r) != 66:
        return ""
    mine = next((f for f, x in known if x["root"] == r[2:].lower()), None)
    return f"！！{to} 是一个抗量子账户，但在这台电脑上还没有验收过。先验收，通过以后再搬：{ME} accept {to} 部署的交易哈希" + (f" --account {shlex.quote(mine)}" if mine else "")


def cmd_evacuate(a) -> int:
    c = Ctx(a)
    c.lock()
    to = a.to or c.d.get("safeAddress")
    if not to:
        raise Stop(2, "没有安全地址", "用 --to 给出一个你自己的、和这个账户的钥匙都无关的地址")
    O.check_address(to, "the safe address")
    if to.lower() == c.d["address"].lower():
        raise Stop(1, "安全地址就是这个账户自己", "换一个地址")
    guard(c)
    s, live, up = see(c)
    if warn := unaccepted(c, to, up):
        say(warn)
    bal, todo = min(b for _, b in live), []
    if bal:
        todo.append(((to, bal, b""), f"{coins(bal)} 币（全部）"))
    missed = []
    items = listed(a)
    for token in a.token or []:
        O.check_address(token, "the token")
    for token in a.token or []:                           # trouble with one must not hold the coins back
        try:
            dec, n = token_info(c, token, up)
        except (Stop, RuntimeError, ValueError, *O.SILENT) as e:
            missed.append(f"代币 {token}")
            say(f"不搬代币 {token}：{explain(e)[1]}。")
            continue
        if n:
            todo.append((send_token(token, to, n), f"{coins(n, dec)} 个代币 {token}（全部）"))
        else:
            say(f"不搬代币 {token}：余额是 0。")
    for kind, at, i in items:
        name = f"{'NFT' if kind == 'nft' else 'ERC-1155'} {at} 编号 {i}"
        try:
            n, owner = holding(c, kind, at, i, up)
        except (Stop, RuntimeError, ValueError, *O.SILENT) as e:
            missed.append(name)
            say(f"不搬 {name}：{explain(e)[1]}。")
            continue
        if n:
            todo.append((send_nft(kind, at, c.d["address"], to, i, n), thing(kind, at, i, n) + ("" if owner else "（全部）")))
        elif owner and owner != to.lower():
            missed.append(name)
            say(f"不搬 {name}：它不在这个账户里，现在的主人是 {owner}。")
        else:
            say(f"不搬 {name}：" + ("已经在安全地址。" if owner else "余额是 0。"))
    if not todo:
        raise Stop(1, "没有可以搬的：账户里没有币" + ("，这些没有查清，或者不在账户里：" + "；".join(missed) if missed else "，列出的代币和 NFT 也没有余额"),
                   "其他资产要列出来：--token 合约地址，--nft 合约:编号，--erc1155 合约:编号")
    same = lambda op: [(op.target.lower(), op.value, op.data)] == calls_of(op) and any((op.target.lower(), op.value, op.data) == (t.lower(), v, d) for (t, v, d), _ in todo)  # noqa: E731
    early = [f"  叶子 {x}：{tell(c, op)}" for x, op in history(c.d.get("signer")).items()
             if x >= s["nonce"] and (op is None or op.max_nonce >= s["nonce"] and op.valid_until > max(t for t, _ in live) and not (same(op) and op.max_nonce >= x))]
    if early:
        say("注意：以前签过、现在还能上链的：\n" + "\n".join(early) + "\n它们要是先上链，余额就变了，下面搬资产的那笔可能在里面失败；那时再运行一次 evacuate。下面的先上链，它们就作废。")
    precheck(c, s, live, up, minutes=a.minutes)
    signed = lambda one: alive(c, s, live, lambda op: (op.target.lower(), op.value, op.data) == (one[0].lower(), *one[1:]), queued=True)  # noqa: E731
    todo.sort(key=lambda y: 1 << 40 if (x := signed(y[0])) is None else x)      # sent in this order: a leaf used earlier must come first
    room, need = free(c, s)[1], sum(signed(one) is None for one, _ in todo)
    if not room and need == len(todo):
        raise PQ.ReserveOnly("")
    if room < need:
        say(f"！！普通叶子只剩 {room} 片，这次要签 {need} 笔：排在后面的会签不了。先发签好的，再 {ME} rotate，用新钥匙再运行一次 evacuate。")
    say(f"搬到 {to}：每样资产单独签一笔，从下面写的那片叶子起，各用一片。先币，再代币、NFT、ERC-1155；以前签过的排最前。没有列出的不会搬。")
    confirm(c, s, [f"搬走 {text}" for _, text in todo], a.minutes)
    sg, bad = everyday(c, s), []
    for (t, v, data), text in todo:
        leaf = signed((t, v, data))
        say(f"\n==== {text}")
        try:
            if leaf is not None:
                say(f"叶子 {leaf} 已经签过，还有效，下面是同一份。")
                handout(c, fetch(sg, leaf), up)
            else:
                handout(c, O.prepare(sg, up, c.d["chainId"], c.d["address"], c.d["codeHash"], [(t, v, data)], now=now(), ttl=a.minutes * 60,
                                     pending=s["pendingRoot"], also=True, rpc=steady()), up, True)
        except (Stop, O.Refuse, O.WouldFail, O.Unchecked, PQ.ReserveOnly) as e:  # one asset that cannot move must not hold the others back
            bad.append(text)
            report(*explain(e))
    say("\n按上面的顺序一笔一笔发：后面的先上链，前面的就作废了。")
    bad += missed
    if bad:
        raise Stop(1, "这些没有搬，没有签成或没有验证：" + "；".join(bad), f"先发上面的，再看 {ME} status")
    return 0


def executed(c: Ctx, since: int) -> tuple:
    """(every operation that two servers show for this epoch, blocks per question that they allow): foreign() for a folder that signed nothing."""
    nobody = types.SimpleNamespace(used={}, binding={"account": c.d["address"]}, path=c.at("keys", "nobody"), key=None, _locked=contextlib.nullcontext)
    for step in (50_000, 5000, 1000, 100):
        try:
            return O.foreign(nobody, c.urls, since=since, step=step, rpc=ask), step
        except O.Refuse as e:
            if step == 100 or "smaller step" not in str(e):
                raise


def inputs(up: list, tx: str) -> list:
    """The transaction's data as each server shows it; '' where it shows none."""
    return [((ask(u, "eth_getTransactionByHash", [tx]) or {}).get("input") or "").lower() for u in up]


def is_mine(c: Ctx, x, up: list, deep: bool) -> bool:
    """Is what landed on this leaf what this folder signed on it? `deep`: compare the bytes too, not only where the coins went."""
    op, d = history(c.d["signer"]).get(x.leaf), read_json(f"{c.d['signer']}.signed.{x.leaf}") or {}
    if op and x.target is not None and (op.target.lower(), op.value) != (x.target, x.value):
        return False
    return not deep or bool(d.get("data")) and all(d["data"] in t for t in inputs(up, x.tx))


def denies(question: str, otherwise: str) -> None:
    try:
        got = input(question + " 不是、没有，就输入 no：")
    except EOFError:
        got = ""
    if got.strip().lower() != "no":
        raise Stop(1, "没有确认是失窃，什么都没签", otherwise)


def ask_stolen(c: Ctx, seen: tuple, since: int, st: dict) -> tuple:
    """(operations of leaves this folder never signed, blocks per question): each denied by the owner, and the folder is the original."""
    s, live, up = seen
    if O._late(up, live, now()):
        raise O.Refuse("the chain's time and this machine's differ")
    say("正在从两个 RPC 查链上的每一笔操作 …")
    every, step = executed(c, since)
    used = {int(k) for k, v in st["used"].items() if v.get("digest")}
    ops = [x for x in every if x.leaf not in used]
    odd = [x for i, x in enumerate(every) if x.leaf in used and not is_mine(c, x, up, not ops and i >= len(every) - 50)]
    listed = sorted(ops + odd, key=lambda x: x.leaf)
    if not listed:
        raise Stop(1, "链上的每一笔操作都是这个文件夹签的，没有失窃的迹象，什么都没签", f"只是怀疑钥匙文件或口令泄露：{ME} evacuate --to 安全地址，再 {ME} rotate")
    if c.cid != TEST and not sys.stdin.isatty():
        raise Stop(2, "这一步要本人在终端里确认", "在终端窗口里直接运行")
    say(f"链上有 {len(listed)} 笔操作对不上这里的记录。逐条看，有一笔可能是你自己签的就停下：")
    elsewhere = f"那就是别处还有一份在签名，不是失窃：{ME} restored，看第 3 种"
    for i, x in enumerate(listed, 1):
        say(f"\n第 {i} 笔，共 {len(listed)} 笔：叶子 {x.leaf}，" + (f"付 {coins(x.value)} 币给 {x.target}" + ("（多半是调用合约，例如转代币或授权）" if not x.value else "")
                                                                  if x.target else "内容读不出来") + f"\n  交易 {x.tx}")
        if x.leaf in used:
            say(f"  这里也用叶子 {x.leaf} 签过，签的是：{tell(c, history(c.d['signer']).get(x.leaf))}")
        denies("这是你自己签的吗？", "那就不是失窃：多半是 RPC 的回答不全。用 --rpc 换一个再运行；签名照常" if x.leaf in used else elsewhere)
    denies("\n这个文件夹从备份恢复过，或者从别处拷来过吗？", f"{ME} restored，看第 3 种")
    denies("别处还有第二份文件夹在用这把钥匙签名吗？", elsewhere)
    write_json(c.at("stolen.json"), {"ops": [list(x) for x in listed]})
    return ops, step


def rotate_stolen(c: Ctx, a, seen: tuple) -> int:
    """SIGNER-SPEC 5.1a: the one last message of a stolen key."""
    s, live, up = seen
    if a.first or a.pending or a.again or a.replaces is not None or a.also or a.from_reserve or a.new_key:
        raise Stop(2, "--stolen 只换钥匙，不能和别的选项一起用", f"{ME} rotate --stolen")
    if O.b32(s["root"]).hex() != c.d["root"]:
        raise Stop(1, "链上的日常钥匙已经不是这一把。不是你换的，就是小偷换的", f"{ME} status；是小偷换的：{ONLY_BACKUP}")
    begun, top = last_of(c), (1 << c.d["H"]) - 1
    if not begun:
        guard(c)
    elif not in_place(c):
        raise Stop(1, f"这个文件夹是恢复或拷贝来的。{RESTORED}", f"{ME} restored")
    st, ops, step, since = read_json(c.d.get("signer") or ""), [], 5000, c.d.get("sinceBlock")
    if since is None:
        since = deployed_at(c) if c.d.get("deployTx") else 0
    signed = bool(((read_json(begun) or {}).get("used", {}).get(str(top)) or {}).get("digest")) if begun else False
    if not signed and s["nonce"] > top:
        raise Stop(1, "最后那片叶子在链上已经用掉了。这把日常钥匙到此为止", ONLY_BACKUP)
    if not signed:                                        # begun but not signed: the thief may have gone on, so all of it again
        if not st:
            raise Stop(1, "签名状态文件不见了，不能证明是失窃", f"{ME} restored")
        ops, step = ask_stolen(c, seen, since, st)
        if not begun and st["next"] >= s["nonce"]:                      # the core gives the last leaf only when the chain is ahead; the next leaf is as good here
            kind = pending_is(c, s)
            if kind == "mine":
                raise Stop(1, "你自己发起的恢复正在等待，照常换钥匙会否决它", f"等期满：{ME} finalize。等不及就先搬走资产：{ME} evacuate --to 安全地址")
            if kind != "none" and s["escalated"]:
                raise Stop(1, "还有一个不能否决的恢复在等待，换钥匙挡不住它", f"搬走资产：{ME} evacuate --to 安全地址")
            if kind in ("other", "unproven"):             # it may be the owner's, begun in another folder: a veto would spoil it
                denies(f"\n有一个恢复在等待（新根 {h64(s['pendingRoot'])}，新备份根 {h64(s['pendingBackupRoot'])}）。是你自己在别的文件夹或别的电脑上发起的吗？",
                       f"是你自己的就不要否决它：到那个文件夹，等期满运行 {ME} finalize。等待期里小偷仍能转账，先搬走资产：{ME} evacuate --to 安全地址")
            say("\n这里的签名状态没有落后，所以不用动最后那片叶子，照常换钥匙就行。" + (f"等待中的恢复 {h64(s['pendingRoot'])} 不是你的，一起否决。" if kind != "none" else ""))
            a.also, a.pending = True, h64(s["pendingRoot"]) if kind != "none" else None
            return rotate_normally(c, a, seen)
    if signed:
        say("最后一次换钥匙已经签过。下面是同一份，不会再签。")
    else:
        say(f"\n将要签名：\n  做什么    换成一把新的日常钥匙。不带转账，不带否决\n  账户      {c.d['address']}（链 {c.d['chainId']}）\n"
            f"  叶子      第 {top} 片，最后一片，留着应急的\n  有效期    签名后 24 小时，约到 {when(now() + O.MAX_TTL)}")
        say("这是这把旧钥匙最后一次签名，签完就作废，不能重签。这是和小偷赛跑：发得越快、手续费越高越好。他先换掉钥匙，就只剩备份钥匙。\n资产等换好以后用新钥匙搬。\n"
            "这台电脑可能被人控制过的话，新钥匙也会被看到：换好就马上把资产搬到另一台干净设备上建的地址，不要留着用。")
        typed(c)
    key = everyday_key(c, c.d["keyFile"], tree_of(c, c.d["signer"]))
    new, proof, _ = make_key(c, c.d, "rotate")
    note_block(c, "rotate", up)
    path, mark = c.d["signer"], mark_of(c.d, c.d["signer"])
    old = O.Folder(key, path, mark)
    if not begun:
        with warnings.catch_warnings(), contextlib.suppress(PQ.StateLost):
            warnings.simplefilter("ignore", PQ.RollbackUnchecked)          # behind the chain is the very case; the core checks it
            old = PQ.Signer(key, path, high_water=mark)
    try:
        x = O.last_rotation(old, new, PQ.KeyLedger(c.d["ledger"]), up, c.d["chainId"], c.d["address"], c.d["codeHash"], saved=proof, denied=ops,
                            now=now(), since=since, step=step, rpc=ask)
    except BaseException as e:
        if ((read_json(os.path.realpath(path) + O.LAST) or {}).get("used", {}).get(str(top)) or {}).get("digest"):
            SIGNED.append(str(top))                       # now or in an earlier run
        if isinstance(e, O.WouldFail) and getattr(e, "signed", None):
            show(c, "last-rotation.data", e.signed.to, e.signed.data, e.signed.gas, e.signed.valid_until)
        if isinstance(e, O.Unchecked):
            raise Stop(3, "最后一次换钥匙签好了，也存盘了，但 RPC 没有回答，还没试跑", f"马上再运行 {ME} rotate --stolen，它给出同一份数据") from e
        raise
    handout(c, x, up, True, f"最后一次换钥匙，换成新的日常钥匙 0x{new.key.root.hex()}。不带转账，不带否决")
    say(f"现在就发，手续费给高。没进区块就把同一份再发一次，手续费再高一点，或者换一个 RPC 发；{ME} rotate --stolen 随时给出同一份。\n"
        f"过期、里面失败，或者小偷先换了钥匙：{ONLY_BACKUP}。")
    return 0


def cmd_rotate(a) -> int:
    c = Ctx(a)
    c.lock()
    s, live, up = seen = see(c)
    if a.stolen:
        j = read_json(c.at("rotate.json"))
        if j and j.get("root") == O.b32(s["root"]).hex():
            return install(c, "rotate", s)
        same_set(c, j)
        try:
            return rotate_stolen(c, a, seen)
        except RH.RemoteHighWaterError:                   # what is signed needs no witness any more
            top = (1 << c.d["H"]) - 1
            x = read_json(f"{last_of(c)}.signed.{top}") if last_of(c) else None
            if not x or x.get("valid_until", 0) <= now():
                raise
            say("\n见证机器没有凑够 4 台，但最后一次换钥匙以前就签好了。下面是同一份，马上发，手续费给高。")
            show(c, "last-rotation.data", c.d["address"], bytes.fromhex(x["data"]), x["gas"], x["valid_until"])
            say(f"上链以后：{ME} landed 交易哈希")
            return 0
    return rotate_normally(c, a, seen)


def rotate_normally(c: Ctx, a, seen: tuple) -> int:
    s, live, up = seen
    if a.new_key:
        drop_key(c, "rotate", s, live)
    j = read_json(c.at("rotate.json"))
    if j and j.get("root") == O.b32(s["root"]).hex():
        return install(c, "rotate", s)
    same_set(c, j)
    guard(c, reserve=True)
    if a.from_reserve:
        take_reserve(c, s)
    else:
        guard(c, reserve=(read_json(c.d.get("signer") or "") or {}).get("mode") == "recovery")
    on_reserve = (read_json(c.d.get("signer") or "") or {}).get("mode") == "recovery"
    first = [(O.check_address(to), amount(n), b"") for to, n in a.first or []]
    if j and j.get("root"):
        old = [x for x, op in history(c.d["signer"]).items() if op and x >= s["nonce"] and j["root"] in op.data.hex()]
        if old and not a.again:
            leaf = alive(c, s, live, lambda op: j["root"] in op.data.hex())
            if leaf is None:
                raise Stop(1, f"叶子 {old[-1]} 签过这次换钥匙，但已经过期", f"重签要再用一片叶子，新钥匙不变：{ME} rotate " + ("--from-reserve" if on_reserve else "--again"))
            if a.pending and O._root(a.pending) != s["pendingRoot"]:
                raise Stop(1, "链上等待中的恢复不是这一个", f"{ME} status 看现在的新根")
            op = history(c.d["signer"])[leaf]
            want = first + ([(c.d["address"], 0, O._cancel(s))] if a.pending and not s["escalated"] and not on_reserve else [])
            if sorted(x for x in calls_of(op) if x[2][:4] != ROTATE) != sorted((to.lower(), v, d) for to, v, d in want):
                raise Stop(1, f"叶子 {leaf} 已经签过一次换钥匙，内容和这次写的不同。它签的是：{tell(c, op)}", f"要发原来那份：{ME} resend {leaf}。" + (
                    "取出来的保留叶子只能单独换钥匙，不能加 --first" if on_reserve else "要改成这次写的：同一条命令再加 --again（再用一片叶子，代替原来那份，两份最多成一份）"))
            say(f"这次换钥匙叶子 {leaf} 已经签过，还有效。下面是同一份，不再用新叶子。")
            return handout(c, fetch(everyday(c, s, reserve=True), leaf), up)
        if old and a.again:
            a.replaces = old[-1]
    what = [f"先付 {coins(v)} 币给 {to}" for to, v, _ in first] + ([f"否决等待中的恢复（新根 {h64(s['pendingRoot'])}，新备份根 {h64(s['pendingBackupRoot'])}）"] if a.pending and not s["escalated"] else []) + ["换成一把新的日常钥匙"]
    precheck(c, s, live, up, minutes=a.minutes, pending=O._root(a.pending or 0), calls=first, a=a)
    if a.pending and pending_is(c, s) == "mine":
        say("注意：等待中的是你自己在这个文件夹里发起的恢复！否决了就白等了。")
    say("会先生成并存好新钥匙，再签名。全过程中断了，再运行同一条命令就会接着做。")
    confirm(c, s, what, a.minutes)
    sg = everyday(c, s, reserve=True)
    new, proof, _ = make_key(c, c.d, "rotate")
    note_block(c, "rotate", up)
    x = O.rotate(sg, new, PQ.KeyLedger(c.d["ledger"]), up, c.d["chainId"], c.d["address"], c.d["codeHash"], saved=proof,
                 pending=(s["pendingRoot"], s["pendingBackupRoot"]) if a.pending else 0,      # both, as they were shown above
                 first=first, now=now(), ttl=a.minutes * 60, replaces=a.replaces, also=a.also, rpc=steady())
    return handout(c, x, up, True)


def take_reserve(c: Ctx, s: dict) -> None:
    """The state file is gone, ledger and mark are the originals (case 2 of `restored`): one reserved leaf, by Signer.recover()."""
    cur = c.d.get("signer") or ""
    st = read_json(cur)
    if st and st["mode"] == "recovery" and not any(v.get("digest") for v in st["used"].values()):
        return                                            # an interrupted call has it already, and it has signed nothing
    if st and st["mode"] == "recovery" and any(op is None or op.valid_until + DEAD > now() for op in history(cur).values()):
        raise Stop(1, "上一片保留叶子签的操作还可能上链", f"发它：{ME} resend；过期以后才能再取一片")
    say(f"保留叶子一共只有 {c.d['reserve']} 片，每次取 1 片，只能用来换钥匙。\n只有同时满足两条才可以：台账和高水位文件都是一直在用的原件；别处没有人再用这把钥匙签名。"
        "\n有一条不满足或说不清，就停下，用备份钥匙 recover。")
    typed(c, RESERVE_WORDS, f"确实满足，就输入这句话 “{RESERVE_WORDS}”")
    base = re.sub(r"\.r\d+$", "", cur)
    i = 1
    while os.path.exists(f"{base}.r{i}"):                 # a cut-off one (.pending) is finished by the same path
        if f"{base}.r{i}" != cur and not any(v.get("digest") for v in read_json(f"{base}.r{i}")["used"].values()):
            c.save(signer=f"{base}.r{i}")                 # died before it was noted here: this leaf is still unused
            return
        i += 1
    key = everyday_key(c, c.d["keyFile"], tree_of(c, base))
    mark = mark_of(c.d, base)
    take = lambda: PQ.Signer.recover(key, f"{base}.r{i}", s["nonce"], c.d["reserve"], ledger=PQ.KeyLedger(c.d["ledger"]), high_water=mark)  # noqa: E731
    try:
        take()
    except RH.WriteInFlight:                              # the lost state was cut off while it told the witnesses. It is gone, as the
        mark.settle(PQ.KeyLedger.fingerprint(key))        # owner just said: finish that write, so its leaf counts as used, and go on
        take()
    c.save(signer=f"{base}.r{i}")


def from_card(c: Ctx) -> dict:
    """account.json again, from what the recovery card prints. The code hash and the seed prove the rest: two servers must show
    that code at the address, and the seed must hold the backup key that the account has now."""
    a = c.a
    if a.chain is None or not a.code_hash or not a.backup_file or ACC.distinct(a.rpc or []) < 2:
        raise Stop(2, "没有 account.json 时，--chain、--address、--code-hash、--backup-file 和两个不同运营方的 --rpc 都要写", "照恢复卡上那条命令抄全")
    O.check_address(a.address, "the account")
    want, c.cid = O._code(a.code_hash), a.chain
    path = os.path.abspath(os.path.expanduser(a.backup_file))
    if not os.path.isfile(path):
        raise Stop(1, f"找不到备份种子文件 {path}", "插上存放它的介质，用 --backup-file 指出位置")
    s, live, _ = O._look(a.rpc, a.address, ask)
    if s["chainId"] != a.chain or s["codeHash"] != want:
        raise Stop(1, "链不对，或者这个地址上的代码和恢复卡上的代码哈希不同", "对照恢复卡，一个字一个字核对地址、链 ID、代码哈希")
    if not s["backupRoot"]:
        raise Stop(1, "这个账户在链上没有备份钥匙，不能恢复", "只有日常钥匙还能用它")
    say(f"链上找到了这个账户，代码和恢复卡一致：\n  账户      {a.address}（链 {a.chain}）\n  余额      {coins(min(b for _, b in live))} 币\n  等待期    {span(s['recoveryDelay'])}")
    typed(c, ask="和恢复卡上的地址对照过，是它，就输入 yes")
    seed = open_seed(c, path)
    say("正在核对种子，最多半分钟 …")
    ver = f"0x{s['backupVerifier']:040x}"
    i = B.find_index(seed, ver, O.b32(s["backupRoot"]), O.MAX_INDEX)
    if i is None:
        raise Stop(1, "这个种子不是账户现在的备份钥匙", "找另一份备份种子文件")
    d = {"format": FORMAT, "chainId": a.chain, "rpcs": a.rpc, "address": a.address, "codeHash": want, "verifier": ver, "recoveryDelay": s["recoveryDelay"], "H": s["H"],
         "root": O.b32(s["root"]).hex(), "pubSeed": O.b32(s["pubSeed"]).hex(), "reserve": PQ.RESERVE, "backupIndex": i, "backupPk": B.derive(seed, i)[1].hex(),
         "backupFile": path, "sinceBlock": block_now(a.rpc), "deployTx": None, "safeAddress": None, "sender": None}
    facts(d, "account.json")
    say(f"种子对，现在的备份序号是 {i}。account.json 重新做好了。")
    return d


def fresh_folder(c: Ctx, source: str) -> None:
    """recover on a new computer: only the public facts come along; ledger and mark start empty, for new keys only."""
    d = read_json(os.path.abspath(os.path.expanduser(source))) if source else None
    if source and d is None:
        raise Stop(1, f"没有文件 {source}", "找到你另存的 account.json；没有的话，用恢复卡上的整条命令（recover --address …）")
    if d:
        facts(d, source)
    if not d and c.d and (c.d["address"].lower(), c.d["chainId"]) == (c.a.address.lower(), c.a.chain):
        return                                            # started again
    if c.d and d and c.d["address"].lower() == d["address"].lower() and c.d["chainId"] == d["chainId"]:
        return                                            # started again
    if c.d or (os.path.isdir(c.dir) and set(os.listdir(c.dir)) - {".lock", ".DS_Store", "keys", "ledger", "mark"}):
        raise Stop(1, f"{c.dir} 里已经有别的东西", "用 --account 选一个新的空文件夹")
    d = d or from_card(c)
    os.makedirs(c.at("keys"), mode=0o700, exist_ok=True)
    os.chmod(c.dir, 0o700)
    for name, kind in (("ledger", PQ.KeyLedger), ("mark", PQ.FileHighWater)):
        if not os.path.exists(c.at(name)):
            kind.create(c.at(name))
    c.d = d
    c.cid, c.urls = d["chainId"], c.a.rpc or d["rpcs"]
    c.save(signer=None, keyFile=None, ledger=c.at("ledger"), mark=c.at("mark"), markInode=os.stat(c.at("mark")).st_ino,
           home=os.path.realpath(c.dir))


def own_alarm(foreign: bool = False) -> None:
    """Before the yes: the alert about the owner's own recovery tells him to veto it."""
    say("！！你自己的监控也会报警，说“有人发起恢复”，还会叫你否决。那就是下面这一次，不要照做，否决了就白等。"
        f"签好以后、发出以前，先运行 {ME} watch，" + ("看它最后一段（--expect）；这一笔带着否决，上链以后还要照那一段重做基准" if foreign else "照它最后一段给监控加上 --expect")
        + "。告警里的新根和 watch 给出的两个值有一个对不上，才是别人发起的。")


def cmd_recover(a, c: Ctx = None) -> int:
    again = c is not None                                 # from `resend`: show what is signed, sign nothing
    if c is None:
        if a.source and a.address:
            raise Stop(2, "--from 和 --address 只用一个", "有 account.json 就用 --from")
        c = Ctx(a, need=not (a.source or a.address))
        if a.source or a.address:
            fresh_folder(c, a.source)
        c.lock()
    if not in_place(c):
        raise Stop(1, "这个文件夹是拷贝或恢复来的，或者缺文件，新钥匙不能建在里面", f"{ME} recover --from {shlex.quote(c.path)} --account 新文件夹 …")
    s, live, up = see(c)
    if a.new_key:
        drop_key(c, "recover", s, live)
    j = read_json(c.at("recover.json"))
    if j and j.get("root") == O.b32(s["root"]).hex():
        return install(c, "recover", s)
    same_set(c, j)
    if s["pendingRoot"]:
        kind = pending_is(c, s)
        if kind == "mine":                                # the key says so too, with the seal on what is stored
            try:
                kind = pending_is(c, s, new_signer_of(c, j, s))
            except SetLost as e:                          # the key says nothing now; finalize will explain, unless it must never come to that
                if not s["pendingBackupRoot"]:
                    raise doomed(c, j, e) from None
        if kind == "mine":
            mark_own(c, s)
            say(f"你的恢复已经在链上等待，{when(s['readyAt'])} 可以生效。不用再签。\n下一步：到时候运行 {ME} finalize。")
            return 3
        raise theft(c, s, kind)
    if j and j.get("newBackupFile") and not again:
        raise Stop(1, "上次开始的是“赶走小偷”，用的是新的备份种子", f"{ME} evict --new-seed {shlex.quote(j['newBackupFile'])}，会接着用同一把新钥匙")
    if j and j["newBackup"] is not None and a.new_backup not in (None, j["newBackup"]) or j and (a.no_backup and j["newBackup"] is not None
                                                                                                or a.new_backup is not None and j["newBackup"] is None):
        raise Stop(1, "这次恢复开始时选的备份序号不是这个", "不写 --new-backup / --no-backup 就接着上次的做；真要改，加 --new-key 从头来")
    if j is None and (a.new_backup is None) == (not a.no_backup):
        raise Stop(2, f"要说明以后的备份钥匙：--new-backup {c.d['backupIndex'] + 1}（同一个种子的下一个序号），或 --no-backup", f"{ME} recover --help")
    if s["vetoes"] and c.d.get("signer") and foreign_vetoes(c, s):
        leak(c)
    if c.d.get("leaked"):
        say("！！备份种子泄露过。恢复只会用同一个种子的下一个序号，小偷照样能算出来：做完恢复也要马上用新种子开新账户，把资产搬过去。")
    B.need_openssl()
    if j and os.path.exists(j["signer"] + ".signed.recovery") and os.path.isfile(j["keyFile"]):
        was = read_json(j["signer"] + ".signed.recovery")
        if was.get("valid_until", 0) > max(t for t, _ in live) and can_land(was, s):
            say("这次恢复已经签过，还有效。下面是同一份。")
            try:
                sg, _, _ = make_key(c, c.d, "recover")
            except SetLost as e:
                raise Stop(1, e.why, f"这把新钥匙再也签不了名，签好的那份恢复不要发：发了，账户就换成这把用不了的钥匙。它 {when(was['valid_until'])} 过期；"
                           f"等到 {when(was['valid_until'] + DEAD)} 以后，同一条命令加 --new-key，{NEW_SET}") from None
            return handout(c, O.load(sg, None), up)
        if not again:
            say(("上次签的恢复已经过期" if can_land(was, s) else "上次签的恢复上过链，后来被否决了，那份数据不能再用。能否决的只有旧的日常钥匙：不是你自己否决的，就是它被偷了" if j.get("pending") else
                 "上次签的恢复不能再上链：它的序号在链上已经用掉了。这里没见过你自己的恢复在等待；你没有看着它上链的话，就是备份钥匙也在别人手里，恢复救不了，要用新种子开新账户")
                + "。用同一把新钥匙重签（备份钥匙可以重复签，不费日常钥匙的叶子）。")
    if again:
        raise Stop(1, "没有还能用的恢复签名：没签过、过期了，或者上过链又被否决了", f"{ME} recover，会接着用同一把新钥匙")
    nb = j["newBackup"] if j else a.new_backup
    if nb is None:
        say("！！--no-backup：恢复以后账户没有备份钥匙。新的日常钥匙文件坏了，或者口令忘了，账户里的一切就永远拿不回来。")
        typed(c, NO_BACKUP_WORDS, f"确实要这样，就输入这句话 “{NO_BACKUP_WORDS}”")
    bad, i = [], c.d["backupIndex"]
    if not s["backupRoot"]:
        bad.append("这个账户在链上没有备份钥匙，不能恢复")
    if nb is not None and not i < nb < O.MAX_INDEX:
        bad.append(f"--new-backup 要比现在的序号 {i} 大，并且小于 {O.MAX_INDEX}，一般写 {i + 1}")
    path = os.path.abspath(os.path.expanduser(a.backup_file or c.d.get("backupFile") or ""))
    if not os.path.isfile(path):
        bad.append(f"找不到备份种子文件 {path}：插上介质，用 --backup-file 指出位置")
    if not O.MIN_TTL <= a.minutes * 60 <= O.MAX_TTL:
        bad.append("--minutes 是 6 到 1440")
    if O._late(up, live, now()):
        bad.append("这台电脑的时间和链上差了两分钟以上：校准时钟")
    if bad:
        raise Stop(1, "；".join(bad), "都改好再运行")
    last = s["vetoes"] >= 2
    say(f"恢复发起后要等 {span(c.d['recoveryDelay'] * (3 if last else 1))} 才生效。" + ("已经否决过两次，所以这一次要等 3 倍时间，而且谁也取消不了，包括你自己。" if last else "") + "在那之前旧的日常钥匙仍然有效：它要是被偷了，资产挡不住。")
    own_alarm()
    confirm(c, s, ["用备份钥匙发起恢复，换成一把新的日常钥匙", "以后的备份钥匙：" + ("没有" if nb is None else f"同一个种子的序号 {nb}")] + (["等 3 倍时间，发起以后不能取消"] if last else []), a.minutes, backup=True)
    seed = open_seed(c, path)
    if B.derive(seed, max(0, c.d["backupIndex"]))[1].hex() != c.d.get("backupPk"):
        say("这个种子的序号和记录的不同，正在逐个找，最多半分钟 …")
    pk = None if nb is None else B.derive(seed, nb)[1].hex()
    try:
        new, proof, j = make_key(c, c.d, "recover", newBackup=nb, newBackupPk=pk)
    except SetLost as e:
        raise replaced(c, read_json(c.at("recover.json")) or {}, s, e) from None
    note_block(c, "recover", up)
    say("正在用两套独立的程序签名并互相核对，大约 20 秒 …")
    x = O.recover(seed, new, PQ.KeyLedger(c.d["ledger"]), up, c.d["chainId"], c.d["address"], c.d["codeHash"], saved=proof,
                  new_backup=O.NO_BACKUP if nb is None else nb, escalate=last, now=now(), ttl=a.minutes * 60, rpc=ask)
    say("记在恢复卡上：以后的备份钥匙" + ("没有了" if nb is None else f"序号是 {nb}") + "。旧的日常钥匙就算找到了也不要再用。")
    return handout(c, x, up, True)


def cmd_evict(a) -> int:
    """The backup key is stolen, the everyday key is not: a recovery of the owner's own, with the stolen key, to a backup key of a
    new seed. If the thief's recovery is pending, one operation of the everyday key cancels it and starts this one."""
    c = Ctx(a)
    c.lock()
    if not in_place(c):
        guard(c)
    s, live, up = see(c)
    if a.new_key:
        drop_key(c, "recover", s, live)
    j = read_json(c.at("recover.json"))
    if j and j.get("root") == O.b32(s["root"]).hex():
        return install(c, "recover", s)
    same_set(c, j)
    kind, foreign = pending_is(c, s), bool(s["pendingRoot"])
    if kind == "mine":
        try:
            kind = pending_is(c, s, new_signer_of(c, j, s))
        except SetLost as e:
            if not s["pendingBackupRoot"]:
                raise doomed(c, j, e) from None
    if kind == "mine":
        mark_own(c, s)
        if not j.get("newBackupFile"):
            raise Stop(1, "等待中的是你自己的恢复，但它以后的备份钥匙还是旧种子的：小偷照样算得出来", f"等它生效并 {ME} finalize 以后，马上再运行这条命令，换到新种子。监控不要停")
        say(f"你自己的恢复已经在链上等待，{when(s['readyAt'])} 可以生效。不用再签。\n下一步：到时候运行 {ME} finalize。不要否决它。")
        return 3
    if s["escalated"]:
        raise theft(c, s, kind)
    if s["backupNonce"] >= 1 << 64:
        raise Stop(1, "旧备份钥匙的最后一个序号已经用掉了，这个账户以后谁也发起不了恢复，包括你",
                   (f"{ME} veto --pending {h64(s['pendingRoot'])}，以后" if foreign else "") + f"用新的备份种子开新账户，把资产搬过去：{ME} evacuate --to 安全地址")
    if foreign:                                           # only a veto needs the everyday key
        guard(c)
        if O.b32(s["root"]).hex() != c.d["root"]:
            raise Stop(1, "这里记录的不是账户现在的日常钥匙", f"{ME} status")
    old, new = (os.path.abspath(os.path.expanduser(x or "")) for x in (a.backup_file or c.d.get("backupFile"), a.new_seed))
    bad = [f"找不到{what} {p}" for what, p in (("旧的备份种子文件", old), ("新的备份种子文件", new)) if not os.path.isfile(p)]
    if not s["backupRoot"]:
        bad.append("这个账户在链上没有备份钥匙，发起不了恢复")
    if os.path.realpath(old) == os.path.realpath(new):
        bad.append("--new-seed 和旧种子是同一个文件")
    if bad:
        raise Stop(1, "；".join(bad), f"新种子先用 {ME} backup new --backup-file 新文件 做好；旧种子用 --backup-file 指出位置")
    B.need_openssl()
    held = lambda op: foreign and j and [d for _, _, d in calls_of(op)][:1] == [O._cancel(s)] and any(d[:4] == INIT and d[100:132].hex() == j.get("root") for _, _, d in calls_of(op))  # noqa: E731
    leaf = alive(c, s, live, held) if foreign and not a.again else None
    if leaf is not None and os.path.realpath(j.get("newBackupFile") or "") != os.path.realpath(new):
        raise Stop(1, f"叶子 {leaf} 已经签过这一步，还有效，但用的是另一个新种子 {j.get('newBackupFile')}", f"还用那一个：{ME} evict --new-seed {shlex.quote(j.get('newBackupFile') or '')}；"
                   "真要换，等它过期")
    if leaf is not None:
        say(f"叶子 {leaf} 已经签过这一步，还有效。下面是同一份，不再用新叶子。")
        return handout(c, fetch(everyday(c, s), leaf), up)
    slow = s["vetoes"] + foreign >= 2
    if foreign:
        precheck(c, s, live, up, minutes=a.minutes, pending=s["pendingRoot"], a=a)
    elif not O.MIN_TTL <= a.minutes * 60 <= O.MAX_TTL:
        raise Stop(1, "--minutes 是 6 到 1440", "改好再运行")
    elif O._late(up, live, now()):
        raise Stop(1, "这台电脑的时间和链上差了两分钟以上", "校准时钟再运行")
    wait = c.d["recoveryDelay"] * (3 if slow else 1)
    say("旧的备份钥匙在别人手里。" + (f"有一个不是你的恢复在等待（新根 {h64(s['pendingRoot'])}，新备份根 {h64(s['pendingBackupRoot'])}）。" if foreign else "现在没有恢复在等待。"))
    if kind in ALIEN:
        say(f"{ALIEN[kind]}。下面“否决”和“发起”里的新根一样，不是写错：否决的是带着他的备份钥匙的那一份。")
    if foreign and kind == "other":
        say("确定它不是你或家人在别处发起的，才继续。")
    if slow:
        say(f"！！已经否决过，这一次你自己的恢复要等 {span(wait)}，发起以后谁也取消不了，包括你。不想这样，就 veto 以后搬到新账户。")
        typed(c, SLOW_WORDS, f"确实要这样，就输入这句话 “{SLOW_WORDS}”")
    own_alarm(foreign)
    confirm(c, s, ([f"否决等待中的恢复（新根 {h64(s['pendingRoot'])}，新备份根 {h64(s['pendingBackupRoot'])}）"] if foreign else [])
            + [f"用旧的备份钥匙发起你自己的恢复，{span(wait)}后生效：换成一把新的日常钥匙，备份钥匙换成新种子 {new} 的序号 0"], a.minutes, backup=not foreign)
    leak(c)
    fresh, word = unlock(c, "new-seed", "新的备份种子文件的口令", new, lambda w: KF.open_backup(new, w), "新种子还没有用过：另做一个，backup new")
    seed = open_seed(c, old)
    try:
        KF.open_backup(old, word)
    except KF.BadKeyFile:
        word = None
    if word:
        raise Stop(1, "新种子文件的口令和旧的一样，小偷可能知道它", f"{ME} backup new --backup-file 另一个文件，换一个新口令")
    if fresh == seed:
        raise Stop(1, "两个文件里是同一个种子：小偷也有它", f"{ME} backup new --backup-file 另一个文件")
    more = {"newBackup": 0, "newBackupPk": B.derive(fresh, 0)[1].hex(), "newBackupFile": new}
    if j and any(j.get(k) != v for k, v in more.items() if k != "newBackupFile"):
        was = read_json(j["signer"] + ".signed.recovery")
        if can_land(was, s) and was.get("valid_until", 0) + DEAD >= min(t for t, _ in live):
            raise Stop(1, f"这把新钥匙签过另一次恢复，用的是别的备份钥匙，{when(was['valid_until'] + DEAD)} 之前还可能上链", "先把那一份发出去，或者等到那以后再运行")
    if j:
        write_json(c.at("recover.json"), {**j, **more})
    nsg, proof, j = make_key(c, c.d, "recover", **more)
    note_block(c, "recover", up)
    say("正在用两套独立的程序签名并互相核对，大约 20 秒 …")
    x = O.recover(seed, nsg, PQ.KeyLedger(c.d["ledger"]), up, c.d["chainId"], c.d["address"], c.d["codeHash"], saved=proof, new_backup=0, new_backup_seed=fresh,
                  everyday=everyday(c, s) if foreign else None, pending=(s["pendingRoot"], s["pendingBackupRoot"]) if foreign else None,
                  escalate=slow, replaces=a.replaces if foreign else None, also=a.also and foreign, now=now(), ttl=a.minutes * 60, rpc=ask)
    say(f"记在恢复卡上：以后的备份种子是 {new}，序号 0。生效以前，旧种子和旧日常钥匙都还要留着。")
    return handout(c, x, up, True)


CANNOT_USE = "这把日常钥匙我用不了"
LOST_FOLDER = "是我自己发起的，那把新钥匙没了"


def cmd_finalize(a) -> int:
    c = Ctx(a)
    c.lock()
    s, live, up = see(c)
    j = read_json(c.at("recover.json"))
    if j and j.get("root") == O.b32(s["root"]).hex():
        return install(c, "recover", s)
    if not s["pendingRoot"] and not j and c.d.get("recovered") == c.d["root"] == O.b32(s["root"]).hex():
        say(f"恢复早就完成了，新的日常钥匙也绑定好了，不用再做什么。\n下一步：{ME} status；监控的基准要是还没重做，看 {ME} watch。")
        return 0
    if not s["pendingRoot"]:
        raise Stop(1, "链上没有等待中的恢复：还没发起成功，或者被否决了", f"{ME} recover（会接着用同一把新钥匙重新发起）")
    left = s["readyAt"] - min(t for t, _ in live)
    kind, new, again = pending_is(c, s), None, ""
    lost = getattr(a, "lost_folder", False) and left <= 0 and kind in ("other", "mine")
    if kind == "mine" and not lost:
        try:
            new = new_signer_of(c, j, s)
            kind = pending_is(c, s, new)
        except SetLost as e:                              # it can still take effect, which needs no key: then recover once more
            if not s["pendingBackupRoot"]:
                raise doomed(c, j, e) from None
            say(f"！！{e.why}\n" + ("" if os.path.isfile(j["keyFile"]) else e.then) + "恢复照样能生效，生效以后要再恢复一次，换一把能用的钥匙。")
            again = f"发出以后，再运行一次 {ME} finalize，它会给出再恢复一次的命令。"
    if lost:
        if not s["pendingBackupRoot"]:
            raise doomed(c)
        stop = ("" if c.d.get("signer") else "到还有日常钥匙的那个文件夹去运行：") + act(s)
        path = os.path.abspath(os.path.expanduser(a.backup_file or kind == "mine" and j.get("newBackupFile") or c.d.get("backupFile") or ""))
        seed = open_seed(c, path)
        say("正在核对那次恢复的新备份钥匙是不是这个种子的，最多半分钟 …")
        i = next((i for i in range(32) if backup_root(c, B.derive(seed, i)[1]) == s["pendingBackupRoot"]), None)
        if i is None:                                     # it would leave an account that this owner cannot recover again
            raise Stop(1, "等待中的恢复，新备份钥匙不是这个种子的。它生效以后，你用这个种子拿不回账户", "那次用的是别的种子文件，就用 --backup-file 指出它。" + ("" if kind == "mine" else f"不是你发起的，它还没有生效，现在还来得及，马上：{stop}"))
        say(f"！！等待中的恢复：新根 {h64(s['pendingRoot'])}，大约在 {when(s['readyAt'] - c.d['recoveryDelay'] * (3 if s['escalated'] else 1))} 发起，新备份钥匙是这个种子的第 {i} 号。\n"
            f"拿到过你种子的人也能发起这样的恢复。和你当时记下的、监控当时发来的对一遍。对不上，或者你没有发起过，就停在这里，它还没有生效，现在还来得及，马上：{stop}\n"
            "是你自己发起、那边的新日常钥匙没了，才往下走：让它生效，再用备份钥匙恢复一次。")
        typed(c, LOST_FOLDER, f"确实是这样，就输入这句话 “{LOST_FOLDER}”")
        data = O.finalize_data()
        again = (f"发出以后，再运行一次 {ME} finalize，它会让你绑定新钥匙；那把新钥匙真的用不了，它会给出再恢复一次的命令。" if kind == "mine" else
                 f"发出以后，用备份钥匙再恢复一次：{ME} recover --backup-file {shlex.quote(path)} --new-backup {max(i, c.d['backupIndex']) + 1}")
    elif kind != "mine":
        # without the present everyday key nothing can stop a copy, and it brings that key back to the owner
        if kind == "other" or left > 0:
            raise theft(c, s, kind)
        have = c.d.get("signer") and os.path.isfile(c.d.get("keyFile") or "")
        usable = os.path.isfile(j["keyFile"])
        with contextlib.suppress(Stop):
            try:
                mark_of(c.d, j["signer"])
            except SetLost:
                usable = False
        if not usable:
            raise Stop(1, f"{ALIEN[kind]}。让它生效也没有用：你那把新日常钥匙的文件或见证文件没了，它签不了名", f"能挡的只有现在的日常钥匙，马上：{act(s)}" if have else
                       "现在的日常钥匙也没有了的话，这个工具没有办法：马上告诉别人不要再往这个地址付款；别的账户用同一个备份种子的，现在就搬走资产")
        say(f"！！{ALIEN[kind]}。\n" + (f"现在的日常钥匙还能用，就不要让它生效，马上：{ME} " + ("evacuate --to 安全地址" if s["escalated"] else f"veto --pending {h64(s['pendingRoot'])}")
                                       + "\n真的用不了（例如忘了口令），才走下面这一步。" if have else "这里没有现在的日常钥匙，谁也否决不了它。") + "让它生效，日常钥匙就是你的了，备份钥匙仍是小偷的：绑定以后要马上把资产搬到一个用新种子开的账户。")
        typed(c, *((CANNOT_USE, f"现在的日常钥匙真的用不了，就输入这句话 “{CANNOT_USE}”") if have else ()))
        data = O.finalize_data()
    else:
        mark_own(c, s)
        if left > 0:
            say(f"还没到时候：{span(left)}后（{when(s['readyAt'])}）才能生效。\n下一步：到时候再运行 {ME} finalize。监控不要停。")
            return 3
        data = O.finalize_data() if new is None else O.finalize(new, up, c.d["chainId"], c.d["address"], c.d["codeHash"], ask)
    rpc = steady()
    gas = max(ACC.word(rpc(u, "eth_estimateGas", [{"from": O.ANYONE, "to": c.d["address"], "data": "0x" + data.hex()}])) for u in up)
    say("等待期已满。这一步不用钥匙，谁发都一样。")
    show(c, "finalize.data", c.d["address"], data, gas * 5 // 4 + 20_000)
    say(again or f"发出以后，再运行一次 {ME} finalize，它会把新钥匙绑定好。")
    return 0


CASES = f"""{RESTORED}。
文件夹里的状态、台账（ledger）和高水位（mark）一起回到了过去，互相对得上，程序不一定看得出来。先停下，看是哪一种：

第 1 种：原来那台电脑上的文件夹没动过，这一份副本也一次都没签过。
    删掉副本，继续用原来那台。
第 2 种：只有状态文件（keys/kN）丢了或旧了；ledger 和 mark 都是一直在用的原件；别处不会再有人用这把钥匙签名。
    {ME} rotate --from-reserve      取一片保留叶子，只用来换钥匙
第 3 种：其他情况。包括 ledger 或 mark 也是恢复来的，别处可能还在签，或者说不清。
    这把日常钥匙不再签任何东西，也不要用保留叶子（用过的会再给一次）。用备份钥匙：
    {ME} recover --from 另存的account.json --account 新文件夹 --backup-file 种子文件 --new-backup 下一个序号

整台电脑没了，手里只有拷出来的钥匙文件：属于第 3 种。

都不是：文件夹一直在用，没有恢复、拷贝过，链上却有不是你签的操作：钥匙被偷了。
    {ME} rotate --stolen"""


def cmd_restored(a) -> int:
    try:
        c = Ctx(a, need=a.case is not None)
    except Stop:                                          # the explanation is for everybody, also with a damaged account.json
        if a.case is not None:
            raise
    say(CASES)
    if a.case is None:
        say(f"\n分清楚以后运行 {ME} restored --case 1（或 2、3），这个文件夹就会照着拒绝签名。拿不准就选 3。")
        return 0
    c.lock()
    write_json(c.at("DO-NOT-SIGN.json"), {"case": a.case, "time": now()})
    say(f"\n记下了：第 {a.case} 种。这个文件夹里的日常钥匙不再付款、不再否决" + ("，只能 rotate --from-reserve。" if a.case == 2 else "，什么都不签。"))
    if a.case == 1:
        say("现在删掉这个副本。如果标错了文件夹（这里其实是原件），删掉里面的 DO-NOT-SIGN.json 即可恢复。")
    return 0


# ---------------------------------------------------------------- rehearsal, watch, paper

def cmd_drill(a) -> int:
    c = Ctx(a)
    c.lock()
    s, _, _ = see(c)
    say("演练：打开两份钥匙文件，和链上对照，让备份钥匙签一条演练消息。不发任何东西，不用叶子，签名用完就丢。")
    B.need_openssl()
    everyday(c, s)
    say("好的：日常钥匙文件能打开，口令对，是账户现在的钥匙，签名状态也正常。")
    if not s["backupRoot"]:
        raise Stop(1, "这个账户没有备份钥匙，无法演练", "尽快搬到一个有备份钥匙的新账户")
    seed = open_seed(c, os.path.abspath(os.path.expanduser(a.backup_file or c.d.get("backupFile") or "")))
    sk, pk = B.derive(seed, max(0, c.d["backupIndex"]))
    if backup_root(c, pk) != s["backupRoot"]:
        raise Stop(1, "备份种子能打开，但不是账户现在的备份钥匙（或者序号变了）", "找另一份种子文件；找不到就趁日常钥匙还在，搬到新账户")
    msg = B.rehearsal_digest(c.d["chainId"], c.d["address"], os.urandom(32))
    if not ACC.S.verify(msg, B.sign_checked(sk, msg), pk):
        raise Stop(1, "备份钥匙的演练签名验证不过", "不要用这台电脑恢复，换一台再试")
    say("好的：备份种子能打开，口令对，两套程序签出的结果相同，验证通过。真要恢复时能用。\n记下今天的日期，一年内再演练一次。")
    return 0


def roots(c: Ctx):
    """(ROOT, BACKUPROOT) from the owner's own files, never from the chain."""
    return "0x" + c.d["root"], h64(backup_root(c, bytes.fromhex(c.d["backupPk"]))) if c.d.get("backupPk") else "0x0"


def cmd_watch(a) -> int:
    c = Ctx(a)
    root, br = roots(c)
    q = shlex.quote
    base = f"{c.d['address']} " + " ".join(f"--rpc {q(u)}" for u in c.urls) + f" --state {q(c.at('watch.json'))}"
    notify = f"python3 scripts/watch_notify.py {base} --name {q(a.name)} --notify 你的通知程序"
    say(f"{CD}\n监控每小时看一次账户。恢复只有等待期内能否决，没有监控就等于没有这道防线。最好在另一台一直开着的机器上再装一份，用别家的 RPC，--name 也换一个，不然分不清每天的消息是哪台发的。\n"
        f"\n1. 做基准（换过钥匙或恢复过的，先把旧的基准文件移走。只在手工运行时用 --accept；两个值来自你自己的钥匙，不是从链上抄的）：\npython3 scripts/recovery_watch.py {base} --accept {root} {br}\n"
        f"\n2. 发一条测试消息，确认手机真的收到（没有通知程序就去掉 --notify，只弹在这台 Mac 上）：\n{notify} --test\n"
        f"\n3. 生成定时任务，照它说的安装（这是 macOS 的；Linux 把最后的 --plist 换成 --systemd 或 --cron）：\n{notify} --plist\n"
        "\n每天会有一条“还在看”的消息。哪天没有了，就是监控停了。换钥匙或恢复生效以后，要把旧的基准文件移走，再做第 1 步。")
    j = read_json(c.at("recover.json"))
    if j and j.get("root"):
        nb = h64(backup_root(c, bytes.fromhex(j["newBackupPk"]))) if j["newBackupPk"] else "0x0"
        say(f"\n你自己的恢复正在进行：生效以前，在定时命令里加上\n--expect 0x{j['root']} {nb}\n这样它不会当成失窃反复报警。生效后去掉，重新做第 1 步。\n"
            "以前否决过恢复的（evict 也算一次）：先把旧的基准文件移走，重做第 1 步，再加 --expect。每台监控机器都要做。"
            "\n没做完以前，告警会叫你否决，不要照做：先对照新根是不是上面这个。")
    if any(rpc_text(types.SimpleNamespace(urls=[u])) == "你的RPC地址" for u in c.urls):
        say("\n注意：有的 RPC 地址里可能带着你的访问密钥，这些命令不要发给别人。")
    return 0


PROCESSOR, TRANSISTORS = "0xb1024b89886b9a34aa4ff5f31c411d708b20a14c", "0xcc42ba5de07f01b472a5b14cf45abcca79eb8087"
HOME_URL = "https://github.com/BruceLanLan/tapeout-pq-account"


def checksum(address: str) -> str:
    """EIP-55: a mistyped letter is noticed."""
    x = address[2:].lower()
    return "0x" + "".join(ch.upper() if int(q, 16) > 7 else ch for ch, q in zip(x, ACC.keccak(x.encode()).hex()))


def cmd_card(a) -> int:
    c = Ctx(a)
    d = c.d
    hidden = [shown(u) == "你的RPC地址" for u in d["rpcs"]]                     # a path may hold a key: not printed, but the paper must say so
    servers = [f"第{i}个RPC的完整地址" if h else shown(u) for i, (h, u) in enumerate(zip(hidden, d["rpcs"]), 1)]
    rpcs = "\n              ".join(f"第 {i} 个：{O._name(u)}，完整地址：________________________________" if h else shown(u) for i, (h, u) in enumerate(zip(hidden, d["rpcs"]), 1)) \
        + ("\n              ！！有横线的，要自己从 account.json 的 rpcs 里把完整地址抄上去：它可能带着你的访问密钥，所以没有印出来。\n"
           "              不抄，电脑没了的那天下面的命令就缺这个地址。抄了，这张纸就不要给别人看。" if any(hidden) else "")
    whole = f"{ME} recover --address {checksum(d['address'])} --chain {d['chainId']} --code-hash {d['codeHash']} " + " ".join(f"--rpc {u}" for u in servers) \
        + f" --backup-file 种子文件 --new-backup {d['backupIndex'] + 1}"
    if d["backupIndex"] < 0:
        whole = "（这个账户没有备份钥匙：电脑没了就没有办法）"
    fill = "  “第几个RPC的完整地址”：换成你抄在上面 RPC 地址那里的，不能照这几个字输入。\n" if any(hidden) and d["backupIndex"] >= 0 else ""
    main = d["chainId"] == 56                             # the main processor and its transistors are there
    circ, trans, ids = (checksum(PROCESSOR), checksum(TRANSISTORS), "0,1") if main else ("________________", "________________", "______________________")
    names = "                                   （编号 0 是 NAND，1 是 LATCH；写命令时只写 0,1）\n" if main else ""
    where, helpers = set_of(d.get("signer") or ""), ""
    fives = "  用见证机器的，上面和下面的命令后面都要加：--witness 第一份 --witness 第二份 --witness 第三份 --witness 第四份 --witness 第五份\n" if where else ""
    if where:
        with contextlib.suppress(W.Bad, OSError, ValueError):
            helpers = "  见证机器          " + "，".join(p["name"] for p in W.pairs_in(where)) + "\n                    （五份配对文件是秘密，另一份在：________________。换电脑恢复时，命令后面加五个 --witness 配对文件）\n"
    text = f"""抗量子账户 恢复卡                                        打印日期 {time.strftime('%Y-%m-%d')}
（没有秘密，可以打印。口令不要写在这张纸上。）

账户地址      {checksum(d['address'])}
链 ID         {d['chainId']}
代码哈希      {d['codeHash']}
备份验证器    {d['verifier']}
备份序号      {d['backupIndex'] if d['backupIndex'] >= 0 else '没有备份钥匙'}
备份公钥      {d.get('backupPk') or '没有备份钥匙'}
              （这些工具都没了，也能用种子文件和口令算出备份钥匙：docs/BACKUP-SEED-zh.md，派生名称 TAPEOUT-PQ-BACKUP-v1）
恢复等待期    {d['recoveryDelay'] / 86400:g} 天
RPC 地址      {rpcs}
部署交易      {d['deployTx'] or '（没有记录）'}
付手续费的地址  ________________（自己填；它的私钥也要另存一份，恢复那天要用它发交易）
工具          {HOME_URL}
              另存一份在：________________（和备份种子放在一起，到时候不用找）
安全地址      {d.get('safeAddress') or '________________（自己填：和这个账户的钥匙都无关）'}

要搬走的资产（自己填，变了就改；工具不会替你找，没写进命令的就留在旧地址）
  代币合约（--token）              ______________________________________________
  电路等 NFT（--nft 合约:编号）    合约 {circ}  编号 ______________________
  晶体管等 ERC-1155（--erc1155）   合约 {trans}  编号 {ids}
{names}  其他                             ______________________________________________

什么放在哪里
  签名文件夹        {c.dir}（只在这台电脑上用，不要拷贝着用）
  日常钥匙文件      {d.get('keyFile')}      另一份在：________________
                    （另一份只用来放回原处；换了电脑它不能签名，要用备份钥匙）
  备份种子文件      离线介质，在：________________
  account.json      另一份在：________________
  两个口令          分开写在纸上，在：________________（不写口令本身）
{helpers}
收到“有人发起恢复”的告警，第一个小时
  0. {CD}
  1. 问清楚是不是自己或家人发起的。说不清就当失窃处理。
  2. {ME} status      看还剩多少时间，能不能否决。新根看着像你的也要看它：
     小偷可以抄你的新日常钥匙，换上他的备份钥匙。status 说不是你的，就是盗窃。
  3. 已经有安全的新账户：马上搬资产。照上面“要搬走的资产”填全，每种都可以写多次，没有的去掉：
     {ME} evacuate --to 安全地址 --token 代币合约 --nft 电路合约:编号,编号 --erc1155 晶体管合约:编号,编号
  4. 还没有：先否决，再用新的备份种子开新账户，验收后搬过去。
     {ME} veto --pending 告警里的新根
     告警说不能否决（escalated）：跳过否决，直接搬。
     （最多否决两次：第三次发起的恢复叫 escalated，谁也否决不了，要等 3 倍时间。所以否决只是争取时间，搬走才算完。）
  5. 每一笔发出后都用 {ME} landed 交易哈希 确认“成了”。
  6. 通知别人不要再往旧地址付款。换日常钥匙赶不走拿着备份钥匙的人。

日常钥匙文件或它的口令被偷、被人看过（status 看不出来：钥匙被抄走，链上没有痕迹）
  1. 马上 {ME} evacuate --to 安全地址，把资产先搬走（代币和 NFT 也要写上，同上面第 3 条）。
     没有安全地址：先在另一台干净的设备上建一个自己的普通钱包，搬到那里。
  2. 还要用这个账户，而且这台电脑没被人控制过：{ME} rotate 换一把新的日常钥匙。
     可能被控制过，就不要在这台电脑上换钥匙：新钥匙也会被看到。
  3. 工具说链上用过的叶子比记录的多：小偷已经在用了，第 1、2 步都会被拒绝。马上：
     {ME} rotate --stolen
     它只换钥匙。发出去要快，手续费给高。上链以后用新钥匙 evacuate。
     小偷先换了钥匙，或者它没成：只剩备份钥匙 {ME} recover。

日常钥匙没了，这台电脑还在
  {ME} recover --backup-file 种子文件 --new-backup {d['backupIndex'] + 1}

整台电脑没了，只有这张卡和备份种子（先装好上面写的工具；抄成一整行，不要断开；“种子文件”换成它的位置，位置里有空格就加引号）
  {whole}
{fives}{fill}  有另存的 account.json：{ME} recover --from 另存的account.json --account 新文件夹 --backup-file 种子文件 --new-backup {d['backupIndex'] + 1}

恢复发起以后
  要等 {d['recoveryDelay'] / 86400:g} 天，然后 {ME} finalize

{RESTORED}。
  {ME} restored      说明三种情况怎么办
"""
    say(text)
    if a.out:
        f = os.path.abspath(os.path.expanduser(a.out))
        if os.path.exists(f):
            raise Stop(1, f"{f} 已经存在", "换一个文件名")
        write(f, cmds(text, rpc=False))
        say(f"已写到 {f}")
    return 0


# ---------------------------------------------------------------- what went wrong, in plain words

BEHIND = ("链上用过的叶子比这里记录的多。可能是这个文件夹被恢复成了旧的，也可能是有人在别处用这把日常钥匙签过名。这个文件夹在这里不能照常签名",
          f"先想一想：这台电脑或这个文件夹还原过、拷贝过吗？有过，或者说不清：{ME} restored。确定没有，就是钥匙被偷了，马上：{ME} rotate --stolen（换掉钥匙，他就不能再转账）")
ONLY_BACKUP = f"只剩备份钥匙，马上：{ME} recover --backup-file 种子文件 --new-backup 下一个序号。日常钥匙还没换掉的话，等待期里小偷仍能转账、能否决"
WHY = [                                                   # part of a message from owner_v6.py: (what, what next); the first that fits
    ("This signer has no other leaf", lambda m: ("这片保留叶子签过的操作还可能上链，这里没有别的叶子了" + ("。恢复还在等待，这片叶子没有否决它" if O.PENDING in m else ""),
     ("这片叶子作废了，不能再发。" if "is burned" in m else f"发它：{ME} resend" + ("，一上链就用新钥匙 veto 或 evacuate" if O.PENDING in m else "") + "。")
     + f"确定过期以后：{ME} rotate --from-reserve，或者用备份钥匙 recover")),
    ("without first=", ("那片保留叶子只能单独换钥匙", f"去掉 --first，再运行 {ME} rotate；换好以后马上用新钥匙搬资产")),
    ("and only for that: give replaces=", lambda m: (f"那片保留叶子是用来代替叶子 {re.search('replaces=([0-9]+)', m)[1]} 的", f"再运行 {ME} rotate，加 --replaces {re.search('replaces=([0-9]+)', m)[1]}")),
    ("give also=True and no replaces=", ("那片保留叶子不是用来代替别的操作的", f"再运行 {ME} rotate，加 --also，不加 --replaces")),
    ("taken and has signed nothing", ("那片叶子取了，但什么都没签", "用同样的参数再运行原来的命令，会用上它")),
    ("signed earlier can still land", lambda m: (lambda n: (f"叶子 {n} 以前签过一笔，还可能上链", f"要发的就是那笔：{ME} resend {n}。"
     f"要用新的代替它：加 --replaces {n}（过期了也这样）。两笔都要：加 --also"))(re.search(r"leaf (\d+)", m)[1])),
    ("the account was there before block", ("account.json 里的 sinceBlock 比开户的区块晚，前面的操作会漏掉", "用另存的 account.json 对照 sinceBlock 这一项")),
    ("gives no usable answer", lambda m: (f"RPC {m.split(' gives no')[0].split()[-1]} 的回答不像样，说不准。它说的是：「{clean(m, 200)}」", "过一分钟再问。还是这样，就用 --rpc 只列出其他的（至少两个不同运营方）")),
    ("nothing stored beside the signer says", lambda m: (f"恢复已经生效，但这里没有存下你签的那份恢复，证明不了链上的备份钥匙是你选的那把（{re.search('0x[0-9a-f]+', m)[0]}）",
     f"当成小偷换上了他的：{ME} finalize --lost-backup 绑定新钥匙，马上 {ME} evacuate --to 安全地址，搬走资产")),
    ("answers with an error or something unusable", lambda m: (f"RPC {m.split(' answers with')[0].split()[-1]} 的回答不像样，说不准。它说的是：「{clean(m, 200)}」", "过一分钟再问。还是这样，就用 --rpc 只列出其他的（至少两个不同运营方）")),
    ("was changed or is not this signer's", lambda m: (f"存下的签名被改过，或者不是这把钥匙的（{m.split(' was changed')[0]}），不能相信它", "查清谁动过这个文件夹；有另存的原件就放回去")),
    ("denied= must name exactly", ("问你的时候，链上又多了一笔操作", f"再运行 {ME} rotate --stolen，逐条再确认一次")),
    ("folder is not the current one", ("这个文件夹里的签名状态不是最新的，像是恢复来的", f"{ME} restored")),
    ("no last rotation was begun here", ("签名状态打不开，也没有开始过最后一次换钥匙", f"{ME} restored")),
    ("the account's history", ("两个 RPC 都要能查这个账户的历史操作，现在查不到", "用 --rpc 换上能查历史日志（eth_getLogs）的 RPC，至少两个不同运营方，再运行同一条命令")),
    ("disagree on what the account has executed", ("几个 RPC 给出的历史操作不同", "等一分钟再运行。一直这样就用 --rpc 换一个")),
    ("earlier since=", ("RPC 给出的历史操作不全", "用 --rpc 换上能查历史日志（eth_getLogs）的 RPC，再运行同一条命令")),
    ("has LANDED", ("要代替的那笔，或它后面的一笔，已经上链", f"先用 {ME} landed 交易哈希 查清是哪笔，再决定要不要重付")),
    ("has signed nothing", ("要代替的那片叶子没有签过东西", f"{ME} status 看叶子号")),
    ("behind the chain", BEHIND),
    ("is pending. If it is not yours", (f"有一个恢复正在等待，这时付款要先弄清它是不是你的", f"{ME} status。不是你的：veto 或 evacuate；明知如此还要付款：加 --pending 新根")),
    ("no recovery is pending", ("链上没有等待中的恢复", f"去掉 --pending；{ME} status")),
    ("escalated", ("这次恢复已经不能否决，换钥匙也挡不住它", f"搬走资产：{ME} evacuate --to 安全地址；只剩保留叶子时用 rotate --pending 新根 --first 地址 金额")),
    ("RPCs disagree", ("几个 RPC 的说法不同", "等一分钟再试。一直这样，就有一个在说错话：用区块浏览器查一下是哪个，再用 --rpc 只写出说得对的那几个（至少两个不同运营方）")),
    ("two RPCs from different operators", ("要两个不同运营方的 RPC", "用 --rpc 给出至少两个")),
    ("chain's time and this machine's differ", ("这台电脑的时间和链上差了两分钟以上", "校准电脑时钟；时钟没错就是 RPC 卡住了，换一个")),
    ("no contract at", ("链上这个地址没有合约：多半是地址抄错，或者链选错了", "拿恢复卡逐个字对一遍账户地址和链 ID")),
    ("the checksum of", ("地址抄错了：大小写校验不对", "从原处重新拷贝地址")),
    ("is the zero address", ("这是零地址，付过去就没了", "核对地址")),
    ("is not an address", ("这不是一个地址", "核对地址：0x 加 40 个十六进制字符")),
    ("is not a root", ("--pending 要写 0x 开头的新根", "从告警里原样拷贝")),
    ("balance", ("余额不够", "改小金额，或者先充值")),
    ("the call would fail", ("试跑的结果是会失败：对方合约拒收，代币不够，或者资产被它的合约锁住", "核对收款地址和金额")),
    ("lifetime must be", ("--minutes 是 6 到 1440", "改好再运行")),
    ("does not hold the account's backup key", ("这个种子不是账户现在的备份钥匙", "找另一份备份种子文件")),
    ("next backup key's index", ("--new-backup 要比现在的序号大，并且小于 32", f"{ME} status 看现在的序号")),
    ("already signed for another step", ("这把新钥匙已经为另一次换钥匙或恢复签过，不能再用", "加 --new-key 换一把新的")),
    ("has already been used", ("这把新钥匙已经用过", "加 --new-key 换一把新的")),
    ("reserved leaf", ("那片保留叶子是为另一种操作取的", f"用和上次一样的参数再运行 {ME} rotate")),
    ("recovery delay must be", ("等待期是 3 到 90 天", "改 --delay-days")),
    ("not bound to this chain", ("日常钥匙还没有绑定到这个账户", "刚开户就再运行一次 accept；否则核对 --account")),
    ("not the account's everyday key", ("这把日常钥匙不是账户现在的钥匙", f"{ME} status")),
    ("needs OpenSSL", ("要 OpenSSL 3.5 以上（备份钥匙用两套程序核对）", "安装它，或者用环境变量 OPENSSL 指出位置")),
    ("implementations disagree", ("两套签名程序的结果不同：有一套不对，可能会泄露种子。备份钥匙的签名已经丢弃，没有交出来，也没有存", "不要用这台电脑，换一台，重新装好 OpenSSL 再试")),
    ("could not sign:", ("OpenSSL 没能签名", "用 python3 scripts/doctor.py 检查 OpenSSL")),
]


def plain(m: str):
    for part, what in WHY:
        if part in m:
            return what(m) if callable(what) else what
    return f"没有通过检查：「{m}」", f"{ME} status"


def explain(e: BaseException):
    """(exit code, what is wrong, what next)"""
    if isinstance(e, Stop):
        return e.code, e.why, e.then
    if isinstance(e, W.Bad):
        return 2, *e.args
    m, x = clean(e), e
    if isinstance(e, RH.RemoteHighWaterError):            # witnesses: never a hint to a reserved leaf, only to the backup key
        if isinstance(e, RH.PinError):
            return 1, f"这台电脑上记见证机器的文件坏了（{clean(e, 200)}）", f"{ME} status"
        race = ""
        with contextlib.suppress(Exception):              # a damaged file: then the general advice
            race = stuck(SEEN[0])
        return 3, "见证机器没有凑够 4 台的确认，所以没有放出签名。可能是断网、关机，也可能有机器的记录不对", \
            race or f"{ME} status 看是哪几台。恢复以后运行同一条命令，会接着做，不会多用叶子。以前签好的数据还在 {WHERE[0] or 'out'} 文件夹里，照样能发。一直凑不够，就用备份钥匙（要等满等待期）"
    while x and not hasattr(x, "server"):
        x = x.__cause__ or x.__context__
    who = f" {x.server}" if x else ""
    leave = "过一会儿再运行同一条命令。还是这样就不用它：--rpc 只列出其他的，至少两个不同运营方"
    if isinstance(e, O.WouldFail) and getattr(e, "signed", None):
        return 1, "最后一次换钥匙签好了，但试跑会失败：小偷可能抢先换了钥匙，或者用掉了最后那片叶子。不会再签第二份", ONLY_BACKUP
    if isinstance(e, O.WouldFail):
        leaf = "" if e.leaf is None else f"叶子 {e.leaf} 已经用掉。"
        return 1, f"签好以后试跑，结果会失败，所以没有交给你。{leaf}", \
            ("这是保留叶子，不能代替；原因会过去的话，过后用 resend" if "(reserved leaf" in m else f"查清原因（余额、收款合约）再重签，加 --replaces {e.leaf}" if e.leaf is not None else "过几分钟再运行同一条命令")
    if isinstance(e, O.Unchecked):
        x = e.signed
        return 3, "签好了，也存盘了，但 RPC 没有回答，还没试跑" + ("" if x.leaf is None else f"（叶子 {x.leaf}）"), \
            f"不要重签。过一会儿运行 {ME} resend " + ("recovery" if x.leaf is None else str(x.leaf))
    if isinstance(e, KF.BadKeyFile):
        f = re.split(": | is not a ", m)[0]
        return 1, f"{'日常钥匙' if '/keys/' in f else '备份种子'}文件打不开：口令不对，或者文件坏了（{f}）", "再试一次；还不行就用另一份拷贝"
    if x and ("answers with an error" in m or "failed during the checks" in m or type(e) is RuntimeError and re.match(r"eth_\w+: ", m)):
        return 3, f"RPC{who} 回答了一个错误，或者中途没有回答。它说的是：「{clean(x, 200)}」", leave
    if O.OVER.strip() in m:
        why = next((zh for en, zh in (
            ("changed the key already", "小偷已经换掉了日常钥匙"), ("was used on the chain", "最后那片叶子在链上已经用掉了"),
            ("was handed out before", "最后那片叶子已经交出去过，不能再用（也可能是上次刚记进台账就断了：那片叶子丢了，它什么都没签）"),
            ("Signer.recover() before", "这把钥匙取过保留叶子，这个文件夹不算原件"), ("do not fit each other", "台账和签名状态对不上，这不是一直在用的那个文件夹"),
            ("is burned", "最后那片叶子签坏了，作废了")) if en in m), "最后一次换钥匙做不成")
        return 1, f"{why}。这把日常钥匙到此为止", ONLY_BACKUP
    if "different servers must answer" in m or "every RPC must answer" in m:
        dead = [t.partition(": ")[0] for t in m.partition("silent. ")[2].split("; ") if ": " in t and not t.endswith(": answered")] or re.findall(r"and (\S+(?:, \S+)*) does not", m)
        return 3, "没有回答的 RPC：" + "，".join(dead) + "。" + ("至少要两个不同的 RPC 回答，所以只配了两个时，坏一个就什么都做不了" if "different servers" in m else "这一步每个 RPC 都要回答"), \
            "等它恢复；或者用 --rpc 只列出能用的（至少两个不同运营方，每个前面都写 --rpc），再运行同一条命令。平时最好在 account.json 的 rpcs 里放三个"
    if isinstance(e, O.Refuse) or isinstance(e, B.OpenSSLMissing):
        code = 3 if "servers must answer" in m or "every RPC must answer" in m or "ask again" in m or "nobody knows" in m.lower() else 1
        return (code, *plain(m))
    if "tree exhausted" in m:
        return 1, "这把日常钥匙的叶子全用完了，连保留叶子也没有了", f"签过的还能发：{ME} resend。否则用备份钥匙：{ME} recover"
    if "may use reserved leaf" in m:
        return 1, "取出来的这片保留叶子已经签过，不能再签别的，也不能代替", \
            f"发签过的那笔：{ME} resend。确定过期以后：{ME} rotate --from-reserve，或者用备份钥匙 recover"
    if isinstance(e, PQ.ReserveOnly):
        return 1, "只剩保留叶子，它只能用来换钥匙，不能付款，也不能单独否决", f"{ME} rotate；同时要否决就加 --pending 新根，要先搬资产就加 --first 地址 金额"
    if isinstance(e, PQ.RecoveryInFlight):
        return 1, "上一次取保留叶子没有做完", f"再运行一次 {ME} rotate --from-reserve"
    if isinstance(e, PQ.StateLost) and "behind the chain" in m:
        return (1, *BEHIND)
    if isinstance(e, (PQ.StateLost, PQ.KeyReuse, PQ.LeafReuse, PQ.ModeMismatch, PQ.LegacyFormat)):
        return 1, "签名状态丢了、旧了，或者和台账、高水位对不上。这样的文件夹可能是恢复或拷贝来的，不能拿来签名", f"{ME} restored，看属于哪种情况"
    if isinstance(e, PQ.BindingMismatch):
        return 1, "日常钥匙绑定的是另一个账户、另一条链或另一期", f"核对 --account；{ME} status"
    if isinstance(e, FileNotFoundError):
        return 1, f"找不到文件 {e.filename or ''}", f"文件放回原处；签名状态、ledger、mark 丢了的话看 {ME} restored"
    if isinstance(e, PermissionError):
        return 1, f"没有权限读写 {e.filename or ''}", "检查文件的主人和权限"
    if isinstance(e, (urllib.error.URLError, http.client.HTTPException, ConnectionError, TimeoutError, json.JSONDecodeError)):
        return 3, f"RPC{who} 没有回应（{type(e).__name__}）", leave
    if isinstance(e, OSError):
        return 1, f"读写文件出错：{e.strerror or type(e).__name__}" + (f"（{e.filename}）" if e.filename else ""), "检查磁盘和文件，再运行同一条命令"
    if isinstance(e, KeyboardInterrupt):
        return 1, "你中断了命令", "再运行同一条命令，会接着做"
    if isinstance(e, RuntimeError) and any(part in m for part, _ in WHY[-2:]):
        return (1, *plain(m))
    tb = e.__traceback__
    while tb and tb.tb_next:
        tb = tb.tb_next
    return 1, f"程序出错了：{type(e).__name__}" + (f"（{os.path.basename(tb.tb_frame.f_code.co_filename)}:{tb.tb_lineno}）" if tb else ""), \
        f"不要反复试。先看 {ME} status"


def report(code: int, why: str, then: str) -> int:
    say(f"\n{'还不能确定' if code == 3 else '停下了'}：{why}。")
    say("这次运行签过叶子 " + "、".join(dict.fromkeys(SIGNED)) + f"（内容看 {ME} status）。" if SIGNED else "这次运行没有签任何东西。")
    if then:
        say(f"下一步：{then}。")
    return code


def warned(message, category, filename, lineno, file=None, line=None):
    if issubclass(category, PQ.LeafWarning):
        n = re.search(r"(\d+)/(\d+)", str(message))
        say(f"注意：叶子用了 {n[1]} / {n[2]} 片。" + (f"尽快换钥匙：{ME} rotate" if "now" in str(message) else "该准备换钥匙了") if n else "注意：正在用保留叶子")
    elif not issubclass(category, (DeprecationWarning, ResourceWarning)):
        say(f"注意：{clean(message)}")


# ---------------------------------------------------------------- command line

HELP = f"""抗量子账户（v6）的主人命令。每个命令都有 --help 和例子。

  开户      init  backup  deploy-data  accept
  平时      status  pay  resend  landed
  出事      veto  evacuate  rotate  evict  restored  recover  finalize
  每年一次  drill；另有 watch（监控命令）、card（恢复卡）

这个工具不发交易，也从不要付款地址的私钥：它给出数据，由任何有币的普通地址发出去。
用哪个账户：--account（account.json 或它的文件夹），其次 ${ENV}，最后 {DEFAULT}。
退出码：0 完成；1 拒绝或失败（status：账户出事了）；2 命令写错或没有终端；3 还在等，或者还说不准。
{RESTORED}。"""


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="owner.py", description=HELP, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    sub = p.add_subparsers(dest="cmd", metavar="COMMAND", required=True)

    def add(name, f, what, example, *, rpc=True, yes=False, minutes=None):
        q = sub.add_parser(name, help=what, description=what, epilog=f"例子：\n  {ME} {example}", formatter_class=argparse.RawDescriptionHelpFormatter,
                           allow_abbrev=False)
        q.set_defaults(run=f)
        q.add_argument("--account", metavar="PATH", help=f"account.json 或它的文件夹；不写就用 ${ENV}，再不行用 {DEFAULT}")
        if rpc:
            q.add_argument("--rpc", action="append", metavar="URL", help="只在这一次改用这些 RPC（至少两个不同运营方）；要一直改，就改 account.json 里的 rpcs" if name != "init" else "RPC 地址，至少写两个，来自不同运营方")
        if yes:
            q.add_argument("--yes", action="store_true", help="不问 yes；只在本机测试链 31337 上有效")
        if name in ("init", "rotate", "recover", "evict"):
            g = q.add_mutually_exclusive_group()
            g.add_argument("--witness", metavar="PAIR", action="append", help="见证机器的配对文件，正好写五次（docs/WITNESS-zh.md）；" + ("以后不能改" if name == "init" else "不写就沿用现在的"))
            if name != "init":
                g.add_argument("--no-witness", action="store_true", help="新钥匙不用见证机器（不建议）")
        if minutes:
            q.add_argument("--minutes", type=int, default=minutes, help=f"签名的有效期，6 到 1440 分钟（默认 {minutes}）")
        return q
    seed = dict(metavar="FILE", help="备份种子文件，平时离线保存")
    q = add("init", cmd_init, "生成日常钥匙和备份种子，加密存盘并读回核对", "init --chain 97 --rpc https://a.example --rpc https://b.example --backup-file /Volumes/USB/seed.json")
    q.add_argument("--chain", type=int, metavar="ID", help="链 ID")
    q.add_argument("--height", type=int, default=12, help="树高（默认 12，约 4094 次签名），以后不能改")
    q.add_argument("--backup-file", **seed)
    q.add_argument("--backup-index", type=int, default=0, metavar="N", help="备份序号：种子的第一个账户是 0，以后每个账户用下一个")
    q = add("backup", cmd_backup, "new：做一个新的备份种子；check：核对种子文件和账户（每年一次）；leaked：记下种子泄露过", "backup check --backup-file /Volumes/USB/seed.json")
    q.add_argument("what", choices=["new", "check", "leaked"])
    q.add_argument("--backup-file", **seed)
    q = add("deploy-data", cmd_deploy, "给出部署账户的数据（没有 --verifier 时先给出验证器的）", "deploy-data --delay-days 30 --verifier 0x1234…", rpc=True)
    q.add_argument("--verifier", metavar="ADDRESS", help="链上 SLH-DSA 验证器的地址")
    q.add_argument("--delay-days", type=int, metavar="DAYS", help="恢复等待期，3 到 90 天，以后不能改；拿不准用 30")
    q = add("accept", cmd_accept, "验收部署好的账户，演练备份钥匙，绑定日常钥匙", "accept 0x账户地址 0x部署交易 --safe 0x安全地址")
    q.add_argument("address", metavar="ADDRESS")
    q.add_argument("tx", metavar="TX")
    q.add_argument("--backup-file", **seed)
    q.add_argument("--safe", metavar="ADDRESS", help="出事时把资产搬去哪里")
    q.add_argument("--sender", metavar="ADDRESS", help="平时付手续费的普通地址（只要地址），用来提醒余额")
    add("status", cmd_status, "账户现在怎样，下一步做什么（不用口令）", "status")
    q = add("pay", cmd_pay, "签一笔付款", "pay 0x收款地址 0.5", yes=True, minutes=60)
    q.add_argument("to", metavar="TO")
    q.add_argument("amount", metavar="AMOUNT", help="多少币，例如 0.5")
    q.add_argument("--token", metavar="ADDRESS", help="付这个代币，AMOUNT 是代币的个数")
    q.add_argument("--nft", metavar="CONTRACT:ID", action="append", help="转这个 ERC-721（例如电路），AMOUNT 写 1")
    q.add_argument("--erc1155", metavar="CONTRACT:ID", action="append", help="转 ERC-1155（例如晶体管）的这个编号，AMOUNT 是个数")
    q.add_argument("--pending", metavar="ROOT", help="明知有别人的恢复在等待，仍要付款：写它的新根")
    g = q.add_mutually_exclusive_group()
    g.add_argument("--replaces", type=int, metavar="LEAF", help="代替这片叶子签过的那笔")
    g.add_argument("--also", action="store_true", help="以前签过、没上链的也还要")
    q = add("resend", cmd_resend, "再给出一次已经签好的数据（不用新叶子）", "resend 3", yes=True, minutes=60)
    q.add_argument("leaf", metavar="LEAF", nargs="?", help="叶子号，或 recovery；不写就是最新的一笔")
    q = add("landed", cmd_landed, "问一笔交易的真实结果", "landed 0x交易哈希")
    q.add_argument("tx", metavar="TX")
    q = add("veto", cmd_veto, "否决别人发起的恢复", "veto --pending 0x告警里的新根", yes=True)
    q.add_argument("--pending", metavar="ROOT", required=True, help="告警里的 new root，原样拷贝")
    q.add_argument("--again", action="store_true", help="签过的那份还有效也重新签（再用一片叶子）")
    q = add("evacuate", cmd_evacuate, "把币和列出的代币、NFT 全部搬到安全地址", "evacuate --to 0x安全地址 --token 0x代币 --nft 0x电路合约:12,34 --erc1155 0x晶体管合约:0,1", yes=True, minutes=1440)
    q.add_argument("--to", metavar="ADDRESS", help="不写就用 account.json 里的 safeAddress")
    q.add_argument("--token", metavar="ADDRESS", action="append", help="可以写多次")
    q.add_argument("--nft", metavar="CONTRACT:ID[,ID…]", action="append", help="ERC-721（例如电路）的编号，可以写多次")
    q.add_argument("--erc1155", metavar="CONTRACT:ID[,ID…]", action="append", help="ERC-1155（例如晶体管）的编号，每个编号的全部数量，可以写多次")
    q = add("rotate", cmd_rotate, "换一把新的日常钥匙", "rotate", yes=True, minutes=60)
    q.add_argument("--pending", metavar="ROOT", help="同时否决这个恢复")
    q.add_argument("--first", nargs=2, action="append", metavar=("TO", "AMOUNT"), help="同一笔里先付款；有一个失败就全不算")
    q.add_argument("--stolen", action="store_true", help="日常钥匙被偷，而且小偷已经用过：逐条确认，然后用最后一片叶子换掉它")
    q.add_argument("--from-reserve", action="store_true", help="签名状态丢了：取一片保留叶子（先看 restored）")
    q.add_argument("--again", action="store_true", help="上次签的过期了：同一把新钥匙，再用一片叶子重签")
    q.add_argument("--new-key", action="store_true", help="放弃上次没做完的那把新钥匙，另生成一把")
    g = q.add_mutually_exclusive_group()
    g.add_argument("--replaces", type=int, metavar="LEAF", help="代替这片叶子签过的那笔")
    g.add_argument("--also", action="store_true", help="以前签过、没上链的也还要")
    q = add("restored", cmd_restored, "文件夹是恢复或拷贝来的，或者状态丢了：三种情况怎么办", "restored --case 3", rpc=False)
    q.add_argument("--case", type=int, choices=[1, 2, 3], help="记下是哪一种，这个文件夹就照着拒绝签名")
    q = add("recover", cmd_recover, "日常钥匙没了：用备份钥匙发起恢复", "recover --backup-file /Volumes/USB/seed.json --new-backup 1", yes=True, minutes=720)
    q.add_argument("--backup-file", **seed)
    g = q.add_mutually_exclusive_group()
    g.add_argument("--new-backup", type=int, metavar="N", help="以后的备份钥匙用同一个种子的这个序号（没用过的下一个）")
    g.add_argument("--no-backup", action="store_true", help="以后没有备份钥匙（危险，要另外输入一句话）")
    q.add_argument("--from", dest="source", metavar="ACCOUNT_JSON", help="换了电脑：你另存的 account.json；用 --account 给新文件夹")
    q.add_argument("--address", metavar="ADDRESS", help="连 account.json 也没有：账户地址，和 --chain、--code-hash、两个 --rpc 一起，照恢复卡抄")
    q.add_argument("--chain", type=int, metavar="ID", help="链 ID，见恢复卡")
    q.add_argument("--code-hash", metavar="HASH", help="代码哈希，见恢复卡")
    q.add_argument("--new-key", action="store_true", help="放弃上次没做完的那把新钥匙，另生成一把")
    q = add("evict", cmd_evict, "备份钥匙被偷、日常钥匙还在：否决小偷，同时发起自己的恢复，换掉两把钥匙", "evict --new-seed /Volumes/USB2/seed.json", yes=True, minutes=720)
    q.add_argument("--new-seed", metavar="FILE", required=True, help="新的备份种子文件，先用 backup new 做好")
    q.add_argument("--backup-file", metavar="FILE", help="旧的（被偷的）备份种子文件：发起恢复要用它签名")
    q.add_argument("--again", action="store_true", help="签过的那份还有效也重新签（再用一片叶子）")
    q.add_argument("--new-key", action="store_true", help="放弃上次没做完的那把新钥匙，另生成一把")
    g = q.add_mutually_exclusive_group()
    g.add_argument("--replaces", type=int, metavar="LEAF", help="代替这片叶子签过的那笔")
    g.add_argument("--also", action="store_true", help="以前签过、没上链的也还要")
    q = add("finalize", cmd_finalize, "等待期满后让恢复生效，再绑定新钥匙（运行两次）", "finalize")
    q.add_argument("--lost-folder", action="store_true", help="等待中的恢复是你自己发起的，而那把新日常钥匙没了（例如那台电脑没了）：核对种子，期满后让它生效，再恢复一次")
    q.add_argument("--backup-file", metavar="FILE", help="和 --lost-folder 一起用：那次恢复用的备份种子文件")
    q.add_argument("--lost-backup", action="store_true", help="只为搬走资产：恢复已经生效，而链上的备份钥匙不是你选的那把，也绑定新的日常钥匙")
    q = add("drill", cmd_drill, "演练：两份钥匙都能打开、能用；不发任何东西", "drill --backup-file /Volumes/USB/seed.json")
    q.add_argument("--backup-file", **seed)
    q = add("watch", cmd_watch, "给出监控的完整命令", "watch --name 我的账户")
    q.add_argument("--name", default="account", help="通知里显示的名字")
    q = add("card", cmd_card, "恢复卡：没有秘密，可以打印", "card --out ~/Desktop/card.txt", rpc=False)
    q.add_argument("--out", metavar="FILE")
    return p


def main(argv: list) -> int:
    os.umask(0o077)
    warnings.simplefilter("always")
    warnings.showwarning = warned
    for f in (sys.stdout, sys.stderr):
        if hasattr(f, "reconfigure"):
            f.reconfigure(errors="backslashreplace")       # a terminal that has no Chinese: ugly, but no crash half way
    a = parser().parse_args(argv)
    try:
        return a.run(a)
    except (Exception, KeyboardInterrupt) as e:  # noqa: BLE001   no traceback: it says nothing to an owner, and may show too much
        try:
            return report(*explain(e))
        except Exception:  # noqa: BLE001                 the explanation itself broke: still no traceback, and still what was signed
            return report(1, f"程序出错了：{type(e).__name__}", f"不要反复试。先看 {ME} status")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
