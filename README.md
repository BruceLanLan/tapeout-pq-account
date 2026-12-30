# 给 TapeOut 社区的礼物：抗量子账户

[English below](#english)

量子计算机如果真的能破解今天的钱包，TapeOut 的持有者该怎么办？这是我个人研究的一个答案，公开出来：合约、签名器、见证机器、监控、工具、测试和手册。拿去用、改、挑错都可以，MIT 许可（一个测试文件除外，见 [NOTICE](NOTICE)）。

> **先看这三句**
> - **未经第三方审计，只做过 AI 代理审查。不要放真实资产。**
> - 个人研究，不是 TapeOut 官方项目，不代表任何机构，不构成投资建议。
> - 只在 BSC 测试网用测试钥匙跑过，主网从来没有部署。

**今天要做什么？** 不用搬，也不用急。没人知道量子计算机哪一年能破解钱包，这里的账户现在也不能放真实资产。想准备的，可以先列一张清单，看看旧地址里有什么（要用电脑）。只用手机的，今天什么都不用做。这里只有代码和说明，**没有东西要领取，也不需要连接钱包**。

## 它是什么

TapeOut 的核心合约从不验签，只看是谁在调用。所以核心一行都不用改，以后有了经过审计的账户，持有者把资产转进一个**只认抗量子签名的账户**就行。

| 部件 | 做什么 |
|---|---|
| **日常钥匙**（WOTS+C） | 付款用，只依赖 keccak。每个编号只能签一次 |
| **备份钥匙**（SLH-DSA） | 不能直接付款，只能申请换钥匙。**但换成功就等于拿到整个账户**，所以同样要保管好 |
| **等待期**（3 到 90 天） | 换钥匙不会马上生效。日常钥匙能否决两次；第三次要等三倍时间，不能再否决 |
| **见证机器**（5 台里要 4 台，可选） | 帮日常钥匙记住签到第几号，防止电脑从备份恢复后重复签名 |

括号里的英文是算法名，看不懂可以跳过。“编号”在其他文档里叫“叶子”。

**等待期只是给您时间，不会自动保住资产。** 备份钥匙被偷：否决两次只能拖延，第三次谁也挡不住，要趁这段时间把资产搬走，或者换掉被偷的钥匙。日常钥匙被偷：小偷马上就能转账，等待期挡不住。所以要有人盯着账户，监控工具是 `scripts/watch_notify.py`。

## 真实跑过的结果

BSC 测试网，2026-12-23 到 12-26，这一轮 24 笔成功，1 笔失败（原因已查清）。每笔都有链接：[CHAPEL-FINAL](docs/CHAPEL-FINAL-zh.md)。

- 部署、验收、付款、换钥匙、否决小偷、等满 3 天后恢复生效，都走通了。
- 直接付一笔 155,427 gas（第一笔是 172,377），约为普通 BNB 转账的 7 倍。用的是小号钥匙（能签的次数少，只为测试），正式规格估计多几千。

## 从哪里看起

| 你想 | 看这里 |
|---|---|
| **从头到尾看懂整套方案** | [docs/SOLUTION-zh.md](docs/SOLUTION-zh.md) |
| 为什么这样选（偏技术） | [docs/FINAL-PLAN-zh.md](docs/FINAL-PLAN-zh.md) |
| 照着做一遍 | [docs/OWNER-GUIDE-zh.md](docs/OWNER-GUIDE-zh.md) |
| 装 5 台见证机器 | [docs/WITNESS-zh.md](docs/WITNESS-zh.md) |
| 查自己的旧地址：有什么、哪些搬不走（加两个 `--history` 还能查给过谁授权） | 本页“只想查一下自己的旧地址”；细节见 [docs/MIGRATION-zh.md](docs/MIGRATION-zh.md) 第 2a 节 |
| 想清楚换新账户，还是等原地址升级 | [docs/ADDRESS-UPGRADE-zh.md](docs/ADDRESS-UPGRADE-zh.md) |
| 看合约 | [src/PqAccount.sol](src/PqAccount.sol)、[src/SlhDsaVerifier.sol](src/SlhDsaVerifier.sol) |
| 自己写签名器 | [docs/SIGNER-SPEC-zh.md](docs/SIGNER-SPEC-zh.md)、[docs/WOTSC-FORMAT-zh.md](docs/WOTSC-FORMAT-zh.md) |
| 挑毛病 | [docs/audit/](docs/audit/)、[SECURITY.md](SECURITY.md) |

## 有三样东西会留在旧地址

以后真要搬家，下面三样不会跟着走，要先处理（**现在不用动**）：没提走的钱（记在晶体管合约里）；创建处理器得到的收入；用 `commitDesign` 登记过、还没兑现的设计（没登记过就不用管）。怎么处理见 [MIGRATION](docs/MIGRATION-zh.md) 第 2a 节。

检查工具能查前两样。**第三样它查不出；别的代币、挂单、质押和其他链上的东西，它也看不全**，每次运行都会写明。

## 只想查一下自己的旧地址

只读，不要私钥和助记词，不用连钱包，也不用装 Foundry 和 OpenSSL。下面是 Mac 的步骤；手机上做不了，这里也没有 Windows 的步骤。不查也没关系，现在不用搬。请人帮忙，只需要给他地址，**绝不要给私钥或助记词**。

1. 在这个网页点 Code → Download ZIP，解压。
2. 打开“终端”，输入 `cd` 和一个空格，把解压出来的文件夹拖进窗口，按回车。
3. 一行一行运行。第一次用 `python3` 时，系统可能要您装“命令行工具”，装完再运行一次。

```bash
python3 -m venv ~/tapeout-pq-venv
source ~/tapeout-pq-venv/bin/activate
python3 -m pip install --require-hashes -r requirements-checkup.lock
python3 scripts/wallet_checkup.py 0x您的地址 --rpc https://bsc-rpc.publicnode.com --rpc https://56.rpc.thirdweb.com
```

以后新开终端，先重做第 2 步，再运行 `source` 那一行和最后一行。

大约两分钟；免费节点偶尔拒答，工具写“没查成”就过几分钟再跑。写着 `CERTIFICATE_VERIFY_FAILED` 的，是从 python.org 装的 Python 还没有证书：打开“应用程序”里的 Python 文件夹，双击一次 `Install Certificates.command`。`--rpc` 后面是读链上数据的公共服务，它们会看到您的 IP 和这个地址。**这只是清单，不是叫您现在搬。任何人向您要私钥或助记词，都是骗子。**

## 在自己电脑上跑全部测试

需要 [Foundry](https://getfoundry.sh)、Python 3.9 以上、OpenSSL 3.5 以上。

```bash
python3 -m pip install --require-hashes -r requirements.lock
forge build
python3 scripts/doctor.py
forge test
python3 scripts/owner_v6_selftest.py
```

第一行报 `externally-managed-environment`，就先运行上一节的前两行，再重来。`forge build` 第一次会下载编译器；`doctor.py` 检查还缺什么，只看不改。最后一条在本机测试链上，把一个账户从部署走到恢复，不连任何真实网络。

## 要放真实资产，还差什么

1. **硬件签名设备。** 日常钥匙的编号绝不能重复用，设备断电、回滚后也要记得住。这里只有软件版和模拟。
2. **5 台真正分开的见证机器。** 程序有了，机器要您自己准备。到现在只在一台电脑上测过（5 个独立程序，和 5 个 Linux 虚拟机），没有在真实外网上跑过。
3. **第三方审计。** 我自己没有这个计划。

欢迎有能力的人接着做。

**没有放进来的：** 路线图、草稿、v7 草案、旧版合约，以及一部分实验和压力测试脚本（例如 `check_all.sh`、`chapel_final_run.py`、`mutate_v6.py`、`migrate_fork.py`、`wotsc_vectors.py`）。文档里提到、但这里找不到的文档、测试、脚本和报告，都没有公开，只能当作我当时的记录。提交编号指的也是没有公开的开发仓库；`verify_deployed.py` 因此只能用 `--set chapel` 核对 12 月 23、24 日的三个测试账户。

---

<a name="english"></a>
# A gift to the TapeOut community: a post-quantum account

What should TapeOut holders do if a quantum computer can break today's wallets? This is one personal answer, in the open: contracts, signer, witnesses, monitoring, tools, tests and guides. Use it, change it, find its faults. MIT licence (one test file is GPL-3.0, see [NOTICE](NOTICE)).

> **Read this first**
> - **Not audited by any third party; reviewed by AI agents only. Do not put real assets in it.**
> - Personal research. Not an official TapeOut project, does not speak for any institution, not investment advice.
> - It ran on BSC testnet with test keys only. It was never deployed on a mainnet.

TapeOut's core contracts never verify a signature, they only look at who is calling. So nothing in the core has to change: once an audited account exists, holders can move their assets into an account that accepts **post-quantum signatures only**.

- **Everyday key (WOTS+C)**: pays, relies on keccak only. Each index signs once.
- **Backup key (SLH-DSA)**: cannot pay, can only ask for new keys. **Once that succeeds it controls the whole account**, so guard it as well.
- **Witnesses (optional, 4 of 5)**: small programs on five other computers that remember which index was used, so a computer restored from a backup is refused when it tries to reuse an index, as long as at most one of the five is dishonest or rolled back. With two of them offline the everyday key can neither pay nor veto, while a pending recovery keeps running. They do not help against a stolen key. So far tested on one computer only (five processes, and five Linux virtual machines) ([WITNESS](docs/WITNESS-zh.md)).
- **Waiting period (3 to 90 days)**: the everyday key can veto twice. The third request waits three times as long and cannot be vetoed. A veto only buys time: use it to move the assets out or replace the stolen key. The wait does nothing against a stolen everyday key, and it helps only if somebody watches the account (`scripts/watch_notify.py`).

On BSC testnet, 2026-12-23 to 12-26: 24 transactions succeeded and 1 failed (cause known), from deployment to a recovery that took effect after 3 days. With a small test tree (256 signatures) a direct payment cost 172,377 gas the first time and about 155,400 later, against 21,000 for a plain transfer; through ERC-4337 it cost 222,362 to 239,549. Deployment cost about 3.0M and starting a recovery 1.2M to 2.9M. Links: [CHAPEL-FINAL](docs/CHAPEL-FINAL-zh.md).

**What is not new, and how strong it is.** The cryptography is borrowed. WOTS+C comes from SPHINCS+C (Kudinov, Hülsing, Ronen, Yogev; [paper](https://csrc.nist.gov/csrc/media/Events/2022/fourth-pqc-standardization-conference/documents/papers/sphincs-plus-c-pqc2022.pdf)), used here under an XMSS-style tree; the backup key is SLH-DSA-SHA2-128s (NIST FIPS 205); the account follows ERC-4337 v0.7. Pairing a small stateful signature for every day with a stateless one for emergencies was influenced by SHRINCS. What was put together here is the account contract, the veto and recovery rules, the signer's record keeping and the witnesses.

This is our own variant of WOTS+C: the message hash is keccak(digest ‖ salt), not bound to the public seed or the leaf address. No published theorem covers the whole construction and no cryptographer has reviewed our argument ([WOTSC-SECURITY](docs/WOTSC-SECURITY-zh.md), in Chinese). Our estimate is about 128 bits classically, limited by collisions on the signed digest; the known quantum attack on that path needs about 2^85 queries and an equally large quantum memory. The backup key is NIST category 1. Signing two messages with one index breaks that index: the median cost of a forgery falls to about 2^79 hashes, sometimes less.

**Run the tests.** You need Foundry, Python 3.9 or later and OpenSSL 3.5 or later (with SLH-DSA). In the repository folder:

```bash
python3 -m pip install --require-hashes -r requirements.lock
forge build
python3 scripts/doctor.py
forge test
python3 scripts/owner_v6_selftest.py
```

The last command takes an account from deployment to recovery on a chain on your own computer. Most guides are in Chinese; the contracts and code comments are in English. To report a problem see [SECURITY](SECURITY.md).

`scripts/wallet_checkup.py` is read-only: it lists what an old TapeOut address holds on BSC mainnet and what will **not** move with the assets: unwithdrawn balances in the transistor contracts and processor creator income. Unredeemed design commitments also stay behind, and the tool cannot see those ([MIGRATION](docs/MIGRATION-zh.md), section 2a). Use the four commands under “只想查一下自己的旧地址”; the RPC operators see your IP and the address. The result is a list, not a call to move anything now. Anyone who asks for your private key or seed phrase is a scammer.

Still missing before real assets: a hardware signer that never forgets a used index, five truly separate machines for the witnesses, and a third-party audit (I have no plan for one).

Not included: roadmap, drafts, older contracts, and some experiment and stress-test scripts. Any document, test, script or report that is mentioned but not found here was not published; read those mentions as a record only. Commit ids in the documents refer to the unpublished development repository.
