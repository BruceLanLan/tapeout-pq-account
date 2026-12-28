# 给 TapeOut 社区的礼物：抗量子账户

[English below](#english)

量子计算机如果真的能破解今天的钱包，TapeOut 的持有者该怎么办？这是我个人研究的答案，全部公开：合约、签名器、工具、测试和手册。拿去用、改、挑错都可以，MIT 许可。

> **先看这三句**
> - **未经第三方审计，只做过 AI 代理审查。不要放真实资产。**
> - 个人研究，不是 TapeOut 官方项目，不代表任何机构，不构成投资建议。
> - 只在 BSC 测试网用测试钥匙跑过，主网从来没有部署。

## 它是什么

TapeOut 的核心合约从不验签，只看是谁在调用。所以核心一行都不用改，持有者把资产转进一个**只认抗量子签名的账户**就行。

| 部件 | 做什么 |
|---|---|
| **日常钥匙**（WOTS+C） | 付款用，只依赖 keccak。每个编号只能签一次 |
| **备份钥匙**（SLH-DSA） | 不能直接付款，只能申请换钥匙。**但换成功就等于拿到整个账户**，所以同样要保管好 |
| **等待期**（3 到 90 天） | 换钥匙不会马上生效。日常钥匙能否决两次；第三次要等三倍时间，不能再否决 |

**等待期要有人盯着才有用。** 备份钥匙被偷后没人理会，小偷等满时间就能拿走账户。监控工具在 `scripts/watch_notify.py`。

## 真实跑过的结果

BSC 测试网，2026-12-23 到 12-26，这一轮 24 笔成功，1 笔失败（原因已查清）。每笔都有链接：[CHAPEL-FINAL](docs/CHAPEL-FINAL-zh.md)。

- 部署、验收、付款、换钥匙、否决小偷、等满 3 天后恢复生效，都走通了。
- 直接付一笔 155,427 gas（第一笔是 172,377），约为普通 BNB 转账的 7 倍。用的是小号钥匙，正式规格估计多几千。

## 从哪里看起

| 你想 | 看这里 |
|---|---|
| 一页看懂方案 | [docs/FINAL-PLAN-zh.md](docs/FINAL-PLAN-zh.md) |
| 照着做一遍 | [docs/OWNER-GUIDE-zh.md](docs/OWNER-GUIDE-zh.md) |
| 看合约 | [src/PqAccount.sol](src/PqAccount.sol)、[src/SlhDsaVerifier.sol](src/SlhDsaVerifier.sol) |
| 自己写签名器 | [docs/SIGNER-SPEC-zh.md](docs/SIGNER-SPEC-zh.md)、[docs/WOTSC-FORMAT-zh.md](docs/WOTSC-FORMAT-zh.md) |
| 挑毛病 | [docs/audit/](docs/audit/)、[SECURITY.md](SECURITY.md) |

## 在自己电脑上跑

需要 [Foundry](https://getfoundry.sh)、Python 3.9 以上、OpenSSL 3.5 以上。

```bash
pip install --require-hashes -r requirements.lock
forge build                 # 第一次会下载编译器
python3 scripts/doctor.py   # 检查还缺什么，只看不改
forge test
python3 scripts/owner_v6_selftest.py
```

最后一条在本机测试链上，把一个账户从部署走到恢复，不连任何真实网络。

## 要放真实资产，还差什么

1. **硬件签名设备。** 日常钥匙的编号绝不能重复用，设备断电、回滚后也要记得住。这里只有软件版和模拟。
2. **真正分开的多台见证机器。**
3. **第三方审计。** 我自己没有这个计划。

欢迎有能力的人接着做。

**没有放进来的：** 路线图、草稿、v7 草案、旧版合约，以及一部分实验和压力测试脚本（例如 `check_all.sh`、`chapel_final_run.py`、`mutate_v6.py`）。文档里提到它们时，只能当作我当时的记录，您没法用这份仓库重做那些检查。提交编号指的也是没有公开的开发仓库；`verify_deployed.py` 因此只能用 `--set chapel` 核对 12 月 23、24 日的三个测试账户。

---

<a name="english"></a>
# A gift to the TapeOut community: a post-quantum account

What should TapeOut holders do if a quantum computer can break today's wallets? This is my personal answer, in the open: contracts, signer, tools, tests and guides. Use it, change it, find its faults. MIT licence.

> **Read this first**
> - **Not audited by any third party; reviewed by AI agents only. Do not put real assets in it.**
> - Personal research. Not an official TapeOut project, not investment advice.
> - It ran on BSC testnet with test keys only. It was never deployed on a mainnet.

TapeOut's core contracts never verify a signature, they only look at who is calling. So nothing in the core has to change: holders can move their assets into an account that accepts **post-quantum signatures only**.

- **Everyday key (WOTS+C)**: pays, relies on keccak only. Each index signs once.
- **Backup key (SLH-DSA)**: cannot pay, can only ask for new keys. **Once that succeeds it controls the whole account**, so guard it as well.
- **Waiting period (3 to 90 days)**: the everyday key can veto twice. The third request waits three times as long and cannot be vetoed. The wait helps only if somebody watches the account (`scripts/watch_notify.py`).

On BSC testnet, 2026-12-23 to 12-26: 24 transactions succeeded and 1 failed (cause known), from deployment to a recovery that took effect after 3 days. A direct payment costs 155,427 gas with a small key tree. Links: [CHAPEL-FINAL](docs/CHAPEL-FINAL-zh.md).

Run it: the commands above. Most guides are in Chinese; the contracts and code comments are in English.

Still missing before real assets: a hardware signer that never forgets a used index, witnesses on truly separate machines, and a third-party audit (I have no plan for one).

Not included: roadmap, drafts, older contracts, and some experiment and stress-test scripts that the documents mention. Commit ids in the documents refer to the unpublished development repository.
