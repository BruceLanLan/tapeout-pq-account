# 最终方案在 BSC 测试网上真实走一遍（2026-12-23 开始，12-26 完成）

BSC 测试网（chain 97），测试钥匙、测试币，**未经第三方审计**。脚本 `scripts/chapel_final_run.py`，数据 [reports/chapel-final.json](../reports/chapel-final.json)。24 笔成功交易的状态和 gas 都在第二个节点上核对过。数据文件里的 `sourceCommit` 是 12-23 开始时的版本（036b132）；12-26 的三笔用 7b4c8a0 运行，两个版本的账户合约 `PqAccount.sol` 相同。

## 结论

**[最终方案](FINAL-PLAN-zh.md)的部署、验收、执行、换钥匙、否决恶意恢复、恢复生效，在真实链上都走通了。** 三种走原生预编译的钥匙也都能用。

**恢复成功了（2026-12-26）：** 等满 3 天后，日常钥匙和备份钥匙一起换成了新的；新的日常钥匙直接付款、走 4337 付款各一笔，都成功。中途有一次付款被节点拒收，没有上链，续跑后完成（见“出过的问题”第 4 条）。

## 账户 P：默认方案

`0xe1898D1D08CC3B83217232B2045b4c335Baf47e1`。日常钥匙 WOTS+C，备份钥匙 SLH-DSA（EVM 验证器），恢复等待 3 天。

| 步骤 | gas | 交易 |
|---|---|---|
| 部署账户 | 3,014,227 | [`0x722f6bab…`](https://testnet.bscscan.com/tx/0x722f6babad9990b4783c50ae7b97ac88d5713b2aa197abf18a7827c5daa48d2e) |
| 直接执行，付 0.0001 | 172,377 | [`0x09d92d15…`](https://testnet.bscscan.com/tx/0x09d92d15e3aebb7bdd7fd034dc068395da947483d5b21d97911d347aa5439a8e) |
| 4337 执行，付 0.0001 | 239,549 | [`0x973452f2…`](https://testnet.bscscan.com/tx/0x973452f2ef9df0768340ee48b8c7f0e6e69e9337dcf7914ae1056c4c9843ce89) |
| 模拟备份钥匙被盗，发起恢复 | 1,197,832 | [`0x56ec1c05…`](https://testnet.bscscan.com/tx/0x56ec1c050a39ca001a491c0f4230a57ea95448c8762b216c69e6ac27f00b3ec5) |
| 日常钥匙否决 | 196,094 | [`0x8fdc5922…`](https://testnet.bscscan.com/tx/0x8fdc5922b2305319e1e42bfe45f75de36d7e5a6c39be7deb51b64e65c3eb151d) |
| 换日常钥匙（WOTS+C → 新 WOTS+C） | 327,445 | [`0x56863756…`](https://testnet.bscscan.com/tx/0x5686375628dcb4963579c6b2e2388605a5c5f8090abd0ac8d18e3b8c08a7e41f) |
| 新钥匙直接执行 | 155,427 | [`0xf452ace1…`](https://testnet.bscscan.com/tx/0xf452ace1ce867a6754f2b99e4e6a316c7ca46b306a2c5ed72947362f036b3367) |
| 第二次恢复：换日常钥匙和备份钥匙（发起） | 2,867,407 | [`0xcf35711f…`](https://testnet.bscscan.com/tx/0xcf35711f0f5019b4f1810fe1b858dac89713b1946bbccfc221dc17ef07fd2e6d) |
| 12-26：恢复生效，两把钥匙换掉 | 138,069 | [`0xf9b53129…`](https://testnet.bscscan.com/tx/0xf9b53129476341ff8767978d179a1a53b9de4c77ed85465818c65212645fb848) |
| 12-26：恢复后的新钥匙直接执行，付 0.0001 | 155,346 | [`0x65701199…`](https://testnet.bscscan.com/tx/0x65701199a568ae324a39e055592b353dfbc4a814b712ec5cccfb621a07d2c25e) |
| 12-26：恢复后的新钥匙 4337 执行，付 0.0001 | 222,362 | [`0x420ebc30…`](https://testnet.bscscan.com/tx/0x420ebc30f71b1586b21367f6a51522d4613568318343eac52e1af14aa250631d) |

生效后在第二个节点上读到：`root` 和 `backupRoot` 等于生效前等待中的那两个新值，`backupEpoch` 从 0 变成 1，不再有等待中的恢复。

没有上链的检查：

- **验收脚本**：部署最终确认后，用两个 RPC 和本机演练签名跑，结果 ACCEPT。
- **监控脚本**：平时安静；两次发起恢复都报警；否决和换钥匙之后也报出变化；恢复生效后报出两把钥匙都变了，再按新钥匙重建基线。
- **该拒绝的都拒绝了**（节点模拟）：重放已执行的直接操作；没到时间就让恢复生效。
- 每份备份签名发布前都和 OpenSSL 的结果逐字节比对，一致才发。

## 账户 Q：三种原生预编译钥匙

`0xB05008d26A23563F81C33731d0c6999346a1DFf4`。同一个账户依次换三次日常钥匙，备份仍用 EVM 验证器。

| 步骤 | gas | 交易 |
|---|---|---|
| 部署账户 | 3,014,239 | [`0xb062097d…`](https://testnet.bscscan.com/tx/0xb062097ddaef6dc49178c04b1b10ed4155a8e34f6702f09c5cfb3cd8242a063d) |
| 部署 SLH-DSA 包装合约（0x72） | 157,554 | [`0x4a57a458…`](https://testnet.bscscan.com/tx/0x4a57a4584d1a6a16f1a229c71d215fb5c43b6696bef58f5bad398e86593b2bba) |
| 部署 ML-DSA-65 包装合约（0x71） | 157,554 | [`0x27bc30bc…`](https://testnet.bscscan.com/tx/0x27bc30bc3bbc826635bf683d10e17bb98c82a4c755d685bc2a79db06eaf06a3e) |
| 部署组合验证器 | 445,140 | [`0xeecc2e15…`](https://testnet.bscscan.com/tx/0xeecc2e1568395821bca39dd9a3557f85d6ea51db45fd331635945151bbd50519) |
| 换成 SLH-DSA | 449,957 | [`0x9bc362f4…`](https://testnet.bscscan.com/tx/0x9bc362f4a0df87290daa3a4742a2dc359dcb4c8a5d00e492089fc9a4390d0b02) |
| 直接执行 | 340,460 | [`0x64a6a575…`](https://testnet.bscscan.com/tx/0x64a6a575c6bcf37d48dce586f3992b41416b85577289f08cef3b722aa8e016a4) |
| 4337 执行 | 348,440 | [`0x56d404f0…`](https://testnet.bscscan.com/tx/0x56d404f046a5802243769035f414efc099fc7b2006f128d42ddc373c2febe3df) |
| 换成 ML-DSA-65 | 553,850 | [`0xe9a51867…`](https://testnet.bscscan.com/tx/0xe9a51867588d384d0422d4272a32816a7a1a5812daf914a97d6707f31d21141e) |
| 直接执行 | 235,200 | [`0xe8cf9737…`](https://testnet.bscscan.com/tx/0xe8cf9737eb69f4678ec3964fd4b8ba489f74714dea3592a5dea2b41f297cc407) |
| 4337 执行 | 243,450 | [`0x99be49dc…`](https://testnet.bscscan.com/tx/0x99be49dcc4c5694f9b16cbb0f6472109e586e6a7f5ebba2f56989ac4bdf06a6f) |
| 换成组合钥匙 | 544,040 | [`0x7bd9f86c…`](https://testnet.bscscan.com/tx/0x7bd9f86cd3fc5bdc4582ae5f13285e617dfb9000662e58c62d5495459fb509a3) |
| 直接执行 | 331,130 | [`0x83e2367b…`](https://testnet.bscscan.com/tx/0x83e2367b229d1f9c4329ffcbc98a8c587fc05dc4e529887aa57badaea4df9c78) |
| 4337 执行 | 339,470 | [`0xfb43c3cf…`](https://testnet.bscscan.com/tx/0xfb43c3cfa6ea6d40fa4a10226714f26128e35004a4a8cdc44467ea37f8fa2303) |

## 每笔 gas：实测和之前的估算

| 钥匙 | 直接执行：实测 | 估算 | 4337：实测 | 估算 |
|---|---|---|---|---|
| WOTS+C | 172,377（首次）、155,427、155,346（恢复后） | 约 163,000 | 239,549（首次）、222,362（恢复后） | 没有 |
| ML-DSA-65 | 235,200 | 234,690 | 243,450 | 250,096 |
| 组合钥匙 | 331,130 | 330,860 | 339,470 | 360,746 |
| SLH-DSA | 340,460 | 339,560 | 348,440 | 347,480 |

直接执行的三种预编译钥匙，实测和估算相差不到 0.3%。

**测试用的 WOTS+C 树高是 8（256 片叶子），不是方案上限 20。按以前每层约 300–600 gas 的折算，树高 20 每笔约多 4,000–7,000 gas【估算】。** 所以按首次那笔比，走 4337 时 WOTS+C 和 ML-DSA-65 的成本基本持平；恢复后那笔便宜约 17,000，没有查原因。

## 出过的问题

1. **一笔 4337 交易在链上失败**（[`0x00d2d7a8…`](https://testnet.bscscan.com/tx/0x00d2d7a87dcecf3cfd21018b9ce8b88eeae3894c9cabf70791751b0dd107e348)，`AA25 invalid account nonce`）。4337 的序号按叶子号分组，而且换钥匙后不清零；新钥匙的叶子号从头数，会碰到旧钥匙用过的组。合约没有错，注释和 12-09 的审查都写过，是这次的脚本漏了，固定填了 0。没有损失资产，只花了部署账户的手续费。已改成先向 EntryPoint 查序号、发送前先模拟，并写进[签名器规范](SIGNER-SPEC-zh.md) 7.6。**钱包实现者很容易漏掉这一点。**
2. 一次运行被我设的时间上限打断，留下一个“已准备、未发送”的部署标记。防重复部署的保护拦住了续跑；查明交易没有发出后清掉标记，继续。
3. 演练时发现报告文件会覆盖同目录的钥匙文件（真实目录不受影响），已改名。
4. **12-26 恢复生效后，新钥匙的第一笔付款被节点拒收**（`txpool is full`，公共节点的交易池满了）。交易没有上链，合约没有回滚，没有花手续费；它用掉了新钥匙的 1 号签名编号。在两个节点上确认没有进链后续跑，换 2 号编号重签，付款成功。脚本遇到节点明确拒收时会直接停下，不会自动换节点。

## 没有测的

- 第三方 bundler：4337 交易是我们自己的部署账户打包的。
- 真实硬件签名器、远端见证人：这次用本机状态文件。
- 主网：没有部署，没有发交易。
