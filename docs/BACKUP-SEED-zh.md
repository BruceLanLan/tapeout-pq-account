# 备份种子怎样变成备份钥匙：单独的规范（2026-12-25）

派生名称：**TAPEOUT-PQ-BACKUP-v1**。

有了种子、序号和这一页，不用我们的工具也能算出同一把备份钥匙。这是我们自己的派生，不是行业标准。没有第三方审计。

## 1. 种子纸上写什么

**用 `owner.py` 开户的，看到这里就够了：** 它把种子加密存进 `seed.json`，从不显示种子本身，您纸上只有口令。哪天这些工具都没了，照第 3 节打开它，序号看恢复卡上的“备份序号”，公钥看“备份公钥”。所以 `seed.json` 至少存两份，放在两个地方；只剩纸上的口令，恢复不了。下面的写法给自己另外管理种子的人用；`owner.py recover` 只收 `seed.json`，不收手写的种子。

| 写什么 | 为什么 |
|---|---|
| 种子：64 个十六进制字，每 4 个一组 | 秘密。只有它不能给别人看 |
| 派生名称：`TAPEOUT-PQ-BACKUP-v1` | 换一种派生，会算出另一把钥匙 |
| 序号：第一把是 0 | 同一个种子可以有很多把 |
| 备份公钥：64 个十六进制字 | 用来核对。算出来一样，就说明种子、派生和序号都对 |
| 链、账户地址 | 知道这把钥匙管哪个账户 |

写完马上照纸重算一次，公钥要和纸上一样。换了备份钥匙，序号和公钥也要改。

种子必须是单独生成的 32 字节随机数。不要用旧钱包的助记词，也不要把这个种子输入任何普通钱包。

## 2. 派生不对是什么样子

**不会报错。** 任何种子换一种派生或换一个序号，都会算出一把正常的钥匙，只是另一把。抄错一个字也一样。您只会看到公钥不同，或工具说种子里没有这个账户的钥匙。

这时**不要扔掉种子**，依次检查：抄写、序号、派生名称、账户地址和链。

## 3. 不用我们的工具怎样恢复

`scripts/seed_to_key.py` 是一个独立文件，只要 Python 3.8 以上。建议把它和这一页打印出来，连同 FIPS 205 的 PDF 一起，和种子文件或种子纸放在一起。请在断网、可信的电脑上用。

1. 手里是 `seed.json` 的：`python3 seed_to_key.py 0 --seed-file seed.json`，输入口令。手里是种子纸的：`python3 seed_to_key.py 0`，输入种子，空格和大小写不影响。输入的东西屏幕上都不显示，它只显示序号和公钥。有的 Python 没有快速的 scrypt（苹果自带的 3.9 就没有），打开 `seed.json` 要十几分钟，让它跑完。
2. 和恢复卡或种子纸上的公钥比较。不知道序号，就从 0 往上试：账户里的 `backupRoot` 等于 keccak256(验证合约地址 20 字节 ‖ 公钥 32 字节)。`backupRoot` 用区块浏览器读账户合约的 `backupRoot()` 得到，验证合约地址就是恢复卡上的“备份验证器”；算的是两段原始字节，共 52 字节，不是十六进制文字。
3. 需要私钥时加 `--secret-out 文件名`。它写一个新文件，只有您能读（PKCS#8 PEM：DER 是固定的 `3052020100300b06096086480165030403140440`，后面接 64 字节私钥）。OpenSSL 3.5 以上可以直接用它签名。苹果自带的 `openssl` 是 LibreSSL，不行：先运行 `openssl version` 看一眼，用 Homebrew 装的就写完整路径 `/opt/homebrew/bin/openssl`。
   `openssl pkeyutl -sign -inkey 文件名 -in 消息 -pkeyopt deterministic:1 -out 签名`
4. 用完删掉私钥文件。删除不保证磁盘上没有残留，所以最好用以后不再联网的电脑。

这只恢复**钥匙**。要发起账户恢复，还要按合约拼出要签的消息和交易，见 `pq/account_v6.py` 的 `RecoveryOp` 和 [OWNER-GUIDE-zh.md](OWNER-GUIDE-zh.md)。不要签别人给的 32 字节，它可能就是一条恢复。

## 3a. `seed.json` 的格式

不想用 `seed_to_key.py`，也可以照这里自己写。它是一个 JSON 文件，五项都是字符串：`format`（`TAPEOUT-PQ-KEYFILE-v1`）、`kind`（`backup`）、`salt`（32 字节）、`nonce`（12 字节）、`secret`（48 字节）；后三项写成十六进制。

1. 口令先做 Unicode NFKC 规范化，再转成 UTF-8。空格和大小写都算数。
2. 钥匙 = scrypt(口令, salt, N=131072, r=8, p=1，输出 32 字节)，约用 128 MB 内存。
3. 用 AES-256-GCM 解密。`secret` 的前 32 字节是密文，后 16 字节是校验码。
4. 附加数据（AAD）是去掉 `secret` 以后的其余四项，写成一行 JSON：按项名字母顺序排列，冒号和逗号后面没有空格，即 `{"format":"…","kind":"backup","nonce":"…","salt":"…"}`。
5. 解出的 32 字节就是第 4 节的 `seed`。口令不对或文件坏了，校验码对不上，会报错。

测试文件：`test/fixtures/keyfile-v1-backup.json`，口令 `test only: König ﬁve 密码 words`（`ﬁ` 是一个字符，U+FB01），解出的种子是 keccak256(`keyfile selftest, a test key: backup`)。

## 4. 算法

输入：种子 `seed`（32 字节）、序号 `index`（0 到 2^32−1）。`‖` 是把字节接起来。

标签 `L`（ASCII，76 字节）：
`TAPEOUT-PQ-BACKUP-v1/SLH-DSA-SHA2-128s/FIPS205-pure/empty-context/full-trees`

1. `m = 0x4c ‖ L ‖ seed ‖ index`。`0x4c` 是标签长度 76；`index` 是 4 字节，高位在前。
2. 三个值各取 16 字节：
   - `SK.seed = keccak256(m ‖ 0x00)` 的前 16 字节
   - `SK.prf = keccak256(m ‖ 0x01)` 的前 16 字节
   - `PK.seed = keccak256(m ‖ 0x02)` 的前 16 字节
3. 把三个值交给 [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205) 算法 18（`slh_keygen_internal`），参数集 SLH-DSA-SHA2-128s，得到 `PK.root`。
4. 公钥是 `PK.seed ‖ PK.root`（32 字节）。私钥是 `SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`（64 字节）。

- `keccak256` 是以太坊用的那种，**不是** SHA3-256，Python 自带的 `sha3_256` 不能代替。核对：空输入的结果是 `c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470`。
- 签名用 FIPS 205 的 pure 模式、空 context、确定性签名。整棵树都要算，不剪枝。
- 拒绝不是 32 字节的种子，也拒绝不同字节值少于 8 种的种子（那是占位符，不是随机数）。
- 任何一处改变都要换新标签。

## 5. 测试向量

只供测试，**不要用这个种子**。种子 = `7af9fcc0ddedca04fd2c674a559326986885b6a492b0dd178051b91d404c382f`

| 序号 | SK.seed | SK.prf | PK.seed | 公钥 |
|---|---|---|---|---|
| 0 | `24acf7d6f959aff629c1a7a79396f4f1` | `697771c77c4b3b5717067c327cc87b01` | `033945d84ef92371d48764f3d56f8013` | `033945d84ef92371d48764f3d56f8013a78546808ada0a8da07128e80be65284` |
| 1 | `9527f1db2e9e7a0dc0eb615ebb00fb89` | `8a9dcaee3006c8ca4bc2706ed49b34ca` | `49449b7bd9c436e84e77699ebf57214f` | `49449b7bd9c436e84e77699ebf57214ff2b3eb0f642955042b41de09030bdb7a` |
| 258 | `683bfc94126ae8c7f303bbc10473ff08` | `f25ba3913c90040a17b3e2a725c293a8` | `9b22772d5200c62afcb1cbd9064daa5f` | `9b22772d5200c62afcb1cbd9064daa5fc46195e42fd658d87a0d63bf6844b078` |

还要核对签名：只比公钥，发现不了签名那一步的错误。消息是 keccak256(`TAPEOUT-PQ-REHEARSAL-v1` ‖ 链号 97（32 字节）‖ 账户（20 个 `0x11`）‖ 随机数 `62357b294ca756256b576c5da68950c49d0d1823063551ffdcc1dad9d65a07a6`)，链号高位在前；这 32 字节的哈希就是要签的消息，签名时按 pure 模式在前面加 `0x00 0x00`，确定性签名是指 `opt_rand = PK.seed`。对 7,856 字节的签名再算一次 keccak256：

| 序号 | keccak256(签名) |
|---|---|
| 0 | `da02064361d8bff3cf8aed4dda6af1d705a40b15388b59ba43df70fadd5d40ed` |
| 1 | `2ebbbb34e4fef3fa3cdf7d881fc33d5d92985137fdd4d6a7e2e9809d5bb23e96` |
| 258 | `3d9b00b17f6346ec58d5e493ad2119de24b69c7246d1548530fe76a3674ce724` |

机器可读的版本：`test/fixtures/backup-key-vectors.json`。`scripts/backup_key_selftest.py` 核对这一页、那个文件和两个程序是否一致。

## 6. 和 SLIP-0027 / SLIP-0028 的关系

[SLIP-0027](https://github.com/satoshilabs/slips/blob/master/slip-0027.md)（草案，2026-12-01 合并）喂给第 3 步的也是这三个值，但第 1、2 步不同：它从 BIP-39 种子出发，用 HMAC-SHA512 沿一条路径往下算。路径由 [SLIP-0028](https://github.com/satoshilabs/slips/pull/2136) 规定，2026-12-25 还没合并，仍可能改到让钥匙全部不同。

所以**我们的种子放进按那些标准做的钱包，得到的是另一把钥匙，不会报错**。

以后如果改用它：

- 会有一个新的派生名称。v1 不变，也不删。
- 旧账户、旧种子纸继续用 v1，不用搬。新账户在纸上写新名称。
- 旧账户想换到新派生，要走一次完整恢复。

现在的建议是不改。
