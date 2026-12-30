# WOTS+C 签名的字节格式（2026-12-24）

给要独立实现验证器或签名器的人用：只看本文就能写出来。对照实现是 `pq/pqsig.py` 的 `verify` 和 `src/PqAccount.sol`；本文与它们不一致时，以合约为准并请报错。**未经第三方审计。** 签名器必须遵守的状态规则（一片叶子只签一条消息）在 [SIGNER-SPEC-zh.md](SIGNER-SPEC-zh.md)，本文不重复。2026-12-31 又让一个 AI 代理只看本文和签名器规范写了一遍：验证全对，签名缺几条公式，已补在第 3a 节。

本文只适用于格式 6、数字和 560 的钥匙。`wotsc7.json` 属于未部署的 v7 草案，不能用本文验证；`PqAccountT640` 的 `T` 是 640，其余相同。

`pq/pqsig.py` 的 `verify` 不接收 `h` 和整段 `proof`，不检查第 3 节第 1 步的树高范围和总长度，调用者要先自己检查。

## 1. 约定

- `H(x)`：Keccak-256（以太坊用的那种，填充字节 0x01，**不是** SHA3-256）。
- `‖`：字节拼接。`u8(x)`、`u32(x)`、`u256(x)`：1、4、32 字节大端整数。
- 所有值、节点、盐都是 32 字节。

| 名称 | 值 | 含义 |
|---|---|---|
| 链数 | 64 | 编号 0–63 |
| 每条链的长度 | 15 步 | 步号 0–14 |
| 数字和 `T` | 560 | 64 个数字之和必须正好等于它 |
| 树高 `h` | 1–20 | 叶子编号 0 到 2^h − 1 |

公钥是 `(pubSeed, root)`，各 32 字节，加上树高 `h`。

## 2. 签名的编码

```
proof = salt ‖ sig[0] ‖ … ‖ sig[63] ‖ auth[0] ‖ … ‖ auth[h−1]
```

长度必须正好是 `32 × (1 + 64 + h)` 字节。叶子编号 `leaf` 不在 `proof` 里，由外层消息携带。

## 3. 验证

输入：`pubSeed`、`root`、`h`、`leaf`、32 字节摘要 `m`、`proof`。任何一步不满足就拒绝。

1. `1 ≤ h ≤ 20`，`leaf < 2^h`，且 `proof` 长度正确。
2. `m' = H(m ‖ salt)`。
3. 把 `m'` 拆成 64 个 4 位数字 `d[0] … d[63]`，从最高位开始：`d[0]` 是第 0 字节的高 4 位，`d[1]` 是它的低 4 位。
4. `d[0] + … + d[63]` 必须等于 560。没有校验和链，所以**不能省略这一步**。
5. 对每条链 `i`，从 `x = sig[i]` 开始，步号 `s` 依次取 `d[i], d[i]+1, …, 14`：

   ```
   x = H(pubSeed ‖ u32(leaf) ‖ u8(i) ‖ u8(s) ‖ x)
   ```

   `d[i] = 15` 时一步也不走。结果记为 `end[i]`。
6. 叶子节点：`n = H(pubSeed ‖ u32(leaf) ‖ end[0] ‖ … ‖ end[63])`。
7. 对 `l = 0 … h−1`（第 0 位是最低位；`0x4e` 是一个字节），令 `pos = leaf >> (l+1)`；如果 `leaf` 的第 `l` 位是 0，则 `(a, b) = (n, auth[l])`，否则 `(a, b) = (auth[l], n)`：

   ```
   n = H(pubSeed ‖ 0x4e ‖ u8(l+1) ‖ u32(pos) ‖ a ‖ b)
   ```
8. 当且仅当 `n = root` 时接受。

## 3a. 建树和签名

`skSeed` 和 `pubSeed` 各是 32 字节随机数，互相独立。

1. 第 `leaf` 片叶子第 `i` 条链的起点：`sk[i] = H(skSeed ‖ u32(leaf) ‖ u8(i))`。不加标签，也不含 `pubSeed`。
2. 建树：每条链从 `sk[i]` 开始，按第 3 节第 5 步的公式走完步号 0 到 14，得到 `end[i]`；再按第 6、7 步算出全部叶子节点和内部节点，最上面的是 `root`。
3. 找盐：`start = H("TAPEOUT-PQ-SALT-v1" ‖ skSeed ‖ m)`，标签是 18 个 ASCII 字节，不带长度和结尾零。把它当作大端无符号整数，依次试 `start, start+1, …`（模 2^256，先试 `start` 本身），第一个使 64 个数字之和等于 560 的值 `c` 就是盐，`salt = u256(c)`。测试钥匙的 `start` 固定为 0，生产钥匙不允许。
4. 签名：从 `sk[i]` 开始，步号依次取 `0, …, d[i]−1`，按同一个公式计算，结果就是 `sig[i]`；`d[i] = 0` 时 `sig[i] = sk[i]`。
5. `auth[l]` 是第 `l` 层（叶子为第 0 层）编号 `(leaf >> l) XOR 1` 的节点。

“联合盐”钥匙（[SIGNER-SPEC](SIGNER-SPEC-zh.md) 7.5）的起点和盐另有公式，见 `pq/pqsig.py` 的 `_sk`、`flip_share` 和 `flip_start`；验证完全相同。

**签名用的测试数据：** `test/fixtures/wotsc-sign.json`，一把公开的钥匙（绝不能真用），带 `skSeed`、盐的搜索起点、第 0 条链的起点和完整的 `proof`。

## 4. 测试向量

`test/fixtures/wotsc.json`，由 `python3 scripts/wotsc_vectors.py --write` 生成，钥匙是公开的测试钥匙：`skSeed = H("TAPEOUT-PQ test sk " ‖ L)`，`pubSeed = H("TAPEOUT-PQ test pub " ‖ L)`，都是 ASCII，引号里末尾各有一个空格，`L` 是 `wotsc-vector-` 后接十进制的 `h`，例如 `wotsc-vector-4`；盐从 0 开始找。每条有 `pubSeed`、`root`、`h`、`leaf`、`digest`（就是第 3 节的 `m`，不要再哈希一次）、`proof`、`valid` 和一句说明 `note`。字节串是带 `0x` 的小写十六进制，`h` 和 `leaf` 是整数。既有应通过的，也有只改一处、必须拒绝的。`python3 scripts/wotsc_vectors.py` 重新生成并逐字节比较，再交给两个实现：`pq/pqsig.py` 和 `scripts/wotsc_verify.mjs`。后者由另一个 AI 代理只看本文写成，没有看过代码。合约自己的检查由 `test/WotscVectors.t.sol` 跑同一个文件。

## 5. 本文不包括

摘要 `m` 怎样从一笔操作算出来、`leaf` 放在哪里，由账户合约规定。8141 帧交易的见 FRAME-TX-FORMAT-zh.md（没有放进公开版；`wotsc_vectors.py` 和 `wotsc_verify.mjs` 也没有，请直接用 `test/fixtures` 里的数据核对）；直接执行和 4337 的见 `src/PqAccount.sol` 里各个 digest 函数，和 `pq/account_v6.py`、`pq/account_8141.py`。
