# Security / 安全

**The contracts in this repository are unaudited research code. Do not use them with real assets.**
本仓库的合约是未经审计的研究代码，请勿用于真实资产。

## Reporting a vulnerability / 报告漏洞

Please do **not** open a public issue for a security problem.
请**不要**用公开 issue 报告安全问题。

Use GitHub's private vulnerability reporting: open the **Security** tab of this repository and choose **Report a vulnerability**.
请使用 GitHub 的私下漏洞报告：在本仓库的 **Security** 页签选择 **Report a vulnerability**。

Helpful details / 建议包含：
- affected file and function / 受影响的文件和函数
- a minimal reproduction (forge test or fork script) / 最小复现（forge 测试或分叉脚本）
- impact and any suggested fix / 影响范围与修复建议

I will acknowledge reports as soon as I can and credit reporters who wish to be named.
我会尽快回复，并在报告人同意时致谢。

## Scope notes / 范围说明

- One-time signatures (here WOTS+C) are only safe if a leaf (an "index" in the README) is **never** used to sign two different messages. The signer in `pq/pqsig.py` enforces this by persisting state before releasing a signature; anything that bypasses or rolls back that state is in scope.
  一次性签名只有在同一叶子**绝不**签两条不同消息时才安全；绕过或回滚签名器状态的问题都在范围内。
- One key tree serves one account on one chain. Deploying the same root on two accounts or chains would let one leaf sign two different digests.
  一棵钥匙树只用于一条链上的一个账户；同一个根部署到多个账户或多条链，会让同一叶子签两条不同消息。
- **Never sign normally from a signer folder that was restored from a backup or snapshot, or copied from another computer, even if it opens.** Its state, ledger and high-water mark went back in time together, so nothing in it can tell, and one leaf would sign two messages. What to do: (1) the original device's folder is untouched and the copy has never signed: delete the copy and keep using the original. (2) Only the state file is lost or old, the ledger and the high-water mark are the originals in continuous use, and nobody else will sign with this key: `Signer.recover()` (with the reserve the tree was created with) for one reserved leaf, only to rotate or rescue. (3) Anything else, including a restored ledger or mark, another copy that may still sign, or doubt: this key signs nothing more, not even through `Signer.recover()` (it would hand out a used reserved leaf again); start a recovery with the backup key.
  **从备份或快照恢复的、或从另一台电脑拷来的签名器文件夹，绝不用来正常签名，即使它能正常打开。** 文件夹里的状态、台账和高水位一起回到了过去，互相对得上，程序发现不了；接着签，同一片叶子就会签两条消息。该怎么做：（1）原来那台设备的文件夹没动过，副本也一次都没签过：删掉副本，继续用原来那台。（2）只有状态文件丢了或旧了，台账和高水位都是一直在用的原件，而且别处不会再有人用这把钥匙签名：用 `Signer.recover` 取一片保留叶子，只用来换钥匙或救援。（3）其他情况，包括台账或高水位也是恢复来的、别处可能还在签、或者说不清：这把钥匙不再签任何东西，也不要用 `Signer.recover`（它会把用过的保留叶子再给一次），用备份钥匙发起恢复。
- A failed or vetoed rotation or recovery must use a freshly generated tree. Exception: repeating the same recovery (same `backupEpoch`, identical proof message) reuses the same new tree.
  换钥匙或恢复失败、被否决后，必须重新生成新树。例外：重发同一次恢复（同一个 `backupEpoch`，持有证明的消息一字不差）继续用原来的新树。
- EIP-7702 delegation gives no post-quantum protection: the old EOA key stays valid. Move assets to a freshly deployed account instead. Any future signature-authorization interface (e.g. ERC-1271) must accept hash-based signatures only, never ECDSA.
  EIP-7702 委托不提供抗量子保护（旧私钥仍有效），资产要搬到新部署的账户；将来任何签名授权接口（如 ERC-1271）只能接受哈希签名，不能接受 ECDSA。
- Issues in TapeOut's own contracts or governance should go to the TapeOut team, not here.
  TapeOut 自身合约或治理的问题请直接联系 TapeOut 团队。
