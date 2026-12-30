# Threat model and invariants (self-review, not a third-party audit)

> 中文摘要：这是作者自审用的威胁模型和不变量清单，**不是第三方审计**。范围是 `src/WotsAccount.sol`（v5）和 `pq/pqsig.py` 签名器；v6（`src/PqAccount.sol`）的测试见 3b 节。每条不变量都标了由哪个测试覆盖；没有测试覆盖的单独列出。

> 公开版说明（2026-12-31）：下面提到的 `WotsAccountV5.t.sol`、`mutate_v6.py` 和 SELF-REVIEW 没有放进公开版，那部分覆盖在公开版里无法重跑。见证机器（2026-12-30）不在本文范围，见 [WITNESS](../WITNESS-zh.md) 和 [REMOTE-HIGHWATER](../REMOTE-HIGHWATER-zh.md)。
>
> Public edition: `WotsAccountV5.t.sol`, `mutate_v6.py` and SELF-REVIEW are not published, so coverage that rests only on them (including the mutant results) cannot be reproduced from this repository. The witnesses are not covered here.

Scope: `src/WotsAccount.sol` (v5, ERC-4337 EntryPoint v0.7) and the stateful signer `pq/pqsig.py`; v6 (`src/PqAccount.sol`) tests are in section 3b.
Out of scope: TapeOut's own contracts and governance, the EntryPoint, bundlers, and the KZG / quantum fork experiments.

## 1. Assets

| Asset | Where |
|---|---|
| Funds and tokens held by the account (ETH/BNB, ERC-20/721/1155) | account balance |
| Control of the account | `root`, `pubSeed`, `epoch`, `nonce` |
| The recovery path | `backupRoot`, `backupPubSeed`, `backupEpoch`, `backupNonce`, `vetoes`, pending fields |
| One-time secret keys | signer key material and its state file |

## 2. Actors and what they can do

| Actor | Capability assumed |
|---|---|
| Anyone / relayer / bundler | sees every signature in the mempool; can front-run, reorder, delay, drop, resubmit, change gas and salt fields it is not bound to |
| Quantum adversary | can forge ECDSA, so ECDSA keys give no protection; assumed unable to invert keccak-256 or find second preimages (about 2^128 quantum work for n = 32). Collisions on the signed digest cost about 2^128 classically, or about 2^85 quantum queries with an equally large quantum memory; the SLH-DSA-SHA2-128s backup key is NIST category 1. The account as a whole is no stronger than these |
| Holder of the primary key (owner, or a thief) | signs any primary operation, rotates, vetoes recovery |
| Holder of the backup key (owner's cold key, or a thief) | initiates recovery |
| Malicious call target | any contract the owner calls: reenters, reverts, burns gas, returns huge data |
| Signer crash / restore | process killed at any point; state file restored from an older backup |

## 3. Security properties and invariants

ID | Property | Covered by
---|---|---
P1 | A primary leaf lands at most once per epoch; after it lands `nonce = leaf + 1` (unless the call itself rotated) | `WotsInvariant`: `_land` (double spend, nonce check), `replay`, `crossEpochReplay`
P2 | `nonce` never decreases within an epoch; a new epoch starts at `nonce = 1` (leaf 0 carried the proof of possession) | `WotsInvariant`: `_checkNonce`, `rotate`, `finalize`; `WotsAccountV5.t.sol`
P3 | A signature is bound to chain id, account, epoch, leaf, validUntil, maxNonce, target, value, callGas and data; changing any of them, the salt, a signature chain or an auth node fails | `WotsInvariant`: `forge` (9 tamper kinds); `WotsAccountV5.t.sol`
P4 | A signature from one epoch never verifies in another (rotation and recovery invalidate old trees) | `WotsInvariant`: `crossEpochReplay`
P5 | Skip-ahead: an unlanded operation can be replaced by a signature on a later leaf with `maxNonce` = the replaced leaf; once the replacement lands, the original fails (`Replaced` / `Used`) | `WotsInvariant`: `skipCancel`; `WotsAccountV5.t.sol`
P6 | The inner call receives exactly the signed `callGas`, or the whole call reverts and the leaf is not spent. Correction (2026-12-05): on the ERC-4337 path this did NOT hold for large `data` (scope review N-1: at the `callGasLimit` floor, validation passed, the leaf was spent, `execute4337` reverted `LowGas`; the earlier sweep used small data only). Closed the same day: the floor now includes an upper bound on the cost of copying `data` | `WotsAccountV5.t.sol` (LowGas), `WotsAccount4337.t.sol`, `audit/N1LeafBurn.t.sol` (data 0 to 2 MB at the exact floor, v5 and v6)
P7 | The account never pays to copy a target's return data | `ReturnBomb.t.sol` (fixed in this review, see §5)
P8 | `rotate`, `cancelRecovery` and `multicall` are only reachable through a signed primary operation (self-call) | unit tests; `WotsInvariant`: `rotate`, `veto` go through `execute`
P9 | Rotation and recovery require a proof of possession of leaf 0 of the new tree, bound to (kind, epoch, root, pubSeed) | `WotsInvariant`: `rotate`, `initiateRecovery`; unit tests
P10 | `vetoes ≤ MAX_VETOES`; an escalated recovery has `vetoes ≥ MAX_VETOES` and cannot be cancelled | `WotsInvariant`: `invariant_stateShape`, `veto`
P11 | Pending fields are all set or all clear; `readyAt` is set iff a recovery is pending | `invariant_stateShape`
P12 | `finalizeRecovery` has no revert the primary key holder can cause once `readyAt` has passed | `WotsInvariant`: `finalize` (rotations in between); code reading
P13 | `backupRoot ≠ root` at all times | `invariant_stateShape`
P14 | ERC-4337: `validateUserOp` only accepts `execute4337`, binds EntryPoint and caps every gas and fee field; a fee bump re-uses the same leaf signature (same digest), never a second message | `WotsAccount4337.t.sol`
S1 | Signer: digest and salt are written durably (under an exclusive lock) before a signature is returned; a leaf never signs a second message | `python3 -m pq.pqsig` self-test; signer review PoCs (SELF-REVIEW S-1..S-5)
S2 | Signer: a rolled-back state is detected only for LANDED leaves; after any restore, use `recover()` or the backup root. With a high-water mark kept outside the file's rollback domain (SIGNER-SPEC 5.4): the mark is a per-key write counter checked by compare-and-swap, so of several copies of one state (snapshot, backup, clone, a second process) only the first to write goes on, and recovery never hands out a leaf below the highest one any state allocated. A first version (2026-12-05, mark = `next` only) did not stop a snapshot taken between allocate and sign, nor two processes on two copies; review rev4 proved both and the counter design replaced it the same day | self-test; documented limit (SELF-REVIEW S-6, S-7)

## 3b. v6 (`src/PqAccount.sol`) properties (added 2026-12-09)

> 中文摘要：v6 的性质表。v5 的 P1–P14 在 v6 上同样成立（v6 只换了密钥的验证方式），另外加了 V1–V8 这几条 v6 独有的。覆盖它们的是 `test/audit/PqInvariantV6.t.sol`（状态机随机测试，带五条固定路径确认每个动作真的跑到）和 `test/audit/PqFuzzV6.t.sol`（无状态 fuzz）。`scripts/mutate_v6.py` 把合约的 27 条规则逐条改坏，每个变体都让这两份测试失败。27 条是挑过的，不代表合约的每一行都有测试守着；初版测试（2026-12-09 上午）经 Fable 对抗复核发现有空转的 fuzz 和覆盖不到的分支，下午已补。仍是自审，未经第三方审计。

The v5 properties P1–P14 carry over (v6 only changes how a key is verified). `HandlerV6` exercises them on v6 with keys that switch between inline WOTS+C and an external verifier: P1/P2 (`_land`, `_checkState`), P3 (`forge`, `testFuzz_eachFieldIsBound`, `testFuzz_random*`), P4 (`crossEpochReplay`), P5 (`skipCancel`, `testFuzz_maxNonceRule`), P8/P9 (`rotate`, `initiateRecovery`), P10/P11/P13 (`invariant_stateShape`), P12 (`finalize`), P14 (`userOp`, `testFuzz_4337Caps`). P6/P7 stay with `N1LeafBurn` and `ReturnBomb`.

ID | v6 property | Covered by
---|---|---
V1 | The direct path and the ERC-4337 path share one leaf space: a leaf lands at most once per epoch across both; a spent UserOperation never validates again; a bad 4337 signature returns 1 and does not move the nonce | `HandlerV6.userOp` (shared `spent` map), `testFuzz_4337Caps`
V2 | Digest domains are separate: a 4337 signature or a rotate PoP signature for the same leaf never lands as a direct operation | `HandlerV6.forge` kinds 8, 9
V3 | An external verifier's code hash is pinned: if its code changes (here: to accept-everything), no operation lands, not even a valid one | `HandlerV6.etchVerifier`
V4 | A root that leaves service (rotate, or finalize for both primary and backup) is retired at once, and a retired root is never in service again | `HandlerV6._checkState`, `invariant_stateShape`
V5 | rotate refuses a retired key, the current primary, the backup key, the pending primary and pending backup keys, a vetoed key, a new tree on a WOTS seed in use, and a bad PoP; the root is unchanged afterwards. A recovery refuses the current primary or backup (as either new key), a retired or vetoed key, new backup == new primary, and an expired signature | `HandlerV6.badRotate`, `badRecovery`, `expired`
V6 | A vetoed recovery records the PoP digest each of its keys signed (`cancelledPop`, primary and backup); its own signature, replayed, never starts a second recovery; finalize installs exactly the signed keys | `HandlerV6.veto`, `initiateRecovery`, `finalize`
V7 | Key shape: verifier 0 ⇔ verifierHash 0 ⇔ pubSeed ≠ 0 for the primary; the same verifier/hash pairing for backup and pending keys; nonce ≤ 2^H for WOTS, ≤ MAX_SEQ for an external key | `invariant_stateShape`
V8 | Each 4337 gas and fee field above its signed cap is refused (`FeeCap`); within every cap a valid signature validates | `testFuzz_4337Caps`

Mutation check (2026-12-09, `python3 scripts/mutate_v6.py`, each change alone, against these two files only): all 27 mutants fail at least one test. They cover the code-hash pin (primary and backup), retire on rotate and on finalize, every clause of `_fresh` and `_freshForRecovery`, the `Used` and `Replaced` checks on the direct, 4337 and recovery paths, the 4337 nonce write, the `pvgCap` check, the signed value and the failure of the inner call, recovery expiry and the escalated delay, both `cancelledPop` records, and the finalize resets. The list is chosen by hand, so a mutant outside it can still survive. A first version of these tests (morning of 2026-12-09) killed an earlier set of 8 but had vacuous fuzz cases and untested twins (the 4337 `Replaced` check, the backup-root `cancelledPop`); an adversarial review found them and the tests were fixed the same day.

## 4. Known limits (by design, documented)

1. **Recovery does not protect funds from a primary-key thief.** A thief with the primary key can move funds at once (SIGNER-SPEC 5.1a allows one last message, a rotation on the top leaf, if the signer folder is the original). Recovery only lets the owner take control back from a lost or stolen primary key.
2. **A stolen backup key wins only if the owner does not act before escalation** (corrected 2026-12-25; run on a local chain with an SLH-DSA backup). The primary can veto twice per backup key; the third recovery is escalated (3 × delay) and cannot be vetoed, and then only moving the funds out helps. Before that, an owner who holds both keys can evict the thief and keep the address: with nothing pending, start a recovery to a new everyday key and a backup from a new seed; with the thief's recovery pending, one primary operation `multicall[cancelRecovery, initiateRecovery]`. The command is `owner.py evict` (since 2026-12-28; run on a local chain only). If its conditions are not met: veto and move out.
   - If one veto was already used, the owner's own recovery comes out escalated: 3 × the delay, and nobody can cancel it. Cancelling one's own recovery after a veto makes the thief's next one unstoppable.
   - A thief who spends the last backup sequence cannot be answered with a recovery, only vetoed; the address stays, with no usable backup from then on.
   - **Splice:** the new primary's proof does not name the new backup, so a thief can copy the owner's from the mempool and start a recovery with the owner's new root and his own backup root. A pending recovery is the owner's only if BOTH roots match.
   - Recommended delay: 30 days. It rests on assumed probabilities, not measurements.
   - A rotation signed ahead on a high leaf survives normal payments and skips the delay, but that file plus its new key is the account at once. The tool does not offer it: the signer cannot book such leaves yet.
3. **Exhaustion.** Once `nonce == 2^H`, only backup recovery can move the account to a new tree. The signer reserves leaves so a rotation is always possible before that.
4. **Relayer liveness.** A published but unlanded signature can be held back by a relayer; the owner replaces it via skip-ahead (P5), never by re-signing the same leaf.
5. **Gas griefing by the owner's own target.** A target can burn the whole signed `callGas`; the leaf is spent. This is bounded by `callGas ≤ MAX_CALL_GAS`.
6. **Authority is bound to the epoch within a transaction (internal AI-agent review round 2, R2-1; added 2026-12-09; not a third-party audit).** `finalizeRecovery` is permissionless, so a self-call signed under one epoch must not run after the epoch changed in the same transaction. A transient value (`epoch + 1`) is set by `execute` and `validateUserOp` and required by `onlySelf` and `execute4337`; a second validation over another epoch's value reverts. Consequence: in one transaction, self-only calls after an in-transaction rotate, and a second op of the same account after a rotating op, revert `StaleAuth`. The EIP-8141 variant accepts 0 in SENDER frames and refuses finalize inside the account's own frame transaction (emulator only). Accounts deployed to BSC testnet before this (tag `testnet-v6-deployed`) do not have it. See [REVIEW-ROUND2-2026-12-09-zh.md](REVIEW-ROUND2-2026-12-09-zh.md).

## 5. Issues found in this review

See SELF-REVIEW.md for the full list and status.

## 6. How to reproduce

```
forge test                                   # all unit, invariant and probe tests
forge test --match-path 'test/audit/*' -vvvv  # audit tests with gas logs
```

Invariant settings are in `foundry.toml` (`[invariant] runs = 32, depth = 40`). For a longer run: `FOUNDRY_INVARIANT_RUNS=500 forge test --match-path test/audit/WotsInvariant.t.sol`.
