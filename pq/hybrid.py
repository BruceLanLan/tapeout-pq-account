"""Signer for a combined WOTS+C AND ML-DSA-65 PRIMARY key (src/WotsMlDsa65Verifier.sol). 2026-12-14.

The verifier checks both halves but cannot see the account's sequence number, so the rule "WOTS leaf = the sequence
number the operation names" is not enforced on chain for this key. This wrapper enforces it in the wallet:

  - the WOTS half is signed by the ordinary pq.pqsig.Signer (state file, fsync before release, high-water mark, key
    ledger, reserved leaves, self-check): one leaf signs at most one digest, whatever the on-chain root;
  - every signature needs the operation's fields (ExecOp / UserOpIntent of pq.account_v6). The signer recomputes the
    digest, checks the operation names the leaf it is signed on (op.leaf == leaf, maxNonce as recorded) and names
    THIS combined key's verifier. A bare digest is refused: it would skip the leaf check;
  - the one non-operation digest is the proof of possession, built here from its fields at leaf 0 only;
  - the ML-DSA-65 half is verified locally before anything is released. If it fails, nothing is released and the
    WOTS record stays; signing the same operation again returns the same WOTS half (no new leaf).

Pairing the tree with another ML-DSA key or verifier gives a new on-chain root (sequence back at 0), but the leaf
counter lives in the WOTS state and the ledger refuses a second Signer.new of the same tree, so no leaf signs twice.

The guard lives in this wrapper, not in the state file: opening the same state with a plain pq.pqsig.Signer (or
calling .s.sign directly) could still sign a bare digest. That cannot make a leaf sign twice, but it skips the
leaf = sequence check, so ALL signing for a combined key must go through HybridSigner.

Roles (2026-12-15). role="primary" (default) signs ExecOp / UserOpIntent naming this verifier as `verifier`, and
PoPs of kind POP_ROTATE / POP_RECOVER; recovery operations are refused. role="backup" (Signer.new with reserve 0, the
ledger records role "backup") signs ONLY RecoveryOp (initiateRecovery) naming this verifier as `backup_verifier`, on
the leaf the operation names, and the PoP of kind POP_NEW_BACKUP; calls and user operations are refused. The account
takes a backup leaf >= backupNonce and sets backupNonce = leaf + 1, so each landed initiateRecovery spends one leaf
(vetoed or not); a combined backup has its inner tree's 2^H leaves (minus leaf 0 if installed by a recovery, which
signed its PoP). recover() is primary-only: a backup tree has no reserved leaves; after a lost backup state, rotate
the backup with the primary instead. replace() is primary-only too: a replacement leaf carries maxNonce < leaf and
RecoveryOp has no maxNonce, so the leaf could never sign (it would only be spent). open() checks the role
(2026-12-17): against the ledger entry when `ledger` is given (the role recorded by new()); without a ledger against
the state's reserve only (a backup tree has reserve 0, so a reserve-0 tree is refused as a primary; a primary made
with reserve 0 can be opened only with its ledger). The ML-DSA object is
injected (.pk 1952 bytes, .sign(m) -> 3309 bytes, .verify(m, sig) -> bool); no ML-DSA secret is stored here.
"""
from __future__ import annotations

from . import account_v6 as V
from . import pqsig as PQ

ML_PK, ML_SIG = 1952, 3309


class HybridSigner:
    def __init__(self, signer: "PQ.Signer", ml, verifier: str, role: str = "primary"):
        if role not in ("primary", "backup"):
            raise ValueError(f"role {role!r}: primary or backup")
        if not PQ._is_addr(verifier) or int(verifier, 16) == 0:
            raise ValueError(f"bad verifier {verifier!r}: a combined key sits behind a deployed verifier")
        if len(ml.pk) != ML_PK or not callable(getattr(ml, "verify", None)):
            raise ValueError("ML-DSA-65 key needs a 1952-byte pk and a verify(m, sig) for the self-check")
        if signer.key.fmt != PQ.FMT:
            raise PQ.ModeMismatch("the combined verifiers check signature format 6 only")
        if signer.key.joint:
            raise PQ.ModeMismatch("joint-salt keys are not supported behind a combined verifier: the ML-DSA half "
                                  "has its own free bytes, so the flip would promise more than it gives")
        if role == "backup" and signer.reserve != 0:
            raise ValueError("a backup tree has reserve 0 (it signs recoveries on normal leaves)")
        self.s, self.ml, self.verifier, self.role = signer, ml, verifier, role
        signer.ext_verifier = verifier             # pqsig: op.verifier must equal this address exactly
        w = signer.key
        self.pk = w.pub_seed + w.root + ml.pk
        self.key = V.Key.ext(verifier, self.pk)

    @staticmethod
    def _no_joint(wots) -> None:
        if wots.joint:
            raise PQ.ModeMismatch("joint-salt keys are not supported behind a combined verifier: the ML-DSA half "
                                  "has its own free bytes, so the flip would promise more than it gives")

    @classmethod
    def new(cls, wots: "PQ.WotsKey", ml, verifier: str, path: str, ledger: "PQ.KeyLedger",
            high_water: "PQ.FileHighWater", reserve: int = PQ.RESERVE, role: str = "primary") -> "HybridSigner":
        """A tree that has never signed. Its WOTS key goes into the ledger (refused if it was ever registered).
        role="backup" always uses reserve 0."""
        cls._no_joint(wots)
        if role == "backup":
            reserve = 0
        return cls(PQ.Signer.new(wots, path, reserve=reserve, ledger=ledger, high_water=high_water, role=role), ml,
                   verifier, role)

    @classmethod
    def open(cls, wots: "PQ.WotsKey", ml, verifier: str, path: str, high_water: "PQ.FileHighWater",
             chain_nonce: int | None = None, role: str = "primary",
             ledger: "PQ.KeyLedger | None" = None) -> "HybridSigner":
        """An existing state. `role` must be the role the tree was created with: checked against the ledger entry
        when `ledger` is given, otherwise against the state's reserve (0 = backup). A mismatch is refused before
        anything can be signed: a backup tree opened as a primary would spend its leaves on calls the account
        rejects, and the other way round."""
        cls._no_joint(wots)
        if role not in ("primary", "backup"):
            raise ValueError(f"role {role!r}: primary or backup")
        s = PQ.Signer(wots, path, chain_nonce=chain_nonce, high_water=high_water)
        if ledger is not None:
            e = ledger.exact(wots)
            if e is None or e.get("role") not in ("primary", "backup"):
                raise ValueError("this key has no entry with a role in the given ledger: its role cannot be checked "
                                 "(wrong ledger, or HybridSigner.new did not finish)")
            if e["role"] != role:
                raise ValueError(f"this tree is recorded in the ledger as a {e['role']} key, not {role}: open it "
                                 f"with role={e['role']!r}")
        elif role == "primary" and s.reserve == 0:
            raise ValueError("this tree has reserve 0 (a backup tree): open it with role='backup'; if it is a "
                             "primary created with reserve 0, pass ledger= so the recorded role can be checked")
        return cls(s, ml, verifier, role)

    @classmethod
    def recover(cls, wots: "PQ.WotsKey", ml, verifier: str, path: str, chain_nonce: int, reserve: int,
                ledger: "PQ.KeyLedger", high_water: "PQ.FileHighWater") -> "HybridSigner":
        """After a lost state: Signer.recover() on the inner tree (a NEW state file that hands out reserved leaves
        only, each signing only a rotate / multicall self-call naming this verifier). chain_nonce = the account's
        nonce() for this key. The account accepts leaf >= nonce, so a reserved leaf above the sequence lands (the
        nonce jumps past it); the safe next step is the rotation to a new key."""
        cls._no_joint(wots)
        return cls(PQ.Signer.recover(wots, path, chain_nonce, reserve, ledger=ledger, high_water=high_water), ml,
                   verifier)

    # ---- leaves
    def allocate(self, purpose: str = "op") -> int:
        if purpose == "pop":
            raise ValueError("use pop(): the proof of possession is built here, at leaf 0")
        return self.s.allocate(purpose)

    def replace(self, old_leaf: int, purpose: str = "op"):
        if self.role == "backup":                  # nothing is allocated: the leaf could never sign a RecoveryOp
            raise PQ.BindingMismatch("a backup combined key cannot replace(): initiateRecovery has no maxNonce, so "
                                     "the replacement leaf could never sign. Allocate a new leaf and sign a new "
                                     "recovery (the account takes any leaf >= backupNonce)")
        return self.s.replace(old_leaf, purpose)

    def status(self) -> dict:
        return self.s.status()

    # ---- signing
    def _combine(self, leaf: int, m: bytes, wots_out) -> bytes:
        salt, sig, auth = wots_out
        ms = self.ml.sign(m)
        if len(ms) != ML_SIG or not self.ml.verify(m, ms):
            raise PQ.SignatureFault(f"ML-DSA-65 half on leaf {leaf} failed its self-check: nothing released (the "
                                    f"WOTS record stays; signing the same operation again reuses it)")
        half = leaf.to_bytes(32, "big") + salt.to_bytes(32, "big") + b"".join(sig) + b"".join(auth)
        return V.ext_proof(self.pk, half + ms)

    def sign(self, leaf: int, op) -> bytes:
        """The proof bytes for `op` (pq.account_v6.ExecOp or UserOpIntent) on `leaf`: ext_proof(pk, WOTS ‖ ML)."""
        if op is None or not callable(getattr(op, "digest", None)) or getattr(op, "ABI", None) != "v6":
            raise PQ.BindingMismatch("a combined key signs v6 operations only, given as fields (not a bare digest)")
        is_rec = isinstance(op, V.RecoveryOp)
        if self.role == "primary" and (is_rec or hasattr(op, "backup_verifier")):
            raise PQ.BindingMismatch("this combined key is a primary key: recovery operations are refused")
        if self.role == "backup" and not is_rec:
            raise PQ.BindingMismatch("this combined key is a backup key: it signs initiateRecovery only")
        if getattr(op, "leaf", None) != leaf:
            raise PQ.BindingMismatch(f"the operation names leaf {getattr(op, 'leaf', None)}, not {leaf}")
        f_ = "backup_verifier" if is_rec else "verifier"
        v = getattr(op, f_, None)
        if not PQ._is_addr(v) or int(v, 16) != int(self.verifier, 16):
            raise PQ.BindingMismatch(f"the operation names {f_} {v}, not this combined key's {self.verifier}: "
                                     f"nothing signed")
        m = op.digest()
        return self._combine(leaf, m, self.s.sign(leaf, m, op=op))

    def pop(self, chain_id: int, account: str, kind: int, epoch: int) -> bytes:
        """Proof of possession of this combined key for `account`, at leaf 0: a primary proves POP_ROTATE or
        POP_RECOVER (the new primary of a recovery), a backup only POP_NEW_BACKUP."""
        allowed = (V.POP_NEW_BACKUP,) if self.role == "backup" else (V.POP_ROTATE, V.POP_RECOVER)
        if kind not in allowed:
            raise PQ.BindingMismatch(f"a {self.role} combined key does not sign a PoP of kind {kind}")
        m = V.pop_digest(chain_id, account, kind, epoch, self.key)
        with self.s._locked():                 # re-read the file: another process may have taken leaf 0 for the
            rec0 = self.s.used.get(0)          # PoP already (then this signs the same digest on it again)
            b = getattr(self.s, "binding", None)
        if b is not None:                      # review round 3, R3-7: a PoP for another account wastes the new tree
            # the PoP names the epoch the key will serve; a recovery's new primary names the BACKUP epoch instead,
            # which its own binding does not hold
            want = b.get({V.POP_ROTATE: "epoch", V.POP_NEW_BACKUP: "backupEpoch"}.get(kind, ""))
            if (b["chainId"], b["account"]) != (chain_id, str(account).lower()) or want not in (None, epoch):
                raise PQ.BindingMismatch(f"this key is bound to {b}, not to chain {chain_id} / account {account} / "
                                         f"epoch {epoch}: no proof of possession signed")
        if rec0 is None:
            if self.s.allocate("pop") != 0:    # lost a race with another process: the leaf it got stays unsigned
                raise PQ.LeafReuse("the proof of possession must be leaf 0 of a new tree")
        elif rec0["purpose"] != "pop":
            raise PQ.LeafReuse("leaf 0 of this tree already signed an operation: it cannot prove possession")
        return self._combine(0, m, self.s.sign(0, m))
