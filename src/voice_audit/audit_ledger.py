"""Tier 3c: Cryptographically hash-chained tamper-evident compliance audit ledger."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from voice_audit.models import CallAuditResult


@dataclass(slots=True, frozen=True)
class AuditLedgerEntry:
    seq: int
    call_id: str
    policy_version: str
    final_action: str
    invariant_ids: tuple[str, ...]
    max_risk_score: float
    prev_hash: str
    record_hash: str


def _compute_record_hash(
    seq: int,
    call_id: str,
    policy_version: str,
    final_action: str,
    invariant_ids: tuple[str, ...],
    max_risk_score: float,
    prev_hash: str,
) -> str:
    payload = json.dumps(
        {
            "seq": seq,
            "call_id": call_id,
            "policy_version": policy_version,
            "final_action": final_action,
            "invariant_ids": invariant_ids,
            "max_risk_score": round(max_risk_score, 6),
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class CryptographicAuditLedger:
    """Append-only SHA-256 hash chain guaranteeing zero silent post-hoc log tampering."""

    GENESIS_HASH = "0" * 64

    def __init__(self, policy_version: str = "yubi-rbi-sebi-dpdp-v2.4") -> None:
        self.policy_version = policy_version
        self.entries: list[AuditLedgerEntry] = []
        self._head_hash = self.GENESIS_HASH

    @property
    def head_hash(self) -> str:
        return self._head_hash

    def append(self, result: CallAuditResult) -> str:
        seq = len(self.entries)
        rec_hash = _compute_record_hash(
            seq=seq,
            call_id=result.call_id,
            policy_version=self.policy_version,
            final_action=result.final_action.value,
            invariant_ids=result.invariant_ids,
            max_risk_score=result.max_risk_score,
            prev_hash=self._head_hash,
        )
        entry = AuditLedgerEntry(
            seq=seq,
            call_id=result.call_id,
            policy_version=self.policy_version,
            final_action=result.final_action.value,
            invariant_ids=result.invariant_ids,
            max_risk_score=result.max_risk_score,
            prev_hash=self._head_hash,
            record_hash=rec_hash,
        )
        self.entries.append(entry)
        self._head_hash = rec_hash
        result.audit_hash = rec_hash
        return rec_hash

    def verify_chain(self) -> tuple[bool, int | None]:
        """Verify every link from genesis to head. Returns (True, None) or (False, bad_seq)."""
        expected_prev = self.GENESIS_HASH
        for idx, entry in enumerate(self.entries):
            if entry.seq != idx or entry.prev_hash != expected_prev:
                return False, idx
            recomputed = _compute_record_hash(
                seq=entry.seq,
                call_id=entry.call_id,
                policy_version=entry.policy_version,
                final_action=entry.final_action,
                invariant_ids=entry.invariant_ids,
                max_risk_score=entry.max_risk_score,
                prev_hash=entry.prev_hash,
            )
            if recomputed != entry.record_hash:
                return False, idx
            expected_prev = entry.record_hash
        return True, None
