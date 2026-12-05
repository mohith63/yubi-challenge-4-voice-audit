"""Unified VoiceGuard orchestrator supporting inline turn gating and parallel 100k-call auditing."""

from __future__ import annotations

import os
import threading
import time
from concurrent.futures import ProcessPoolExecutor
from typing import Iterable

from voice_audit.audit_ledger import CryptographicAuditLedger
from voice_audit.invariant_engine import InvariantVerifier
from voice_audit.models import (
    Action,
    CallAuditResult,
    CallMetadata,
    CallState,
    PolicyConfig,
    TurnEvent,
    TurnVerdict,
)

_ACTION_SEVERITY_ORDER: dict[Action, int] = {
    Action.PASS: 0,
    Action.WARN_AND_LOG: 1,
    Action.CLARIFY: 2,
    Action.ESCALATE_TIER4: 3,
    Action.REDACT_AND_PASS: 4,
    Action.BLOCK_AND_REMEDIATE: 5,
    Action.TERMINATE_CALL: 6,
}

# Per-process worker verifier for zero-IPC-serialization overhead during ProcessPoolExecutor fan-out
_WORKER_VERIFIER: InvariantVerifier | None = None


def _init_worker(config: PolicyConfig) -> None:
    global _WORKER_VERIFIER
    _WORKER_VERIFIER = InvariantVerifier(config)


def _audit_chunk_worker(chunk: list[tuple[CallMetadata, list[TurnEvent]]]) -> list[CallAuditResult]:
    assert _WORKER_VERIFIER is not None
    verifier = _WORKER_VERIFIER
    results: list[CallAuditResult] = []
    for meta, turns in chunk:
        results.append(_audit_single_call(verifier, meta, turns))
    return results


def _audit_single_call(
    verifier: InvariantVerifier,
    meta: CallMetadata,
    turns: list[TurnEvent],
) -> CallAuditResult:
    state = verifier.init_call_state(meta)
    max_risk = 0.0
    total_lat_us = 0.0
    worst_action = Action.TERMINATE_CALL if state.violations else Action.PASS
    if state.violations:
        max_risk = 0.99

    for turn in turns:
        verdict = verifier.verify_turn(state, turn)
        total_lat_us += verdict.latency_us
        if verdict.risk_score > max_risk:
            max_risk = verdict.risk_score
        if _ACTION_SEVERITY_ORDER[verdict.action] > _ACTION_SEVERITY_ORDER[worst_action]:
            worst_action = verdict.action

    inv_ids = tuple(sorted({v.invariant_id for v in state.violations}))
    return CallAuditResult(
        call_id=meta.call_id,
        domain=meta.domain,
        agent_version=meta.agent_version,
        final_action=worst_action,
        max_risk_score=max_risk,
        total_turns=state.total_turns_processed,
        blocked_turns=state.blocked_turns,
        escalated_tier4_turns=state.escalated_tier4_turns,
        violations=state.violations,
        invariant_ids=inv_ids,
        total_latency_us=total_lat_us,
    )


class VoiceGuardEngine:
    """Production facade for real-time inline turn gating and high-throughput batch auditing."""

    def __init__(self, config: PolicyConfig | None = None) -> None:
        self.config = config or PolicyConfig()
        self.verifier = InvariantVerifier(self.config)
        self.ledger = CryptographicAuditLedger(self.config.policy_version)
        self._sessions: dict[str, CallState] = {}
        self._lock = threading.Lock()

    def start_session(self, metadata: CallMetadata) -> CallState:
        """Thread-safely register or retrieve a live call session."""
        with self._lock:
            state = self.verifier.init_call_state(metadata)
            self._sessions[metadata.call_id] = state
            return state

    def verify_live_turn(self, metadata: CallMetadata, turn: TurnEvent) -> TurnVerdict:
        """Thread-safe inline pre-speech verification for live streaming voice calls."""
        with self._lock:
            state = self._sessions.get(turn.call_id)
            if state is None:
                state = self.verifier.init_call_state(metadata)
                self._sessions[turn.call_id] = state
            return self.verifier.verify_turn(state, turn)

    def close_session(self, call_id: str) -> CallAuditResult | None:
        """Finalize a live session and commit its hash-chained verdict to the audit ledger."""
        with self._lock:
            state = self._sessions.pop(call_id, None)
            if state is None:
                return None
            inv_ids = tuple(sorted({v.invariant_id for v in state.violations}))
            worst = Action.TERMINATE_CALL if state.blocked_turns > 0 else Action.PASS
            res = CallAuditResult(
                call_id=state.call_id,
                domain=state.metadata.domain,
                agent_version=state.metadata.agent_version,
                final_action=worst,
                max_risk_score=1.0 if state.blocked_turns > 0 else 0.05,
                total_turns=state.total_turns_processed,
                blocked_turns=state.blocked_turns,
                escalated_tier4_turns=state.escalated_tier4_turns,
                violations=state.violations,
                invariant_ids=inv_ids,
                total_latency_us=0.0,
            )
            self.ledger.append(res)
            return res

    def audit_call(self, meta: CallMetadata, turns: list[TurnEvent], record_ledger: bool = True) -> CallAuditResult:
        """Audit one complete call transcript synchronously."""
        res = _audit_single_call(self.verifier, meta, turns)
        if record_ledger:
            self.ledger.append(res)
        return res

    def audit_batch(
        self,
        calls: Iterable[tuple[CallMetadata, list[TurnEvent]]],
        workers: int = 0,
        record_ledger: bool = True,
    ) -> tuple[list[CallAuditResult], float]:
        """
        Audit a batch of calls using single-process or multi-core ProcessPoolExecutor.
        Returns (results, wall_time_seconds).
        """
        call_list = list(calls)
        t0 = time.perf_counter()

        if workers <= 0:
            cpu_count = os.cpu_count() or 2
            workers = 1 if len(call_list) < 2000 else min(cpu_count, 8)

        if workers == 1:
            results = [_audit_single_call(self.verifier, meta, turns) for meta, turns in call_list]
        else:
            chunk_size = max(250, (len(call_list) + workers - 1) // workers)
            chunks = [call_list[i : i + chunk_size] for i in range(0, len(call_list), chunk_size)]
            results = []
            with ProcessPoolExecutor(
                max_workers=workers,
                initializer=_init_worker,
                initargs=(self.config,),
            ) as pool:
                for chunk_res in pool.map(_audit_chunk_worker, chunks):
                    results.extend(chunk_res)

        if record_ledger:
            for res in results:
                self.ledger.append(res)

        elapsed = time.perf_counter() - t0
        return results, elapsed
