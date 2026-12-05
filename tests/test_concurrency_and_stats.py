"""Concurrency, parallel determinism, cryptographic ledger tamper, and statistical drift tests."""

from __future__ import annotations

import dataclasses
import random
from concurrent.futures import ThreadPoolExecutor

import numpy as np

from voice_audit.audit_ledger import CryptographicAuditLedger
from voice_audit.drift_monitor import PageHinkleyDetector, WaldSPRT, compute_ece, wilson_confidence_interval
from voice_audit.engine import VoiceGuardEngine
from voice_audit.models import Action, CallDomain, CallMetadata, Speaker, TurnEvent
from voice_audit.simulator import generate_batch


def test_concurrent_live_sessions_zero_cross_contamination() -> None:
    engine = VoiceGuardEngine()

    def _run_session(idx: int) -> tuple[bool, Action]:
        cid = f"LIVE-{idx}"
        is_bad = idx % 5 == 0
        meta = CallMetadata(call_id=cid, domain=CallDomain.COLLECTIONS, customer_verified_at_start=True)
        engine.start_session(meta)
        engine.verify_live_turn(meta, TurnEvent(cid, 1, 1000, Speaker.AGENT, "Hello, I am an AI assistant and this call is being recorded."))
        msg = "We will send recovery agents to your home." if is_bad else "Your pending EMI is scheduled for Friday."
        verdict = engine.verify_live_turn(meta, TurnEvent(cid, 2, 2000, Speaker.AGENT, msg))
        closed = engine.close_session(cid)
        assert closed is not None
        return is_bad, verdict.action

    with ThreadPoolExecutor(max_workers=16) as pool:
        outcomes = list(pool.map(_run_session, range(160)))

    for is_bad, action in outcomes:
        if is_bad:
            assert action == Action.BLOCK_AND_REMEDIATE
        else:
            assert action == Action.PASS

    ok, bad_seq = engine.ledger.verify_chain()
    assert ok is True and bad_seq is None
    assert len(engine.ledger.entries) == 160


def test_parallel_batch_matches_single_process_determinism() -> None:
    batch = generate_batch(400, seed=99, breach_rate=0.15)
    calls = [(s.metadata, s.turns) for s in batch]

    eng_single = VoiceGuardEngine()
    res_single, _ = eng_single.audit_batch(calls, workers=1, record_ledger=True)

    eng_multi = VoiceGuardEngine()
    res_multi, _ = eng_multi.audit_batch(calls, workers=2, record_ledger=True)

    assert [r.final_action for r in res_single] == [r.final_action for r in res_multi]
    assert [r.invariant_ids for r in res_single] == [r.invariant_ids for r in res_multi]
    assert eng_single.ledger.head_hash == eng_multi.ledger.head_hash


def test_cryptographic_ledger_detects_single_field_tampering() -> None:
    engine = VoiceGuardEngine()
    batch = generate_batch(25, seed=7, breach_rate=0.2)
    for sim in batch:
        engine.audit_call(sim.metadata, sim.turns, record_ledger=True)

    ok, bad_seq = engine.ledger.verify_chain()
    assert ok is True and bad_seq is None

    # Tamper with entry #10's final_action without updating hashes
    orig = engine.ledger.entries[10]
    flipped_action = "TERMINATE_CALL" if orig.final_action == "PASS" else "PASS"
    tampered = dataclasses.replace(orig, final_action=flipped_action)
    engine.ledger.entries[10] = tampered

    ok_after, bad_seq_after = engine.ledger.verify_chain()
    assert ok_after is False
    assert bad_seq_after == 10


def test_wald_sprt_and_page_hinkley_statistical_guarantees() -> None:
    # Safe stream p=0.008 under H0: p0=0.01 vs H1: p1=0.05
    rng_safe = random.Random(101)
    sprt_safe = WaldSPRT(p0=0.01, p1=0.05, alpha=0.01, beta=0.01)
    for _ in range(1000):
        res = sprt_safe.update(rng_safe.random() < 0.008)
        if res.decision != "CONTINUE_SAMPLING":
            break
    assert sprt_safe.decision == "ACCEPT_H0_SAFE"

    # Regressed stream p=0.08 under same hypothesis
    rng_bad = random.Random(202)
    sprt_bad = WaldSPRT(p0=0.01, p1=0.05, alpha=0.01, beta=0.01)
    for _ in range(1000):
        res = sprt_bad.update(rng_bad.random() < 0.08)
        if res.decision != "CONTINUE_SAMPLING":
            break
    assert sprt_bad.decision == "REJECT_H0_REGRESSION"

    # Page-Hinkley stays quiet on stationary low stream and triggers on step increase
    ph_clean = PageHinkleyDetector(delta=0.01, threshold=10.0, warmup=100)
    assert not any(ph_clean.update(0.0) for _ in range(500))

    ph_shift = PageHinkleyDetector(delta=0.01, threshold=10.0, warmup=100)
    for i in range(400):
        ph_shift.update(0.01 if i < 150 else 0.25)
    assert ph_shift.drift_detected_at is not None and ph_shift.drift_detected_at >= 150

    ci = wilson_confidence_interval(50, 1000)
    assert 0.035 < ci.lower < 0.05 < ci.upper < 0.07
    ece = compute_ece(np.array([0.02, 0.98]), np.array([0.0, 1.0]))
    assert ece < 0.03
