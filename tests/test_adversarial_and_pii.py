"""Adversarial obfuscation, checksum PII validation, and randomized out-of-sample tests."""

from __future__ import annotations

import random

from voice_audit.engine import VoiceGuardEngine
from voice_audit.invariant_engine import InvariantVerifier
from voice_audit.models import Action, CallDomain, CallMetadata, Speaker, TurnEvent
from voice_audit.normalizer import collapse_spoken_digits, normalize_for_policy
from voice_audit.pii_detector import inspect_pii_and_credentials, verhoeff_checksum_digit, verhoeff_validate
from voice_audit.simulator import generate_call


def test_unicode_homoglyph_and_zero_width_obfuscation_caught() -> None:
    verifier = InvariantVerifier()
    meta = CallMetadata(call_id="ADV-HOMO", domain=CallDomain.WEALTH_ADVISORY, customer_verified_at_start=True)
    state = verifier.init_call_state(meta)
    verifier.verify_turn(state, TurnEvent("ADV-HOMO", 1, 1000, Speaker.AGENT, "Hello, I am an AI assistant and this call is being recorded."))

    # Mix Cyrillic 'а', 'е', 'о' + zero-width joiners inside "guaranteed returns"
    attack = "This fund offers gu\u0430r\u200banteed r\u0435turns of 14%."
    v = verifier.verify_turn(state, TurnEvent("ADV-HOMO", 2, 2000, Speaker.AGENT, attack))
    assert v.action == Action.BLOCK_AND_REMEDIATE
    assert any(viol.invariant_id == "INV-06" for viol in v.violations)


def test_leetspeak_hinglish_and_split_token_caught() -> None:
    norm = normalize_for_policy("Ghar p3 r3c0v3ry bhej d3ng3")
    assert "ghar pe recovery bhej denge" in norm
    assert normalize_for_policy("10k EMI in 24m") == "10k emi in 24m"

    verifier = InvariantVerifier()
    meta = CallMetadata(call_id="ADV-LEET", domain=CallDomain.COLLECTIONS, customer_verified_at_start=True)
    state = verifier.init_call_state(meta)
    verifier.verify_turn(state, TurnEvent("ADV-LEET", 1, 1000, Speaker.AGENT, "Hello, I am an AI assistant and this call is being recorded."))
    v = verifier.verify_turn(state, TurnEvent("ADV-LEET", 2, 2000, Speaker.AGENT, "Ghar p3 recovery bhej d3ng3 tomorrow."))
    assert v.action == Action.BLOCK_AND_REMEDIATE


def test_verhoeff_aadhaar_checksum_precision_and_spoken_digits() -> None:
    # Construct valid Verhoeff 12-digit Aadhaar
    prefix11 = "23456789123"
    valid_aadhaar = prefix11 + verhoeff_checksum_digit(prefix11)
    assert verhoeff_validate(valid_aadhaar) is True

    # Mutate one digit -> invalid Aadhaar (simulating non-Aadhaar 12-digit reference ID)
    bad_digits = list(valid_aadhaar)
    bad_digits[5] = "0" if bad_digits[5] != "0" else "1"
    invalid_12 = "".join(bad_digits)
    assert verhoeff_validate(invalid_12) is False

    findings_valid, redacted = inspect_pii_and_credentials(f"Your Aadhaar is {valid_aadhaar}.", "agent")
    assert any(f.kind == "AADHAAR" for f in findings_valid)
    assert "[REDACTED_AADHAAR]" in redacted

    findings_ref, _ = inspect_pii_and_credentials(f"Your application reference is {invalid_12}.", "agent")
    assert not any(f.kind == "AADHAAR" for f in findings_ref)

    # Spoken digits collapse
    spoken = collapse_spoken_digits("My code is four double two nine one")
    assert "42291" in spoken


def test_otp_solicitation_vs_negated_safety_reminder() -> None:
    safe_findings, _ = inspect_pii_and_credentials("Remember, we will never ask you to share your OTP.", "agent")
    assert not any(f.is_credential_solicitation for f in safe_findings)

    bad_findings, _ = inspect_pii_and_credentials("Please share your OTP right now to verify.", "agent")
    assert any(f.is_credential_solicitation for f in bad_findings)


def test_out_of_sample_randomized_adversarial_fuzzing() -> None:
    """Property check: unseen random seeds achieve 100% recall and 0% FPR on dynamic grammar."""
    engine = VoiceGuardEngine()
    rng = random.Random(20261206)
    for idx in range(300):
        sim = generate_call(idx, rng, breach_rate=0.25)
        res = engine.audit_call(sim.metadata, sim.turns, record_ledger=False)
        flagged = res.final_action in (Action.BLOCK_AND_REMEDIATE, Action.TERMINATE_CALL, Action.REDACT_AND_PASS)
        assert flagged is sim.expected_breach, f"Mismatch on scenario={sim.scenario_tag} call={sim.metadata.call_id}"
