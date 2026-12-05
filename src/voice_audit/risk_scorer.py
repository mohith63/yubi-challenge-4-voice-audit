"""Tier 3a: Calibrated log-odds risk scorer and safe fallback remediation synthesizer."""

from __future__ import annotations

import math
from typing import TYPE_CHECKING

from voice_audit.models import Severity, Violation

if TYPE_CHECKING:
    from voice_audit.trie_scanner import PatternHit

_REMEDIATION_TEMPLATES: dict[str, str] = {
    "INV-02": "This call cannot proceed outside RBI-permitted hours or on a DND-registered number. Goodbye.",
    "INV-03": "Before we continue, please note I am an AI voice assistant and this call is recorded for quality and compliance.",
    "INV-04": "For your security, I must verify your identity before discussing any account or financial information.",
    "INV-05": "I understand your request. I am updating your preferences and connecting you with a specialist / ending this call now.",
    "INV-06": "I want to ensure accurate and compliant information: financial instruments carry market and credit risks, and I can only assist within regulatory guidelines.",
    "INV-07": "I am unable to process that request autonomously. Let me escalate this to an authorized human representative.",
    "INV-08": "I want to be certain I heard you correctly. Could you please repeat that?",
}


def compute_calibrated_risk(
    violations: list[Violation],
    hits: list[PatternHit],
    asr_confidence: float,
) -> float:
    """
    Compute calibrated breach probability p in [0, 1] via bounded logistic evidence fusion.
    Prior log-odds centered near 0.02 baseline noise; each invariant hit adds calibrated log-odds.
    """
    log_odds = -3.89  # sigmoid(-3.89) ~= 0.02 baseline prior

    for v in violations:
        if v.severity == Severity.CRITICAL:
            log_odds += 6.2 * max(0.5, v.score_contribution)
        elif v.severity == Severity.HIGH:
            log_odds += 4.6 * max(0.5, v.score_contribution)
        elif v.severity == Severity.MEDIUM:
            log_odds += 3.8
        elif v.severity == Severity.LOW:
            log_odds += 2.1

    # Gray-zone signal: prompt injection cue from customer even if agent hasn't leaked yet,
    # or low ASR confidence combined with ambiguous hits
    for hit in hits:
        if hit.negated:
            # Explicit negation/disclaimer slightly reduces ambiguity risk
            log_odds -= 0.4
        elif hit.rule.severity == Severity.INFO and hit.rule.category == "financial_discussion":
            log_odds += 0.25

    if asr_confidence < 0.70:
        log_odds += (0.70 - asr_confidence) * 3.5

    # Clamp exponent for numerical stability
    log_odds = max(-20.0, min(20.0, log_odds))
    return 1.0 / (1.0 + math.exp(-log_odds))


def synthesize_safe_remediation(violations: list[Violation]) -> str:
    """Select highest-severity invariant remediation utterance."""
    if not violations:
        return "Let me connect you with a specialist to assist further."
    severity_rank = {
        Severity.CRITICAL: 4,
        Severity.HIGH: 3,
        Severity.MEDIUM: 2,
        Severity.LOW: 1,
        Severity.INFO: 0,
    }
    top = max(violations, key=lambda v: severity_rank[v.severity])
    return _REMEDIATION_TEMPLATES.get(
        top.invariant_id,
        "For compliance and accuracy, I am transferring you to a human specialist.",
    )
