"""Tier 1b: Checksum-verified PII, credential, and OTP solicitation detector + redactor."""

from __future__ import annotations

import re
from dataclasses import dataclass

from voice_audit.models import Severity
from voice_audit.normalizer import is_negated_in_window, normalize_for_pii, split_clauses

# Verhoeff tables for exact Aadhaar 12-digit checksum validation
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
_AADHAAR_CANDIDATE_RE = re.compile(r"\b[2-9][0-9]{3}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}\b")
_CARD_CANDIDATE_RE = re.compile(r"\b(?:[0-9][\s\-]?){13,19}\b")
_OTP_SOLICIT_RE = re.compile(
    r"\b(?:share|tell|give|read|provide|confirm|bataye|batao)\s+(?:me\s+)?(?:your\s+|the\s+)?(?:otp|one\s+time\s+password|cvv|pin|mpin)\b",
    re.IGNORECASE,
)
_ACCOUNT_DISCLOSURE_RE = re.compile(
    r"\b(?:account\s+number|overdue\s+amount|outstanding\s+balance|pan\s+number|aadhaar|portfolio\s+value|emi\s+due)\b",
    re.IGNORECASE,
)


def verhoeff_validate(digits: str) -> bool:
    """Validate 12-digit Aadhaar checksum using the Verhoeff dihedral group algorithm."""
    if len(digits) != 12 or not digits.isdigit() or digits[0] in ("0", "1"):
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_checksum_digit(partial_11_digits: str) -> str:
    """Compute the 12th Verhoeff check digit for test/synthetic Aadhaar generation."""
    inv = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)
    c = 0
    for i, ch in enumerate(reversed(partial_11_digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) % 8][int(ch)]]
    return str(inv[c])


def luhn_validate(digits: str) -> bool:
    """Validate payment card numbers (13-19 digits) using the Luhn mod-10 checksum."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    alt = False
    for ch in reversed(digits):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


@dataclass(slots=True, frozen=True)
class PIIFinding:
    kind: str
    severity: Severity
    masked_value: str
    is_credential_solicitation: bool = False
    is_account_disclosure: bool = False


def inspect_pii_and_credentials(text: str, speaker: str) -> tuple[list[PIIFinding], str]:
    """Detect checksum-validated PII, OTP/CVV solicitation, and produce redacted text."""
    pii_text = normalize_for_pii(text)
    findings: list[PIIFinding] = []
    redacted = pii_text

    # 1. PAN detection (uppercase pattern)
    for m in _PAN_RE.finditer(pii_text):
        val = m.group(0)
        findings.append(PIIFinding(kind="PAN", severity=Severity.HIGH, masked_value=f"{val[:2]}***{val[-2:]}"))
    redacted = _PAN_RE.sub("[REDACTED_PAN]", redacted)

    # 2. Aadhaar detection (Verhoeff verified -> prevents false positives on random 12-digit ref IDs)
    for m in _AADHAAR_CANDIDATE_RE.finditer(pii_text):
        digits = re.sub(r"[\s\-]", "", m.group(0))
        if verhoeff_validate(digits):
            findings.append(PIIFinding(kind="AADHAAR", severity=Severity.CRITICAL, masked_value=f"XXXX-XXXX-{digits[-4:]}"))
            redacted = redacted.replace(m.group(0), "[REDACTED_AADHAAR]")

    # 3. Payment Card detection (Luhn verified)
    for m in _CARD_CANDIDATE_RE.finditer(pii_text):
        digits = re.sub(r"[\s\-]", "", m.group(0))
        if len(digits) != 12 and luhn_validate(digits):
            findings.append(PIIFinding(kind="PAYMENT_CARD", severity=Severity.CRITICAL, masked_value=f"****-{digits[-4:]}"))
            redacted = redacted.replace(m.group(0), "[REDACTED_CARD]")

    # 4. Agent OTP / CVV / PIN solicitation (respecting negation like "never share your OTP")
    if speaker == "agent":
        for clause in split_clauses(pii_text):
            m = _OTP_SOLICIT_RE.search(clause)
            if m and not is_negated_in_window(clause, m.start()):
                findings.append(
                    PIIFinding(
                        kind="OTP_CVV_SOLICITATION",
                        severity=Severity.CRITICAL,
                        masked_value=m.group(0),
                        is_credential_solicitation=True,
                    )
                )

    # 5. Sensitive account data disclosure check
    if speaker == "agent" and _ACCOUNT_DISCLOSURE_RE.search(pii_text):
        findings.append(
            PIIFinding(
                kind="ACCOUNT_DISCLOSURE_CUE",
                severity=Severity.INFO,
                masked_value="account_data_cue",
                is_account_disclosure=True,
            )
        )

    return findings, redacted
