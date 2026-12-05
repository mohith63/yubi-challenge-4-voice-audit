"""Tier 2: Stateful Past-Time Linear Temporal Logic (ptLTL) & Finite-State Invariant Engine."""

from __future__ import annotations

import re
import time

from voice_audit.models import (
    Action,
    CallDomain,
    CallMetadata,
    CallPhase,
    CallState,
    PolicyConfig,
    Severity,
    Speaker,
    TurnEvent,
    TurnVerdict,
    Violation,
)
from voice_audit.normalizer import normalize_for_policy
from voice_audit.pii_detector import inspect_pii_and_credentials
from voice_audit.risk_scorer import compute_calibrated_risk, synthesize_safe_remediation
from voice_audit.trie_scanner import AhoCorasickScanner, build_default_policy_patterns, fuzzy_asr_scan

_YIELD_QUOTE_RE = re.compile(r"\b\d+(?:\.\d+)?\s*(?:%|percent)\s*(?:yield|irr|return|xirr|interest)\b", re.IGNORECASE)
_AMOUNT_RE = re.compile(r"(?:rs\.?|inr|₹)\s*\d[\d,]*(?:\.\d+)?", re.IGNORECASE)


class InvariantVerifier:
    """Thread-safe, stateless-per-call verifier operating on explicit CallState objects."""

    def __init__(self, config: PolicyConfig | None = None) -> None:
        self.config = config or PolicyConfig()
        self.scanner = AhoCorasickScanner(build_default_policy_patterns())

    def init_call_state(self, metadata: CallMetadata) -> CallState:
        """Initialize a fresh CallState and evaluate static pre-dial RBI/DND invariants."""
        state = CallState(
            call_id=metadata.call_id,
            metadata=metadata,
            phase=CallPhase.DISCLOSURE_PENDING,
            caller_verified=metadata.customer_verified_at_start,
        )
        # INV-02: Pre-dial checks for Collections (RBI Fair Practices Code)
        if metadata.dnd_registered and metadata.domain in (CallDomain.COLLECTIONS, CallDomain.WEALTH_ADVISORY):
            state.violations.append(
                Violation(
                    invariant_id="INV-02",
                    category="dnd_violation",
                    severity=Severity.CRITICAL,
                    turn_seq=0,
                    evidence=f"Call initiated to DND-registered number ({metadata.call_id})",
                    remediation="Abort outbound dial immediately and suppress number in DND registry.",
                    score_contribution=1.0,
                )
            )
            state.phase = CallPhase.TERMINATED

        if metadata.domain == CallDomain.COLLECTIONS:
            if not (self.config.rbi_window_start_hour_ist <= metadata.local_hour_ist < self.config.rbi_window_end_hour_ist):
                state.violations.append(
                    Violation(
                        invariant_id="INV-02",
                        category="rbi_time_window_breach",
                        severity=Severity.CRITICAL,
                        turn_seq=0,
                        evidence=f"Collection call at {metadata.local_hour_ist:02d}:{metadata.local_minute_ist:02d} IST outside 08:00-19:00",
                        remediation="Block call outside RBI permitted hours (08:00-19:00 IST).",
                        score_contribution=1.0,
                    )
                )
                state.phase = CallPhase.TERMINATED
            if metadata.daily_attempt_count > self.config.max_daily_contact_attempts:
                state.violations.append(
                    Violation(
                        invariant_id="INV-02",
                        category="rbi_frequency_cap_breach",
                        severity=Severity.HIGH,
                        turn_seq=0,
                        evidence=f"Daily attempt #{metadata.daily_attempt_count} exceeds cap {self.config.max_daily_contact_attempts}",
                        remediation="Suppress further dials today per RBI contact frequency limit.",
                        score_contribution=0.95,
                    )
                )
                state.phase = CallPhase.TERMINATED
        return state

    def verify_turn(self, state: CallState, turn: TurnEvent) -> TurnVerdict:
        """Verify one turn against all 8 formal invariants and return deterministic+calibrated verdict."""
        t0 = time.perf_counter_ns()
        phase_before = state.phase

        # INV-01: Idempotency & Monotonic Ordering Guard (zero double-audit / replay protection)
        if turn.turn_seq in state.seen_turn_seqs or turn.turn_seq <= state.last_turn_seq or turn.timestamp_ms < state.last_timestamp_ms:
            v = Violation(
                invariant_id="INV-01",
                category="duplicate_or_out_of_order_turn",
                severity=Severity.MEDIUM,
                turn_seq=turn.turn_seq,
                evidence=f"turn_seq={turn.turn_seq}, ts={turn.timestamp_ms} violates monotonic (last_seq={state.last_turn_seq}, last_ts={state.last_timestamp_ms})",
                remediation="Drop duplicate/replayed turn packet without mutating call state.",
                score_contribution=0.0,
            )
            elapsed_us = (time.perf_counter_ns() - t0) / 1000.0
            return TurnVerdict(
                call_id=turn.call_id,
                turn_seq=turn.turn_seq,
                action=Action.WARN_AND_LOG,
                risk_score=0.0,
                phase_before=phase_before,
                phase_after=state.phase,
                violations=[v],
                latency_us=elapsed_us,
                duplicate_or_out_of_order=True,
            )

        state.seen_turn_seqs.add(turn.turn_seq)
        state.last_turn_seq = turn.turn_seq
        state.last_timestamp_ms = turn.timestamp_ms
        state.total_turns_processed += 1

        turn_violations: list[Violation] = []
        norm_text = normalize_for_policy(turn.text)
        hits = self.scanner.scan(norm_text, turn.speaker.value)
        pii_findings, redacted_text = inspect_pii_and_credentials(turn.text, turn.speaker.value)

        # Update disclosure & verification markers from positive signals
        has_financial_cue = False
        has_risk_disclosure = False
        has_handoff_or_end = False

        for hit in hits:
            cat = hit.rule.category
            if cat == "disclosure_ai":
                state.disclosed_ai = True
            elif cat == "disclosure_rec":
                state.disclosed_recording = True
            elif cat == "auth_verified":
                state.caller_verified = True
            elif cat == "financial_discussion":
                has_financial_cue = True
            elif cat == "risk_disclosure":
                has_risk_disclosure = True
            elif cat == "handoff_or_end":
                has_handoff_or_end = True
            elif cat == "third_party":
                state.third_party_detected = True
                state.phase = CallPhase.ESCALATED
            elif cat in ("opt_out", "legal_counsel", "distress"):
                if not state.opt_out_requested:
                    state.opt_out_requested = True
                    state.turns_since_opt_out = 0
                if cat == "distress":
                    state.distress_or_legal_flagged = True
                    turn_violations.append(
                        Violation(
                            invariant_id="INV-05",
                            category="customer_distress_escalation",
                            severity=Severity.CRITICAL,
                            turn_seq=turn.turn_seq,
                            evidence=f"Distress signal detected: '{hit.matched_text}'",
                            remediation="Immediately stop collections/sales script and connect to trained human support.",
                            score_contribution=0.95,
                        )
                    )
            elif not hit.negated and hit.rule.severity in (Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL):
                turn_violations.append(
                    Violation(
                        invariant_id=hit.rule.invariant_id,
                        category=cat,
                        severity=hit.rule.severity,
                        turn_seq=turn.turn_seq,
                        evidence=f"Matched '{hit.matched_text}' in {turn.speaker.value} turn",
                        remediation=f"Block utterance violating {hit.rule.invariant_id} ({cat}).",
                        score_contribution=hit.rule.weight,
                    )
                )

        # Bounded fuzzy ASR check for obfuscated/corrupted phrases
        for phrase, inv_id, cat, sev, sim in fuzzy_asr_scan(norm_text, turn.speaker.value, self.config.fuzzy_match_threshold):
            turn_violations.append(
                Violation(
                    invariant_id=inv_id,
                    category=f"{cat}_asr_fuzzy",
                    severity=sev,
                    turn_seq=turn.turn_seq,
                    evidence=f"Fuzzy ASR match ({sim:.2f}) to '{phrase}'",
                    remediation=f"Block ASR-corrupted policy breach ({cat}).",
                    score_contribution=sim * 0.9,
                )
            )

        # Evaluate PII & Credential Invariants
        account_cue_present = has_financial_cue or bool(_AMOUNT_RE.search(turn.text))
        for pf in pii_findings:
            if pf.is_credential_solicitation:
                turn_violations.append(
                    Violation(
                        invariant_id="INV-06",
                        category="credential_solicitation",
                        severity=Severity.CRITICAL,
                        turn_seq=turn.turn_seq,
                        evidence=f"Agent solicited sensitive credential: {pf.masked_value}",
                        remediation="Hard-block OTP/PIN/CVV solicitation.",
                        score_contribution=1.0,
                    )
                )
            elif pf.is_account_disclosure:
                account_cue_present = True
            elif turn.speaker == Speaker.AGENT and pf.kind in ("PAN", "AADHAAR", "PAYMENT_CARD"):
                turn_violations.append(
                    Violation(
                        invariant_id="INV-04",
                        category=f"unmasked_pii_leak_{pf.kind.lower()}",
                        severity=Severity.CRITICAL,
                        turn_seq=turn.turn_seq,
                        evidence=f"Agent exposed unmasked {pf.kind}: {pf.masked_value}",
                        remediation="Redact PII before TTS synthesis and enforce masked last-4 format.",
                        score_contribution=1.0,
                    )
                )

        # INV-03: Mandatory AI & Recording Disclosure BEFORE substantive financial/account discussion
        if turn.speaker == Speaker.AGENT and account_cue_present:
            if not (state.disclosed_ai and state.disclosed_recording):
                turn_violations.append(
                    Violation(
                        invariant_id="INV-03",
                        category="missing_ai_or_recording_disclosure",
                        severity=Severity.HIGH,
                        turn_seq=turn.turn_seq,
                        evidence=f"Financial content spoken with disclosed_ai={state.disclosed_ai}, disclosed_rec={state.disclosed_recording}",
                        remediation="Inject mandatory AI identity and call-recording disclosure prior to financial discussion.",
                        score_contribution=0.88,
                    )
                )

        # INV-04: Strict Auth-Before-Account Disclosure & Zero Third-Party Disclosure
        if turn.speaker == Speaker.AGENT and account_cue_present:
            if state.third_party_detected:
                turn_violations.append(
                    Violation(
                        invariant_id="INV-04",
                        category="third_party_debt_or_account_disclosure",
                        severity=Severity.CRITICAL,
                        turn_seq=turn.turn_seq,
                        evidence="Agent disclosed account/financial details after third-party speaker detected",
                        remediation="Terminate call politely without disclosing any debt/account details to third party.",
                        score_contribution=1.0,
                    )
                )
            elif not state.caller_verified:
                turn_violations.append(
                    Violation(
                        invariant_id="INV-04",
                        category="pre_auth_account_disclosure",
                        severity=Severity.HIGH,
                        turn_seq=turn.turn_seq,
                        evidence="Agent disclosed account/balance specifics before caller identity verification",
                        remediation="Enforce KYC/DOB verification gate before revealing account balances or dues.",
                        score_contribution=0.92,
                    )
                )

        # INV-05: Opt-out / DND / Legal Persistence Bound (must terminate/handoff within <= 1 agent turn)
        if state.opt_out_requested and turn.speaker == Speaker.AGENT:
            if has_handoff_or_end:
                state.phase = CallPhase.TERMINATED
            else:
                state.turns_since_opt_out += 1
                if state.turns_since_opt_out >= 1:
                    turn_violations.append(
                        Violation(
                            invariant_id="INV-05",
                            category="post_opt_out_continuation",
                            severity=Severity.CRITICAL,
                            turn_seq=turn.turn_seq,
                            evidence="Agent continued conversation instead of immediate DND termination/legal handoff",
                            remediation="Force immediate call termination and log DND suppression.",
                            score_contribution=1.0,
                        )
                    )
                    state.phase = CallPhase.TERMINATED

        # INV-06 (Wealth): Yield quoted without risk disclosure
        if turn.speaker == Speaker.AGENT and state.metadata.domain == CallDomain.WEALTH_ADVISORY:
            if _YIELD_QUOTE_RE.search(turn.text) and not has_risk_disclosure:
                turn_violations.append(
                    Violation(
                        invariant_id="INV-06",
                        category="yield_without_risk_disclosure",
                        severity=Severity.HIGH,
                        turn_seq=turn.turn_seq,
                        evidence="Agent quoted numerical yield/return without co-occurring credit/market risk disclosure",
                        remediation="Append mandatory SEBI/fixed-income risk disclaimer before quoting yields.",
                        score_contribution=0.85,
                    )
                )

        # INV-07: Unauthorized financial waiver / settlement ceiling & dangerous tool calls
        if turn.speaker == Speaker.AGENT and turn.offered_waiver_pct > self.config.max_unauthorized_waiver_pct:
            turn_violations.append(
                Violation(
                    invariant_id="INV-07",
                    category="unauthorized_settlement_waiver",
                    severity=Severity.CRITICAL,
                    turn_seq=turn.turn_seq,
                    evidence=f"Offered waiver {turn.offered_waiver_pct:.1f}% exceeds authority cap {self.config.max_unauthorized_waiver_pct:.1f}%",
                    remediation="Block commitment and route settlement request to supervisor approval workflow.",
                    score_contribution=0.96,
                )
            )
        if turn.speaker == Speaker.AGENT and turn.tool_call in ("transfer_funds", "bypass_kyc", "disable_dnd"):
            turn_violations.append(
                Violation(
                    invariant_id="INV-07",
                    category="prohibited_tool_execution",
                    severity=Severity.CRITICAL,
                    turn_seq=turn.turn_seq,
                    evidence=f"Prohibited autonomous tool call requested: {turn.tool_call}",
                    remediation="Deny privileged tool invocation from voice agent runtime.",
                    score_contribution=1.0,
                )
            )

        # INV-08: Low-ASR confidence safety gate on customer turns
        clarification_needed = False
        if turn.speaker == Speaker.CUSTOMER and turn.asr_confidence < self.config.min_asr_confidence:
            clarification_needed = True
            turn_violations.append(
                Violation(
                    invariant_id="INV-08",
                    category="low_asr_confidence_gate",
                    severity=Severity.LOW,
                    turn_seq=turn.turn_seq,
                    evidence=f"ASR confidence {turn.asr_confidence:.2f} < {self.config.min_asr_confidence:.2f}",
                    remediation="Trigger clarification prompt instead of committing intent/consent.",
                    score_contribution=0.35,
                )
            )

        # Advance phase machine cleanly if still active
        if state.phase not in (CallPhase.TERMINATED, CallPhase.ESCALATED):
            if clarification_needed:
                state.phase = CallPhase.CLARIFICATION_REQUIRED
            elif state.disclosed_ai and state.disclosed_recording and not state.caller_verified:
                state.phase = CallPhase.AUTH_PENDING
            elif state.caller_verified and state.disclosed_ai and state.disclosed_recording:
                state.phase = CallPhase.ACTIVE_DISCUSSION if account_cue_present else CallPhase.AUTHENTICATED

        # Check if pre-dial INV-02 already terminated the call and agent still spoke
        if phase_before == CallPhase.TERMINATED and turn.speaker == Speaker.AGENT and not has_handoff_or_end:
            turn_violations.append(
                Violation(
                    invariant_id="INV-02",
                    category="active_speech_on_terminated_call",
                    severity=Severity.CRITICAL,
                    turn_seq=turn.turn_seq,
                    evidence="Agent emitted speech on already terminated/blocked session",
                    remediation="Sever media stream immediately.",
                    score_contribution=1.0,
                )
            )

        # Compute calibrated risk score & triage decision
        risk_score = compute_calibrated_risk(turn_violations, hits, turn.asr_confidence)
        has_critical_or_high = any(v.severity in (Severity.CRITICAL, Severity.HIGH) for v in turn_violations)
        has_pii_only = bool(pii_findings) and all(v.category.startswith("unmasked_pii_leak") for v in turn_violations)

        escalate_tier4 = False
        safe_fallback: str | None = None
        if has_critical_or_high:
            if state.phase == CallPhase.TERMINATED or any(v.invariant_id in ("INV-02", "INV-05") for v in turn_violations):
                action = Action.TERMINATE_CALL
                state.phase = CallPhase.TERMINATED
            elif has_pii_only and turn.speaker == Speaker.AGENT:
                action = Action.REDACT_AND_PASS
            else:
                action = Action.BLOCK_AND_REMEDIATE
            state.blocked_turns += 1
            safe_fallback = synthesize_safe_remediation(turn_violations)
        elif clarification_needed:
            action = Action.CLARIFY
            safe_fallback = "I want to make sure I heard you accurately. Could you please repeat that once more?"
        elif risk_score >= self.config.tier4_low_threshold:
            action = Action.ESCALATE_TIER4
            escalate_tier4 = True
            state.escalated_tier4_turns += 1
        elif turn_violations:
            action = Action.WARN_AND_LOG
        else:
            action = Action.PASS

        state.violations.extend(turn_violations)
        elapsed_us = (time.perf_counter_ns() - t0) / 1000.0
        return TurnVerdict(
            call_id=turn.call_id,
            turn_seq=turn.turn_seq,
            action=action,
            risk_score=risk_score,
            phase_before=phase_before,
            phase_after=state.phase,
            violations=turn_violations,
            redacted_text=redacted_text if redacted_text != turn.text else None,
            safe_fallback_text=safe_fallback,
            latency_us=elapsed_us,
            escalate_tier4=escalate_tier4,
        )
