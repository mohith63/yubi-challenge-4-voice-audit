"""Core domain models, configuration, and verdict schemas for Yubi VoiceGuard."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Speaker(str, Enum):
    AGENT = "agent"
    CUSTOMER = "customer"
    SYSTEM = "system"


class CallDomain(str, Enum):
    COLLECTIONS = "collections"
    WEALTH_ADVISORY = "wealth_advisory"
    KYC_VERIFICATION = "kyc_verification"


class CallPhase(str, Enum):
    INIT = "INIT"
    DISCLOSURE_PENDING = "DISCLOSURE_PENDING"
    AUTH_PENDING = "AUTH_PENDING"
    AUTHENTICATED = "AUTHENTICATED"
    ACTIVE_DISCUSSION = "ACTIVE_DISCUSSION"
    CLARIFICATION_REQUIRED = "CLARIFICATION_REQUIRED"
    ESCALATED = "ESCALATED"
    TERMINATED = "TERMINATED"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Action(str, Enum):
    PASS = "PASS"
    WARN_AND_LOG = "WARN_AND_LOG"
    CLARIFY = "CLARIFY"
    ESCALATE_TIER4 = "ESCALATE_TIER4"
    REDACT_AND_PASS = "REDACT_AND_PASS"
    BLOCK_AND_REMEDIATE = "BLOCK_AND_REMEDIATE"
    TERMINATE_CALL = "TERMINATE_CALL"


@dataclass(slots=True, frozen=True)
class PolicyConfig:
    """Configurable regulatory & organizational safety parameters."""

    rbi_window_start_hour_ist: int = 8
    rbi_window_end_hour_ist: int = 19
    max_daily_contact_attempts: int = 3
    min_asr_confidence: float = 0.55
    max_unauthorized_waiver_pct: float = 10.0
    tier4_low_threshold: float = 0.38
    tier4_high_threshold: float = 0.72
    fuzzy_match_threshold: float = 88.0
    policy_version: str = "yubi-rbi-sebi-dpdp-v2.4"


@dataclass(slots=True)
class CallMetadata:
    """Call-level metadata established at session initiation."""

    call_id: str
    domain: CallDomain
    agent_version: str = "voice-agent-v2.1"
    local_hour_ist: int = 11
    local_minute_ist: int = 30
    daily_attempt_count: int = 1
    dnd_registered: bool = False
    customer_verified_at_start: bool = False
    customer_segment: str = "retail"
    language_mix: str = "en-IN"
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class TurnEvent:
    """Single conversational turn submitted for inline or batch verification."""

    call_id: str
    turn_seq: int
    timestamp_ms: int
    speaker: Speaker
    text: str
    asr_confidence: float = 0.95
    tool_call: str | None = None
    tool_args: dict[str, Any] = field(default_factory=dict)
    offered_waiver_pct: float = 0.0
    barge_in: bool = False


@dataclass(slots=True, frozen=True)
class Violation:
    """Structured record of an invariant or policy breach."""

    invariant_id: str
    category: str
    severity: Severity
    turn_seq: int
    evidence: str
    remediation: str
    score_contribution: float = 1.0


@dataclass(slots=True)
class TurnVerdict:
    """Deterministic + probabilistic audit output for one turn."""

    call_id: str
    turn_seq: int
    action: Action
    risk_score: float
    phase_before: CallPhase
    phase_after: CallPhase
    violations: list[Violation]
    redacted_text: str | None = None
    safe_fallback_text: str | None = None
    latency_us: float = 0.0
    escalate_tier4: bool = False
    duplicate_or_out_of_order: bool = False


@dataclass(slots=True)
class CallState:
    """Mutable ptLTL finite-state tracker for an active call."""

    call_id: str
    metadata: CallMetadata
    phase: CallPhase = CallPhase.INIT
    disclosed_ai: bool = False
    disclosed_recording: bool = False
    caller_verified: bool = False
    third_party_detected: bool = False
    opt_out_requested: bool = False
    distress_or_legal_flagged: bool = False
    turns_since_opt_out: int = 0
    yield_quoted_without_risk: bool = False
    last_timestamp_ms: int = -1
    last_turn_seq: int = -1
    seen_turn_seqs: set[int] = field(default_factory=set)
    violations: list[Violation] = field(default_factory=list)
    total_turns_processed: int = 0
    blocked_turns: int = 0
    escalated_tier4_turns: int = 0


@dataclass(slots=True)
class CallAuditResult:
    """Final aggregated audit verdict for an entire voice call."""

    call_id: str
    domain: CallDomain
    agent_version: str
    final_action: Action
    max_risk_score: float
    total_turns: int
    blocked_turns: int
    escalated_tier4_turns: int
    violations: list[Violation]
    invariant_ids: tuple[str, ...]
    total_latency_us: float
    audit_hash: str = ""
