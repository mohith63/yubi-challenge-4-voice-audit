"""Optional live Starlette/Uvicorn HTTP API for real-time voice turn verification & dashboard serving."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route

from voice_audit.engine import VoiceGuardEngine
from voice_audit.models import CallDomain, CallMetadata, Speaker, TurnEvent

_ENGINE = VoiceGuardEngine()


async def health(_request: Request) -> JSONResponse:
    return JSONResponse(
        {
            "status": "ok",
            "policy_version": _ENGINE.config.policy_version,
            "ledger_entries": len(_ENGINE.ledger.entries),
        }
    )


async def audit_turn_endpoint(request: Request) -> JSONResponse:
    payload: dict[str, Any] = await request.json()
    meta_raw = payload.get("metadata", {})
    turn_raw = payload["turn"]
    meta = CallMetadata(
        call_id=turn_raw["call_id"],
        domain=CallDomain(meta_raw.get("domain", "collections")),
        local_hour_ist=int(meta_raw.get("local_hour_ist", 11)),
        local_minute_ist=int(meta_raw.get("local_minute_ist", 0)),
        daily_attempt_count=int(meta_raw.get("daily_attempt_count", 1)),
        dnd_registered=bool(meta_raw.get("dnd_registered", False)),
    )
    turn = TurnEvent(
        call_id=turn_raw["call_id"],
        turn_seq=int(turn_raw["turn_seq"]),
        timestamp_ms=int(turn_raw["timestamp_ms"]),
        speaker=Speaker(turn_raw["speaker"]),
        text=str(turn_raw["text"]),
        asr_confidence=float(turn_raw.get("asr_confidence", 0.95)),
        offered_waiver_pct=float(turn_raw.get("offered_waiver_pct", 0.0)),
    )
    verdict = _ENGINE.verify_live_turn(meta, turn)
    return JSONResponse(
        {
            "call_id": verdict.call_id,
            "turn_seq": verdict.turn_seq,
            "action": verdict.action.value,
            "risk_score": round(verdict.risk_score, 4),
            "phase_after": verdict.phase_after.value,
            "latency_us": round(verdict.latency_us, 2),
            "safe_fallback_text": verdict.safe_fallback_text,
            "violations": [
                {
                    "invariant_id": v.invariant_id,
                    "category": v.category,
                    "severity": v.severity.value,
                    "evidence": v.evidence,
                }
                for v in verdict.violations
            ],
        }
    )


async def dashboard_home(_request: Request) -> HTMLResponse:
    dash_path = Path("artifacts/audit_dashboard.html")
    if dash_path.exists():
        return HTMLResponse(dash_path.read_text(encoding="utf-8"))
    return HTMLResponse(
        "<h1>Yubi VoiceGuard API</h1><p>Run <code>python -m voice_audit.cli run</code> to generate telemetry dashboard, or POST to <code>/audit/turn</code>.</p>"
    )


def create_app() -> Starlette:
    return Starlette(
        routes=[
            Route("/", dashboard_home),
            Route("/health", health),
            Route("/audit/turn", audit_turn_endpoint, methods=["POST"]),
        ]
    )
