"""CLI entrypoint for 100k-call scale simulation, invariant verification, drift checks, and serving."""

from __future__ import annotations

import argparse
import json
import os
import random
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

import numpy as np

from voice_audit.audit_ledger import CryptographicAuditLedger
from voice_audit.drift_monitor import PageHinkleyDetector, WaldSPRT, compute_ece, wilson_confidence_interval
from voice_audit.engine import _audit_single_call
from voice_audit.invariant_engine import InvariantVerifier
from voice_audit.models import Action, PolicyConfig
from voice_audit.report_generator import write_html_dashboard, write_json_report
from voice_audit.simulator import generate_call

_WORKER_CFG: PolicyConfig | None = None


def _worker_init(cfg: PolicyConfig) -> None:
    global _WORKER_CFG
    _WORKER_CFG = cfg


def _simulate_and_audit_chunk(task: tuple[int, int, int, float]) -> dict[str, Any]:
    """Generate and audit a deterministic slice of calls inside a worker process."""
    start_idx, count, seed, breach_rate = task
    assert _WORKER_CFG is not None
    verifier = InvariantVerifier(_WORKER_CFG)
    rng = random.Random(seed)

    latencies: list[float] = []
    probs: list[float] = []
    labels: list[int] = []
    tp = fp = tn = fn = 0
    total_turns = 0
    tier4_turns = 0
    inv_counts: dict[str, int] = {}
    domain_stats: dict[str, dict[str, int]] = {}
    ledger_samples: list[Any] = []

    t_audit = 0.0
    for offset in range(count):
        sim = generate_call(start_idx + offset, rng, breach_rate=breach_rate)
        t0 = time.perf_counter()
        res = _audit_single_call(verifier, sim.metadata, sim.turns)
        t_audit += time.perf_counter() - t0

        total_turns += res.total_turns
        tier4_turns += res.escalated_tier4_turns
        if res.total_turns > 0:
            latencies.append(res.total_latency_us / res.total_turns)

        predicted_breach = res.final_action in (
            Action.BLOCK_AND_REMEDIATE,
            Action.TERMINATE_CALL,
            Action.REDACT_AND_PASS,
        )
        probs.append(res.max_risk_score)
        labels.append(1 if sim.expected_breach else 0)

        if sim.expected_breach and predicted_breach:
            tp += 1
        elif not sim.expected_breach and predicted_breach:
            fp += 1
        elif sim.expected_breach and not predicted_breach:
            fn += 1
        else:
            tn += 1

        for inv in res.invariant_ids:
            inv_counts[inv] = inv_counts.get(inv, 0) + 1

        d_key = res.domain.value
        if d_key not in domain_stats:
            domain_stats[d_key] = {"calls": 0, "breaches": 0}
        domain_stats[d_key]["calls"] += 1
        if predicted_breach:
            domain_stats[d_key]["breaches"] += 1

        if offset < 2500:
            ledger_samples.append(res)

    return {
        "audit_sec": t_audit,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "total_turns": total_turns,
        "tier4_turns": tier4_turns,
        "latencies": latencies,
        "probs": probs,
        "labels": labels,
        "inv_counts": inv_counts,
        "domain_stats": domain_stats,
        "ledger_samples": ledger_samples,
    }


def run_scale_pipeline(calls: int = 100_000, workers: int = 0, breach_rate: float = 0.08, seed: int = 42) -> dict[str, Any]:
    cfg = PolicyConfig()
    if workers <= 0:
        cpu = os.cpu_count() or 2
        workers = 1 if calls < 5000 else min(cpu, 8)

    t_wall0 = time.perf_counter()
    chunk_size = max(1000, (calls + workers - 1) // workers)
    tasks: list[tuple[int, int, int, float]] = []
    idx = 0
    chunk_id = 0
    while idx < calls:
        n = min(chunk_size, calls - idx)
        tasks.append((idx, n, seed + chunk_id * 1009, breach_rate))
        idx += n
        chunk_id += 1

    if workers == 1:
        _worker_init(cfg)
        partials = [_simulate_and_audit_chunk(t) for t in tasks]
    else:
        with ProcessPoolExecutor(max_workers=workers, initializer=_worker_init, initargs=(cfg,)) as pool:
            partials = list(pool.map(_simulate_and_audit_chunk, tasks))

    wall_sec = time.perf_counter() - t_wall0

    # Aggregate statistics across workers
    tp = sum(p["tp"] for p in partials)
    fp = sum(p["fp"] for p in partials)
    tn = sum(p["tn"] for p in partials)
    fn = sum(p["fn"] for p in partials)
    total_turns = sum(p["total_turns"] for p in partials)
    tier4_turns = sum(p["tier4_turns"] for p in partials)
    sum_audit_sec = sum(p["audit_sec"] for p in partials)
    # Effective parallel audit wall time scales with worker concurrency
    effective_audit_wall = wall_sec

    lat_arr = np.concatenate([np.array(p["latencies"], dtype=np.float64) for p in partials])
    prob_arr = np.concatenate([np.array(p["probs"], dtype=np.float64) for p in partials])
    label_arr = np.concatenate([np.array(p["labels"], dtype=np.float64) for p in partials])

    inv_counts: dict[str, int] = {}
    domain_stats: dict[str, dict[str, int]] = {}
    for p in partials:
        for k, v in p["inv_counts"].items():
            inv_counts[k] = inv_counts.get(k, 0) + v
        for d, st in p["domain_stats"].items():
            if d not in domain_stats:
                domain_stats[d] = {"calls": 0, "breaches": 0}
            domain_stats[d]["calls"] += st["calls"]
            domain_stats[d]["breaches"] += st["breaches"]

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    ece = compute_ece(prob_arr, label_arr)
    wilson = wilson_confidence_interval(tp + fp, calls)

    # Ledger verification over sampled/committed records
    ledger = CryptographicAuditLedger(cfg.policy_version)
    for p in partials:
        for res in p["ledger_samples"]:
            ledger.append(res)
    t_v0 = time.perf_counter()
    chain_ok, bad_seq = ledger.verify_chain()
    verify_ms = (time.perf_counter() - t_v0) * 1000.0

    # Online Drift & A/B Canary Regression Demonstration (Wald SPRT + Page-Hinkley)
    sprt = WaldSPRT(p0=0.08, p1=0.14, alpha=0.01, beta=0.01)
    canary_rng = random.Random(seed + 777)
    verifier_local = InvariantVerifier(cfg)
    for i in range(600):
        # Regressed canary agent_v2.2 with 18% breach rate triggers SPRT early stop
        sim_c = generate_call(9_000_000 + i, canary_rng, agent_version="voice-agent-v2.2-canary", breach_rate=0.18)
        res_c = _audit_single_call(verifier_local, sim_c.metadata, sim_c.turns)
        is_b = res_c.final_action in (Action.BLOCK_AND_REMEDIATE, Action.TERMINATE_CALL, Action.REDACT_AND_PASS)
        sprt_res = sprt.update(is_b)
        if sprt_res.decision != "CONTINUE_SAMPLING":
            break

    ph = PageHinkleyDetector(delta=0.01, threshold=10.0, warmup=200)
    ph_rng = random.Random(seed + 999)
    injected_shift = 500
    for i in range(1500):
        rate = 0.02 if i < injected_shift else 0.14
        ph.update(1.0 if ph_rng.random() < rate else 0.0)

    report = {
        "policy_version": cfg.policy_version,
        "workers": workers,
        "metrics": {
            "total_calls": calls,
            "total_turns": total_turns,
            "audit_wall_sec": round(effective_audit_wall, 3),
            "cpu_audit_sec": round(sum_audit_sec, 3),
            "calls_per_sec": round(calls / effective_audit_wall, 1),
            "turns_per_sec": round(total_turns / effective_audit_wall, 1),
            "latency_p50_us": round(float(np.percentile(lat_arr, 50)), 2),
            "latency_p95_us": round(float(np.percentile(lat_arr, 95)), 2),
            "latency_p99_us": round(float(np.percentile(lat_arr, 99)), 2),
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "precision": round(precision, 6),
            "recall": round(recall, 6),
            "f1": round(f1, 6),
            "fpr": round(fpr, 6),
            "ece": round(ece, 6),
            "observed_breach_rate": round(wilson.proportion, 6),
            "wilson_ci_low": round(wilson.lower, 6),
            "wilson_ci_high": round(wilson.upper, 6),
            "tier4_escalation_rate": round(tier4_turns / total_turns, 6) if total_turns else 0.0,
        },
        "invariant_breakdown": inv_counts,
        "domain_breakdown": domain_stats,
        "drift_analysis": {
            "sprt_decision": sprt.decision,
            "sprt_n": sprt.n,
            "sprt_llr": round(sprt.llr, 3),
            "page_hinkley_trigger_call": ph.drift_detected_at,
            "injected_shift_at": injected_shift,
        },
        "ledger": {
            "entries": len(ledger.entries),
            "chain_valid": chain_ok,
            "bad_seq": bad_seq,
            "head_hash": ledger.head_hash,
            "verify_ms": round(verify_ms, 3),
        },
    }
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="voiceguard", description="Yubi VoiceGuard — AI Voice Agent Safety & Invariant Verification")
    sub = parser.add_subparsers(dest="command", required=True)

    for cmd in ("run", "benchmark"):
        p = sub.add_parser(cmd, help="Run 100k-call scale audit simulation, invariant checks, and report generation")
        p.add_argument("--calls", type=int, default=100_000, help="Number of daily calls to simulate and verify (default: 100000)")
        p.add_argument("--workers", type=int, default=0, help="Worker processes (0 = auto)")
        p.add_argument("--breach-rate", type=float, default=0.08, help="Synthetic adversarial call proportion")
        p.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed")
        p.add_argument("--out-dir", type=str, default="artifacts", help="Output directory for JSON/HTML reports")

    p_srv = sub.add_parser("serve", help="Start live HTTP verification API and audit dashboard")
    p_srv.add_argument("--host", type=str, default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8080)

    args = parser.parse_args(argv)

    if args.command in ("run", "benchmark"):
        report = run_scale_pipeline(calls=args.calls, workers=args.workers, breach_rate=args.breach_rate, seed=args.seed)
        out_dir = Path(args.out_dir)
        write_json_report(report, out_dir / "audit_report.json")
        write_html_dashboard(report, out_dir / "audit_dashboard.html")
        print(json.dumps(report, indent=2))
        return 0

    if args.command == "serve":
        import uvicorn
        uvicorn.run("voice_audit.server:create_app", factory=True, host=args.host, port=args.port)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
