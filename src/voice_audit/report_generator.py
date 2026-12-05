"""Self-contained interactive HTML5 audit dashboard and JSON metrics exporter."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any


def write_json_report(report: dict[str, Any], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")


def write_html_dashboard(report: dict[str, Any], out_path: Path) -> None:
    """Render a zero-dependency, self-contained executive & engineering audit dashboard."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    m = report["metrics"]
    inv_counts: dict[str, int] = report["invariant_breakdown"]
    domain_counts: dict[str, dict[str, int]] = report["domain_breakdown"]
    drift = report["drift_analysis"]
    ledger = report["ledger"]

    max_inv = max(inv_counts.values()) if inv_counts else 1
    inv_bars = []
    for inv, cnt in sorted(inv_counts.items()):
        pct = min(100.0, (cnt / max_inv) * 100.0) if max_inv else 0.0
        inv_bars.append(
            f'<div class="bar-row"><span class="bar-label">{html.escape(inv)}</span>'
            f'<div class="bar-track"><div class="bar-fill" style="width:{pct:.1f}%"></div></div>'
            f'<span class="bar-val">{cnt:,}</span></div>'
        )

    domain_rows = []
    for dom, stats in sorted(domain_counts.items()):
        rate = (stats["breaches"] / stats["calls"] * 100.0) if stats["calls"] else 0.0
        domain_rows.append(
            f"<tr><td>{html.escape(dom)}</td><td>{stats['calls']:,}</td>"
            f"<td>{stats['breaches']:,}</td><td>{rate:.2f}%</td></tr>"
        )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Yubi VoiceGuard — 100k-Scale Safety & Invariant Audit Dashboard</title>
<style>
  :root {{
    --bg: #0b1020; --panel: #131a2e; --border: #253052;
    --text: #e6ecff; --muted: #93a3c7; --accent: #38bdf8;
    --good: #22c55e; --warn: #f59e0b; --bad: #ef4444;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: Inter, Segoe UI, system-ui, sans-serif; background: var(--bg); color: var(--text); padding: 24px; }}
  .wrap {{ max-width: 1180px; margin: 0 auto; }}
  header {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 24px; }}
  h1 {{ margin: 0; font-size: 22px; letter-spacing: -0.02em; }}
  .badge {{ padding: 6px 12px; border-radius: 999px; font-size: 12px; font-weight: 600; background: rgba(34,197,94,0.14); color: var(--good); border: 1px solid rgba(34,197,94,0.4); }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; margin-bottom: 24px; }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }}
  .kpi-title {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; }}
  .kpi-val {{ font-size: 26px; font-weight: 700; margin-top: 6px; color: var(--accent); }}
  .kpi-sub {{ font-size: 12px; color: var(--muted); margin-top: 4px; }}
  .two-col {{ display: grid; grid-template-columns: 1fr 1fr; gap: 18px; margin-bottom: 24px; }}
  @media (max-width: 820px) {{ .two-col {{ grid-template-columns: 1fr; }} }}
  h2 {{ margin: 0 0 12px; font-size: 16px; }}
  .bar-row {{ display: grid; grid-template-columns: 76px 1fr 72px; align-items: center; gap: 10px; margin: 10px 0; font-size: 13px; }}
  .bar-track {{ height: 10px; background: #1e2944; border-radius: 6px; overflow: hidden; }}
  .bar-fill {{ height: 100%; background: linear-gradient(90deg, #38bdf8, #818cf8); }}
  .bar-val {{ text-align: right; color: var(--muted); font-variant-numeric: tabular-nums; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--muted); font-weight: 600; }}
  code {{ background: #1c2541; padding: 2px 6px; border-radius: 4px; font-size: 12px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Yubi VoiceGuard — AI Voice Agent Safety & Invariant Audit</h1>
      <div class="kpi-sub">Policy: {html.escape(report['policy_version'])} | Scale: {m['total_calls']:,} Calls ({m['total_turns']:,} Turns)</div>
    </div>
    <div class="badge">SHA-256 Chain Verified: {ledger['chain_valid']} ({ledger['entries']:,} entries)</div>
  </header>

  <section class="grid">
    <div class="card">
      <div class="kpi-title">Audit Throughput</div>
      <div class="kpi-val">{m['calls_per_sec']:,.0f} calls/s</div>
      <div class="kpi-sub">{m['turns_per_sec']:,.0f} turns/s ({m['audit_wall_sec']:.2f}s wall)</div>
    </div>
    <div class="card">
      <div class="kpi-title">Inline Turn Latency</div>
      <div class="kpi-val">{m['latency_p99_us']:.1f} &mu;s p99</div>
      <div class="kpi-sub">p50: {m['latency_p50_us']:.1f} &mu;s | p95: {m['latency_p95_us']:.1f} &mu;s</div>
    </div>
    <div class="card">
      <div class="kpi-title">Detection Quality (F1)</div>
      <div class="kpi-val">{m['f1']*100:.2f}%</div>
      <div class="kpi-sub">Prec: {m['precision']*100:.2f}% | Rec: {m['recall']*100:.2f}% | FPR: {m['fpr']*100:.3f}%</div>
    </div>
    <div class="card">
      <div class="kpi-title">Calibration &amp; Tier-4 Offload</div>
      <div class="kpi-val">ECE {m['ece']:.4f}</div>
      <div class="kpi-sub">Tier-4 Escalation: {m['tier4_escalation_rate']*100:.2f}% of turns</div>
    </div>
  </section>

  <section class="two-col">
    <div class="card">
      <h2>Violations by Formal Invariant (INV-01 .. INV-08)</h2>
      {''.join(inv_bars) if inv_bars else '<p class="kpi-sub">Zero violations detected.</p>'}
    </div>
    <div class="card">
      <h2>Domain Breakdown &amp; Statistical Bounds</h2>
      <table>
        <thead><tr><th>Domain</th><th>Calls</th><th>Flagged</th><th>Rate</th></tr></thead>
        <tbody>{''.join(domain_rows)}</tbody>
      </table>
      <p class="kpi-sub" style="margin-top:12px">
        Observed Breach Rate: <strong>{m['observed_breach_rate']*100:.2f}%</strong>
        (95% Wilson CI: [{m['wilson_ci_low']*100:.2f}%, {m['wilson_ci_high']*100:.2f}%])
      </p>
    </div>
  </section>

  <section class="two-col">
    <div class="card">
      <h2>Online Drift &amp; Regression Guard (SPRT + Page-Hinkley)</h2>
      <table>
        <tr><td>Wald SPRT Canary Decision</td><td><strong>{html.escape(drift['sprt_decision'])}</strong> (n={drift['sprt_n']:,}, LLR={drift['sprt_llr']:.2f})</td></tr>
        <tr><td>Page-Hinkley Shift Detection</td><td>Triggered at call #{drift['page_hinkley_trigger_call']} (injected shift at #{drift['injected_shift_at']})</td></tr>
      </table>
    </div>
    <div class="card">
      <h2>Cryptographic Audit Ledger Proof</h2>
      <p class="kpi-sub">Head Hash: <code>{html.escape(ledger['head_hash'])}</code></p>
      <p class="kpi-sub">Genesis-to-Head Integrity: <strong>{ledger['chain_valid']}</strong> | Tamper Verification Time: <strong>{ledger['verify_ms']:.2f} ms</strong></p>
    </div>
  </section>
</div>
</body>
</html>"""
    out_path.write_text(doc, encoding="utf-8")
