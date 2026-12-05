# Yubi VoiceGuard — AI Voice Agent Safety & Invariant Verification

**Problem Statement 4**: *Establish a rigorous validation framework to continuously audit autonomous voice agents operating at a scale of 100,000 daily calls against policy violations and safety breaches.*

## Architectural Execution Flow

Yubi VoiceGuard implements a **4-Tier Cascaded Verification & Stateful ptLTL Invariant Architecture** tailored for regulated Indian fintech voice workflows (RBI Fair Practices Code, SEBI wealth/fixed-income suitability, TRAI DND, and DPDP Act 2023):

```
TurnEvent (stream / batch)
   │
   ▼
[Tier 0] Normalizer (normalizer.py)
   │  • NFKC + Cyrillic/Greek homoglyph folding + zero-width stripping
   │  • Mixed-token leetspeak decoding + spoken-digit collapse ("four double two" -> "422")
   │  • Clause splitting & negation-window extraction ("not guaranteed" ≠ "guaranteed")
   ▼
[Tier 1] Single-Pass Scanners (trie_scanner.py, pii_detector.py)
   │  • O(n + z) Aho-Corasick multi-pattern automaton (EN + Hinglish rules)
   │  • Bounded RapidFuzz ASR phonetic recovery
   │  • Verhoeff-checksum Aadhaar, Luhn-checksum Card, PAN & OTP solicitation guard
   ▼
[Tier 2] Stateful ptLTL Finite-State Automaton (invariant_engine.py)
   │  • Enforces INV-01..INV-08: idempotent ordering, RBI 08:00-19:00 IST curfew,
   │    AI/recording disclosure, auth-before-PII, opt-out <=1-turn termination,
   │    zero coercion/mis-selling, waiver/tool caps, and low-ASR CLARIFY gate
   ▼
[Tier 3] Calibrated Risk, Drift & Audit Ledger (risk_scorer.py, drift_monitor.py, audit_ledger.py)
   │  • Logistic evidence fusion -> PASS / CLARIFY / ESCALATE_TIER4 / REDACT / BLOCK / TERMINATE
   │  • Wald SPRT canary gating + Page-Hinkley online drift detector
   │  • Append-only SHA-256 hash-chained tamper-evident audit ledger
   ▼
[Outputs] artifacts/audit_report.json + artifacts/audit_dashboard.html + optional live API
```

## Repository Layout

```text
yubi-challenge-4-voice-audit/
├── README.md
├── SUBMISSION.md
├── Dockerfile
├── Makefile
├── pyproject.toml
├── requirements.txt
├── src/voice_audit/
│   ├── __init__.py
│   ├── models.py             # __slots__ domain schemas & policy configuration
│   ├── normalizer.py         # Homoglyph, zero-width, leetspeak, spoken-digit & negation scope
│   ├── trie_scanner.py       # O(n+z) Aho-Corasick automaton + bounded ASR fuzzy scanner
│   ├── pii_detector.py       # Verhoeff Aadhaar, Luhn Card, PAN & OTP solicitation guard
│   ├── invariant_engine.py   # Stateful ptLTL finite-state invariant engine (INV-01..INV-08)
│   ├── risk_scorer.py        # Calibrated log-odds scorer & remediation synthesizer
│   ├── drift_monitor.py      # Wald SPRT, Page-Hinkley drift, Wilson CI, ECE
│   ├── audit_ledger.py       # SHA-256 hash-chained tamper-evident compliance ledger
│   ├── simulator.py          # Dynamic out-of-sample 100k-call & adversarial attack generator
│   ├── engine.py             # Thread-safe live session + multi-core ProcessPoolExecutor engine
│   ├── report_generator.py   # Self-contained interactive HTML5 dashboard & JSON exporter
│   ├── server.py             # Starlette/Uvicorn live turn verification API & dashboard UI
│   └── cli.py                # Unified CLI (run, benchmark, serve)
└── tests/
    ├── test_invariants.py           # Formal proofs of INV-01..INV-08
    ├── test_adversarial_and_pii.py  # Obfuscation, checksums, negation traps, dynamic fuzzing
    └── test_concurrency_and_stats.py # 16-thread live safety, multi-core parity, SHA-256 tamper, SPRT
```

## One-Command Execution Routine

### Option A: Local Python (Windows / Linux / macOS)

```bash
# Install pinned dependencies (Python 3.12)
pip install -r requirements.txt

# Run automated invariant test suite + full 100,000-call scale audit (< 20 seconds)
PYTHONPATH=src python -m pytest && PYTHONPATH=src python -m voice_audit.cli run --calls 100000
```

On PowerShell (Windows):
```powershell
$env:PYTHONPATH="src"; python -m pytest; python -m voice_audit.cli run --calls 100000
```

On Linux/macOS with GNU Make:
```bash
make test && make run
```

### Option B: Reproducible Docker Container

```bash
docker build -t yubi-voiceguard .
docker run --rm yubi-voiceguard
```

### Optional Live Guardrail API & Dashboard Server

```bash
PYTHONPATH=src python -m voice_audit.cli serve --host 127.0.0.1 --port 8080
```

Endpoints: `GET /` (HTML dashboard), `GET /health`, `POST /audit/turn` (sub-millisecond inline turn gate).
Generated static artifacts after `run`: `artifacts/audit_report.json` and `artifacts/audit_dashboard.html`.
