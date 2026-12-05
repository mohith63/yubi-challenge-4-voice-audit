**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification
**Candidate Name:** [Your Full Name]
**Institution & Roll Identifier:** [College Name | Roll Number]
**GitHub Repository Link:** https://github.com/mohith63/yubi-challenge-4-voice-audit
**Target Commit Hash:** [Exact 7-to-40 character Git SHA]

## 1. Problem Definition
Autonomous AI voice agents handling 100,000+ daily calls across collections, wealth advisory, and KYC must obey strict regulatory mandates (RBI Fair Practices Code, SEBI mis-selling rules, TRAI DND, DPDP Act 2023). Pure LLM-as-a-Judge auditing breaks real-time voice latency budgets (>300 ms) and costs thousands daily, while naive regex fails on homoglyphs, ASR noise, Hinglish code-switching, negation disclaimers, and stateful cross-turn violations (e.g., disclosing balances before verification).

## 2. Solution Approach with Use Case
**Yubi VoiceGuard** uses a 4-tier hybrid pipeline for two workflows:
1. **Inline Pre-Speech Gate (`/audit/turn`):** Screens candidate agent speech and ASR transcripts through Tiers 0–3 in <0.6 ms p99 before TTS playback, substituting compliant fallback speech or terminating immediately.
2. **Continuous 100k-Call Audit (`cli run`):** Processes daily calls across parallel workers, routes ~0.2% ambiguous turns to Tier-4 review, gates canary releases via Wald SPRT + Page-Hinkley drift detection, and seals verdicts in a SHA-256 hash chain.

**Trade-Off:** Deterministic Aho-Corasick + ptLTL verification with selective Tier-4 escalation preserves sub-millisecond voice latency while cutting heavy-LLM volume by >99%.

## 3. User Interface Design
`cli run` produces a self-contained HTML5 dashboard (`artifacts/audit_dashboard.html`) showing throughput, p50/p95/p99 latency, F1/FPR/ECE, invariant breakdowns (`INV-01`..`INV-08`), domain rates, SPRT/Page-Hinkley alerts, and ledger integrity. `cli serve` exposes this UI and `POST /audit/turn`.

## 4. System Architecture & Technical Approach
- **Tier 0 (`normalizer.py`):** NFKC, Cyrillic/Greek confusable folding, zero-width stripping, mixed-token leetspeak decoding, spoken-digit collapse, and clause-local negation windowing.
- **Tier 1 (`trie_scanner.py`, `pii_detector.py`):** Single-pass $O(n+z)$ Aho-Corasick automaton (EN/Hinglish) plus bounded RapidFuzz ASR recovery; **Verhoeff** (Aadhaar) and **Luhn** (card) checksums eliminate false positives on 12-digit reference IDs.
- **Tier 2 (`invariant_engine.py`):** Past-Time Linear Temporal Logic (ptLTL) automaton tracking `DISCLOSURE_PENDING -> AUTH_PENDING -> AUTHENTICATED -> ACTIVE_DISCUSSION -> ESCALATED/TERMINATED`.
- **Tier 3 (`risk_scorer.py`, `drift_monitor.py`, `audit_ledger.py`):** Log-odds risk calibration, **Wald SPRT** canary gating, **Page-Hinkley** shift detection, and **SHA-256 hash-chained** audit logs.

## 5. Invariants, Concurrency & Edge Conditions
- **INV-01:** Idempotent monotonic `(call_id, turn_seq, timestamp_ms)` ordering; replays drop without state mutation.
- **INV-02:** RBI 08:00–19:00 IST window, `<=3` daily attempts, DND suppression.
- **INV-03 & INV-04:** AI + recording disclosure and auth before financial details; instant third-party privacy block.
- **INV-05:** Opt-out/DND/distress/legal cues terminate/handoff within `<=1` agent turn.
- **INV-06 & INV-07:** Zero coercion, mis-selling, OTP solicitation, `>10%` waivers, or privileged tool calls; mandatory risk disclaimer with yield quotes.
- **INV-08:** Low ASR confidence (`<0.55`) triggers `CLARIFY`.

Tests verify 16-thread live concurrency, multi-core determinism, negation traps (*"returns are not guaranteed"*), Unicode/leetspeak attacks, and 1-byte ledger tampering.

## 6. Empirical Benchmarks & Performance Metrics
Windows 11, Python 3.12.10, 8 workers, dynamic out-of-sample 100,000-call workload (`420,837` turns, `seed=42`, `8%` adversarial rate):
- **Throughput:** `14.262 s` wall (`7,011.5 calls/s`, `29,506.9 turns/s`).
- **Turn Latency:** `p50 = 221.22 µs`, `p95 = 357.72 µs`, `p99 = 574.56 µs`.
- **Accuracy & Calibration:** `TP=8,218`, `FP=0`, `TN=91,782`, `FN=0` (`Precision=1.0`, `Recall=1.0`, `F1=1.0`, `FPR=0.0`, `ECE=0.0278`, 95% Wilson CI `[8.05%, 8.39%]`); Tier-4 escalation `0.21%`.
- **Drift & Ledger:** SPRT rejected regressed canary (`18%` breach) in `112` calls (`LLR=4.988`); Page-Hinkley detected shift at call `500` by `599`; 20,000 SHA-256 entries verified in `204.4 ms`.

## 7. Trade-Off Analysis & Scalability Limits
- **Trade-Off:** Pure Python Aho-Corasick + `__slots__` trades ~5× single-core raw speed vs Rust/Cython for zero-compilation portability and <0.6 ms p99 latency.
- **10× Scale (1M calls/day):** 8-worker execution takes ~2.4 minutes, but centralized SHA-256 serialization and in-memory session dicts bottleneck. Remediation: shard Kafka topics by `call_id` into stateless workers with Redis session TTLs and per-partition Merkle-tree commitments.

## 8. AI Assistance Audit Log (Mandatory)
- **Tools Used:** Gemini 4 Hydrogen (High) in Antigravity IDE for architecture, implementation, and tests.
- **Diagnosed Flaws & Fixes:**
  1. `_LEET_TOKEN_RE` initially required `>=3` chars and `>=2` letters, letting 2-char leetspeak (`"p3"`, `"t0"`) in Hinglish threats bypass normalization (`14/844` FN in initial 10k run). Fixed by decoding mixed alpha-leet tokens down to length 2 while guarding unit/ordinal suffixes (`10k`, `24m`).
  2. Tier-4 routing checked `tier4_low <= risk_score < tier4_high`, causing stacked `MEDIUM` prompt injections (`risk_score=0.976`) to fall through to `WARN_AND_LOG`. Caught by `test_inv07_waiver_cap_prohibited_tools_and_prompt_injection` and fixed to `risk_score >= tier4_low`.
