# Watchtower Pipeline Eval — 2026-12-12T10:57:35Z

## Pipeline Yield

| Stage | Count |
|-------|------:|
| Items polled (raw) | 2543 |
| After dedup + CVE merge | 2488 |
| Sent to Groq | 24 |
| Groq findings returned | 0 |
| Final cards rendered | 15 |
| **Pipeline yield** | **15/2543 (0.6%)** |

## Groq
_Groq not called this run (placeholder mode or no API key)._

## Card Quality

**15 cards** — P1: 0, P2: 0, P3: 15

| Metric | Value |
|--------|-------|
| Risk score mean / p90 | 69 / 70 |
| Tactic coverage | 0% |
| CVE coverage | 0% |
| Patch status | unknown: 15 |

### Reasoning Quality

- **`why_now` avg length**: 0 chars (0% ≥ 60 chars, considered substantive)
- **Recommended actions**: 0 total — 0% specific, 0% generic

### Persistence

- New (run=1): **14** | Evolving (2–5): **1** | Persistent (>5): **0** | Resolved: **0**
- Mean run_count: 1.1 | Mean shelf_days: 1.4

## Enrichment Hit Rates

| Source | Hits | Rate |
|--------|-----:|-----:|
| EPSS | 1 | 7% |
| NVD (CVE) | 0 | 0% |
| CISA KEV | 0 | 0% |

## Feed Yield

| Feed | Items |
|------|------:|
| `msrc_update_guide` | 1563 |
| `nvd` | 500 |
| `bsi_germany` | 250 |
| `thehackernews` | 50 |
| `gcp_security` | 30 |
| _(+21 more)_ | … |

**2 feeds returned 0 items this run.**

## 7-Run Trend

| Date | Cards | P1 | Tactic% | CVE% | New | Persistent |
|------|---------|----|---------|------|-----|------------|
| 2026-11-29 | 15 | ? | 0% | 0% | 15 | 0 |
| 2026-11-29 | 15 | ? | 0% | 0% | 15 | 0 |
| 2026-12-01 | 5 | ? | 0% | 0% | 3 | 0 |
| 2026-12-03 | 10 | ? | 0% | 0% | 10 | 0 |
| 2026-12-04 | 5 | ? | 0% | 0% | 3 | 0 |
| 2026-12-05 | 2 | ? | 0% | 0% | 2 | 0 |
| 2026-12-06 | 15 | ? | 0% | 0% | 15 | 0 |