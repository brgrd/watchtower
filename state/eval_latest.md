# Watchtower Pipeline Eval — 2026-12-18T01:23:38Z

## Pipeline Yield

| Stage | Count |
|-------|------:|
| Items polled (raw) | 938 |
| After dedup + CVE merge | 923 |
| Sent to Groq | 13 |
| Groq findings returned | 0 |
| Final cards rendered | 13 |
| **Pipeline yield** | **13/938 (1.4%)** |

## Groq
_Groq not called this run (placeholder mode or no API key)._

## Card Quality

**13 cards** — P1: 0, P2: 0, P3: 13

| Metric | Value |
|--------|-------|
| Risk score mean / p90 | 70.4 / 70 |
| Tactic coverage | 0% |
| CVE coverage | 0% |
| Patch status | unknown: 13 |

### Reasoning Quality

- **`why_now` avg length**: 0 chars (0% ≥ 60 chars, considered substantive)
- **Recommended actions**: 0 total — 0% specific, 0% generic

### Persistence

- New (run=1): **12** | Evolving (2–5): **1** | Persistent (>5): **0** | Resolved: **0**
- Mean run_count: 1.1 | Mean shelf_days: 0.2

## Enrichment Hit Rates

| Source | Hits | Rate |
|--------|-----:|-----:|
| EPSS | 0 | 0% |
| NVD (CVE) | 0 | 0% |
| CISA KEV | 0 | 0% |

## Feed Yield

| Feed | Items |
|------|------:|
| `nvd` | 500 |
| `bsi_germany` | 250 |
| `gcp_security` | 28 |
| `cisa_kev` | 25 |
| `thehackernews` | 24 |
| _(+21 more)_ | … |

**6 feeds returned 0 items this run.**

## 7-Run Trend

| Date | Cards | P1 | Tactic% | CVE% | New | Persistent |
|------|---------|----|---------|------|-----|------------|
| 2026-12-03 | 10 | ? | 0% | 0% | 10 | 0 |
| 2026-12-04 | 5 | ? | 0% | 0% | 3 | 0 |
| 2026-12-05 | 2 | ? | 0% | 0% | 2 | 0 |
| 2026-12-06 | 15 | ? | 0% | 0% | 15 | 0 |
| 2026-12-12 | 15 | ? | 0% | 0% | 14 | 0 |
| 2026-12-16 | 14 | ? | 0% | 0% | 10 | 0 |
| 2026-12-16 | 3 | ? | 0% | 0% | 2 | 0 |