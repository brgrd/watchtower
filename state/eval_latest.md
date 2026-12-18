# Watchtower Pipeline Eval — 2026-12-18T23:33:44Z

## Pipeline Yield

| Stage | Count |
|-------|------:|
| Items polled (raw) | 1049 |
| After dedup + CVE merge | 1033 |
| Sent to Groq | 13 |
| Groq findings returned | 0 |
| Final cards rendered | 13 |
| **Pipeline yield** | **13/1049 (1.2%)** |

## Groq
_Groq not called this run (placeholder mode or no API key)._

## Card Quality

**13 cards** — P1: 0, P2: 0, P3: 13

| Metric | Value |
|--------|-------|
| Risk score mean / p90 | 66.2 / 70 |
| Tactic coverage | 0% |
| CVE coverage | 0% |
| Patch status | unknown: 13 |

### Reasoning Quality

- **`why_now` avg length**: 0 chars (0% ≥ 60 chars, considered substantive)
- **Recommended actions**: 0 total — 0% specific, 0% generic

### Persistence

- New (run=1): **12** | Evolving (2–5): **0** | Persistent (>5): **1** | Resolved: **0**
- Mean run_count: 1.4 | Mean shelf_days: 3.8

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
| `msrc_update_guide` | 227 |
| `cisa_kev` | 13 |
| `thehackernews` | 12 |
| _(+21 more)_ | … |

**7 feeds returned 0 items this run.**

## 7-Run Trend

| Date | Cards | P1 | Tactic% | CVE% | New | Persistent |
|------|---------|----|---------|------|-----|------------|
| 2026-12-04 | 5 | ? | 0% | 0% | 3 | 0 |
| 2026-12-05 | 2 | ? | 0% | 0% | 2 | 0 |
| 2026-12-06 | 15 | ? | 0% | 0% | 15 | 0 |
| 2026-12-12 | 15 | ? | 0% | 0% | 14 | 0 |
| 2026-12-16 | 14 | ? | 0% | 0% | 10 | 0 |
| 2026-12-16 | 3 | ? | 0% | 0% | 2 | 0 |
| 2026-12-18 | 13 | ? | 0% | 0% | 12 | 0 |