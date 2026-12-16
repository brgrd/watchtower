# Watchtower Pipeline Eval — 2026-12-16T01:00:47Z

## Pipeline Yield

| Stage | Count |
|-------|------:|
| Items polled (raw) | 1163 |
| After dedup + CVE merge | 1147 |
| Sent to Groq | 14 |
| Groq findings returned | 0 |
| Final cards rendered | 14 |
| **Pipeline yield** | **14/1163 (1.2%)** |

## Groq
_Groq not called this run (placeholder mode or no API key)._

## Card Quality

**14 cards** — P1: 0, P2: 0, P3: 14

| Metric | Value |
|--------|-------|
| Risk score mean / p90 | 56.4 / 75 |
| Tactic coverage | 0% |
| CVE coverage | 0% |
| Patch status | unknown: 14 |

### Reasoning Quality

- **`why_now` avg length**: 0 chars (0% ≥ 60 chars, considered substantive)
- **Recommended actions**: 0 total — 0% specific, 0% generic

### Persistence

- New (run=1): **10** | Evolving (2–5): **4** | Persistent (>5): **0** | Resolved: **0**
- Mean run_count: 1.5 | Mean shelf_days: 7.2

## Enrichment Hit Rates

| Source | Hits | Rate |
|--------|-----:|-----:|
| EPSS | 2 | 14% |
| NVD (CVE) | 0 | 0% |
| CISA KEV | 0 | 0% |

## Feed Yield

| Feed | Items |
|------|------:|
| `nvd` | 500 |
| `msrc_update_guide` | 296 |
| `bsi_germany` | 250 |
| `thehackernews` | 24 |
| `cisa_alerts` | 21 |
| _(+21 more)_ | … |

**7 feeds returned 0 items this run.**

## 7-Run Trend

| Date | Cards | P1 | Tactic% | CVE% | New | Persistent |
|------|---------|----|---------|------|-----|------------|
| 2026-11-29 | 15 | ? | 0% | 0% | 15 | 0 |
| 2026-12-01 | 5 | ? | 0% | 0% | 3 | 0 |
| 2026-12-03 | 10 | ? | 0% | 0% | 10 | 0 |
| 2026-12-04 | 5 | ? | 0% | 0% | 3 | 0 |
| 2026-12-05 | 2 | ? | 0% | 0% | 2 | 0 |
| 2026-12-06 | 15 | ? | 0% | 0% | 15 | 0 |
| 2026-12-12 | 15 | ? | 0% | 0% | 14 | 0 |