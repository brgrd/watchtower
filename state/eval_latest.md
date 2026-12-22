# Watchtower Pipeline Eval — 2026-12-22T11:21:11Z

## Pipeline Yield

| Stage | Count |
|-------|------:|
| Items polled (raw) | 521 |
| After dedup + CVE merge | 520 |
| Sent to Groq | 1 |
| Groq findings returned | 0 |
| Final cards rendered | 1 |
| **Pipeline yield** | **1/521 (0.2%)** |

## Groq
- **Model**: `unknown`
- **Payload**: ? chars
- **Parse**: ✗  |  **Retries**: 0
- **Rate limit remaining** — requests: ?, tokens: ?

## Card Quality

**1 cards** — P1: 0, P2: 0, P3: 1

| Metric | Value |
|--------|-------|
| Risk score mean / p90 | 40 / 40 |
| Tactic coverage | 0% |
| CVE coverage | 0% |
| Patch status | unknown: 1 |

### Reasoning Quality

- **`why_now` avg length**: 0 chars (0% ≥ 60 chars, considered substantive)
- **Recommended actions**: 0 total — 0% specific, 0% generic

### Persistence

- New (run=1): **1** | Evolving (2–5): **0** | Persistent (>5): **0** | Resolved: **0**
- Mean run_count: 1 | Mean shelf_days: 0

## Enrichment Hit Rates

| Source | Hits | Rate |
|--------|-----:|-----:|
| EPSS | 0 | 0% |
| NVD (CVE) | 0 | 0% |
| CISA KEV | 0 | 0% |

## Feed Yield

| Feed | Items |
|------|------:|
| `nvd` | 251 |
| `bsi_germany` | 250 |
| `thehackernews` | 5 |
| `bleepingcomputer` | 4 |
| `securityweek` | 3 |
| _(+21 more)_ | … |

**15 feeds returned 0 items this run.**

## 7-Run Trend

| Date | Cards | P1 | Tactic% | CVE% | New | Persistent |
|------|---------|----|---------|------|-----|------------|
| 2026-12-18 | 13 | ? | 0% | 0% | 12 | 0 |
| 2026-12-18 | 13 | ? | 0% | 0% | 12 | 1 |
| 2026-12-19 | 4 | ? | 0% | 0% | 2 | 0 |
| 2026-12-19 | 4 | ? | 0% | 0% | 4 | 0 |
| 2026-12-20 | ? | ? | ?% | ?% | ? | ? |
| 2026-12-20 | 15 | ? | 0% | 0% | 15 | 0 |
| 2026-12-21 | 8 | ? | 0% | 0% | 4 | 2 |