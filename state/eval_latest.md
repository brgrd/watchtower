# Watchtower Pipeline Eval — 2026-12-03T11:18:04Z

## Pipeline Yield

| Stage | Count |
|-------|------:|
| Items polled (raw) | 846 |
| After dedup + CVE merge | 836 |
| Sent to Groq | 10 |
| Groq findings returned | 0 |
| Final cards rendered | 10 |
| **Pipeline yield** | **10/846 (1.2%)** |

## Groq
- **Model**: `unknown`
- **Payload**: ? chars
- **Parse**: ✗  |  **Retries**: 0
- **Rate limit remaining** — requests: ?, tokens: ?

## Card Quality

**10 cards** — P1: 0, P2: 0, P3: 10

| Metric | Value |
|--------|-------|
| Risk score mean / p90 | 52 / 70 |
| Tactic coverage | 0% |
| CVE coverage | 0% |
| Patch status | unknown: 10 |

### Reasoning Quality

- **`why_now` avg length**: 0 chars (0% ≥ 60 chars, considered substantive)
- **Recommended actions**: 0 total — 0% specific, 0% generic

### Persistence

- New (run=1): **10** | Evolving (2–5): **0** | Persistent (>5): **0** | Resolved: **0**
- Mean run_count: 1 | Mean shelf_days: 0

## Enrichment Hit Rates

| Source | Hits | Rate |
|--------|-----:|-----:|
| EPSS | 2 | 20% |
| NVD (CVE) | 0 | 0% |
| CISA KEV | 0 | 0% |

## Feed Yield

| Feed | Items |
|------|------:|
| `nvd` | 500 |
| `bsi_germany` | 250 |
| `thehackernews` | 18 |
| `bleepingcomputer` | 15 |
| `securityweek` | 10 |
| _(+21 more)_ | … |

**5 feeds returned 0 items this run.**

## 7-Run Trend

| Date | Cards | P1 | Tactic% | CVE% | New | Persistent |
|------|---------|----|---------|------|-----|------------|
| 2026-11-25 | 4 | ? | 0% | 0% | 4 | 0 |
| 2026-11-26 | 3 | ? | 0% | 0% | 3 | 0 |
| 2026-11-28 | 2 | ? | 0% | 0% | 1 | 0 |
| 2026-11-28 | 15 | ? | 0% | 0% | 15 | 0 |
| 2026-11-29 | 15 | ? | 0% | 0% | 15 | 0 |
| 2026-11-29 | 15 | ? | 0% | 0% | 15 | 0 |
| 2026-12-01 | 5 | ? | 0% | 0% | 3 | 0 |