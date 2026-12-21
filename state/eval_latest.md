# Watchtower Pipeline Eval — 2026-12-21T22:29:45Z

## Pipeline Yield

| Stage | Count |
|-------|------:|
| Items polled (raw) | 832 |
| After dedup + CVE merge | 825 |
| Sent to Groq | 8 |
| Groq findings returned | 0 |
| Final cards rendered | 8 |
| **Pipeline yield** | **8/832 (1.0%)** |

## Groq
- **Model**: `unknown`
- **Payload**: ? chars
- **Parse**: ✗  |  **Retries**: 0
- **Rate limit remaining** — requests: ?, tokens: ?

## Card Quality

**8 cards** — P1: 0, P2: 0, P3: 8

| Metric | Value |
|--------|-------|
| Risk score mean / p90 | 53.1 / 60 |
| Tactic coverage | 0% |
| CVE coverage | 0% |
| Patch status | unknown: 8 |

### Reasoning Quality

- **`why_now` avg length**: 0 chars (0% ≥ 60 chars, considered substantive)
- **Recommended actions**: 0 total — 0% specific, 0% generic

### Persistence

- New (run=1): **4** | Evolving (2–5): **2** | Persistent (>5): **2** | Resolved: **0**
- Mean run_count: 3.5 | Mean shelf_days: 23.1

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
| `thehackernews` | 10 |
| `securityweek` | 9 |
| _(+21 more)_ | … |

**10 feeds returned 0 items this run.**

## 7-Run Trend

| Date | Cards | P1 | Tactic% | CVE% | New | Persistent |
|------|---------|----|---------|------|-----|------------|
| 2026-12-16 | 3 | ? | 0% | 0% | 2 | 0 |
| 2026-12-18 | 13 | ? | 0% | 0% | 12 | 0 |
| 2026-12-18 | 13 | ? | 0% | 0% | 12 | 1 |
| 2026-12-19 | 4 | ? | 0% | 0% | 2 | 0 |
| 2026-12-19 | 4 | ? | 0% | 0% | 4 | 0 |
| 2026-12-20 | ? | ? | ?% | ?% | ? | ? |
| 2026-12-20 | 15 | ? | 0% | 0% | 15 | 0 |