# Watchtower Pipeline Eval — 2026-12-31T01:37:08Z

## Pipeline Yield

| Stage | Count |
|-------|------:|
| Items polled (raw) | 676 |
| After dedup + CVE merge | 672 |
| Sent to Groq | 6 |
| Groq findings returned | 0 |
| Final cards rendered | 6 |
| **Pipeline yield** | **6/676 (0.9%)** |

## Groq
- **Model**: `unknown`
- **Payload**: ? chars
- **Parse**: ✗  |  **Retries**: 0
- **Rate limit remaining** — requests: ?, tokens: ?

## Card Quality

**6 cards** — P1: 0, P2: 0, P3: 6

| Metric | Value |
|--------|-------|
| Risk score mean / p90 | 56.7 / 70 |
| Tactic coverage | 0% |
| CVE coverage | 0% |
| Patch status | unknown: 6 |

### Reasoning Quality

- **`why_now` avg length**: 0 chars (0% ≥ 60 chars, considered substantive)
- **Recommended actions**: 0 total — 0% specific, 0% generic

### Persistence

- New (run=1): **5** | Evolving (2–5): **1** | Persistent (>5): **0** | Resolved: **0**
- Mean run_count: 1.3 | Mean shelf_days: 19.7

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
| `bsi_germany` | 123 |
| `cisa_kev` | 12 |
| `bleepingcomputer` | 8 |
| `thehackernews` | 7 |
| _(+21 more)_ | … |

**9 feeds returned 0 items this run.**

## 7-Run Trend

| Date | Cards | P1 | Tactic% | CVE% | New | Persistent |
|------|---------|----|---------|------|-----|------------|
| 2026-12-24 | 4 | ? | 0% | 0% | 2 | 0 |
| 2026-12-25 | 3 | ? | 0% | 0% | 3 | 0 |
| 2026-12-25 | 15 | ? | 0% | 0% | 15 | 0 |
| 2026-12-27 | 15 | ? | 0% | 0% | 15 | 0 |
| 2026-12-27 | 15 | ? | 0% | 0% | 15 | 0 |
| 2026-12-29 | 2 | ? | 0% | 0% | 2 | 0 |
| 2026-12-29 | 3 | ? | 0% | 0% | 3 | 0 |