# Watchtower Pipeline Eval — 2026-12-29T23:25:47Z

## Pipeline Yield

| Stage | Count |
|-------|------:|
| Items polled (raw) | 619 |
| After dedup + CVE merge | 616 |
| Sent to Groq | 3 |
| Groq findings returned | 0 |
| Final cards rendered | 3 |
| **Pipeline yield** | **3/619 (0.5%)** |

## Groq
- **Model**: `unknown`
- **Payload**: ? chars
- **Parse**: ✗  |  **Retries**: 0
- **Rate limit remaining** — requests: ?, tokens: ?

## Card Quality

**3 cards** — P1: 0, P2: 0, P3: 3

| Metric | Value |
|--------|-------|
| Risk score mean / p90 | 61.7 / 55 |
| Tactic coverage | 0% |
| CVE coverage | 0% |
| Patch status | unknown: 3 |

### Reasoning Quality

- **`why_now` avg length**: 0 chars (0% ≥ 60 chars, considered substantive)
- **Recommended actions**: 0 total — 0% specific, 0% generic

### Persistence

- New (run=1): **3** | Evolving (2–5): **0** | Persistent (>5): **0** | Resolved: **0**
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
| `nvd` | 500 |
| `bsi_germany` | 53 |
| `thehackernews` | 15 |
| `msrc_update_guide` | 13 |
| `bleepingcomputer` | 9 |
| _(+21 more)_ | … |

**13 feeds returned 0 items this run.**

## 7-Run Trend

| Date | Cards | P1 | Tactic% | CVE% | New | Persistent |
|------|---------|----|---------|------|-----|------------|
| 2026-12-23 | 2 | ? | 0% | 0% | 1 | 0 |
| 2026-12-24 | 4 | ? | 0% | 0% | 2 | 0 |
| 2026-12-25 | 3 | ? | 0% | 0% | 3 | 0 |
| 2026-12-25 | 15 | ? | 0% | 0% | 15 | 0 |
| 2026-12-27 | 15 | ? | 0% | 0% | 15 | 0 |
| 2026-12-27 | 15 | ? | 0% | 0% | 15 | 0 |
| 2026-12-29 | 2 | ? | 0% | 0% | 2 | 0 |