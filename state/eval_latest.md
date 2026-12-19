# Watchtower Pipeline Eval — 2026-12-19T10:38:12Z

## Pipeline Yield

| Stage | Count |
|-------|------:|
| Items polled (raw) | 36 |
| After dedup + CVE merge | 34 |
| Sent to Groq | 4 |
| Groq findings returned | 0 |
| Final cards rendered | 4 |
| **Pipeline yield** | **4/36 (11.1%)** |

## Groq
- **Model**: `unknown`
- **Payload**: ? chars
- **Parse**: ✗  |  **Retries**: 0
- **Rate limit remaining** — requests: ?, tokens: ?

## Card Quality

**4 cards** — P1: 0, P2: 0, P3: 4

| Metric | Value |
|--------|-------|
| Risk score mean / p90 | 31.2 / 45 |
| Tactic coverage | 0% |
| CVE coverage | 0% |
| Patch status | unknown: 4 |

### Reasoning Quality

- **`why_now` avg length**: 0 chars (0% ≥ 60 chars, considered substantive)
- **Recommended actions**: 0 total — 0% specific, 0% generic

### Persistence

- New (run=1): **2** | Evolving (2–5): **2** | Persistent (>5): **0** | Resolved: **0**
- Mean run_count: 1.5 | Mean shelf_days: 0.5

## Enrichment Hit Rates

| Source | Hits | Rate |
|--------|-----:|-----:|
| EPSS | 0 | 0% |
| NVD (CVE) | 0 | 0% |
| CISA KEV | 0 | 0% |

## Feed Yield

| Feed | Items |
|------|------:|
| `cisa_kev` | 10 |
| `nvd` | 8 |
| `msrc_update_guide` | 8 |
| `aws_security_bulletins` | 4 |
| `thehackernews` | 3 |
| _(+21 more)_ | … |

**19 feeds returned 0 items this run.**

## 7-Run Trend

| Date | Cards | P1 | Tactic% | CVE% | New | Persistent |
|------|---------|----|---------|------|-----|------------|
| 2026-12-05 | 2 | ? | 0% | 0% | 2 | 0 |
| 2026-12-06 | 15 | ? | 0% | 0% | 15 | 0 |
| 2026-12-12 | 15 | ? | 0% | 0% | 14 | 0 |
| 2026-12-16 | 14 | ? | 0% | 0% | 10 | 0 |
| 2026-12-16 | 3 | ? | 0% | 0% | 2 | 0 |
| 2026-12-18 | 13 | ? | 0% | 0% | 12 | 0 |
| 2026-12-18 | 13 | ? | 0% | 0% | 12 | 1 |