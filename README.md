# Incident Log Analyzer

Paste or upload application/server logs. The backend **deduplicates, clusters and ranks** them, then sends only a
few hundred tokens of evidence to Google Gemini, which returns an **incident timeline, ranked root-cause hypotheses
and next debugging steps**. The UI shows a collapsible, severity colour-coded timeline and an interactive checklist.

> Designed a log-compression pipeline plus LLM analysis that cut input tokens by **99.1%** while correctly
> identifying the root cause in **5 of 5** test incidents. (See [Results](#results) for exactly how this was measured.)

**Live demo:** `<https://incident-log-analyzer-if8f.onrender.com>`

## Stack and why

| Choice | Reason |
| --- | --- |
| Python + FastAPI | `re` and `collections` make log parsing/clustering short and testable; Pydantic gives schema-validated LLM output |
| Gemini (`google-genai`) with `response_schema` | JSON output constrained to a schema, no regex-parsing of model prose |
| Plain HTML/CSS/JS served by FastAPI | no build step, no CORS, one deployable service, strict CSP possible |
| Docker + Render | reproducible deploy, secrets injected as environment variables |

## How it works

```
raw logs -> parse_events -> filter -> cluster -> rank -> condense -> Gemini -> validate -> UI
            tracebacks     service,   mask ids,  severity,  one line     Pydantic    fallback if
            stay atomic    window     IPs, nums  count,     per pattern  schema      the LLM fails
                                                 keep deploys
```

Engineering decisions (all in `app/preprocessor.py`):

1. **Multi-line Python tracebacks are one event**, summarised as `exception @ innermost frames`.
2. **Selective masking**: UUIDs, IPs, hex and numbers become placeholders so repeats collapse into one pattern.
   HTTP 4xx/5xx codes are kept *only in an HTTP context* (`502` and `504` stay different, `rows=504` is masked).
3. **Ranking**: severity first, then frequency, top-N. **Rare change events** (deploy, rollout, restart, feature flag)
   are always kept: they are often the cause but have low severity.
4. **Evidence is preserved**: each pattern keeps first/last time, count, a representative raw message and the tokens
   that changed between first and last occurrence (e.g. `heap=310MB -> heap=994MB`).
5. **The time window is anchored to the log's newest timestamp**, not wall-clock time, so post-mortems of old logs work.
6. **Access logs** are reduced to `METHOD path status CODE`; secrets (`api_key=`, `Bearer ...`) are redacted before
   anything leaves the server.

LLM layer (`app/llm_analyzer.py`): system prompt, `<logs>` delimiters (log text is untrusted data), Pydantic schema,
normalisation of every field, and a **rule-based fallback** (`source: "fallback"`) when the key is missing, the API
fails or returns bad JSON. The UI always shows which of the two produced the answer.

## Run locally

```bash
python -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                     # then put your key in .env
uvicorn app.main:app --reload --port 8000                # open http://localhost:8000
```

Without a key the app still works in rule-based mode. Pick a sample incident in the UI to try it.

```bash
pip install -r requirements-dev.txt
pytest -q                                # 21 tests, no API key needed
python test_evaluation.py                # token reduction + root-cause accuracy table
python scripts/generate_sample_logs.py   # regenerate the sample logs (deterministic)
```

## Sample incidents (planted root causes)

| File | Format | Planted root cause |
| --- | --- | --- |
| `01_db_pool_exhaustion.log` | app logs + Python traceback | release v2.14.8 leaks DB connections, SQLAlchemy pool hits 50/50 |
| `02_nginx_upstream_timeout.log` | nginx access + error | `/v1/orders/export` hangs the app workers, then they die (502/504) |
| `03_redis_oom_cache_storm.log` | app logs + traceback | Redis hits `maxmemory`, cache-miss storm overloads Postgres, auth 503s |
| `04_memory_leak_oomkilled.log` | Kubernetes-style | feature flag `enable_report_cache` causes a leak, OOMKilled restart loop |
| `05_bad_deploy_missing_config.log` | app logs + tracebacks | release v1.9.0 needs `PAYMENT_GATEWAY_SECRET`, never configured, crash loop |

Each file is 800 to 2,500 lines of healthy traffic with the incident buried inside.

## Results

Token counts are estimates (about 4 characters per token). "Condensed" is the user prompt sent to the model.

| Incident | Raw tokens | Condensed tokens | Reduction | Mode | Rank-1 hypothesis | Match |
| :--- | ---: | ---: | ---: | :--- | :--- | :---: |
| `01_db_pool_exhaustion.log` | 21,860 | 431 | 98.0% | rule-based | Database connection pool exhausted | PASS |
| `02_nginx_upstream_timeout.log` | 49,238 | 483 | 99.0% | rule-based | Upstream application workers hung or down behind nginx | PASS |
| `03_redis_oom_cache_storm.log` | 25,653 | 347 | 98.6% | rule-based | Redis reached maxmemory, causing a cache-miss storm on the p | PASS |
| `04_memory_leak_oomkilled.log` | 66,580 | 251 | 99.6% | rule-based | Container memory exhaustion (OOMKilled), likely a memory lea | PASS |
| `05_bad_deploy_missing_config.log` | 28,458 | 304 | 98.9% | rule-based | Bad release: required configuration / environment variable m | PASS |

**Important:** this table was produced in **rule-based mode** (no API key). The ~99% token reduction comes from the
pre-processing and holds in both modes. The 5/5 accuracy is for the rule-based fallback, which is hand-written for
these failure types, so it is *not* evidence about Gemini. Run `python test_evaluation.py` with `GEMINI_API_KEY` set
and replace this table with the `LLM` rows before submitting.

## Security

- No secrets in code: `GEMINI_API_KEY` is read with `os.getenv`; `.env` is git-ignored; `.env.example` is committed.
- The Docker image excludes `.env` (`.dockerignore`) and runs as a non-root user; the key is a platform env var.
- 2 MB payload cap (checked via `Content-Length` before the body is read, and again after parsing); `top_n` capped at 50.
- Per-IP rate limit on `/api/analyze` (default 20/min) to protect LLM quota.
- Secrets in logs are redacted before the LLM call; log text is wrapped as untrusted data in the prompt.
- The UI inserts all log-derived text with `textContent` (never `innerHTML`) and a strict CSP blocks inline scripts.
- Sample files are served from a whitelist of filenames (no path traversal). LLM client errors are reduced to the
  exception class name.

## Deploy (Render)

1. Push this repo to a **public** GitHub repository (check `git status` shows no `.env`).
2. Render: New > Blueprint > select the repo (`render.yaml` is picked up), then set `GEMINI_API_KEY` in the dashboard.
3. Open the URL, check `/api/health` shows `"llm_configured": true`, run all five samples, paste the URL above.

## Known limitations

- Token counts are heuristic (chars / 4); the live Gemini `usage` is shown in the UI when available.
- Supported timestamp formats: ISO-8601, nginx error (`YYYY/MM/DD`), nginx/Apache access (`DD/Mon/YYYY`). Other
  formats are still clustered, just without timing.
- Clustering is regex based; free-form messages with unique wording will not merge.
- The rate limiter is in-memory (per process), fine for a single instance.
