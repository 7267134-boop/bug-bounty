# Production Deployment & Operations Runbook

## 1. Pre-Flight Verification (Mandatory Before Boot)

Before running `docker compose up -d`, populate `.env` with strong unique secrets
(`POSTGRES_PASSWORD`, `REDIS_PASSWORD`, `WORKER_DB_PASSWORD`, `MASTER_API_TOKEN`,
and a **distinct** `MCP_API_TOKEN`) and run:

```bash
python3 platform/scripts/preflight_check.py
```

Deployment MUST NOT proceed unless the exit code is `0` (`Preflight status: READY`).

## 2. Health, Readiness & Prometheus Scraping

| Endpoint | Auth | Healthy | Unhealthy / Degraded | Purpose |
| --- | --- | --- | --- | --- |
| `GET /healthz` | None | `200 {"status":"alive"}` | Non-200 / timeout | Process liveness probe |
| `GET /readyz` | None | `200 {"status":"ok",...}` | **`503`** `{"status":"degraded",...}` | Dependency readiness (PostgreSQL + Redis) |
| `GET /metrics` | `X-API-Token` | `200` JSON snapshot | `401` / `503` | Dashboard & JSON metrics |
| `GET /metrics/prometheus` | `X-API-Token` | `200` `text/plain; version=0.0.4` | `401` / `503` | Native Prometheus scrape target |

Every HTTP response includes an `X-Request-ID` header that matches the
`request_id` field emitted in structured JSON logs on `stdout`.

## 3. Structured Logging & Secret Hygiene

All services emit single-line JSON logs via `common.logging_setup.JsonFormatter`.
Sensitive keys (`*token*`, `*password*`, `*secret*`, `*authorization*`, `*dsn*`)
and common credential patterns (Bearer tokens, PostgreSQL/Redis DSN passwords,
AWS/GitHub keys) are automatically scrubbed before output.

## 4. Credential Rotation & Emergency Halt

* **Token rotation**: Update `MASTER_API_TOKEN` / `MCP_API_TOKEN` in `.env`,
  re-run `preflight_check.py`, and restart `master` and `mcp_server`. Workers do
  not hold API tokens.
* **Emergency scan halt**: Stop workers immediately (`docker compose stop worker`)
  while keeping `master` and PostgreSQL running so audit logs and findings
  remain intact for review.
