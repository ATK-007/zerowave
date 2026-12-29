# ZeroWave 🌊🛡️

Predictive Banking Early-Warning Alarm & Guardrailed SOAR Containment Engine.

ZeroWave detects subtle behavioral tremors across edge banking layers *before* funds leave the institution, escalates through graduated alert tiers (`GREEN` → `YELLOW` → `ORANGE` → `RED`), and executes safe, reversible containment playbooks. Five built-in guardrails prevent false-positive outages.

[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.111+-green.svg)](https://fastapi.tiangolo.com/)
[![Pydantic v2](https://img.shields.io/badge/Pydantic-v2-orange.svg)](https://docs.pydantic.dev/)
[![SQLite](https://img.shields.io/badge/storage-SQLite-lightgrey.svg)](https://www.sqlite.org/)
[![PostgreSQL](https://img.shields.io/badge/storage-PygreSQL-blue.svg)](https://www.postgresql.org/)
[![Redis](https://img.shields.io/badge/cache-Redis-red.svg)](https://redis.io/)
[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

---

## Quick Start

### Option 1: Docker Compose (recommended)

```bash
git clone https://github.com/<your-username>/zerowave.git
cd zerowave
docker compose up --build
```

The API is at `http://127.0.0.1:8000`, the SOC console at `http://127.0.0.1:8000/`, and Prometheus metrics at `http://127.0.0.1:8000/metrics`.

### Option 2: Local Python

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Optional: configure .env
cp .env.example .env
# Edit SHADOW_MODE, MAX_FREEZE_ACCOUNTS, JWT_SECRET_KEY, etc.

uvicorn zerowave.app:app --reload --port 8000
```

### Run the test suite

```bash
pytest -q
```

### Run the wave simulator

```bash
python scripts/simulate_wave.py
```

Runs three phases: normal traffic, pre-wave tremors, full attack wave. Validates scoring, guardrails, circuit breakers, approvals, rollback, and TTL expiry.

---

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `SHADOW_MODE` | `false` | Log-only mode when `true` |
| `MAX_BLOCK_PCT` | `10.0` | Max % of sessions auto-blocked |
| `MAX_FREEZE_ACCOUNTS` | `5` | Max accounts auto-frozen at once |
| `TTL_SECONDS` | `3600` | Lease expiry in seconds |
| `ACTIVE_SESSIONS` | `1000` | Reference session count for block % |
| `DATABASE_URL` | _(unset)_ | PostgreSQL URL (e.g. `postgresql+psycopg2://user:pass@host:5432/db`). Unset = SQLite. |
| `REDIS_URL` | _(unset)_ | Redis URL (e.g. `redis://host:6379/0`). Unset = in-memory counters. |
| `AUTH_ENABLED` | `false` | Require API key + JWT auth on mutating endpoints |
| `JWT_SECRET_KEY` | _(dev fallback)_ | Secret for signing JWT access tokens |
| `GROQ_API_KEY` | _(unset)_ | Groq key for LLM explanations |
| `ALERT_WEBHOOK_URL` | _(unset)_ | Webhook URL for alert notifications |
| `WEBHOOK_SECRET` | _(unset)_ | HMAC secret for webhook signing |
| `CLOUDFLARE_API_TOKEN` | _(unset)_ | Cloudflare API token (WAF adapter) |
| `CLOUDFLARE_ZONE_ID` | _(unset)_ | Cloudflare zone ID (WAF adapter) |

---

## Architecture

```mermaid
flowchart TD
    subgraph Ingestion["Edge Telemetry Ingestion"]
        A["POST /api/v1/telemetry"] --> B[(TelemetryEvent)]
    end

    subgraph Scoring["Multi-Signal Scoring Engine"]
        B --> C["Signal 1: Edge/API Probing"]
        B --> D["Signal 2: Approval/Recon Bypass"]
        B --> E["Signal 3: ₹1 Mule Bursts"]
        B --> F["Signal 4: Vendor/ASN/Bot Cluster"]
        B --> G["Signal 5: Off-Hours Privilege Drift"]
        C & D & E & F & G --> H["confidence_score 0.0-1.0"]
        H --> I["Tier: GREEN/YELLOW/ORANGE/RED"]
    end

    subgraph Guardrails["Safety Guardrails"]
        I --> J["Shadow Mode?"]
        J -->|Yes| K["Log-only, no enforcement"]
        J -->|No| L[Allowlist check]
        L -->|Allowlisted| M[Protected - skip]
        L -->|Not allowlisted| N["Circuit breaker: MAX_BLOCK_PCT / MAX_FREEZE_ACCOUNTS"]
        N -->|Trip| O[Halt automation]
        N -->|OK| P[Snapshot pre-state + TTL lease]
    end

    subgraph SOAR["SOAR Containment Playbooks"]
        P --> Q["Tier GREEN/YELLOW: low-risk auto"]
        P --> R["Tier ORANGE/RED: high-risk staged"]
        Q --> Q1["rate_limit_ip / increase_logging - auto-execute"]
        R --> R1["freeze_account / revoke_admin_role - PENDING_APPROVAL"]
        R1 --> S["POST /api/v1/approvals/{id}/decision"]
        S -->|approve| T[Execute + lease]
        S -->|reject| U[Discard]
    end

    subgraph Recovery["Recovery & Observability"]
        T --> V["POST /api/v1/rollback/{snapshot_id}"]
        W["POST /api/v1/maintenance/expire-ttl"] --> X[Expire leases past TTL]
        Y["GET /api/v1/status"] --> Z[Circuit-breaker state]
    end

    style Ingestion fill:#e1f5fe,stroke:#01579b
    style Scoring fill:#fff3e0,stroke:#e65100
    style Guardrails fill:#ffebee,stroke:#b71c1c
    style SOAR fill:#e8f5e9,stroke:#1b5e20
    style Recovery fill:#f3e5f5,stroke:#4a148c
```

---

## API Reference

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `POST` | `/api/v1/telemetry` | analyst | Ingest telemetry events; returns tier, confidence, SOAR actions |
| `GET` | `/api/v1/status` | viewer | Service status, circuit-breaker state, allowlist count |
| `GET` | `/api/v1/approvals` | viewer | List staged SOAR approvals |
| `POST` | `/api/v1/approvals/{id}/decision` | analyst | Approve or reject a staged action |
| `POST` | `/api/v1/rollback/{snapshot_id}` | analyst | 1-click rollback of actions tied to a snapshot |
| `POST` | `/api/v1/maintenance/expire-ttl` | admin | Expire all TTL leases past their TTL |
| `POST` | `/api/v1/config/shadow-mode` | admin | Toggle shadow mode at runtime |
| `POST` | `/api/v1/auth/token` | none | Exchange API key for JWT access token |
| `POST` | `/api/v1/auth/api-keys` | admin | Issue a new API key |
| `GET` | `/api/v1/auth/api-keys` | admin | List API keys for the tenant |
| `DELETE` | `/api/v1/auth/api-keys/{key_id}` | admin | Deactivate an API key |
| `GET` | `/api/v1/audit/verify` | viewer | Verify hash-chained audit log integrity |
| `POST` | `/api/v1/ingest/nginx` | analyst | Normalize nginx access log lines into telemetry |
| `POST` | `/api/v1/ingest/generic-webhook` | analyst | Normalize arbitrary JSON webhook payloads |
| `WS` | `/ws/alarms` | viewer | Live alarm stream (WebSocket) |
| `GET` | `/` | none | SOC dashboard console |
| `GET` | `/metrics` | none | Prometheus metrics |

---

## RBAC & Authentication

Default `AUTH_ENABLED=false` for instant local demos. Set `true` in production.

Roles:
- **viewer** — read status, alarms, approvals, metrics
- **analyst** — ingest telemetry, approve/reject staged actions, run rollbacks
- **admin** — toggle shadow mode, manage allowlists, issue API keys

### Enable auth

```bash
export AUTH_ENABLED=true
export JWT_SECRET_KEY=<random-secret>
```

### Issue an API key

```bash
# As admin
curl -X POST http://localhost:8000/api/v1/auth/api-keys \
  -H "Authorization: Bearer <admin-jwt>" \
  -d '{"role": "analyst"}'
```

### Exchange API key for JWT

```bash
curl -X POST http://localhost:8000/api/v1/auth/token \
  -d 'api_key=<plaintext-key>'
```

### Use JWT

```bash
curl -X POST http://localhost:8000/api/v1/telemetry \
  -H "Authorization: Bearer <jwt>" \
  -H "Content-Type: application/json" \
  -d '{"events": [...]}'
```

Or use `X-API-Key` header directly.

---

## Integrations

### Nginx / WAF log ingest

```bash
curl -X POST http://localhost:8000/api/v1/ingest/nginx \
  -H "Content-Type: application/json" \
  -d '{"lines": ["10.0.0.1 - - [01/Mar/2024:12:00:00 +0000] \"GET /api/v1/pay HTTP/1.1\" 401 123 \"-\" \"curl/7.0\""]}'
```

### Generic webhook ingest

```bash
curl -X POST http://localhost:8000/api/v1/ingest/generic-webhook \
  -H "Content-Type: application/json" \
  -d '{"event_id": "ext-001", "source_ip": "10.0.0.99", "endpoint": "/pay", "status_code": 401, "amount": 1}'
```

### Alert webhooks

Set `ALERT_WEBHOOK_URL` and `WEBHOOK_SECRET`. ZeroWave posts signed alerts (HMAC-SHA256) with retry + exponential backoff.

### WAF containment

Set `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ZONE_ID` to use the Cloudflare adapter. Defaults to a dry-run mock that logs actions without calling any external API.

---

## Observability

### Prometheus metrics

`GET /metrics` exposes:

- `zerowave_telemetry_events_total{tier,tenant}`
- `zerowave_soar_actions_total{action_type,status}`
- `zerowave_circuit_breaker_open`
- `zerowave_active_leases`
- `zerowave_request_latency_seconds{method,endpoint}`

### SOC console

`GET /` serves a dark-mode dashboard connected via `WS /ws/alarms` (with HTTP polling fallback):

- Live tier badge, circuit-breaker state, shadow-mode toggle, audit-chain integrity badge
- Tenant selector
- One-click simulator buttons (Normal Traffic, Pre-Wave Tremor, Full Attack Wave)
- Pending approvals table with Approve/Reject
- Recent alarms feed with 1-Click Rollback
- Expire TTL button

---

## Containerization

```bash
docker compose up --build
```

Runs `zerowave-api`, `postgres:16`, `redis:7`, and `prometheus` with persistent volumes and healthchecks.

---

## Known trade-offs

- **SQLite default** — zero-friction for local runs and tests, but not suitable for multi-instance production. Use `DATABASE_URL` for PostgreSQL.
- **`AUTH_ENABLED=false` by default** — no auth in local/demo mode. Must be enabled in production.
- **JWT dev fallback** — a deterministic dev secret is used when `JWT_SECRET_KEY` is unset. Must be set in production.
- **WebSocket unauthenticated when auth disabled** — anyone can connect to `/ws/alarms` if `AUTH_ENABLED=false`.
- **Hash chain verifies only the tail** — full-chain verification walks all entries but is O(n) in audit log size.
- **Prototype** — not a replacement for a production SIEM/SOAR. Review `docs/threat-model.md` before production use.

---

## Security

- Do not commit `.env`. Rotate `GROQ_API_KEY` and `JWT_SECRET_KEY` if exposed.
- All enforcement actions are audit-logged. Review `audit_logs` regularly.
- This is a prototype / research artifact. Do not deploy to production banking environments without a formal security review, penetration test, and compliance sign-off.

---

## Roadmap

- [ ] Formal threat model (STRIDE) and third-party audit
- [ ] SIEM/SOAR integrations (Jira, ServiceNow, Splunk)
- [ ] ML-based threshold auto-tuning
- [ ] Multi-tenant isolation per bank / customer
- [ ] Real-time WebSocket alert stream to external SOC dashboards

---

## Contributing

All PRs must pass `pytest -q` and `python scripts/simulate_wave.py` with zero failures. Open an issue to discuss proposed changes first.

---

## License

MIT License. See `LICENSE` for details.
