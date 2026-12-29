# ZeroWave 🌊🛡️
**Predictive Banking Early-Warning Alarm & Guardrailed SOAR Containment Engine**

ZeroWave stops banking cyberattack waves at **zero impact** by turning reactive incident response into a **pre-attack early-warning system** paired with **guardrailed automated containment playbooks**. It detects subtle behavioral tremors across adjacent/edge banking layers *before* funds leave the institution, escalates through graduated alert tiers (`GREEN` → `YELLOW` → `ORANGE` → `RED`), and executes safe, reversible responses without triggering self-inflicted outages.

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.111+-green.svg)](https://fastapi.tiangolo.com/)
[![Pydantic v2](https://img.shields.io/badge/Pydantic-v2-orange.svg)](https://docs.pydantic.dev/)
[![SQLite](https://img.shields.io/badge/storage-SQLite-lightgrey.svg)](https://www.sqlite.org/)
[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

---

## Why ZeroWave Matters

Most banking security stacks focus heavily on Core Banking Systems (CBS) and post-incident reporting. Recent attack waves targeting Indian banks highlight **five critical blind spots on edge layers** — the layers where an attack begins, long before money moves:

| # | Blind spot | What attackers do | ZeroWave signal |
|---|------------|-------------------|-----------------|
| 1 | **API & Edge Probing** | Low-and-slow recon, 401/403 spikes on corporate/payment portals | Auth-failure rate, 4xx spikes, unknown endpoints |
| 2 | **Approval & Reconciliation Bypass** | Missing maker-checker, audit-trail mismatches | `approval_trail_present=false`, `reconciliation_match=false` |
| 3 | **₹1 Test Bursts & Mule Velocity** | Rapid micro-transfers before bulk cash-out | ₹1 amount pattern, micro-transfer velocity |
| 4 | **Vendor / ASN / Bot Clustering** | Botnets probing shared infrastructure | Unknown ASN, bot signatures, vendor clustering |
| 5 | **Off-Hours Privilege Drift** | Sudden admin role edits, suspicious session escalations | Off-hours admin actions, role changes |

ZeroWave correlates these adjacent signals so that a single noisy event never escalates alone — only **correlated anomalies** reach `ORANGE`/`RED`.

---

## 5 Built-In Safety Guardrails (Preventing False-Positive Outages)

| Guardrail | What it does |
| :--- | :--- |
| **1. Shadow Mode** | Log-only dry-run. Safely tune thresholds on live traffic before enforcing any block. |
| **2. Blast-Radius Circuit Breakers** | Hardcaps auto-blocks (`MAX_BLOCK_PCT`) and freezes (`MAX_FREEZE_ACCOUNTS`). Automation halts if exceeded. |
| **3. Strict Allowlists** | CBS nodes, payroll gateways, and break-glass admin accounts are never auto-blocked or auto-frozen. |
| **4. Multi-Signal Confidence Scoring** | Requires correlated anomalies (e.g., high rate + unknown ASN + off-hours + auth failures) before escalating to `ORANGE`/`RED`. |
| **5. TTL Expiry & 1-Click Rollback** | Temporary blocks auto-expire after `TTL_SECONDS`. Every action saves a pre-state snapshot for instant `POST /api/v1/rollback/{snapshot_id}` recovery. |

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
        J -->|No| L["Allowlist check"]
        L -->|Allowlisted| M["Protected - skip"]
        L -->|Not allowlisted| N["Circuit breaker: MAX_BLOCK_PCT / MAX_FREEZE_ACCOUNTS"]
        N -->|Trip| O["Halt automation"]
        N -->|OK| P["Snapshot pre-state + TTL lease"]
    end

    subgraph SOAR["SOAR Containment Playbooks"]
        P --> Q["Tier GREEN/YELLOW: low-risk auto"]
        P --> R["Tier ORANGE/RED: high-risk staged"]
        Q --> Q1["rate_limit_ip / increase_logging - auto-execute"]
        R --> R1["freeze_account / revoke_admin_role - PENDING_APPROVAL"]
        R1 --> S["POST /api/v1/approvals/{id}/decision"]
        S -->|approve| T["Execute + lease"]
        S -->|reject| U["Discard"]
    end

    subgraph Recovery["Recovery & Observability"]
        T --> V["POST /api/v1/rollback/{snapshot_id}"]
        W["POST /api/v1/maintenance/expire-ttl"] --> X["Expire leases past TTL"]
        Y["GET /api/v1/status"] --> Z["Circuit-breaker state"]
    end

    style Ingestion fill:#e1f5fe,stroke:#01579b
    style Scoring fill:#fff3e0,stroke:#e65100
    style Guardrails fill:#ffebee,stroke:#b71c1c
    style SOAR fill:#e8f5e9,stroke:#1b5e20
    style Recovery fill:#f3e5f5,stroke:#4a148c
```

---

## Project Structure

```text
zerowave/
├── zerowave/
│   ├── __init__.py        # Package metadata
│   ├── app.py             # FastAPI app & all 7 endpoints
│   ├── config.py          # Env settings, circuit breakers, allowlists
│   ├── db.py              # SQLite: telemetry, leases, approvals, snapshots, audits
│   ├── explainer.py       # Groq Llama-3.3 70B + deterministic fallback
│   ├── guardrails.py      # 5 safety guardrails + rollback logic
│   ├── models.py          # Pydantic v2 schemas
│   ├── scoring.py         # Multi-signal anomaly & tier engine
│   └── soar.py            # Low-risk auto + high-risk human-in-the-loop playbooks
├── scripts/
│   └── simulate_wave.py   # Normal traffic, pre-wave tremors, full attack wave
├── tests/
│   └── test_zerowave.py   # 16 automated unit & guardrail tests
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

---

## Quick Start

### 1. Clone and create a virtual environment

```bash
git clone https://github.com/<your-username>/zerowave.git
cd zerowave
python3.12 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### 2. Configure

```bash
cp .env.example .env
# Edit .env to suit your environment:
#   SHADOW_MODE=false          # set true for log-only tuning
#   MAX_FREEZE_ACCOUNTS=5      # circuit-breaker cap
#   MAX_BLOCK_PCT=10.0         # auto-block ceiling (%)
#   TTL_SECONDS=3600           # lease expiry
#   GROQ_API_KEY=...           # optional: Llama-3.3 70B explanations
```

### 3. Run the API

```bash
uvicorn zerowave.app:app --reload --port 8000
```

Open the interactive docs: **http://127.0.0.1:8000/docs**

### 4. Run the wave simulator (no live server needed — uses FastAPI TestClient)

```bash
python scripts/simulate_wave.py
```

The simulator runs three phases:
1. **Normal salary-day traffic** — must stay `GREEN`/`YELLOW`, 0 frozen accounts
2. **Pre-wave tremors** — ₹1 bursts, off-hours admin edit, API probing
3. **Full attack wave** — proves `ORANGE`/`RED`, staged approval, circuit-breaker trip, approval execution, and rollback

To target a live server:
```bash
python scripts/simulate_wave.py --url http://127.0.0.1:8000
```

### 5. Run the test suite

```bash
pytest -q
```

---

## API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/v1/telemetry` | Ingest telemetry events; returns tier, confidence, SOAR actions, explanation |
| `GET` | `/api/v1/status` | Service status, circuit-breaker state, allowlist count |
| `GET` | `/api/v1/approvals` | List staged SOAR approvals (human-in-the-loop) |
| `POST` | `/api/v1/approvals/{id}/decision` | Approve or reject a staged action (`approve` / `reject`) |
| `POST` | `/api/v1/rollback/{snapshot_id}` | 1-click rollback of actions tied to a snapshot |
| `POST` | `/api/v1/maintenance/expire-ttl` | Expire all TTL leases past their TTL |
| `POST` | `/api/v1/config/shadow-mode` | Toggle shadow mode at runtime |

### Example: Ingest a suspicious telemetry event

```bash
curl -X POST http://127.0.0.1:8000/api/v1/telemetry \
  -H "Content-Type: application/json" \
  -d '{
    "events": [{
      "event_id": "evt-001",
      "source_ip": "10.0.0.99",
      "endpoint": "/admin/v1/role",
      "status_code": 200,
      "amount": 1.0,
      "currency": "INR",
      "is_off_hours": true,
      "is_admin_action": true,
      "role_changed": true,
      "asn": null,
      "vendor_id": null,
      "bot_signature": "botnet-alpha",
      "failed_auth_count": 9,
      "approval_trail_present": false,
      "reconciliation_match": false,
      "session_id": "sess-att-001"
    }]
  }'
```

Typical response (tier `ORANGE`, staged for approval):
```json
{
  "processed": 1,
  "alarms": [{
    "event_id": "evt-001",
    "tier": "ORANGE",
    "confidence_score": 0.71,
    "correlated_signal_count": 4,
    "escalatable": true,
    "shadow_mode": false,
    "enforced": true,
    "snapshot_id": "snap-ff2d2b9f1b6e",
    "soar_actions": [
      {"action_type": "rate_limit_ip", "status": "EXECUTED"},
      {"action_type": "freeze_account", "status": "PENDING_APPROVAL"},
      {"action_type": "revoke_admin_role", "status": "PENDING_APPROVAL"}
    ],
    "explanation": "...",
    "reasons": ["edge_api_probing ...", "one_rupee_mule_burst ..."]
  }]
}
```

### Example: Approve a staged freeze

```bash
curl -X POST http://127.0.0.1:8000/api/v1/approvals/<approval-id>/decision \
  -H "Content-Type: application/json" \
  -d '{"decision": "approve", "decided_by": "soc-operator"}'
```

Response:
```json
{
  "approval_id": "appr-...",
  "decision": "approve",
  "decided_by": "soc-operator",
  "executed": true,
  "action": { "action_type": "freeze_account", "status": "EXECUTED" }
}
```

### Example: Rollback an action

```bash
curl -X POST http://127.0.0.1:8000/api/v1/rollback/<snapshot-id>
```

Response:
```json
{
  "snapshot_id": "snap-ff2d2b9f1b6e",
  "rolled_back": true,
  "actions_reverted": 1,
  "message": "rolled back 1 action(s) from snapshot snap-ff2d2b9f1b6e"
}
```

---

## How It Works

### Scoring engine (`zerowave/scoring.py`)

Computes five blind-spot signals, each scored 0.0–1.0:

1. **Edge/API probing** — failed-auth count, 401/403 status codes, recent 4xx velocity
2. **Approval/reconciliation bypass** — missing maker-checker trail, reconciliation mismatch
3. **₹1 mule bursts** — ₹1 test amounts, micro-transfer velocity
4. **Vendor/ASN/bot clustering** — unknown ASN, bot signatures, vendor repetition
5. **Off-hours privilege drift** — off-hours admin actions, role changes

Signals are combined into a `confidence_score` (0.0–1.0). Tier derivation:

| Confidence | Correlated signals | Tier | Escalatable |
| :--- | :--- | :--- | :--- |
| < 0.30 | any | `GREEN` | No |
| ≥ 0.30 | 1 | `YELLOW` | No |
| ≥ 0.30 | ≥ 2 | `YELLOW` | No |
| ≥ 0.60 | ≥ 2 | `ORANGE` | Yes |
| ≥ 0.85 | ≥ 3 | `RED` | Yes |

A single active signal can lift to `YELLOW`, but **never** to `ORANGE`/`RED` without correlation — preventing single-signal false positives from triggering containment.

### SOAR playbooks (`zerowave/soar.py`)

- **Low-risk** (`rate_limit_ip`, `increase_logging`): auto-execute when not in shadow mode and within the circuit breaker.
- **High-risk** (`freeze_account`, `revoke_admin_role`): always staged as `PENDING_APPROVAL`. An operator must `POST /api/v1/approvals/{id}/decision` with `approve` or `reject` before execution.

### Explainer (`zerowave/explainer.py`)

- If `GROQ_API_KEY` is set: calls Groq `llama-3.3-70b-versatile` to summarize why the alarm tripped, map to MITRE ATT&CK, and recommend containment.
- If unset: returns a clean deterministic summary (no network call, fully reproducible).

### Guardrails (`zerowave/guardrails.py`)

Every proposed action is checked in order:
1. Shadow mode → log-only, skip enforcement
2. Allowlist → CBS/payroll/break-glass entities are protected
3. Circuit breaker → `MAX_BLOCK_PCT` / `MAX_FREEZE_ACCOUNTS` caps
4. Confidence gate → `ORANGE`/`RED` need ≥2 correlated signals
5. Snapshot + TTL → pre-state saved, lease expires after `TTL_SECONDS`

Rollback is available instantly via `POST /api/v1/rollback/{snapshot_id}`.

---

## Safety Guarantees

- **Zero auto-block of protected infrastructure** — CBS, payroll gateways, and break-glass accounts are allowlisted and never auto-acted upon.
- **No unbounded blast radius** — auto-blocks and freezes are hard-capped; the circuit breaker halts automation when limits are hit.
- **No silent escalation** — `ORANGE`/`RED` require correlated signals, not a single anomaly.
- **Fully reversible** — every action snapshots pre-state and supports 1-click rollback; leases auto-expire after `TTL_SECONDS`.
- **Observable tuning** — shadow mode lets you run log-only on live traffic before enforcing anything.

---

## Configuration Reference

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SHADOW_MODE` | `false` | Log-only mode when `true` |
| `MAX_BLOCK_PCT` | `10.0` | Max % of sessions auto-blocked |
| `MAX_FREEZE_ACCOUNTS` | `5` | Max accounts auto-frozen at once |
| `TTL_SECONDS` | `3600` | Lease expiry in seconds |
| `ACTIVE_SESSIONS` | `1000` | Reference session count for block % |
| `GROQ_API_KEY` | _(unset)_ | Groq key for LLM explanations |
| `CBS_ALLOWLIST` | `cbs-01,cbs-02,...` | Protected CBS hosts |
| `PAYROLL_ALLOWLIST` | `payroll-gw,...` | Protected payroll gateways |
| `BREAK_GLASS_ALLOWLIST` | `break-glass-admin,...` | Protected break-glass accounts |

---

## Tests

16 automated tests cover every guardrail and core behavior:

```bash
pytest -q
```

Test categories:
- **Scoring**: green baseline, single-signal → YELLOW (never ORANGE/RED), correlated signals → ORANGE/RED
- **Allowlists**: CBS/payroll/break-glass protection
- **Shadow mode**: enforcement suppressed when enabled
- **Guardrails**: low-risk auto-execution, high-risk staging, allowlist skip
- **Circuit breakers**: freeze-cap enforcement
- **Approvals**: approve/reject flow via API
- **TTL expiry**: `expire-ttl` maintenance endpoint
- **Rollback**: known snapshot reverts; unknown snapshot returns 404
- **Status**: all fields present

---

## Security Considerations

- This is a **prototype / research artifact**. Do not deploy to production banking environments without a formal security review, penetration test, and compliance sign-off.
- SQLite is used for simplicity; production deployments should consider PostgreSQL with row-level security and encrypted at-rest storage.
- All enforcement actions are audit-logged. Review `audit_logs` regularly.
- Rotate `GROQ_API_KEY` if you enable the LLM explainer; never commit `.env`.

---

## Roadmap

- [ ] PostgreSQL backend with encryption at rest
- [ ] Real-time WebSocket alert stream to SOC dashboards
- [ ] SIEM/SOAR integrations (Jira, ServiceNow, Splunk)
- [ ] ML-based threshold auto-tuning
- [ ] Multi-tenant isolation per bank / customer
- [ ] Formal threat model (STRIDE) and third-party audit

---

## Contributing

Contributions are welcome. Please open an issue to discuss proposed changes, then submit a PR. All PRs must pass `pytest -q` and the wave simulator with zero failures.

---

## License

MIT License. See `LICENSE` for details.

---

**ZeroWave** — detect the tremor, contain the wave, protect the bank. 🌊🛡️