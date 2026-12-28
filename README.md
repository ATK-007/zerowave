# ZeroWave 🌊🛡️
**Predictive Banking Early-Warning Alarm & Guardrailed SOAR Containment Engine**

ZeroWave stops banking cyberattack waves at **zero impact** by turning reactive incident response into a **pre-attack early-warning system** paired with **guardrailed automated containment playbooks**. It detects subtle behavioral tremors across adjacent/edge banking layers *before* funds leave the institution, escalates through graduated alert tiers (`GREEN` → `YELLOW` → `ORANGE` → `RED`), and executes safe, reversible responses without triggering self-inflicted outages.

---

## Why ZeroWave Matters
Most banking security stacks focus heavily on Core Banking Systems (CBS) and post-incident reporting. Recent attack waves targeting Indian banks highlight five critical blind spots on **edge layers**:
1. **API & Edge Probing:** Low-and-slow recon and 401/403 spikes on corporate/payment portals.
2. **Approval & Reconciliation Bypass:** Missing maker-checker or audit trail mismatches.
3. **₹1 Test Bursts & Mule Velocity:** Rapid micro-transfers before bulk cash-out.
4. **Vendor / ASN Clustering:** Automated botnets probing shared infrastructure.
5. **Off-Hours Privilege Drift:** Sudden admin role edits or suspicious session escalations.

---

## 5 Built-In Safety Guardrails (Preventing False-Positive Outages)
| Guardrail | What It Does |
| :--- | :--- |
| **Shadow Mode** | Log-only dry-run mode to safely tune thresholds on live traffic before enforcing blocks. |
| **Blast-Radius Circuit Breakers** | Hardcaps auto-blocks (`MAX_BLOCK_PCT`) and freezes (`MAX_FREEZE_ACCOUNTS`), halting automation if exceeded. |
| **Strict Allowlists** | Protects CBS nodes, payroll gateways, and break-glass admin accounts from ever being auto-blocked. |
| **Multi-Signal Confidence Scoring** | Requires correlated anomalies (e.g., high rate + unknown ASN + off-hours + auth failures) before escalating to `ORANGE`/`RED`. |
| **TTL Expiry & 1-Click Rollback** | Temporary blocks auto-expire; every action saves a pre-state snapshot for instant `POST /api/v1/rollback/{snapshot_id}` recovery. |

---

## Project Structure
```text
zerowave/
├── zerowave/
│   ├── app.py          # FastAPI endpoints & lifecycle
│   ├── config.py       # Env settings, circuit breakers, allowlists
│   ├── db.py           # SQLite storage for telemetry, leases, approvals, snapshots
│   ├── explainer.py    # Groq (Llama 3.3 70B) alert synthesizer + deterministic fallback
│   ├── guardrails.py   # All 5 safety guardrails & rollback logic
│   ├── models.py       # Pydantic v2 schemas
│   ├── scoring.py      # Multi-signal anomaly & alarm tier engine
│   └── soar.py         # Low-risk auto playbooks & high-risk human-in-the-loop staging
├── scripts/
│   └── simulate_wave.py  # Normal traffic, pre-wave tremors, & full attack simulation
├── tests/
│   └── test_zerowave.py  # Automated unit & guardrail tests
├── .env.example
├── .gitignore
└── requirements.txt
```

---

## Quick Start

### 1. Clone & install
```bash
git clone https://github.com/<your-username>/zerowave.git
cd zerowave
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure
```bash
cp .env.example .env
# Edit .env to set SHADOW_MODE, MAX_FREEZE_ACCOUNTS, etc.
# Optionally set GROQ_API_KEY for Llama-3.3 70B explanations
```

### 3. Run the API
```bash
uvicorn zerowave.app:app --reload --port 8000
```
Visit `http://127.0.0.1:8000/docs` for the interactive OpenAPI UI.

### 4. Run the wave simulator
```bash
python scripts/simulate_wave.py
```
Runs three phases (normal traffic → pre-wave tremors → full attack wave) against the app using FastAPI's TestClient (no live server required).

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
| `POST` | `/api/v1/telemetry` | Ingest telemetry events; returns alarm tier, confidence, SOAR actions, explanation |
| `GET` | `/api/v1/status` | Service status, circuit-breaker state, allowlist count |
| `GET` | `/api/v1/approvals` | List staged SOAR approvals (human-in-the-loop) |
| `POST` | `/api/v1/approvals/{id}/decision` | Approve or reject a staged action (`approve` / `reject`) |
| `POST` | `/api/v1/rollback/{snapshot_id}` | 1-click rollback of actions tied to a snapshot |
| `POST` | `/api/v1/maintenance/expire-ttl` | Expire all TTL leases past their TTL |
| `POST` | `/api/v1/config/shadow-mode` | Toggle shadow mode at runtime |

### Example: ingest telemetry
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
      "is_off_hours": true,
      "is_admin_action": true,
      "role_changed": true,
      "approval_trail_present": false,
      "reconciliation_match": false,
      "bot_signature": "botnet-alpha",
      "failed_auth_count": 9
    }]
  }'
```

### Example: approve a staged freeze
```bash
curl -X POST http://127.0.0.1:8000/api/v1/approvals/<approval-id>/decision \
  -H "Content-Type: application/json" \
  -d '{"decision": "approve", "decided_by": "soc-operator"}'
```

### Example: rollback
```bash
curl -X POST http://127.0.0.1:8000/api/v1/rollback/<snapshot-id>
```

---

## How It Works

**Scoring engine** (`zerowave/scoring.py`) computes five blind-spot signals — edge probing, approval/reconciliation bypass, ₹1 mule bursts, vendor/ASN/bot clustering, and off-hours privilege drift — into a `confidence_score` (0.0–1.0). `ORANGE`/`RED` escalation requires *correlated* signals (≥2 active anomalies), so no single noisy trigger can escalate by itself.

**Guardrails** (`zerowave/guardrails.py`) enforce shadow mode, blast-radius circuit breakers (`MAX_BLOCK_PCT`, `MAX_FREEZE_ACCOUNTS`), strict allowlists (CBS/payroll/break-glass), correlated-confidence gating, and pre-action snapshots with TTL expiry plus one-click rollback.

**SOAR** (`zerowave/soar.py`) auto-executes low-risk playbooks (`rate_limit_ip`, `increase_logging`) when not in shadow mode and within circuit breakers, and stages high-risk playbooks (`freeze_account`, `revoke_admin_role`) as `PENDING_APPROVAL` until an operator decides via the API.

**Explainer** (`zerowave/explainer.py`) calls Groq `llama-3.3-70b-versatile` when `GROQ_API_KEY` is set to summarize the alarm, map to MITRE ATT&CK, and recommend containment; otherwise returns a clean deterministic summary.

---

## Safety Guarantees
- **Zero auto-block of protected infrastructure:** CBS, payroll gateways, and break-glass accounts are allowlisted.
- **No unbounded blast radius:** auto-blocks and freezes are hard-capped; the circuit breaker halts automation when limits are hit.
- **No silent escalation:** `ORANGE`/`RED` require correlated signals, not a single anomaly.
- **Fully reversible:** every action snapshots pre-state and supports `POST /api/v1/rollback/{snapshot_id}`; leases auto-expire after `TTL_SECONDS`.
- **Observable tuning:** shadow mode lets you run log-only on live traffic before enforcing.

---

## License
MIT