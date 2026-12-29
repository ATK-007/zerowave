# ZeroWave Threat Model (STRIDE)

Concise STRIDE analysis of the ZeroWave platform itself.  This is a
prototype; review before any production deployment.

## Scope

ZeroWave ingests edge-layer telemetry, scores anomalies, and executes
guardrailed SOAR containment actions (rate-limit IP, freeze account,
revoke admin role).  It stores state in SQLite (default) or PostgreSQL,
uses Redis for velocity counters and WebSocket fan-out, and exposes a
FastAPI API + SOC dashboard.

## Threat Analysis

| ID | STRIDE | Threat | Impact | Mitigation |
|----|--------|--------|--------|------------|
| T1 | Spoofing | Attacker forges telemetry events to trigger false containment | False positives, service disruption | API key + JWT auth (when `AUTH_ENABLED=true`); allowlist protects CBS/payroll/break-glass |
| T2 | Tampering | Attacker modifies audit log entries to hide their tracks | Undetected intrusion | Hash-chained audit logs (`prev_hash`/`entry_hash`); `GET /api/v1/audit/verify` |
| T3 | Repudiation | Operator denies approving/rejecting a SOAR action | Accountability gap | Every decision audit-logged with actor, timestamp, decision |
| T4 | Information disclosure | API keys or JWTs leaked; telemetry data exposed | Unauthorized access to bank edge data | JWT short expiry (7d); API keys SHA-256 hashed at rest; TLS in production |
| T5 | Denial of service | Flood of telemetry events overwhelms ingestion | Service unavailable | Rate limiting at ingress; circuit breaker caps blast radius; shadow mode |
| T6 | Elevation of privilege | Compromised viewer token used to freeze accounts | Unauthorized containment | RBAC enforcement: analyst required for mutate, admin for shadow/allowlist |
| T7 | Supply chain | Compromised Python dependency | Code execution | Pin dependencies in requirements.txt; renew lockfile regularly |

## Residual Risks

- SQLite is file-based and not suitable for multi-instance production deployments.
- The default `AUTH_ENABLED=false` means no auth in local/demo mode — must be enabled in production.
- JWT secret defaults to a dev value if `JWT_SECRET_KEY` is unset — must be set in production.
- WebSocket connections are not authenticated when auth is disabled.

## Assumptions

- TLS terminates at the ingress/load balancer in production.
- API keys are distributed out-of-band to operators.
- PostgreSQL (when `DATABASE_URL` is set) is managed by a trusted DBA.
