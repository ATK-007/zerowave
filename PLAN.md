# ZeroWave Phase Plan — Production Multi-Tenant Platform

## Goal
Refactor ZeroWave into a production-ready, multi-tenant platform while keeping all existing `/api/v1/*` endpoints working, all 16 existing tests passing, and git history clean with small logical commits.

## Constraints (from spec)
- No placeholders, no TODOs, no truncated files. Delete dead code.
- Small functions, clear names, comment only *why*.
- Structured JSON logging with `request_id` correlation.
- Default to SQLite + in-memory; switch to PostgreSQL 16 + Redis 7 when `DATABASE_URL`/`REDIS_URL` set.
- `AUTH_ENABLED=false` default for local demos.
- Backward compatible: existing endpoints + tests must keep passing.

## Commit Plan (logical, small)

| # | Commit message | Scope |
|---|---|---|
| 1 | `fix: quote mermaid node label in README` | Fix Mermaid parse error for `{id}`/slashes in node labels |
| 2 | `feat: add dual-mode storage adapters` | `zerowave/storage/` base + sqlite + postgres + redis; auto-detect via env |
| 3 | `feat: add multi-tenancy scoping` | `tenant_id` on all tables; scope all queries by tenant |
| 4 | `feat: add rbac, jwt auth, api keys` | `zerowave/auth.py`; viewer/analyst/admin; `AUTH_ENABLED` toggle |
| 5 | `feat: add hash-chained audit logs + verify` | `prev_hash`/`entry_hash`; `GET /api/v1/audit/verify` |
| 6 | `feat: add redis velocity engine + in-memory fallback` | `zerowave/velocity.py` sliding windows per source_ip/asn/vendor/session |
| 7 | `feat: add websocket alarm stream` | `zerowave/ws.py`; `WS /ws/alarms`; broadcast alarms/breaker/approvals |
| 8 | `feat: add integrations (nginx/generic webhook, notifier, waf stub)` | `zerowave/integrations/` |
| 9 | `feat: add prometheus metrics + soc dashboard` | `/metrics`; `GET /` dark-mode console; WS + polling fallback |
| 10 | `feat: add dockerfile, docker-compose, ci, threat model` | Containerization, CI workflow, ops config, STRIDE doc |
| 11 | `test: add new tests (rbac, audit, velocity, ingest, webhook, waf, dashboard)` | New test files; all must pass |
| 12 | `docs: update readme quick start + known trade-offs` | README lead with `docker compose up`, caveats, trade-offs |
| 13 | `chore: verify pytest, simulator, docker compose config, push` | Final verification + git push |

## Verification Checklist
- `pytest -q` — 100% pass (existing + new)
- `python scripts/simulate_wave.py` — all checks pass
- `docker compose config` — valid
- `git status` — clean (no `.env`, `*.db`, `.venv`, stray artifacts)
- Push to `origin/main`
