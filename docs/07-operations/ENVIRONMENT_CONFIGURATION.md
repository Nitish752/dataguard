# DataGuard — Environment Configuration Specification

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Security & DevOps Lead
- **Last Verified:** 2026-12-12
- **Related Documents:** [LOCAL_DEVELOPMENT.md](./LOCAL_DEVELOPMENT.md) · [DEPLOYMENT_RUNBOOK.md](./DEPLOYMENT_RUNBOOK.md)

## 1. Control Plane Environment Variables
| Variable | Required In Prod? | Default (Target Phase 1+) | Purpose & Security Constraints |
|---|---|---|---|
| `NODE_ENV` | YES (`production`) | `production` | Controls static asset serving, HSTS, WSS enforcement, and fail-closed production guards |
| `PORT` | Optional | `3000` | HTTP/WS bind port |
| `ENABLE_DEV_PERSONAS` | MUST BE `false` / unset | `false` | Opt-in dev persona switcher; **ignored** whenever `NODE_ENV=production` (`FND-005`) |
| `JWT_SECRET` | YES (`>=32` random bytes) | Ephemeral CSPRNG in dev only | HMAC-SHA256 JWT signing secret; production fails fast if missing |
| `JWT_ISSUER` | YES (Phase 7) | `dataguard-control-plane` | Strict `iss` claim validation |
| `JWT_AUDIENCE` | YES (Phase 7) | `dataguard-api` | Strict `aud` claim validation |
| `LEASE_SIGNING_SECRET` | YES (`>=32` random bytes) | Ephemeral CSPRNG in dev only | HMAC-SHA256 execution lease signing key (`ADR-003`) |
| `LEASE_KEY_ID` | YES (Phase 1) | `k1` | Active signing key ID for zero-downtime key rotation |
| `STRIPE_WEBHOOK_SECRET` | YES (when billing active) | Unset (fail closed `503`/`401`) | Raw-body HMAC verification secret (`whsec_...`, `FND-003`) |
| `DATABASE_URL` | YES (Phase 2) | Unset (fails fast in prod) | PostgreSQL 16 DSN connecting strictly as non-superuser `dataguard_app` (`NOBYPASSRLS`) |
| `MIGRATION_DATABASE_URL` | Migration job only | Unset | Privileged PostgreSQL role used solely during migration runs (never set on runtime API) |
| `ALLOW_SANDBOX_SQLITE` | MUST BE `false` | `false` | Explicitly permits in-memory SQLite store in local unit tests / AI Studio preview only |

## 2. Standalone Edge Agent Environment Variables (Customer Perimeter Only)
| Variable | Required? | Purpose & Security Constraints |
|---|---|---|
| `DG_AGENT_CONTROL_PLANE_WS` | YES | Outbound `wss://` URL (plain `ws://` rejected when `NODE_ENV=production`) |
| `DG_AGENT_PAIRING_TOKEN` | Initial pair only | Single-use pairing token (`dg_pair_*`); cleared after initial pair |
| `DG_AGENT_ID` & `DG_AGENT_SECRET` | Reconnect | Persistent credential stored locally by agent; verified against `agents.token_hash` |
| `DG_LEASE_VERIFY_SECRET` | YES | Lease verification key matching Control Plane `LEASE_SIGNING_SECRET` |
| `DG_TARGET_<SLUG>_READ_DSN` | Per target | Customer-local read-only (`dg_read`) PostgreSQL/MySQL DSN — **NEVER sent to Control Plane** |
| `DG_TARGET_<SLUG>_WRITE_DSN` | Per target (if writes enabled) | Customer-local write (`dg_write`) DSN used exclusively for approved write leases |

## 3. Secrets Hygiene Rules
- Never commit `.env` files, real API keys, DSNs, or signing secrets to Git.
- Never place secrets in `VITE_*` browser variables.
- All logs pass through `scrubSensitiveText()` (`src/server/security.ts`).
