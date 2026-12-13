# ADR-003: Execution Lease Cryptographic Integrity & Single-Use Binding

- **Status:** PROPOSED (Required for Phase 1 & Phase 5)
- **Date:** 2026-12-12
- **Deciders:** Project Owner, Application Security Lead
- **Linked Findings:** `FND-002`

## Context
`signExecutionLease()` (`src/server/security.ts:86–99`) signs only `lease_id`, `org_id`, `request_id`, `target_id`, `role_type`, `ast_hash` (which strips literals!), `timeout_ms`, `max_rows`, and `expires_at`. It omits exact raw `payload.sql`, `dialect`, `agent_id`, `requester_id`, `approver_ids`, `nonce`, and `key_id`. Consequently, swapping `WHERE id = 42` to `WHERE id = 999` keeps `ast_hash` and HMAC identical, and `executeSignedLease()` executes the altered `payload.sql` without checking it.

## Decision
1. Upgrade `ExecutionLeasePayload` (schema version `v2`) to include and cryptographically sign ALL of:
   - `schema_version`: `'2'`
   - `key_id`: active HMAC signing key identifier (enabling key rotation)
   - `lease_id`: UUIDv4
   - `nonce`: 128-bit CSPRNG hex string
   - `org_id`, `target_id`, `agent_id`, `request_id`
   - `requester_id`, `approver_ids` (sorted array of distinct approver UUIDs; empty only for auto-allowed `LOW` reads)
   - `dialect`: `'postgres' | 'mysql'`
   - `role_type`: `'read' | 'write'`
   - `sql_sha256`: `sha256(exact_sql_utf8)`
   - `ast_hash`: normalized structural fingerprint
   - `timeout_ms`, `max_rows`, `issued_at`, `expires_at`
2. Canonicalize signing input using deterministic key-sorted JSON (`canonicalLeaseString`) and sign with HMAC-SHA256 (`LEASE_SIGNING_SECRET` / key ring).
3. On the Edge Agent (`executeSignedLease`):
   - Recompute `sha256(payload.sql)` and verify `timingSafeEqual` against `payload.sql_sha256` BEFORE checking execution.
   - Verify HMAC signature (`timingSafeEqual`), `payload.org_id === boundOrgId`, `payload.agent_id === boundAgentId`, `issued_at <= now < expires_at`, and single-use `lease_id` + `nonce` cache.
4. On the Control Plane (`POST /api/v1/queries/requests/:id/execute` and MCP `execute_approved_lease`):
   - Verify caller is authorized to execute the request (requester or org `admin`/`owner`) and atomically transition `execution_leases` / `query_requests` in DB so concurrent execute calls cannot issue two leases for one approval.

## Consequences
- **Positive:** Eliminates literal-substitution lease tampering (`FND-002`), cross-agent lease redirection, and concurrent double-execution races.
- **Trade-off:** Symmetric HMAC-SHA256 requires sharing `LEASE_SIGNING_SECRET` (or per-agent derived key) with the edge agent. Future enhancement (optional): asymmetric Ed25519 signing where only the Control Plane holds the private key and agents hold only the public key. *(Flagged as Unresolved Decision U-02 for Owner preference: HMAC-SHA256 with per-agent/shared secret in Phase 1 vs. Ed25519 asymmetric keys.)*
