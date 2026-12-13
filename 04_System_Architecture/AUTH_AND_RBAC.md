# Authentication & RBAC Specification

**Document ID:** ARC-006

## 1. Authentication
- **Human Users**: OIDC / JWT via Clerk (or Auth.js/Keycloak in self-hosted/CI). Backend verifies signature via JWKS, `iss`, `aud`, and `exp`.
- **Agents**: Ed25519/HMAC-signed pairing token exchanged for a scoped, rotatable agent credential (`token_hash` stored as Argon2id/SHA-256).

## 2. Deterministic RBAC Matrix
| Action | Owner | Admin | Approver | Operator | Auditor |
|---|---|---|---|---|---|
| Manage Billing & Org Deletion | Yes | No | No | No | No |
| Manage Users, Roles & Policies | Yes | Yes | No | No | No |
| Pair Agents & Register Targets | Yes | Yes | No | No | No |
| Submit Read-Only / Write Requests | Yes | Yes | Yes | Yes | No |
| Approve / Reject Query Requests | Yes | Yes | Yes (not self) | No | No |
| View & Export Audit Logs | Yes | Yes | Yes | Own only | Yes |
