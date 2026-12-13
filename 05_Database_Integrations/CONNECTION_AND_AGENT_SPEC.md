# Outbound Edge Agent (`dataguard-agent`) Specification

**Document ID:** INT-002

- **Deployment**: Single Docker image (`ghcr.io/dataguard/agent:latest`, ~120 MB image, <80 MB runtime RSS).
- **Networking**: Initiates outbound `WSS` (TLS 1.3) connection to `wss://agent.dataguard.io/v1/ws` (configurable for local dev `ws://localhost:8000/api/v1/agent/ws`). Zero inbound ports opened.
- **Credential Resolution**: Target DSNs are resolved **locally** by the agent from environment variables (`DG_TARGET_<NAME>_READ_DSN`, `DG_TARGET_<NAME>_WRITE_DSN`) or AWS Secrets Manager / HashiCorp Vault sidecar. Raw passwords are **never** transmitted to DataGuard Control Plane.
- **Execution Lease**: Control Plane sends a signed execution payload (`request_id`, `target_id`, `role_type [read|write]`, `sql`, `timeout_ms`, `max_rows`, `expires_at`). Agent verifies signature and expiry before executing.
