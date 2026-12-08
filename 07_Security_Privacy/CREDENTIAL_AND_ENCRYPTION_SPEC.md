# Credential & Encryption Specification

**Document ID:** SEC-CRED-001

- **Customer DB Credentials**: Remain in customer VPC (`dataguard-agent` env/Vault/AWS Secrets Manager). Never persisted in DataGuard SaaS DB.
- **SaaS Secrets (Slack Webhooks, OIDC Secrets)**: Envelope-encrypted at rest with AES-256-GCM using per-environment KMS/master key.
- **Agent Tokens**: 256-bit CSPRNG tokens; only SHA-256 hash stored in `agents.token_hash`.
