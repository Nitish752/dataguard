# Configuration Guide

All runtime config is loaded via Pydantic `BaseSettings` from `.env` (never committed):
- `DATABASE_URL` (uses `dataguard_app` non-superuser role)
- `MIGRATION_DATABASE_URL` (used only by Alembic)
- `REDIS_URL`
- `OIDC_JWKS_URL`, `OIDC_ISSUER`, `OIDC_AUDIENCE`
- `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`
- `MASTER_ENCRYPTION_KEY` (32-byte base64 for AES-256-GCM)
