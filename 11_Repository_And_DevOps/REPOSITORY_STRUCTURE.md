# Repository Structure

```text
dataguard/
├── apps/
│   ├── api/          # FastAPI modular monolith + Alembic + Pytest
│   ├── worker/       # ARQ background worker
│   ├── agent/        # Outbound-only dataguard-agent (Docker)
│   └── web/          # Next.js 15 App Router + TypeScript + Tailwind
├── infra/
│   └── docker/       # Dockerfiles & local Compose configs
├── .github/workflows/# CI/CD pipelines
└── docs/             # DataGuard-Development-Package
```
