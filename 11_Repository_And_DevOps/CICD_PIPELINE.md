# CI/CD Pipeline (GitHub Actions)

- **PR Checks**: `ruff check`, `mypy`, `pytest` (with Postgres 16 + MySQL 8.0 + Redis 7 service containers), `npm run lint`, `tsc --noEmit`, `pip-audit`.
- **Main Branch**: Build & push signed Docker images to GHCR; deploy to Staging.
