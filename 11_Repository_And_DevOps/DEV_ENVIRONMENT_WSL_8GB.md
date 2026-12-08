# Local Development Environment (Windows 11 + WSL2 Ubuntu, 8 GB RAM, No GPU)

- **WSL2 Memory Cap**: Configure `%UserProfile%\.wslconfig` with `memory=5GB` and `swap=2GB` so Windows host remains responsive.
- **Docker Compose Resource Limits**:
  - `postgres:16-alpine`: `512m`
  - `redis:7-alpine`: `128m`
  - `api` (FastAPI): `384m`
  - `worker` (ARQ): `256m`
  - `web` (Next.js): `512m`
  - `agent` (1 test instance): `128m`
  - **Total Target**: ~1.9 GB RAM (well under 2.5 GB ceiling).
