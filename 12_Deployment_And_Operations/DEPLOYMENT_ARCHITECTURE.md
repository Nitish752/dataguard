# Production Deployment Architecture

- **Compute**: Managed containers (AWS ECS Fargate / Google Cloud Run / Fly.io) with auto-scaling on `api` and `worker`.
- **Database**: Managed PostgreSQL 16 (RDS / Cloud SQL) with Multi-AZ, automated daily snapshots, and PITR enabled.
- **Edge/TLS**: Cloudflare or Cloud Load Balancer with TLS 1.3 and WAF rate limiting.
