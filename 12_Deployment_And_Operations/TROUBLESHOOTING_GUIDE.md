# Troubleshooting Guide

- **Agent `DISCONNECTED`**: Check outbound port 443 egress, clock skew (TLS/JWT), and pairing token expiry (15 min).
- **RLS 0-Row Empty Response**: Verify `app.current_tenant_id` is set inside the active transaction (`SET LOCAL`).
