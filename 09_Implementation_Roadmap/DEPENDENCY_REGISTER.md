# Dependency Register

**Document ID:** RDM-006

- `PHASE-001` depends on `PHASE-000` (DB + CI ready).
- `PHASE-002` & `PHASE-005` depend on `PHASE-001` (tenant context & RBAC).
- `PHASE-003` depends on `PHASE-002` (adapter interface).
- `PHASE-004` depends on `PHASE-003` (agent execution events).
- `PHASE-006` depends on `PHASE-004` + `PHASE-005` (audit + risk engine).
- `PHASE-009` depends on `PHASE-006` + `PHASE-007`.
- `PHASE-010` depends on `PHASE-001` + `PHASE-009` + Stripe test keys.
- `PHASE-013` depends on `PHASE-012` + Owner Gate + Customer Validation (`>=8/15` interviews).
