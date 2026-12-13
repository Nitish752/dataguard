# Differentiation Analysis

**Document ID:** STR-004

*Note: Differentiation claims below are grounded in our competitor research (`COMPETITOR_ANALYSIS.md`) and must be validated against customer interviews (`VALIDATION_REGISTER.md`) before commercial launch.*

1. **Statement-Level Governance vs. Session-Level Tunnels**: Teleport and StrongDM stop at "who can open a tunnel for 4 hours." DataGuard parses the SQL AST *before execution* and gates risky statements individually.
2. **Operational Control vs. Read-Only Observability**: pganalyze and Datadog DBM watch queries after they run; DataGuard prevents destructive queries and requires peer approval.
3. **Zero-Credential-Custody Outbound Agent**: Unlike tools that require storing customer root passwords in a third-party cloud vault, DataGuard's agent runs inside the customer VPC and connects outbound via mTLS.
4. **Transparent Mid-Market Pricing**: No $1,000/mo 20-user minimum (StrongDM) and no per-host APM bundle tax (Datadog).
