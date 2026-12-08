# System & Connectivity Diagrams

## 1. Outbound-Only Connectivity & Control Plane Architecture
```mermaid
flowchart LR
    U["Engineer / Approver (Browser / Slack)"] -->|"HTTPS / OIDC"| WEB["Next.js 15 Console"]
    WEB -->|"REST API"| API["FastAPI Control Plane"]
    API -->|"FORCE RLS"| PG["Control Plane PostgreSQL 16"]
    API -->|"Jobs"| REDIS["Redis + ARQ Worker"]
    AGENT["dataguard-agent (Customer VPC)"] -->|"Outbound WSS (TLS 1.3)"| API
    AGENT -->|"Local Read/Write Roles"| CUSTDB["Customer DB (Postgres / MySQL)"]
```

## 2. Query Governance & Approval Sequence
```mermaid
sequenceDiagram
    participant Eng as Engineer
    participant API as FastAPI + sqlglot
    participant App as Approver (Slack/Web)
    participant Agt as dataguard-agent
    participant DB as Target DB
    Eng->>API: Submit SQL + Ticket ID
    API->>API: Deterministic AST Risk Check
    API->>App: Request Approval (WRITE/DDL)
    App-->>API: Approve (15-min single-use lease)
    API->>Agt: Dispatch Signed Lease via WSS
    Agt->>DB: Execute with statement_timeout + write role
    DB-->>Agt: Rows Affected / Result
    Agt-->>API: Telemetry + Outcome
    API->>API: Append SHA-256 Hash-Chained Audit Event
```
