# Defect Register

| Bug ID | Phase | Severity | Summary | Status | Evidence |
|---|---|---|---|---|---|
| BUG-001 | PHASE-005 | P1 | `node-sql-parser` populates `root.into = { position: null }` on standard `SELECT` queries, causing false-positive `SELECT_INTO` (`HIGH`) elevation on benign read queries. Fixed by checking `Boolean(intoNode && (intoNode.expr || intoNode.position))`. | **RESOLVED** | Caught by `TEST-011`; verified fixed with `npm test` (16/16 passed, 200/200 golden SQL corpus accurate). |
