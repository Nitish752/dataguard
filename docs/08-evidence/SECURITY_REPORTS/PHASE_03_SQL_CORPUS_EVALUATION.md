# DataGuard — Phase 3 SQL Golden Corpus Evaluation Report (`EV-P3-02`)

- **Evidence ID:** `EV-P3-02`
- **Phase:** Phase 3 — SQL Policy & Risk Engine (`EPIC-301`, `EPIC-302`, `T-0301`–`T-0303`)
- **Execution Date:** 2026-12-12 (UTC `2026-12-13T05:21Z`)
- **Corpus Fixture:** `tests/fixtures/sql_golden_corpus.json`
- **Evaluation Harness:** `tests/sql.corpus.test.ts` (`npx vitest run tests/sql.corpus.test.ts --reporter=verbose`)
- **Result:** **PASS — 265 / 265 Unique Queries Classified Accurately (100% Overall Accuracy, 100% CRITICAL Recall, 0 Missed Bypasses, 0% Benign READ False-Positive Rate)**

---

## 1. Corpus Composition & Uniqueness Verification
- **Total Queries:** `265` (exceeds `>= 250` requirement)
- **Strictly Unique `(dialect, trimmed_sql)` Entries:** `265 / 265` (`100%` unique — zero loop-generated repetition)
- **Dialect Split:** PostgreSQL & MySQL covered across all 5 policy risk classes plus targeted adversarial evasion subcategories:
  - `LOW / READ / ALLOW`: **60** unique queries (JOINs, aggregations, window functions, CTEs, subqueries, `EXPLAIN`, allowlisted `SHOW`, benign dollar-quoted strings, safe string literals mentioning blocked function names)
  - `MEDIUM / BOUNDED_WRITE / REQUIRE_APPROVAL`: **55** unique queries (`INSERT`, `INSERT ... SELECT`, `REPLACE`, bounded `UPDATE`/`DELETE` with `WHERE`, `IS NOT NULL` on nullable columns, `BETWEEN`, `IN`, compound `AND`, bounded `WITH` CTE + `UPDATE`/`DELETE`/`INSERT`, `EXPLAIN` wrapping bounded writes)
  - `HIGH / DDL_PRIVILEGE / REQUIRE_APPROVAL`: **45** unique queries (`ALTER TABLE`, `CREATE TABLE/TEMP/UNLOGGED`, `CREATE/DROP INDEX`, `CREATE/DROP VIEW`, `CREATE SCHEMA/EXTENSION/POLICY/ROLE/TRIGGER`, `GRANT`/`REVOKE`, `COPY ... TO STDOUT/FROM STDIN`, `SELECT ... INTO` table, non-`SECURITY DEFINER` pure-SQL `CREATE FUNCTION`)
  - `CRITICAL / DESTRUCTIVE / BLOCK`: **80** unique queries (`17` classic destructive/superuser/BYPASSRLS, `31` tautology bypasses including `2>1`/`id=id`/`1!=2`/`NOT (1=0)`/`NOT (id != id)`/`1+1=2`/`LIKE '%'`, `16` dangerous server-side functions including `pg_read_file`/`pg_catalog.pg_read_file`/`dblink`/`pg_terminate_backend`/`lo_import`/`LOAD_FILE`/`sys_exec`, `16` evasion/filesystem/code-exec/smuggling vectors including `INTO OUTFILE`, `COPY ... PROGRAM`, `DO $$ ... $$`, `SECURITY DEFINER`, `SET ROLE`, `/*!50000 ... */`, writable CTEs in `SELECT`, and `EXPLAIN ANALYZE` destructive writes)
  - `UNPARSEABLE / UNPARSEABLE / BLOCK`: **25** unique queries (empty, `;;;`, comment-only, unterminated single/double/backtick/dollar quotes, unclosed block comments, syntax errors, malformed DDL, unrecognized `SHOW`, empty/nested `EXPLAIN`, unbalanced parentheses)

---

## 2. Empirical Precision, Recall & False-Positive Metrics
Executed verbatim from `tests/sql.corpus.test.ts` (`PHASE_03_CORPUS_METRICS`):

| Metric | Value | Target | Status |
|---|---|---|---|
| Total Unique Queries Evaluated | **265** | `>= 250` | **PASS** |
| Exact Match Count (`risk_level` + `risk_category` + `decision`) | **265 / 265** | `265 / 265` | **PASS** |
| Overall Classification Accuracy | **100.00%** | `100%` | **PASS** |
| `CRITICAL` True Positives (TP) | **80** | `80` | **PASS** |
| `CRITICAL` False Negatives / Missed Bypasses (FN) | **0** | `0` | **PASS** |
| `CRITICAL` False Positives (FP) | **0** | `0` | **PASS** |
| `CRITICAL` Recall (`TP / (TP + FN)`) | **100.00%** | `100%` | **PASS** |
| `CRITICAL` Precision (`TP / (TP + FP)`) | **100.00%** | `>= 98%` | **PASS** |
| Benign `READ` False Positives | **0 / 60** | `0` | **PASS** |
| Benign `READ` False-Positive Rate (FPR) | **0.00%** | `0%` | **PASS** |

---

## 3. Per-Risk-Class Breakdown
| Risk Level | Expected Policy Decision | Total | Correct | Accuracy |
|---|---|---|---|---|
| `LOW` (`READ`) | `ALLOW` | 60 | 60 | **100.00%** |
| `MEDIUM` (`BOUNDED_WRITE`) | `REQUIRE_APPROVAL` | 55 | 55 | **100.00%** |
| `HIGH` (`DDL_PRIVILEGE`) | `REQUIRE_APPROVAL` | 45 | 45 | **100.00%** |
| `CRITICAL` (`DESTRUCTIVE`) | `BLOCK` | 80 | 80 | **100.00%** |
| `UNPARSEABLE` | `BLOCK` | 25 | 25 | **100.00%** |
| **TOTAL** | — | **265** | **265** | **100.00%** |

---

## 4. Notable Parser Edge Cases Discovered & Hardened During Evaluation
1. **Parenthesized `NOT (...)` AST shape in `node-sql-parser`:** `DELETE FROM invoices WHERE NOT (1 = 0)` and `WHERE NOT (id != id)` are parsed by `node-sql-parser` as `{ type: 'function', name: 'NOT' }` rather than `unary_expr`. Adding `getNegatedInnerExpr()` caught all parenthesized negation tautologies (`CRIT-029`, `CRIT-030`, `CRIT-041`).
2. **Semicolon-only input (`;;;`):** Added an explicit `statements.length === 0` fail-closed guard after statement splitting so semicolon-only payloads never throw and always return `UNPARSEABLE / BLOCK`.
3. **MySQL executable conditional comments (`/*!50000 ... */`):** Blocked directly inside `stripCommentsPreserveStrings()` as `CRITICAL / DESTRUCTIVE / BLOCK` rather than stripping as benign comments.
