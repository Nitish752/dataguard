# PHASE 3 — IMPLEMENTATION SPECIFICATION (SQL Policy & Risk Engine)

- **Document Status:** READY FOR OWNER APPROVAL
- **Target Phase:** Phase 3 — SQL Policy & Risk Engine (`EPIC-301`, `EPIC-302`)
- **Date:** 2026-12-12
- **Authorization Required:** `APPROVE PHASE 3`

## 1. Phase Objective
Harden DataGuard's deterministic SQL AST Policy & Risk Engine (`src/server/sqlPolicyEngine.ts`) to close all SQL bypass vectors identified in `FND-007` / `DEF-007` — expanding tautology detection beyond `1=1`/`TRUE`, blocking dangerous PostgreSQL and MySQL server-side functions (`pg_read_file`, `pg_ls_dir`, `dblink`, `pg_terminate_backend`, `lo_import`, `LOAD_FILE`, `INTO OUTFILE`), adding proper PostgreSQL `$tag$...$tag$` dollar-quoting lexical handling, eliminating overly permissive regex DDL/SHOW pre-passes, and building a non-repetitive **250+ unique query golden evaluation corpus** with an automated precision/recall/false-positive report archived in `docs/08-evidence/SECURITY_REPORTS/`.

## 2. Included Epics
- **`EPIC-301`:** Deterministic SQL AST Hardening (`FND-007` / `DEF-007`)
- **`EPIC-302`:** 250+ Query Golden Corpus & Evaluation Metrics (`FND-007`)

## 3. Included Stories
- `STORY-301`: Harden AST `WHERE` tautology evaluation (`2>1`, `id=id`, `1!=2`, `NOT FALSE`, arithmetic/string constant folding, `IS NOT NULL` on literals, `OR`-nested tautologies) and block dangerous server-side functions (`pg_read_file`, `pg_read_binary_file`, `pg_ls_dir`, `pg_stat_file`, `dblink`, `dblink_exec`, `dblink_connect`, `pg_terminate_backend`, `pg_cancel_backend`, `pg_reload_conf`, `pg_rotate_logfile`, `lo_import`, `lo_export`, `lo_unlink`, `query_to_xml`, `LOAD_FILE`, `INTO OUTFILE`, `INTO DUMPFILE`, `COPY ... PROGRAM`).
- `STORY-302`: Support PostgreSQL dollar-quoted strings (`$$...$$`, `$tag$...$tag$`) across comment stripping, statement splitting, literal normalization, and balanced-quote checks; harden `SHOW` / `EXPLAIN` / `DDL` / `WITH` writable-CTE paths so unparseable or smuggled constructs fail closed (`UNPARSEABLE / BLOCK` or `CRITICAL / BLOCK`) instead of slipping past permissive regexes.
- `STORY-303`: Replace repetitive loop-generated test queries with a curated, deduplicated **250+ unique SQL golden corpus** (`tests/fixtures/sql_golden_corpus.json`) covering PostgreSQL & MySQL across `READ`, `BOUNDED_WRITE`, `DDL_PRIVILEGE`, `DESTRUCTIVE`, `UNPARSEABLE`, and adversarial evasion categories, plus a corpus evaluation test suite (`tests/sql.corpus.test.ts`) that prints and archives exact precision, recall, and false-positive metrics.

## 4. Task List
| Task ID | Epic | Title | Priority | Dependencies |
|---|---|---|---|---|
| `T-0301` | `EPIC-301` | Harden AST tautology & dangerous function checks | P1 | Phase 1 & Phase 2 completed, `APPROVE PHASE 3` |
| `T-0302` | `EPIC-301` | Add PG `$$` dollar-quoting & harden CTE/DDL/SHOW AST paths | P1 | `T-0301` |
| `T-0303` | `EPIC-302` | Create 250+ unique SQL golden corpus & precision/recall evaluation report | P1 | `T-0302` |

## 5. Dependencies
- Phase 2 review and explicit owner authorization (`APPROVE PHASE 3`).
- **Zero new npm dependencies required** — builds directly on existing `node-sql-parser` and TypeScript/Vitest toolchain. Zero paid services or external APIs.

## 6. Files Expected to Change
- `src/server/sqlPolicyEngine.ts` — Upgrade `normalizeSqlLiterals()`, `stripCommentsPreserveStrings()`, `splitStatementsOutsideQuotes()`, `hasBalancedParensAndQuotes()`, `isTautologyWhere()`, `collectAstNodes()` (add AST function-call extraction), dangerous function denylist, `DO $$ ... $$` / `COPY ... PROGRAM` blocking, stricter `SHOW` & DDL syntax validation, and recursive CTE/subquery inspection.
- `tests/fixtures/sql_golden_corpus.json` (NEW) — `>=250` distinct, hand-curated SQL test vectors across PostgreSQL and MySQL covering benign reads, bounded writes, schema DDL, destructive ops, tautologies, dangerous functions, dollar-quoting, multi-statement smuggling, writable CTEs, `EXPLAIN ANALYZE` write wrapping, and malformed/unparseable SQL.
- `tests/sql.corpus.test.ts` (NEW) — Automated Vitest suite running all `SQL-ADV-01`..`09` adversarial tests and `SQL-CORPUS-01`..`06` corpus assertions (uniqueness check `>=250`, 100% CRITICAL recall / 0 missed bypasses, precision/recall/false-positive calculation).
- `docs/08-evidence/SECURITY_REPORTS/PHASE_03_SQL_CORPUS_EVALUATION.md` (NEW, generated on completion) — Archived precision/recall/false-positive metrics report.
- `docs/08-evidence/TEST_REPORTS/PHASE_03_SQL_POLICY_VERIFICATION.md` (NEW, generated on completion).
- `docs/05-implementation/PHASE_03/PHASE_COMPLETION_REPORT.md` & `docs/05-implementation/PHASE_04/PHASE_04_IMPLEMENTATION_SPEC.md` (generated on completion).

## 7. Technical Approach
1. **Dollar-Quote-Aware Lexer Utilities (`T-0302`):** Implement a shared PostgreSQL dollar-tag scanner (`matchDollarTag()`) used consistently by `stripCommentsPreserveStrings()`, `splitStatementsOutsideQuotes()`, `normalizeSqlLiterals()`, and `hasBalancedParensAndQuotes()`. Reject unterminated dollar quotes (`fail closed`) and classify anonymous `DO $$ ... $$` blocks as `CRITICAL / BLOCK` (arbitrary server-side code execution).
2. **Recursive Constant-Folding & Identity Tautology Analyzer (`T-0301`):** Upgrade `isTautologyWhere()` to evaluate:
   - Constant numeric/string/boolean comparisons (`2 > 1`, `1 != 2`, `'a' <> 'b'`, `1 + 1 = 2`, `5 >= 5`, `0 < 1`)
   - Column self-comparisons (`id = id`, `users.id = users.id`, `col >= col`, `col LIKE col`)
   - Negated falsehoods (`NOT FALSE`, `NOT (1 = 0)`, `NOT (2 < 1)`)
   - Constant `IS NOT NULL` (`1 IS NOT NULL`, `'x' IS NOT NULL`) and `IN` self-membership (`1 IN (1, 2)`)
   - Logical `OR` (tautology if either side is tautology), `AND` (tautology if both sides are tautology), and parenthesized expressions.
3. **AST + Lexical Dangerous Function Denylist (`T-0301`):** Walk every `function` / `aggr_func` node in the parsed AST (including schema-qualified names like `pg_catalog.pg_read_file(...)` and subqueries/CTEs) and block dangerous filesystem, network/dblink, session-kill, config-reload, and large-object functions (`CRITICAL / DESTRUCTIVE / BLOCK`). Also block `COPY ... PROGRAM`, `INTO OUTFILE`, `INTO DUMPFILE`, and `LOAD_FILE`.
4. **Hardened `SHOW`, `EXPLAIN`, `DDL`, and Writable CTE Paths (`T-0302`):** Replace the permissive `SHOW` regex with an explicit allowlist of safe read-only metadata commands (`SHOW TABLES`, `SHOW DATABASES`, `SHOW COLUMNS ...`, `SHOW INDEX ...`, `SHOW VARIABLES`, `SHOW STATUS`, `SHOW server_version`, `SHOW search_path`, `SHOW transaction_isolation`, `SHOW ALL`, etc.); ensure `EXPLAIN` recursively evaluates nested statements with cycle depth limit (`<=3`); verify DDL statements cannot smuggle dangerous functions or `COPY ... PROGRAM`; fail closed on unparseable SQL with zero silent fallthrough.
5. **250+ Unique Golden Corpus (`T-0303`):** Enforce programmatic deduplication (`Set(normalized_raw_sql).size >= 250`) and compute exact confusion-matrix metrics (Overall Accuracy, CRITICAL Recall, False-Negative Rate on Destructive/Evasion vectors = `0%`, False-Positive Rate on benign READ queries).

## 8. Security Risks During Implementation
- **False Positives on Benign Queries:** Over-aggressive tautology or function detection could accidentally block legitimate `SELECT` analytics or bounded `UPDATE` statements (`WHERE status = 'active' AND id = 42`). Mitigated by testing `>=80` diverse benign `SELECT` and bounded `UPDATE`/`DELETE`/`INSERT` queries inside the 250+ corpus and keeping tautology checks strictly scoped to `UPDATE`/`DELETE` predicates.
- **Parser Quirks (`node-sql-parser`):** Valid PostgreSQL constructs (like `::` casts or `ILIKE`) may produce dialect-specific AST shapes. Mitigated by inspecting exact `node-sql-parser` AST outputs in unit tests and keeping fail-closed behavior whenever syntax cannot be reliably verified.
- **Regressing Existing 33 Tests:** Mitigated by running the entire existing suite (`dataguard.security.test.ts`, `phase1.critical-security.test.ts`, `phase2.repository.test.ts`) alongside the new `sql.corpus.test.ts`.

## 9. Acceptance Criteria
1. All adversarial tautology vectors (`2>1`, `id=id`, `1!=2`, `NOT FALSE`, `1+1=2`, `1 IS NOT NULL`, `a=1 OR 2>1`) on `DELETE`/`UPDATE` classify as `CRITICAL / DESTRUCTIVE / BLOCK` (`SQL-ADV-01`..`03`).
2. All dangerous server-side functions (`pg_read_file`, `pg_catalog.pg_read_file`, `pg_ls_dir`, `dblink`, `pg_terminate_backend`, `lo_import`, `LOAD_FILE`, `INTO OUTFILE`, `COPY ... PROGRAM`, `DO $$ ... $$`) classify as `CRITICAL / BLOCK` (`SQL-ADV-04`, `SQL-ADV-05`).
3. PostgreSQL dollar-quoted payloads (`$$...$$`, `$tag$...$tag$`) are tokenized safely without splitting on embedded semicolons, and unterminated/smuggled dollar quotes fail closed (`SQL-ADV-06`, `SQL-ADV-07`).
4. `SHOW`, `EXPLAIN`, writable CTEs, and DDL paths reject smuggled writes/malformed syntax while allowing legitimate benign reads (`SQL-ADV-08`, `SQL-ADV-09`).
5. `tests/fixtures/sql_golden_corpus.json` contains **>=250 strictly unique** queries across PostgreSQL and MySQL with **0 missed CRITICAL bypasses (100% CRITICAL recall)**, and exact precision/recall/false-positive metrics are archived in `docs/08-evidence/SECURITY_REPORTS/PHASE_03_SQL_CORPUS_EVALUATION.md`.
6. `tsc --noEmit`, `vite build`, and 100% of executed Vitest tests pass (`0` regressions).

## 10. Test Strategy
- Run `npx vitest run --reporter=verbose` covering `tests/sql.corpus.test.ts` (new), `tests/dataguard.security.test.ts`, `tests/phase1.critical-security.test.ts`, and `tests/phase2.repository.test.ts`.
- Run `npm run lint` (`tsc --noEmit`) and `npm run build` (`vite build`).
- Run live API probe against `POST /api/v1/queries/evaluate` on port 3000 to verify hardened engine behavior end-to-end.

## 11. Known Environment Limitations
- **Zero environment blockers for Phase 3:** The deterministic SQL AST Policy Engine and 250+ golden corpus run 100% natively in Node/Vitest inside the AI Studio sandbox, so all Phase 3 tests (`SQL-ADV-01`..`09` and `SQL-CORPUS-01`..`06`) will execute fully with live empirical evidence.

## 12. Estimated Complexity
**Medium** (3 P1 tasks: AST tautology + function-call walker, dollar-quoting tokenizer & DDL/SHOW/CTE hardening, and authoring + verifying a curated 250+ unique query golden corpus with archived evaluation metrics).
