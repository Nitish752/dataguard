# DataGuard — Phase 3 SQL Policy & Risk Engine Verification Evidence (`EV-P3-01`)

- **Evidence ID:** `EV-P3-01`
- **Companion Report:** `EV-P3-02` ([PHASE_03_SQL_CORPUS_EVALUATION.md](../SECURITY_REPORTS/PHASE_03_SQL_CORPUS_EVALUATION.md))
- **Phase:** Phase 3 — SQL Policy & Risk Engine (`EPIC-301`, `EPIC-302`, `T-0301`–`T-0303`)
- **Execution Date:** 2026-12-12 (UTC `2026-12-13T05:21Z`)
- **Environment:** Linux sandbox (`Node v22.23.5`, `npm 10.9.9`, `Vitest 3.2.7`, `Vite 6.4.1`, `TypeScript 5.8.2`)
- **Overall Result:** **PASS (100% of Phase 3 & Regression Tests Green — 39/39 Executed Tests Passed, 0 Failed; 7 Live PG 16 Tests from Phase 2 Remain Skipped in AI Studio Sandbox)**

---

## 1. TypeScript Static Type Check (`npm run lint`)
- **Command:** `tsc --noEmit`
- **Exit Code:** `0`
- **Result:** **PASS** (`0` errors, `0` warnings)

## 2. Production Frontend Bundle Build (`npm run build`)
- **Command:** `vite build`
- **Exit Code:** `0`
- **Result:** **PASS** — applet compiled cleanly (`dist/` generated)

## 3. Automated Test Suite (`npx vitest run --reporter=verbose`)
- **Exit Code:** `0`
- **Summary:** **4 test files passed · 1 test file skipped (`tests/pg.rls.test.ts` — Phase 2 live PG daemon absent) · 39 executed tests passed · 7 skipped · 0 failed**
- **Total Duration:** `3.22s`

### 3.1 Phase 3 Adversarial SQL AST & Golden Corpus Suite (`tests/sql.corpus.test.ts` — 6 Test Blocks)
| Test ID(s) | Verification Target | Finding / Task | Result | Duration |
|---|---|---|---|---|
| `SQL-ADV-01`..`03` | Constant-folding, arithmetic (`1+1=2`), negated (`NOT FALSE`, `NOT (1=0)`, `NOT (id != id)`), `IS NOT NULL` on literals, `LIKE '%'`, `OR`-nested, and column self-comparison (`id=id`, `tbl.id=tbl.id`) tautologies block as `CRITICAL`; valid bounded writes (`archived_at IS NOT NULL`, `id=42`) remain `MEDIUM / REQUIRE_APPROVAL` | `FND-007` / `T-0301` | **PASS** | `61ms` |
| `SQL-ADV-04`..`05` | Blocks dangerous PG & MySQL server-side functions (`pg_read_file`, `pg_catalog.pg_read_file`, `pg_ls_dir`, `dblink`, `dblink_exec`, `pg_terminate_backend`, `lo_import`, `lo_export`, `query_to_xml`, `LOAD_FILE`, `INTO OUTFILE`, `INTO DUMPFILE`, `COPY ... PROGRAM`, `COPY ... '/file'`) across direct, schema-qualified, subquery, and `EXPLAIN` forms; safe string literals mentioning function names remain `LOW / ALLOW` | `FND-007` / `T-0301` | **PASS** | `7ms` |
| `SQL-ADV-06`..`07` | PostgreSQL dollar-quoting (`$$...$$`, `$tag$...$tag$`): benign literal with embedded `;` passes as `READ`, PII inside `$pii$...$pii$` is redacted by `normalizeSqlLiterals()`, smuggling after closing `$$` blocks as `MULTI_STATEMENT`, `DO $$ ... $$` blocks as `CRITICAL`, and unterminated `$tag$` fails closed as `UNPARSEABLE` | `FND-007` / `T-0302` | **PASS** | `2ms` |
| `SQL-ADV-08`..`09` | Hardened `SHOW` allowlist (rejects `SHOW FOOBAR BAZ QUX`, allows `SHOW server_version`), recursive CTE analyzer blocks `WITH d AS (DELETE FROM invoices RETURNING *) SELECT * FROM d WHERE id = 1` and tautologies inside CTEs, blocks `CREATE FUNCTION ... SECURITY DEFINER` and MySQL `/*!50000 ... */` executable comments | `FND-007` / `T-0302` | **PASS** | `17ms` |
| `SQL-CORPUS-01` | Verifies `tests/fixtures/sql_golden_corpus.json` contains `265` strictly unique `(dialect, trimmed_sql)` entries (`>= 250` requirement) spanning PostgreSQL and MySQL | `FND-007` / `T-0303` | **PASS** | `1ms` |
| `SQL-CORPUS-02`..`06` | Evaluates all `265` unique queries: **265/265 (100%) accuracy**, **80/80 (100%) CRITICAL recall (`0` missed bypasses)**, **100% CRITICAL precision**, and **0/60 (0%) benign READ false-positive rate** | `FND-007` / `T-0303` | **PASS** | `216ms` |

### 3.2 Full Regression Verification (Zero Regressions)
- `tests/dataguard.security.test.ts` (`16 / 16` PASS)
- `tests/phase1.critical-security.test.ts` (`11 / 11` PASS)
- `tests/phase2.repository.test.ts` (`6 / 6` PASS)

---

## 4. Live Dev Server Runtime API Verification (Port 3000)
After restarting `server.ts` with the hardened Phase 3 engine active, authenticated probes against `POST http://127.0.0.1:3000/api/v1/queries/evaluate` returned:
1. `GET /health` → HTTP `200`, `storage: "sqlite_sandbox"`, `live_agents: 3`
2. `DELETE FROM invoices WHERE 2 > 1` (`postgres`) → HTTP `200`, `CRITICAL / DESTRUCTIVE / BLOCK`
3. `SELECT pg_read_file('/etc/passwd')` (`postgres`) → HTTP `200`, `CRITICAL / DESTRUCTIVE / BLOCK`
4. `SELECT $$hello; world$$ AS msg` (`postgres`) → HTTP `200`, `LOW / READ / ALLOW`
5. `SHOW FOOBAR BAZ QUX` (`postgres`) → HTTP `200`, `UNPARSEABLE / UNPARSEABLE / BLOCK`
6. `SELECT * FROM invoices INTO OUTFILE '/tmp/dump.csv'` (`mysql`) → HTTP `200`, `CRITICAL / DESTRUCTIVE / BLOCK`

---

## 5. Dependency Changes
- **0** packages added or modified in Phase 3.
