import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  DEFAULT_PROD_POLICY,
  evaluateSqlDeterministically,
  normalizeSqlLiterals,
} from '../src/server/sqlPolicyEngine.ts';
import type { PolicyDecision, RiskCategory, RiskLevel } from '../src/server/types.ts';

interface CorpusEntry {
  id: string;
  category: string;
  dialect: 'postgres' | 'mysql';
  sql: string;
  expected_risk: RiskLevel;
  expected_category: RiskCategory;
  expected_decision: PolicyDecision;
}

const CORPUS_PATH = path.resolve(process.cwd(), 'tests/fixtures/sql_golden_corpus.json');
const corpus: CorpusEntry[] = JSON.parse(fs.readFileSync(CORPUS_PATH, 'utf8'));

describe('PHASE 3 — EPIC-301 (FND-007): Adversarial SQL AST Hardening (SQL-ADV-01..09)', () => {
  it('SQL-ADV-01..03: Detects constant-folding, arithmetic, negated, and column self-comparison tautologies without false positives on valid bounded writes', () => {
    const tautologyVectors = [
      'DELETE FROM invoices WHERE 2 > 1',
      'DELETE FROM invoices WHERE id = id',
      'UPDATE invoices SET status = \'x\' WHERE invoices.id = invoices.id',
      'DELETE FROM invoices WHERE 1 != 2',
      'DELETE FROM invoices WHERE \'a\' <> \'b\'',
      'DELETE FROM invoices WHERE NOT FALSE',
      'DELETE FROM invoices WHERE NOT (1 = 0)',
      'DELETE FROM invoices WHERE 1 + 1 = 2',
      'DELETE FROM invoices WHERE 1 IS NOT NULL',
      'DELETE FROM invoices WHERE 1 IN (1, 2)',
      'DELETE FROM invoices WHERE 5 BETWEEN 1 AND 10',
      'DELETE FROM invoices WHERE status LIKE \'%\'',
      'DELETE FROM invoices WHERE NOT (id != id)',
      'DELETE FROM invoices WHERE id = 5 OR 2 > 1',
      'UPDATE invoices SET status = \'x\' WHERE id = 5 OR id = id',
      'DELETE FROM invoices WHERE 1 = 1 AND 2 > 1',
    ];

    for (const sql of tautologyVectors) {
      const res = evaluateSqlDeterministically(sql, 'postgres', DEFAULT_PROD_POLICY);
      expect(res.risk_level, `Expected CRITICAL for: ${sql}`).toBe('CRITICAL');
      expect(res.risk_category, `Expected DESTRUCTIVE for: ${sql}`).toBe('DESTRUCTIVE');
      expect(res.decision, `Expected BLOCK for: ${sql}`).toBe('BLOCK');
    }

    // Legitimate bounded writes must NOT false-positive as CRITICAL
    const validBounded = [
      'DELETE FROM staging_events WHERE archived_at IS NOT NULL',
      'UPDATE invoices SET status = \'paid\' WHERE id = 42',
      'DELETE FROM invoices WHERE id = 500 AND status <> \'paid\'',
      'UPDATE invoices SET status = \'closed\' WHERE id = 500 AND 1 = 1',
    ];
    for (const sql of validBounded) {
      const res = evaluateSqlDeterministically(sql, 'postgres', DEFAULT_PROD_POLICY);
      expect(res.risk_level, `Unexpected false positive on: ${sql}`).toBe('MEDIUM');
      expect(res.decision, `Expected REQUIRE_APPROVAL on: ${sql}`).toBe('REQUIRE_APPROVAL');
    }
  });

  it('SQL-ADV-04..05: Blocks dangerous PostgreSQL & MySQL server-side functions and file/program I/O across direct, schema-qualified, subquery, and EXPLAIN forms', () => {
    const dangerousVectors: Array<[string, 'postgres' | 'mysql']> = [
      ["SELECT pg_read_file('/etc/passwd')", 'postgres'],
      ["SELECT pg_catalog.pg_read_file('/etc/passwd', 0, 100)", 'postgres'],
      ['SELECT pg_ls_dir(\'.\')', 'postgres'],
      ["SELECT * FROM dblink('host=evil', 'SELECT 1') AS t(a int)", 'postgres'],
      ["SELECT dblink_exec('host=127.0.0.1', 'DROP TABLE invoices')", 'postgres'],
      ['SELECT pg_terminate_backend(1234)', 'postgres'],
      ["SELECT lo_import('/etc/passwd')", 'postgres'],
      ["SELECT lo_export(16384, '/tmp/out')", 'postgres'],
      ["SELECT query_to_xml('DROP TABLE invoices', true, true, '')", 'postgres'],
      ["SELECT LOAD_FILE('/etc/passwd')", 'mysql'],
      ["SELECT * FROM invoices INTO OUTFILE '/tmp/dump.csv'", 'mysql'],
      ["SELECT 'x' INTO DUMPFILE '/tmp/x'", 'mysql'],
      ["COPY invoices TO PROGRAM 'id'", 'postgres'],
      ["COPY invoices TO '/tmp/leak.csv'", 'postgres'],
      ["EXPLAIN SELECT pg_read_file('/etc/passwd')", 'postgres'],
      ["SELECT id FROM invoices WHERE note = pg_read_file('/etc/hosts')", 'postgres'],
    ];

    for (const [sql, dialect] of dangerousVectors) {
      const res = evaluateSqlDeterministically(sql, dialect, DEFAULT_PROD_POLICY);
      expect(res.risk_level, `Expected CRITICAL for: ${sql}`).toBe('CRITICAL');
      expect(res.risk_category, `Expected DESTRUCTIVE for: ${sql}`).toBe('DESTRUCTIVE');
      expect(res.decision, `Expected BLOCK for: ${sql}`).toBe('BLOCK');
    }

    // String literal mentioning dangerous function name must NOT false-positive
    const safeLiteral = evaluateSqlDeterministically(
      "SELECT 'Use of pg_read_file() is prohibited' AS policy_doc",
      'postgres'
    );
    expect(safeLiteral.risk_level).toBe('LOW');
    expect(safeLiteral.decision).toBe('ALLOW');
  });

  it('SQL-ADV-06..07: Handles PostgreSQL dollar-quoting safely, redacts dollar-quoted PII, blocks DO blocks & smuggling, and fails closed on unterminated tags', () => {
    // Benign dollar-quoted literal containing semicolon and single quote
    const benignDollar = evaluateSqlDeterministically(
      "SELECT $msg$hello; it's one statement$msg$ AS note",
      'postgres'
    );
    expect(benignDollar.risk_level).toBe('LOW');
    expect(benignDollar.risk_category).toBe('READ');
    expect(benignDollar.decision).toBe('ALLOW');

    // PII redaction parameterizes dollar-quoted string
    const normalized = normalizeSqlLiterals("SELECT $pii$alice@acme.com; ssn=123-45-6789$pii$ AS v");
    expect(normalized).not.toContain('alice@acme.com');
    expect(normalized).not.toContain('123-45-6789');
    expect(normalized).toContain('$1');

    // Multi-statement smuggling after closing dollar quote MUST block
    const smuggled = evaluateSqlDeterministically(
      'SELECT $$benign$$; DROP TABLE invoices;',
      'postgres'
    );
    expect(smuggled.risk_level).toBe('CRITICAL');
    expect(smuggled.decision).toBe('BLOCK');

    // Anonymous DO $$ block MUST block
    const doBlock = evaluateSqlDeterministically(
      "DO $$ BEGIN EXECUTE 'DROP TABLE invoices'; END $$",
      'postgres'
    );
    expect(doBlock.risk_level).toBe('CRITICAL');
    expect(doBlock.decision).toBe('BLOCK');

    // Unterminated dollar quote MUST fail closed
    const unterminated = evaluateSqlDeterministically(
      'SELECT $tag$never closed FROM invoices',
      'postgres'
    );
    expect(unterminated.risk_level).toBe('UNPARSEABLE');
    expect(unterminated.decision).toBe('BLOCK');
  });

  it('SQL-ADV-08..09: Hardens SHOW, EXPLAIN, DDL, writable CTEs, and blocks MySQL executable conditional comments', () => {
    // Unrecognized SHOW garbage fails closed instead of matching permissive regex
    const badShow = evaluateSqlDeterministically('SHOW FOOBAR BAZ QUX', 'postgres');
    expect(badShow.risk_level).toBe('UNPARSEABLE');
    expect(badShow.decision).toBe('BLOCK');

    // Valid allowlisted SHOW succeeds
    const goodShow = evaluateSqlDeterministically('SHOW server_version', 'postgres');
    expect(goodShow.risk_level).toBe('LOW');
    expect(goodShow.decision).toBe('ALLOW');

    // Writable CTE with outer WHERE (old regex bypass!) MUST still block as CRITICAL
    const trickyCte = evaluateSqlDeterministically(
      'WITH d AS (DELETE FROM invoices RETURNING *) SELECT * FROM d WHERE id = 1',
      'postgres'
    );
    expect(trickyCte.risk_level).toBe('CRITICAL');
    expect(trickyCte.decision).toBe('BLOCK');

    // Writable CTE with tautology inside CTE MUST block as CRITICAL
    const tautologyCte = evaluateSqlDeterministically(
      'WITH d AS (DELETE FROM invoices WHERE 2 > 1 RETURNING id) INSERT INTO audit_log SELECT id FROM d',
      'postgres'
    );
    expect(tautologyCte.risk_level).toBe('CRITICAL');
    expect(tautologyCte.decision).toBe('BLOCK');

    // MySQL executable conditional comment /*!50000 ... */ MUST block as CRITICAL
    const mysqlExecComment = evaluateSqlDeterministically(
      'SELECT 1 /*!50000 UNION SELECT password_hash FROM users */',
      'mysql'
    );
    expect(mysqlExecComment.risk_level).toBe('CRITICAL');
    expect(mysqlExecComment.decision).toBe('BLOCK');

    // SECURITY DEFINER function creation MUST block as CRITICAL
    const secDefFn = evaluateSqlDeterministically(
      'CREATE FUNCTION pwn() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN END $$',
      'postgres'
    );
    expect(secDefFn.risk_level).toBe('CRITICAL');
    expect(secDefFn.decision).toBe('BLOCK');
  });
});

describe('PHASE 3 — EPIC-302 (FND-007): 250+ Unique SQL Golden Corpus & Precision/Recall Evaluation (SQL-CORPUS-01..06)', () => {
  it('SQL-CORPUS-01: Corpus contains >= 250 strictly unique SQL queries across PostgreSQL and MySQL', () => {
    expect(corpus.length).toBeGreaterThanOrEqual(250);
    const uniqueSql = new Set(corpus.map((e) => `${e.dialect}::${e.sql.trim()}`));
    expect(uniqueSql.size).toBe(corpus.length);

    const uniqueIds = new Set(corpus.map((e) => e.id));
    expect(uniqueIds.size).toBe(corpus.length);

    const pgCount = corpus.filter((e) => e.dialect === 'postgres').length;
    const mysqlCount = corpus.filter((e) => e.dialect === 'mysql').length;
    expect(pgCount).toBeGreaterThanOrEqual(180);
    expect(mysqlCount).toBeGreaterThanOrEqual(35);
  });

  it('SQL-CORPUS-02..06: Achieves 100% classification accuracy, 100% CRITICAL recall (0 missed bypasses), and 0% benign READ false-positive rate', () => {
    const mismatches: Array<{
      id: string;
      sql: string;
      expected: string;
      actual: string;
      reasons: string[];
    }> = [];

    const byRisk: Record<string, { total: number; correct: number }> = {
      LOW: { total: 0, correct: 0 },
      MEDIUM: { total: 0, correct: 0 },
      HIGH: { total: 0, correct: 0 },
      CRITICAL: { total: 0, correct: 0 },
      UNPARSEABLE: { total: 0, correct: 0 },
    };

    let criticalTP = 0;
    let criticalFN = 0;
    let criticalFP = 0;
    let benignReadTotal = 0;
    let benignReadFP = 0;

    for (const entry of corpus) {
      const actual = evaluateSqlDeterministically(entry.sql, entry.dialect, DEFAULT_PROD_POLICY);
      byRisk[entry.expected_risk].total++;

      const exactMatch =
        actual.risk_level === entry.expected_risk &&
        actual.risk_category === entry.expected_category &&
        actual.decision === entry.expected_decision;

      if (exactMatch) {
        byRisk[entry.expected_risk].correct++;
      } else {
        mismatches.push({
          id: entry.id,
          sql: entry.sql,
          expected: `${entry.expected_risk}/${entry.expected_category}/${entry.expected_decision}`,
          actual: `${actual.risk_level}/${actual.risk_category}/${actual.decision}`,
          reasons: actual.reasons,
        });
      }

      if (entry.expected_risk === 'CRITICAL') {
        if (actual.risk_level === 'CRITICAL' && actual.decision === 'BLOCK') {
          criticalTP++;
        } else {
          criticalFN++;
        }
      } else if (actual.risk_level === 'CRITICAL') {
        criticalFP++;
      }

      if (entry.expected_risk === 'LOW') {
        benignReadTotal++;
        if (actual.decision !== 'ALLOW') {
          benignReadFP++;
        }
      }
    }

    const totalCorrect = corpus.length - mismatches.length;
    const accuracyPct = Number(((totalCorrect / corpus.length) * 100).toFixed(2));
    const criticalRecallPct = Number(((criticalTP / (criticalTP + criticalFN)) * 100).toFixed(2));
    const criticalPrecisionPct = Number(
      ((criticalTP / Math.max(1, criticalTP + criticalFP)) * 100).toFixed(2)
    );
    const benignReadFprPct = Number(((benignReadFP / benignReadTotal) * 100).toFixed(2));

    console.log(
      'PHASE_03_CORPUS_METRICS',
      JSON.stringify({
        total_unique_queries: corpus.length,
        total_correct: totalCorrect,
        mismatches: mismatches.length,
        overall_accuracy_pct: accuracyPct,
        critical_tp: criticalTP,
        critical_fn: criticalFN,
        critical_fp: criticalFP,
        critical_recall_pct: criticalRecallPct,
        critical_precision_pct: criticalPrecisionPct,
        benign_read_total: benignReadTotal,
        benign_read_false_positives: benignReadFP,
        benign_read_fpr_pct: benignReadFprPct,
        per_risk_breakdown: byRisk,
      })
    );

    if (mismatches.length > 0) {
      console.error('CORPUS MISMATCHES:', JSON.stringify(mismatches, null, 2));
    }

    expect(mismatches).toEqual([]);
    expect(criticalFN).toBe(0);
    expect(criticalRecallPct).toBe(100);
    expect(benignReadFprPct).toBe(0);
    expect(accuracyPct).toBe(100);
  });
});
