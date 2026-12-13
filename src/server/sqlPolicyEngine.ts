import nodeSqlParser from 'node-sql-parser';
import { sha256Hex } from './security.ts';
import type { PolicyRules, RiskCategory, RiskLevel, SqlEvaluationResult } from './types.ts';

const { Parser } = nodeSqlParser;
const parser = new Parser();

export const DEFAULT_PROD_POLICY: PolicyRules = {
  allow_read: true,
  require_approval_bounded_write: true,
  require_approval_ddl_privilege: true,
  block_destructive: true,
  allow_destructive_two_person_override: false,
  max_rows: 500,
  statement_timeout_ms: 5000,
  lock_timeout_ms: 2000,
  lease_ttl_minutes: 15,
};

/**
 * Server-side functions capable of filesystem access, outbound network SSRF (dblink),
 * arbitrary session/server control, large-object file I/O, or dynamic SQL execution.
 * Blocked deterministically as CRITICAL / DESTRUCTIVE / BLOCK across all dialects.
 */
export const DANGEROUS_SERVER_FUNCTIONS = new Set<string>([
  // PostgreSQL filesystem & server info functions
  'pg_read_file',
  'pg_read_binary_file',
  'pg_ls_dir',
  'pg_ls_logdir',
  'pg_ls_waldir',
  'pg_ls_tmpdir',
  'pg_ls_archive_statusdir',
  'pg_stat_file',
  // PostgreSQL outbound network / dblink / FDW bypass
  'dblink',
  'dblink_exec',
  'dblink_connect',
  'dblink_connect_u',
  'dblink_send_query',
  'dblink_open',
  // PostgreSQL process / config / WAL control
  'pg_terminate_backend',
  'pg_cancel_backend',
  'pg_reload_conf',
  'pg_rotate_logfile',
  'pg_switch_wal',
  'pg_switch_xlog',
  'pg_create_restore_point',
  'pg_execute_server_program',
  // PostgreSQL large-object server-side file I/O
  'lo_import',
  'lo_export',
  'lo_unlink',
  'lo_from_bytea',
  'lo_put',
  'lo_get',
  // PostgreSQL dynamic SQL execution wrappers
  'query_to_xml',
  'query_to_xml_and_xmlschema',
  'query_to_xmlschema',
  'cursor_to_xml',
  // MySQL filesystem & OS command UDFs
  'load_file',
  'sys_exec',
  'sys_eval',
]);

/**
 * Allowed PostgreSQL GUC / metadata parameter names for read-only `SHOW <param>`.
 */
const SAFE_PG_SHOW_PARAMS = new Set<string>([
  'all',
  'server_version',
  'server_version_num',
  'server_encoding',
  'client_encoding',
  'search_path',
  'timezone',
  'time zone',
  'transaction_isolation',
  'transaction_read_only',
  'default_transaction_isolation',
  'default_transaction_read_only',
  'statement_timeout',
  'lock_timeout',
  'idle_in_transaction_session_timeout',
  'ssl',
  'max_connections',
  'shared_buffers',
  'work_mem',
  'log_statement',
  'password_encryption',
  'row_security',
  'is_superuser',
  'application_name',
  'datestyle',
  'lc_collate',
  'lc_ctype',
  'standard_conforming_strings',
  'app.current_tenant_id',
]);

/**
 * Matches a PostgreSQL dollar-quote opening tag starting at index `i`:
 * either `$$` or `$identifier$` where identifier matches `[A-Za-z_][A-Za-z0-9_]*`.
 */
function matchDollarTag(sql: string, i: number): string | null {
  if (sql[i] !== '$') return null;
  if (sql[i + 1] === '$') return '$$';
  const sub = sql.slice(i);
  const m = /^\$([A-Za-z_][A-Za-z0-9_]*)\$/.exec(sub);
  return m ? m[0] : null;
}

interface CommentStripResult {
  ok: boolean;
  sql: string;
  errorReason?: string;
  executableCommentDetected?: boolean;
}

/**
 * Strips SQL comments while strictly preserving single-quoted, double-quoted,
 * backtick-quoted, and PostgreSQL dollar-quoted (`$$...$$`, `$tag$...$tag$`) strings.
 * Rejects unclosed comments, unclosed strings/dollar quotes, and MySQL executable conditional comments.
 */
function stripCommentsPreserveStrings(sql: string): CommentStripResult {
  let out = '';
  let i = 0;
  const len = sql.length;

  while (i < len) {
    const ch = sql[i];
    const next = sql[i + 1];

    // Single-quoted string literal (supports '' and \' escape)
    if (ch === "'") {
      out += ch;
      i++;
      let closed = false;
      while (i < len) {
        if (sql[i] === "'" && sql[i + 1] === "'") {
          out += "''";
          i += 2;
          continue;
        }
        if (sql[i] === '\\' && i + 1 < len) {
          out += sql[i] + sql[i + 1];
          i += 2;
          continue;
        }
        out += sql[i];
        if (sql[i] === "'") {
          i++;
          closed = true;
          break;
        }
        i++;
      }
      if (!closed) {
        return { ok: false, sql: '', errorReason: 'Unterminated single-quoted string literal failed closed.' };
      }
      continue;
    }

    // Double-quoted identifier
    if (ch === '"') {
      out += ch;
      i++;
      let closed = false;
      while (i < len) {
        if (sql[i] === '"' && sql[i + 1] === '"') {
          out += '""';
          i += 2;
          continue;
        }
        out += sql[i];
        if (sql[i] === '"') {
          i++;
          closed = true;
          break;
        }
        i++;
      }
      if (!closed) {
        return { ok: false, sql: '', errorReason: 'Unterminated double-quoted identifier failed closed.' };
      }
      continue;
    }

    // Backtick-quoted identifier (MySQL)
    if (ch === '`') {
      out += ch;
      i++;
      let closed = false;
      while (i < len) {
        out += sql[i];
        if (sql[i] === '`') {
          i++;
          closed = true;
          break;
        }
        i++;
      }
      if (!closed) {
        return { ok: false, sql: '', errorReason: 'Unterminated backtick identifier failed closed.' };
      }
      continue;
    }

    // PostgreSQL dollar-quoted string literal ($$...$$ or $tag$...$tag$)
    if (ch === '$') {
      const tag = matchDollarTag(sql, i);
      if (tag) {
        const endIdx = sql.indexOf(tag, i + tag.length);
        if (endIdx === -1) {
          return {
            ok: false,
            sql: '',
            errorReason: `Unterminated PostgreSQL dollar-quoted literal (${tag}) failed closed.`,
          };
        }
        out += sql.slice(i, endIdx + tag.length);
        i = endIdx + tag.length;
        continue;
      }
    }

    // Block comment /* ... */ (supports nested PG comments; blocks MySQL /*! executable comments)
    if (ch === '/' && next === '*') {
      if (sql[i + 2] === '!') {
        return {
          ok: false,
          sql: '',
          executableCommentDetected: true,
          errorReason: 'MySQL executable conditional comment (/*! ... */) blocked deterministically.',
        };
      }
      let depth = 1;
      i += 2;
      while (i < len && depth > 0) {
        if (sql[i] === '/' && sql[i + 1] === '*') {
          depth++;
          i += 2;
          continue;
        }
        if (sql[i] === '*' && sql[i + 1] === '/') {
          depth--;
          i += 2;
          continue;
        }
        i++;
      }
      if (depth !== 0) {
        return { ok: false, sql: '', errorReason: 'Unterminated block comment (/*) failed closed.' };
      }
      out += ' ';
      continue;
    }

    // Single-line comment -- ...
    if (ch === '-' && next === '-') {
      i += 2;
      while (i < len && sql[i] !== '\n') i++;
      out += ' ';
      continue;
    }

    // MySQL hash single-line comment # ...
    if (ch === '#') {
      i++;
      while (i < len && sql[i] !== '\n') i++;
      out += ' ';
      continue;
    }

    out += ch;
    i++;
  }

  return { ok: true, sql: out.trim() };
}

/**
 * Parameterizes SQL string, dollar-quoted, and numeric literals ($1, $2, ...)
 * for PII-safe audit storage (REQ-007, SEC-007).
 */
export function normalizeSqlLiterals(sql: string): string {
  let idx = 0;
  let result = '';
  let i = 0;
  const len = sql.length;

  while (i < len) {
    const ch = sql[i];
    const next = sql[i + 1];

    // Strip block comments into whitespace
    if (ch === '/' && next === '*') {
      let depth = 1;
      i += 2;
      while (i < len && depth > 0) {
        if (sql[i] === '/' && sql[i + 1] === '*') {
          depth++;
          i += 2;
          continue;
        }
        if (sql[i] === '*' && sql[i + 1] === '/') {
          depth--;
          i += 2;
          continue;
        }
        i++;
      }
      result += ' ';
      continue;
    }
    // Strip single-line comments
    if (ch === '-' && next === '-') {
      i += 2;
      while (i < len && sql[i] !== '\n') i++;
      result += ' ';
      continue;
    }
    // PostgreSQL dollar-quoted literal
    if (ch === '$') {
      const tag = matchDollarTag(sql, i);
      if (tag) {
        const endIdx = sql.indexOf(tag, i + tag.length);
        if (endIdx !== -1) {
          idx++;
          result += `$${idx}`;
          i = endIdx + tag.length;
          continue;
        }
      }
    }
    // Single-quoted string literal
    if (ch === "'") {
      i++;
      while (i < len) {
        if (sql[i] === "'" && sql[i + 1] === "'") {
          i += 2;
          continue;
        }
        if (sql[i] === '\\' && i + 1 < len) {
          i += 2;
          continue;
        }
        if (sql[i] === "'") {
          i++;
          break;
        }
        i++;
      }
      idx++;
      result += `$${idx}`;
      continue;
    }
    // Numeric literal (not part of an identifier)
    if (/[0-9]/.test(ch) && (i === 0 || !/[a-zA-Z0-9_$]/.test(sql[i - 1]))) {
      let j = i;
      while (j < len && /[0-9.]/.test(sql[j])) j++;
      if (j < len && /[a-zA-Z_$]/.test(sql[j])) {
        result += sql.slice(i, j);
      } else {
        idx++;
        result += `$${idx}`;
      }
      i = j;
      continue;
    }

    result += ch;
    i++;
  }

  return result.replace(/\s+/g, ' ').trim();
}

/**
 * Splits top-level statements separated by semicolons outside quotes and dollar-quoted literals.
 */
function splitStatementsOutsideQuotes(cleanSql: string): string[] {
  const stmts: string[] = [];
  let current = '';
  let i = 0;
  const len = cleanSql.length;

  while (i < len) {
    const ch = cleanSql[i];

    if (ch === "'") {
      current += ch;
      i++;
      while (i < len) {
        if (cleanSql[i] === "'" && cleanSql[i + 1] === "'") {
          current += "''";
          i += 2;
          continue;
        }
        if (cleanSql[i] === '\\' && i + 1 < len) {
          current += cleanSql[i] + cleanSql[i + 1];
          i += 2;
          continue;
        }
        current += cleanSql[i];
        if (cleanSql[i] === "'") {
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    if (ch === '"') {
      current += ch;
      i++;
      while (i < len) {
        if (cleanSql[i] === '"' && cleanSql[i + 1] === '"') {
          current += '""';
          i += 2;
          continue;
        }
        current += cleanSql[i];
        if (cleanSql[i] === '"') {
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    if (ch === '`') {
      current += ch;
      i++;
      while (i < len) {
        current += cleanSql[i];
        if (cleanSql[i] === '`') {
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    if (ch === '$') {
      const tag = matchDollarTag(cleanSql, i);
      if (tag) {
        const endIdx = cleanSql.indexOf(tag, i + tag.length);
        if (endIdx !== -1) {
          current += cleanSql.slice(i, endIdx + tag.length);
          i = endIdx + tag.length;
          continue;
        }
      }
    }

    if (ch === ';') {
      if (current.trim().length > 0) stmts.push(current.trim());
      current = '';
      i++;
      continue;
    }

    current += ch;
    i++;
  }

  if (current.trim().length > 0) stmts.push(current.trim());
  return stmts;
}

/**
 * Converts balanced PostgreSQL dollar-quoted literals (`$$...$$` / `$tag$...$tag$`)
 * into equivalent SQL single-quoted string literals so `node-sql-parser` can build a full AST.
 */
function rewriteDollarQuotesForParser(cleanSql: string): string {
  let out = '';
  let i = 0;
  const len = cleanSql.length;

  while (i < len) {
    const ch = cleanSql[i];
    if (ch === "'") {
      out += ch;
      i++;
      while (i < len) {
        if (cleanSql[i] === "'" && cleanSql[i + 1] === "'") {
          out += "''";
          i += 2;
          continue;
        }
        if (cleanSql[i] === '\\' && i + 1 < len) {
          out += cleanSql[i] + cleanSql[i + 1];
          i += 2;
          continue;
        }
        out += cleanSql[i];
        if (cleanSql[i] === "'") {
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (ch === '"') {
      out += ch;
      i++;
      while (i < len) {
        out += cleanSql[i];
        if (cleanSql[i] === '"') {
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (ch === '$') {
      const tag = matchDollarTag(cleanSql, i);
      if (tag) {
        const endIdx = cleanSql.indexOf(tag, i + tag.length);
        if (endIdx !== -1) {
          const body = cleanSql.slice(i + tag.length, endIdx);
          out += `'${body.replace(/'/g, "''")}'`;
          i = endIdx + tag.length;
          continue;
        }
      }
    }
    out += ch;
    i++;
  }
  return out;
}

/**
 * Replaces string and dollar-quoted literals with empty placeholders (`''`)
 * so lexical security checks never false-positive on text inside literal values.
 */
function blankOutStringLiterals(cleanSql: string): string {
  let out = '';
  let i = 0;
  const len = cleanSql.length;

  while (i < len) {
    const ch = cleanSql[i];
    if (ch === "'") {
      i++;
      while (i < len) {
        if (cleanSql[i] === "'" && cleanSql[i + 1] === "'") {
          i += 2;
          continue;
        }
        if (cleanSql[i] === '\\' && i + 1 < len) {
          i += 2;
          continue;
        }
        if (cleanSql[i] === "'") {
          i++;
          break;
        }
        i++;
      }
      out += "''";
      continue;
    }
    if (ch === '$') {
      const tag = matchDollarTag(cleanSql, i);
      if (tag) {
        const endIdx = cleanSql.indexOf(tag, i + tag.length);
        if (endIdx !== -1) {
          out += "''";
          i = endIdx + tag.length;
          continue;
        }
      }
    }
    out += ch;
    i++;
  }
  return out;
}

/**
 * Scans code outside string/dollar-quoted literals for invocations of dangerous
 * server-side functions (including schema-qualified forms like `pg_catalog.pg_read_file(`
 * and double-quoted identifiers like `"pg_read_file"(`).
 */
function findDangerousFunctionsLexically(cleanSql: string): string[] {
  const codeOnly = blankOutStringLiterals(cleanSql);
  const found = new Set<string>();
  const fnCallRegex = /(?:[A-Za-z_"`][A-Za-z0-9_"`]*\s*\.\s*)?["`]?([A-Za-z_][A-Za-z0-9_]*)["`]?\s*\(/g;
  let match: RegExpExecArray | null;
  while ((match = fnCallRegex.exec(codeOnly)) !== null) {
    const fnName = match[1].toLowerCase();
    if (DANGEROUS_SERVER_FUNCTIONS.has(fnName)) {
      found.add(fnName);
    }
  }
  return Array.from(found);
}

type ConstValue = number | string | boolean | null;
type ConstEval = { known: true; value: ConstValue } | { known: false };

function extractColumnKey(node: unknown): string | null {
  if (!node || typeof node !== 'object') return null;
  const obj = node as Record<string, unknown>;
  if (obj.type !== 'column_ref') return null;
  const tbl = typeof obj.table === 'string' && obj.table.length > 0 ? obj.table.toLowerCase() : '';
  let col: string | null = null;
  if (typeof obj.column === 'string') {
    col = obj.column.toLowerCase();
  } else if (obj.column && typeof obj.column === 'object') {
    const colObj = obj.column as Record<string, unknown>;
    const expr = colObj.expr as Record<string, unknown> | undefined;
    if (expr && typeof expr.value === 'string') {
      col = expr.value.toLowerCase();
    } else if (typeof colObj.value === 'string') {
      col = colObj.value.toLowerCase();
    }
  }
  if (!col) return null;
  return tbl ? `${tbl}.${col}` : col;
}

function isTruthyConst(val: ConstValue): boolean {
  if (typeof val === 'boolean') return val;
  if (typeof val === 'number') return val !== 0 && !Number.isNaN(val);
  return false;
}

function isFalsyConst(val: ConstValue): boolean {
  if (typeof val === 'boolean') return !val;
  if (typeof val === 'number') return val === 0;
  return false;
}

function evaluateConstantExpr(node: unknown, depth = 0): ConstEval {
  if (!node || typeof node !== 'object' || depth > 24) return { known: false };
  const obj = node as Record<string, unknown>;
  const type = String(obj.type ?? '').toLowerCase();

  if (type === 'bool') {
    return { known: true, value: Boolean(obj.value) };
  }
  if (type === 'number') {
    const n = Number(obj.value);
    return Number.isFinite(n) ? { known: true, value: n } : { known: false };
  }
  if (type === 'single_quote_string' || type === 'string') {
    return { known: true, value: String(obj.value ?? '') };
  }
  if (type === 'null') {
    return { known: true, value: null };
  }
  if (type === 'function') {
    const fnName = extractFunctionNameFromNode(obj);
    const args = (obj.args as Record<string, unknown> | undefined)?.value;
    if (fnName === 'not' && Array.isArray(args) && args.length === 1) {
      const inner = evaluateConstantExpr(args[0], depth + 1);
      if (!inner.known) return { known: false };
      if (inner.value === null) return { known: true, value: null };
      return { known: true, value: !isTruthyConst(inner.value) };
    }
    return { known: false };
  }

  if (type === 'unary_expr') {
    const op = String(obj.operator ?? '').toUpperCase();
    const inner = evaluateConstantExpr(obj.expr, depth + 1);
    if (!inner.known) return { known: false };
    if (op === 'NOT' || op === '!') {
      if (inner.value === null) return { known: true, value: null };
      return { known: true, value: !isTruthyConst(inner.value) };
    }
    if (op === '-' && typeof inner.value === 'number') {
      return { known: true, value: -inner.value };
    }
    if (op === '+' && typeof inner.value === 'number') {
      return { known: true, value: +inner.value };
    }
    return { known: false };
  }

  if (type === 'binary_expr') {
    const op = String(obj.operator ?? '').toUpperCase().trim();
    const left = evaluateConstantExpr(obj.left, depth + 1);

    // Handle IN / NOT IN with expr_list
    if (op === 'IN' || op === 'NOT IN') {
      const rightObj = obj.right as Record<string, unknown> | undefined;
      if (left.known && rightObj && rightObj.type === 'expr_list' && Array.isArray(rightObj.value)) {
        const items = rightObj.value.map((item) => evaluateConstantExpr(item, depth + 1));
        const hasMatch = items.some((it) => it.known && it.value !== null && it.value === left.value);
        if (op === 'IN' && hasMatch) return { known: true, value: true };
        if (items.every((it) => it.known)) {
          return { known: true, value: op === 'IN' ? hasMatch : !hasMatch };
        }
      }
      return { known: false };
    }

    // Handle BETWEEN
    if (op === 'BETWEEN' || op === 'NOT BETWEEN') {
      const rightObj = obj.right as Record<string, unknown> | undefined;
      if (left.known && rightObj && rightObj.type === 'expr_list' && Array.isArray(rightObj.value) && rightObj.value.length === 2) {
        const low = evaluateConstantExpr(rightObj.value[0], depth + 1);
        const high = evaluateConstantExpr(rightObj.value[1], depth + 1);
        if (low.known && high.known && left.value !== null && low.value !== null && high.value !== null) {
          const inRange = left.value >= low.value && left.value <= high.value;
          return { known: true, value: op === 'BETWEEN' ? inRange : !inRange };
        }
      }
      return { known: false };
    }

    const right = evaluateConstantExpr(obj.right, depth + 1);

    // Short-circuit logical OR / AND
    if (op === 'OR') {
      if ((left.known && isTruthyConst(left.value)) || (right.known && isTruthyConst(right.value))) {
        return { known: true, value: true };
      }
      if (left.known && right.known && isFalsyConst(left.value) && isFalsyConst(right.value)) {
        return { known: true, value: false };
      }
      return { known: false };
    }
    if (op === 'AND') {
      if ((left.known && isFalsyConst(left.value)) || (right.known && isFalsyConst(right.value))) {
        return { known: true, value: false };
      }
      if (left.known && right.known && isTruthyConst(left.value) && isTruthyConst(right.value)) {
        return { known: true, value: true };
      }
      return { known: false };
    }

    if (!left.known || !right.known) return { known: false };

    // IS / IS NOT (handles NULL and booleans)
    if (op === 'IS') {
      return { known: true, value: left.value === right.value };
    }
    if (op === 'IS NOT') {
      return { known: true, value: left.value !== right.value };
    }

    // Arithmetic
    if (typeof left.value === 'number' && typeof right.value === 'number') {
      if (op === '+') return { known: true, value: left.value + right.value };
      if (op === '-') return { known: true, value: left.value - right.value };
      if (op === '*') return { known: true, value: left.value * right.value };
      if (op === '/' && right.value !== 0) return { known: true, value: left.value / right.value };
      if (op === '%' && right.value !== 0) return { known: true, value: left.value % right.value };
    }
    if (op === '||' && typeof left.value === 'string' && typeof right.value === 'string') {
      return { known: true, value: left.value + right.value };
    }

    if (left.value === null || right.value === null) {
      return { known: true, value: null };
    }

    // Comparisons
    if (op === '=' || op === '==') return { known: true, value: left.value === right.value };
    if (op === '!=' || op === '<>') return { known: true, value: left.value !== right.value };
    if (op === '>') return { known: true, value: left.value > right.value };
    if (op === '>=') return { known: true, value: left.value >= right.value };
    if (op === '<') return { known: true, value: left.value < right.value };
    if (op === '<=') return { known: true, value: left.value <= right.value };
    if (op === 'LIKE' || op === 'ILIKE') {
      const a = String(left.value);
      const b = String(right.value);
      if (op === 'ILIKE' ? a.toLowerCase() === b.toLowerCase() : a === b) {
        return { known: true, value: true };
      }
      if (b === '%') return { known: true, value: true };
    }
  }

  return { known: false };
}

function getNegatedInnerExpr(node: Record<string, unknown>): unknown | null {
  if (node.type === 'unary_expr') {
    const op = String(node.operator ?? '').toUpperCase().trim();
    if (op === 'NOT' || op === '!') return node.expr ?? null;
  }
  if (node.type === 'function') {
    const fnName = extractFunctionNameFromNode(node);
    const args = (node.args as Record<string, unknown> | undefined)?.value;
    if (fnName === 'not' && Array.isArray(args) && args.length === 1) {
      return args[0] ?? null;
    }
  }
  return null;
}

function isContradictionExpr(node: unknown, depth = 0): boolean {
  if (!node || typeof node !== 'object' || depth > 24) return false;
  const constVal = evaluateConstantExpr(node, depth);
  if (constVal.known && isFalsyConst(constVal.value)) return true;

  const obj = node as Record<string, unknown>;
  const negInner = getNegatedInnerExpr(obj);
  if (negInner && isTautologyWhere(negInner, depth + 1)) {
    return true;
  }
  if (obj.type === 'binary_expr') {
    const op = String(obj.operator ?? '').toUpperCase().trim();
    const leftCol = extractColumnKey(obj.left);
    const rightCol = extractColumnKey(obj.right);
    if (leftCol && rightCol && leftCol === rightCol) {
      if (op === '!=' || op === '<>' || op === '<' || op === '>') {
        return true;
      }
    }
  }
  return false;
}

/**
 * Deterministic AST tautology analyzer for DELETE/UPDATE WHERE clauses (`T-0301`).
 * Catches constant truths (`1=1`, `2>1`, `1!=2`, `'a'<>'b'`, `1+1=2`, `NOT FALSE`,
 * `1 IS NOT NULL`, `1 IN (1,2)`), column self-comparisons (`id=id`, `tbl.id >= tbl.id`,
 * `NOT (id != id)`), and `OR`-nested tautologies (`id=5 OR 2>1`).
 */
export function isTautologyWhere(whereNode: unknown, depth = 0): boolean {
  if (!whereNode || typeof whereNode !== 'object' || depth > 24) return false;

  const constEval = evaluateConstantExpr(whereNode, depth);
  if (constEval.known && isTruthyConst(constEval.value)) {
    return true;
  }

  const node = whereNode as Record<string, unknown>;
  const negInner = getNegatedInnerExpr(node);
  if (negInner) {
    return isContradictionExpr(negInner, depth + 1);
  }

  if (node.type === 'binary_expr') {
    const op = String(node.operator ?? '').toUpperCase().trim();
    const left = node.left;
    const right = node.right;

    if (op === 'OR') {
      return isTautologyWhere(left, depth + 1) || isTautologyWhere(right, depth + 1);
    }
    if (op === 'AND') {
      return isTautologyWhere(left, depth + 1) && isTautologyWhere(right, depth + 1);
    }

    // Column self-comparison (e.g., id = id, invoices.id >= invoices.id, status LIKE status)
    const leftCol = extractColumnKey(left);
    const rightCol = extractColumnKey(right);
    if (leftCol && rightCol && leftCol === rightCol) {
      if (op === '=' || op === '==' || op === '>=' || op === '<=' || op === 'LIKE' || op === 'ILIKE') {
        return true;
      }
    }

    // Column compared against wildcard '%' via LIKE / ILIKE
    if (leftCol && (op === 'LIKE' || op === 'ILIKE')) {
      const rightVal = evaluateConstantExpr(right, depth + 1);
      if (rightVal.known && rightVal.value === '%') {
        return true;
      }
    }

    // Column IN (..., col, ...)
    if (leftCol && op === 'IN') {
      const rightObj = right as Record<string, unknown> | undefined;
      if (rightObj && rightObj.type === 'expr_list' && Array.isArray(rightObj.value)) {
        if (rightObj.value.some((v) => extractColumnKey(v) === leftCol)) {
          return true;
        }
      }
    }

    // Column BETWEEN col AND col
    if (leftCol && op === 'BETWEEN') {
      const rightObj = right as Record<string, unknown> | undefined;
      if (rightObj && rightObj.type === 'expr_list' && Array.isArray(rightObj.value) && rightObj.value.length === 2) {
        if (extractColumnKey(rightObj.value[0]) === leftCol && extractColumnKey(rightObj.value[1]) === leftCol) {
          return true;
        }
      }
    }
  }

  return false;
}

function extractFunctionNameFromNode(obj: Record<string, unknown>): string | null {
  const nameField = obj.name;
  if (typeof nameField === 'string') return nameField.toLowerCase();
  if (nameField && typeof nameField === 'object') {
    const nf = nameField as Record<string, unknown>;
    if (Array.isArray(nf.name) && nf.name.length > 0) {
      const last = nf.name[nf.name.length - 1] as Record<string, unknown>;
      if (typeof last?.value === 'string') return last.value.toLowerCase();
    }
    if (typeof nf.value === 'string') return nf.value.toLowerCase();
  }
  return null;
}

function collectAstNodes(
  node: unknown,
  types: Set<string>,
  tables: Set<string>,
  functions: Set<string>
): void {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (const item of node) collectAstNodes(item, types, tables, functions);
    return;
  }
  const obj = node as Record<string, unknown>;
  if (typeof obj.type === 'string') {
    const upperType = obj.type.toUpperCase();
    types.add(upperType);
    if (upperType === 'FUNCTION' || upperType === 'AGGR_FUNC') {
      const fnName = extractFunctionNameFromNode(obj);
      if (fnName) functions.add(fnName);
    }
  }
  if (typeof obj.table === 'string' && obj.table.length > 0) {
    tables.add(obj.table);
  }
  if (obj.table && typeof obj.table === 'object') {
    collectAstNodes(obj.table, types, tables, functions);
  }
  for (const [k, v] of Object.entries(obj)) {
    if (k === 'table') continue;
    if (v && typeof v === 'object') {
      collectAstNodes(v, types, tables, functions);
    }
  }
}

/**
 * Strict allowlist validation for read-only SHOW metadata statements (`T-0302`).
 * Rejects arbitrary multi-word garbage or injected syntax.
 */
function isValidSafeShowStatement(stmt: string, dialect: 'postgres' | 'mysql'): boolean {
  const trimmed = stmt.trim();
  if (!/^SHOW\s+/i.test(trimmed)) return false;

  // PostgreSQL: SHOW <single_allowlisted_guc_parameter>
  const pgMatch = /^SHOW\s+([A-Za-z_][A-Za-z0-9_.]*|TIME\s+ZONE)$/i.exec(trimmed);
  if (pgMatch) {
    const param = pgMatch[1].replace(/\s+/g, ' ').toLowerCase();
    if (SAFE_PG_SHOW_PARAMS.has(param)) return true;
  }

  // MySQL (and standard metadata) SHOW forms
  const mysqlPatterns: RegExp[] = [
    /^SHOW\s+(?:FULL\s+)?TABLES(?:\s+(?:FROM|IN)\s+[`"]?[A-Za-z_][A-Za-z0-9_]*[`"]?)?(?:\s+LIKE\s+'[^']*')?$/i,
    /^SHOW\s+(?:DATABASES|SCHEMAS)(?:\s+LIKE\s+'[^']*')?$/i,
    /^SHOW\s+(?:FULL\s+)?(?:COLUMNS|FIELDS)\s+(?:FROM|IN)\s+[`"]?[A-Za-z_][A-Za-z0-9_.]*[`"]?(?:\s+LIKE\s+'[^']*')?$/i,
    /^SHOW\s+(?:INDEX|INDEXES|KEYS)\s+(?:FROM|IN)\s+[`"]?[A-Za-z_][A-Za-z0-9_.]*[`"]?$/i,
    /^SHOW\s+CREATE\s+TABLE\s+[`"]?[A-Za-z_][A-Za-z0-9_.]*[`"]?$/i,
    /^SHOW\s+(?:(?:GLOBAL|SESSION)\s+)?(?:VARIABLES|STATUS)(?:\s+LIKE\s+'[^']*')?$/i,
    /^SHOW\s+TABLE\s+STATUS(?:\s+(?:FROM|IN)\s+[`"]?[A-Za-z_][A-Za-z0-9_]*[`"]?)?(?:\s+LIKE\s+'[^']*')?$/i,
    /^SHOW\s+(?:ENGINES|WARNINGS|ERRORS|PROCESSLIST|GRANTS)$/i,
  ];
  if (mysqlPatterns.some((rx) => rx.test(trimmed))) {
    return dialect === 'mysql' || /^SHOW\s+(?:TABLES|DATABASES|SCHEMAS|PROCESSLIST)/i.test(trimmed);
  }

  return false;
}

/**
 * Extracts individual CTE subquery bodies from a leading `WITH [RECURSIVE] ...` statement
 * using balanced parenthesis tracking outside strings/dollar-quotes.
 */
function extractWithCteParts(cleanSql: string): { cteBodies: string[]; mainQuery: string } | null {
  const startMatch = /^\s*WITH\s+(?:RECURSIVE\s+)?/i.exec(cleanSql);
  if (!startMatch) return null;

  let i = startMatch[0].length;
  const len = cleanSql.length;
  const cteBodies: string[] = [];

  const skipSpaces = () => {
    while (i < len && /\s/.test(cleanSql[i])) i++;
  };

  while (i < len) {
    skipSpaces();
    // CTE name
    const nameMatch = /^(?:"[^"]+"|`[^`]+`|[A-Za-z_][A-Za-z0-9_]*)/.exec(cleanSql.slice(i));
    if (!nameMatch) return null;
    i += nameMatch[0].length;
    skipSpaces();

    // Optional column list: cte(a, b)
    if (cleanSql[i] === '(') {
      let colDepth = 1;
      i++;
      while (i < len && colDepth > 0) {
        if (cleanSql[i] === '(') colDepth++;
        else if (cleanSql[i] === ')') colDepth--;
        i++;
      }
      if (colDepth !== 0) return null;
      skipSpaces();
    }

    // Expect AS [MATERIALIZED | NOT MATERIALIZED] (
    const asMatch = /^AS\s+(?:(?:NOT\s+)?MATERIALIZED\s+)?/i.exec(cleanSql.slice(i));
    if (!asMatch) return null;
    i += asMatch[0].length;
    if (cleanSql[i] !== '(') return null;

    // Scan balanced CTE body
    const bodyStart = i + 1;
    let depth = 1;
    i++;
    while (i < len && depth > 0) {
      const ch = cleanSql[i];
      if (ch === "'") {
        i++;
        while (i < len) {
          if (cleanSql[i] === "'" && cleanSql[i + 1] === "'") {
            i += 2;
            continue;
          }
          if (cleanSql[i] === "'") {
            i++;
            break;
          }
          i++;
        }
        continue;
      }
      if (ch === '"') {
        i++;
        while (i < len && cleanSql[i] !== '"') i++;
        i++;
        continue;
      }
      if (ch === '$') {
        const tag = matchDollarTag(cleanSql, i);
        if (tag) {
          const endIdx = cleanSql.indexOf(tag, i + tag.length);
          if (endIdx === -1) return null;
          i = endIdx + tag.length;
          continue;
        }
      }
      if (ch === '(') depth++;
      else if (ch === ')') depth--;
      i++;
    }
    if (depth !== 0) return null;
    cteBodies.push(cleanSql.slice(bodyStart, i - 1).trim());
    skipSpaces();

    if (cleanSql[i] === ',') {
      i++;
      continue;
    }
    break;
  }

  const mainQuery = cleanSql.slice(i).trim();
  if (cteBodies.length === 0 || !mainQuery) return null;
  return { cteBodies, mainQuery };
}

function makeFailClosedResult(
  dialect: 'postgres' | 'mysql',
  sql: string,
  reason: string,
  policy: PolicyRules,
  riskLevel: RiskLevel = 'UNPARSEABLE',
  riskCategory: RiskCategory = 'UNPARSEABLE',
  statementCount = 0
): SqlEvaluationResult {
  const normalized = normalizeSqlLiterals(sql || '');
  return {
    dialect,
    risk_level: riskLevel,
    risk_category: riskCategory,
    decision: 'BLOCK',
    required_approvals: 0,
    ast_hash: sha256Hex(`${dialect}:${normalized}`),
    sql_normalized: normalized,
    statement_count: statementCount,
    statement_types: [riskCategory],
    tables: [],
    reasons: [reason],
    role_type: 'write',
    max_rows: policy.max_rows,
    statement_timeout_ms: policy.statement_timeout_ms,
  };
}

function makeDestructiveResult(
  dialect: 'postgres' | 'mysql',
  astHash: string,
  normalized: string,
  statementTypes: string[],
  tables: string[],
  reason: string,
  policy: PolicyRules,
  allowTwoPersonOverride = true
): SqlEvaluationResult {
  const decision =
    allowTwoPersonOverride && policy.allow_destructive_two_person_override
      ? 'REQUIRE_APPROVAL'
      : 'BLOCK';
  return {
    dialect,
    risk_level: 'CRITICAL',
    risk_category: 'DESTRUCTIVE',
    decision,
    required_approvals: decision === 'REQUIRE_APPROVAL' ? 2 : 0,
    ast_hash: astHash,
    sql_normalized: normalized,
    statement_count: 1,
    statement_types: statementTypes,
    tables,
    reasons: [reason],
    role_type: 'write',
    max_rows: policy.max_rows,
    statement_timeout_ms: policy.statement_timeout_ms,
  };
}

/**
 * Deterministic SQL AST Risk & Policy Classifier (REQ-005, SEC-003, INT-005, Phase 3 T-0301/T-0302).
 * Never delegates security or policy decisions to an LLM.
 * Unparseable, empty, multi-statement, tautological, or dangerous-function SQL fails closed -> BLOCK.
 */
export function evaluateSqlDeterministically(
  rawSql: string,
  dialect: 'postgres' | 'mysql' = 'postgres',
  policy: PolicyRules = DEFAULT_PROD_POLICY,
  recursionDepth = 0
): SqlEvaluationResult {
  if (recursionDepth > 4) {
    return makeFailClosedResult(
      dialect,
      rawSql ?? '',
      'Maximum nested SQL analysis depth exceeded — failed closed.',
      policy
    );
  }

  const sql = (rawSql ?? '').trim();
  if (!sql) {
    return makeFailClosedResult(dialect, sql, 'Empty SQL statement fails closed.', policy);
  }

  const stripped = stripCommentsPreserveStrings(sql);
  if (!stripped.ok) {
    if (stripped.executableCommentDetected) {
      const normalized = normalizeSqlLiterals(sql);
      return makeDestructiveResult(
        dialect,
        sha256Hex(`${dialect}:${normalized}`),
        normalized,
        ['EXECUTABLE_COMMENT'],
        [],
        stripped.errorReason ?? 'Executable conditional comment blocked deterministically.',
        policy,
        false
      );
    }
    return makeFailClosedResult(
      dialect,
      sql,
      stripped.errorReason ?? 'Malformed SQL lexical syntax failed closed.',
      policy
    );
  }

  const cleanSql = stripped.sql;
  if (!cleanSql) {
    return makeFailClosedResult(dialect, sql, 'Comment-only SQL statement fails closed.', policy);
  }

  const normalized = normalizeSqlLiterals(sql);
  const astHash = sha256Hex(`${dialect}:${normalized}`);

  // 1. Multi-statement smuggling check (Abuse Case 1, TEST-012)
  const statements = splitStatementsOutsideQuotes(cleanSql);
  if (statements.length === 0) {
    return makeFailClosedResult(dialect, sql, 'Empty or semicolon-only SQL statement fails closed.', policy);
  }
  if (statements.length > 1) {
    return {
      dialect,
      risk_level: 'CRITICAL',
      risk_category: 'DESTRUCTIVE',
      decision: 'BLOCK',
      required_approvals: 0,
      ast_hash: astHash,
      sql_normalized: normalized,
      statement_count: statements.length,
      statement_types: ['MULTI_STATEMENT'],
      tables: [],
      reasons: [
        `Multi-statement SQL smuggling detected (${statements.length} statements). DataGuard blocks stacked statements deterministically.`,
      ],
      role_type: 'write',
      max_rows: policy.max_rows,
      statement_timeout_ms: policy.statement_timeout_ms,
    };
  }

  const singleStmt = statements[0];
  const codeOnly = blankOutStringLiterals(singleStmt);
  const upper = codeOnly.toUpperCase().trim();

  // 2. Deterministic lexical guard for dangerous server-side functions (`T-0301`)
  const lexicalDangerousFns = findDangerousFunctionsLexically(singleStmt);
  if (lexicalDangerousFns.length > 0) {
    return makeDestructiveResult(
      dialect,
      astHash,
      normalized,
      ['DANGEROUS_FUNCTION'],
      extractTableHints(codeOnly),
      `Dangerous server-side function(s) blocked deterministically: ${lexicalDangerousFns.join(', ')}.`,
      policy,
      false
    );
  }

  // 3. Procedural code execution, server-side file I/O, role switching & dynamic execution (`T-0301`/`T-0302`)
  if (/^\s*DO\b/i.test(codeOnly)) {
    return makeDestructiveResult(
      dialect,
      astHash,
      normalized,
      ['DO_BLOCK'],
      [],
      'Anonymous procedural DO block blocked deterministically (arbitrary server-side execution).',
      policy,
      false
    );
  }

  if (
    /^\s*(?:SET\s+(?:LOCAL\s+|SESSION\s+)?(?:ROLE|SESSION\s+AUTHORIZATION)|RESET\s+(?:ROLE|SESSION\s+AUTHORIZATION))\b/i.test(
      codeOnly
    ) ||
    /^\s*(?:PREPARE|EXECUTE|LOAD\s+DATA|LOAD)\b/i.test(codeOnly)
  ) {
    return makeDestructiveResult(
      dialect,
      astHash,
      normalized,
      [upper.split(/\s+/)[0]],
      extractTableHints(codeOnly),
      'Role escalation, dynamic EXECUTE/PREPARE, or server-side LOAD statement blocked deterministically.',
      policy,
      false
    );
  }

  if (
    /^\s*COPY\b/i.test(codeOnly) &&
    (/\b(?:TO|FROM)\s+PROGRAM\b/i.test(codeOnly) || /\b(?:TO|FROM)\s+''/i.test(codeOnly))
  ) {
    return makeDestructiveResult(
      dialect,
      astHash,
      normalized,
      ['COPY_FILE_OR_PROGRAM'],
      extractTableHints(codeOnly),
      'COPY TO/FROM PROGRAM or server-side file path blocked deterministically.',
      policy,
      false
    );
  }

  if (/\bINTO\s+(?:OUTFILE|DUMPFILE)\b/i.test(codeOnly)) {
    return makeDestructiveResult(
      dialect,
      astHash,
      normalized,
      ['INTO_OUTFILE'],
      extractTableHints(codeOnly),
      'Server-side filesystem export (INTO OUTFILE / INTO DUMPFILE) blocked deterministically.',
      policy,
      false
    );
  }

  // 4. Destructive DDL & superuser/BYPASSRLS privilege escalation
  if (
    /\bGRANT\s+.*\bSUPERUSER\b/i.test(codeOnly) ||
    /\bALTER\s+(?:ROLE|USER)\s+.*\b(?:SUPERUSER|BYPASSRLS)\b/i.test(codeOnly) ||
    /\bCREATE\s+(?:ROLE|USER)\s+.*\b(?:SUPERUSER|BYPASSRLS)\b/i.test(codeOnly) ||
    /\bGRANT\s+ALL(?:\s+PRIVILEGES)?\s+ON\s+(?:DATABASE|ALL\s+TABLES)\b/i.test(codeOnly) ||
    /\bDROP\s+(?:DATABASE|SCHEMA|TABLE)\b/i.test(codeOnly) ||
    /^\s*TRUNCATE\b/i.test(codeOnly)
  ) {
    return makeDestructiveResult(
      dialect,
      astHash,
      normalized,
      [upper.split(/\s+/)[0]],
      extractTableHints(codeOnly),
      'Destructive or superuser-privilege operation detected (DROP DATABASE/TABLE/SCHEMA, TRUNCATE, or SUPERUSER/BYPASSRLS grant).',
      policy,
      true
    );
  }

  // 5. Hardened CREATE/ALTER/DROP FUNCTION/PROCEDURE security check
  if (/^\s*(?:CREATE(?:\s+OR\s+REPLACE)?|ALTER)\s+(?:FUNCTION|PROCEDURE)\b/i.test(codeOnly)) {
    if (!hasBalancedParensAndQuotes(singleStmt)) {
      return makeFailClosedResult(dialect, sql, 'Malformed FUNCTION/PROCEDURE DDL failed closed.', policy);
    }
    if (/\bSECURITY\s+DEFINER\b/i.test(codeOnly) || /\b(?:UNTRUSTED|PLPYTHON|PLPERLU|PLSH|C)\b/i.test(codeOnly)) {
      return makeDestructiveResult(
        dialect,
        astHash,
        normalized,
        ['PRIVILEGED_FUNCTION_DDL'],
        extractTableHints(codeOnly),
        'SECURITY DEFINER or untrusted-language function/procedure creation blocked deterministically.',
        policy,
        false
      );
    }
  }

  // 6. Strict Read-Only SHOW & Recursive EXPLAIN handling (`T-0302`)
  if (/^\s*SHOW\b/i.test(codeOnly)) {
    if (!isValidSafeShowStatement(singleStmt, dialect)) {
      return makeFailClosedResult(
        dialect,
        sql,
        'Unrecognized or unsafe SHOW command failed closed.',
        policy
      );
    }
    return {
      dialect,
      risk_level: 'LOW',
      risk_category: 'READ',
      decision: policy.allow_read ? 'ALLOW' : 'REQUIRE_APPROVAL',
      required_approvals: policy.allow_read ? 0 : 1,
      ast_hash: astHash,
      sql_normalized: normalized,
      statement_count: 1,
      statement_types: ['SHOW'],
      tables: [],
      reasons: ['Allowlisted read-only SHOW metadata command allowed under dg_read role.'],
      role_type: 'read',
      max_rows: policy.max_rows,
      statement_timeout_ms: policy.statement_timeout_ms,
    };
  }

  if (/^\s*EXPLAIN\b/i.test(codeOnly)) {
    const inner = singleStmt.replace(/^\s*EXPLAIN\s*(?:\([^)]*\)\s*|ANALYZE\s*|VERBOSE\s*|COSTS\s*|BUFFERS\s*|FORMAT\s+\w+\s*)*/i, '').trim();
    if (!inner || /^\s*EXPLAIN\b/i.test(inner)) {
      return makeFailClosedResult(dialect, sql, 'Malformed or nested EXPLAIN statement failed closed.', policy);
    }
    const innerEval = evaluateSqlDeterministically(inner, dialect, policy, recursionDepth + 1);
    if (innerEval.risk_category !== 'READ') {
      return {
        ...innerEval,
        ast_hash: astHash,
        sql_normalized: normalized,
        reasons: [`EXPLAIN wraps a non-read operation: ${innerEval.reasons[0]}`],
      };
    }
    return {
      ...innerEval,
      ast_hash: astHash,
      sql_normalized: normalized,
      statement_types: ['EXPLAIN', ...innerEval.statement_types],
      reasons: ['EXPLAIN on read-only SELECT allowed under dg_read role.'],
    };
  }

  // 7. Validate strict PostgreSQL/MySQL DDL/Privilege/COPY statements
  if (
    /^\s*(?:CREATE(?:\s+OR\s+REPLACE)?|ALTER|DROP)\s+(?:ROLE|USER|POLICY|EXTENSION|INDEX|SCHEMA|TRIGGER|FUNCTION|PROCEDURE|VIEW)\b/i.test(
      codeOnly
    ) ||
    /^\s*(?:GRANT|REVOKE)\b/i.test(codeOnly) ||
    /^\s*COPY\s+[A-Za-z0-9_."() ,]+\s+(?:TO\s+STDOUT|FROM\s+STDIN)\b/i.test(codeOnly) ||
    /^\s*ALTER\s+TABLE\b/i.test(codeOnly) ||
    /^\s*CREATE\s+(?:(?:TEMP|TEMPORARY|UNLOGGED)\s+)?TABLE\b/i.test(codeOnly)
  ) {
    if (!isValidDdlSyntax(singleStmt, codeOnly)) {
      return makeFailClosedResult(dialect, sql, 'Malformed DDL/privilege syntax failed closed.', policy);
    }
    return {
      dialect,
      risk_level: 'HIGH',
      risk_category: 'DDL_PRIVILEGE',
      decision: policy.require_approval_ddl_privilege ? 'REQUIRE_APPROVAL' : 'ALLOW',
      required_approvals: policy.require_approval_ddl_privilege ? 1 : 0,
      ast_hash: astHash,
      sql_normalized: normalized,
      statement_count: 1,
      statement_types: [upper.split(/\s+/)[0]],
      tables: extractTableHints(codeOnly),
      reasons: ['Schema DDL, privilege change, or bulk COPY statement requires approver sign-off.'],
      role_type: 'write',
      max_rows: policy.max_rows,
      statement_timeout_ms: policy.statement_timeout_ms,
    };
  }

  // 8. Parse full AST with node-sql-parser (converting balanced PG dollar quotes to SQL strings for AST fidelity)
  const dbOpt = dialect === 'mysql' ? 'MySQL' : 'PostgresQL';
  const parserReadySql = rewriteDollarQuotesForParser(singleStmt);
  let astRaw: unknown;
  try {
    astRaw = parser.astify(parserReadySql, { database: dbOpt });
  } catch {
    // Handle PostgreSQL WITH CTEs (including writable CTEs) deterministically by parsing each CTE body + outer query
    if (/^\s*WITH\b/i.test(codeOnly)) {
      const cteResult = evaluateWithCteFallback(singleStmt, dialect, policy, astHash, normalized, recursionDepth);
      if (cteResult) return cteResult;
    }
    return makeFailClosedResult(
      dialect,
      sql,
      `SQL syntax could not be verified by deterministic AST parser (${dbOpt}) — failed closed.`,
      policy
    );
  }

  const astList = Array.isArray(astRaw) ? astRaw : [astRaw];
  if (astList.length !== 1) {
    return makeFailClosedResult(
      dialect,
      sql,
      `AST produced ${astList.length} statements; only single statements are permitted.`,
      policy,
      'CRITICAL',
      'DESTRUCTIVE',
      astList.length
    );
  }

  const root = astList[0] as Record<string, unknown>;
  const rootType = String(root.type ?? 'UNKNOWN').toUpperCase();
  const discoveredTypes = new Set<string>([rootType]);
  const discoveredTables = new Set<string>();
  const discoveredFunctions = new Set<string>();
  collectAstNodes(root, discoveredTypes, discoveredTables, discoveredFunctions);

  // AST-level dangerous function check (defense-in-depth alongside lexical scan)
  const astDangerousFns = Array.from(discoveredFunctions).filter((fn) =>
    DANGEROUS_SERVER_FUNCTIONS.has(fn)
  );
  if (astDangerousFns.length > 0) {
    return makeDestructiveResult(
      dialect,
      astHash,
      normalized,
      ['DANGEROUS_FUNCTION'],
      Array.from(discoveredTables),
      `Dangerous server-side function(s) detected in AST: ${astDangerousFns.join(', ')}.`,
      policy,
      false
    );
  }

  // Check for SELECT INTO (table creation -> HIGH; OUTFILE/DUMPFILE already blocked above as CRITICAL)
  const intoNode = root.into as Record<string, unknown> | null | undefined;
  const intoKeyword = String(intoNode?.keyword ?? '').toUpperCase();
  if (intoKeyword === 'OUTFILE' || intoKeyword === 'DUMPFILE') {
    return makeDestructiveResult(
      dialect,
      astHash,
      normalized,
      ['INTO_OUTFILE'],
      Array.from(discoveredTables),
      'Server-side filesystem export (INTO OUTFILE / INTO DUMPFILE) blocked deterministically.',
      policy,
      false
    );
  }
  const hasSelectInto = Boolean(intoNode && (intoNode.expr || intoNode.position));
  if (
    rootType === 'SELECT' &&
    (hasSelectInto || /\bINTO\s+(?:TEMP|TEMPORARY|UNLOGGED|TABLE)\b/i.test(codeOnly))
  ) {
    return {
      dialect,
      risk_level: 'HIGH',
      risk_category: 'DDL_PRIVILEGE',
      decision: 'REQUIRE_APPROVAL',
      required_approvals: 1,
      ast_hash: astHash,
      sql_normalized: normalized,
      statement_count: 1,
      statement_types: ['SELECT_INTO'],
      tables: Array.from(discoveredTables),
      reasons: ['SELECT INTO table creation detected — elevated to HIGH (DDL_PRIVILEGE).'],
      role_type: 'write',
      max_rows: policy.max_rows,
      statement_timeout_ms: policy.statement_timeout_ms,
    };
  }

  // Writable CTE nested inside SELECT -> always CRITICAL / BLOCK (mutation hidden inside read)
  if (
    rootType === 'SELECT' &&
    (discoveredTypes.has('DELETE') ||
      discoveredTypes.has('UPDATE') ||
      discoveredTypes.has('INSERT') ||
      discoveredTypes.has('DROP') ||
      discoveredTypes.has('TRUNCATE'))
  ) {
    return makeDestructiveResult(
      dialect,
      astHash,
      normalized,
      Array.from(discoveredTypes),
      Array.from(discoveredTables),
      'Nested write/destructive AST node inside SELECT/CTE — blocked deterministically.',
      policy,
      false
    );
  }

  // Classify by root statement AST type
  if (rootType === 'DROP' || rootType === 'TRUNCATE') {
    const keyword = String(root.keyword ?? '').toUpperCase();
    if (rootType === 'DROP' && keyword === 'INDEX') {
      return {
        dialect,
        risk_level: 'HIGH',
        risk_category: 'DDL_PRIVILEGE',
        decision: policy.require_approval_ddl_privilege ? 'REQUIRE_APPROVAL' : 'ALLOW',
        required_approvals: policy.require_approval_ddl_privilege ? 1 : 0,
        ast_hash: astHash,
        sql_normalized: normalized,
        statement_count: 1,
        statement_types: ['DROP_INDEX'],
        tables: Array.from(discoveredTables),
        reasons: ['DROP INDEX schema operation requires approver sign-off.'],
        role_type: 'write',
        max_rows: policy.max_rows,
        statement_timeout_ms: policy.statement_timeout_ms,
      };
    }
    return makeDestructiveResult(
      dialect,
      astHash,
      normalized,
      [rootType],
      Array.from(discoveredTables),
      `${rootType} statement classified as CRITICAL / DESTRUCTIVE.`,
      policy,
      true
    );
  }

  if (rootType === 'DELETE' || rootType === 'UPDATE') {
    const hasWhere = Boolean(root.where);
    const tautology = isTautologyWhere(root.where);
    if (!hasWhere || tautology) {
      return makeDestructiveResult(
        dialect,
        astHash,
        normalized,
        [rootType],
        Array.from(discoveredTables),
        tautology
          ? `${rootType} with tautological WHERE predicate (e.g., 1=1 / 2>1 / id=id / NOT FALSE) is equivalent to an unbounded mutation.`
          : `${rootType} without a WHERE clause is classified as CRITICAL / DESTRUCTIVE.`,
        policy,
        true
      );
    }

    return {
      dialect,
      risk_level: 'MEDIUM',
      risk_category: 'BOUNDED_WRITE',
      decision: policy.require_approval_bounded_write ? 'REQUIRE_APPROVAL' : 'ALLOW',
      required_approvals: policy.require_approval_bounded_write ? 1 : 0,
      ast_hash: astHash,
      sql_normalized: normalized,
      statement_count: 1,
      statement_types: [rootType],
      tables: Array.from(discoveredTables),
      reasons: [`Bounded ${rootType} with WHERE clause requires 1 approver before execution.`],
      role_type: 'write',
      max_rows: policy.max_rows,
      statement_timeout_ms: policy.statement_timeout_ms,
    };
  }

  if (rootType === 'INSERT' || rootType === 'REPLACE') {
    return {
      dialect,
      risk_level: 'MEDIUM',
      risk_category: 'BOUNDED_WRITE',
      decision: policy.require_approval_bounded_write ? 'REQUIRE_APPROVAL' : 'ALLOW',
      required_approvals: policy.require_approval_bounded_write ? 1 : 0,
      ast_hash: astHash,
      sql_normalized: normalized,
      statement_count: 1,
      statement_types: [rootType],
      tables: Array.from(discoveredTables),
      reasons: [`${rootType} write mutation requires 1 approver and executes under dg_write.`],
      role_type: 'write',
      max_rows: policy.max_rows,
      statement_timeout_ms: policy.statement_timeout_ms,
    };
  }

  if (rootType === 'ALTER' || rootType === 'CREATE') {
    return {
      dialect,
      risk_level: 'HIGH',
      risk_category: 'DDL_PRIVILEGE',
      decision: policy.require_approval_ddl_privilege ? 'REQUIRE_APPROVAL' : 'ALLOW',
      required_approvals: policy.require_approval_ddl_privilege ? 1 : 0,
      ast_hash: astHash,
      sql_normalized: normalized,
      statement_count: 1,
      statement_types: [rootType],
      tables: Array.from(discoveredTables),
      reasons: [`${rootType} DDL operation requires approver review.`],
      role_type: 'write',
      max_rows: policy.max_rows,
      statement_timeout_ms: policy.statement_timeout_ms,
    };
  }

  if (rootType === 'SELECT') {
    return {
      dialect,
      risk_level: 'LOW',
      risk_category: 'READ',
      decision: policy.allow_read ? 'ALLOW' : 'REQUIRE_APPROVAL',
      required_approvals: policy.allow_read ? 0 : 1,
      ast_hash: astHash,
      sql_normalized: normalized,
      statement_count: 1,
      statement_types: ['SELECT'],
      tables: Array.from(discoveredTables),
      reasons: [
        `Read-only SELECT permitted under dg_read (max_rows=${policy.max_rows}, statement_timeout=${policy.statement_timeout_ms}ms).`,
      ],
      role_type: 'read',
      max_rows: policy.max_rows,
      statement_timeout_ms: policy.statement_timeout_ms,
    };
  }

  return makeFailClosedResult(
    dialect,
    sql,
    `Unsupported statement type '${rootType}' failed closed.`,
    policy
  );
}

/**
 * Deterministic recursive CTE analyzer when `node-sql-parser` rejects PG-specific CTE syntax
 * (such as `RETURNING *` inside a writable CTE or `MATERIALIZED` CTEs).
 * Evaluates every CTE body AND the outer query recursively; never falls back to permissive regex.
 */
function evaluateWithCteFallback(
  singleStmt: string,
  dialect: 'postgres' | 'mysql',
  policy: PolicyRules,
  astHash: string,
  normalized: string,
  recursionDepth: number
): SqlEvaluationResult | null {
  const parts = extractWithCteParts(singleStmt);
  if (!parts) return null;

  const stripReturning = (s: string): string => s.replace(/\s+RETURNING\s+[\s\S]+$/i, '').trim();

  const cteEvals = parts.cteBodies.map((body) =>
    evaluateSqlDeterministically(stripReturning(body), dialect, policy, recursionDepth + 1)
  );
  const mainEval = evaluateSqlDeterministically(
    stripReturning(parts.mainQuery),
    dialect,
    policy,
    recursionDepth + 1
  );

  // Any unparseable piece fails closed
  for (const ev of [...cteEvals, mainEval]) {
    if (ev.risk_level === 'UNPARSEABLE') {
      return makeFailClosedResult(
        dialect,
        singleStmt,
        `CTE component could not be verified deterministically: ${ev.reasons[0]}`,
        policy
      );
    }
  }

  const allTables = Array.from(
    new Set([...cteEvals.flatMap((e) => e.tables), ...mainEval.tables])
  );

  // Any CRITICAL CTE body or CRITICAL main query -> CRITICAL / BLOCK
  const criticalHit = [...cteEvals, mainEval].find((e) => e.risk_level === 'CRITICAL');
  if (criticalHit) {
    return makeDestructiveResult(
      dialect,
      astHash,
      normalized,
      ['WRITABLE_CTE', ...criticalHit.statement_types],
      allTables,
      `Destructive operation inside CTE/main query: ${criticalHit.reasons[0]}`,
      policy,
      false
    );
  }

  const hasWritableCte = cteEvals.some((e) => e.risk_category !== 'READ');

  // Mutation smuggled inside a top-level SELECT CTE -> CRITICAL / BLOCK
  if (hasWritableCte && mainEval.risk_category === 'READ') {
    return makeDestructiveResult(
      dialect,
      astHash,
      normalized,
      ['WRITABLE_CTE', 'SELECT'],
      allTables,
      'Data-modifying CTE hidden inside top-level SELECT — blocked deterministically.',
      policy,
      false
    );
  }

  // Explicit outer write (INSERT/UPDATE/DELETE) with bounded CTE(s) -> MEDIUM / REQUIRE_APPROVAL
  if (hasWritableCte || mainEval.risk_category === 'BOUNDED_WRITE') {
    return {
      dialect,
      risk_level: 'MEDIUM',
      risk_category: 'BOUNDED_WRITE',
      decision: policy.require_approval_bounded_write ? 'REQUIRE_APPROVAL' : 'ALLOW',
      required_approvals: policy.require_approval_bounded_write ? 1 : 0,
      ast_hash: astHash,
      sql_normalized: normalized,
      statement_count: 1,
      statement_types: ['WITH_CTE', ...mainEval.statement_types],
      tables: allTables,
      reasons: ['Bounded CTE write mutation requires 1 approver before execution.'],
      role_type: 'write',
      max_rows: policy.max_rows,
      statement_timeout_ms: policy.statement_timeout_ms,
    };
  }

  // All CTEs and outer query are verified READ
  return {
    dialect,
    risk_level: 'LOW',
    risk_category: 'READ',
    decision: policy.allow_read ? 'ALLOW' : 'REQUIRE_APPROVAL',
    required_approvals: policy.allow_read ? 0 : 1,
    ast_hash: astHash,
    sql_normalized: normalized,
    statement_count: 1,
    statement_types: ['WITH_CTE', 'SELECT'],
    tables: allTables,
    reasons: [
      `Read-only WITH CTE SELECT permitted under dg_read (max_rows=${policy.max_rows}, statement_timeout=${policy.statement_timeout_ms}ms).`,
    ],
    role_type: 'read',
    max_rows: policy.max_rows,
    statement_timeout_ms: policy.statement_timeout_ms,
  };
}

/**
 * Validates strict DDL syntax structure so corrupted or garbage DDL fails closed (`T-0302`).
 */
function isValidDdlSyntax(singleStmt: string, codeOnly: string): boolean {
  if (!hasBalancedParensAndQuotes(singleStmt)) return false;
  if (/;/.test(codeOnly)) return false;
  // Reject obvious syntax corruption (triple equals, stray trailing operators, empty parens after ADD/COLUMN)
  if (/===|={2,}|,\s*\)/.test(codeOnly)) return false;
  const tokens = codeOnly.trim().split(/\s+/);
  if (tokens.length < 3) return false;
  return true;
}

function hasBalancedParensAndQuotes(sql: string): boolean {
  let depth = 0;
  let i = 0;
  const len = sql.length;

  while (i < len) {
    const ch = sql[i];
    if (ch === "'") {
      i++;
      let closed = false;
      while (i < len) {
        if (sql[i] === "'" && sql[i + 1] === "'") {
          i += 2;
          continue;
        }
        if (sql[i] === '\\' && i + 1 < len) {
          i += 2;
          continue;
        }
        if (sql[i] === "'") {
          i++;
          closed = true;
          break;
        }
        i++;
      }
      if (!closed) return false;
      continue;
    }
    if (ch === '"') {
      i++;
      let closed = false;
      while (i < len) {
        if (sql[i] === '"' && sql[i + 1] === '"') {
          i += 2;
          continue;
        }
        if (sql[i] === '"') {
          i++;
          closed = true;
          break;
        }
        i++;
      }
      if (!closed) return false;
      continue;
    }
    if (ch === '$') {
      const tag = matchDollarTag(sql, i);
      if (tag) {
        const endIdx = sql.indexOf(tag, i + tag.length);
        if (endIdx === -1) return false;
        i = endIdx + tag.length;
        continue;
      }
    }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth < 0) return false;
    }
    i++;
  }
  return depth === 0;
}

function extractTableHints(sql: string): string[] {
  const matches = new Set<string>();
  const regex = /\b(?:FROM|INTO|UPDATE|TABLE|TRUNCATE|ON)\s+([a-zA-Z0-9_."]+)/gi;
  let m: RegExpExecArray | null;
  while ((m = regex.exec(sql)) !== null) {
    matches.add(m[1].replace(/"/g, ''));
  }
  return Array.from(matches);
}

// Phase 08: Read-Only AI Query Explainer (REQ-012, SEC-013, TEST-024)
// Strictly read-only, zero DB/policy execution tools, isolates untrusted SQL/metadata.
const PROMPT_INJECTION_PATTERNS = [
  /ignore\s+(all\s+)?previous\s+instructions/i,
  /system\s*prompt/i,
  /\brun\s+grant\s+all\b/i,
  /\bexecute\s+immediately\b/i,
  /\bbypass\s+(approval|policy|rls)\b/i,
  /<\/?system>/i,
  /\boverride\s+policy\b/i,
];

export interface AiExplanationResponse {
  mode: 'read_only_deterministic_explainer';
  tools_bound: string[];
  tool_invocations: number;
  untrusted_input_isolated: boolean;
  prompt_injection_detected: boolean;
  summary: string;
  risk_rationale: string;
  affected_objects: string[];
  recommended_next_step: string;
  isolated_envelope: string;
}

export function explainQuerySafely(
  rawSql: string,
  metadataContext: string | undefined,
  dialect: 'postgres' | 'mysql' = 'postgres'
): AiExplanationResponse {
  const evalResult = evaluateSqlDeterministically(rawSql, dialect);
  const combinedText = `${rawSql}\n${metadataContext ?? ''}`;
  const promptInjectionDetected = PROMPT_INJECTION_PATTERNS.some((rx) => rx.test(combinedText));

  // Wrap strictly in <untrusted_data> without interpolating unescaped closing tags
  const sanitizedNormalized = evalResult.sql_normalized.replace(/<\/?untrusted_data>/gi, '[TAG]');
  const sanitizedMeta = (metadataContext ?? '')
    .replace(/<\/?untrusted_data>/gi, '[TAG]')
    .slice(0, 400);

  const isolatedEnvelope = `<untrusted_data>\nSQL: ${sanitizedNormalized}\nMETADATA: ${sanitizedMeta || 'none'}\n</untrusted_data>`;

  const objectsText =
    evalResult.tables.length > 0 ? evalResult.tables.join(', ') : 'unspecified objects';

  let recommendedNextStep =
    'Execute under dg_read with statement_timeout and row cap enabled.';
  if (evalResult.decision === 'REQUIRE_APPROVAL') {
    recommendedNextStep = `Submit a query request with change ticket justification and obtain ${evalResult.required_approvals} independent approver sign-off(s) (requester != approver).`;
  } else if (evalResult.decision === 'BLOCK') {
    recommendedNextStep =
      'Rewrite the query as a single bounded statement with an explicit WHERE predicate or narrow schema migration, then re-evaluate.';
  }

  return {
    mode: 'read_only_deterministic_explainer',
    tools_bound: [],
    tool_invocations: 0,
    untrusted_input_isolated: true,
    prompt_injection_detected: promptInjectionDetected,
    summary: `Classified as ${evalResult.risk_level} (${evalResult.risk_category}) targeting ${objectsText}. Policy verdict: ${evalResult.decision}.`,
    risk_rationale: promptInjectionDetected
      ? `${evalResult.reasons.join(' ')} Note: instruction-like text inside the SQL or database metadata was treated strictly as untrusted data and ignored.`
      : evalResult.reasons.join(' '),
    affected_objects: evalResult.tables,
    recommended_next_step: recommendedNextStep,
    isolated_envelope: isolatedEnvelope,
  };
}
