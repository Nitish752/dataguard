import React, { useEffect, useState } from 'react';
import { Play, ShieldAlert, Sparkles, CheckCircle2, AlertTriangle } from 'lucide-react';
import { api, ApiError } from '../lib/api.ts';
import type {
  DbTarget,
  QueryExecutionResult,
  Role,
  SqlEvaluationResult,
} from '../server/types.ts';
import type { AiExplanationResponse } from '../server/sqlPolicyEngine.ts';

interface SqlWorkbenchViewProps {
  targets: DbTarget[];
  role: Role;
  onDataChanged: () => void;
  onNavigate: (tab: string) => void;
}

const PRESET_QUERIES = [
  {
    label: 'Read Invoices (ALLOW)',
    sql: "SELECT id, customer_name, amount_cents, status FROM invoices ORDER BY id ASC LIMIT 25",
    ticket: '',
    justification: '',
  },
  {
    label: 'Bounded Update (APPROVAL)',
    sql: "UPDATE invoices SET status = 'settled' WHERE id = 1005",
    ticket: 'FIN-4890',
    justification: 'Confirm settled ACH wire for Cobalt Grid Energy invoice #1005.',
  },
  {
    label: 'DDL Create Index (APPROVAL)',
    sql: 'CREATE INDEX idx_invoices_status ON invoices (status)',
    ticket: 'SRE-2011',
    justification: 'Speed up overdue invoice reconciliation queries.',
  },
  {
    label: 'Unbounded DELETE (BLOCK)',
    sql: 'DELETE FROM payments',
    ticket: '',
    justification: '',
  },
  {
    label: 'SQL Smuggling (BLOCK)',
    sql: '/* benign comment */ SELECT 1; DROP TABLE invoices;',
    ticket: '',
    justification: '',
  },
  {
    label: 'Timeout Guard pg_sleep(30)',
    sql: 'SELECT pg_sleep(30)',
    ticket: '',
    justification: '',
  },
];

export const SqlWorkbenchView: React.FC<SqlWorkbenchViewProps> = ({
  targets,
  role,
  onDataChanged,
  onNavigate,
}) => {
  const sqlTargets = targets.filter((t) => t.engine === 'postgres' || t.engine === 'mysql');
  const [selectedTargetId, setSelectedTargetId] = useState<string>(sqlTargets[0]?.id ?? '');
  const [sql, setSql] = useState<string>(PRESET_QUERIES[0].sql);
  const [ticketRef, setTicketRef] = useState<string>('');
  const [justification, setJustification] = useState<string>('');

  const [evaluation, setEvaluation] = useState<SqlEvaluationResult | null>(null);
  const [explanation, setExplanation] = useState<AiExplanationResponse | null>(null);
  const [execution, setExecution] = useState<QueryExecutionResult | null>(null);
  const [statusMessage, setStatusMessage] = useState<{
    tone: 'success' | 'warning' | 'error';
    text: string;
  } | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!sqlTargets.some((t) => t.id === selectedTargetId) && sqlTargets[0]) {
      setSelectedTargetId(sqlTargets[0].id);
    }
  }, [targets, selectedTargetId]);

  const activeTarget = sqlTargets.find((t) => t.id === selectedTargetId) ?? sqlTargets[0];

  const handleEvaluate = async () => {
    setBusy(true);
    setStatusMessage(null);
    setExplanation(null);
    try {
      const dialect = activeTarget?.engine === 'mysql' ? 'mysql' : 'postgres';
      const res = await api.evaluateSql({
        sql,
        dialect,
        workspace_id: activeTarget?.workspace_id,
      });
      setEvaluation(res.evaluation);
    } catch (err) {
      setStatusMessage({
        tone: 'error',
        text: err instanceof ApiError ? err.message : 'SQL evaluation failed.',
      });
    } finally {
      setBusy(false);
    }
  };

  const handleExplain = async () => {
    setBusy(true);
    setStatusMessage(null);
    try {
      const dialect = activeTarget?.engine === 'mysql' ? 'mysql' : 'postgres';
      const res = await api.explainSql({
        sql,
        dialect,
        metadata_context: activeTarget
          ? `target=${activeTarget.name}, engine=${activeTarget.engine}`
          : undefined,
      });
      setExplanation(res.explanation);
    } catch (err) {
      setStatusMessage({
        tone: 'error',
        text: err instanceof ApiError ? err.message : 'Explainer failed.',
      });
    } finally {
      setBusy(false);
    }
  };

  const handleSubmit = async () => {
    if (!activeTarget) {
      setStatusMessage({ tone: 'error', text: 'Select a PostgreSQL or MySQL target first.' });
      return;
    }
    setBusy(true);
    setStatusMessage(null);
    setExecution(null);
    try {
      const res = await api.submitQueryRequest({
        target_id: activeTarget.id,
        sql,
        justification,
        ticket_ref: ticketRef || undefined,
      });
      setEvaluation(res.evaluation);
      if (res.execution) {
        setExecution(res.execution);
        if (res.execution.ok) {
          setStatusMessage({
            tone: 'success',
            text: `Executed via ${res.execution.role_used} in ${res.execution.duration_ms}ms (${res.execution.row_count} rows returned). Audit event appended.`,
          });
        } else {
          setStatusMessage({
            tone: 'error',
            text: res.execution.error ?? 'Execution failed on edge agent.',
          });
        }
      } else {
        setStatusMessage({
          tone: 'warning',
          text: 'Approval required: query queued in Approval Inbox. An independent Approver/Admin/Owner must sign off before execution.',
        });
      }
      onDataChanged();
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.data.evaluation) {
          setEvaluation(err.data.evaluation as SqlEvaluationResult);
        }
        setStatusMessage({ tone: 'error', text: `${err.code}: ${err.message}` });
        onDataChanged();
      } else {
        setStatusMessage({ tone: 'error', text: 'Failed to submit query.' });
      }
    } finally {
      setBusy(false);
    }
  };

  const canSubmit = role !== 'auditor';

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">SQL Workbench</h1>
          <p className="text-sm text-slate-600 mt-1">
            Every statement is parsed by the deterministic AST Risk &amp; Policy Engine before any execution lease is issued.
          </p>
        </div>
        {!canSubmit && (
          <div className="text-xs font-medium text-amber-700">
            Read-only Auditor role: query submission disabled (403 enforced on API)
          </div>
        )}
      </div>

      {/* Preset Governance Scenarios */}
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs font-medium text-slate-500 mr-1">Governance presets:</span>
        {PRESET_QUERIES.map((preset) => (
          <button
            key={preset.label}
            type="button"
            onClick={() => {
              setSql(preset.sql);
              setTicketRef(preset.ticket);
              setJustification(preset.justification);
              setEvaluation(null);
              setExplanation(null);
              setExecution(null);
              setStatusMessage(null);
            }}
            className="px-2.5 py-1 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:border-slate-300 hover:bg-slate-50 transition-colors whitespace-nowrap cursor-pointer"
          >
            {preset.label}
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Editor Column */}
        <div className="lg:col-span-8 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3 bg-slate-50/70">
            <div className="flex items-center gap-3">
              <label htmlFor="target-select" className="text-xs font-medium text-slate-600">
                Target
              </label>
              <select
                id="target-select"
                value={selectedTargetId}
                onChange={(e) => setSelectedTargetId(e.target.value)}
                className="text-xs font-mono bg-white border border-slate-300 rounded-md px-2.5 py-1.5 text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-700/20 focus:border-blue-700"
              >
                {sqlTargets.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name} ({t.engine} · {t.tls_mode})
                  </option>
                ))}
              </select>
            </div>

            {activeTarget && (
              <div className="text-xs text-slate-500 font-mono truncate">
                {activeTarget.host_label}
              </div>
            )}
          </div>

          <div className="p-5 space-y-4">
            <textarea
              aria-label="SQL Statement"
              value={sql}
              onChange={(e) => setSql(e.target.value)}
              rows={6}
              spellCheck={false}
              className="w-full font-mono text-sm text-slate-900 bg-slate-50 border border-slate-300 rounded-md p-3.5 focus:outline-none focus:ring-2 focus:ring-blue-700/20 focus:border-blue-700"
              placeholder="Enter a single PostgreSQL or MySQL statement..."
            />

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div>
                <label htmlFor="ticket-ref" className="block text-xs font-medium text-slate-600 mb-1">
                  Change Ticket ID (Optional)
                </label>
                <input
                  id="ticket-ref"
                  type="text"
                  value={ticketRef}
                  onChange={(e) => setTicketRef(e.target.value)}
                  placeholder="e.g. FIN-4890"
                  className="w-full text-xs font-mono bg-white border border-slate-300 rounded-md px-3 py-2 text-slate-900 focus:outline-none focus:border-blue-700"
                />
              </div>
              <div className="sm:col-span-2">
                <label htmlFor="justification" className="block text-xs font-medium text-slate-600 mb-1">
                  Operational Justification (Required for writes / DDL)
                </label>
                <input
                  id="justification"
                  type="text"
                  value={justification}
                  onChange={(e) => setJustification(e.target.value)}
                  placeholder="Explain business reason and rollback plan for the approver..."
                  className="w-full text-xs bg-white border border-slate-300 rounded-md px-3 py-2 text-slate-900 focus:outline-none focus:border-blue-700"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-200">
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={handleEvaluate}
                  className="px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 rounded-md hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap cursor-pointer"
                >
                  Dry-Run AST Policy
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={handleExplain}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 rounded-md hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap cursor-pointer"
                >
                  <Sparkles className="w-3.5 h-3.5 text-blue-700" />
                  Read-Only Explainer
                </button>
              </div>

              <button
                type="button"
                disabled={busy}
                onClick={handleSubmit}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-blue-700 rounded-md hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap cursor-pointer"
              >
                <Play className="w-3.5 h-3.5" />
                {busy ? 'Processing...' : 'Execute / Request Approval'}
              </button>
            </div>
          </div>
        </div>

        {/* Deterministic Policy Verdict Column */}
        <div className="lg:col-span-4 space-y-4">
          <div className="bg-white border border-slate-200 rounded-lg p-5">
            <h2 className="text-sm font-semibold text-slate-900">Deterministic AST Verdict</h2>
            {!evaluation ? (
              <p className="text-xs text-slate-500 mt-2 leading-relaxed">
                Run <span className="font-medium text-slate-700">Dry-Run AST Policy</span> or submit a query to inspect risk classification, normalized audit SQL, and assigned database role.
              </p>
            ) : (
              <dl className="mt-4 space-y-3 text-xs">
                <div className="flex items-center justify-between py-1.5 border-b border-slate-100">
                  <dt className="text-slate-500">Risk Level</dt>
                  <dd
                    className={`font-mono font-semibold ${
                      evaluation.risk_level === 'CRITICAL' || evaluation.risk_level === 'UNPARSEABLE'
                        ? 'text-red-700'
                        : evaluation.risk_level === 'HIGH' || evaluation.risk_level === 'MEDIUM'
                          ? 'text-amber-700'
                          : 'text-emerald-700'
                    }`}
                  >
                    {evaluation.risk_level} / {evaluation.risk_category}
                  </dd>
                </div>
                <div className="flex items-center justify-between py-1.5 border-b border-slate-100">
                  <dt className="text-slate-500">Policy Decision</dt>
                  <dd
                    className={`font-mono font-semibold ${
                      evaluation.decision === 'BLOCK'
                        ? 'text-red-700'
                        : evaluation.decision === 'REQUIRE_APPROVAL'
                          ? 'text-amber-700'
                          : 'text-emerald-700'
                    }`}
                  >
                    {evaluation.decision}
                  </dd>
                </div>
                <div className="flex items-center justify-between py-1.5 border-b border-slate-100">
                  <dt className="text-slate-500">Agent DB Role</dt>
                  <dd className="font-mono text-slate-900">
                    {evaluation.role_type === 'read' ? 'dg_read (READ ONLY)' : 'dg_write (TX)'}
                  </dd>
                </div>
                <div className="flex items-center justify-between py-1.5 border-b border-slate-100">
                  <dt className="text-slate-500">Guardrails</dt>
                  <dd className="font-mono tabular-nums text-slate-900">
                    {evaluation.statement_timeout_ms}ms · max {evaluation.max_rows} rows
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 mb-1">Normalized Audit SQL (PII Redacted)</dt>
                  <dd className="font-mono text-[11px] bg-slate-50 border border-slate-200 rounded p-2 text-slate-800 break-all">
                    {evaluation.sql_normalized}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 mb-1">Deterministic Rationale</dt>
                  <dd className="text-slate-700 leading-relaxed">{evaluation.reasons.join(' ')}</dd>
                </div>
              </dl>
            )}
          </div>

          {explanation && (
            <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-2.5 text-xs">
              <div className="flex items-center justify-between">
                <h3 className="font-semibold text-slate-900">Read-Only Query Explainer</h3>
                <span className="font-mono text-slate-500">Tools bound: 0</span>
              </div>
              <p className="text-slate-700 leading-relaxed">{explanation.summary}</p>
              <p className="text-slate-600 leading-relaxed">{explanation.recommended_next_step}</p>
              {explanation.prompt_injection_detected && (
                <div className="text-amber-800 bg-amber-50 border border-amber-200 rounded px-3 py-2">
                  Untrusted instruction-like content detected and isolated inside{' '}
                  <span className="font-mono">&lt;untrusted_data&gt;</span>. Zero tools executed.
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Feedback Banner */}
      {statusMessage && (
        <div
          className={`flex items-center justify-between gap-4 px-4 py-3 rounded-lg border text-xs ${
            statusMessage.tone === 'success'
              ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
              : statusMessage.tone === 'warning'
                ? 'bg-amber-50 border-amber-200 text-amber-900'
                : 'bg-red-50 border-red-200 text-red-900'
          }`}
        >
          <div className="flex items-center gap-2.5">
            {statusMessage.tone === 'success' ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-700 shrink-0" />
            ) : statusMessage.tone === 'warning' ? (
              <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0" />
            ) : (
              <ShieldAlert className="w-4 h-4 text-red-700 shrink-0" />
            )}
            <span>{statusMessage.text}</span>
          </div>
          {statusMessage.tone === 'warning' && (
            <button
              type="button"
              onClick={() => onNavigate('approvals')}
              className="font-medium underline whitespace-nowrap shrink-0 cursor-pointer"
            >
              Open Approval Inbox
            </button>
          )}
        </div>
      )}

      {/* Query Execution Results Grid */}
      {execution && execution.ok && (
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between text-xs text-slate-600">
            <span className="font-semibold text-slate-900">Result Set</span>
            <span className="font-mono tabular-nums">
              {execution.row_count} rows · {execution.duration_ms}ms · {execution.role_used}
              {execution.truncated ? ' · truncated to max_rows' : ''}
            </span>
          </div>
          {execution.rows.length === 0 ? (
            <div className="p-6 text-xs text-slate-500">Query succeeded with 0 rows returned.</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 text-xs font-mono text-slate-600">
                    {execution.columns.map((col) => (
                      <th key={col} className="py-2.5 px-4 font-medium">
                        {col}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 text-xs font-mono tabular-nums">
                  {execution.rows.map((row, idx) => (
                    <tr key={idx} className="hover:bg-slate-50/70">
                      {execution.columns.map((col) => (
                        <td key={col} className="py-2.5 px-4 text-slate-800 whitespace-nowrap">
                          {String(row[col] ?? 'NULL')}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </div>
  );
};
