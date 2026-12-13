import React, { useState } from 'react';
import { Download, ShieldCheck, ShieldAlert } from 'lucide-react';
import { api, ApiError } from '../lib/api.ts';
import type { AuditEvent, Role } from '../server/types.ts';

interface AuditLedgerViewProps {
  events: AuditEvent[];
  scope: string;
  role: Role;
  chainStatus: {
    valid: boolean;
    checked_count: number;
    broken_at_seq: number | null;
    reason?: string;
    head_hash: string | null;
  } | null;
  onVerifyChain: () => Promise<void>;
}

const EVENT_FILTERS = [
  'all',
  'QUERY_EXECUTED',
  'POLICY_BLOCKED',
  'APPROVAL_REQUESTED',
  'QUERY_APPROVED',
  'APPROVED_QUERY_EXECUTED',
  'AGENT_PAIRED',
] as const;

export const AuditLedgerView: React.FC<AuditLedgerViewProps> = ({
  events,
  scope,
  role,
  chainStatus,
  onVerifyChain,
}) => {
  const [filter, setFilter] = useState<string>('all');
  const [search, setSearch] = useState('');
  const [feedback, setFeedback] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);

  const canExport = role !== 'operator';

  const filtered = events.filter((e) => {
    if (filter !== 'all' && e.event_type !== filter) return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      return (
        e.actor_email.toLowerCase().includes(q) ||
        e.event_type.toLowerCase().includes(q) ||
        (e.sql_normalized ?? '').toLowerCase().includes(q) ||
        (e.target_name ?? '').toLowerCase().includes(q)
      );
    }
    return true;
  });

  const handleVerify = async () => {
    setVerifying(true);
    setFeedback(null);
    try {
      await onVerifyChain();
      setFeedback('SHA-256 hash chain recomputed from genesis block.');
    } finally {
      setVerifying(false);
    }
  };

  const handleExport = async (format: 'json' | 'csv') => {
    setFeedback(null);
    try {
      const content = await api.exportAudit(format);
      const blob = new Blob([content], {
        type: format === 'csv' ? 'text/csv;charset=utf-8' : 'application/json',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `dataguard-audit-ledger.${format}`;
      a.click();
      URL.revokeObjectURL(url);
      setFeedback(`Exported ${events.length} audit events as ${format.toUpperCase()}.`);
    } catch (err) {
      setFeedback(err instanceof ApiError ? `${err.code}: ${err.message}` : 'Export failed.');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">Immutable Audit Ledger</h1>
          <p className="text-sm text-slate-600 mt-1">
            Append-only log with per-tenant SHA-256 hash chaining (<span className="font-mono">prev_hash -&gt; event_hash</span>) and literal PII redaction (<span className="font-mono">$1, $2</span>).
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={verifying}
            onClick={handleVerify}
            className="px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 rounded-md hover:bg-slate-50 whitespace-nowrap cursor-pointer"
          >
            {verifying ? 'Verifying...' : 'Verify SHA-256 Chain'}
          </button>
          <button
            type="button"
            disabled={!canExport}
            onClick={() => handleExport('csv')}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 rounded-md hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            CSV
          </button>
          <button
            type="button"
            disabled={!canExport}
            onClick={() => handleExport('json')}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-700 rounded-md hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Export JSON
          </button>
        </div>
      </div>

      {/* Cryptographic Verification Strip */}
      <div className="bg-white border border-slate-200 rounded-lg p-4 flex flex-wrap items-center justify-between gap-4 text-xs">
        <div className="flex items-center gap-3">
          {chainStatus?.valid !== false ? (
            <ShieldCheck className="w-5 h-5 text-emerald-700 shrink-0" />
          ) : (
            <ShieldAlert className="w-5 h-5 text-red-700 shrink-0" />
          )}
          <div>
            <div className="font-semibold text-slate-900">
              {chainStatus?.valid !== false
                ? `Hash Chain Intact (${chainStatus?.checked_count ?? events.length} events verified)`
                : `Tamper Detected at seq #${chainStatus?.broken_at_seq}`}
            </div>
            <div className="text-slate-500 font-mono mt-0.5">
              Head Hash: {chainStatus?.head_hash ?? 'GENESIS'}
            </div>
          </div>
        </div>
        <div className="text-slate-500">
          Visibility scope:{' '}
          <span className="font-mono text-slate-800">
            {scope === 'own_events_only' ? 'Own actions only (Operator RBAC)' : 'Organization-wide'}
          </span>
        </div>
      </div>

      {feedback && (
        <div className="px-4 py-2.5 text-xs bg-slate-100 border border-slate-200 rounded-md text-slate-800">
          {feedback}
        </div>
      )}

      {/* Search & Filter */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <input
          type="search"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Filter by actor email, target, event, or SQL..."
          className="w-full sm:w-80 text-xs bg-white border border-slate-300 rounded-md px-3 py-2 text-slate-900 focus:outline-none focus:border-blue-700"
        />
        <select
          aria-label="Filter by event type"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          className="text-xs font-mono bg-white border border-slate-300 rounded-md px-3 py-2 text-slate-800"
        >
          {EVENT_FILTERS.map((f) => (
            <option key={f} value={f}>
              {f === 'all' ? 'All Event Types' : f}
            </option>
          ))}
        </select>
      </div>

      {/* Ledger Table */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                <th className="py-2.5 px-4 font-mono">Seq</th>
                <th className="py-2.5 px-4">Time</th>
                <th className="py-2.5 px-4">Actor</th>
                <th className="py-2.5 px-4">Event</th>
                <th className="py-2.5 px-4">Target</th>
                <th className="py-2.5 px-4">Normalized SQL</th>
                <th className="py-2.5 px-4">Outcome</th>
                <th className="py-2.5 px-4 font-mono">Event Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-xs">
              {filtered.map((evt) => (
                <tr key={evt.id} className="hover:bg-slate-50/70">
                  <td className="py-2.5 px-4 font-mono tabular-nums text-slate-500">#{evt.seq_num}</td>
                  <td className="py-2.5 px-4 font-mono tabular-nums text-slate-500 whitespace-nowrap">
                    {new Date(evt.created_at).toLocaleTimeString()}
                  </td>
                  <td className="py-2.5 px-4 text-slate-700 whitespace-nowrap">{evt.actor_email}</td>
                  <td className="py-2.5 px-4 font-mono text-slate-900 whitespace-nowrap">{evt.event_type}</td>
                  <td className="py-2.5 px-4 font-mono text-slate-600 whitespace-nowrap">
                    {evt.target_name ?? '—'}
                  </td>
                  <td className="py-2.5 px-4 font-mono text-slate-800 max-w-sm truncate" title={evt.sql_normalized ?? ''}>
                    {evt.sql_normalized ?? '—'}
                  </td>
                  <td className="py-2.5 px-4 font-mono text-slate-700 whitespace-nowrap">{evt.outcome}</td>
                  <td className="py-2.5 px-4 font-mono text-slate-500 whitespace-nowrap" title={evt.event_hash}>
                    {evt.event_hash.slice(0, 14)}…
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
