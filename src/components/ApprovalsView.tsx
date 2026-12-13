import React, { useState } from 'react';
import { Ban, Check, Play, X } from 'lucide-react';
import { api, ApiError } from '../lib/api.ts';
import type { AuthSession, QueryRequest } from '../server/types.ts';

interface ApprovalsViewProps {
  requests: QueryRequest[];
  session: AuthSession;
  onDataChanged: () => void;
}

const STATUS_TABS = ['all', 'pending', 'approved', 'executed', 'revoked', 'rejected', 'blocked'] as const;

export const ApprovalsView: React.FC<ApprovalsViewProps> = ({
  requests,
  session,
  onDataChanged,
}) => {
  const [filter, setFilter] = useState<(typeof STATUS_TABS)[number]>('all');
  const [commentById, setCommentById] = useState<Record<string, string>>({});
  const [feedback, setFeedback] = useState<{ tone: 'success' | 'error'; text: string } | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const filtered = filter === 'all' ? requests : requests.filter((r) => r.status === filter);
  const canApproveRole =
    session.role === 'owner' || session.role === 'admin' || session.role === 'approver';

  const handleDecide = async (req: QueryRequest, decision: 'approved' | 'rejected') => {
    setBusyId(req.id);
    setFeedback(null);
    try {
      const res = await api.decideRequest(
        req.id,
        decision,
        commentById[req.id] || (decision === 'approved' ? 'Verified ticket and WHERE predicate.' : 'Rejected during security review.')
      );
      setFeedback({
        tone: 'success',
        text:
          decision === 'approved'
            ? `Request approved. Single-use signed execution lease issued (${res.lease_id?.slice(0, 12)}...).`
            : 'Request rejected and logged to immutable audit trail.',
      });
      onDataChanged();
    } catch (err) {
      setFeedback({
        tone: 'error',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Approval decision failed.',
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleExecuteLease = async (req: QueryRequest) => {
    setBusyId(req.id);
    setFeedback(null);
    try {
      const res = await api.executeApprovedRequest(req.id);
      setFeedback({
        tone: res.execution.ok ? 'success' : 'error',
        text: res.execution.ok
          ? `Signed lease consumed and executed via ${res.execution.role_used} (${res.execution.rows_affected} rows affected, ${res.execution.duration_ms}ms).`
          : `Execution error: ${res.execution.error}`,
      });
      onDataChanged();
    } catch (err) {
      setFeedback({
        tone: 'error',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Lease execution failed.',
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleRevoke = async (req: QueryRequest) => {
    setBusyId(req.id);
    setFeedback(null);
    try {
      const res = await api.revokeApproval(
        req.id,
        commentById[req.id]?.trim() || 'Revoked prior to execution'
      );
      setFeedback({
        tone: 'success',
        text: res.lease_revoked
          ? 'Approval and its single-use execution lease have been revoked and logged.'
          : 'Pending query request has been revoked and logged.',
      });
      onDataChanged();
    } catch (err) {
      setFeedback({
        tone: 'error',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Revocation failed.',
      });
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">Approval Inbox</h1>
          <p className="text-sm text-slate-600 mt-1">
            Separation of duties (<span className="font-mono">requester_id != approver_id</span>) and single-use signed execution leases.
          </p>
        </div>

        {/* Segmented filter tabs (interactive buttons) */}
        <div className="inline-flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg overflow-x-auto">
          {STATUS_TABS.map((tab) => (
            <button
              key={tab}
              type="button"
              onClick={() => setFilter(tab)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                filter === tab
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {tab.charAt(0).toUpperCase() + tab.slice(1)}
            </button>
          ))}
        </div>
      </div>

      {feedback && (
        <div
          className={`px-4 py-3 rounded-lg border text-xs ${
            feedback.tone === 'success'
              ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
              : 'bg-red-50 border-red-200 text-red-900'
          }`}
        >
          {feedback.text}
        </div>
      )}

      {filtered.length === 0 ? (
        <div className="bg-white border border-slate-200 rounded-lg p-10 text-center">
          <p className="text-sm text-slate-600">No query requests match the selected status filter.</p>
        </div>
      ) : (
        <div className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-200">
          {filtered.map((req) => {
            const isSelf = req.requester_id === session.user_id;
            const statusColor =
              req.status === 'executed'
                ? 'text-emerald-700'
                : req.status === 'approved'
                  ? 'text-blue-700'
                  : req.status === 'pending'
                    ? 'text-amber-700'
                    : 'text-red-700';

            return (
              <div key={req.id} className="p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
                    <span className={`font-mono font-semibold uppercase ${statusColor}`}>
                      {req.status}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span
                      className={`font-mono font-semibold ${
                        req.risk_level === 'CRITICAL'
                          ? 'text-red-700'
                          : req.risk_level === 'HIGH' || req.risk_level === 'MEDIUM'
                            ? 'text-amber-700'
                            : 'text-emerald-700'
                      }`}
                    >
                      {req.risk_level} ({req.risk_category})
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono text-slate-800">{req.target_name}</span>
                    {req.ticket_ref && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono text-slate-700">Ticket {req.ticket_ref}</span>
                      </>
                    )}
                  </div>

                  <div className="text-xs text-slate-500 font-mono tabular-nums">
                    Requester: {req.requester_name} ({req.requester_email})
                  </div>
                </div>

                <pre className="text-xs font-mono text-slate-900 bg-slate-50 border border-slate-200 rounded-md px-3.5 py-2.5 overflow-x-auto">
                  {req.sql_text}
                </pre>

                <div className="flex flex-wrap items-center justify-between gap-4 text-xs">
                  <div className="text-slate-600">
                    <span className="font-medium text-slate-800">Justification:</span>{' '}
                    {req.justification || 'None provided'}
                  </div>
                  <div className="font-mono text-slate-500 tabular-nums">
                    AST {req.ast_hash.slice(0, 14)} · Approvals {req.approval_count ?? 0}/
                    {req.required_approvals}
                  </div>
                </div>

                {req.status === 'pending' && (
                  <div className="pt-3 border-t border-slate-100 flex flex-wrap items-center justify-between gap-3">
                    <input
                      type="text"
                      value={commentById[req.id] ?? ''}
                      onChange={(e) =>
                        setCommentById((prev) => ({ ...prev, [req.id]: e.target.value }))
                      }
                      placeholder="Review note (recorded in audit log)..."
                      className="flex-1 min-w-[220px] text-xs bg-white border border-slate-300 rounded-md px-3 py-1.5 text-slate-900 focus:outline-none focus:border-blue-700"
                    />
                    <div className="flex items-center gap-2">
                      {isSelf && (
                        <span className="text-xs text-amber-700 mr-1">
                          Self-approval blocked (switch to Approver/Admin/Owner)
                        </span>
                      )}
                      {!canApproveRole && !isSelf && (
                        <span className="text-xs text-slate-500 mr-1">
                          Role {session.role} cannot approve
                        </span>
                      )}
                      {canApproveRole && (
                        <button
                          type="button"
                          disabled={busyId === req.id}
                          onClick={() => handleRevoke(req)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap cursor-pointer"
                        >
                          <Ban className="w-3.5 h-3.5" />
                          Revoke
                        </button>
                      )}
                      <button
                        type="button"
                        disabled={busyId === req.id}
                        onClick={() => handleDecide(req, 'rejected')}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-red-700 bg-white border border-red-200 rounded-md hover:bg-red-50 disabled:opacity-50 whitespace-nowrap cursor-pointer"
                      >
                        <X className="w-3.5 h-3.5" />
                        Reject
                      </button>
                      <button
                        type="button"
                        disabled={busyId === req.id}
                        onClick={() => handleDecide(req, 'approved')}
                        className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-blue-700 rounded-md hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap cursor-pointer"
                      >
                        <Check className="w-3.5 h-3.5" />
                        Approve &amp; Issue Lease
                      </button>
                    </div>
                  </div>
                )}

                {req.status === 'approved' && req.lease_id && (
                  <div className="pt-3 border-t border-slate-100 flex flex-wrap items-center justify-between gap-3">
                    <div className="text-xs font-mono text-slate-600">
                      Signed single-use lease ready: {req.lease_id.slice(0, 18)}...
                    </div>
                    <div className="flex items-center gap-2">
                      {canApproveRole && (
                        <button
                          type="button"
                          disabled={busyId === req.id}
                          onClick={() => handleRevoke(req)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-red-700 bg-white border border-red-200 rounded-md hover:bg-red-50 disabled:opacity-50 whitespace-nowrap cursor-pointer"
                        >
                          <Ban className="w-3.5 h-3.5" />
                          Revoke Lease
                        </button>
                      )}
                      <button
                        type="button"
                        disabled={busyId === req.id || session.role === 'auditor'}
                        onClick={() => handleExecuteLease(req)}
                        className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-emerald-700 rounded-md hover:bg-emerald-800 disabled:opacity-50 whitespace-nowrap cursor-pointer"
                      >
                        <Play className="w-3.5 h-3.5" />
                        Execute Signed Lease Once
                      </button>
                    </div>
                  </div>
                )}

                {req.status === 'executed' && req.execution_summary && (
                  <div className="pt-2 border-t border-slate-100 flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-slate-600 tabular-nums">
                    <span>
                      Executed via {req.execution_summary.role_used} ·{' '}
                      {req.execution_summary.rows_affected} rows affected ·{' '}
                      {req.execution_summary.duration_ms}ms
                    </span>
                    <button
                      type="button"
                      onClick={() => handleExecuteLease(req)}
                      className="text-xs font-sans font-medium text-slate-600 hover:text-red-700 underline cursor-pointer"
                    >
                      Test Lease Replay Guard (409)
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
