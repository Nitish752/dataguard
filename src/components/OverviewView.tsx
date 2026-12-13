import React from 'react';
import { ArrowRight, ShieldCheck } from 'lucide-react';
import type {
  AuditEvent,
  DbTarget,
  PostureFinding,
  QueryRequest,
} from '../server/types.ts';
import type { AgentWithWs } from '../lib/api.ts';

interface OverviewViewProps {
  orgName: string;
  targets: DbTarget[];
  agents: AgentWithWs[];
  requests: QueryRequest[];
  findings: PostureFinding[];
  auditEvents: AuditEvent[];
  chainStatus: { valid: boolean; checked_count: number; head_hash: string | null } | null;
  onNavigate: (tab: string) => void;
}

function riskTextColor(risk: string | null): string {
  if (risk === 'CRITICAL' || risk === 'UNPARSEABLE') return 'text-red-700 font-semibold';
  if (risk === 'HIGH') return 'text-amber-700 font-semibold';
  if (risk === 'MEDIUM') return 'text-amber-700 font-medium';
  return 'text-emerald-700 font-medium';
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  orgName,
  targets,
  agents,
  requests,
  findings,
  auditEvents,
  chainStatus,
  onNavigate,
}) => {
  const pendingRequests = requests.filter((r) => r.status === 'pending');
  const openFindings = findings.filter((f) => f.status === 'OPEN');
  const healthyAgents = agents.filter((a) => a.status === 'HEALTHY');

  return (
    <div className="space-y-6">
      {/* Header summary */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Operations Overview
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Isolated tenant posture, active approval queue, and cryptographic audit status for {orgName}.
          </p>
        </div>
        <button
          type="button"
          onClick={() => onNavigate('workbench')}
          className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-700 rounded-md hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          Open SQL Workbench
          <ArrowRight className="w-4 h-4" />
        </button>
      </div>

      {/* 4-column metric strip (flat single-elevation border, tabular-nums) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <div className="text-xs font-medium text-slate-500">Governed Targets</div>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900">
              {targets.length}
            </span>
            <span className="text-xs text-slate-500 font-mono tabular-nums">
              {healthyAgents.length}/{agents.length} agents healthy
            </span>
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <div className="text-xs font-medium text-slate-500">Pending Approvals</div>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900">
              {pendingRequests.length}
            </span>
            <button
              type="button"
              onClick={() => onNavigate('approvals')}
              className="text-xs font-medium text-blue-700 hover:underline whitespace-nowrap cursor-pointer"
            >
              Review queue
            </button>
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <div className="text-xs font-medium text-slate-500">Open Posture Findings</div>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900">
              {openFindings.length}
            </span>
            <span className="text-xs text-amber-700 font-medium">
              {openFindings.filter((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH').length} high priority
            </span>
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <div className="text-xs font-medium text-slate-500">Audit Hash Chain</div>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900">
              {chainStatus?.checked_count ?? auditEvents.length}
            </span>
            <span
              className={`text-xs font-medium ${
                chainStatus?.valid !== false ? 'text-emerald-700' : 'text-red-700'
              }`}
            >
              {chainStatus?.valid !== false ? 'Chain verified' : 'Tamper alert'}
            </span>
          </div>
        </div>
      </div>

      {/* Main 2-column operational panels */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Pending Approval Queue */}
        <section className="lg:col-span-7 bg-white border border-slate-200 rounded-lg">
          <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">Awaiting Human Approval</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Writes and DDL changes require an independent approver before a single-use lease is issued.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('approvals')}
              className="text-xs font-medium text-blue-700 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
            >
              View all
            </button>
          </div>

          {pendingRequests.length === 0 ? (
            <div className="p-8 text-center">
              <p className="text-sm text-slate-600">No pending approval requests for this tenant.</p>
              <button
                type="button"
                onClick={() => onNavigate('workbench')}
                className="mt-3 px-3 py-1.5 text-xs font-medium text-blue-700 border border-blue-200 rounded-md hover:bg-blue-50 cursor-pointer"
              >
                Submit a governed query
              </button>
            </div>
          ) : (
            <div className="divide-y divide-slate-200">
              {pendingRequests.slice(0, 5).map((req) => (
                <div key={req.id} className="px-5 py-3.5 hover:bg-slate-50/70 transition-colors">
                  <div className="flex items-center justify-between gap-3 text-xs text-slate-500">
                    <div className="flex items-center gap-2 min-w-0 truncate">
                      <span className={riskTextColor(req.risk_level)}>{req.risk_level}</span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono text-slate-700">{req.target_name}</span>
                      {req.ticket_ref && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono">{req.ticket_ref}</span>
                        </>
                      )}
                    </div>
                    <span className="whitespace-nowrap shrink-0">{req.requester_name}</span>
                  </div>
                  <pre className="mt-2 text-xs font-mono text-slate-800 bg-slate-50 border border-slate-200/80 rounded px-3 py-2 overflow-x-auto">
                    {req.sql_text}
                  </pre>
                  {req.justification && (
                    <p className="mt-1.5 text-xs text-slate-600">{req.justification}</p>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>

        {/* Outbound Agents & Audit Integrity */}
        <section className="lg:col-span-5 bg-white border border-slate-200 rounded-lg">
          <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">Outbound Edge Agents</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Zero inbound firewall ports; target DSNs stay inside customer perimeter.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('targets')}
              className="text-xs font-medium text-blue-700 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
            >
              Manage
            </button>
          </div>
          <div className="divide-y divide-slate-200">
            {agents.map((agent) => (
              <div key={agent.id} className="px-5 py-3.5 flex items-center justify-between gap-4">
                <div className="min-w-0">
                  <div className="text-sm font-medium text-slate-900 truncate">{agent.name}</div>
                  <div className="text-xs text-slate-500 font-mono tabular-nums mt-0.5">
                    v{agent.version} · {agent.ws_connected ? 'WSS tunnel live' : 'Registered'}
                  </div>
                </div>
                <span
                  className={`text-xs font-medium whitespace-nowrap shrink-0 ${
                    agent.status === 'HEALTHY' ? 'text-emerald-700' : 'text-amber-700'
                  }`}
                >
                  {agent.status}
                </span>
              </div>
            ))}
          </div>

          <div className="px-5 py-4 border-t border-slate-200 bg-slate-50/60">
            <div className="flex items-start gap-2.5">
              <ShieldCheck className="w-4 h-4 text-emerald-700 shrink-0 mt-0.5" />
              <div className="text-xs text-slate-600 leading-relaxed">
                <span className="font-medium text-slate-900">Latest Audit Chain Head:</span>{' '}
                <span className="font-mono text-slate-700">
                  {chainStatus?.head_hash ? `${chainStatus.head_hash.slice(0, 20)}...` : 'No events'}
                </span>
              </div>
            </div>
          </div>
        </section>
      </div>

      {/* Recent Immutable Audit Events */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
          <h2 className="text-sm font-semibold text-slate-900">Recent Audit Ledger Entries</h2>
          <button
            type="button"
            onClick={() => onNavigate('audit')}
            className="text-xs font-medium text-blue-700 hover:underline whitespace-nowrap cursor-pointer"
          >
            Inspect full ledger
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                <th className="py-2.5 px-4 font-mono">Seq</th>
                <th className="py-2.5 px-4">Actor</th>
                <th className="py-2.5 px-4">Event</th>
                <th className="py-2.5 px-4">Target</th>
                <th className="py-2.5 px-4">Normalized SQL</th>
                <th className="py-2.5 px-4">Outcome</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-xs">
              {auditEvents.slice(0, 6).map((evt) => (
                <tr key={evt.id} className="hover:bg-slate-50/70">
                  <td className="py-2.5 px-4 font-mono tabular-nums text-slate-500">#{evt.seq_num}</td>
                  <td className="py-2.5 px-4 text-slate-700 whitespace-nowrap">{evt.actor_email}</td>
                  <td className="py-2.5 px-4 font-mono text-slate-900 whitespace-nowrap">{evt.event_type}</td>
                  <td className="py-2.5 px-4 font-mono text-slate-600 whitespace-nowrap">
                    {evt.target_name ?? '—'}
                  </td>
                  <td className="py-2.5 px-4 font-mono text-slate-700 max-w-md truncate">
                    {evt.sql_normalized ?? '—'}
                  </td>
                  <td className="py-2.5 px-4 font-mono text-slate-700 whitespace-nowrap">{evt.outcome}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
