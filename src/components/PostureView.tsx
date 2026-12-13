import React, { useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { api, ApiError } from '../lib/api.ts';
import type { DbTarget, PostureFinding, Role } from '../server/types.ts';

interface PostureViewProps {
  targets: DbTarget[];
  findings: PostureFinding[];
  role: Role;
  onDataChanged: () => void;
}

export const PostureView: React.FC<PostureViewProps> = ({
  targets,
  findings,
  role,
  onDataChanged,
}) => {
  const [severityFilter, setSeverityFilter] = useState<'ALL' | 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'>('ALL');
  const [scanningId, setScanningId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ tone: 'success' | 'error'; text: string } | null>(null);

  const canScan = role === 'owner' || role === 'admin';
  const filtered =
    severityFilter === 'ALL' ? findings : findings.filter((f) => f.severity === severityFilter);

  const handleScan = async (targetId: string) => {
    setScanningId(targetId);
    setFeedback(null);
    try {
      const res = await api.runPostureScan(targetId);
      setFeedback({
        tone: 'success',
        text: `Completed posture scan for '${res.target.name}' [${res.scan_mode}] (${res.findings.length} checks evaluated). ${res.scan_note}`,
      });
      onDataChanged();
    } catch (err) {
      setFeedback({
        tone: 'error',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Posture scan failed.',
      });
    } finally {
      setScanningId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">Security Posture</h1>
          <p className="text-sm text-slate-600 mt-1">
            Read-only catalog inspection for PostgreSQL and MySQL dispatched via authenticated edge agents, with explicit provenance labeling for sandbox and unintegrated engines.
          </p>
        </div>

        <div className="inline-flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg">
          {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => setSeverityFilter(sev)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                severityFilter === sev
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {sev}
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

      {/* Target Scan Trigger Strip */}
      <div className="bg-white border border-slate-200 rounded-lg p-4 flex flex-wrap items-center justify-between gap-3">
        <span className="text-xs font-medium text-slate-700">
          On-demand posture scan by target:
        </span>
        <div className="flex flex-wrap items-center gap-2">
          {targets.map((t) => (
            <button
              key={t.id}
              type="button"
              disabled={!canScan || scanningId === t.id}
              onClick={() => handleScan(t.id)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono text-slate-800 bg-slate-50 border border-slate-200 rounded-md hover:bg-slate-100 disabled:opacity-50 whitespace-nowrap cursor-pointer"
            >
              <RefreshCw className={`w-3 h-3 ${scanningId === t.id ? 'animate-spin' : ''}`} />
              {t.name}
            </button>
          ))}
        </div>
      </div>

      {/* Findings Table */}
      <section className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-200">
        {filtered.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-600">
            No posture findings match the selected severity filter.
          </div>
        ) : (
          filtered.map((f) => {
            const scanMode =
              typeof f.evidence?.scan_mode === 'string' ? f.evidence.scan_mode : null;
            return (
              <div key={f.id} className="p-5 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`font-mono font-semibold ${
                        f.severity === 'CRITICAL'
                          ? 'text-red-700'
                          : f.severity === 'HIGH'
                            ? 'text-amber-700'
                            : f.severity === 'MEDIUM'
                              ? 'text-amber-600'
                              : 'text-emerald-700'
                      }`}
                    >
                      {f.severity}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono text-slate-800">{f.check_code}</span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono text-slate-600">
                      {f.target_name} ({f.engine})
                    </span>
                    {scanMode && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono text-slate-500">{scanMode}</span>
                      </>
                    )}
                  </div>
                  <span
                    className={`font-mono font-medium ${
                      f.status === 'OPEN' ? 'text-amber-700' : 'text-emerald-700'
                    }`}
                  >
                    {f.status}
                  </span>
                </div>
                <div className="text-sm font-medium text-slate-900">{f.title}</div>
                <p className="text-xs text-slate-600">{f.remediation}</p>
                <pre className="text-[11px] font-mono text-slate-700 bg-slate-50 border border-slate-200/80 rounded px-3 py-2 overflow-x-auto">
                  {JSON.stringify(f.evidence)}
                </pre>
              </div>
            );
          })
        )}
      </section>
    </div>
  );
};
