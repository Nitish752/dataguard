import React, { useEffect, useState } from 'react';
import { api, ApiError } from '../lib/api.ts';
import type { PlanCode, Policy, PolicyRules, Role, Subscription } from '../server/types.ts';

interface PoliciesBillingViewProps {
  policies: Policy[];
  subscription: Subscription | null;
  usage: { connections_used: number; users_used: number };
  plans: Record<
    PlanCode,
    { label: string; priceMonthly: number; maxConnections: number; maxUsers: number; retentionDays: number }
  > | null;
  role: Role;
  onDataChanged: () => void;
}

export const PoliciesBillingView: React.FC<PoliciesBillingViewProps> = ({
  policies,
  subscription,
  usage,
  plans,
  role,
  onDataChanged,
}) => {
  const [selectedPolicyId, setSelectedPolicyId] = useState(policies[0]?.id ?? '');
  const activePolicy = policies.find((p) => p.id === selectedPolicyId) ?? policies[0];
  const [rules, setRules] = useState<PolicyRules | null>(activePolicy?.rules ?? null);
  const [feedback, setFeedback] = useState<{ tone: 'success' | 'error'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (activePolicy) {
      setSelectedPolicyId(activePolicy.id);
      setRules(activePolicy.rules);
    }
  }, [activePolicy?.id]);

  const canManagePolicies = role === 'owner' || role === 'admin';
  const canManageBilling = role === 'owner';

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activePolicy || !rules) return;
    setBusy(true);
    setFeedback(null);
    try {
      await api.updatePolicy(activePolicy.id, rules);
      setFeedback({ tone: 'success', text: `Updated policy '${activePolicy.name}' and appended audit event.` });
      onDataChanged();
    } catch (err) {
      setFeedback({
        tone: 'error',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Failed to update policy.',
      });
    } finally {
      setBusy(false);
    }
  };

  const handleSwitchPlan = async (planCode: PlanCode) => {
    setBusy(true);
    setFeedback(null);
    try {
      const res = await api.checkoutPlan(planCode);
      setFeedback({
        tone: 'success',
        text: `Sandbox Stripe webhook (${res.stripe_event_id}) transitioned plan to ${planCode.toUpperCase()} (${res.subscription.max_connections} max targets).`,
      });
      onDataChanged();
    } catch (err) {
      setFeedback({
        tone: 'error',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Plan change failed.',
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">Policies &amp; Subscription</h1>
        <p className="text-sm text-slate-600 mt-1">
          Configure deterministic SQL governance thresholds and manage tenant connection entitlements.
        </p>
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

      {/* Policy Editor */}
      {activePolicy && rules && (
        <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 pb-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">Workspace SQL Policy Engine</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Enforced deterministically on AST output before any agent lease is signed.
              </p>
            </div>
            <select
              value={activePolicy.id}
              onChange={(e) => {
                const found = policies.find((p) => p.id === e.target.value);
                if (found) {
                  setSelectedPolicyId(found.id);
                  setRules(found.rules);
                }
              }}
              className="text-xs bg-white border border-slate-300 rounded-md px-3 py-1.5 text-slate-900"
            >
              {policies.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>

          <form onSubmit={handleSavePolicy} className="space-y-5 text-xs">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <label className="flex items-center justify-between gap-4 p-3 border border-slate-200 rounded-md">
                <span className="text-slate-800 font-medium">Allow read-only SELECT under dg_read</span>
                <input
                  type="checkbox"
                  checked={rules.allow_read}
                  disabled={!canManagePolicies}
                  onChange={(e) => setRules({ ...rules, allow_read: e.target.checked })}
                />
              </label>
              <label className="flex items-center justify-between gap-4 p-3 border border-slate-200 rounded-md">
                <span className="text-slate-800 font-medium">Require approval for bounded INSERT/UPDATE/DELETE</span>
                <input
                  type="checkbox"
                  checked={rules.require_approval_bounded_write}
                  disabled={!canManagePolicies}
                  onChange={(e) =>
                    setRules({ ...rules, require_approval_bounded_write: e.target.checked })
                  }
                />
              </label>
              <label className="flex items-center justify-between gap-4 p-3 border border-slate-200 rounded-md">
                <span className="text-slate-800 font-medium">Require approval for DDL &amp; privilege changes</span>
                <input
                  type="checkbox"
                  checked={rules.require_approval_ddl_privilege}
                  disabled={!canManagePolicies}
                  onChange={(e) =>
                    setRules({ ...rules, require_approval_ddl_privilege: e.target.checked })
                  }
                />
              </label>
              <label className="flex items-center justify-between gap-4 p-3 border border-slate-200 rounded-md">
                <span className="text-slate-800 font-medium">Hard-block CRITICAL destructive statements</span>
                <input
                  type="checkbox"
                  checked={rules.block_destructive}
                  disabled={!canManagePolicies}
                  onChange={(e) => setRules({ ...rules, block_destructive: e.target.checked })}
                />
              </label>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
              <div>
                <label className="block font-medium text-slate-600 mb-1">Max Rows Cap</label>
                <input
                  type="number"
                  min={10}
                  max={5000}
                  disabled={!canManagePolicies}
                  value={rules.max_rows}
                  onChange={(e) => setRules({ ...rules, max_rows: Number(e.target.value) })}
                  className="w-full font-mono tabular-nums bg-white border border-slate-300 rounded-md px-3 py-2 text-slate-900"
                />
              </div>
              <div>
                <label className="block font-medium text-slate-600 mb-1">Statement Timeout (ms)</label>
                <input
                  type="number"
                  min={500}
                  max={60000}
                  disabled={!canManagePolicies}
                  value={rules.statement_timeout_ms}
                  onChange={(e) =>
                    setRules({ ...rules, statement_timeout_ms: Number(e.target.value) })
                  }
                  className="w-full font-mono tabular-nums bg-white border border-slate-300 rounded-md px-3 py-2 text-slate-900"
                />
              </div>
              <div>
                <label className="block font-medium text-slate-600 mb-1">Execution Lease TTL (min)</label>
                <input
                  type="number"
                  min={5}
                  max={60}
                  disabled={!canManagePolicies}
                  value={rules.lease_ttl_minutes}
                  onChange={(e) =>
                    setRules({ ...rules, lease_ttl_minutes: Number(e.target.value) })
                  }
                  className="w-full font-mono tabular-nums bg-white border border-slate-300 rounded-md px-3 py-2 text-slate-900"
                />
              </div>
            </div>

            <div className="flex justify-end">
              <button
                type="submit"
                disabled={busy || !canManagePolicies}
                className="px-4 py-2 font-medium text-white bg-blue-700 rounded-md hover:bg-blue-800 disabled:opacity-50 cursor-pointer"
              >
                {canManagePolicies ? 'Save Policy Rules' : 'Requires Owner or Admin Role'}
              </button>
            </div>
          </form>
        </section>
      )}

      {/* Subscription & Plan Matrix */}
      {subscription && plans && (
        <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 pb-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">Plan &amp; Quota Entitlements</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Current plan: <span className="font-mono font-semibold text-slate-900 uppercase">{subscription.plan_code}</span> · Status: {subscription.status}
              </p>
            </div>
            <div className="text-xs font-mono tabular-nums text-slate-700">
              Targets: {usage.connections_used}/{subscription.max_connections} · Seats: {usage.users_used}/{subscription.max_users} · Audit Retention: {subscription.retention_days}d
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            {(Object.keys(plans) as PlanCode[]).map((code) => {
              const p = plans[code];
              const isCurrent = subscription.plan_code === code;
              return (
                <div
                  key={code}
                  className={`border rounded-lg p-4 flex flex-col justify-between gap-4 ${
                    isCurrent ? 'border-blue-700 bg-blue-50/30' : 'border-slate-200 bg-white'
                  }`}
                >
                  <div>
                    <div className="text-sm font-semibold text-slate-900">{p.label}</div>
                    <div className="mt-1 font-mono tabular-nums text-xl font-semibold text-slate-900">
                      ${p.priceMonthly}
                      <span className="text-xs font-sans font-normal text-slate-500">/mo</span>
                    </div>
                    <ul className="mt-3 space-y-1.5 text-xs text-slate-600 font-mono tabular-nums">
                      <li>Up to {p.maxConnections} DB targets</li>
                      <li>Up to {p.maxUsers} team seats</li>
                      <li>{p.retentionDays}-day audit retention</li>
                    </ul>
                  </div>

                  <button
                    type="button"
                    disabled={busy || isCurrent || !canManageBilling}
                    onClick={() => handleSwitchPlan(code)}
                    className={`w-full px-3 py-2 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                      isCurrent
                        ? 'bg-slate-100 text-slate-500 cursor-default'
                        : 'bg-slate-900 text-white hover:bg-slate-800 disabled:opacity-50'
                    }`}
                  >
                    {isCurrent
                      ? 'Active Plan'
                      : canManageBilling
                        ? `Switch to ${p.label}`
                        : 'Owner Only'}
                  </button>
                </div>
              );
            })}
          </div>
        </section>
      )}
    </div>
  );
};
