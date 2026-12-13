import React, { useState } from 'react';
import { Ban, KeyRound, Plus, Terminal } from 'lucide-react';
import { api, ApiError, type AgentWithWs } from '../lib/api.ts';
import type { DbEngine, DbTarget, Role, Workspace } from '../server/types.ts';

interface TargetsAgentsViewProps {
  workspaces: Workspace[];
  activeWorkspaceId: string;
  agents: AgentWithWs[];
  targets: DbTarget[];
  role: Role;
  onDataChanged: () => void;
}

export const TargetsAgentsView: React.FC<TargetsAgentsViewProps> = ({
  workspaces,
  activeWorkspaceId,
  agents,
  targets,
  role,
  onDataChanged,
}) => {
  const canManage = role === 'owner' || role === 'admin';

  // Pairing Wizard State
  const [agentName, setAgentName] = useState('edge-eu-west-prod-02');
  const [pairingOutput, setPairingOutput] = useState<{
    token: string;
    expires_at: string;
    docker_command: string;
  } | null>(null);

  // Target Form State
  const [targetName, setTargetName] = useState('');
  const [engine, setEngine] = useState<DbEngine>('postgres');
  const [hostLabel, setHostLabel] = useState('analytics-ro-primary.vpc.label');
  const [readRef, setReadRef] = useState('DG_TARGET_ANALYTICS_READ_DSN');
  const [writeRef, setWriteRef] = useState('DG_TARGET_ANALYTICS_WRITE_DSN');
  const [tlsMode, setTlsMode] = useState<DbTarget['tls_mode']>('verify-full');
  const [selectedAgentId, setSelectedAgentId] = useState(agents[0]?.id ?? '');

  const [feedback, setFeedback] = useState<{ tone: 'success' | 'error'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const wsId = activeWorkspaceId || workspaces[0]?.id || '';

  const handleGenerateToken = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!wsId) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await api.createPairingToken({
        workspace_id: wsId,
        agent_name: agentName.trim(),
        ttl_minutes: 15,
      });
      setPairingOutput(res);
      setFeedback({
        tone: 'success',
        text: `Issued single-use 15-minute pairing token for ${res.agent_name} (stored SHA-256 hashed only).`,
      });
      onDataChanged();
    } catch (err) {
      setFeedback({
        tone: 'error',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Failed to issue pairing token.',
      });
    } finally {
      setBusy(false);
    }
  };

  const handleSimulatePair = async () => {
    if (!pairingOutput) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await api.pairAgent(pairingOutput.token);
      setFeedback({
        tone: 'success',
        text: `Agent '${res.agent.name}' paired outbound and transitioned to ${res.status}. Reusing this token now will fail with 401.`,
      });
      onDataChanged();
    } catch (err) {
      setFeedback({
        tone: 'error',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Pairing failed.',
      });
    } finally {
      setBusy(false);
    }
  };

  const handleRevokeAgent = async (agent: AgentWithWs) => {
    setBusy(true);
    setFeedback(null);
    try {
      const res = await api.revokeAgent(agent.id);
      setFeedback({
        tone: 'success',
        text: res.ws_disconnected
          ? `Edge agent '${agent.name}' revoked and live WebSocket tunnel immediately terminated.`
          : `Edge agent '${agent.name}' revoked and credentials invalidated.`,
      });
      onDataChanged();
    } catch (err) {
      setFeedback({
        tone: 'error',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Failed to revoke agent.',
      });
    } finally {
      setBusy(false);
    }
  };

  const handleRegisterTarget = async (e: React.FormEvent) => {
    e.preventDefault();
    const agentId = selectedAgentId || agents[0]?.id;
    if (!wsId || !agentId) {
      setFeedback({ tone: 'error', text: 'Pair an outbound agent before registering targets.' });
      return;
    }
    setBusy(true);
    setFeedback(null);
    try {
      const res = await api.createTarget({
        workspace_id: wsId,
        agent_id: agentId,
        name: targetName.trim(),
        engine,
        host_label: hostLabel.trim(),
        read_role_ref: readRef.trim(),
        write_role_ref: writeRef.trim(),
        tls_mode: tlsMode,
      });
      setTargetName('');
      setFeedback({
        tone: 'success',
        text: `Registered target '${res.target.name}' (${res.target.engine}). Initial security posture scan completed.`,
      });
      onDataChanged();
    } catch (err) {
      setFeedback({
        tone: 'error',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Failed to register target.',
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">Targets &amp; Outbound Agents</h1>
        <p className="text-sm text-slate-600 mt-1">
          Outbound-only <span className="font-mono">dataguard-agent</span> tunnels keep database passwords inside your VPC and block direct SSRF dialing.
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

      {/* Agent Pairing Wizard & Active Agents */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <section className="lg:col-span-7 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200">
            <h2 className="text-sm font-semibold text-slate-900">Paired Outbound Edge Agents</h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                  <th className="py-2.5 px-4">Agent Name</th>
                  <th className="py-2.5 px-4">Status</th>
                  <th className="py-2.5 px-4">Transport</th>
                  <th className="py-2.5 px-4">Version</th>
                  <th className="py-2.5 px-4">Last Heartbeat</th>
                  {canManage && <th className="py-2.5 px-4 text-right">Actions</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-xs">
                {agents.map((agent) => (
                  <tr key={agent.id} className="hover:bg-slate-50/70">
                    <td className="py-2.5 px-4 font-mono text-slate-900">{agent.name}</td>
                    <td
                      className={`py-2.5 px-4 font-mono font-medium ${
                        agent.status === 'HEALTHY'
                          ? 'text-emerald-700'
                          : agent.status === 'REVOKED'
                            ? 'text-red-700 font-semibold'
                            : 'text-amber-700'
                      }`}
                    >
                      {agent.status}
                    </td>
                    <td className="py-2.5 px-4 text-slate-600">
                      {agent.status === 'REVOKED'
                        ? 'Revoked (blocked)'
                        : agent.ws_connected
                          ? 'WSS tunnel connected'
                          : 'Outbound standby'}
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-slate-600">v{agent.version}</td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-slate-500">
                      {agent.last_heartbeat_at ? new Date(agent.last_heartbeat_at).toLocaleTimeString() : '—'}
                    </td>
                    {canManage && (
                      <td className="py-2.5 px-4 text-right">
                        {agent.status !== 'REVOKED' ? (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleRevokeAgent(agent)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-red-700 bg-white border border-red-200 rounded-md hover:bg-red-50 disabled:opacity-50 cursor-pointer"
                          >
                            <Ban className="w-3 h-3" />
                            Revoke
                          </button>
                        ) : (
                          <span className="font-mono text-[11px] text-slate-400">Revoked</span>
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="lg:col-span-5 bg-white border border-slate-200 rounded-lg p-5 space-y-4">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-blue-700" />
            <h2 className="text-sm font-semibold text-slate-900">Pair New Edge Agent</h2>
          </div>
          <form onSubmit={handleGenerateToken} className="space-y-3">
            <div>
              <label htmlFor="agent-name" className="block text-xs font-medium text-slate-600 mb-1">
                Agent Identifier
              </label>
              <input
                id="agent-name"
                type="text"
                required
                value={agentName}
                onChange={(e) => setAgentName(e.target.value)}
                className="w-full text-xs font-mono bg-white border border-slate-300 rounded-md px-3 py-2 text-slate-900 focus:outline-none focus:border-blue-700"
              />
            </div>
            <button
              type="submit"
              disabled={busy || !canManage}
              className="w-full px-4 py-2 text-xs font-medium text-white bg-blue-700 rounded-md hover:bg-blue-800 disabled:opacity-50 cursor-pointer"
            >
              {canManage ? 'Generate 15-Minute Pairing Token' : 'Requires Owner or Admin Role'}
            </button>
          </form>

          {pairingOutput && (
            <div className="pt-3 border-t border-slate-200 space-y-2.5 text-xs">
              <div className="text-slate-600 font-medium flex items-center gap-1.5">
                <Terminal className="w-3.5 h-3.5 text-slate-500" />
                One-time container command (expires {new Date(pairingOutput.expires_at).toLocaleTimeString()})
              </div>
              <pre className="font-mono text-[11px] bg-slate-900 text-slate-100 rounded-md p-3 overflow-x-auto whitespace-pre-wrap break-all">
                {pairingOutput.docker_command}
              </pre>
              <button
                type="button"
                disabled={busy}
                onClick={handleSimulatePair}
                className="px-3 py-1.5 text-xs font-medium text-blue-700 bg-blue-50 border border-blue-200 rounded-md hover:bg-blue-100 cursor-pointer"
              >
                Simulate Outbound Agent Pair (Consume Single-Use Token)
              </button>
            </div>
          )}
        </section>
      </div>

      {/* Governed Database Targets + Registration Form */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <section className="lg:col-span-8 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200">
            <h2 className="text-sm font-semibold text-slate-900">Registered Database Targets</h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                  <th className="py-2.5 px-4">Target Name</th>
                  <th className="py-2.5 px-4">Engine</th>
                  <th className="py-2.5 px-4">Logical Host Label</th>
                  <th className="py-2.5 px-4">TLS Mode</th>
                  <th className="py-2.5 px-4">Read / Write Env Refs</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-xs">
                {targets.map((t) => (
                  <tr key={t.id} className="hover:bg-slate-50/70">
                    <td className="py-2.5 px-4 font-mono font-medium text-slate-900">{t.name}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-700">{t.engine}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-600">{t.host_label}</td>
                    <td
                      className={`py-2.5 px-4 font-mono ${
                        t.tls_mode === 'disable'
                          ? 'text-red-700 font-semibold'
                          : t.tls_mode === 'require'
                            ? 'text-amber-700'
                            : 'text-emerald-700'
                      }`}
                    >
                      {t.tls_mode}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-500">
                      {t.read_role_ref} / {t.write_role_ref}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="lg:col-span-4 bg-white border border-slate-200 rounded-lg p-5">
          <div className="flex items-center gap-2 mb-4">
            <Plus className="w-4 h-4 text-blue-700" />
            <h2 className="text-sm font-semibold text-slate-900">Register Database Target</h2>
          </div>
          <form onSubmit={handleRegisterTarget} className="space-y-3 text-xs">
            <div>
              <label className="block font-medium text-slate-600 mb-1">Target Name</label>
              <input
                type="text"
                required
                value={targetName}
                onChange={(e) => setTargetName(e.target.value)}
                placeholder="pg-analytics-ro"
                className="w-full font-mono bg-white border border-slate-300 rounded-md px-3 py-2 text-slate-900 focus:outline-none focus:border-blue-700"
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block font-medium text-slate-600 mb-1">Engine</label>
                <select
                  value={engine}
                  onChange={(e) => setEngine(e.target.value as DbEngine)}
                  className="w-full font-mono bg-white border border-slate-300 rounded-md px-2.5 py-2 text-slate-900"
                >
                  <option value="postgres">postgres</option>
                  <option value="mysql">mysql</option>
                  <option value="mssql">mssql</option>
                  <option value="mongodb">mongodb</option>
                  <option value="redis">redis</option>
                </select>
              </div>
              <div>
                <label className="block font-medium text-slate-600 mb-1">TLS Mode</label>
                <select
                  value={tlsMode}
                  onChange={(e) => setTlsMode(e.target.value as DbTarget['tls_mode'])}
                  className="w-full font-mono bg-white border border-slate-300 rounded-md px-2.5 py-2 text-slate-900"
                >
                  <option value="verify-full">verify-full</option>
                  <option value="verify-ca">verify-ca</option>
                  <option value="require">require</option>
                  <option value="disable">disable</option>
                </select>
              </div>
            </div>
            <div>
              <label className="block font-medium text-slate-600 mb-1">
                Logical Host Label (Metadata IPs &amp; raw DSNs blocked)
              </label>
              <input
                type="text"
                required
                value={hostLabel}
                onChange={(e) => setHostLabel(e.target.value)}
                className="w-full font-mono bg-white border border-slate-300 rounded-md px-3 py-2 text-slate-900"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-600 mb-1">Edge Agent</label>
              <select
                value={selectedAgentId || agents[0]?.id || ''}
                onChange={(e) => setSelectedAgentId(e.target.value)}
                className="w-full font-mono bg-white border border-slate-300 rounded-md px-2.5 py-2 text-slate-900"
              >
                {agents.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name}
                  </option>
                ))}
              </select>
            </div>
            <div className="grid grid-cols-1 gap-2">
              <input
                type="text"
                required
                value={readRef}
                onChange={(e) => setReadRef(e.target.value)}
                placeholder="DG_TARGET_READ_DSN"
                className="w-full font-mono bg-white border border-slate-300 rounded-md px-3 py-1.5 text-slate-800"
              />
              <input
                type="text"
                required
                value={writeRef}
                onChange={(e) => setWriteRef(e.target.value)}
                placeholder="DG_TARGET_WRITE_DSN"
                className="w-full font-mono bg-white border border-slate-300 rounded-md px-3 py-1.5 text-slate-800"
              />
            </div>
            <button
              type="submit"
              disabled={busy || !canManage}
              className="w-full px-4 py-2 font-medium text-white bg-blue-700 rounded-md hover:bg-blue-800 disabled:opacity-50 cursor-pointer"
            >
              {canManage ? 'Register Target' : 'Requires Owner or Admin Role'}
            </button>
          </form>
        </section>
      </div>
    </div>
  );
};
