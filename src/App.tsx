import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  CheckSquare,
  Cpu,
  Database,
  FileSearch,
  LayoutDashboard,
  Lock,
  LogOut,
  Shield,
  Sliders,
  Terminal,
  UserPlus,
} from 'lucide-react';
import { api, ApiError, setAuthToken, type AgentWithWs, type DevPersona, type MeResponse } from './lib/api.ts';
import type {
  AuditEvent,
  DbTarget,
  PlanCode,
  Policy,
  PostureFinding,
  QueryRequest,
  Subscription,
} from './server/types.ts';
import { OverviewView } from './components/OverviewView.tsx';
import { SqlWorkbenchView } from './components/SqlWorkbenchView.tsx';
import { ApprovalsView } from './components/ApprovalsView.tsx';
import { TargetsAgentsView } from './components/TargetsAgentsView.tsx';
import { AuditLedgerView } from './components/AuditLedgerView.tsx';
import { PostureView } from './components/PostureView.tsx';
import { PoliciesBillingView } from './components/PoliciesBillingView.tsx';
import { McpConfigView } from './components/McpConfigView.tsx';

type NavTab =
  | 'overview'
  | 'workbench'
  | 'approvals'
  | 'targets'
  | 'audit'
  | 'posture'
  | 'mcp'
  | 'policies';

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'workbench', label: 'SQL Workbench', icon: Terminal },
  { id: 'approvals', label: 'Approval Inbox', icon: CheckSquare },
  { id: 'targets', label: 'Targets & Agents', icon: Database },
  { id: 'audit', label: 'Audit Ledger', icon: FileSearch },
  { id: 'posture', label: 'Security Posture', icon: Shield },
  { id: 'mcp', label: 'MCP Server', icon: Cpu },
  { id: 'policies', label: 'Policies & Billing', icon: Sliders },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('overview');
  const [personas, setPersonas] = useState<DevPersona[]>([]);
  const [me, setMe] = useState<MeResponse | null>(null);
  const [activeWorkspaceId, setActiveWorkspaceId] = useState<string>('');
  const [agents, setAgents] = useState<AgentWithWs[]>([]);
  const [targets, setTargets] = useState<DbTarget[]>([]);
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [requests, setRequests] = useState<QueryRequest[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);
  const [auditScope, setAuditScope] = useState<string>('organization_wide');
  const [chainStatus, setChainStatus] = useState<{
    valid: boolean;
    checked_count: number;
    broken_at_seq: number | null;
    reason?: string;
    head_hash: string | null;
  } | null>(null);
  const [findings, setFindings] = useState<PostureFinding[]>([]);
  const [billing, setBilling] = useState<{
    subscription: Subscription;
    usage: { connections_used: number; users_used: number };
    plans: Record<
      PlanCode,
      { label: string; priceMonthly: number; maxConnections: number; maxUsers: number; retentionDays: number }
    >;
  } | null>(null);

  const [loading, setLoading] = useState(true);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  // Account creation / password login screen & drawer (T-0105 fail-closed fallback)
  const [authRequired, setAuthRequired] = useState(false);
  const [showAuthModal, setShowAuthModal] = useState(false);
  const [authMode, setAuthMode] = useState<'register' | 'login'>('login');
  const [authEmail, setAuthEmail] = useState('');
  const [authName, setAuthName] = useState('');
  const [authOrg, setAuthOrg] = useState('');
  const [authPassword, setAuthPassword] = useState('');
  const [authError, setAuthError] = useState<string | null>(null);

  const loadWorkspaceData = useCallback(async () => {
    try {
      const [meRes, agentsRes, targetsRes, policiesRes, reqsRes, auditRes, verifyRes, postureRes, billingRes] =
        await Promise.all([
          api.getMe(),
          api.getAgents(),
          api.getTargets(),
          api.getPolicies(),
          api.getQueryRequests(),
          api.getAuditEvents(),
          api.verifyAuditChain(),
          api.getPostureFindings(),
          api.getBilling(),
        ]);

      setMe(meRes);
      setActiveWorkspaceId((prev) =>
        meRes.workspaces.some((w) => w.id === prev) ? prev : meRes.workspaces[0]?.id ?? ''
      );
      setAgents(agentsRes.agents);
      setTargets(targetsRes.targets);
      setPolicies(policiesRes.policies);
      setRequests(reqsRes.requests);
      setAuditEvents(auditRes.events);
      setAuditScope(auditRes.scope);
      setChainStatus(verifyRes);
      setFindings(postureRes.findings);
      setBilling(billingRes);
      setErrorBanner(null);
    } catch (err) {
      setErrorBanner(err instanceof ApiError ? err.message : 'Failed to load workspace data.');
    }
  }, []);

  useEffect(() => {
    let mounted = true;
    (async () => {
      try {
        const res = await api.getDevPersonas();
        if (!mounted) return;
        setPersonas(res.personas);
        // Default to Acme FinTech Approver or Owner so user sees rich populated state immediately
        const initial = res.personas.find((p) => p.role === 'owner') ?? res.personas[0];
        if (initial) {
          await api.createDevSession(initial.user_id, initial.org_id);
          await loadWorkspaceData();
        }
      } catch (err) {
        if (mounted) {
          if (err instanceof ApiError && (err.status === 403 || err.code === 'DEV_MODE_DISABLED')) {
            // Fail-closed production mode: show standard Login / Register screen cleanly
            setPersonas([]);
            setAuthRequired(true);
            setAuthMode('login');
            setErrorBanner(null);
          } else {
            setErrorBanner(err instanceof Error ? err.message : 'Bootstrap failed.');
          }
        }
      } finally {
        if (mounted) setLoading(false);
      }
    })();
    return () => {
      mounted = false;
    };
  }, [loadWorkspaceData]);

  const handleSwitchPersona = async (personaKey: string) => {
    const [userId, orgId] = personaKey.split('::');
    if (!userId || !orgId) return;
    setLoading(true);
    try {
      await api.createDevSession(userId, orgId);
      await loadWorkspaceData();
    } finally {
      setLoading(false);
    }
  };

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    try {
      if (authMode === 'register') {
        await api.register({
          email: authEmail,
          full_name: authName,
          org_name: authOrg,
          password: authPassword,
        });
      } else {
        await api.login({ email: authEmail, password: authPassword });
      }
      setAuthRequired(false);
      setShowAuthModal(false);
      setAuthPassword('');
      await loadWorkspaceData();
    } catch (err) {
      setAuthError(err instanceof ApiError ? err.message : 'Authentication failed.');
    }
  };

  const handleSignOut = () => {
    void api.logout().catch(() => {
      setAuthToken(null);
    });
    setMe(null);
    setAgents([]);
    setTargets([]);
    setPolicies([]);
    setRequests([]);
    setAuditEvents([]);
    setFindings([]);
    setBilling(null);
    setAuthRequired(true);
    setAuthMode('login');
    setAuthError(null);
  };

  const pendingCount = requests.filter((r) => r.status === 'pending').length;
  const activeWorkspace = me?.workspaces.find((w) => w.id === activeWorkspaceId) ?? me?.workspaces[0];
  const currentTabLabel = NAV_ITEMS.find((n) => n.id === activeTab)?.label ?? 'Overview';

  if (loading && !me) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center p-6">
        <div className="text-sm text-slate-600 font-medium">Loading DataGuard Control Plane...</div>
      </div>
    );
  }

  if (authRequired && !me) {
    return (
      <div className="min-h-screen bg-slate-50 text-slate-900 flex items-center justify-center p-6">
        <div className="bg-white border border-slate-200 rounded-lg max-w-md w-full p-7 space-y-5">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2 text-slate-900">
              <Lock className="w-4 h-4 text-blue-700" />
              <span className="font-display text-lg font-bold tracking-tight">DataGuard</span>
            </div>
            <h1 className="text-base font-semibold text-slate-900">
              {authMode === 'login' ? 'Sign In to Control Plane' : 'Create Isolated Tenant Organization'}
            </h1>
            <p className="text-xs text-slate-600">
              Authentication is enforced in fail-closed mode. Sessions remain strictly in memory.
            </p>
          </div>

          <div className="flex gap-1 p-1 bg-slate-100 rounded-md text-xs">
            <button
              type="button"
              onClick={() => {
                setAuthMode('login');
                setAuthError(null);
              }}
              className={`flex-1 py-1.5 font-medium rounded cursor-pointer ${
                authMode === 'login' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setAuthMode('register');
                setAuthError(null);
              }}
              className={`flex-1 py-1.5 font-medium rounded cursor-pointer ${
                authMode === 'register' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600'
              }`}
            >
              Register New Org
            </button>
          </div>

          {authError && (
            <div className="px-3 py-2 text-xs bg-red-50 border border-red-200 text-red-800 rounded">
              {authError}
            </div>
          )}

          <form onSubmit={handleAuthSubmit} className="space-y-3 text-xs">
            {authMode === 'register' && (
              <>
                <div>
                  <label className="block font-medium text-slate-600 mb-1">Organization Name</label>
                  <input
                    type="text"
                    required
                    value={authOrg}
                    onChange={(e) => setAuthOrg(e.target.value)}
                    placeholder="Vanguard Cloud Inc."
                    className="w-full border border-slate-300 rounded-md px-3 py-2 text-slate-900"
                  />
                </div>
                <div>
                  <label className="block font-medium text-slate-600 mb-1">Full Name</label>
                  <input
                    type="text"
                    required
                    value={authName}
                    onChange={(e) => setAuthName(e.target.value)}
                    placeholder="Alex Morgan"
                    className="w-full border border-slate-300 rounded-md px-3 py-2 text-slate-900"
                  />
                </div>
              </>
            )}
            <div>
              <label className="block font-medium text-slate-600 mb-1">Work Email</label>
              <input
                type="email"
                required
                value={authEmail}
                onChange={(e) => setAuthEmail(e.target.value)}
                placeholder="alex@vanguardcloud.io"
                className="w-full border border-slate-300 rounded-md px-3 py-2 text-slate-900"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-600 mb-1">Password (min 8 chars)</label>
              <input
                type="password"
                required
                minLength={8}
                value={authPassword}
                onChange={(e) => setAuthPassword(e.target.value)}
                className="w-full border border-slate-300 rounded-md px-3 py-2 text-slate-900"
              />
            </div>
            <button
              type="submit"
              className="w-full py-2 font-medium text-white bg-blue-700 rounded-md hover:bg-blue-800 cursor-pointer"
            >
              {authMode === 'register' ? 'Create Organization & Sign In' : 'Sign In'}
            </button>
          </form>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex">
      {/* Left Sidebar (256px enterprise navigation) */}
      <aside className="w-64 shrink-0 bg-white border-r border-slate-200 flex flex-col justify-between sticky top-0 h-screen">
        <div>
          {/* Single-element brand header */}
          <div className="h-14 px-5 flex items-center border-b border-slate-200">
            <span className="font-display text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap">
              DataGuard
            </span>
          </div>

          {/* Workspace Selector */}
          {me && (
            <div className="p-4 border-b border-slate-200 space-y-2">
              <div className="text-xs font-medium text-slate-500">Organization / Workspace</div>
              <div className="text-sm font-semibold text-slate-900 truncate">{me.organization.name}</div>
              <select
                aria-label="Select Workspace"
                value={activeWorkspaceId}
                onChange={(e) => setActiveWorkspaceId(e.target.value)}
                className="w-full text-xs font-mono bg-slate-50 border border-slate-300 rounded-md px-2.5 py-1.5 text-slate-800 focus:outline-none focus:border-blue-700"
              >
                {me.workspaces.map((w) => (
                  <option key={w.id} value={w.id}>
                    {w.name} ({w.environment_type})
                  </option>
                ))}
              </select>
            </div>
          )}

          {/* Primary Navigation */}
          <nav className="p-3 space-y-1">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className={`w-full flex items-center justify-between gap-2.5 px-3 py-2 text-sm font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    isActive
                      ? 'bg-blue-50 text-blue-800'
                      : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                  }`}
                >
                  <span className="flex items-center gap-2.5 truncate">
                    <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-blue-700' : 'text-slate-400'}`} />
                    <span className="truncate">{item.label}</span>
                  </span>
                  {item.id === 'approvals' && pendingCount > 0 && (
                    <span className="font-mono tabular-nums text-xs text-amber-700 font-semibold">
                      {pendingCount}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        {/* Bottom Tenant & RBAC Persona Switcher (ENV=dev) */}
        <div className="p-4 border-t border-slate-200 bg-slate-50/70 space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-slate-500">Active Session (RBAC)</span>
            <div className="flex items-center gap-2.5">
              <button
                type="button"
                onClick={() => {
                  setAuthMode('register');
                  setShowAuthModal(true);
                }}
                className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:underline cursor-pointer"
              >
                <UserPlus className="w-3 h-3" />
                New Org
              </button>
              <button
                type="button"
                onClick={handleSignOut}
                title="Sign out"
                className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 hover:text-slate-900 cursor-pointer"
              >
                <LogOut className="w-3 h-3" />
                Sign Out
              </button>
            </div>
          </div>
          {me && (
            <div className="text-xs text-slate-700 truncate">
              <span className="font-medium text-slate-900">{me.session.full_name}</span> ·{' '}
              <span className="font-mono">{me.session.role}</span>
            </div>
          )}
          {personas.length > 0 && me && (
            <select
              aria-label="Switch Tenant or RBAC Role"
              value={`${me.session.user_id}::${me.session.org_id}`}
              onChange={(e) => handleSwitchPersona(e.target.value)}
              className="w-full text-xs bg-white border border-slate-300 rounded-md px-2 py-1.5 text-slate-800 focus:outline-none focus:border-blue-700"
            >
              {personas.map((p) => (
                <option key={`${p.user_id}::${p.org_id}`} value={`${p.user_id}::${p.org_id}`}>
                  {p.org_name} — {p.role} ({p.full_name})
                </option>
              ))}
            </select>
          )}
        </div>
      </aside>

      {/* Main Viewport */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Clean Contextual Top Bar */}
        <header className="h-14 bg-white border-b border-slate-200 px-6 flex items-center justify-between gap-8 sticky top-0 z-10">
          <div className="flex items-center gap-2 text-xs text-slate-500 min-w-0 truncate">
            <span className="font-medium text-slate-700 truncate">{me?.organization.name}</span>
            <span aria-hidden="true">/</span>
            <span className="font-mono text-slate-600 truncate">{activeWorkspace?.name ?? 'default'}</span>
            <span aria-hidden="true">/</span>
            <span className="font-medium text-slate-900 truncate">{currentTabLabel}</span>
          </div>

          <div className="flex items-center gap-4 shrink-0">
            <div className="hidden sm:flex items-center gap-2 text-xs text-slate-600 whitespace-nowrap">
              <Activity className="w-3.5 h-3.5 text-emerald-700" />
              <span>{me?.session.email}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono text-slate-900">{me?.session.role}</span>
            </div>
            <button
              type="button"
              onClick={() => setActiveTab('workbench')}
              className="px-3.5 py-1.5 text-xs font-medium text-white bg-blue-700 rounded-md hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Run Query
            </button>
          </div>
        </header>

        {/* Main Content Canvas */}
        <main className="flex-1 p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          {errorBanner && (
            <div className="mb-6 px-4 py-3 text-xs bg-red-50 border border-red-200 text-red-800 rounded-lg">
              {errorBanner}
            </div>
          )}

          {me && activeTab === 'overview' && (
            <OverviewView
              orgName={me.organization.name}
              targets={targets}
              agents={agents}
              requests={requests}
              findings={findings}
              auditEvents={auditEvents}
              chainStatus={chainStatus}
              onNavigate={(tab) => setActiveTab(tab as NavTab)}
            />
          )}

          {me && activeTab === 'workbench' && (
            <SqlWorkbenchView
              targets={targets}
              role={me.session.role}
              onDataChanged={loadWorkspaceData}
              onNavigate={(tab) => setActiveTab(tab as NavTab)}
            />
          )}

          {me && activeTab === 'approvals' && (
            <ApprovalsView
              requests={requests}
              session={me.session}
              onDataChanged={loadWorkspaceData}
            />
          )}

          {me && activeTab === 'targets' && (
            <TargetsAgentsView
              workspaces={me.workspaces}
              activeWorkspaceId={activeWorkspaceId}
              agents={agents}
              targets={targets}
              role={me.session.role}
              onDataChanged={loadWorkspaceData}
            />
          )}

          {me && activeTab === 'audit' && (
            <AuditLedgerView
              events={auditEvents}
              scope={auditScope}
              role={me.session.role}
              chainStatus={chainStatus}
              onVerifyChain={async () => {
                const v = await api.verifyAuditChain();
                setChainStatus(v);
              }}
            />
          )}

          {me && activeTab === 'posture' && (
            <PostureView
              targets={targets}
              findings={findings}
              role={me.session.role}
              onDataChanged={loadWorkspaceData}
            />
          )}

          {me && activeTab === 'mcp' && (
            <McpConfigView orgName={me.organization.name} role={me.session.role} />
          )}

          {me && activeTab === 'policies' && (
            <PoliciesBillingView
              policies={policies}
              subscription={billing?.subscription ?? me.subscription}
              usage={billing?.usage ?? { connections_used: targets.length, users_used: me.team.length }}
              plans={billing?.plans ?? null}
              role={me.session.role}
              onDataChanged={loadWorkspaceData}
            />
          )}
        </main>
      </div>

      {/* Create Isolated Tenant Organization / Password Sign-In Modal */}
      {showAuthModal && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-lg max-w-md w-full p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-900">
                {authMode === 'register' ? 'Create Isolated Tenant Organization' : 'Sign In with Password'}
              </h2>
              <button
                type="button"
                onClick={() => setShowAuthModal(false)}
                className="text-xs text-slate-500 hover:text-slate-900 cursor-pointer"
              >
                Close
              </button>
            </div>

            <div className="flex gap-1 p-1 bg-slate-100 rounded-md text-xs">
              <button
                type="button"
                onClick={() => setAuthMode('register')}
                className={`flex-1 py-1.5 font-medium rounded cursor-pointer ${
                  authMode === 'register' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600'
                }`}
              >
                Register New Org
              </button>
              <button
                type="button"
                onClick={() => setAuthMode('login')}
                className={`flex-1 py-1.5 font-medium rounded cursor-pointer ${
                  authMode === 'login' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600'
                }`}
              >
                Sign In
              </button>
            </div>

            {authError && (
              <div className="px-3 py-2 text-xs bg-red-50 border border-red-200 text-red-800 rounded">
                {authError}
              </div>
            )}

            <form onSubmit={handleAuthSubmit} className="space-y-3 text-xs">
              {authMode === 'register' && (
                <>
                  <div>
                    <label className="block font-medium text-slate-600 mb-1">Organization Name</label>
                    <input
                      type="text"
                      required
                      value={authOrg}
                      onChange={(e) => setAuthOrg(e.target.value)}
                      placeholder="Vanguard Cloud Inc."
                      className="w-full border border-slate-300 rounded-md px-3 py-2 text-slate-900"
                    />
                  </div>
                  <div>
                    <label className="block font-medium text-slate-600 mb-1">Full Name</label>
                    <input
                      type="text"
                      required
                      value={authName}
                      onChange={(e) => setAuthName(e.target.value)}
                      placeholder="Alex Morgan"
                      className="w-full border border-slate-300 rounded-md px-3 py-2 text-slate-900"
                    />
                  </div>
                </>
              )}
              <div>
                <label className="block font-medium text-slate-600 mb-1">Work Email</label>
                <input
                  type="email"
                  required
                  value={authEmail}
                  onChange={(e) => setAuthEmail(e.target.value)}
                  placeholder="alex@vanguardcloud.io"
                  className="w-full border border-slate-300 rounded-md px-3 py-2 text-slate-900"
                />
              </div>
              <div>
                <label className="block font-medium text-slate-600 mb-1">Password (min 8 chars)</label>
                <input
                  type="password"
                  required
                  minLength={8}
                  value={authPassword}
                  onChange={(e) => setAuthPassword(e.target.value)}
                  className="w-full border border-slate-300 rounded-md px-3 py-2 text-slate-900"
                />
              </div>
              <button
                type="submit"
                className="w-full py-2 font-medium text-white bg-blue-700 rounded-md hover:bg-blue-800 cursor-pointer"
              >
                {authMode === 'register' ? 'Create Organization & Sign In' : 'Sign In'}
              </button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
