import React, { useEffect, useState } from 'react';
import { Check, Copy, Cpu, Lock, ShieldCheck, Terminal } from 'lucide-react';
import { api, type McpConfigResponse } from '../lib/api.ts';
import type { Role } from '../server/types.ts';

interface McpConfigViewProps {
  orgName: string;
  role: Role;
}

export const McpConfigView: React.FC<McpConfigViewProps> = ({ orgName, role }) => {
  const [config, setConfig] = useState<McpConfigResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [activeClient, setActiveClient] = useState<'http' | 'claude' | 'cursor'>('http');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    let mounted = true;
    api
      .getMcpConfig()
      .then((res) => {
        if (mounted) {
          setConfig(res);
          setError(null);
        }
      })
      .catch((err) => {
        if (mounted) {
          setError(err instanceof Error ? err.message : 'Failed to load MCP server configuration.');
        }
      });
    return () => {
      mounted = false;
    };
  }, []);

  const origin =
    typeof window !== 'undefined' && window.location?.origin
      ? window.location.origin
      : 'https://control-plane.dataguard.local';
  const httpEndpointUrl = `${origin}${config?.transports.streamable_http.endpoint_path ?? '/mcp'}`;

  const snippets: Record<'http' | 'claude' | 'cursor', { label: string; code: string }> = {
    http: {
      label: 'Streamable HTTP MCP Client',
      code: JSON.stringify(
        {
          mcpServers: {
            dataguard: {
              url: httpEndpointUrl,
              headers: {
                Authorization: 'Bearer ${DATAGUARD_MCP_TOKEN}',
              },
            },
          },
        },
        null,
        2
      ),
    },
    claude: {
      label: 'Claude Desktop (stdio)',
      code: JSON.stringify(
        {
          mcpServers: {
            dataguard: {
              command: 'npm',
              args: ['run', 'mcp:stdio'],
              env: {
                DATAGUARD_MCP_TOKEN: '${DATAGUARD_MCP_TOKEN}',
                DATABASE_URL: '${DATABASE_URL}',
              },
            },
          },
        },
        null,
        2
      ),
    },
    cursor: {
      label: 'Cursor / Windsurf (Streamable HTTP)',
      code: JSON.stringify(
        {
          mcpServers: {
            'dataguard-governed-db': {
              type: 'streamable-http',
              url: httpEndpointUrl,
              headers: {
                Authorization: 'Bearer ${DATAGUARD_MCP_TOKEN}',
              },
            },
          },
        },
        null,
        2
      ),
    },
  };

  const handleCopy = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      // Clipboard unavailable in restricted iframe
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-slate-900">Governed MCP Server</h1>
          <p className="text-xs text-slate-600 mt-0.5">
            Connect AI coding agents and IDEs to <span className="font-medium text-slate-800">{orgName}</span>{' '}
            through DataGuard policy, approval, lease, and audit enforcement.
          </p>
        </div>
        <div className="text-xs text-slate-600 font-mono bg-white border border-slate-200 rounded-md px-3 py-1.5">
          channel=mcp · role={role}
        </div>
      </div>

      {error && (
        <div className="px-4 py-3 text-xs bg-red-50 border border-red-200 text-red-800 rounded-lg">
          {error}
        </div>
      )}

      {/* Transport & Guardrail Summary */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
            <Cpu className="w-4 h-4 text-blue-700" />
            <span>Streamable HTTP Endpoint</span>
          </div>
          <div className="flex items-center justify-between gap-2 bg-slate-50 border border-slate-200 rounded px-2.5 py-2">
            <code className="text-xs font-mono text-slate-800 truncate">{httpEndpointUrl}</code>
            <button
              type="button"
              onClick={() => handleCopy('url', httpEndpointUrl)}
              className="text-slate-500 hover:text-slate-900 shrink-0 cursor-pointer"
              title="Copy MCP endpoint URL"
            >
              {copiedKey === 'url' ? <Check className="w-3.5 h-3.5 text-emerald-700" /> : <Copy className="w-3.5 h-3.5" />}
            </button>
          </div>
          <p className="text-xs text-slate-500">
            Requires verified <code className="font-mono">Authorization: Bearer</code> token on every request.
          </p>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
            <Terminal className="w-4 h-4 text-blue-700" />
            <span>Local stdio Entrypoint</span>
          </div>
          <div className="flex items-center justify-between gap-2 bg-slate-50 border border-slate-200 rounded px-2.5 py-2">
            <code className="text-xs font-mono text-slate-800 truncate">npm run mcp:stdio</code>
            <button
              type="button"
              onClick={() => handleCopy('stdio', 'npm run mcp:stdio')}
              className="text-slate-500 hover:text-slate-900 shrink-0 cursor-pointer"
              title="Copy stdio command"
            >
              {copiedKey === 'stdio' ? <Check className="w-3.5 h-3.5 text-emerald-700" /> : <Copy className="w-3.5 h-3.5" />}
            </button>
          </div>
          <p className="text-xs text-slate-500">
            Reads <code className="font-mono">DATAGUARD_MCP_TOKEN</code> from environment; exits fail-closed if unset.
          </p>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
            <ShieldCheck className="w-4 h-4 text-emerald-700" />
            <span>Output & Safety Guardrails</span>
          </div>
          <dl className="grid grid-cols-2 gap-y-1 text-xs">
            <dt className="text-slate-500">Row cap</dt>
            <dd className="font-mono text-slate-900 text-right">
              {config?.guardrails.default_max_rows ?? 50} default / {config?.guardrails.hard_max_rows ?? 500} max
            </dd>
            <dt className="text-slate-500">Payload ceiling</dt>
            <dd className="font-mono text-slate-900 text-right">
              {Math.round((config?.guardrails.max_response_bytes ?? 65536) / 1024)} KB JSON
            </dd>
            <dt className="text-slate-500">Untrusted framing</dt>
            <dd className="font-mono text-emerald-700 text-right">Enforced</dd>
          </dl>
        </div>
      </div>

      {/* Exact 5 Governed Tools */}
      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">Registered Governed Tools (5)</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              No raw SQL execution, self-approval, or credential-reading tools are exposed to AI agents.
            </p>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-slate-600">
                <th className="py-2.5 px-4 font-semibold">Tool Name</th>
                <th className="py-2.5 px-4 font-semibold">Access Requirement</th>
                <th className="py-2.5 px-4 font-semibold">Governance Behavior</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {(config?.tools ?? []).map((tool) => (
                <tr key={tool.name} className="hover:bg-slate-50/70">
                  <td className="py-3 px-4 align-top">
                    <div className="font-mono font-semibold text-slate-900">{tool.name}</div>
                    <div className="text-slate-500 mt-0.5">{tool.description}</div>
                  </td>
                  <td className="py-3 px-4 align-top whitespace-nowrap font-mono text-slate-700">
                    {tool.rbac_action}
                  </td>
                  <td className="py-3 px-4 align-top text-slate-700">{tool.policy_behavior}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Client Config Snippets */}
      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">Client Configuration Templates</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Uses environment placeholders only — live session tokens are never printed into client templates.
            </p>
          </div>
          <div className="flex gap-1 bg-slate-100 p-1 rounded-md text-xs">
            {(['http', 'claude', 'cursor'] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => setActiveClient(tab)}
                className={`px-2.5 py-1 rounded font-medium cursor-pointer ${
                  activeClient === tab ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {tab === 'http' ? 'Streamable HTTP' : tab === 'claude' ? 'Claude Desktop' : 'Cursor / IDE'}
              </button>
            ))}
          </div>
        </div>
        <div className="p-4 space-y-3">
          <div className="flex items-center justify-between text-xs text-slate-600">
            <span className="font-medium">{snippets[activeClient].label}</span>
            <button
              type="button"
              onClick={() => handleCopy(`snippet-${activeClient}`, snippets[activeClient].code)}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-700 hover:underline cursor-pointer"
            >
              {copiedKey === `snippet-${activeClient}` ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-700" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  Copy JSON
                </>
              )}
            </button>
          </div>
          <pre className="bg-slate-900 text-slate-100 text-xs font-mono rounded-md p-4 overflow-x-auto leading-relaxed">
            {snippets[activeClient].code}
          </pre>
        </div>
      </div>

      {/* Security Invariants */}
      <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
          <Lock className="w-4 h-4 text-blue-700" />
          <span>Enforced MCP Security Invariants</span>
        </div>
        <ul className="grid grid-cols-1 md:grid-cols-2 gap-2.5 text-xs text-slate-700 list-disc pl-4">
          <li>Tenant identity and role come exclusively from the verified Bearer token, never tool arguments.</li>
          <li>MEDIUM writes and HIGH DDL statements queue pending for independent human approval in the Approval Inbox.</li>
          <li>CRITICAL or unparseable SQL is blocked deterministically before any lease is created.</li>
          <li>Every MCP evaluation, block, request, and lease execution is hash-chained in the Audit Ledger with channel=mcp.</li>
        </ul>
      </div>
    </div>
  );
};
