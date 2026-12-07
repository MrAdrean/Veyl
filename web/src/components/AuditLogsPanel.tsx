import { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { api } from '../api';
import type { Agent, AuditLog, Secret } from '../types';

interface AuditLogsPanelProps {
  agents: Agent[];
  secrets: Secret[];
  onUnauthorized: () => void;
}

const DECISIONS = [
  '',
  'ALLOW',
  'DENY_AUTH',
  'DENY_POLICY',
  'DENY_DLP',
  'DENY_RATE_LIMIT',
  'DENY_APPROVAL',
  'NOT_FOUND',
  'ERROR_UPSTREAM',
];

function decisionTextClass(decision: string): string {
  switch (decision) {
    case 'ALLOW':
      return 'text-emerald-400';
    case 'DENY_RATE_LIMIT':
    case 'DENY_APPROVAL':
      return 'text-amber-400';
    case 'NOT_FOUND':
      return 'text-neutral-400';
    default:
      return 'text-rose-400';
  }
}

export function AuditLogsPanel({ agents, secrets, onUnauthorized }: AuditLogsPanelProps) {
  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [loading, setLoading] = useState(true);
  const [serviceFilter, setServiceFilter] = useState('');
  const [decisionFilter, setDecisionFilter] = useState('');
  const [agentFilter, setAgentFilter] = useState('');
  const [autoRefresh, setAutoRefresh] = useState(true);

  const loadLogs = useCallback(async () => {
    try {
      const data = await api.listLogs({
        service: serviceFilter || undefined,
        decision: decisionFilter || undefined,
        agent_id: agentFilter || undefined,
        limit: 150,
      });
      setLogs(data);
    } catch (err) {
      if (err instanceof Error && err.name === 'UnauthorizedError') {
        onUnauthorized();
      }
    } finally {
      setLoading(false);
    }
  }, [serviceFilter, decisionFilter, agentFilter, onUnauthorized]);

  useEffect(() => {
    setLoading(true);
    void loadLogs();
  }, [loadLogs]);

  useEffect(() => {
    if (!autoRefresh) return;
    const id = window.setInterval(() => {
      void loadLogs();
    }, 5000);
    return () => window.clearInterval(id);
  }, [autoRefresh, loadLogs]);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={serviceFilter}
            onChange={(e) => setServiceFilter(e.target.value)}
            className="rounded-md border border-neutral-800 bg-[#111113] px-2.5 py-1.5 text-xs text-neutral-300 focus:border-neutral-600 focus:outline-none"
          >
            <option value="">All services</option>
            {secrets.map((s) => (
              <option key={s.id} value={s.service_name}>
                {s.service_name}
              </option>
            ))}
          </select>

          <select
            value={agentFilter}
            onChange={(e) => setAgentFilter(e.target.value)}
            className="rounded-md border border-neutral-800 bg-[#111113] px-2.5 py-1.5 text-xs text-neutral-300 focus:border-neutral-600 focus:outline-none"
          >
            <option value="">All agents</option>
            {agents.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </select>

          <select
            value={decisionFilter}
            onChange={(e) => setDecisionFilter(e.target.value)}
            className="rounded-md border border-neutral-800 bg-[#111113] px-2.5 py-1.5 text-xs text-neutral-300 focus:border-neutral-600 focus:outline-none"
          >
            {DECISIONS.map((d) => (
              <option key={d || 'all'} value={d}>
                {d || 'All decisions'}
              </option>
            ))}
          </select>

          {(serviceFilter || agentFilter || decisionFilter) && (
            <button
              onClick={() => {
                setServiceFilter('');
                setAgentFilter('');
                setDecisionFilter('');
              }}
              className="text-xs text-neutral-500 hover:text-neutral-300"
            >
              Reset
            </button>
          )}
        </div>

        <div className="flex items-center gap-2">
          <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-neutral-400">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
              className="h-3.5 w-3.5 accent-neutral-300"
            />
            Auto (5s)
          </label>
          <button
            onClick={() => void loadLogs()}
            className="inline-flex items-center gap-1.5 rounded-md border border-neutral-800 bg-[#111113] px-2.5 py-1.5 text-xs text-neutral-300 transition hover:border-neutral-700 hover:text-white"
          >
            <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {logs.length === 0 ? (
        <div className="rounded-lg border border-neutral-800/80 bg-[#111113] px-5 py-10 text-center">
          <p className="text-xs text-neutral-400">No audit entries yet.</p>
        </div>
      ) : (
        <div className="overflow-hidden rounded-lg border border-neutral-800/80 bg-[#111113]">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-neutral-800/80 text-[11px] text-neutral-500">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Time</th>
                  <th className="px-4 py-2.5 font-medium">Decision</th>
                  <th className="px-4 py-2.5 font-medium">Agent</th>
                  <th className="px-4 py-2.5 font-medium">Request</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                  <th className="px-4 py-2.5 font-medium">Latency</th>
                  <th className="px-4 py-2.5 font-medium">Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-neutral-800/60 font-mono text-[11px]">
                {logs.map((log) => (
                  <tr key={log.id} className="transition hover:bg-neutral-900/60">
                    <td className="whitespace-nowrap px-4 py-2 text-neutral-500">
                      {new Date(log.timestamp).toLocaleTimeString([], {
                        hour12: false,
                        hour: '2-digit',
                        minute: '2-digit',
                        second: '2-digit',
                      })}
                    </td>
                    <td className={`whitespace-nowrap px-4 py-2 font-medium ${decisionTextClass(log.decision)}`}>
                      {log.decision}
                    </td>
                    <td className="whitespace-nowrap px-4 py-2 font-sans text-xs text-neutral-300">
                      {log.agent_name || <span className="text-neutral-600">—</span>}
                    </td>
                    <td className="px-4 py-2">
                      <span className="mr-1.5 text-neutral-400">{log.method}</span>
                      <span className="text-neutral-500">/{log.service_name}</span>
                      <span className="text-neutral-200">{log.path}</span>
                    </td>
                    <td className="whitespace-nowrap px-4 py-2 text-neutral-300">
                      {log.status_code}
                    </td>
                    <td className="whitespace-nowrap px-4 py-2 text-neutral-500">
                      {log.latency_ms}ms
                    </td>
                    <td className="max-w-xs truncate px-4 py-2 font-sans text-[11px] text-neutral-500" title={log.reason}>
                      {log.reason || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
