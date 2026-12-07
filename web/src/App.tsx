import { useCallback, useEffect, useState } from 'react';
import { LogOut } from 'lucide-react';
import { api, getStoredAdminKey, setStoredAdminKey, UnauthorizedError } from './api';
import { AdminKeyModal } from './components/AdminKeyModal';
import { AgentsPanel } from './components/AgentsPanel';
import { AuditLogsPanel } from './components/AuditLogsPanel';
import { DLPPanel } from './components/DLPPanel';
import { SecretsPanel } from './components/SecretsPanel';
import type { Agent, DLPRule, Secret, Stats } from './types';

type Tab = 'secrets' | 'agents' | 'dlp' | 'logs';

export default function App() {
  const [tab, setTab] = useState<Tab>('secrets');
  const [secrets, setSecrets] = useState<Secret[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [dlpRules, setDLPRules] = useState<DLPRule[]>([]);
  const [stats, setStats] = useState<Stats | null>(null);
  const [needsAuth, setNeedsAuth] = useState(false);
  const [authError, setAuthError] = useState<string | undefined>(undefined);
  const [hasAdminKey, setHasAdminKey] = useState(() => Boolean(getStoredAdminKey()));

  const refreshAll = useCallback(async () => {
    try {
      const [secList, agList, dlpList, st] = await Promise.all([
        api.listSecrets(),
        api.listAgents(),
        api.listDLPRules(),
        api.getStats(),
      ]);
      setSecrets(secList);
      setAgents(agList);
      setDLPRules(dlpList);
      setStats(st);
      setNeedsAuth(false);
      setAuthError(undefined);
    } catch (err) {
      if (err instanceof UnauthorizedError) {
        setNeedsAuth(true);
        if (getStoredAdminKey()) {
          setAuthError('Invalid admin key.');
        }
      }
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const handleAdminKeySubmit = (key: string) => {
    setStoredAdminKey(key);
    setHasAdminKey(true);
    setAuthError(undefined);
    void refreshAll();
  };

  const handleLock = () => {
    setStoredAdminKey('');
    setHasAdminKey(false);
    void refreshAll();
  };

  const handleUnauthorized = useCallback(() => {
    setNeedsAuth(true);
  }, []);

  const activeDLPCount = dlpRules.filter((r) => r.enabled).length;

  const navItems: { id: Tab; label: string; count?: number }[] = [
    { id: 'secrets', label: 'Secrets', count: stats?.total_secrets },
    { id: 'agents', label: 'Agents', count: stats?.total_agents },
    { id: 'dlp', label: 'DLP', count: activeDLPCount },
    { id: 'logs', label: 'Logs', count: stats?.total_requests },
  ];

  return (
    <div className="min-h-screen bg-[#0a0a0b] text-neutral-100">
      <header className="sticky top-0 z-30 border-b border-neutral-800/80 bg-[#0a0a0b]/95 backdrop-blur">
        <div className="mx-auto flex h-13 max-w-6xl items-center justify-between px-4 sm:px-6">
          <div className="flex items-center gap-6">
            <span className="font-mono text-sm font-semibold tracking-tight text-white">
              veyl
            </span>

            <nav className="flex items-center gap-1">
              {navItems.map((item) => {
                const active = tab === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => setTab(item.id)}
                    className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium transition ${
                      active
                        ? 'bg-neutral-800/90 text-white'
                        : 'text-neutral-400 hover:bg-neutral-900 hover:text-neutral-200'
                    }`}
                  >
                    {item.label}
                    {typeof item.count === 'number' && (
                      <span className="font-mono text-[11px] text-neutral-500">
                        {item.count}
                      </span>
                    )}
                  </button>
                );
              })}
            </nav>
          </div>

          <div className="flex items-center gap-3">
            <span className="hidden font-mono text-[11px] text-neutral-500 sm:inline">
              /proxy/{'{service}'}/*
            </span>
            {hasAdminKey && (
              <button
                onClick={handleLock}
                title="Clear admin key"
                className="inline-flex items-center gap-1.5 rounded-md border border-neutral-800 px-2.5 py-1 text-xs text-neutral-400 transition hover:border-neutral-700 hover:text-neutral-200"
              >
                <LogOut className="h-3 w-3" />
                Lock
              </button>
            )}
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-6 px-4 py-6 sm:px-6">
        {/* Flat inline metrics bar */}
        <section className="grid grid-cols-2 divide-y divide-neutral-800/80 rounded-lg border border-neutral-800/80 bg-[#111113] sm:grid-cols-4 sm:divide-x sm:divide-y-0">
          <MetricCell label="Secrets" value={stats?.total_secrets ?? 0} />
          <MetricCell
            label="Active agents"
            value={`${stats?.active_agents ?? 0} / ${stats?.total_agents ?? 0}`}
          />
          <MetricCell label="Allowed" value={stats?.allowed_count ?? 0} tone="ok" />
          <MetricCell
            label="Blocked"
            value={stats?.denied_count ?? 0}
            tone={stats && stats.denied_count > 0 ? 'warn' : 'muted'}
          />
        </section>

        <section>
          {tab === 'secrets' && (
            <SecretsPanel
              secrets={secrets}
              onChanged={refreshAll}
              onUnauthorized={handleUnauthorized}
            />
          )}
          {tab === 'agents' && (
            <AgentsPanel
              agents={agents}
              secrets={secrets}
              onChanged={refreshAll}
              onUnauthorized={handleUnauthorized}
            />
          )}
          {tab === 'dlp' && (
            <DLPPanel
              rules={dlpRules}
              onChanged={refreshAll}
              onUnauthorized={handleUnauthorized}
            />
          )}
          {tab === 'logs' && (
            <AuditLogsPanel
              agents={agents}
              secrets={secrets}
              onUnauthorized={handleUnauthorized}
            />
          )}
        </section>
      </main>

      {needsAuth && <AdminKeyModal error={authError} onSubmit={handleAdminKeySubmit} />}
    </div>
  );
}

interface MetricCellProps {
  label: string;
  value: number | string;
  tone?: 'default' | 'ok' | 'warn' | 'muted';
}

function MetricCell({ label, value, tone = 'default' }: MetricCellProps) {
  const valueClass =
    tone === 'ok'
      ? 'text-emerald-400'
      : tone === 'warn'
      ? 'text-rose-400'
      : tone === 'muted'
      ? 'text-neutral-400'
      : 'text-neutral-100';

  return (
    <div className="px-4 py-3">
      <div className="text-[11px] text-neutral-500">{label}</div>
      <div className={`mt-0.5 font-mono text-lg font-medium ${valueClass}`}>{value}</div>
    </div>
  );
}
