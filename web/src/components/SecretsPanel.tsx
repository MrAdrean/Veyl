import { useState, type FormEvent } from 'react';
import { Check, Copy, Pencil, Plus, Trash2, X } from 'lucide-react';
import { api } from '../api';
import type { Secret } from '../types';

interface SecretsPanelProps {
  secrets: Secret[];
  onChanged: () => Promise<void>;
  onUnauthorized: () => void;
}

interface ServicePreset {
  label: string;
  service_name: string;
  upstream_url: string;
  auth_header: string;
  auth_prefix: string;
}

const SERVICE_PRESETS: ServicePreset[] = [
  {
    label: 'OpenAI',
    service_name: 'openai',
    upstream_url: 'https://api.openai.com',
    auth_header: 'Authorization',
    auth_prefix: 'Bearer ',
  },
  {
    label: 'Anthropic',
    service_name: 'anthropic',
    upstream_url: 'https://api.anthropic.com',
    auth_header: 'x-api-key',
    auth_prefix: '',
  },
  {
    label: 'Stripe',
    service_name: 'stripe',
    upstream_url: 'https://api.stripe.com',
    auth_header: 'Authorization',
    auth_prefix: 'Bearer ',
  },
  {
    label: 'GitHub',
    service_name: 'github',
    upstream_url: 'https://api.github.com',
    auth_header: 'Authorization',
    auth_prefix: 'Bearer ',
  },
  {
    label: 'Gmail',
    service_name: 'gmail',
    upstream_url: 'https://gmail.googleapis.com',
    auth_header: 'Authorization',
    auth_prefix: 'Bearer ',
  },
];

export function SecretsPanel({ secrets, onChanged, onUnauthorized }: SecretsPanelProps) {
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<Secret | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const [serviceName, setServiceName] = useState('');
  const [upstreamURL, setUpstreamURL] = useState('');
  const [authHeader, setAuthHeader] = useState('Authorization');
  const [authPrefix, setAuthPrefix] = useState('Bearer ');
  const [apiKey, setApiKey] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const openCreate = () => {
    setEditing(null);
    setServiceName('');
    setUpstreamURL('');
    setAuthHeader('Authorization');
    setAuthPrefix('Bearer ');
    setApiKey('');
    setError(null);
    setModalOpen(true);
  };

  const openEdit = (sec: Secret) => {
    setEditing(sec);
    setServiceName(sec.service_name);
    setUpstreamURL(sec.upstream_url);
    setAuthHeader(sec.auth_header);
    setAuthPrefix(sec.auth_prefix);
    setApiKey('');
    setError(null);
    setModalOpen(true);
  };

  const applyPreset = (p: ServicePreset) => {
    setServiceName(p.service_name);
    setUpstreamURL(p.upstream_url);
    setAuthHeader(p.auth_header);
    setAuthPrefix(p.auth_prefix);
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      if (editing) {
        await api.updateSecret(editing.id, {
          service_name: serviceName.trim(),
          upstream_url: upstreamURL.trim(),
          auth_header: authHeader.trim(),
          auth_prefix: authPrefix,
          ...(apiKey.trim() ? { api_key: apiKey.trim() } : {}),
        });
      } else {
        await api.createSecret({
          service_name: serviceName.trim(),
          upstream_url: upstreamURL.trim(),
          auth_header: authHeader.trim(),
          auth_prefix: authPrefix,
          api_key: apiKey.trim(),
        });
      }
      setModalOpen(false);
      await onChanged();
    } catch (err) {
      if (err instanceof Error && err.name === 'UnauthorizedError') {
        onUnauthorized();
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to save secret');
    } finally {
      setSubmitting(false);
    }
  };

  const handleDelete = async (sec: Secret) => {
    setDeletingId(sec.id);
    try {
      await api.deleteSecret(sec.id);
      await onChanged();
    } catch (err) {
      if (err instanceof Error && err.name === 'UnauthorizedError') {
        onUnauthorized();
      }
    } finally {
      setDeletingId(null);
    }
  };

  const copyProxyURL = async (sec: Secret) => {
    const url = `${window.location.origin}/proxy/${sec.service_name}/`;
    await navigator.clipboard.writeText(url);
    setCopiedId(sec.id);
    setTimeout(() => setCopiedId((prev) => (prev === sec.id ? null : prev)), 1500);
  };

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-3">
        <h2 className="text-sm font-medium text-neutral-200">Upstream secrets</h2>
        <button
          onClick={openCreate}
          className="inline-flex items-center gap-1.5 rounded-md bg-neutral-100 px-3 py-1.5 text-xs font-medium text-neutral-950 transition hover:bg-white"
        >
          <Plus className="h-3.5 w-3.5" />
          Add secret
        </button>
      </div>

      {secrets.length === 0 ? (
        <div className="rounded-lg border border-neutral-800/80 bg-[#111113] px-5 py-10 text-center">
          <p className="text-xs text-neutral-400">No secrets configured.</p>
        </div>
      ) : (
        <div className="overflow-hidden rounded-lg border border-neutral-800/80 bg-[#111113]">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-neutral-800/80 text-[11px] text-neutral-500">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Service</th>
                  <th className="px-4 py-2.5 font-medium">Proxy path</th>
                  <th className="px-4 py-2.5 font-medium">Upstream</th>
                  <th className="px-4 py-2.5 font-medium">Header</th>
                  <th className="px-4 py-2.5 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-neutral-800/60">
                {secrets.map((sec) => (
                  <tr key={sec.id} className="transition hover:bg-neutral-900/60">
                    <td className="px-4 py-2.5 font-mono font-medium text-neutral-100">
                      {sec.service_name}
                    </td>
                    <td className="px-4 py-2.5">
                      <button
                        onClick={() => copyProxyURL(sec)}
                        title="Copy proxy URL"
                        className="inline-flex items-center gap-1.5 font-mono text-[11px] text-neutral-300 transition hover:text-white"
                      >
                        <span>/proxy/{sec.service_name}/*</span>
                        {copiedId === sec.id ? (
                          <Check className="h-3 w-3 text-emerald-400" />
                        ) : (
                          <Copy className="h-3 w-3 text-neutral-600" />
                        )}
                      </button>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-neutral-400">
                      {sec.upstream_url}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-neutral-400">
                      {sec.auth_header}
                      {sec.auth_prefix && (
                        <span className="text-neutral-600"> · {sec.auth_prefix.trim()}</span>
                      )}
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      <div className="inline-flex items-center gap-1">
                        <button
                          onClick={() => openEdit(sec)}
                          title="Edit or rotate key"
                          className="rounded p-1.5 text-neutral-500 transition hover:bg-neutral-800 hover:text-neutral-200"
                        >
                          <Pencil className="h-3.5 w-3.5" />
                        </button>
                        <button
                          onClick={() => handleDelete(sec)}
                          disabled={deletingId === sec.id}
                          title="Delete secret"
                          className="rounded p-1.5 text-neutral-500 transition hover:bg-neutral-800 hover:text-rose-400 disabled:opacity-40"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <div className="w-full max-w-md rounded-lg border border-neutral-800 bg-[#111113] p-5 shadow-2xl">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="text-sm font-medium text-neutral-100">
                {editing ? `Edit ${editing.service_name}` : 'Add secret'}
              </h3>
              <button
                onClick={() => setModalOpen(false)}
                className="rounded p-1 text-neutral-500 hover:bg-neutral-800 hover:text-neutral-200"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {!editing && (
              <div className="mb-4 flex flex-wrap gap-1.5">
                {SERVICE_PRESETS.map((p) => (
                  <button
                    type="button"
                    key={p.service_name}
                    onClick={() => applyPreset(p)}
                    className="rounded border border-neutral-800 bg-[#0a0a0b] px-2 py-1 text-[11px] text-neutral-400 transition hover:border-neutral-700 hover:text-neutral-200"
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-[11px] text-neutral-400">Service</label>
                  <input
                    required
                    value={serviceName}
                    onChange={(e) => setServiceName(e.target.value)}
                    placeholder="openai"
                    className="w-full rounded-md border border-neutral-800 bg-[#0a0a0b] px-2.5 py-1.5 font-mono text-xs text-neutral-100 placeholder-neutral-600 focus:border-neutral-600 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-neutral-400">Upstream URL</label>
                  <input
                    required
                    value={upstreamURL}
                    onChange={(e) => setUpstreamURL(e.target.value)}
                    placeholder="https://api.openai.com"
                    className="w-full rounded-md border border-neutral-800 bg-[#0a0a0b] px-2.5 py-1.5 font-mono text-xs text-neutral-100 placeholder-neutral-600 focus:border-neutral-600 focus:outline-none"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-[11px] text-neutral-400">Auth header</label>
                  <input
                    required
                    value={authHeader}
                    onChange={(e) => setAuthHeader(e.target.value)}
                    placeholder="Authorization"
                    className="w-full rounded-md border border-neutral-800 bg-[#0a0a0b] px-2.5 py-1.5 font-mono text-xs text-neutral-100 placeholder-neutral-600 focus:border-neutral-600 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-neutral-400">Prefix</label>
                  <input
                    value={authPrefix}
                    onChange={(e) => setAuthPrefix(e.target.value)}
                    placeholder="Bearer "
                    className="w-full rounded-md border border-neutral-800 bg-[#0a0a0b] px-2.5 py-1.5 font-mono text-xs text-neutral-100 placeholder-neutral-600 focus:border-neutral-600 focus:outline-none"
                  />
                </div>
              </div>

              <div>
                <label className="mb-1 block text-[11px] text-neutral-400">
                  {editing ? 'API key (leave blank to keep current)' : 'API key'}
                </label>
                <input
                  type="password"
                  required={!editing}
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder="sk-..."
                  className="w-full rounded-md border border-neutral-800 bg-[#0a0a0b] px-2.5 py-1.5 font-mono text-xs text-neutral-100 placeholder-neutral-600 focus:border-neutral-600 focus:outline-none"
                />
              </div>

              {error && <p className="text-xs text-rose-400">{error}</p>}

              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setModalOpen(false)}
                  className="rounded-md border border-neutral-800 px-3 py-1.5 text-xs text-neutral-400 hover:bg-neutral-900 hover:text-neutral-200"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="rounded-md bg-neutral-100 px-3.5 py-1.5 text-xs font-medium text-neutral-950 transition hover:bg-white disabled:opacity-50"
                >
                  {submitting ? 'Saving...' : 'Save'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
