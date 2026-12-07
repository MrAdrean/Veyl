import { useState, type FormEvent } from 'react';
import { Check, Copy, Pencil, Plus, Power, RotateCw, Trash2, X } from 'lucide-react';
import { api } from '../api';
import type {
  Agent,
  ApprovalRule,
  PayloadOperator,
  PayloadRule,
  Policy,
  RuleAction,
  Secret,
} from '../types';

interface AgentsPanelProps {
  agents: Agent[];
  secrets: Secret[];
  onChanged: () => Promise<void>;
  onUnauthorized: () => void;
}

const HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', '*'];
const PAYLOAD_METHODS = ['POST', 'PUT', 'PATCH', '*'];
const PAYLOAD_OPERATORS: PayloadOperator[] = [
  'eq',
  'neq',
  'gt',
  'lt',
  'contains',
  'not_ends_with',
  'regex',
];

const DEFAULT_POLICY: Policy = {
  allowed_services: [],
  allowed_methods: ['GET'],
  blocked_path_regexes: [],
  rate_limit_per_minute: 60,
  rate_limit_burst: 15,
  approval_rules: [],
  payload_rules: [],
  preview_fields: [],
};

export function AgentsPanel({ agents, secrets, onChanged, onUnauthorized }: AgentsPanelProps) {
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<Agent | null>(null);
  const [revealedToken, setRevealedToken] = useState<{
    agentName: string;
    token: string;
    sampleService: string;
  } | null>(null);
  const [copiedField, setCopiedField] = useState<string | null>(null);

  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [servicesInput, setServicesInput] = useState('');
  const [allowedMethods, setAllowedMethods] = useState<string[]>(['GET']);
  const [blockedRegexText, setBlockedRegexText] = useState('');
  const [rateLimitPerMin, setRateLimitPerMin] = useState(60);
  const [rateLimitBurst, setRateLimitBurst] = useState(15);
  const [approvalRules, setApprovalRules] = useState<ApprovalRule[]>([]);
  const [payloadRules, setPayloadRules] = useState<PayloadRule[]>([]);
  const [previewFieldsInput, setPreviewFieldsInput] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const openCreate = () => {
    setEditing(null);
    setName('');
    setDescription('');
    setEnabled(true);
    setServicesInput(secrets[0]?.service_name ?? '');
    setAllowedMethods([...DEFAULT_POLICY.allowed_methods]);
    setBlockedRegexText('');
    setRateLimitPerMin(DEFAULT_POLICY.rate_limit_per_minute);
    setRateLimitBurst(DEFAULT_POLICY.rate_limit_burst);
    setApprovalRules([]);
    setPayloadRules([]);
    setPreviewFieldsInput('');
    setError(null);
    setModalOpen(true);
  };

  const openEdit = (agent: Agent) => {
    setEditing(agent);
    setName(agent.name);
    setDescription(agent.description);
    setEnabled(agent.enabled);
    setServicesInput((agent.policy.allowed_services ?? []).join(', '));
    setAllowedMethods(agent.policy.allowed_methods ?? []);
    setBlockedRegexText((agent.policy.blocked_path_regexes ?? []).join('\n'));
    setRateLimitPerMin(agent.policy.rate_limit_per_minute ?? 0);
    setRateLimitBurst(agent.policy.rate_limit_burst ?? 0);
    setApprovalRules(agent.policy.approval_rules ?? []);
    setPayloadRules(agent.policy.payload_rules ?? []);
    setPreviewFieldsInput((agent.policy.preview_fields ?? []).join(', '));
    setError(null);
    setModalOpen(true);
  };

  const toggleMethod = (m: string) => {
    setAllowedMethods((prev) =>
      prev.includes(m) ? prev.filter((item) => item !== m) : [...prev, m]
    );
  };

  const appendServiceSuggestion = (slug: string) => {
    const existing = servicesInput
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (existing.includes(slug)) return;
    setServicesInput([...existing, slug].join(', '));
  };

  const addApprovalRule = () => {
    setApprovalRules((prev) => [
      ...prev,
      { service: secrets[0]?.service_name ?? '*', methods: ['POST', 'DELETE'], path_regex: '' },
    ]);
  };

  const updateApprovalRule = (idx: number, patch: Partial<ApprovalRule>) => {
    setApprovalRules((prev) => prev.map((r, i) => (i === idx ? { ...r, ...patch } : r)));
  };

  const removeApprovalRule = (idx: number) => {
    setApprovalRules((prev) => prev.filter((_, i) => i !== idx));
  };

  const addPayloadRule = () => {
    setPayloadRules((prev) => [
      ...prev,
      {
        service: secrets[0]?.service_name ?? '*',
        method: 'POST',
        path_pattern: '/v1/refunds',
        json_path: 'amount',
        operator: 'gt',
        value: '1000',
        action: 'require_approval',
      },
    ]);
  };

  const updatePayloadRule = (idx: number, patch: Partial<PayloadRule>) => {
    setPayloadRules((prev) => prev.map((r, i) => (i === idx ? { ...r, ...patch } : r)));
  };

  const removePayloadRule = (idx: number) => {
    setPayloadRules((prev) => prev.filter((_, i) => i !== idx));
  };

  const buildPolicy = (): Policy => ({
    allowed_services: servicesInput
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
    allowed_methods: allowedMethods,
    blocked_path_regexes: blockedRegexText
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean),
    rate_limit_per_minute: Math.max(0, Number(rateLimitPerMin) || 0),
    rate_limit_burst: Math.max(0, Number(rateLimitBurst) || 0),
    approval_rules: approvalRules
      .filter((r) => r.service.trim() !== '')
      .map((r) => ({
        service: r.service.trim().toLowerCase(),
        methods: r.methods.length > 0 ? r.methods : ['*'],
        ...(r.path_regex?.trim() ? { path_regex: r.path_regex.trim() } : {}),
      })),
    payload_rules: payloadRules
      .filter((r) => r.json_path.trim() !== '')
      .map((r) => ({
        service: (r.service ?? '*').trim().toLowerCase() || '*',
        method: r.method.trim().toUpperCase() || 'POST',
        path_pattern: r.path_pattern.trim() || '*',
        json_path: r.json_path.trim(),
        operator: r.operator,
        value: r.value,
        action: r.action,
      })),
    preview_fields: previewFieldsInput
      .split(',')
      .map((f) => f.trim())
      .filter(Boolean),
  });

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    const policy = buildPolicy();

    try {
      if (editing) {
        await api.updateAgent(editing.id, {
          name: name.trim(),
          description: description.trim(),
          enabled,
          policy,
        });
        setModalOpen(false);
      } else {
        const created = await api.createAgent({
          name: name.trim(),
          description: description.trim(),
          enabled,
          policy,
        });
        setModalOpen(false);
        const sampleService =
          policy.allowed_services.find((s) => s !== '*') ?? secrets[0]?.service_name ?? 'openai';
        setRevealedToken({
          agentName: created.agent.name,
          token: created.token,
          sampleService,
        });
      }
      await onChanged();
    } catch (err) {
      if (err instanceof Error && err.name === 'UnauthorizedError') {
        onUnauthorized();
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to save agent');
    } finally {
      setSubmitting(false);
    }
  };

  const handleToggleEnabled = async (agent: Agent) => {
    try {
      await api.updateAgent(agent.id, { enabled: !agent.enabled });
      await onChanged();
    } catch (err) {
      if (err instanceof Error && err.name === 'UnauthorizedError') {
        onUnauthorized();
      }
    }
  };

  const handleRotateToken = async (agent: Agent) => {
    try {
      const res = await api.rotateAgentToken(agent.id);
      const sampleService =
        agent.policy.allowed_services?.find((s) => s !== '*') ?? secrets[0]?.service_name ?? 'openai';
      setRevealedToken({
        agentName: agent.name,
        token: res.token,
        sampleService,
      });
      await onChanged();
    } catch (err) {
      if (err instanceof Error && err.name === 'UnauthorizedError') {
        onUnauthorized();
      }
    }
  };

  const handleDelete = async (agent: Agent) => {
    try {
      await api.deleteAgent(agent.id);
      await onChanged();
    } catch (err) {
      if (err instanceof Error && err.name === 'UnauthorizedError') {
        onUnauthorized();
      }
    }
  };

  const copyText = async (id: string, value: string) => {
    await navigator.clipboard.writeText(value);
    setCopiedField(id);
    setTimeout(() => setCopiedField((prev) => (prev === id ? null : prev)), 1500);
  };

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-3">
        <h2 className="text-sm font-medium text-neutral-200">Agents</h2>
        <button
          onClick={openCreate}
          className="inline-flex items-center gap-1.5 rounded-md bg-neutral-100 px-3 py-1.5 text-xs font-medium text-neutral-950 transition hover:bg-white"
        >
          <Plus className="h-3.5 w-3.5" />
          New agent
        </button>
      </div>

      {agents.length === 0 ? (
        <div className="rounded-lg border border-neutral-800/80 bg-[#111113] px-5 py-10 text-center">
          <p className="text-xs text-neutral-400">No agents registered.</p>
        </div>
      ) : (
        <div className="divide-y divide-neutral-800/70 overflow-hidden rounded-lg border border-neutral-800/80 bg-[#111113]">
          {agents.map((agent) => {
            const pol = agent.policy;
            const services = pol.allowed_services ?? [];
            const methods = pol.allowed_methods ?? [];
            const blocked = pol.blocked_path_regexes ?? [];
            const approvals = pol.approval_rules ?? [];
            const payloadCount = (pol.payload_rules ?? []).length;

            return (
              <div
                key={agent.id}
                className="flex flex-col gap-3 px-4 py-3.5 transition hover:bg-neutral-900/50 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`h-1.5 w-1.5 rounded-full ${
                        agent.enabled ? 'bg-emerald-400' : 'bg-neutral-600'
                      }`}
                    />
                    <span className="text-sm font-medium text-neutral-100">{agent.name}</span>
                    <span className="font-mono text-[11px] text-neutral-500">
                      {agent.token_prefix}…
                    </span>
                    {agent.description && (
                      <span className="text-xs text-neutral-500">— {agent.description}</span>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] text-neutral-400">
                    <span>
                      services:{' '}
                      <span className="text-neutral-200">
                        {services.length > 0 ? services.join(', ') : 'none'}
                      </span>
                    </span>
                    <span>
                      methods:{' '}
                      <span className="text-neutral-200">
                        {methods.length > 0 ? methods.join(', ') : 'none'}
                      </span>
                    </span>
                    <span>
                      rate:{' '}
                      <span className="text-neutral-200">
                        {pol.rate_limit_per_minute > 0
                          ? `${pol.rate_limit_per_minute}/m`
                          : 'unlimited'}
                      </span>
                    </span>
                    {blocked.length > 0 && (
                      <span className="text-neutral-500">{blocked.length} blocked</span>
                    )}
                    {approvals.length > 0 && (
                      <span className="text-amber-400/90">{approvals.length} approval</span>
                    )}
                    {payloadCount > 0 && (
                      <span className="text-sky-400/90">{payloadCount} payload</span>
                    )}
                  </div>
                </div>

                <div className="flex shrink-0 items-center gap-1">
                  <button
                    onClick={() => handleToggleEnabled(agent)}
                    title={agent.enabled ? 'Disable agent' : 'Enable agent'}
                    className={`rounded p-1.5 transition ${
                      agent.enabled
                        ? 'text-emerald-400 hover:bg-neutral-800'
                        : 'text-neutral-500 hover:bg-neutral-800 hover:text-neutral-300'
                    }`}
                  >
                    <Power className="h-3.5 w-3.5" />
                  </button>
                  <button
                    onClick={() => handleRotateToken(agent)}
                    title="Rotate token"
                    className="rounded p-1.5 text-neutral-500 transition hover:bg-neutral-800 hover:text-neutral-200"
                  >
                    <RotateCw className="h-3.5 w-3.5" />
                  </button>
                  <button
                    onClick={() => openEdit(agent)}
                    title="Edit policy"
                    className="rounded p-1.5 text-neutral-500 transition hover:bg-neutral-800 hover:text-neutral-200"
                  >
                    <Pencil className="h-3.5 w-3.5" />
                  </button>
                  <button
                    onClick={() => handleDelete(agent)}
                    title="Delete agent"
                    className="rounded p-1.5 text-neutral-500 transition hover:bg-neutral-800 hover:text-rose-400"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-black/75 p-4">
          <div className="my-8 max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-lg border border-neutral-800 bg-[#111113] p-5 shadow-2xl">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="text-sm font-medium text-neutral-100">
                {editing ? `Edit ${editing.name}` : 'New agent'}
              </h3>
              <button
                onClick={() => setModalOpen(false)}
                className="rounded p-1 text-neutral-500 hover:bg-neutral-800 hover:text-neutral-200"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleSubmit} className="space-y-3.5">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-[11px] text-neutral-400">Name</label>
                  <input
                    required
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="billing-bot"
                    className="w-full rounded-md border border-neutral-800 bg-[#0a0a0b] px-2.5 py-1.5 text-xs text-neutral-100 placeholder-neutral-600 focus:border-neutral-600 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-neutral-400">Description</label>
                  <input
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    placeholder="Optional note"
                    className="w-full rounded-md border border-neutral-800 bg-[#0a0a0b] px-2.5 py-1.5 text-xs text-neutral-100 placeholder-neutral-600 focus:border-neutral-600 focus:outline-none"
                  />
                </div>
              </div>

              <div>
                <label className="mb-1 block text-[11px] text-neutral-400">
                  Allowed services (comma-separated or *)
                </label>
                <input
                  value={servicesInput}
                  onChange={(e) => setServicesInput(e.target.value)}
                  placeholder="openai, stripe"
                  className="w-full rounded-md border border-neutral-800 bg-[#0a0a0b] px-2.5 py-1.5 font-mono text-xs text-neutral-100 placeholder-neutral-600 focus:border-neutral-600 focus:outline-none"
                />
                {secrets.length > 0 && (
                  <div className="mt-1.5 flex flex-wrap gap-1">
                    {secrets.map((sec) => (
                      <button
                        type="button"
                        key={sec.id}
                        onClick={() => appendServiceSuggestion(sec.service_name)}
                        className="rounded border border-neutral-800 bg-[#0a0a0b] px-1.5 py-0.5 font-mono text-[11px] text-neutral-400 hover:border-neutral-700 hover:text-neutral-200"
                      >
                        +{sec.service_name}
                      </button>
                    ))}
                    <button
                      type="button"
                      onClick={() => appendServiceSuggestion('*')}
                      className="rounded border border-neutral-800 bg-[#0a0a0b] px-1.5 py-0.5 font-mono text-[11px] text-neutral-500 hover:border-neutral-700"
                    >
                      +*
                    </button>
                  </div>
                )}
              </div>

              <div>
                <label className="mb-1.5 block text-[11px] text-neutral-400">Allowed methods</label>
                <div className="flex flex-wrap gap-1.5">
                  {HTTP_METHODS.map((m) => {
                    const active = allowedMethods.includes(m);
                    return (
                      <button
                        type="button"
                        key={m}
                        onClick={() => toggleMethod(m)}
                        className={`rounded border px-2 py-1 font-mono text-[11px] transition ${
                          active
                            ? 'border-neutral-500 bg-neutral-200 font-medium text-neutral-950'
                            : 'border-neutral-800 bg-[#0a0a0b] text-neutral-400 hover:border-neutral-700'
                        }`}
                      >
                        {m}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-[11px] text-neutral-400">
                    Rate limit (req/min)
                  </label>
                  <input
                    type="number"
                    min={0}
                    value={rateLimitPerMin}
                    onChange={(e) => setRateLimitPerMin(Number(e.target.value))}
                    className="w-full rounded-md border border-neutral-800 bg-[#0a0a0b] px-2.5 py-1.5 font-mono text-xs text-neutral-100 focus:border-neutral-600 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-neutral-400">Burst</label>
                  <input
                    type="number"
                    min={0}
                    value={rateLimitBurst}
                    onChange={(e) => setRateLimitBurst(Number(e.target.value))}
                    className="w-full rounded-md border border-neutral-800 bg-[#0a0a0b] px-2.5 py-1.5 font-mono text-xs text-neutral-100 focus:border-neutral-600 focus:outline-none"
                  />
                </div>
              </div>

              <div>
                <label className="mb-1 block text-[11px] text-neutral-400">
                  Blocked path regexes (one per line)
                </label>
                <textarea
                  rows={2}
                  value={blockedRegexText}
                  onChange={(e) => setBlockedRegexText(e.target.value)}
                  placeholder={'^/v1/charges/.*/refund'}
                  className="w-full rounded-md border border-neutral-800 bg-[#0a0a0b] px-2.5 py-1.5 font-mono text-xs text-neutral-100 placeholder-neutral-600 focus:border-neutral-600 focus:outline-none"
                />
              </div>

              <div className="space-y-2 border-t border-neutral-800/80 pt-3">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] text-neutral-400">Approval triggers (Telegram)</span>
                  <button
                    type="button"
                    onClick={addApprovalRule}
                    className="text-[11px] text-neutral-300 underline-offset-2 hover:underline"
                  >
                    + Add rule
                  </button>
                </div>
                {approvalRules.map((rule, idx) => (
                  <div key={idx} className="grid grid-cols-12 gap-1.5">
                    <input
                      value={rule.service}
                      onChange={(e) => updateApprovalRule(idx, { service: e.target.value })}
                      placeholder="service"
                      className="col-span-3 rounded border border-neutral-800 bg-[#0a0a0b] px-2 py-1 font-mono text-[11px] text-neutral-100"
                    />
                    <input
                      value={rule.methods.join(',')}
                      onChange={(e) =>
                        updateApprovalRule(idx, {
                          methods: e.target.value
                            .split(',')
                            .map((m) => m.trim().toUpperCase())
                            .filter(Boolean),
                        })
                      }
                      placeholder="POST,DELETE"
                      className="col-span-3 rounded border border-neutral-800 bg-[#0a0a0b] px-2 py-1 font-mono text-[11px] text-neutral-100"
                    />
                    <input
                      value={rule.path_regex ?? ''}
                      onChange={(e) => updateApprovalRule(idx, { path_regex: e.target.value })}
                      placeholder="^/v1/transfers"
                      className="col-span-5 rounded border border-neutral-800 bg-[#0a0a0b] px-2 py-1 font-mono text-[11px] text-neutral-100"
                    />
                    <button
                      type="button"
                      onClick={() => removeApprovalRule(idx)}
                      className="col-span-1 flex items-center justify-center rounded text-neutral-500 hover:text-rose-400"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))}
              </div>

              <div className="space-y-2 border-t border-neutral-800/80 pt-3">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] text-neutral-400">
                    JSON payload rules (field-level inspection)
                  </span>
                  <button
                    type="button"
                    onClick={addPayloadRule}
                    className="text-[11px] text-neutral-300 underline-offset-2 hover:underline"
                  >
                    + Add payload rule
                  </button>
                </div>
                {payloadRules.map((rule, idx) => (
                  <div
                    key={idx}
                    className="space-y-1.5 rounded-md border border-neutral-800/80 bg-[#0a0a0b] p-2"
                  >
                    <div className="grid grid-cols-12 gap-1.5">
                      <input
                        value={rule.service ?? '*'}
                        onChange={(e) => updatePayloadRule(idx, { service: e.target.value })}
                        placeholder="service (*)"
                        className="col-span-3 rounded border border-neutral-800 bg-[#111113] px-2 py-1 font-mono text-[11px] text-neutral-100"
                      />
                      <select
                        value={rule.method}
                        onChange={(e) => updatePayloadRule(idx, { method: e.target.value })}
                        className="col-span-3 rounded border border-neutral-800 bg-[#111113] px-2 py-1 font-mono text-[11px] text-neutral-100"
                      >
                        {PAYLOAD_METHODS.map((m) => (
                          <option key={m} value={m}>
                            {m}
                          </option>
                        ))}
                      </select>
                      <input
                        value={rule.path_pattern}
                        onChange={(e) => updatePayloadRule(idx, { path_pattern: e.target.value })}
                        placeholder="/v1/refunds"
                        className="col-span-5 rounded border border-neutral-800 bg-[#111113] px-2 py-1 font-mono text-[11px] text-neutral-100"
                      />
                      <button
                        type="button"
                        onClick={() => removePayloadRule(idx)}
                        className="col-span-1 flex items-center justify-center rounded text-neutral-500 hover:text-rose-400"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>
                    <div className="grid grid-cols-12 gap-1.5">
                      <input
                        value={rule.json_path}
                        onChange={(e) => updatePayloadRule(idx, { json_path: e.target.value })}
                        placeholder="json_path (e.g. amount)"
                        className="col-span-4 rounded border border-neutral-800 bg-[#111113] px-2 py-1 font-mono text-[11px] text-neutral-100"
                      />
                      <select
                        value={rule.operator}
                        onChange={(e) =>
                          updatePayloadRule(idx, { operator: e.target.value as PayloadOperator })
                        }
                        className="col-span-3 rounded border border-neutral-800 bg-[#111113] px-2 py-1 font-mono text-[11px] text-neutral-100"
                      >
                        {PAYLOAD_OPERATORS.map((op) => (
                          <option key={op} value={op}>
                            {op}
                          </option>
                        ))}
                      </select>
                      <input
                        value={rule.value}
                        onChange={(e) => updatePayloadRule(idx, { value: e.target.value })}
                        placeholder="value"
                        className="col-span-2 rounded border border-neutral-800 bg-[#111113] px-2 py-1 font-mono text-[11px] text-neutral-100"
                      />
                      <select
                        value={rule.action}
                        onChange={(e) =>
                          updatePayloadRule(idx, { action: e.target.value as RuleAction })
                        }
                        className="col-span-3 rounded border border-neutral-800 bg-[#111113] px-2 py-1 font-mono text-[11px] text-neutral-100"
                      >
                        <option value="block">block (403)</option>
                        <option value="require_approval">require_approval</option>
                      </select>
                    </div>
                  </div>
                ))}
              </div>

              <div>
                <label className="mb-1 block text-[11px] text-neutral-400">
                  Telegram preview fields (optional, comma-separated)
                </label>
                <input
                  value={previewFieldsInput}
                  onChange={(e) => setPreviewFieldsInput(e.target.value)}
                  placeholder="to, subject, amount, currency (auto-extracts up to 4 safe keys if blank)"
                  className="w-full rounded-md border border-neutral-800 bg-[#0a0a0b] px-2.5 py-1.5 font-mono text-xs text-neutral-100 placeholder-neutral-600 focus:border-neutral-600 focus:outline-none"
                />
              </div>

              <label className="flex items-center gap-2 text-xs text-neutral-300">
                <input
                  type="checkbox"
                  checked={enabled}
                  onChange={(e) => setEnabled(e.target.checked)}
                  className="h-3.5 w-3.5 rounded border-neutral-700 bg-[#0a0a0b] accent-neutral-200"
                />
                Enabled
              </label>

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
                  {submitting ? 'Saving...' : editing ? 'Save' : 'Create'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {revealedToken && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <div className="w-full max-w-lg rounded-lg border border-neutral-700 bg-[#111113] p-5 shadow-2xl">
            <h3 className="text-sm font-medium text-neutral-100">
              Token for {revealedToken.agentName}
            </h3>
            <p className="mt-1 text-xs text-neutral-400">
              Save this token now. Only its SHA-256 hash is stored and it cannot be displayed again.
            </p>

            <div className="mt-4 space-y-3">
              <div className="flex items-center gap-2 rounded-md border border-neutral-800 bg-[#0a0a0b] p-2.5">
                <code className="flex-1 break-all font-mono text-xs text-neutral-100">
                  {revealedToken.token}
                </code>
                <button
                  onClick={() => copyText('token', revealedToken.token)}
                  className="inline-flex shrink-0 items-center gap-1 rounded border border-neutral-700 px-2 py-1 text-[11px] text-neutral-200 hover:bg-neutral-800"
                >
                  {copiedField === 'token' ? (
                    <>
                      <Check className="h-3 w-3 text-emerald-400" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" />
                      Copy
                    </>
                  )}
                </button>
              </div>

              <div className="relative rounded-md border border-neutral-800 bg-[#0a0a0b] p-2.5">
                <pre className="overflow-x-auto font-mono text-[11px] text-neutral-400">
{`curl -H "Authorization: Bearer ${revealedToken.token}" \\
  ${window.location.origin}/proxy/${revealedToken.sampleService}/v1/models`}
                </pre>
                <button
                  onClick={() =>
                    copyText(
                      'curl',
                      `curl -H "Authorization: Bearer ${revealedToken.token}" ${window.location.origin}/proxy/${revealedToken.sampleService}/v1/models`
                    )
                  }
                  className="absolute right-2 top-2 rounded border border-neutral-800 bg-[#111113] px-1.5 py-0.5 text-[10px] text-neutral-400 hover:text-neutral-200"
                >
                  {copiedField === 'curl' ? 'Copied' : 'Copy'}
                </button>
              </div>
            </div>

            <div className="mt-4 flex justify-end">
              <button
                onClick={() => setRevealedToken(null)}
                className="rounded-md bg-neutral-100 px-3.5 py-1.5 text-xs font-medium text-neutral-950 hover:bg-white"
              >
                Done
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
