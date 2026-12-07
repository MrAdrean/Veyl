import { useState, type FormEvent } from 'react';
import { Pencil, Plus, Power, ShieldAlert, Trash2, X } from 'lucide-react';
import { api } from '../api';
import type { DLPRule, RuleAction } from '../types';

interface DLPPanelProps {
  rules: DLPRule[];
  onChanged: () => Promise<void>;
  onUnauthorized: () => void;
}

export function DLPPanel({ rules, onChanged, onUnauthorized }: DLPPanelProps) {
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<DLPRule | null>(null);
  const [name, setName] = useState('');
  const [label, setLabel] = useState('');
  const [ruleType, setRuleType] = useState<'canary' | 'regex'>('canary');
  const [pattern, setPattern] = useState('');
  const [action, setAction] = useState<RuleAction>('block');
  const [enabled, setEnabled] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const builtinRules = rules.filter((r) => r.builtin);
  const customRules = rules.filter((r) => !r.builtin);

  const openCreate = () => {
    setEditing(null);
    setName('');
    setLabel('');
    setRuleType('canary');
    setPattern('');
    setAction('block');
    setEnabled(true);
    setError(null);
    setModalOpen(true);
  };

  const openEdit = (rule: DLPRule) => {
    setEditing(rule);
    setName(rule.name);
    setLabel(rule.label);
    setRuleType(rule.rule_type === 'regex' ? 'regex' : 'canary');
    setPattern(rule.pattern);
    setAction(rule.action);
    setEnabled(rule.enabled);
    setError(null);
    setModalOpen(true);
  };

  const handleToggleEnabled = async (rule: DLPRule) => {
    try {
      await api.updateDLPRule(rule.id, { enabled: !rule.enabled });
      await onChanged();
    } catch (err) {
      if (err instanceof Error && err.name === 'UnauthorizedError') {
        onUnauthorized();
      }
    }
  };

  const handleChangeAction = async (rule: DLPRule, nextAction: RuleAction) => {
    try {
      await api.updateDLPRule(rule.id, { action: nextAction });
      await onChanged();
    } catch (err) {
      if (err instanceof Error && err.name === 'UnauthorizedError') {
        onUnauthorized();
      }
    }
  };

  const handleDelete = async (rule: DLPRule) => {
    try {
      await api.deleteDLPRule(rule.id);
      await onChanged();
    } catch (err) {
      if (err instanceof Error && err.name === 'UnauthorizedError') {
        onUnauthorized();
      }
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      if (editing) {
        await api.updateDLPRule(editing.id, {
          name: name.trim().toLowerCase(),
          label: label.trim() || name.trim(),
          rule_type: ruleType,
          pattern,
          action,
          enabled,
        });
      } else {
        await api.createDLPRule({
          name: name.trim().toLowerCase(),
          label: label.trim() || name.trim(),
          rule_type: ruleType,
          pattern,
          action,
          enabled,
        });
      }
      setModalOpen(false);
      await onChanged();
    } catch (err) {
      if (err instanceof Error && err.name === 'UnauthorizedError') {
        onUnauthorized();
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to save DLP rule');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="space-y-3">
        <div className="flex items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-medium text-neutral-200">Built-in DLP detectors</h2>
            <p className="mt-0.5 text-xs text-neutral-500">
              Scans outbound POST/PUT/PATCH bodies for leaked credentials and card numbers. Never logs matched values.
            </p>
          </div>
        </div>

        <div className="divide-y divide-neutral-800/70 overflow-hidden rounded-lg border border-neutral-800/80 bg-[#111113]">
          {builtinRules.map((rule) => (
            <div
              key={rule.id}
              className="flex flex-col gap-3 px-4 py-3 transition hover:bg-neutral-900/50 sm:flex-row sm:items-center sm:justify-between"
            >
              <div className="min-w-0 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      rule.enabled ? 'bg-emerald-400' : 'bg-neutral-600'
                    }`}
                  />
                  <span className="text-sm font-medium text-neutral-100">{rule.label}</span>
                  <span className="font-mono text-[11px] text-neutral-500">{rule.name}</span>
                </div>
                <div className="truncate font-mono text-[11px] text-neutral-500">
                  {rule.rule_type === 'luhn_card' ? 'Luhn-validated 13–19 digit card pattern' : rule.pattern}
                </div>
              </div>

              <div className="flex shrink-0 items-center gap-2">
                <select
                  value={rule.action}
                  onChange={(e) => void handleChangeAction(rule, e.target.value as RuleAction)}
                  className="rounded border border-neutral-800 bg-[#0a0a0b] px-2 py-1 font-mono text-[11px] text-neutral-200 focus:border-neutral-600 focus:outline-none"
                >
                  <option value="block">block (403)</option>
                  <option value="require_approval">require_approval</option>
                </select>
                <button
                  onClick={() => void handleToggleEnabled(rule)}
                  title={rule.enabled ? 'Disable detector' : 'Enable detector'}
                  className={`rounded p-1.5 transition ${
                    rule.enabled
                      ? 'text-emerald-400 hover:bg-neutral-800'
                      : 'text-neutral-500 hover:bg-neutral-800 hover:text-neutral-300'
                  }`}
                >
                  <Power className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="space-y-3">
        <div className="flex items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-medium text-neutral-200">Custom rules & canary strings</h2>
            <p className="mt-0.5 text-xs text-neutral-500">
              Detect proprietary tokens, internal regex patterns, or honeytrap canary strings before exfiltration.
            </p>
          </div>
          <button
            onClick={openCreate}
            className="inline-flex items-center gap-1.5 rounded-md bg-neutral-100 px-3 py-1.5 text-xs font-medium text-neutral-950 transition hover:bg-white"
          >
            <Plus className="h-3.5 w-3.5" />
            New rule
          </button>
        </div>

        {customRules.length === 0 ? (
          <div className="rounded-lg border border-neutral-800/80 bg-[#111113] px-5 py-8 text-center">
            <ShieldAlert className="mx-auto mb-2 h-4 w-4 text-neutral-600" />
            <p className="text-xs text-neutral-400">No custom DLP regexes or canary strings configured.</p>
          </div>
        ) : (
          <div className="divide-y divide-neutral-800/70 overflow-hidden rounded-lg border border-neutral-800/80 bg-[#111113]">
            {customRules.map((rule) => (
              <div
                key={rule.id}
                className="flex flex-col gap-3 px-4 py-3 transition hover:bg-neutral-900/50 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`h-1.5 w-1.5 rounded-full ${
                        rule.enabled ? 'bg-emerald-400' : 'bg-neutral-600'
                      }`}
                    />
                    <span className="text-sm font-medium text-neutral-100">{rule.label}</span>
                    <span className="font-mono text-[11px] text-neutral-500">{rule.name}</span>
                    <span className="rounded border border-neutral-800 bg-[#0a0a0b] px-1.5 py-0.5 font-mono text-[10px] text-neutral-400">
                      {rule.rule_type}
                    </span>
                  </div>
                  <div className="truncate font-mono text-[11px] text-neutral-500">
                    {rule.pattern}
                  </div>
                </div>

                <div className="flex shrink-0 items-center gap-1.5">
                  <select
                    value={rule.action}
                    onChange={(e) => void handleChangeAction(rule, e.target.value as RuleAction)}
                    className="rounded border border-neutral-800 bg-[#0a0a0b] px-2 py-1 font-mono text-[11px] text-neutral-200 focus:border-neutral-600 focus:outline-none"
                  >
                    <option value="block">block (403)</option>
                    <option value="require_approval">require_approval</option>
                  </select>
                  <button
                    onClick={() => void handleToggleEnabled(rule)}
                    title={rule.enabled ? 'Disable rule' : 'Enable rule'}
                    className={`rounded p-1.5 transition ${
                      rule.enabled
                        ? 'text-emerald-400 hover:bg-neutral-800'
                        : 'text-neutral-500 hover:bg-neutral-800 hover:text-neutral-300'
                    }`}
                  >
                    <Power className="h-3.5 w-3.5" />
                  </button>
                  <button
                    onClick={() => openEdit(rule)}
                    title="Edit rule"
                    className="rounded p-1.5 text-neutral-500 transition hover:bg-neutral-800 hover:text-neutral-200"
                  >
                    <Pencil className="h-3.5 w-3.5" />
                  </button>
                  <button
                    onClick={() => void handleDelete(rule)}
                    title="Delete rule"
                    className="rounded p-1.5 text-neutral-500 transition hover:bg-neutral-800 hover:text-rose-400"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <div className="w-full max-w-md rounded-lg border border-neutral-800 bg-[#111113] p-5 shadow-2xl">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="text-sm font-medium text-neutral-100">
                {editing ? `Edit ${editing.name}` : 'New DLP rule'}
              </h3>
              <button
                onClick={() => setModalOpen(false)}
                className="rounded p-1 text-neutral-500 hover:bg-neutral-800 hover:text-neutral-200"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleSubmit} className="space-y-3.5">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-[11px] text-neutral-400">Rule ID / slug</label>
                  <input
                    required
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="prompt_canary"
                    className="w-full rounded-md border border-neutral-800 bg-[#0a0a0b] px-2.5 py-1.5 font-mono text-xs text-neutral-100 placeholder-neutral-600 focus:border-neutral-600 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-neutral-400">Label</label>
                  <input
                    value={label}
                    onChange={(e) => setLabel(e.target.value)}
                    placeholder="System Prompt Canary"
                    className="w-full rounded-md border border-neutral-800 bg-[#0a0a0b] px-2.5 py-1.5 text-xs text-neutral-100 placeholder-neutral-600 focus:border-neutral-600 focus:outline-none"
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-[11px] text-neutral-400">Match type</label>
                  <select
                    value={ruleType}
                    onChange={(e) => setRuleType(e.target.value as 'canary' | 'regex')}
                    className="w-full rounded-md border border-neutral-800 bg-[#0a0a0b] px-2.5 py-1.5 font-mono text-xs text-neutral-100 focus:border-neutral-600 focus:outline-none"
                  >
                    <option value="canary">canary (exact string)</option>
                    <option value="regex">regex (Go regexp)</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-neutral-400">On match</label>
                  <select
                    value={action}
                    onChange={(e) => setAction(e.target.value as RuleAction)}
                    className="w-full rounded-md border border-neutral-800 bg-[#0a0a0b] px-2.5 py-1.5 font-mono text-xs text-neutral-100 focus:border-neutral-600 focus:outline-none"
                  >
                    <option value="block">block (403)</option>
                    <option value="require_approval">require_approval</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="mb-1 block text-[11px] text-neutral-400">
                  {ruleType === 'canary' ? 'Canary string' : 'Regular expression'}
                </label>
                <input
                  required
                  value={pattern}
                  onChange={(e) => setPattern(e.target.value)}
                  placeholder={
                    ruleType === 'canary' ? 'VEYL-CANARY-DO-NOT-LEAK' : 'internal_tok_[a-zA-Z0-9]{24}'
                  }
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
    </div>
  );
}
