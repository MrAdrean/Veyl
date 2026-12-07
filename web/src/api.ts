import type {
  Agent,
  AuditLog,
  CreateAgentInput,
  CreateAgentResponse,
  CreateDLPRuleInput,
  CreateSecretInput,
  DLPRule,
  RotateTokenResponse,
  Secret,
  Stats,
  UpdateAgentInput,
  UpdateDLPRuleInput,
  UpdateSecretInput,
} from './types';

const ADMIN_KEY_STORAGE = 'veyl_admin_key';

export class UnauthorizedError extends Error {
  constructor(message = 'Admin API key required') {
    super(message);
    this.name = 'UnauthorizedError';
  }
}

export function getStoredAdminKey(): string {
  try {
    return sessionStorage.getItem(ADMIN_KEY_STORAGE) ?? '';
  } catch {
    return '';
  }
}

export function setStoredAdminKey(key: string): void {
  try {
    if (key.trim()) {
      sessionStorage.setItem(ADMIN_KEY_STORAGE, key.trim());
    } else {
      sessionStorage.removeItem(ADMIN_KEY_STORAGE);
    }
  } catch {
    // ignore storage errors
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const adminKey = getStoredAdminKey();
  if (adminKey) {
    headers.set('X-Admin-Key', adminKey);
  }

  const res = await fetch(path, { ...init, headers });

  if (res.status === 401) {
    throw new UnauthorizedError('Unauthorized: valid VEYL_ADMIN_KEY required');
  }

  if (res.status === 204) {
    return undefined as T;
  }

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = typeof data?.error === 'string' ? data.error : `Request failed (${res.status})`;
    throw new Error(msg);
  }
  return data as T;
}

export const api = {
  getStats: () => request<Stats>('/api/stats'),

  listSecrets: async (): Promise<Secret[]> => {
    const res = await request<{ secrets: Secret[] }>('/api/secrets');
    return res.secrets ?? [];
  },
  createSecret: (input: CreateSecretInput) =>
    request<Secret>('/api/secrets', {
      method: 'POST',
      body: JSON.stringify(input),
    }),
  updateSecret: (id: string, input: UpdateSecretInput) =>
    request<Secret>(`/api/secrets/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(input),
    }),
  deleteSecret: (id: string) =>
    request<void>(`/api/secrets/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  listAgents: async (): Promise<Agent[]> => {
    const res = await request<{ agents: Agent[] }>('/api/agents');
    return res.agents ?? [];
  },
  createAgent: (input: CreateAgentInput) =>
    request<CreateAgentResponse>('/api/agents', {
      method: 'POST',
      body: JSON.stringify(input),
    }),
  updateAgent: (id: string, input: UpdateAgentInput) =>
    request<Agent>(`/api/agents/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(input),
    }),
  rotateAgentToken: (id: string) =>
    request<RotateTokenResponse>(`/api/agents/${encodeURIComponent(id)}/rotate`, {
      method: 'POST',
    }),
  deleteAgent: (id: string) =>
    request<void>(`/api/agents/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  listLogs: async (params?: {
    service?: string;
    decision?: string;
    agent_id?: string;
    limit?: number;
  }): Promise<AuditLog[]> => {
    const q = new URLSearchParams();
    if (params?.service) q.set('service', params.service);
    if (params?.decision) q.set('decision', params.decision);
    if (params?.agent_id) q.set('agent_id', params.agent_id);
    if (params?.limit) q.set('limit', String(params.limit));
    const qs = q.toString();
    const res = await request<{ logs: AuditLog[] }>(`/api/logs${qs ? `?${qs}` : ''}`);
    return res.logs ?? [];
  },

  listDLPRules: async (): Promise<DLPRule[]> => {
    const res = await request<{ rules: DLPRule[] }>('/api/dlp/rules');
    return res.rules ?? [];
  },
  createDLPRule: (input: CreateDLPRuleInput) =>
    request<DLPRule>('/api/dlp/rules', {
      method: 'POST',
      body: JSON.stringify(input),
    }),
  updateDLPRule: (id: string, input: UpdateDLPRuleInput) =>
    request<DLPRule>(`/api/dlp/rules/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(input),
    }),
  deleteDLPRule: (id: string) =>
    request<void>(`/api/dlp/rules/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
};
