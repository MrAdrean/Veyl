export interface Secret {
  id: string;
  service_name: string;
  upstream_url: string;
  auth_header: string;
  auth_prefix: string;
  created_at: string;
  updated_at: string;
}

export interface CreateSecretInput {
  service_name: string;
  upstream_url: string;
  auth_header: string;
  auth_prefix: string;
  api_key: string;
}

export interface UpdateSecretInput {
  service_name?: string;
  upstream_url?: string;
  auth_header?: string;
  auth_prefix?: string;
  api_key?: string;
}

export interface ApprovalRule {
  service: string;
  methods: string[];
  path_regex?: string;
}

export type PayloadOperator =
  | 'eq'
  | 'neq'
  | 'gt'
  | 'lt'
  | 'contains'
  | 'not_ends_with'
  | 'regex';

export type RuleAction = 'block' | 'require_approval';

export interface PayloadRule {
  service?: string;
  method: string;
  path_pattern: string;
  json_path: string;
  operator: PayloadOperator;
  value: string;
  action: RuleAction;
}

export interface Policy {
  allowed_services: string[];
  allowed_methods: string[];
  blocked_path_regexes: string[];
  rate_limit_per_minute: number;
  rate_limit_burst: number;
  approval_rules?: ApprovalRule[];
  payload_rules?: PayloadRule[];
  preview_fields?: string[];
}

export interface Agent {
  id: string;
  name: string;
  description: string;
  token_prefix: string;
  enabled: boolean;
  policy: Policy;
  created_at: string;
  updated_at: string;
}

export interface CreateAgentInput {
  name: string;
  description: string;
  enabled: boolean;
  policy: Policy;
}

export interface UpdateAgentInput {
  name?: string;
  description?: string;
  enabled?: boolean;
  policy?: Policy;
}

export interface CreateAgentResponse {
  agent: Agent;
  token: string;
}

export interface RotateTokenResponse {
  id: string;
  token_prefix: string;
  token: string;
}

export type AuditDecision =
  | 'ALLOW'
  | 'DENY_AUTH'
  | 'DENY_POLICY'
  | 'DENY_DLP'
  | 'DENY_RATE_LIMIT'
  | 'DENY_APPROVAL'
  | 'NOT_FOUND'
  | 'ERROR_UPSTREAM'
  | string;

export interface AuditLog {
  id: number;
  timestamp: string;
  agent_id: string;
  agent_name: string;
  service_name: string;
  method: string;
  path: string;
  status_code: number;
  decision: AuditDecision;
  reason: string;
  latency_ms: number;
  client_ip: string;
}

export interface Stats {
  total_secrets: number;
  total_agents: number;
  active_agents: number;
  total_requests: number;
  allowed_count: number;
  denied_count: number;
}

export type DLPRuleType = 'regex' | 'canary' | 'luhn_card';

export interface DLPRule {
  id: string;
  name: string;
  label: string;
  rule_type: DLPRuleType;
  pattern: string;
  action: RuleAction;
  enabled: boolean;
  builtin: boolean;
  created_at: string;
  updated_at: string;
}

export interface CreateDLPRuleInput {
  name: string;
  label: string;
  rule_type: 'regex' | 'canary';
  pattern: string;
  action: RuleAction;
  enabled: boolean;
}

export interface UpdateDLPRuleInput {
  name?: string;
  label?: string;
  rule_type?: 'regex' | 'canary';
  pattern?: string;
  action?: RuleAction;
  enabled?: boolean;
}
