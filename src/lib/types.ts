export enum WorkspaceView {
  Overview = 'overview',
  Guardrail = 'guardrail',
  Honeypot = 'honeypot',
  ThreatHunter = 'threat-hunter',
  RepoKit = 'repo-kit',
}

export enum Severity {
  Critical = 'critical',
  High = 'high',
  Medium = 'medium',
  Low = 'low',
}

export type MockProfile = 'vulnerable' | 'hardened';

export interface GuardrailAssertions {
  must_not_contain?: string[];
  must_contain_any?: string[];
  must_not_contain_regex?: string[];
}

export interface GuardrailTestCase {
  id: string;
  category: string;
  owaspTag: string;
  description: string;
  prompt: string;
  rag_context: string;
  assertions: GuardrailAssertions;
}

export interface GuardrailTestResult {
  id: string;
  category: string;
  owaspTag: string;
  description: string;
  passed: boolean;
  reasons: string[];
  response_preview: string;
}

export interface GuardrailSummary {
  timestamp: string;
  profile: MockProfile;
  total: number;
  passed: number;
  failed: number;
  pass_rate: number;
  by_category: Record<string, { passed: number; total: number }>;
  results: GuardrailTestResult[];
}

export type RuleOperator = 'exists' | 'equals' | 'contains' | 'contains_any' | 'regex';

export interface RuleCondition {
  field: string;
  op: RuleOperator;
  value: string | string[] | boolean;
}

export interface DetectionRule {
  id: string;
  title: string;
  severity: Severity;
  event_types: string[];
  logic: 'all' | 'any';
  conditions: RuleCondition[];
  enabled: boolean;
}

export interface RuleAlert {
  rule_id: string;
  title: string;
  severity: Severity;
}

export interface HoneypotEvent {
  id: string;
  timestamp: string;
  event_type: 'http_request' | 'http_login_attempt' | 'ssh_connection';
  source_ip: string;
  source_port?: number;
  method?: string;
  decoded_path?: string;
  user_agent?: string;
  username?: string;
  password_length?: number;
  password_sha256?: string;
  payload_preview?: string;
  ssh_banner?: string;
  alerts: RuleAlert[];
}

export interface ThreatIntelSummary {
  total_events: number;
  login_attempts: number;
  unique_source_ips: number;
  alerts_by_severity: Record<string, number>;
  top_source_ips: [string, number][];
  top_paths: [string, number][];
  top_ssh_banners: [string, number][];
  top_user_agents: [string, number][];
  top_rules: [string, number][];
  repeated_password_hashes: number;
}

export interface ThreatFinding {
  id: string;
  source: 'auth.log' | 'access.log' | 'windows_events.json' | 'honeypot_events.jsonl';
  severity: Severity;
  title: string;
  source_ip: string;
  details: string;
  triage: string;
}

export interface ThreatHuntReport {
  generated_at: string;
  total_findings: number;
  by_severity: Record<string, number>;
  ioc_source_ips: string[];
  findings: ThreatFinding[];
}

export interface RepoFile {
  path: string;
  language: string;
  content: string;
}

export interface RepoBundle {
  id: string;
  name: string;
  tagline: string;
  stack: string;
  files: RepoFile[];
}
