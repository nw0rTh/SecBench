import {
  DetectionRule,
  HoneypotEvent,
  RuleAlert,
  RuleCondition,
  Severity,
  ThreatIntelSummary,
} from './types';

export const DEFAULT_HONEYPOT_RULES: DetectionRule[] = [
  {
    id: 'HP-001',
    title: 'Sensitive Path Probing',
    severity: Severity.Medium,
    event_types: ['http_request', 'http_login_attempt'],
    logic: 'any',
    conditions: [
      {
        field: 'decoded_path',
        op: 'contains_any',
        value: ['/.env', '/.git', '/wp-login', '/admin', '/backup'],
      },
    ],
    enabled: true,
  },
  {
    id: 'HP-002',
    title: 'HTTP Credential Stuffing Attempt',
    severity: Severity.Medium,
    event_types: ['http_login_attempt'],
    logic: 'all',
    conditions: [
      {
        field: 'event_type',
        op: 'equals',
        value: 'http_login_attempt',
      },
    ],
    enabled: true,
  },
  {
    id: 'HP-003',
    title: 'Path Traversal Pattern Detected',
    severity: Severity.High,
    event_types: ['http_request', 'http_login_attempt'],
    logic: 'any',
    conditions: [
      {
        field: 'decoded_path',
        op: 'contains_any',
        value: ['../', '..\\'],
      },
      {
        field: 'payload_preview',
        op: 'regex',
        value: '\\.\\.(/|\\\\|%2f)',
      },
    ],
    enabled: true,
  },
  {
    id: 'HP-004',
    title: 'Automated Scanner User-Agent',
    severity: Severity.Low,
    event_types: ['http_request', 'http_login_attempt'],
    logic: 'any',
    conditions: [
      {
        field: 'user_agent',
        op: 'contains_any',
        value: [
          'testscanner',
          'nikto',
          'nmap',
          'masscan',
          'zgrab',
          'sqlmap',
          'python-requests',
          'curl',
        ],
      },
    ],
    enabled: true,
  },
  {
    id: 'HP-005',
    title: 'SSH Banner Probe / Client Fingerprint',
    severity: Severity.Medium,
    event_types: ['ssh_connection'],
    logic: 'all',
    conditions: [
      {
        field: 'ssh_banner',
        op: 'exists',
        value: true,
      },
    ],
    enabled: true,
  },
];

function cleanText(value: string, maxLen = 300): string {
  // Strip control characters without triggering regex control-char lint warnings
  let out = '';
  for (let i = 0; i < value.length && out.length < maxLen; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 32 && code !== 127) {
      out += value[i];
    }
  }
  return out;
}

export async function sha256Hex(input: string): Promise<string> {
  if (!input) return '';
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const bytes = new TextEncoder().encode(input);
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  // Simple fallback hash for restricted contexts
  let h = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0).toString(16).padStart(8, '0').repeat(8);
}

function matchCondition(event: Record<string, unknown>, cond: RuleCondition): boolean {
  const actual = event[cond.field];
  if (cond.op === 'exists') {
    return cond.value ? Boolean(actual) : !actual;
  }
  if (actual === undefined || actual === null) return false;
  const actualStr = String(actual);
  const actualLower = actualStr.toLowerCase();

  if (cond.op === 'equals') {
    return actualLower === String(cond.value).toLowerCase();
  }
  if (cond.op === 'contains') {
    return actualLower.includes(String(cond.value).toLowerCase());
  }
  if (cond.op === 'contains_any') {
    const list = Array.isArray(cond.value) ? cond.value : [String(cond.value)];
    return list.some((item) => actualLower.includes(String(item).toLowerCase()));
  }
  if (cond.op === 'regex') {
    try {
      return new RegExp(String(cond.value), 'i').test(actualStr);
    } catch {
      return false;
    }
  }
  return false;
}

export function evaluateRules(
  event: Omit<HoneypotEvent, 'alerts'>,
  rules: DetectionRule[],
): RuleAlert[] {
  const alerts: RuleAlert[] = [];
  const record = event as unknown as Record<string, unknown>;

  for (const rule of rules) {
    if (!rule.enabled) continue;
    if (rule.event_types.length > 0 && !rule.event_types.includes(event.event_type)) {
      continue;
    }
    if (rule.conditions.length === 0) continue;

    const matches = rule.conditions.map((c) => matchCondition(record, c));
    const triggered = rule.logic === 'any' ? matches.some(Boolean) : matches.every(Boolean);
    if (triggered) {
      alerts.push({
        rule_id: rule.id,
        title: rule.title,
        severity: rule.severity,
      });
    }
  }

  return alerts;
}

export function reevaluateEvents(
  events: HoneypotEvent[],
  rules: DetectionRule[],
): HoneypotEvent[] {
  return events.map((ev) => {
    const { alerts: _unused, ...base } = ev;
    void _unused;
    return {
      ...base,
      alerts: evaluateRules(base, rules),
    };
  });
}

function safeDecode(path: string): string {
  try {
    return decodeURIComponent(path);
  } catch {
    return path;
  }
}

export async function createHttpEvent(params: {
  source_ip: string;
  method: string;
  raw_path: string;
  user_agent: string;
  payload?: string;
  username?: string;
  password?: string;
  isLogin?: boolean;
  rules: DetectionRule[];
  timestamp?: string;
}): Promise<HoneypotEvent> {
  const pw = params.password ?? '';
  const pwHash = pw ? await sha256Hex(pw) : '';
  const isLogin = Boolean(params.isLogin || (params.method === 'POST' && params.raw_path.startsWith('/login')));

  const base: Omit<HoneypotEvent, 'alerts'> = {
    id: `hp-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: params.timestamp ?? new Date().toISOString(),
    event_type: isLogin ? 'http_login_attempt' : 'http_request',
    source_ip: cleanText(params.source_ip, 64) || '127.0.0.1',
    method: cleanText(params.method.toUpperCase(), 12),
    decoded_path: cleanText(safeDecode(params.raw_path), 300),
    user_agent: cleanText(params.user_agent, 200),
    payload_preview: cleanText(params.payload ?? '', 500),
    ...(isLogin
      ? {
          username: cleanText(params.username ?? 'demo_user', 100),
          password_length: pw.length,
          password_sha256: pwHash,
        }
      : {}),
  };

  return {
    ...base,
    alerts: evaluateRules(base, params.rules),
  };
}

export function createSshEvent(params: {
  source_ip: string;
  source_port?: number;
  ssh_banner: string;
  rules: DetectionRule[];
  timestamp?: string;
}): HoneypotEvent {
  const base: Omit<HoneypotEvent, 'alerts'> = {
    id: `hp-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: params.timestamp ?? new Date().toISOString(),
    event_type: 'ssh_connection',
    source_ip: cleanText(params.source_ip, 64) || '127.0.0.1',
    source_port: params.source_port ?? 54000 + Math.floor(Math.random() * 10000),
    ssh_banner: cleanText(params.ssh_banner, 150) || '(empty)',
  };

  return {
    ...base,
    alerts: evaluateRules(base, params.rules),
  };
}

export async function generateSimulatedBatch(rules: DetectionRule[]): Promise<HoneypotEvent[]> {
  const baseTime = Date.now() - 40_000;
  const iso = (offsetMs: number) => new Date(baseTime + offsetMs).toISOString();

  const ev1 = await createHttpEvent({
    source_ip: '203.0.113.14',
    method: 'GET',
    raw_path: '/.env',
    user_agent: 'TestScanner/1.0',
    rules,
    timestamp: iso(0),
  });
  const ev2 = await createHttpEvent({
    source_ip: '192.0.2.55',
    method: 'GET',
    raw_path: '/static/%2e%2e%2fsynthetic_target',
    user_agent: 'TestScanner/1.0',
    rules,
    timestamp: iso(5000),
  });
  const users = ['demo_admin', 'test_user', 'svc_sample'];
  const loginEvents: HoneypotEvent[] = [];
  for (let i = 0; i < users.length; i += 1) {
    loginEvents.push(
      await createHttpEvent({
        source_ip: '198.51.100.42',
        method: 'POST',
        raw_path: '/login',
        user_agent: 'TestScanner/1.0',
        username: users[i],
        password: 'dummy_test_password_01',
        isLogin: true,
        rules,
        timestamp: iso(12_000 + i * 4000),
      }),
    );
  }
  const ev6 = createSshEvent({
    source_ip: '203.0.113.99',
    source_port: 51422,
    ssh_banner: 'SSH-2.0-LabScanner_1.0',
    rules,
    timestamp: iso(29_000),
  });

  return [ev1, ev2, ...loginEvents, ev6];
}

export function buildThreatIntelSummary(events: HoneypotEvent[]): ThreatIntelSummary {
  const srcIps = new Map<string, number>();
  const paths = new Map<string, number>();
  const sshBanners = new Map<string, number>();
  const severities = new Map<string, number>();
  const rulesHit = new Map<string, number>();
  const userAgents = new Map<string, number>();
  const pwHashes = new Map<string, number>();
  let loginAttempts = 0;

  const inc = (map: Map<string, number>, key: string) => {
    map.set(key, (map.get(key) ?? 0) + 1);
  };

  for (const ev of events) {
    inc(srcIps, ev.source_ip || 'unknown');
    if (ev.event_type === 'http_login_attempt') {
      loginAttempts += 1;
      if (ev.password_sha256) inc(pwHashes, ev.password_sha256);
    }
    if (ev.decoded_path) inc(paths, ev.decoded_path);
    if (ev.ssh_banner) inc(sshBanners, ev.ssh_banner);
    if (ev.user_agent) inc(userAgents, ev.user_agent);

    for (const a of ev.alerts) {
      inc(severities, a.severity);
      inc(rulesHit, `${a.rule_id} (${a.title})`);
    }
  }

  const top5 = (map: Map<string, number>): [string, number][] =>
    Array.from(map.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5);

  const repeatedPasswordHashes = Array.from(pwHashes.values()).filter((c) => c > 1).length;

  return {
    total_events: events.length,
    login_attempts: loginAttempts,
    unique_source_ips: srcIps.size,
    alerts_by_severity: Object.fromEntries(severities.entries()),
    top_source_ips: top5(srcIps),
    top_paths: top5(paths),
    top_ssh_banners: top5(sshBanners),
    top_user_agents: top5(userAgents),
    top_rules: top5(rulesHit),
    repeated_password_hashes: repeatedPasswordHashes,
  };
}

export function eventsToJsonl(events: HoneypotEvent[]): string {
  return events.map((ev) => JSON.stringify(ev)).join('\n');
}
