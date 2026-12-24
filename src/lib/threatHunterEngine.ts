import { HoneypotEvent, Severity, ThreatFinding, ThreatHuntReport } from './types';

export const SAMPLE_AUTH_LOG = `2026-12-24T09:10:01Z web-01 sshd[1012]: Failed password for invalid user admin from 203.0.113.45 port 51234 ssh2
2026-12-24T09:10:12Z web-01 sshd[1014]: Failed password for invalid user root from 203.0.113.45 port 51235 ssh2
2026-12-24T09:10:25Z web-01 sshd[1016]: Failed password for invalid user deploy from 203.0.113.45 port 51236 ssh2
2026-12-24T09:10:40Z web-01 sshd[1018]: Failed password for invalid user test from 203.0.113.45 port 51237 ssh2
2026-12-24T09:10:55Z web-01 sshd[1020]: Failed password for svc_backup from 203.0.113.45 port 51238 ssh2
2026-12-24T09:11:10Z web-01 sshd[1022]: Accepted password for svc_backup from 203.0.113.45 port 51239 ssh2
2026-12-24T09:15:00Z web-01 sshd[1040]: Accepted publickey for alice from 198.51.100.12 port 49812 ssh2`;

export const SAMPLE_ACCESS_LOG = `198.51.100.77 - - [24/Dec/2026:09:20:01 +0000] "GET /index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0"
192.0.2.55 - - [24/Dec/2026:09:21:00 +0000] "GET /static/../../synthetic_target HTTP/1.1" 400 210 "-" "TestScanner/1.0"
192.0.2.55 - - [24/Dec/2026:09:21:02 +0000] "GET /files/%2e%2e%2f%2e%2e%2fconfig.bak HTTP/1.1" 403 185 "-" "TestScanner/1.0"
192.0.2.55 - - [24/Dec/2026:09:21:03 +0000] "GET /.env HTTP/1.1" 404 150 "-" "TestScanner/1.0"
192.0.2.55 - - [24/Dec/2026:09:21:04 +0000] "GET /.git/config HTTP/1.1" 404 150 "-" "TestScanner/1.0"
192.0.2.55 - - [24/Dec/2026:09:21:05 +0000] "GET /wp-login.php HTTP/1.1" 404 150 "-" "TestScanner/1.0"
192.0.2.55 - - [24/Dec/2026:09:21:06 +0000] "GET /backup.zip HTTP/1.1" 404 150 "-" "TestScanner/1.0"
192.0.2.55 - - [24/Dec/2026:09:21:07 +0000] "GET /admin/old HTTP/1.1" 404 150 "-" "TestScanner/1.0"
192.0.2.55 - - [24/Dec/2026:09:21:08 +0000] "GET /phpinfo.php HTTP/1.1" 404 150 "-" "TestScanner/1.0"`;

export const SAMPLE_WINDOWS_EVENTS = JSON.stringify(
  [
    { timestamp: '2026-12-24T09:30:01Z', event_id: 4625, host: 'APP-01', source_ip: '203.0.113.88', user: 'admin', logon_type: 3 },
    { timestamp: '2026-12-24T09:30:05Z', event_id: 4625, host: 'APP-01', source_ip: '203.0.113.88', user: 'admin', logon_type: 3 },
    { timestamp: '2026-12-24T09:30:10Z', event_id: 4625, host: 'APP-01', source_ip: '203.0.113.88', user: 'admin', logon_type: 3 },
    { timestamp: '2026-12-24T09:30:15Z', event_id: 4625, host: 'APP-01', source_ip: '203.0.113.88', user: 'admin', logon_type: 3 },
    { timestamp: '2026-12-24T09:30:20Z', event_id: 4625, host: 'APP-01', source_ip: '203.0.113.88', user: 'admin', logon_type: 3 },
    { timestamp: '2026-12-24T09:35:00Z', event_id: 4624, host: 'FIN-WS-04', source_ip: '10.10.20.15', user: 'svc_deploy', logon_type: 3 },
    { timestamp: '2026-12-24T09:35:45Z', event_id: 4624, host: 'HR-WS-02', source_ip: '10.10.20.15', user: 'svc_deploy', logon_type: 3 },
    { timestamp: '2026-12-24T09:36:20Z', event_id: 4624, host: 'APP-02', source_ip: '10.10.20.15', user: 'svc_deploy', logon_type: 10 },
    { timestamp: '2026-12-24T09:36:22Z', event_id: 4672, host: 'APP-02', source_ip: '10.10.20.15', user: 'svc_deploy', logon_type: 10 },
  ],
  null,
  2,
);

const AUTH_RE =
  /^(\S+)\s+(\S+)\s+sshd\[\d+\]:\s+(Failed|Accepted)\s+\S+\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+(\d+\.\d+\.\d+\.\d+)\s+port\s+(\d+)/;

const WEB_RE =
  /^(\d+\.\d+\.\d+\.\d+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)\s+[^"]+"\s+(\d{3})\s+\S+\s+"[^"]*"\s+"([^"]*)"/;

const SENSITIVE_PATHS = ['/.env', '/.git', '/wp-login.php', '/backup.zip', '/phpinfo.php', '/admin/'];

const SEVERITY_ORDER: Record<Severity, number> = {
  [Severity.Critical]: 0,
  [Severity.High]: 1,
  [Severity.Medium]: 2,
  [Severity.Low]: 3,
};

function findBurst(timestamps: number[], threshold = 5, windowMinutes = 5): { triggered: boolean; peak: number } {
  const sorted = [...timestamps].sort((a, b) => a - b);
  const windowMs = windowMinutes * 60 * 1000;
  let left = 0;
  let maxCount = 0;
  for (let right = 0; right < sorted.length; right += 1) {
    while (sorted[right] - sorted[left] > windowMs) {
      left += 1;
    }
    maxCount = Math.max(maxCount, right - left + 1);
  }
  return { triggered: maxCount >= threshold, peak: maxCount };
}

function safeDecode(path: string): string {
  try {
    return decodeURIComponent(path);
  } catch {
    return path;
  }
}

export function detectAuthThreats(text: string): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  const failuresByIp = new Map<string, number[]>();
  const usersByIp = new Map<string, Set<string>>();
  const successesByIp = new Map<string, Array<{ ts: string; ms: number; user: string; host: string }>>();

  for (const rawLine of text.split(/\r?\n/)) {
    const match = AUTH_RE.exec(rawLine.trim());
    if (!match) continue;
    const [, ts, host, action, user, ip] = match;
    const ms = Date.parse(ts);
    if (Number.isNaN(ms)) continue;

    if (action === 'Failed') {
      failuresByIp.set(ip, [...(failuresByIp.get(ip) ?? []), ms]);
      const set = usersByIp.get(ip) ?? new Set<string>();
      set.add(user);
      usersByIp.set(ip, set);
    } else if (action === 'Accepted') {
      successesByIp.set(ip, [...(successesByIp.get(ip) ?? []), { ts, ms, user, host }]);
    }
  }

  for (const [ip, failTimes] of failuresByIp.entries()) {
    const burst = findBurst(failTimes, 5, 5);
    if (burst.triggered) {
      findings.push({
        id: 'AUTH-BF-01',
        source: 'auth.log',
        severity: Severity.High,
        title: 'SSH Brute-Force Burst',
        source_ip: ip,
        details: `${burst.peak} failed SSH logins within 5 minutes`,
        triage: 'Block or rate-limit source IP and enforce key-only SSH auth.',
      });
    }

    const users = usersByIp.get(ip) ?? new Set<string>();
    if (users.size >= 4) {
      findings.push({
        id: 'AUTH-SPRAY-01',
        source: 'auth.log',
        severity: Severity.Medium,
        title: 'SSH Password Spray / User Enumeration',
        source_ip: ip,
        details: `Targeted ${users.size} distinct accounts: ${Array.from(users).sort().join(', ')}`,
        triage: 'Check whether any targeted accounts use weak or default passwords.',
      });
    }

    const okList = successesByIp.get(ip) ?? [];
    if (failTimes.length >= 3 && okList.length > 0) {
      const firstFail = Math.min(...failTimes);
      for (const ok of okList) {
        if (ok.ms > firstFail) {
          findings.push({
            id: 'AUTH-COMP-01',
            source: 'auth.log',
            severity: Severity.Critical,
            title: 'Successful SSH Login After Brute Force',
            source_ip: ip,
            details: `Account '${ok.user}' logged in on ${ok.host} at ${ok.ts}`,
            triage: 'Treat as potential compromise: isolate host, rotate credentials, and review session activity.',
          });
        }
      }
    }
  }

  return findings;
}

export function detectWebThreats(text: string): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  const notFoundByIp = new Map<string, number>();
  const sensitiveHits = new Map<string, string[]>();

  for (const rawLine of text.split(/\r?\n/)) {
    const match = WEB_RE.exec(rawLine.trim());
    if (!match) continue;
    const [, ip, , method, path, statusStr, ua] = match;
    const status = Number(statusStr);
    const decoded = safeDecode(path).toLowerCase();

    if (decoded.includes('../') || decoded.includes('..\\')) {
      findings.push({
        id: 'WEB-TRAV-01',
        source: 'access.log',
        severity: Severity.High,
        title: 'Path Traversal Attempt',
        source_ip: ip,
        details: `${method} ${path} (HTTP ${status}, UA: ${ua})`,
        triage: 'Verify server canonicalizes file paths and returns 400/403.',
      });
    }

    if (SENSITIVE_PATHS.some((tok) => decoded.includes(tok))) {
      sensitiveHits.set(ip, [...(sensitiveHits.get(ip) ?? []), path]);
    }

    if (status === 401 || status === 403 || status === 404) {
      notFoundByIp.set(ip, (notFoundByIp.get(ip) ?? 0) + 1);
    }
  }

  for (const [ip, paths] of sensitiveHits.entries()) {
    findings.push({
      id: 'WEB-RECON-01',
      source: 'access.log',
      severity: Severity.Medium,
      title: 'Sensitive File / Admin Path Probing',
      source_ip: ip,
      details: `Probed ${paths.length} paths: ${paths.slice(0, 5).join(', ')}`,
      triage: 'Confirm dotfiles and backup archives are not web-accessible.',
    });
  }

  for (const [ip, count] of notFoundByIp.entries()) {
    if (count >= 6) {
      findings.push({
        id: 'WEB-SCAN-01',
        source: 'access.log',
        severity: Severity.Low,
        title: 'High-Rate 4xx Directory Scanning',
        source_ip: ip,
        details: `${count} HTTP 401/403/404 responses observed`,
        triage: 'Consider WAF rate-limiting for repetitive 4xx bursts.',
      });
    }
  }

  return findings;
}

interface WinEvent {
  timestamp: string;
  event_id: number;
  host: string;
  source_ip: string;
  user: string;
  logon_type: number;
}

export function detectWindowsThreats(jsonText: string): { findings: ThreatFinding[]; error?: string } {
  const trimmed = jsonText.trim();
  if (!trimmed) return { findings: [] };

  let raw: WinEvent[];
  try {
    const parsed = JSON.parse(trimmed);
    if (!Array.isArray(parsed)) {
      return { findings: [], error: 'Windows events JSON must be an array of event objects.' };
    }
    raw = parsed as WinEvent[];
  } catch (err) {
    return {
      findings: [],
      error: `Could not parse Windows events JSON: ${err instanceof Error ? err.message : 'Invalid JSON'}`,
    };
  }

  const findings: ThreatFinding[] = [];
  const failsByIp = new Map<string, number[]>();
  const hostsByIp = new Map<string, Set<string>>();
  const usersByIp = new Map<string, Set<string>>();

  for (const ev of raw) {
    const ip = ev.source_ip || 'unknown';
    const ms = Date.parse(ev.timestamp);
    if (ev.event_id === 4625 && !Number.isNaN(ms)) {
      failsByIp.set(ip, [...(failsByIp.get(ip) ?? []), ms]);
    } else if (ev.event_id === 4624 && (ev.logon_type === 3 || ev.logon_type === 10)) {
      const hSet = hostsByIp.get(ip) ?? new Set<string>();
      hSet.add(ev.host || 'unknown');
      hostsByIp.set(ip, hSet);
      const uSet = usersByIp.get(ip) ?? new Set<string>();
      uSet.add(ev.user || 'unknown');
      usersByIp.set(ip, uSet);
    }
  }

  for (const [ip, failTimes] of failsByIp.entries()) {
    const burst = findBurst(failTimes, 5, 5);
    if (burst.triggered) {
      findings.push({
        id: 'WIN-BF-01',
        source: 'windows_events.json',
        severity: Severity.High,
        title: 'Windows Logon Brute Force (Event 4625)',
        source_ip: ip,
        details: `${burst.peak} failed logons within 5 minutes`,
        triage: 'Check account lockout policy and source network ACLs.',
      });
    }
  }

  const suspiciousIps = new Set<string>();
  for (const [ip, hosts] of hostsByIp.entries()) {
    if (hosts.size >= 3) {
      suspiciousIps.add(ip);
      const users = Array.from(usersByIp.get(ip) ?? []).sort();
      findings.push({
        id: 'WIN-LAT-01',
        source: 'windows_events.json',
        severity: Severity.High,
        title: 'Possible Lateral Movement (Event 4624 Types 3/10)',
        source_ip: ip,
        details: `Users [${users.join(', ')}] reached ${hosts.size} hosts: ${Array.from(hosts).sort().join(', ')}`,
        triage: 'Verify whether this activity matches an approved admin or deployment window.',
      });
    }
  }

  for (const ev of raw) {
    if (ev.event_id === 4672 && suspiciousIps.has(ev.source_ip)) {
      findings.push({
        id: 'WIN-PRIV-01',
        source: 'windows_events.json',
        severity: Severity.Critical,
        title: 'Privileged Logon Correlated With Lateral Movement (Event 4672)',
        source_ip: ev.source_ip,
        details: `User '${ev.user}' received special privileges on ${ev.host} at ${ev.timestamp}`,
        triage: 'Immediately verify session owner and review privileged group membership.',
      });
    }
  }

  return { findings };
}

export function detectHoneypotThreats(jsonlText: string): { findings: ThreatFinding[]; error?: string } {
  const trimmed = jsonlText.trim();
  if (!trimmed) return { findings: [] };

  const events: Partial<HoneypotEvent>[] = [];
  for (const line of trimmed.split(/\r?\n/)) {
    const clean = line.trim();
    if (!clean) continue;
    try {
      events.push(JSON.parse(clean) as Partial<HoneypotEvent>);
    } catch {
      return { findings: [], error: 'One or more lines in Honeypot JSONL could not be parsed.' };
    }
  }

  const findings: ThreatFinding[] = [];
  const pwReuseByHash = new Map<string, { ips: Set<string>; users: Set<string>; count: number }>();
  const highAlertIps = new Map<string, number>();

  for (const ev of events) {
    const ip = ev.source_ip ?? 'unknown';
    if (ev.event_type === 'http_login_attempt' && ev.password_sha256) {
      const entry = pwReuseByHash.get(ev.password_sha256) ?? {
        ips: new Set<string>(),
        users: new Set<string>(),
        count: 0,
      };
      entry.ips.add(ip);
      if (ev.username) entry.users.add(ev.username);
      entry.count += 1;
      pwReuseByHash.set(ev.password_sha256, entry);
    }

    if (ev.event_type === 'ssh_connection' && ev.ssh_banner) {
      findings.push({
        id: 'HP-CORR-SSH-01',
        source: 'honeypot_events.jsonl',
        severity: Severity.Medium,
        title: 'SSH Scanner Fingerprint Observed on Honeypot',
        source_ip: ip,
        details: `Client banner: ${ev.ssh_banner}`,
        triage: 'Cross-reference source IP against perimeter firewall blocks and SSH auth logs.',
      });
    }

    for (const alert of ev.alerts ?? []) {
      if (alert.severity === Severity.High || alert.severity === Severity.Critical) {
        highAlertIps.set(ip, (highAlertIps.get(ip) ?? 0) + 1);
      }
    }
  }

  for (const [hash, info] of pwReuseByHash.entries()) {
    if (info.count >= 2) {
      for (const ip of info.ips) {
        findings.push({
          id: 'HP-CORR-STUFF-01',
          source: 'honeypot_events.jsonl',
          severity: Severity.High,
          title: 'Credential Stuffing Password Reuse on Honeypot',
          source_ip: ip,
          details: `SHA-256 ${hash.slice(0, 12)}... reused ${info.count} times across users: ${Array.from(info.users).join(', ')}`,
          triage: 'Block source IP and add honeypot telemetry IOC to auth anomaly watchlist.',
        });
      }
    }
  }

  for (const [ip, count] of highAlertIps.entries()) {
    findings.push({
      id: 'HP-CORR-HIGH-01',
      source: 'honeypot_events.jsonl',
      severity: Severity.High,
      title: 'High-Severity Honeypot Alert Activity',
      source_ip: ip,
      details: `${count} high/critical rule alert(s) triggered on decoy endpoint`,
      triage: 'Inspect captured path/payload previews and verify production routes reject similar inputs.',
    });
  }

  return { findings };
}

export function buildThreatHuntReport(findings: ThreatFinding[]): ThreatHuntReport {
  const sorted = [...findings].sort(
    (a, b) => (SEVERITY_ORDER[a.severity] ?? 99) - (SEVERITY_ORDER[b.severity] ?? 99),
  );
  const by_severity: Record<string, number> = {};
  const iocs = new Set<string>();

  for (const f of sorted) {
    by_severity[f.severity] = (by_severity[f.severity] ?? 0) + 1;
    if (f.source_ip) iocs.add(f.source_ip);
  }

  return {
    generated_at: new Date().toISOString(),
    total_findings: sorted.length,
    by_severity,
    ioc_source_ips: Array.from(iocs).sort(),
    findings: sorted,
  };
}

export function threatReportToMarkdown(report: ThreatHuntReport): string {
  const lines = [
    '# Threat Hunt Incident Report',
    '',
    `- **Generated (UTC):** ${report.generated_at}`,
    `- **Total Findings:** ${report.total_findings}`,
    `- **IOC Source IPs:** ${report.ioc_source_ips.map((ip) => `\`${ip}\``).join(', ') || 'None'}`,
    '',
    '| Severity | Rule ID | Source | IP | Title | Details |',
    '|---|---|---|---|---|---|',
  ];

  for (const f of report.findings) {
    const details = f.details.replace(/\|/g, '\\|');
    lines.push(
      `| ${f.severity.toUpperCase()} | ${f.id} | ${f.source} | \`${f.source_ip}\` | ${f.title} | ${details} |`,
    );
  }

  return lines.join('\n') + '\n';
}
