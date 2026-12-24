import { RepoBundle } from '../../lib/types';

export const THREAT_HUNTER_REPO: RepoBundle = {
  id: 'threat-hunter',
  name: 'log-threat-hunter',
  tagline: 'Zero-dependency log anomaly & threat hunter with honeypot JSONL correlation, pytest, and CI.',
  stack: 'Python stdlib · pytest (dev)',
  files: [
    {
      path: '.gitignore',
      language: 'text',
      content: `.venv/
__pycache__/
*.py[cod]
.pytest_cache/
reports/
`,
    },
    {
      path: 'README.md',
      language: 'markdown',
      content: `# Log Anomaly & Threat Hunter

A zero-dependency Python CLI tool that parses Linux SSH \`auth.log\`, Nginx/Apache \`access.log\`, Windows Event Log JSON exports, and **\`blue-team-honeypot\` \`events.jsonl\`** telemetry to surface brute-force bursts, password spraying, path traversal, lateral movement, and Event 4672 privilege correlation.

## Quickstart
\`\`\`bash
python -m src.hunter \\
  --auth-log sample_logs/auth.log \\
  --web-log sample_logs/access.log \\
  --win-log sample_logs/windows_events.json

# Include telemetry directly from blue-team-honeypot:
python -m src.hunter \\
  --auth-log sample_logs/auth.log \\
  --honeypot-log ../blue-team-honeypot/logs/events.jsonl

# Run unit tests (requires pytest)
pytest -v
\`\`\`
`,
    },
    {
      path: 'src/__init__.py',
      language: 'python',
      content: '',
    },
    {
      path: 'src/parsers.py',
      language: 'python',
      content: `import json
import re
from datetime import datetime
from pathlib import Path

AUTH_RE = re.compile(
    r"^(?P<ts>\\S+)\\s+(?P<host>\\S+)\\s+sshd\\[\\d+\\]:\\s+"
    r"(?P<action>Failed|Accepted)\\s+\\S+\\s+for\\s+(?:invalid user\\s+)?(?P<user>\\S+)\\s+"
    r"from\\s+(?P<ip>\\d+\\.\\d+\\.\\d+\\.\\d+)\\s+port\\s+(?P<port>\\d+)"
)

WEB_RE = re.compile(
    r'^(?P<ip>\\d+\\.\\d+\\.\\d+\\.\\d+)\\s+\\S+\\s+\\S+\\s+\\[(?P<ts>[^\\]]+)\\]\\s+'
    r'"(?P<method>[A-Z]+)\\s+(?P<path>\\S+)\\s+[^"]+"\\s+(?P<status>\\d{3})\\s+\\S+\\s+'
    r'"[^"]*"\\s+"(?P<ua>[^"]*)"'
)


def parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def parse_auth_log(path: str) -> list[dict]:
    events = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        m = AUTH_RE.match(line.strip())
        if m:
            item = m.groupdict()
            item["dt"] = parse_iso(item["ts"])
            item["raw"] = line
            events.append(item)
    return events


def parse_web_log(path: str) -> list[dict]:
    events = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        m = WEB_RE.match(line.strip())
        if m:
            item = m.groupdict()
            item["status"] = int(item["status"])
            item["raw"] = line
            events.append(item)
    return events


def parse_windows_events(path: str) -> list[dict]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    events = []
    for entry in raw:
        item = dict(entry)
        item["dt"] = parse_iso(entry["timestamp"])
        events.append(item)
    return events


def parse_honeypot_events(path: str) -> list[dict]:
    """Read JSON Lines exported by blue-team-honeypot (logs/events.jsonl)."""
    events = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events
`,
    },
    {
      path: 'src/detectors.py',
      language: 'python',
      content: `from collections import defaultdict
from datetime import timedelta
from urllib.parse import unquote

SENSITIVE_PATHS = ("/.env", "/.git", "/wp-login.php", "/backup.zip", "/phpinfo.php", "/admin/")


def _find_burst(timestamps: list, threshold: int = 5, window_minutes: int = 5) -> tuple[bool, int]:
    ts = sorted(timestamps)
    window = timedelta(minutes=window_minutes)
    left = 0
    max_count = 0
    for right in range(len(ts)):
        while ts[right] - ts[left] > window:
            left += 1
        max_count = max(max_count, right - left + 1)
    return max_count >= threshold, max_count


def detect_auth_threats(events: list[dict]) -> list[dict]:
    findings = []
    failures_by_ip = defaultdict(list)
    users_by_ip = defaultdict(set)
    successes_by_ip = defaultdict(list)

    for ev in events:
        if ev["action"] == "Failed":
            failures_by_ip[ev["ip"]].append(ev["dt"])
            users_by_ip[ev["ip"]].add(ev["user"])
        elif ev["action"] == "Accepted":
            successes_by_ip[ev["ip"]].append(ev)

    for ip, fail_times in failures_by_ip.items():
        is_burst, peak = _find_burst(fail_times, threshold=5, window_minutes=5)
        if is_burst:
            findings.append({
                "id": "AUTH-BF-01",
                "source": "auth.log",
                "severity": "high",
                "title": "SSH Brute-Force Burst",
                "source_ip": ip,
                "details": f"{peak} failed SSH logins within 5 minutes",
                "triage": "Block/rate-limit source IP and enforce key-only SSH auth.",
            })
        if len(users_by_ip[ip]) >= 4:
            findings.append({
                "id": "AUTH-SPRAY-01",
                "source": "auth.log",
                "severity": "medium",
                "title": "SSH Password Spray / User Enumeration",
                "source_ip": ip,
                "details": f"Targeted {len(users_by_ip[ip])} distinct accounts: {sorted(users_by_ip[ip])}",
                "triage": "Check if any targeted accounts use weak or default passwords.",
            })
        if len(fail_times) >= 3 and ip in successes_by_ip:
            first_fail = min(fail_times)
            for ok in successes_by_ip[ip]:
                if ok["dt"] > first_fail:
                    findings.append({
                        "id": "AUTH-COMP-01",
                        "source": "auth.log",
                        "severity": "critical",
                        "title": "Successful SSH Login After Brute Force",
                        "source_ip": ip,
                        "details": f"Account '{ok['user']}' logged in on {ok['host']} at {ok['ts']}",
                        "triage": "Isolate host, rotate credentials, and review session activity.",
                    })
    return findings


def detect_web_threats(events: list[dict]) -> list[dict]:
    findings = []
    not_found_by_ip = defaultdict(int)
    sensitive_hits = defaultdict(list)

    for ev in events:
        decoded = unquote(ev["path"]).lower()
        ip = ev["ip"]
        if "../" in decoded or "..\\\\" in decoded:
            findings.append({
                "id": "WEB-TRAV-01",
                "source": "access.log",
                "severity": "high",
                "title": "Path Traversal Attempt",
                "source_ip": ip,
                "details": f"{ev['method']} {ev['path']} (HTTP {ev['status']}, UA: {ev['ua']})",
                "triage": "Verify server canonicalizes file paths and returns 400/403.",
            })
        if any(tok in decoded for tok in SENSITIVE_PATHS):
            sensitive_hits[ip].append(ev["path"])
        if ev["status"] in (401, 403, 404):
            not_found_by_ip[ip] += 1

    for ip, paths in sensitive_hits.items():
        findings.append({
            "id": "WEB-RECON-01",
            "source": "access.log",
            "severity": "medium",
            "title": "Sensitive File / Admin Path Probing",
            "source_ip": ip,
            "details": f"Probed {len(paths)} paths: {paths[:5]}",
            "triage": "Confirm dotfiles and backups are not web-accessible.",
        })
    for ip, count in not_found_by_ip.items():
        if count >= 6:
            findings.append({
                "id": "WEB-SCAN-01",
                "source": "access.log",
                "severity": "low",
                "title": "High-Rate 4xx Directory Scanning",
                "source_ip": ip,
                "details": f"{count} HTTP 401/403/404 responses observed",
                "triage": "Consider WAF rate-limiting for repetitive 4xx bursts.",
            })
    return findings


def detect_windows_threats(events: list[dict]) -> list[dict]:
    findings = []
    fails_by_ip = defaultdict(list)
    hosts_by_ip = defaultdict(set)
    users_by_ip = defaultdict(set)

    for ev in events:
        eid = ev.get("event_id")
        ip = ev.get("source_ip", "unknown")
        if eid == 4625:
            fails_by_ip[ip].append(ev["dt"])
        elif eid == 4624 and ev.get("logon_type") in (3, 10):
            hosts_by_ip[ip].add(ev.get("host", "unknown"))
            users_by_ip[ip].add(ev.get("user", "unknown"))

    for ip, fail_times in fails_by_ip.items():
        is_burst, peak = _find_burst(fail_times, threshold=5, window_minutes=5)
        if is_burst:
            findings.append({
                "id": "WIN-BF-01",
                "source": "windows_events.json",
                "severity": "high",
                "title": "Windows Logon Brute Force (Event 4625)",
                "source_ip": ip,
                "details": f"{peak} failed logons within 5 minutes",
                "triage": "Check account lockout policy and source network ACLs.",
            })

    suspicious_ips = {ip for ip, hosts in hosts_by_ip.items() if len(hosts) >= 3}
    for ip in suspicious_ips:
        findings.append({
            "id": "WIN-LAT-01",
            "source": "windows_events.json",
            "severity": "high",
            "title": "Possible Lateral Movement (Event 4624 Types 3/10)",
            "source_ip": ip,
            "details": f"Users {sorted(users_by_ip[ip])} reached {len(hosts_by_ip[ip])} hosts",
            "triage": "Verify against approved admin/deployment windows.",
        })

    for ev in events:
        if ev.get("event_id") == 4672 and ev.get("source_ip") in suspicious_ips:
            findings.append({
                "id": "WIN-PRIV-01",
                "source": "windows_events.json",
                "severity": "critical",
                "title": "Privileged Logon Correlated With Lateral Movement (Event 4672)",
                "source_ip": ev["source_ip"],
                "details": f"User '{ev.get('user')}' received special privileges on {ev.get('host')}",
                "triage": "Immediately verify session owner and privileged group membership.",
            })
    return findings


def detect_honeypot_threats(events: list[dict]) -> list[dict]:
    """Correlate blue-team-honeypot events.jsonl telemetry into threat hunt findings."""
    findings = []
    pw_reuse = defaultdict(lambda: {"ips": set(), "users": set(), "count": 0})
    high_alert_ips = defaultdict(int)

    for ev in events:
        ip = ev.get("source_ip", "unknown")
        if ev.get("event_type") == "http_login_attempt" and ev.get("password_sha256"):
            entry = pw_reuse[ev["password_sha256"]]
            entry["ips"].add(ip)
            if ev.get("username"):
                entry["users"].add(ev["username"])
            entry["count"] += 1

        if ev.get("event_type") == "ssh_connection" and ev.get("ssh_banner"):
            findings.append({
                "id": "HP-CORR-SSH-01",
                "source": "honeypot_events.jsonl",
                "severity": "medium",
                "title": "SSH Scanner Fingerprint Observed on Honeypot",
                "source_ip": ip,
                "details": f"Client banner: {ev['ssh_banner']}",
                "triage": "Cross-reference IP against perimeter firewall blocks and auth.log.",
            })

        for alert in ev.get("alerts", []):
            if alert.get("severity") in ("high", "critical"):
                high_alert_ips[ip] += 1

    for pw_hash, info in pw_reuse.items():
        if info["count"] >= 2:
            for ip in info["ips"]:
                findings.append({
                    "id": "HP-CORR-STUFF-01",
                    "source": "honeypot_events.jsonl",
                    "severity": "high",
                    "title": "Credential Stuffing Password Reuse on Honeypot",
                    "source_ip": ip,
                    "details": f"SHA-256 {pw_hash[:12]}... reused {info['count']}x across {sorted(info['users'])}",
                    "triage": "Block source IP and add IOC to auth anomaly watchlist.",
                })

    for ip, count in high_alert_ips.items():
        findings.append({
            "id": "HP-CORR-HIGH-01",
            "source": "honeypot_events.jsonl",
            "severity": "high",
            "title": "High-Severity Honeypot Alert Activity",
            "source_ip": ip,
            "details": f"{count} high/critical alert(s) triggered on decoy endpoint",
            "triage": "Inspect captured path previews and verify production defenses.",
        })
    return findings
`,
    },
    {
      path: 'src/reporter.py',
      language: 'python',
      content: `import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def build_report(findings: list[dict]) -> dict:
    sorted_findings = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], 99))
    sev_counts = Counter(f["severity"] for f in sorted_findings)
    iocs = sorted({f["source_ip"] for f in sorted_findings if f.get("source_ip")})
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(sorted_findings),
        "by_severity": dict(sev_counts),
        "ioc_source_ips": iocs,
        "findings": sorted_findings,
    }


def save_report(report: dict, output_dir: str) -> tuple[Path, Path]:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    json_path = out / "threat_hunt_report.json"
    md_path = out / "threat_hunt_report.md"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    lines = [
        "# Threat Hunt Incident Report",
        "",
        f"- **Generated (UTC):** {report['generated_at']}",
        f"- **Total Findings:** {report['total_findings']}",
        f"- **IOC Source IPs:** {', '.join(f'\`{ip}\`' for ip in report['ioc_source_ips']) or 'None'}",
        "",
        "| Severity | Rule ID | Source | IP | Title | Details |",
        "|---|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        details = f["details"].replace("|", "\\\\|")
        lines.append(
            f"| {f['severity'].upper()} | {f['id']} | {f['source']} | \`{f['source_ip']}\` | {f['title']} | {details} |"
        )
    md_path.write_text("\\n".join(lines) + "\\n", encoding="utf-8")
    return json_path, md_path
`,
    },
    {
      path: 'src/hunter.py',
      language: 'python',
      content: `import argparse

from src.detectors import (
    detect_auth_threats,
    detect_honeypot_threats,
    detect_web_threats,
    detect_windows_threats,
)
from src.parsers import (
    parse_auth_log,
    parse_honeypot_events,
    parse_web_log,
    parse_windows_events,
)
from src.reporter import build_report, save_report


def main() -> int:
    parser = argparse.ArgumentParser(description="Log Anomaly & Threat Hunter")
    parser.add_argument("--auth-log", help="Path to Linux SSH auth.log")
    parser.add_argument("--web-log", help="Path to Nginx/Apache access.log")
    parser.add_argument("--win-log", help="Path to Windows Event Log JSON export")
    parser.add_argument("--honeypot-log", help="Path to blue-team-honeypot events.jsonl")
    parser.add_argument("--output-dir", default="reports")
    args = parser.parse_args()

    if not any([args.auth_log, args.web_log, args.win_log, args.honeypot_log]):
        parser.error("Provide at least one log file.")

    findings = []
    if args.auth_log:
        findings.extend(detect_auth_threats(parse_auth_log(args.auth_log)))
    if args.web_log:
        findings.extend(detect_web_threats(parse_web_log(args.web_log)))
    if args.win_log:
        findings.extend(detect_windows_threats(parse_windows_events(args.win_log)))
    if args.honeypot_log:
        findings.extend(detect_honeypot_threats(parse_honeypot_events(args.honeypot_log)))

    report = build_report(findings)
    json_path, md_path = save_report(report, args.output_dir)
    print(f"Findings: {report['total_findings']} | Saved: {json_path}, {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
`,
    },
    {
      path: 'tests/test_detectors.py',
      language: 'python',
      content: `from datetime import datetime, timezone

from src.detectors import (
    detect_auth_threats,
    detect_honeypot_threats,
    detect_web_threats,
)


def _dt(minute: int, second: int) -> datetime:
    return datetime(2026, 12, 24, 9, minute, second, tzinfo=timezone.utc)


def test_ssh_bruteforce_and_compromise_detected():
    events = [
        {"action": "Failed", "ip": "203.0.113.45", "user": f"u{i}", "host": "web-01", "ts": f"09:10:0{i}", "dt": _dt(10, i)}
        for i in range(5)
    ]
    events.append({"action": "Accepted", "ip": "203.0.113.45", "user": "u4", "host": "web-01", "ts": "09:11:00", "dt": _dt(11, 0)})
    ids = {f["id"] for f in detect_auth_threats(events)}
    assert "AUTH-BF-01" in ids
    assert "AUTH-COMP-01" in ids


def test_benign_web_traffic_ignored():
    events = [{"ip": "198.51.100.1", "method": "GET", "path": "/index.html", "status": 200, "ua": "Mozilla/5.0"}]
    assert detect_web_threats(events) == []


def test_honeypot_password_reuse_flagged():
    hp = [
        {"event_type": "http_login_attempt", "source_ip": "198.51.100.42", "username": "a", "password_sha256": "deadbeef123456"},
        {"event_type": "http_login_attempt", "source_ip": "198.51.100.42", "username": "b", "password_sha256": "deadbeef123456"},
    ]
    ids = {f["id"] for f in detect_honeypot_threats(hp)}
    assert "HP-CORR-STUFF-01" in ids
`,
    },
    {
      path: '.github/workflows/ci.yml',
      language: 'yaml',
      content: `name: Threat Hunter CI

on:
  push:
    branches: [main]
  pull_request:

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install pytest
      - run: pytest -v
`,
    },
  ],
};
