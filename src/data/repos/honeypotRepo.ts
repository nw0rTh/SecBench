import { RepoBundle } from '../../lib/types';

export const HONEYPOT_REPO: RepoBundle = {
  id: 'honeypot',
  name: 'blue-team-honeypot',
  tagline: 'Low-interaction SSH/HTTP honeypot with YAML detection rules, SHA-256 hashing, Docker hardening, pytest, and CI.',
  stack: 'Python · Flask · PyYAML · Docker · pytest',
  files: [
    {
      path: '.gitignore',
      language: 'text',
      content: `.venv/
__pycache__/
*.py[cod]
.pytest_cache/
logs/
.env
`,
    },
    {
      path: 'requirements.txt',
      language: 'text',
      content: `flask>=3.0
pyyaml>=6.0
requests>=2.31
pytest>=8.0
`,
    },
    {
      path: 'README.md',
      language: 'markdown',
      content: `# Blue Team Honeypot

A low-interaction SSH banner and HTTP login honeypot with Sigma-like YAML detection rules, thread-safe JSON Lines logging, and a localhost-only analyst dashboard.

## Safety Defaults
- Never executes attacker commands
- Stores SHA-256 hashes and lengths instead of plaintext passwords
- Autoescapes all untrusted strings in the dashboard
- Binds to \`127.0.0.1\` only and runs as non-root in Docker with dropped capabilities

## Quickstart
\`\`\`bash
# Option A: Pure Python
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m src.app
# In another terminal:
python simulate_events.py

# Option B: Docker
docker compose up --build -d
python simulate_events.py

# Run unit tests
pytest
\`\`\`

Feed \`logs/events.jsonl\` directly into \`log-threat-hunter\` with \`--honeypot-log logs/events.jsonl\`.
`,
    },
    {
      path: 'rules/detections.yaml',
      language: 'yaml',
      content: `rules:
  - id: HP-001
    title: "Sensitive Path Probing"
    severity: medium
    event_types: ["http_request", "http_login_attempt"]
    logic: any
    conditions:
      - field: decoded_path
        op: contains_any
        value: ["/.env", "/.git", "/wp-login", "/admin", "/backup"]

  - id: HP-002
    title: "HTTP Credential Stuffing Attempt"
    severity: medium
    event_types: ["http_login_attempt"]
    logic: all
    conditions:
      - field: event_type
        op: equals
        value: "http_login_attempt"

  - id: HP-003
    title: "Path Traversal Pattern Detected"
    severity: high
    event_types: ["http_request", "http_login_attempt"]
    logic: any
    conditions:
      - field: decoded_path
        op: contains_any
        value: ["../", "..\\\\"]
      - field: payload_preview
        op: regex
        value: "\\\\.\\\\.(/|\\\\\\\\|%2f)"

  - id: HP-004
    title: "Automated Scanner User-Agent"
    severity: low
    event_types: ["http_request", "http_login_attempt"]
    logic: any
    conditions:
      - field: user_agent
        op: contains_any
        value: ["testscanner", "nikto", "nmap", "masscan", "zgrab", "sqlmap", "python-requests", "curl"]

  - id: HP-005
    title: "SSH Banner Probe / Client Fingerprint"
    severity: medium
    event_types: ["ssh_connection"]
    logic: all
    conditions:
      - field: ssh_banner
        op: exists
        value: true
`,
    },
    {
      path: 'src/__init__.py',
      language: 'python',
      content: '',
    },
    {
      path: 'src/rules_engine.py',
      language: 'python',
      content: `import re
from pathlib import Path
import yaml


def load_rules(path: str = "rules/detections.yaml") -> list[dict]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return data.get("rules", []) if isinstance(data, dict) else []


def _match_condition(event: dict, cond: dict) -> bool:
    field = cond["field"]
    op = cond["op"]
    expected = cond.get("value")
    actual = event.get(field)

    if op == "exists":
        return bool(actual) if expected else not bool(actual)
    if actual is None:
        return False

    actual_str = str(actual)
    if op == "equals":
        return actual_str.lower() == str(expected).lower()
    if op == "contains":
        return str(expected).lower() in actual_str.lower()
    if op == "contains_any":
        return any(str(item).lower() in actual_str.lower() for item in expected)
    if op == "regex":
        return re.search(str(expected), actual_str, flags=re.IGNORECASE) is not None
    return False


def evaluate_rules(event: dict, rules: list[dict]) -> list[dict]:
    alerts = []
    event_type = event.get("event_type")

    for rule in rules:
        allowed_types = rule.get("event_types", [])
        if allowed_types and event_type not in allowed_types:
            continue

        conds = rule.get("conditions", [])
        if not conds:
            continue

        matches = [_match_condition(event, c) for c in conds]
        logic = rule.get("logic", "all")
        if (any(matches) if logic == "any" else all(matches)):
            alerts.append({
                "rule_id": rule["id"],
                "title": rule["title"],
                "severity": rule["severity"],
            })
    return alerts
`,
    },
    {
      path: 'src/storage.py',
      language: 'python',
      content: `import json
import threading
from collections import Counter
from pathlib import Path


class EventStore:
    def __init__(self, log_path: str = "logs/events.jsonl"):
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def write(self, event: dict) -> None:
        line = json.dumps(event, ensure_ascii=False)
        with self._lock:
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\\n")

    def read_all(self, limit: int = 500) -> list[dict]:
        if not self.log_path.exists():
            return []
        with self._lock:
            lines = self.log_path.read_text(encoding="utf-8").splitlines()
        events = []
        for line in lines[-limit:]:
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return events


def build_threat_intel_summary(events: list[dict]) -> dict:
    src_ips = Counter()
    paths = Counter()
    ssh_banners = Counter()
    severities = Counter()
    rules_hit = Counter()
    user_agents = Counter()
    login_attempts = 0
    reused_password_hashes = Counter()

    for ev in events:
        src_ips[ev.get("source_ip", "unknown")] += 1
        if ev.get("event_type") == "http_login_attempt":
            login_attempts += 1
            pw_hash = ev.get("password_sha256")
            if pw_hash:
                reused_password_hashes[pw_hash] += 1
        if ev.get("decoded_path"):
            paths[ev["decoded_path"]] += 1
        if ev.get("ssh_banner"):
            ssh_banners[ev["ssh_banner"]] += 1
        if ev.get("user_agent"):
            user_agents[ev["user_agent"]] += 1
        for alert in ev.get("alerts", []):
            severities[alert["severity"]] += 1
            rules_hit[f"{alert['rule_id']} ({alert['title']})"] += 1

    return {
        "total_events": len(events),
        "login_attempts": login_attempts,
        "unique_source_ips": len(src_ips),
        "alerts_by_severity": dict(severities),
        "top_source_ips": src_ips.most_common(5),
        "top_paths": paths.most_common(5),
        "top_ssh_banners": ssh_banners.most_common(5),
        "top_user_agents": user_agents.most_common(5),
        "top_rules": rules_hit.most_common(5),
        "repeated_password_hashes": sum(1 for _, c in reused_password_hashes.items() if c > 1),
    }
`,
    },
    {
      path: 'src/app.py',
      language: 'python',
      content: `import hashlib
import os
import re
import socket
import threading
from datetime import datetime, timezone
from urllib.parse import unquote

from flask import Flask, jsonify, render_template, request

from src.rules_engine import evaluate_rules, load_rules
from src.storage import EventStore, build_threat_intel_summary

HP_BIND_HOST = os.getenv("HP_BIND_HOST", "127.0.0.1")
DASH_BIND_HOST = os.getenv("DASH_BIND_HOST", "127.0.0.1")
HTTP_PORT = int(os.getenv("HTTP_PORT", "8080"))
DASH_PORT = int(os.getenv("DASH_PORT", "8081"))
SSH_PORT = int(os.getenv("SSH_PORT", "2222"))

store = EventStore(os.getenv("EVENT_LOG_PATH", "logs/events.jsonl"))
rules = load_rules(os.getenv("RULES_PATH", "rules/detections.yaml"))

honeypot_app = Flask("http_honeypot")
honeypot_app.config["MAX_CONTENT_LENGTH"] = 4096
dashboard_app = Flask("analyst_dashboard", template_folder="../templates")

FAKE_LOGIN_HTML = """<!doctype html>
<html><body>
  <h2>Admin Portal</h2>
  <form method="POST" action="/login">
    <label>Username: <input name="username"></label><br>
    <label>Password: <input type="password" name="password"></label><br>
    <button type="submit">Sign in</button>
  </form>
</body></html>"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def clean_text(value: str, max_len: int = 300) -> str:
    return re.sub(r"[\\x00-\\x1f\\x7f]", "", value or "")[:max_len]


def record_event(event: dict) -> dict:
    event["timestamp"] = utc_now()
    event["alerts"] = evaluate_rules(event, rules)
    store.write(event)
    return event


@honeypot_app.route("/login", methods=["GET", "POST"])
def fake_login():
    full_path = request.full_path.rstrip("?")
    if request.method == "POST":
        username = clean_text(request.form.get("username", ""), 100)
        password = request.form.get("password", "")
        if not username and request.is_json:
            body = request.get_json(silent=True) or {}
            username = clean_text(str(body.get("username", "")), 100)
            password = str(body.get("password", ""))
        pw_hash = hashlib.sha256(password.encode("utf-8")).hexdigest() if password else ""
        record_event({
            "event_type": "http_login_attempt",
            "source_ip": request.remote_addr or "unknown",
            "method": request.method,
            "decoded_path": clean_text(unquote(full_path), 200),
            "user_agent": clean_text(request.headers.get("User-Agent", ""), 200),
            "username": username,
            "password_length": len(password),
            "password_sha256": pw_hash,
            "payload_preview": "",
        })
        return "Invalid credentials.", 401
    record_event({
        "event_type": "http_request",
        "source_ip": request.remote_addr or "unknown",
        "method": request.method,
        "decoded_path": clean_text(unquote(full_path), 200),
        "user_agent": clean_text(request.headers.get("User-Agent", ""), 200),
        "payload_preview": "",
    })
    return FAKE_LOGIN_HTML, 200


@honeypot_app.route("/", defaults={"subpath": ""}, methods=["GET", "POST", "PUT", "DELETE", "HEAD"])
@honeypot_app.route("/<path:subpath>", methods=["GET", "POST", "PUT", "DELETE", "HEAD"])
def catch_all(subpath: str):
    full_path = request.full_path.rstrip("?")
    raw_body = request.get_data(cache=False, as_text=True) or ""
    record_event({
        "event_type": "http_request",
        "source_ip": request.remote_addr or "unknown",
        "method": request.method,
        "decoded_path": clean_text(unquote(full_path), 300),
        "user_agent": clean_text(request.headers.get("User-Agent", ""), 200),
        "payload_preview": clean_text(raw_body, 500),
    })
    return "Not Found", 404


def start_ssh_honeypot() -> None:
    sem = threading.Semaphore(20)

    def handle_client(conn: socket.socket, addr: tuple[str, int]) -> None:
        try:
            conn.settimeout(3.0)
            conn.sendall(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\\r\\n")
            data = conn.recv(256)
            banner = clean_text(data.decode("utf-8", errors="replace"), 150)
            record_event({
                "event_type": "ssh_connection",
                "source_ip": addr[0],
                "source_port": addr[1],
                "ssh_banner": banner or "(empty)",
            })
        except OSError:
            pass
        finally:
            conn.close()
            sem.release()

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HP_BIND_HOST, SSH_PORT))
    server.listen(32)
    while True:
        conn, addr = server.accept()
        if sem.acquire(blocking=False):
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
        else:
            conn.close()


@dashboard_app.route("/")
def index():
    events = store.read_all(limit=500)
    summary = build_threat_intel_summary(events)
    return render_template("dashboard.html", summary=summary, recent=list(reversed(events[-50:])))


@dashboard_app.route("/api/summary")
def api_summary():
    return jsonify(build_threat_intel_summary(store.read_all(limit=500)))


def main() -> None:
    threading.Thread(target=start_ssh_honeypot, daemon=True).start()
    threading.Thread(
        target=lambda: honeypot_app.run(host=HP_BIND_HOST, port=HTTP_PORT, debug=False, use_reloader=False, threaded=True),
        daemon=True,
    ).start()
    dashboard_app.run(host=DASH_BIND_HOST, port=DASH_PORT, debug=False, use_reloader=False, threaded=True)


if __name__ == "__main__":
    main()
`,
    },
    {
      path: 'simulate_events.py',
      language: 'python',
      content: `import socket
import requests

BASE = "http://127.0.0.1:8080"

requests.get(f"{BASE}/.env", headers={"User-Agent": "TestScanner/1.0"}, timeout=5)
requests.get(f"{BASE}/static/%2e%2e%2fsynthetic_target", headers={"User-Agent": "TestScanner/1.0"}, timeout=5)

for user in ("demo_admin", "test_user", "svc_sample"):
    requests.post(
        f"{BASE}/login",
        data={"username": user, "password": "dummy_test_password_01"},
        headers={"User-Agent": "TestScanner/1.0"},
        timeout=5,
    )

with socket.create_connection(("127.0.0.1", 2222), timeout=3) as sock:
    _ = sock.recv(256)
    sock.sendall(b"SSH-2.0-LabScanner_1.0\\r\\n")

print("Synthetic events sent! Open http://127.0.0.1:8081")
`,
    },
    {
      path: 'Dockerfile',
      language: 'dockerfile',
      content: `FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \\
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY rules ./rules
COPY templates ./templates
COPY src ./src

RUN useradd -m -u 1000 appuser && mkdir -p /app/logs && chown -R appuser:appuser /app/logs
USER appuser

EXPOSE 8080 8081 2222
CMD ["python", "-m", "src.app"]
`,
    },
    {
      path: 'docker-compose.yml',
      language: 'yaml',
      content: `services:
  honeypot:
    build: .
    container_name: blue-team-honeypot
    environment:
      - HP_BIND_HOST=0.0.0.0
      - DASH_BIND_HOST=0.0.0.0
      - EVENT_LOG_PATH=/app/logs/events.jsonl
    ports:
      - "127.0.0.1:8080:8080"
      - "127.0.0.1:2222:2222"
      - "127.0.0.1:8081:8081"
    volumes:
      - honeypot_logs:/app/logs
    read_only: true
    tmpfs:
      - /tmp
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    restart: unless-stopped

volumes:
  honeypot_logs:
`,
    },
    {
      path: 'tests/test_rules_engine.py',
      language: 'python',
      content: `from src.rules_engine import evaluate_rules, load_rules
from src.storage import build_threat_intel_summary


def test_sensitive_path_triggers_hp001():
    rules = load_rules("rules/detections.yaml")
    alerts = evaluate_rules({
        "event_type": "http_request",
        "decoded_path": "/.env",
        "user_agent": "Mozilla/5.0",
    }, rules)
    assert any(a["rule_id"] == "HP-001" for a in alerts)


def test_benign_request_triggers_no_alerts():
    rules = load_rules("rules/detections.yaml")
    alerts = evaluate_rules({
        "event_type": "http_request",
        "decoded_path": "/about",
        "user_agent": "Mozilla/5.0",
        "payload_preview": "",
    }, rules)
    assert alerts == []


def test_summary_counts_reused_hashes():
    summary = build_threat_intel_summary([
        {"event_type": "http_login_attempt", "source_ip": "203.0.113.10", "password_sha256": "abc"},
        {"event_type": "http_login_attempt", "source_ip": "203.0.113.10", "password_sha256": "abc"},
    ])
    assert summary["repeated_password_hashes"] == 1
`,
    },
    {
      path: '.github/workflows/ci.yml',
      language: 'yaml',
      content: `name: Honeypot CI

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
      - run: pip install -r requirements.txt
      - run: pytest -v
`,
    },
  ],
};
