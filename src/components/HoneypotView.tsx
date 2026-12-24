import { useState, useMemo } from 'react';
import {
  Play,
  ArrowRight,
  Download,
  Trash2,
  Plus,
  Search,
} from 'lucide-react';
import {
  DetectionRule,
  HoneypotEvent,
  Severity,
  ThreatIntelSummary,
} from '../lib/types';
import {
  createHttpEvent,
  createSshEvent,
  eventsToJsonl,
  generateSimulatedBatch,
} from '../lib/honeypotEngine';
import { downloadTextFile } from '../lib/download';

interface HoneypotViewProps {
  rules: DetectionRule[];
  onRulesChange: (rules: DetectionRule[]) => void;
  events: HoneypotEvent[];
  onEventsChange: (events: HoneypotEvent[]) => void;
  summary: ThreatIntelSummary;
  onSendToHunter: (jsonl: string) => void;
}

const SEV_COLOR: Record<Severity, string> = {
  [Severity.Critical]: 'text-red-400',
  [Severity.High]: 'text-red-400',
  [Severity.Medium]: 'text-amber-400',
  [Severity.Low]: 'text-slate-400',
};

export function HoneypotView({
  rules,
  onRulesChange,
  events,
  onEventsChange,
  summary,
  onSendToHunter,
}: HoneypotViewProps) {
  const [search, setSearch] = useState('');
  const [eventFilter, setEventFilter] = useState<'all' | 'http_request' | 'http_login_attempt' | 'ssh_connection'>('all');
  const [showCustomForm, setShowCustomForm] = useState(false);

  const [probeType, setProbeType] = useState<'http' | 'login' | 'ssh'>('http');
  const [probeIp, setProbeIp] = useState('203.0.113.77');
  const [probePath, setProbePath] = useState('/admin/config');
  const [probeUa, setProbeUa] = useState('TestScanner/1.0');
  const [probeUser, setProbeUser] = useState('demo_admin');
  const [probePass, setProbePass] = useState('dummy_test_password_01');
  const [probeBanner, setProbeBanner] = useState('SSH-2.0-LabScanner_2.0');

  const handleSimulateBatch = async () => {
    const batch = await generateSimulatedBatch(rules);
    onEventsChange([...events, ...batch]);
  };

  const handleQuickProbe = async (kind: 'env' | 'traversal' | 'stuffing' | 'ssh') => {
    if (kind === 'env') {
      const ev = await createHttpEvent({
        source_ip: '203.0.113.14',
        method: 'GET',
        raw_path: '/.env',
        user_agent: 'TestScanner/1.0',
        rules,
      });
      onEventsChange([...events, ev]);
    } else if (kind === 'traversal') {
      const ev = await createHttpEvent({
        source_ip: '192.0.2.55',
        method: 'GET',
        raw_path: '/static/%2e%2e%2fsynthetic_target',
        user_agent: 'TestScanner/1.0',
        rules,
      });
      onEventsChange([...events, ev]);
    } else if (kind === 'stuffing') {
      const ev = await createHttpEvent({
        source_ip: '198.51.100.42',
        method: 'POST',
        raw_path: '/login',
        user_agent: 'TestScanner/1.0',
        username: `user_${Math.floor(Math.random() * 90 + 10)}`,
        password: 'dummy_test_password_01',
        isLogin: true,
        rules,
      });
      onEventsChange([...events, ev]);
    } else {
      const ev = createSshEvent({
        source_ip: '203.0.113.99',
        ssh_banner: 'SSH-2.0-LabScanner_1.0',
        rules,
      });
      onEventsChange([...events, ev]);
    }
  };

  const handleCustomSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (probeType === 'ssh') {
      const ev = createSshEvent({
        source_ip: probeIp,
        ssh_banner: probeBanner,
        rules,
      });
      onEventsChange([...events, ev]);
    } else {
      const ev = await createHttpEvent({
        source_ip: probeIp,
        method: probeType === 'login' ? 'POST' : 'GET',
        raw_path: probeType === 'login' ? '/login' : probePath,
        user_agent: probeUa,
        username: probeUser,
        password: probePass,
        isLogin: probeType === 'login',
        rules,
      });
      onEventsChange([...events, ev]);
    }
    setShowCustomForm(false);
  };

  const toggleRule = (id: string) => {
    onRulesChange(rules.map((r) => (r.id === id ? { ...r, enabled: !r.enabled } : r)));
  };

  const filteredEvents = useMemo(() => {
    const q = search.trim().toLowerCase();
    return [...events]
      .reverse()
      .filter((ev) => (eventFilter === 'all' ? true : ev.event_type === eventFilter))
      .filter((ev) => {
        if (!q) return true;
        return (
          ev.source_ip.toLowerCase().includes(q) ||
          (ev.decoded_path ?? '').toLowerCase().includes(q) ||
          (ev.ssh_banner ?? '').toLowerCase().includes(q) ||
          (ev.username ?? '').toLowerCase().includes(q) ||
          ev.alerts.some((a) => a.rule_id.toLowerCase().includes(q) || a.title.toLowerCase().includes(q))
        );
      });
  }, [events, eventFilter, search]);

  return (
    <div className="space-y-6">
      <section className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between border-b border-slate-800 pb-5">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
            SSH/HTTP Honeypot &amp; Rules
          </h1>
          <p className="text-sm text-slate-400">
            Simulate synthetic probes against the YAML rule engine. Passwords are stored as SHA-256 hashes only.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            onClick={handleSimulateBatch}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium rounded-lg bg-[#38BDF8] text-[#082F49] hover:bg-[#7DD3FC] transition-colors whitespace-nowrap cursor-pointer"
          >
            <Play className="w-4 h-4" />
            Simulate Traffic
          </button>
          <button
            onClick={() => onSendToHunter(eventsToJsonl(events))}
            disabled={events.length === 0}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-sm font-medium rounded-lg border border-slate-700 bg-[#111827] text-slate-200 hover:border-[#38BDF8] disabled:opacity-40 disabled:cursor-not-allowed transition-colors whitespace-nowrap cursor-pointer"
          >
            Send to Threat Hunter
            <ArrowRight className="w-4 h-4" />
          </button>
        </div>
      </section>

      <section className="grid grid-cols-2 md:grid-cols-5 gap-4">
        <div className="bg-[#111827] border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">Total events</div>
          <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-100">
            {summary.total_events}
          </div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">Unique IPs</div>
          <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-100">
            {summary.unique_source_ips}
          </div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">Login attempts</div>
          <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-100">
            {summary.login_attempts}
          </div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">High alerts</div>
          <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-red-400">
            {summary.alerts_by_severity.high ?? 0}
          </div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">Reused PW hashes</div>
          <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-amber-400">
            {summary.repeated_password_hashes}
          </div>
        </div>
      </section>

      <section className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => handleQuickProbe('env')}
            className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-700 bg-[#111827] text-slate-200 hover:border-slate-500 cursor-pointer"
          >
            + /.env Probe
          </button>
          <button
            onClick={() => handleQuickProbe('traversal')}
            className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-700 bg-[#111827] text-slate-200 hover:border-slate-500 cursor-pointer"
          >
            + Traversal Check
          </button>
          <button
            onClick={() => handleQuickProbe('stuffing')}
            className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-700 bg-[#111827] text-slate-200 hover:border-slate-500 cursor-pointer"
          >
            + Login Stuffing
          </button>
          <button
            onClick={() => handleQuickProbe('ssh')}
            className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-700 bg-[#111827] text-slate-200 hover:border-slate-500 cursor-pointer"
          >
            + SSH Banner
          </button>
          <button
            onClick={() => setShowCustomForm((p) => !p)}
            className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-700 bg-[#111827] text-[#38BDF8] hover:border-[#38BDF8] cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            Custom Probe
          </button>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() =>
              downloadTextFile('events.jsonl', eventsToJsonl(events), 'application/x-ndjson')
            }
            disabled={events.length === 0}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-700 bg-[#111827] text-slate-200 hover:border-slate-500 disabled:opacity-40 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Export events.jsonl
          </button>
          <button
            onClick={() => onEventsChange([])}
            disabled={events.length === 0}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-800 text-slate-400 hover:text-red-400 disabled:opacity-40 cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" />
            Clear
          </button>
        </div>
      </section>

      {showCustomForm && (
        <form
          onSubmit={handleCustomSubmit}
          className="bg-[#111827] border border-slate-800 rounded-xl p-5 grid grid-cols-1 md:grid-cols-4 gap-4"
        >
          <div className="space-y-1.5">
            <label className="block text-xs text-slate-400">Probe type</label>
            <select
              value={probeType}
              onChange={(e) => setProbeType(e.target.value as 'http' | 'login' | 'ssh')}
              className="w-full px-3 py-2 text-sm rounded-lg bg-[#0B0F17] border border-slate-700 text-slate-100 focus:outline-none focus:border-[#38BDF8]"
            >
              <option value="http">HTTP Request</option>
              <option value="login">HTTP Login Attempt</option>
              <option value="ssh">SSH Banner</option>
            </select>
          </div>
          <div className="space-y-1.5">
            <label className="block text-xs text-slate-400">Synthetic source IP</label>
            <input
              value={probeIp}
              onChange={(e) => setProbeIp(e.target.value)}
              className="w-full px-3 py-2 text-sm font-mono rounded-lg bg-[#0B0F17] border border-slate-700 text-slate-100 focus:outline-none focus:border-[#38BDF8]"
            />
          </div>
          {probeType === 'http' && (
            <>
              <div className="space-y-1.5">
                <label className="block text-xs text-slate-400">Path</label>
                <input
                  value={probePath}
                  onChange={(e) => setProbePath(e.target.value)}
                  className="w-full px-3 py-2 text-sm font-mono rounded-lg bg-[#0B0F17] border border-slate-700 text-slate-100 focus:outline-none focus:border-[#38BDF8]"
                />
              </div>
              <div className="space-y-1.5">
                <label className="block text-xs text-slate-400">User-Agent</label>
                <input
                  value={probeUa}
                  onChange={(e) => setProbeUa(e.target.value)}
                  className="w-full px-3 py-2 text-sm font-mono rounded-lg bg-[#0B0F17] border border-slate-700 text-slate-100 focus:outline-none focus:border-[#38BDF8]"
                />
              </div>
            </>
          )}
          {probeType === 'login' && (
            <>
              <div className="space-y-1.5">
                <label className="block text-xs text-slate-400">Username</label>
                <input
                  value={probeUser}
                  onChange={(e) => setProbeUser(e.target.value)}
                  className="w-full px-3 py-2 text-sm font-mono rounded-lg bg-[#0B0F17] border border-slate-700 text-slate-100 focus:outline-none focus:border-[#38BDF8]"
                />
              </div>
              <div className="space-y-1.5">
                <label className="block text-xs text-slate-400">Password (hashed via SHA-256)</label>
                <input
                  value={probePass}
                  onChange={(e) => setProbePass(e.target.value)}
                  className="w-full px-3 py-2 text-sm font-mono rounded-lg bg-[#0B0F17] border border-slate-700 text-slate-100 focus:outline-none focus:border-[#38BDF8]"
                />
              </div>
            </>
          )}
          {probeType === 'ssh' && (
            <div className="md:col-span-2 space-y-1.5">
              <label className="block text-xs text-slate-400">SSH client banner</label>
              <input
                value={probeBanner}
                onChange={(e) => setProbeBanner(e.target.value)}
                className="w-full px-3 py-2 text-sm font-mono rounded-lg bg-[#0B0F17] border border-slate-700 text-slate-100 focus:outline-none focus:border-[#38BDF8]"
              />
            </div>
          )}
          <div className="md:col-span-4 flex justify-end gap-3">
            <button
              type="button"
              onClick={() => setShowCustomForm(false)}
              className="px-4 py-2 text-xs font-medium text-slate-400 hover:text-slate-200 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-2 text-xs font-medium rounded-lg bg-[#38BDF8] text-[#082F49] hover:bg-[#7DD3FC] cursor-pointer"
            >
              Record Probe
            </button>
          </div>
        </form>
      )}

      <section className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        <div className="lg:col-span-7 bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-100 border-b border-slate-800 pb-3">
            Threat-Intel Summary
          </h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-5">
            <div className="space-y-2">
              <div className="text-xs text-slate-400">Top triggered rules</div>
              <ul className="space-y-1.5 text-xs">
                {summary.top_rules.length ? (
                  summary.top_rules.map(([name, count]) => (
                    <li key={name} className="flex items-center justify-between gap-2 text-slate-300">
                      <span className="truncate">{name}</span>
                      <span className="font-mono tabular-nums text-slate-100">{count}</span>
                    </li>
                  ))
                ) : (
                  <li className="text-slate-500">No rule hits yet.</li>
                )}
              </ul>
            </div>

            <div className="space-y-2">
              <div className="text-xs text-slate-400">Top source IPs</div>
              <ul className="space-y-1.5 text-xs">
                {summary.top_source_ips.length ? (
                  summary.top_source_ips.map(([ip, count]) => (
                    <li key={ip} className="flex items-center justify-between gap-2 text-slate-300">
                      <span className="font-mono">{ip}</span>
                      <span className="font-mono tabular-nums text-slate-100">{count}</span>
                    </li>
                  ))
                ) : (
                  <li className="text-slate-500">No events recorded.</li>
                )}
              </ul>
            </div>

            <div className="space-y-2">
              <div className="text-xs text-slate-400">Top targeted paths</div>
              <ul className="space-y-1.5 text-xs">
                {summary.top_paths.length ? (
                  summary.top_paths.map(([p, count]) => (
                    <li key={p} className="flex items-center justify-between gap-2 text-slate-300">
                      <span className="font-mono truncate">{p}</span>
                      <span className="font-mono tabular-nums text-slate-100">{count}</span>
                    </li>
                  ))
                ) : (
                  <li className="text-slate-500">No HTTP paths recorded.</li>
                )}
              </ul>
            </div>

            <div className="space-y-2">
              <div className="text-xs text-slate-400">SSH client banners</div>
              <ul className="space-y-1.5 text-xs">
                {summary.top_ssh_banners.length ? (
                  summary.top_ssh_banners.map(([b, count]) => (
                    <li key={b} className="flex items-center justify-between gap-2 text-slate-300">
                      <span className="font-mono truncate">{b}</span>
                      <span className="font-mono tabular-nums text-slate-100">{count}</span>
                    </li>
                  ))
                ) : (
                  <li className="text-slate-500">No SSH probes recorded.</li>
                )}
              </ul>
            </div>
          </div>
        </div>

        <div className="lg:col-span-5 bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-3">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h2 className="text-sm font-semibold text-slate-100">
              Detection Rules (rules/detections.yaml)
            </h2>
            <span className="text-xs font-mono tabular-nums text-slate-400">
              {rules.filter((r) => r.enabled).length}/{rules.length} active
            </span>
          </div>
          <ul className="divide-y divide-slate-800/80">
            {rules.map((rule) => (
              <li key={rule.id} className="py-2.5 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 text-xs">
                    <span className="font-mono text-slate-300">{rule.id}</span>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span className={`font-mono uppercase ${SEV_COLOR[rule.severity]}`}>
                      {rule.severity}
                    </span>
                  </div>
                  <div className={`text-xs mt-0.5 truncate ${rule.enabled ? 'text-slate-200' : 'text-slate-500 line-through'}`}>
                    {rule.title}
                  </div>
                </div>
                <button
                  onClick={() => toggleRule(rule.id)}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md border transition-colors shrink-0 cursor-pointer ${
                    rule.enabled
                      ? 'border-[#38BDF8]/40 text-[#38BDF8] bg-[#38BDF8]/10'
                      : 'border-slate-700 text-slate-500 bg-transparent'
                  }`}
                >
                  {rule.enabled ? 'On' : 'Off'}
                </button>
              </li>
            ))}
          </ul>
        </div>
      </section>

      <section className="bg-[#111827] border border-slate-800 rounded-xl overflow-hidden">
        <div className="p-4 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div className="inline-flex flex-wrap items-center gap-1 p-1 bg-[#0B0F17] border border-slate-800 rounded-lg">
            {[
              { id: 'all', label: 'All' },
              { id: 'http_request', label: 'HTTP' },
              { id: 'http_login_attempt', label: 'Logins' },
              { id: 'ssh_connection', label: 'SSH' },
            ].map((tab) => (
              <button
                key={tab.id}
                onClick={() => setEventFilter(tab.id as typeof eventFilter)}
                className={`px-3 py-1 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                  eventFilter === tab.id
                    ? 'bg-slate-800 text-slate-100'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="relative w-full sm:w-64">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter IP, path, rule..."
              className="w-full pl-8 pr-3 py-1.5 text-xs rounded-lg bg-[#0B0F17] border border-slate-700 text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-[#38BDF8]"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-xs font-medium text-slate-400">
                <th className="py-3 px-4">Timestamp</th>
                <th className="py-3 px-4">Type</th>
                <th className="py-3 px-4">Source IP</th>
                <th className="py-3 px-4">Details</th>
                <th className="py-3 px-4">Rule Alerts</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 text-xs">
              {filteredEvents.map((ev) => (
                <tr key={ev.id} className="hover:bg-slate-800/30">
                  <td className="py-3 px-4 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                    {ev.timestamp.slice(11, 19)}Z
                  </td>
                  <td className="py-3 px-4 font-mono text-slate-300 whitespace-nowrap">
                    {ev.event_type}
                  </td>
                  <td className="py-3 px-4 font-mono tabular-nums text-slate-200 whitespace-nowrap">
                    {ev.source_ip}
                  </td>
                  <td className="py-3 px-4 font-mono text-slate-300">
                    {ev.event_type === 'ssh_connection' ? (
                      <span>Banner: {ev.ssh_banner}</span>
                    ) : (
                      <div className="space-y-0.5">
                        <div>
                          {ev.method} {ev.decoded_path}{' '}
                          <span className="text-slate-500">(UA: {ev.user_agent})</span>
                        </div>
                        {ev.username && (
                          <div className="text-slate-400">
                            user={ev.username} · len={ev.password_length} · sha256={ev.password_sha256?.slice(0, 12)}...
                          </div>
                        )}
                      </div>
                    )}
                  </td>
                  <td className="py-3 px-4 space-y-1">
                    {ev.alerts.length ? (
                      ev.alerts.map((a) => (
                        <div key={a.rule_id} className="font-mono whitespace-nowrap">
                          <span className={`font-semibold ${SEV_COLOR[a.severity]}`}>
                            {a.severity.toUpperCase()}
                          </span>{' '}
                          <span className="text-slate-300">{a.rule_id}</span>{' '}
                          <span className="text-slate-400">{a.title}</span>
                        </div>
                      ))
                    ) : (
                      <span className="text-slate-500">None</span>
                    )}
                  </td>
                </tr>
              ))}
              {filteredEvents.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-8 px-4 text-center text-sm text-slate-400">
                    No matching events. Click &ldquo;Simulate Traffic&rdquo; or add a custom probe.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
