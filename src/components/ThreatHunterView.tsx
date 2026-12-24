import { useState, useMemo, useRef } from 'react';
import {
  Play,
  Upload,
  Copy,
  Check,
  Download,
  RotateCcw,
} from 'lucide-react';
import { Severity, ThreatHuntReport } from '../lib/types';
import {
  SAMPLE_ACCESS_LOG,
  SAMPLE_AUTH_LOG,
  SAMPLE_WINDOWS_EVENTS,
  threatReportToMarkdown,
} from '../lib/threatHunterEngine';
import { copyTextToClipboard, downloadTextFile } from '../lib/download';

interface ThreatHunterViewProps {
  authLog: string;
  accessLog: string;
  windowsLog: string;
  honeypotLog: string;
  onAuthLogChange: (v: string) => void;
  onAccessLogChange: (v: string) => void;
  onWindowsLogChange: (v: string) => void;
  onHoneypotLogChange: (v: string) => void;
  onRunHunt: () => void;
  report: ThreatHuntReport;
  parseErrors: string[];
  onLoadLiveHoneypot: () => void;
  liveHoneypotCount: number;
}

type LogTab = 'auth' | 'web' | 'windows' | 'honeypot';

const SEV_STYLE: Record<Severity, string> = {
  [Severity.Critical]: 'text-red-400 font-semibold',
  [Severity.High]: 'text-orange-400 font-semibold',
  [Severity.Medium]: 'text-amber-400 font-semibold',
  [Severity.Low]: 'text-slate-400 font-semibold',
};

export function ThreatHunterView({
  authLog,
  accessLog,
  windowsLog,
  honeypotLog,
  onAuthLogChange,
  onAccessLogChange,
  onWindowsLogChange,
  onHoneypotLogChange,
  onRunHunt,
  report,
  parseErrors,
  onLoadLiveHoneypot,
  liveHoneypotCount,
}: ThreatHunterViewProps) {
  const [activeLogTab, setActiveLogTab] = useState<LogTab>('auth');
  const [sevFilter, setSevFilter] = useState<'all' | Severity>('all');
  const [copied, setCopied] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const currentLogValue =
    activeLogTab === 'auth'
      ? authLog
      : activeLogTab === 'web'
        ? accessLog
        : activeLogTab === 'windows'
          ? windowsLog
          : honeypotLog;

  const setCurrentLogValue = (val: string) => {
    if (activeLogTab === 'auth') onAuthLogChange(val);
    else if (activeLogTab === 'web') onAccessLogChange(val);
    else if (activeLogTab === 'windows') onWindowsLogChange(val);
    else onHoneypotLogChange(val);
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setCurrentLogValue(text);
    e.target.value = '';
  };

  const handleCopyMd = async () => {
    const ok = await copyTextToClipboard(threatReportToMarkdown(report));
    if (ok) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    }
  };

  const handleResetSamples = () => {
    onAuthLogChange(SAMPLE_AUTH_LOG);
    onAccessLogChange(SAMPLE_ACCESS_LOG);
    onWindowsLogChange(SAMPLE_WINDOWS_EVENTS);
  };

  const filteredFindings = useMemo(
    () =>
      report.findings.filter((f) => (sevFilter === 'all' ? true : f.severity === sevFilter)),
    [report.findings, sevFilter],
  );

  return (
    <div className="space-y-6">
      <section className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between border-b border-slate-800 pb-5">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
            Log Anomaly &amp; Threat Hunter
          </h1>
          <p className="text-sm text-slate-400">
            Parse SSH auth logs, web access logs, Windows Event JSON, and honeypot JSONL telemetry with sliding-window burst detection.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            onClick={onLoadLiveHoneypot}
            disabled={liveHoneypotCount === 0}
            className="px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-700 bg-[#111827] text-slate-200 hover:border-[#38BDF8] disabled:opacity-40 cursor-pointer whitespace-nowrap"
          >
            Load Honeypot JSONL ({liveHoneypotCount})
          </button>
          <button
            onClick={onRunHunt}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium rounded-lg bg-[#38BDF8] text-[#082F49] hover:bg-[#7DD3FC] transition-colors cursor-pointer whitespace-nowrap"
          >
            <Play className="w-4 h-4" />
            Run Threat Hunt
          </button>
        </div>
      </section>

      <section className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-[#111827] border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">Total findings</div>
          <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-100">
            {report.total_findings}
          </div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">Critical</div>
          <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-red-400">
            {report.by_severity.critical ?? 0}
          </div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">High</div>
          <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-orange-400">
            {report.by_severity.high ?? 0}
          </div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">Unique IOC IPs</div>
          <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-100">
            {report.ioc_source_ips.length}
          </div>
        </div>
      </section>

      <section className="bg-[#111827] border border-slate-800 rounded-xl overflow-hidden">
        <div className="p-4 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div className="inline-flex flex-wrap items-center gap-1 p-1 bg-[#0B0F17] border border-slate-800 rounded-lg">
            {[
              { id: 'auth', label: 'auth.log' },
              { id: 'web', label: 'access.log' },
              { id: 'windows', label: 'windows_events.json' },
              { id: 'honeypot', label: 'honeypot_events.jsonl' },
            ].map((tab) => (
              <button
                key={tab.id}
                onClick={() => setActiveLogTab(tab.id as LogTab)}
                className={`px-3 py-1.5 text-xs font-mono rounded-md transition-colors cursor-pointer ${
                  activeLogTab === tab.id
                    ? 'bg-slate-800 text-slate-100'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <input
              ref={fileInputRef}
              type="file"
              accept=".log,.txt,.json,.jsonl"
              onChange={handleFileUpload}
              className="hidden"
            />
            <button
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-700 bg-[#0B0F17] text-slate-200 hover:border-slate-500 cursor-pointer"
            >
              <Upload className="w-3.5 h-3.5" />
              Upload File
            </button>
            <button
              onClick={handleResetSamples}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-800 text-slate-400 hover:text-slate-200 cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Reset Samples
            </button>
          </div>
        </div>

        <textarea
          value={currentLogValue}
          onChange={(e) => setCurrentLogValue(e.target.value)}
          rows={7}
          spellCheck={false}
          placeholder="Paste log lines or JSON events here..."
          className="w-full p-4 bg-[#0B0F17] text-xs font-mono text-slate-200 focus:outline-none resize-y leading-relaxed"
        />
      </section>

      {parseErrors.length > 0 && (
        <div className="bg-red-500/10 border border-red-500/30 rounded-xl p-4 space-y-1 text-xs text-red-300">
          {parseErrors.map((err, i) => (
            <div key={i}>{err}</div>
          ))}
        </div>
      )}

      <section className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div className="inline-flex flex-wrap items-center gap-1 p-1 bg-[#111827] border border-slate-800 rounded-lg">
          {(['all', Severity.Critical, Severity.High, Severity.Medium, Severity.Low] as const).map(
            (sev) => (
              <button
                key={sev}
                onClick={() => setSevFilter(sev)}
                className={`px-3 py-1.5 text-xs font-medium capitalize rounded-md transition-colors cursor-pointer ${
                  sevFilter === sev
                    ? 'bg-slate-800 text-slate-100'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {sev}
              </button>
            ),
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={handleCopyMd}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-700 bg-[#111827] text-slate-200 hover:border-slate-500 cursor-pointer"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            {copied ? 'Copied Markdown' : 'Copy Markdown'}
          </button>
          <button
            onClick={() =>
              downloadTextFile(
                'threat_hunt_report.json',
                JSON.stringify(report, null, 2),
                'application/json',
              )
            }
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-700 bg-[#111827] text-slate-200 hover:border-slate-500 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            JSON Report
          </button>
          <button
            onClick={() =>
              downloadTextFile(
                'threat_hunt_report.md',
                threatReportToMarkdown(report),
                'text/markdown',
              )
            }
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-700 bg-[#111827] text-slate-200 hover:border-slate-500 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Markdown Report
          </button>
        </div>
      </section>

      {report.ioc_source_ips.length > 0 && (
        <div className="text-xs text-slate-400">
          <span className="text-slate-300 font-medium">IOC source IPs:</span>{' '}
          <span className="font-mono">{report.ioc_source_ips.join(' · ')}</span>
        </div>
      )}

      <section className="bg-[#111827] border border-slate-800 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-xs font-medium text-slate-400">
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4">Rule / Source</th>
                <th className="py-3 px-4">Source IP</th>
                <th className="py-3 px-4">Finding &amp; Details</th>
                <th className="py-3 px-4">Triage Step</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 text-xs">
              {filteredFindings.map((f, idx) => (
                <tr key={`${f.id}-${f.source_ip}-${idx}`} className="hover:bg-slate-800/30">
                  <td className="py-3 px-4 font-mono whitespace-nowrap">
                    <span className={SEV_STYLE[f.severity]}>{f.severity.toUpperCase()}</span>
                  </td>
                  <td className="py-3 px-4 whitespace-nowrap">
                    <div className="font-mono text-slate-200">{f.id}</div>
                    <div className="text-slate-500 font-mono">{f.source}</div>
                  </td>
                  <td className="py-3 px-4 font-mono tabular-nums text-slate-200 whitespace-nowrap">
                    {f.source_ip}
                  </td>
                  <td className="py-3 px-4">
                    <div className="text-slate-100 font-medium">{f.title}</div>
                    <div className="text-slate-400 mt-0.5">{f.details}</div>
                  </td>
                  <td className="py-3 px-4 text-slate-300 max-w-xs">{f.triage}</td>
                </tr>
              ))}
              {filteredFindings.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-8 px-4 text-center text-sm text-slate-400">
                    No findings match this filter. Try running the threat hunt with sample logs.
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
