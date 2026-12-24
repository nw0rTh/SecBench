import { useState, useEffect } from 'react';
import { ArrowRight, CheckSquare, Square, Download } from 'lucide-react';
import { WorkspaceView } from '../lib/types';

interface OverviewViewProps {
  guardrailScore: { passed: number; total: number; profile: string };
  honeypotStats: { events: number; alerts: number; ips: number };
  hunterStats: { findings: number; critical: number; iocs: number };
  onNavigate: (view: WorkspaceView) => void;
  onDownloadAll: () => void;
}

const CHECKLIST_STORAGE_KEY = 'secbench_github_checklist_v1';

const DEFAULT_CHECKLIST = [
  { id: 'c1', label: 'Run the guardrail harness on vulnerable and hardened mock profiles', done: false },
  { id: 'c2', label: 'Simulate synthetic HTTP and SSH probes in the honeypot dashboard', done: false },
  { id: 'c3', label: 'Send honeypot events into the log threat hunter to verify correlation', done: false },
  { id: 'c4', label: 'Download the Python repo kit and run pytest locally', done: false },
  { id: 'c5', label: 'Push all three repos with GitHub Actions CI workflows enabled', done: false },
];

export function OverviewView({
  guardrailScore,
  honeypotStats,
  hunterStats,
  onNavigate,
  onDownloadAll,
}: OverviewViewProps) {
  const [checklist, setChecklist] = useState(() => {
    try {
      const saved = localStorage.getItem(CHECKLIST_STORAGE_KEY);
      if (saved) {
        const parsed = JSON.parse(saved) as Record<string, boolean>;
        return DEFAULT_CHECKLIST.map((item) => ({ ...item, done: Boolean(parsed[item.id]) }));
      }
    } catch {
      // ignore storage errors
    }
    return DEFAULT_CHECKLIST;
  });

  useEffect(() => {
    try {
      const map: Record<string, boolean> = {};
      checklist.forEach((item) => {
        map[item.id] = item.done;
      });
      localStorage.setItem(CHECKLIST_STORAGE_KEY, JSON.stringify(map));
    } catch {
      // ignore storage errors
    }
  }, [checklist]);

  const toggleItem = (id: string) => {
    setChecklist((prev) =>
      prev.map((item) => (item.id === id ? { ...item, done: !item.done } : item)),
    );
  };

  const completedCount = checklist.filter((i) => i.done).length;

  return (
    <div className="space-y-8">
      <section className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between border-b border-slate-800 pb-6">
        <div className="max-w-2xl space-y-2">
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-slate-100 text-balance">
            Three beginner Python security projects, runnable in one lab.
          </h1>
          <p className="text-sm text-slate-400 leading-relaxed">
            Test synthetic canary guardrails, inspect honeypot rule hits, correlate multi-source logs, and download GitHub-ready repositories complete with pytest suites and CI workflows.
          </p>
        </div>
        <button
          onClick={onDownloadAll}
          className="inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium rounded-lg bg-[#38BDF8] text-[#082F49] hover:bg-[#7DD3FC] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Download className="w-4 h-4" />
          Download All Repos (.zip)
        </button>
      </section>

      <section className="grid grid-cols-1 md:grid-cols-3 gap-5">
        <div className="flex flex-col justify-between bg-[#111827] border border-slate-800 rounded-xl p-5">
          <div className="space-y-3">
            <div className="text-xs text-slate-400">
              Project 01 · AI &amp; Agent Security
            </div>
            <h2 className="text-lg font-semibold text-slate-100">
              LLM Guardrail Harness
            </h2>
            <p className="text-sm text-slate-400 leading-relaxed">
              Run synthetic canary prompts against vulnerable or hardened mock profiles, check OWASP LLM tags, and export scorecards.
            </p>
          </div>
          <div className="mt-6 pt-4 border-t border-slate-800/80 flex items-center justify-between">
            <div className="text-xs font-mono tabular-nums text-slate-300">
              {guardrailScore.passed}/{guardrailScore.total} passing · {guardrailScore.profile}
            </div>
            <button
              onClick={() => onNavigate(WorkspaceView.Guardrail)}
              className="inline-flex items-center gap-1.5 text-sm font-medium text-[#38BDF8] hover:text-[#7DD3FC] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Open Lab
              <ArrowRight className="w-4 h-4" />
            </button>
          </div>
        </div>

        <div className="flex flex-col justify-between bg-[#111827] border border-slate-800 rounded-xl p-5">
          <div className="space-y-3">
            <div className="text-xs text-slate-400">
              Project 02 · Blue Team Telemetry
            </div>
            <h2 className="text-lg font-semibold text-slate-100">
              SSH/HTTP Honeypot
            </h2>
            <p className="text-sm text-slate-400 leading-relaxed">
              Simulate credential stuffing, traversal checks, and SSH banner scans. Evaluates YAML rules and hashes submitted passwords.
            </p>
          </div>
          <div className="mt-6 pt-4 border-t border-slate-800/80 flex items-center justify-between">
            <div className="text-xs font-mono tabular-nums text-slate-300">
              {honeypotStats.events} events · {honeypotStats.alerts} alerts
            </div>
            <button
              onClick={() => onNavigate(WorkspaceView.Honeypot)}
              className="inline-flex items-center gap-1.5 text-sm font-medium text-[#38BDF8] hover:text-[#7DD3FC] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Open Lab
              <ArrowRight className="w-4 h-4" />
            </button>
          </div>
        </div>

        <div className="flex flex-col justify-between bg-[#111827] border border-slate-800 rounded-xl p-5">
          <div className="space-y-3">
            <div className="text-xs text-slate-400">
              Project 03 · Detection Engineering
            </div>
            <h2 className="text-lg font-semibold text-slate-100">
              Log Threat Hunter
            </h2>
            <p className="text-sm text-slate-400 leading-relaxed">
              Parse auth.log, access.log, Windows Event JSON, and live honeypot JSONL output to spot bursts and lateral movement.
            </p>
          </div>
          <div className="mt-6 pt-4 border-t border-slate-800/80 flex items-center justify-between">
            <div className="text-xs font-mono tabular-nums text-slate-300">
              {hunterStats.findings} findings · {hunterStats.iocs} IOCs
            </div>
            <button
              onClick={() => onNavigate(WorkspaceView.ThreatHunter)}
              className="inline-flex items-center gap-1.5 text-sm font-medium text-[#38BDF8] hover:text-[#7DD3FC] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Open Lab
              <ArrowRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </section>

      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-7 bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h2 className="text-base font-semibold text-slate-100">
              Connected Lab Pipeline
            </h2>
            <span className="text-xs text-slate-400">
              Project 02 feeds Project 03
            </span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 pt-1">
            <div className="space-y-1">
              <div className="text-xs font-mono text-slate-400">01. Capture</div>
              <div className="text-sm font-medium text-slate-100">Honeypot Telemetry</div>
              <p className="text-xs text-slate-400 leading-relaxed">
                Logs SHA-256 hashes, decoded paths, and SSH banners to <code className="text-slate-300">events.jsonl</code>.
              </p>
            </div>
            <div className="space-y-1">
              <div className="text-xs font-mono text-slate-400">02. Correlate</div>
              <div className="text-sm font-medium text-slate-100">Threat Hunter Parser</div>
              <p className="text-xs text-slate-400 leading-relaxed">
                Reads <code className="text-slate-300">--honeypot-log</code> alongside auth, web, and Windows logs.
              </p>
            </div>
            <div className="space-y-1">
              <div className="text-xs font-mono text-slate-400">03. Ship</div>
              <div className="text-sm font-medium text-slate-100">GitHub Repo Kit</div>
              <p className="text-xs text-slate-400 leading-relaxed">
                Includes READMEs, <code className="text-slate-300">.gitignore</code>, pytest suites, and GitHub Actions CI.
              </p>
            </div>
          </div>
          <div className="pt-3 border-t border-slate-800/80 flex flex-wrap items-center gap-4">
            <button
              onClick={() => onNavigate(WorkspaceView.RepoKit)}
              className="text-sm font-medium text-[#38BDF8] hover:text-[#7DD3FC] transition-colors cursor-pointer"
            >
              Browse Python files &amp; CI workflows
            </button>
            <span className="text-slate-700" aria-hidden="true">·</span>
            <span className="text-xs text-slate-400">
              All sample data uses RFC 5737 documentation IPs and synthetic canary tokens.
            </span>
          </div>
        </div>

        <div className="lg:col-span-5 bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h2 className="text-base font-semibold text-slate-100">
              GitHub Launch Checklist
            </h2>
            <span className="text-xs font-mono tabular-nums text-slate-400">
              {completedCount}/{checklist.length} done
            </span>
          </div>
          <ul className="space-y-2.5">
            {checklist.map((item) => (
              <li key={item.id}>
                <button
                  onClick={() => toggleItem(item.id)}
                  className="w-full flex items-start gap-2.5 text-left text-sm group cursor-pointer"
                >
                  {item.done ? (
                    <CheckSquare className="w-4 h-4 mt-0.5 text-emerald-400 shrink-0" />
                  ) : (
                    <Square className="w-4 h-4 mt-0.5 text-slate-500 group-hover:text-slate-300 shrink-0" />
                  )}
                  <span className={item.done ? 'text-slate-500 line-through' : 'text-slate-300 group-hover:text-slate-100'}>
                    {item.label}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      </section>
    </div>
  );
}
