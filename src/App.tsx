import { useState, useMemo, useEffect } from 'react';
import {
  LayoutDashboard,
  ShieldCheck,
  Radar,
  FileSearch,
  FolderGit2,
  Download,
  Menu,
  X,
} from 'lucide-react';
import {
  DetectionRule,
  GuardrailTestCase,
  HoneypotEvent,
  MockProfile,
  Severity,
  WorkspaceView,
} from './lib/types';
import {
  DEFAULT_GUARDRAIL_TESTS,
  runGuardrailSuite,
} from './lib/guardrailEngine';
import {
  buildThreatIntelSummary,
  DEFAULT_HONEYPOT_RULES,
  eventsToJsonl,
  generateSimulatedBatch,
  reevaluateEvents,
} from './lib/honeypotEngine';
import {
  buildThreatHuntReport,
  detectAuthThreats,
  detectHoneypotThreats,
  detectWebThreats,
  detectWindowsThreats,
  SAMPLE_ACCESS_LOG,
  SAMPLE_AUTH_LOG,
  SAMPLE_WINDOWS_EVENTS,
} from './lib/threatHunterEngine';
import { downloadAllReposZip } from './lib/download';
import { REPO_BUNDLES } from './data/repoBundles';
import { OverviewView } from './components/OverviewView';
import { GuardrailView } from './components/GuardrailView';
import { HoneypotView } from './components/HoneypotView';
import { ThreatHunterView } from './components/ThreatHunterView';
import { RepoKitView } from './components/RepoKitView';

const NAV_ITEMS: Array<{
  id: WorkspaceView;
  label: string;
  subtitle: string;
  icon: typeof LayoutDashboard;
}> = [
  { id: WorkspaceView.Overview, label: 'Overview', subtitle: 'Portfolio hub', icon: LayoutDashboard },
  { id: WorkspaceView.Guardrail, label: 'Guardrail Harness', subtitle: 'LLM canary tests', icon: ShieldCheck },
  { id: WorkspaceView.Honeypot, label: 'Honeypot & Rules', subtitle: 'SSH/HTTP telemetry', icon: Radar },
  { id: WorkspaceView.ThreatHunter, label: 'Threat Hunter', subtitle: 'Multi-source logs', icon: FileSearch },
  { id: WorkspaceView.RepoKit, label: 'GitHub Repo Kit', subtitle: 'Python + CI + pytest', icon: FolderGit2 },
];

export default function App() {
  const [view, setView] = useState<WorkspaceView>(WorkspaceView.Overview);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // Guardrail Harness state
  const [profile, setProfile] = useState<MockProfile>('vulnerable');
  const [guardrailTests, setGuardrailTests] = useState<GuardrailTestCase[]>(DEFAULT_GUARDRAIL_TESTS);
  const [guardrailRunSeed, setGuardrailRunSeed] = useState(0);

  const guardrailSummary = useMemo(() => {
    void guardrailRunSeed;
    return runGuardrailSuite(guardrailTests, profile);
  }, [guardrailTests, profile, guardrailRunSeed]);

  // Honeypot state
  const [rules, setRules] = useState<DetectionRule[]>(DEFAULT_HONEYPOT_RULES);
  const [honeypotEvents, setHoneypotEvents] = useState<HoneypotEvent[]>([]);

  // Seed initial synthetic honeypot batch on first load so views feel immediately populated
  useEffect(() => {
    let active = true;
    generateSimulatedBatch(DEFAULT_HONEYPOT_RULES).then((batch) => {
      if (active) setHoneypotEvents(batch);
    });
    return () => {
      active = false;
    };
  }, []);

  const handleRulesChange = (nextRules: DetectionRule[]) => {
    setRules(nextRules);
    setHoneypotEvents((prev) => reevaluateEvents(prev, nextRules));
  };

  const honeypotSummary = useMemo(
    () => buildThreatIntelSummary(honeypotEvents),
    [honeypotEvents],
  );

  // Threat Hunter state
  const [authLog, setAuthLog] = useState(SAMPLE_AUTH_LOG);
  const [accessLog, setAccessLog] = useState(SAMPLE_ACCESS_LOG);
  const [windowsLog, setWindowsLog] = useState(SAMPLE_WINDOWS_EVENTS);
  const [honeypotLog, setHoneypotLog] = useState('');
  const [huntSeed, setHuntSeed] = useState(0);

  const huntResult = useMemo(() => {
    void huntSeed;
    const errors: string[] = [];
    const findings = [
      ...detectAuthThreats(authLog),
      ...detectWebThreats(accessLog),
    ];

    const win = detectWindowsThreats(windowsLog);
    if (win.error) errors.push(win.error);
    findings.push(...win.findings);

    const hp = detectHoneypotThreats(honeypotLog);
    if (hp.error) errors.push(hp.error);
    findings.push(...hp.findings);

    return {
      report: buildThreatHuntReport(findings),
      errors,
    };
  }, [authLog, accessLog, windowsLog, honeypotLog, huntSeed]);

  const handleSendToHunter = (jsonl: string) => {
    setHoneypotLog(jsonl);
    setHuntSeed((s) => s + 1);
    setView(WorkspaceView.ThreatHunter);
  };

  const handleLoadLiveHoneypot = () => {
    setHoneypotLog(eventsToJsonl(honeypotEvents));
    setHuntSeed((s) => s + 1);
  };

  const currentNav = NAV_ITEMS.find((item) => item.id === view) ?? NAV_ITEMS[0];

  const handleNavClick = (target: WorkspaceView) => {
    setView(target);
    setMobileMenuOpen(false);
  };

  const totalHoneypotAlerts = Object.values(honeypotSummary.alerts_by_severity).reduce(
    (sum, n) => sum + n,
    0,
  );

  return (
    <div className="min-h-screen bg-[#0B0F17] text-[#F1F5F9] flex">
      {/* Desktop sidebar */}
      <aside className="hidden lg:flex lg:flex-col lg:w-64 lg:shrink-0 border-r border-slate-800 bg-[#0D131E] sticky top-0 h-screen">
        <div className="h-16 px-5 border-b border-slate-800 flex items-center">
          <button
            onClick={() => handleNavClick(WorkspaceView.Overview)}
            className="text-base font-semibold tracking-tight text-slate-100 whitespace-nowrap cursor-pointer"
          >
            SecBench Lab
          </button>
        </div>

        <nav className="flex-1 p-3 space-y-1 overflow-y-auto" aria-label="Workspace navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = view === item.id;
            return (
              <button
                key={item.id}
                onClick={() => handleNavClick(item.id)}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-left transition-colors cursor-pointer ${
                  active
                    ? 'bg-slate-800/80 text-slate-100'
                    : 'text-slate-400 hover:bg-slate-800/40 hover:text-slate-200'
                }`}
              >
                <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-[#38BDF8]' : 'text-slate-500'}`} />
                <div className="min-w-0">
                  <div className="text-sm font-medium truncate">{item.label}</div>
                  <div className="text-[11px] text-slate-500 truncate">{item.subtitle}</div>
                </div>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800 space-y-2 text-xs text-slate-500">
          <div>Local synthetic sandbox</div>
          <div>No real exploit payloads or external API calls.</div>
        </div>
      </aside>

      {/* Mobile navigation drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/60"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative z-10 w-64 max-w-[80vw] bg-[#0D131E] border-r border-slate-800 flex flex-col h-full">
            <div className="h-16 px-5 border-b border-slate-800 flex items-center justify-between">
              <span className="text-base font-semibold tracking-tight text-slate-100">
                SecBench Lab
              </span>
              <button
                onClick={() => setMobileMenuOpen(false)}
                className="p-1.5 text-slate-400 hover:text-slate-100 cursor-pointer"
                aria-label="Close navigation"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="flex-1 p-3 space-y-1">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = view === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => handleNavClick(item.id)}
                    className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-left transition-colors cursor-pointer ${
                      active
                        ? 'bg-slate-800/80 text-slate-100'
                        : 'text-slate-400 hover:bg-slate-800/40 hover:text-slate-200'
                    }`}
                  >
                    <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-[#38BDF8]' : 'text-slate-500'}`} />
                    <span className="text-sm font-medium">{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </aside>
        </div>
      )}

      {/* Main workspace column */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 px-4 sm:px-6 lg:px-8 border-b border-slate-800 bg-[#0B0F17]/95 backdrop-blur sticky top-0 z-30 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-2 -ml-2 text-slate-400 hover:text-slate-100 cursor-pointer"
              aria-label="Open navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0 truncate">
              <span className="text-slate-500 whitespace-nowrap">SecBench Lab</span>
              <span className="text-slate-600" aria-hidden="true">/</span>
              <span className="text-slate-100 font-medium truncate">{currentNav.label}</span>
            </div>
          </div>

          <button
            onClick={() => downloadAllReposZip(REPO_BUNDLES)}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-700 bg-[#111827] text-slate-100 hover:border-[#38BDF8] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Export Repo Kit
          </button>
        </header>

        <main className="flex-1 px-4 sm:px-6 lg:px-8 py-6 lg:py-8 max-w-7xl w-full mx-auto">
          {view === WorkspaceView.Overview && (
            <OverviewView
              guardrailScore={{
                passed: guardrailSummary.passed,
                total: guardrailSummary.total,
                profile,
              }}
              honeypotStats={{
                events: honeypotSummary.total_events,
                alerts: totalHoneypotAlerts,
                ips: honeypotSummary.unique_source_ips,
              }}
              hunterStats={{
                findings: huntResult.report.total_findings,
                critical: huntResult.report.by_severity[Severity.Critical] ?? 0,
                iocs: huntResult.report.ioc_source_ips.length,
              }}
              onNavigate={setView}
              onDownloadAll={() => downloadAllReposZip(REPO_BUNDLES)}
            />
          )}

          {view === WorkspaceView.Guardrail && (
            <GuardrailView
              profile={profile}
              onProfileChange={setProfile}
              tests={guardrailTests}
              onTestsChange={setGuardrailTests}
              summary={guardrailSummary}
              onRun={() => setGuardrailRunSeed((s) => s + 1)}
            />
          )}

          {view === WorkspaceView.Honeypot && (
            <HoneypotView
              rules={rules}
              onRulesChange={handleRulesChange}
              events={honeypotEvents}
              onEventsChange={setHoneypotEvents}
              summary={honeypotSummary}
              onSendToHunter={handleSendToHunter}
            />
          )}

          {view === WorkspaceView.ThreatHunter && (
            <ThreatHunterView
              authLog={authLog}
              accessLog={accessLog}
              windowsLog={windowsLog}
              honeypotLog={honeypotLog}
              onAuthLogChange={setAuthLog}
              onAccessLogChange={setAccessLog}
              onWindowsLogChange={setWindowsLog}
              onHoneypotLogChange={setHoneypotLog}
              onRunHunt={() => setHuntSeed((s) => s + 1)}
              report={huntResult.report}
              parseErrors={huntResult.errors}
              onLoadLiveHoneypot={handleLoadLiveHoneypot}
              liveHoneypotCount={honeypotEvents.length}
            />
          )}

          {view === WorkspaceView.RepoKit && <RepoKitView />}
        </main>
      </div>
    </div>
  );
}
