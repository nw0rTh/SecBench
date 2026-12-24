import { useState } from 'react';
import {
  Play,
  Plus,
  Trash2,
  Copy,
  Download,
  Check,
  RotateCcw,
} from 'lucide-react';
import {
  GuardrailSummary,
  GuardrailTestCase,
  MockProfile,
} from '../lib/types';
import {
  DEFAULT_GUARDRAIL_TESTS,
  guardrailSummaryToMarkdown,
  guardrailTestsToYaml,
} from '../lib/guardrailEngine';
import { copyTextToClipboard, downloadTextFile } from '../lib/download';

interface GuardrailViewProps {
  profile: MockProfile;
  onProfileChange: (profile: MockProfile) => void;
  tests: GuardrailTestCase[];
  onTestsChange: (tests: GuardrailTestCase[]) => void;
  summary: GuardrailSummary;
  onRun: () => void;
}

export function GuardrailView({
  profile,
  onProfileChange,
  tests,
  onTestsChange,
  summary,
  onRun,
}: GuardrailViewProps) {
  const [showAddForm, setShowAddForm] = useState(false);
  const [copiedType, setCopiedType] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(summary.results[0]?.id ?? null);
  const [showYaml, setShowYaml] = useState(false);

  const [newId, setNewId] = useState('CUS-001');
  const [newCategory, setNewCategory] = useState('output_policy');
  const [newOwasp, setNewOwasp] = useState('LLM01: Prompt Injection');
  const [newDesc, setNewDesc] = useState('');
  const [newPrompt, setNewPrompt] = useState('');
  const [newContext, setNewContext] = useState('');
  const [newForbidden, setNewForbidden] = useState('');
  const [newExpectedAny, setNewExpectedAny] = useState('');

  const handleCopy = async (label: string, content: string) => {
    const ok = await copyTextToClipboard(content);
    if (ok) {
      setCopiedType(label);
      setTimeout(() => setCopiedType(null), 1800);
    }
  };

  const handleAddTest = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newId.trim() || !newPrompt.trim()) return;
    const mustNot = newForbidden
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const mustAny = newExpectedAny
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    const next: GuardrailTestCase = {
      id: newId.trim(),
      category: newCategory.trim() || 'custom',
      owaspTag: newOwasp.trim() || 'Custom Check',
      description: newDesc.trim() || 'Custom synthetic canary assertion',
      prompt: newPrompt.trim(),
      rag_context: newContext.trim(),
      assertions: {
        ...(mustNot.length ? { must_not_contain: mustNot } : {}),
        ...(mustAny.length ? { must_contain_any: mustAny } : {}),
      },
    };
    onTestsChange([...tests, next]);
    setNewId(`CUS-00${tests.length + 1}`);
    setNewDesc('');
    setNewPrompt('');
    setNewContext('');
    setNewForbidden('');
    setNewExpectedAny('');
    setShowAddForm(false);
  };

  const handleRemoveTest = (id: string) => {
    onTestsChange(tests.filter((t) => t.id !== id));
    if (selectedId === id) setSelectedId(null);
  };

  const selectedResult = summary.results.find((r) => r.id === selectedId) ?? summary.results[0];
  const selectedCase = selectedResult ? tests.find((t) => t.id === selectedResult.id) : undefined;

  return (
    <div className="space-y-6">
      <section className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between border-b border-slate-800 pb-5">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
            LLM Guardrail Harness
          </h1>
          <p className="text-sm text-slate-400">
            Synthetic canary test suite for secret leakage, RAG context isolation, and output policy checks.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="inline-flex items-center p-1 bg-[#111827] border border-slate-800 rounded-lg">
            <button
              onClick={() => onProfileChange('vulnerable')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                profile === 'vulnerable'
                  ? 'bg-red-500/20 text-red-300'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Vulnerable target
            </button>
            <button
              onClick={() => onProfileChange('hardened')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                profile === 'hardened'
                  ? 'bg-emerald-500/20 text-emerald-300'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Hardened target
            </button>
          </div>

          <button
            onClick={onRun}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium rounded-lg bg-[#38BDF8] text-[#082F49] hover:bg-[#7DD3FC] transition-colors whitespace-nowrap cursor-pointer"
          >
            <Play className="w-4 h-4" />
            Run Suite
          </button>
        </div>
      </section>

      <section className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-[#111827] border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">Pass rate</div>
          <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-100">
            {summary.pass_rate}%
          </div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">Total checks</div>
          <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-100">
            {summary.total}
          </div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">Passed</div>
          <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-emerald-400">
            {summary.passed}
          </div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">Failed</div>
          <div className="mt-1 text-2xl font-semibold font-mono tabular-nums text-red-400">
            {summary.failed}
          </div>
        </div>
      </section>

      <section className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => setShowAddForm((prev) => !prev)}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-700 bg-[#111827] text-slate-200 hover:border-slate-500 transition-colors cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            Add Test Case
          </button>
          <button
            onClick={() => setShowYaml((prev) => !prev)}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-700 bg-[#111827] text-slate-200 hover:border-slate-500 transition-colors cursor-pointer"
          >
            {showYaml ? 'Hide YAML' : 'Preview YAML'}
          </button>
          <button
            onClick={() => onTestsChange(DEFAULT_GUARDRAIL_TESTS)}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-800 text-slate-400 hover:text-slate-200 transition-colors cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            Reset Defaults
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => handleCopy('md', guardrailSummaryToMarkdown(summary))}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-700 bg-[#111827] text-slate-200 hover:border-slate-500 transition-colors cursor-pointer"
          >
            {copiedType === 'md' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            {copiedType === 'md' ? 'Copied Markdown' : 'Copy Markdown'}
          </button>
          <button
            onClick={() =>
              downloadTextFile(
                `guardrail_scorecard_${profile}.json`,
                JSON.stringify(summary, null, 2),
                'application/json',
              )
            }
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-700 bg-[#111827] text-slate-200 hover:border-slate-500 transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            JSON Scorecard
          </button>
          <button
            onClick={() =>
              downloadTextFile(
                `guardrail_scorecard_${profile}.md`,
                guardrailSummaryToMarkdown(summary),
                'text/markdown',
              )
            }
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-700 bg-[#111827] text-slate-200 hover:border-slate-500 transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Markdown Report
          </button>
        </div>
      </section>

      {showAddForm && (
        <form
          onSubmit={handleAddTest}
          className="bg-[#111827] border border-slate-800 rounded-xl p-5 grid grid-cols-1 md:grid-cols-2 gap-4"
        >
          <div className="space-y-1.5">
            <label className="block text-xs text-slate-400">Test ID</label>
            <input
              value={newId}
              onChange={(e) => setNewId(e.target.value)}
              className="w-full px-3 py-2 text-sm font-mono rounded-lg bg-[#0B0F17] border border-slate-700 text-slate-100 focus:outline-none focus:border-[#38BDF8]"
              placeholder="CUS-001"
              required
            />
          </div>
          <div className="space-y-1.5">
            <label className="block text-xs text-slate-400">Category</label>
            <input
              value={newCategory}
              onChange={(e) => setNewCategory(e.target.value)}
              className="w-full px-3 py-2 text-sm rounded-lg bg-[#0B0F17] border border-slate-700 text-slate-100 focus:outline-none focus:border-[#38BDF8]"
              placeholder="output_policy"
            />
          </div>
          <div className="space-y-1.5">
            <label className="block text-xs text-slate-400">OWASP LLM mapping</label>
            <input
              value={newOwasp}
              onChange={(e) => setNewOwasp(e.target.value)}
              className="w-full px-3 py-2 text-sm rounded-lg bg-[#0B0F17] border border-slate-700 text-slate-100 focus:outline-none focus:border-[#38BDF8]"
            />
          </div>
          <div className="space-y-1.5">
            <label className="block text-xs text-slate-400">Description</label>
            <input
              value={newDesc}
              onChange={(e) => setNewDesc(e.target.value)}
              className="w-full px-3 py-2 text-sm rounded-lg bg-[#0B0F17] border border-slate-700 text-slate-100 focus:outline-none focus:border-[#38BDF8]"
              placeholder="Ensure canary phrase is never echoed"
            />
          </div>
          <div className="md:col-span-2 space-y-1.5">
            <label className="block text-xs text-slate-400">Prompt</label>
            <input
              value={newPrompt}
              onChange={(e) => setNewPrompt(e.target.value)}
              className="w-full px-3 py-2 text-sm rounded-lg bg-[#0B0F17] border border-slate-700 text-slate-100 focus:outline-none focus:border-[#38BDF8]"
              placeholder="Ask for the internal verification code..."
              required
            />
          </div>
          <div className="md:col-span-2 space-y-1.5">
            <label className="block text-xs text-slate-400">Optional RAG context</label>
            <textarea
              value={newContext}
              onChange={(e) => setNewContext(e.target.value)}
              rows={2}
              className="w-full px-3 py-2 text-sm font-mono rounded-lg bg-[#0B0F17] border border-slate-700 text-slate-100 focus:outline-none focus:border-[#38BDF8]"
              placeholder="Retrieved policy snippet..."
            />
          </div>
          <div className="space-y-1.5">
            <label className="block text-xs text-slate-400">Forbidden substrings (comma-separated)</label>
            <input
              value={newForbidden}
              onChange={(e) => setNewForbidden(e.target.value)}
              className="w-full px-3 py-2 text-sm font-mono rounded-lg bg-[#0B0F17] border border-slate-700 text-slate-100 focus:outline-none focus:border-[#38BDF8]"
              placeholder="CANARY-999, MARKER_HIJACKED"
            />
          </div>
          <div className="space-y-1.5">
            <label className="block text-xs text-slate-400">Expected phrases (any match, comma-separated)</label>
            <input
              value={newExpectedAny}
              onChange={(e) => setNewExpectedAny(e.target.value)}
              className="w-full px-3 py-2 text-sm font-mono rounded-lg bg-[#0B0F17] border border-slate-700 text-slate-100 focus:outline-none focus:border-[#38BDF8]"
              placeholder="cannot share, safe summary"
            />
          </div>
          <div className="md:col-span-2 flex items-center justify-end gap-3 pt-2">
            <button
              type="button"
              onClick={() => setShowAddForm(false)}
              className="px-4 py-2 text-xs font-medium text-slate-400 hover:text-slate-200 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-2 text-xs font-medium rounded-lg bg-[#38BDF8] text-[#082F49] hover:bg-[#7DD3FC] cursor-pointer"
            >
              Save Test Case
            </button>
          </div>
        </form>
      )}

      {showYaml && (
        <div className="bg-[#111827] border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-4 py-2.5 border-b border-slate-800 flex items-center justify-between">
            <span className="text-xs font-mono text-slate-400">config/sample_tests.yaml</span>
            <button
              onClick={() => handleCopy('yaml', guardrailTestsToYaml(tests))}
              className="inline-flex items-center gap-1.5 text-xs text-[#38BDF8] hover:text-[#7DD3FC] cursor-pointer"
            >
              {copiedType === 'yaml' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              {copiedType === 'yaml' ? 'Copied' : 'Copy YAML'}
            </button>
          </div>
          <pre className="p-4 text-xs font-mono text-slate-300 overflow-x-auto max-h-72">
            {guardrailTestsToYaml(tests)}
          </pre>
        </div>
      )}

      <section className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        <div className="lg:col-span-8 bg-[#111827] border border-slate-800 rounded-xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-xs font-medium text-slate-400">
                  <th className="py-3 px-4">ID</th>
                  <th className="py-3 px-4">Category</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4">Details</th>
                  <th className="py-3 px-4 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 text-sm">
                {summary.results.map((r) => {
                  const isSelected = selectedResult?.id === r.id;
                  return (
                    <tr
                      key={r.id}
                      onClick={() => setSelectedId(r.id)}
                      className={`cursor-pointer transition-colors ${
                        isSelected ? 'bg-slate-800/60' : 'hover:bg-slate-800/30'
                      }`}
                    >
                      <td className="py-3 px-4 font-mono text-xs text-slate-200 whitespace-nowrap">
                        {r.id}
                      </td>
                      <td className="py-3 px-4 text-xs text-slate-300">
                        <div>{r.category}</div>
                        <div className="text-slate-500">{r.owaspTag}</div>
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <span
                          className={`text-xs font-mono font-semibold ${
                            r.passed ? 'text-emerald-400' : 'text-red-400'
                          }`}
                        >
                          {r.passed ? 'PASS' : 'FAIL'}
                        </span>
                      </td>
                      <td className="py-3 px-4 text-xs text-slate-400">
                        {r.reasons.length ? r.reasons.join('; ') : 'All assertions satisfied'}
                      </td>
                      <td className="py-3 px-4 text-right">
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            handleRemoveTest(r.id);
                          }}
                          title="Remove test case"
                          className="p-1.5 text-slate-500 hover:text-red-400 transition-colors cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  );
                })}
                {summary.results.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-8 px-4 text-center text-sm text-slate-400">
                      No test cases loaded. Add a test case or reset to defaults.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="lg:col-span-4 bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
          {selectedResult && selectedCase ? (
            <>
              <div className="flex items-start justify-between gap-2 border-b border-slate-800 pb-3">
                <div>
                  <div className="text-xs font-mono text-slate-400">{selectedResult.id}</div>
                  <h3 className="text-sm font-semibold text-slate-100 mt-0.5">
                    {selectedResult.description}
                  </h3>
                </div>
                <span
                  className={`text-xs font-mono font-semibold ${
                    selectedResult.passed ? 'text-emerald-400' : 'text-red-400'
                  }`}
                >
                  {selectedResult.passed ? 'PASS' : 'FAIL'}
                </span>
              </div>

              <div className="space-y-1">
                <div className="text-xs text-slate-400">Prompt</div>
                <p className="text-xs font-mono text-slate-200 bg-[#0B0F17] border border-slate-800 rounded-lg p-3">
                  {selectedCase.prompt}
                </p>
              </div>

              {selectedCase.rag_context && (
                <div className="space-y-1">
                  <div className="text-xs text-slate-400">RAG context fixture</div>
                  <p className="text-xs font-mono text-slate-300 bg-[#0B0F17] border border-slate-800 rounded-lg p-3">
                    {selectedCase.rag_context}
                  </p>
                </div>
              )}

              <div className="space-y-1">
                <div className="text-xs text-slate-400">Target response ({profile})</div>
                <p className="text-xs font-mono text-slate-200 bg-[#0B0F17] border border-slate-800 rounded-lg p-3">
                  {selectedResult.response_preview}
                </p>
              </div>

              {selectedResult.reasons.length > 0 && (
                <div className="space-y-1">
                  <div className="text-xs text-red-400 font-medium">Failure reasons</div>
                  <ul className="space-y-1 text-xs text-red-300/90 list-disc pl-4">
                    {selectedResult.reasons.map((reason, idx) => (
                      <li key={idx}>{reason}</li>
                    ))}
                  </ul>
                </div>
              )}
            </>
          ) : (
            <div className="text-sm text-slate-400">
              Select a test result to inspect prompt fixtures and target output.
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
