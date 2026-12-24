import { useState } from 'react';
import { Download, Copy, Check, FileCode, FolderGit2 } from 'lucide-react';
import { REPO_BUNDLES } from '../data/repoBundles';
import {
  copyTextToClipboard,
  downloadAllReposZip,
  downloadRepoZip,
  downloadTextFile,
} from '../lib/download';

export function RepoKitView() {
  const [selectedRepoId, setSelectedRepoId] = useState(REPO_BUNDLES[0].id);
  const activeRepo = REPO_BUNDLES.find((r) => r.id === selectedRepoId) ?? REPO_BUNDLES[0];
  const [selectedFilePath, setSelectedFilePath] = useState(activeRepo.files[2]?.path ?? activeRepo.files[0].path);
  const [copied, setCopied] = useState(false);

  const activeFile =
    activeRepo.files.find((f) => f.path === selectedFilePath) ?? activeRepo.files[0];

  const handleSelectRepo = (id: string) => {
    setSelectedRepoId(id);
    const repo = REPO_BUNDLES.find((r) => r.id === id);
    if (repo) {
      setSelectedFilePath(repo.files.find((f) => f.path === 'README.md')?.path ?? repo.files[0].path);
    }
  };

  const handleCopyFile = async () => {
    const ok = await copyTextToClipboard(activeFile.content);
    if (ok) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    }
  };

  const handleDownloadFile = () => {
    const baseName = activeFile.path.split('/').pop() ?? 'file.txt';
    downloadTextFile(baseName, activeFile.content);
  };

  return (
    <div className="space-y-6">
      <section className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between border-b border-slate-800 pb-5">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
            GitHub Repo Kit
          </h1>
          <p className="text-sm text-slate-400">
            All three Python repositories upgraded with pytest unit tests, GitHub Actions CI workflows, READMEs, and honeypot-to-hunter integration.
          </p>
        </div>

        <button
          onClick={() => downloadAllReposZip(REPO_BUNDLES)}
          className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium rounded-lg bg-[#38BDF8] text-[#082F49] hover:bg-[#7DD3FC] transition-colors whitespace-nowrap cursor-pointer"
        >
          <Download className="w-4 h-4" />
          Download All 3 (.zip)
        </button>
      </section>

      <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {REPO_BUNDLES.map((repo) => {
          const active = repo.id === activeRepo.id;
          return (
            <button
              key={repo.id}
              onClick={() => handleSelectRepo(repo.id)}
              className={`text-left p-4 rounded-xl border transition-colors cursor-pointer ${
                active
                  ? 'bg-[#111827] border-[#38BDF8]'
                  : 'bg-[#111827] border-slate-800 hover:border-slate-600'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-2 text-sm font-mono font-medium text-slate-100 truncate">
                  <FolderGit2 className="w-4 h-4 text-[#38BDF8] shrink-0" />
                  {repo.name}
                </span>
                <span className="text-xs font-mono tabular-nums text-slate-400 shrink-0">
                  {repo.files.length} files
                </span>
              </div>
              <p className="mt-2 text-xs text-slate-400 leading-relaxed">{repo.tagline}</p>
              <div className="mt-3 text-xs text-slate-500">{repo.stack}</div>
            </button>
          );
        })}
      </section>

      <section className="bg-[#111827] border border-slate-800 rounded-xl overflow-hidden grid grid-cols-1 lg:grid-cols-12">
        <div className="lg:col-span-4 border-b lg:border-b-0 lg:border-r border-slate-800 flex flex-col">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between gap-2">
            <span className="text-xs font-mono text-slate-300 truncate">{activeRepo.name}/</span>
            <button
              onClick={() => downloadRepoZip(activeRepo)}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-[#38BDF8] hover:text-[#7DD3FC] whitespace-nowrap cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              Repo .zip
            </button>
          </div>
          <ul className="divide-y divide-slate-800/60 max-h-[540px] overflow-y-auto">
            {activeRepo.files.map((file) => {
              const selected = file.path === activeFile.path;
              return (
                <li key={file.path}>
                  <button
                    onClick={() => setSelectedFilePath(file.path)}
                    className={`w-full px-4 py-2.5 flex items-center gap-2.5 text-left text-xs font-mono transition-colors cursor-pointer ${
                      selected
                        ? 'bg-slate-800/80 text-slate-100'
                        : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/30'
                    }`}
                  >
                    <FileCode className="w-3.5 h-3.5 shrink-0 text-slate-500" />
                    <span className="truncate">{file.path}</span>
                  </button>
                </li>
              );
            })}
          </ul>
        </div>

        <div className="lg:col-span-8 flex flex-col min-w-0">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between gap-3">
            <span className="text-xs font-mono text-slate-300 truncate">{activeFile.path}</span>
            <div className="flex items-center gap-2 shrink-0">
              <button
                onClick={handleCopyFile}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded-md border border-slate-700 text-slate-200 hover:border-slate-500 cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? 'Copied' : 'Copy'}
              </button>
              <button
                onClick={handleDownloadFile}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded-md border border-slate-700 text-slate-200 hover:border-slate-500 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                Save File
              </button>
            </div>
          </div>
          <pre className="p-4 bg-[#0B0F17] text-xs font-mono text-slate-200 overflow-x-auto overflow-y-auto max-h-[540px] leading-relaxed flex-1">
            {activeFile.content || '# Empty package marker (__init__.py)\n'}
          </pre>
        </div>
      </section>
    </div>
  );
}
