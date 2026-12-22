import { useState } from 'react';
import { Check, Copy, Download, FileCode2 } from 'lucide-react';
import { VPN_PROJECT_FILES, type ProjectFile } from '../data/vpnProjectFiles';

type FilterCat = 'all' | 'wfp' | 'core' | 'ui' | 'build';

const CATEGORY_LABELS: Record<FilterCat, string> = {
  all: '全部文件',
  wfp: 'WFP 断网锁',
  core: 'TUN 与路由核心',
  ui: '桌面 UI 联动',
  build: '清单与编译',
};

export function CodeExplorer() {
  const [filter, setFilter] = useState<FilterCat>('all');
  const [selectedPath, setSelectedPath] = useState<string>(VPN_PROJECT_FILES[2].path);
  const [copiedPath, setCopiedPath] = useState<string | null>(null);

  const visibleFiles =
    filter === 'all'
      ? VPN_PROJECT_FILES
      : VPN_PROJECT_FILES.filter((f) => f.category === filter);

  const activeFile: ProjectFile =
    visibleFiles.find((f) => f.path === selectedPath) ?? visibleFiles[0] ?? VPN_PROJECT_FILES[0];

  const handleCopy = async (file: ProjectFile) => {
    await navigator.clipboard.writeText(file.content);
    setCopiedPath(file.path);
    window.setTimeout(() => setCopiedPath(null), 1800);
  };

  const handleDownloadSingle = (file: ProjectFile) => {
    const blob = new Blob([file.content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = file.path.split('/').pop() || 'file.txt';
    a.click();
    URL.revokeObjectURL(url);
  };

  const lineCount = activeFile.content.split('\n').length;

  return (
    <div className="space-y-4">
      {/* Category Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg">
          {(Object.keys(CATEGORY_LABELS) as FilterCat[]).map((cat) => (
            <button
              key={cat}
              onClick={() => {
                setFilter(cat);
                const list =
                  cat === 'all'
                    ? VPN_PROJECT_FILES
                    : VPN_PROJECT_FILES.filter((f) => f.category === cat);
                if (list.length > 0 && !list.some((x) => x.path === selectedPath)) {
                  setSelectedPath(list[0].path);
                }
              }}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                filter === cat
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {CATEGORY_LABELS[cat]}
            </button>
          ))}
        </div>
        <div className="text-xs text-slate-500 font-mono tabular-nums">
          共 {VPN_PROJECT_FILES.length} 个源码文件 · Go 1.23 (CGO_ENABLED=0)
        </div>
      </div>

      {/* Split Explorer */}
      <div className="grid grid-cols-1 lg:grid-cols-12 border border-slate-200 rounded-xl bg-white overflow-hidden">
        {/* File Tree */}
        <div className="lg:col-span-4 border-b lg:border-b-0 lg:border-r border-slate-200 divide-y divide-slate-100">
          {visibleFiles.map((file) => {
            const isSelected = file.path === activeFile.path;
            return (
              <button
                key={file.path}
                onClick={() => setSelectedPath(file.path)}
                className={`w-full text-left px-4 py-3 transition-colors flex items-start gap-2.5 ${
                  isSelected
                    ? 'bg-slate-900 text-white'
                    : 'bg-white text-slate-800 hover:bg-slate-50'
                }`}
              >
                <FileCode2
                  className={`w-4 h-4 mt-0.5 shrink-0 ${
                    isSelected ? 'text-slate-300' : 'text-slate-400'
                  }`}
                />
                <div className="min-w-0">
                  <div className="text-xs font-mono font-medium truncate">{file.path}</div>
                  <div
                    className={`text-xs mt-0.5 line-clamp-2 ${
                      isSelected ? 'text-slate-300' : 'text-slate-500'
                    }`}
                  >
                    {file.summary}
                  </div>
                </div>
              </button>
            );
          })}
        </div>

        {/* Code Viewer */}
        <div className="lg:col-span-8 flex flex-col min-w-0">
          <div className="px-4 py-3 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2 bg-slate-50/80">
            <div className="min-w-0">
              <div className="text-xs font-mono font-semibold text-slate-900 truncate">
                {activeFile.path}
              </div>
              <div className="text-xs text-slate-500 mt-0.5">
                {activeFile.summary} · {lineCount} 行
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                onClick={() => handleCopy(activeFile)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-100 transition-colors whitespace-nowrap"
              >
                {copiedPath === activeFile.path ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-600" />
                    <span>已复制</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    <span>复制源码</span>
                  </>
                )}
              </button>
              <button
                onClick={() => handleDownloadSingle(activeFile)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-100 transition-colors whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                <span>下载文件</span>
              </button>
            </div>
          </div>

          <div className="bg-slate-950 text-slate-100 overflow-auto max-h-[620px]">
            <pre className="p-4 text-xs font-mono leading-relaxed">
              <code>{activeFile.content}</code>
            </pre>
          </div>
        </div>
      </div>
    </div>
  );
}
