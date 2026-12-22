import { useState } from 'react';
import {
  CheckCircle2,
  Code2,
  Download,
  Monitor,
  Shield,
} from 'lucide-react';
import { ClientSimulator } from './components/ClientSimulator';
import { CodeExplorer } from './components/CodeExplorer';
import { WfpMatrix } from './components/WfpMatrix';
import { VerificationGuide } from './components/VerificationGuide';
import { VPN_PROJECT_FILES } from './data/vpnProjectFiles';

type TabKey = 'preview' | 'code' | 'wfp' | 'verify';

const NAV_ITEMS: { key: TabKey; label: string; desc: string; icon: typeof Monitor }[] = [
  {
    key: 'preview',
    label: '桌面客户端原型',
    desc: '交互预览与断网锁故障演练',
    icon: Monitor,
  },
  {
    key: 'code',
    label: '完整 Go 工程源码',
    desc: '12 个无占位符可编译源文件',
    icon: Code2,
  },
  {
    key: 'wfp',
    label: 'WFP 规则与防环',
    desc: '权重表、IPv6 阻断与 DNS 劫持',
    icon: Shield,
  },
  {
    key: 'verify',
    label: '编译与防泄露验证',
    desc: 'ipleak.net 与强杀进程测试',
    icon: CheckCircle2,
  },
];

function generateWindowsBootstrapScript(): string {
  const lines: string[] = [
    '# AegisTUN Windows Global VPN MVP — 一键工程解压生成脚本',
    '# 用法: 在目标目录执行 powershell -ExecutionPolicy Bypass -File .\\create_aegis_vpn_project.ps1',
    '$ErrorActionPreference = "Stop"',
    '$root = "aegis-vpn"',
    'New-Item -ItemType Directory -Force -Path $root | Out-Null',
    '',
  ];

  for (const file of VPN_PROJECT_FILES) {
    const winPath = file.path.replace(/\//g, '\\');
    const b64 = btoa(unescape(encodeURIComponent(file.content)));
    lines.push(`Write-Host "Writing $root\\${winPath}"`);
    lines.push(`$target = Join-Path $root "${winPath}"`);
    lines.push('$dir = Split-Path -Parent $target');
    lines.push('if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }');
    lines.push(`[System.IO.File]::WriteAllBytes($target, [System.Convert]::FromBase64String("${b64}"))`);
    lines.push('');
  }

  lines.push('Write-Host "Done! Run: cd aegis-vpn; powershell -ExecutionPolicy Bypass -File .\\build.ps1"');
  return lines.join('\r\n');
}

export default function App() {
  const [activeTab, setActiveTab] = useState<TabKey>('preview');
  const [downloadState, setDownloadState] = useState<{
    status: 'idle' | 'downloading' | 'done' | 'error';
    kind?: 'setup' | 'portable';
    filename?: string;
    progress: number;
    message?: string;
  }>({ status: 'idle', progress: 0 });

  const handleDownloadArtifact = async (kind: 'setup' | 'portable') => {
    if (downloadState.status === 'downloading') return;
    const isPortable = kind === 'portable';
    const metaUrl = isPortable ? '/api/portable-meta' : '/api/setup-meta';
    const chunkBase = isPortable ? '/api/portable-chunk' : '/api/setup-chunk';
    const fallbackName = isPortable ? 'AegisTUN-Portable.zip' : 'AegisTUN-Setup.exe';

    setDownloadState({
      status: 'downloading',
      kind,
      filename: fallbackName,
      progress: 0,
      message: '正在获取文件信息...',
    });
    try {
      const metaRes = await fetch(metaUrl, {
        credentials: 'same-origin',
        cache: 'no-store',
      });
      if (!metaRes.ok) {
        throw new Error(`无法获取文件元数据（HTTP ${metaRes.status}）`);
      }
      const meta = (await metaRes.json()) as {
        filename: string;
        size: number;
        sha256: string;
        chunkSize: number;
        totalChunks: number;
      };
      if (!meta.size || !meta.totalChunks) {
        throw new Error('文件元数据异常');
      }

      const merged = new Uint8Array(meta.size);
      let offset = 0;

      for (let i = 0; i < meta.totalChunks; i++) {
        const chunkRes = await fetch(`${chunkBase}?index=${i}`, {
          credentials: 'same-origin',
          cache: 'no-store',
        });
        if (!chunkRes.ok) {
          throw new Error(`下载分片 ${i + 1}/${meta.totalChunks} 失败（HTTP ${chunkRes.status}）`);
        }
        const chunkBuf = new Uint8Array(await chunkRes.arrayBuffer());
        if (offset + chunkBuf.byteLength > meta.size) {
          throw new Error('分片大小超出预期，可能被代理拦截');
        }
        merged.set(chunkBuf, offset);
        offset += chunkBuf.byteLength;
        const pct = Math.round((offset / meta.size) * 100);
        setDownloadState({
          status: 'downloading',
          kind,
          filename: meta.filename || fallbackName,
          progress: pct,
          message: `下载中 ${pct}% (${(offset / 1048576).toFixed(1)} / ${(meta.size / 1048576).toFixed(1)} MB)`,
        });
      }

      if (offset !== meta.size) {
        throw new Error(`文件大小不完整：已接收 ${offset} 字节，预期 ${meta.size} 字节`);
      }
      if (isPortable) {
        if (merged[0] !== 0x50 || merged[1] !== 0x4b) {
          throw new Error('校验失败：下载内容不是有效的 ZIP 压缩包');
        }
      } else if (merged[0] !== 0x4d || merged[1] !== 0x5a) {
        throw new Error('校验失败：下载内容不是有效的 Windows EXE 可执行文件');
      }

      if (window.crypto?.subtle) {
        setDownloadState({
          status: 'downloading',
          filename: meta.filename || fallbackName,
          progress: 100,
          message: '正在校验 SHA-256...',
        });
        const digestBuf = await window.crypto.subtle.digest('SHA-256', merged);
        const actualSha = Array.from(new Uint8Array(digestBuf))
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');
        if (actualSha !== meta.sha256) {
          throw new Error('SHA-256 完整性校验未通过，请重试');
        }
      }

      const blob = new Blob([merged], { type: 'application/octet-stream' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = meta.filename || fallbackName;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 10_000);

      setDownloadState({
        status: 'done',
        filename: meta.filename || fallbackName,
        progress: 100,
        message: `已校验完整 (${(meta.size / 1048576).toFixed(2)} MB)`,
      });
    } catch (err) {
      setDownloadState({
        status: 'error',
        filename: fallbackName,
        progress: 0,
        message: err instanceof Error ? err.message : '下载失败',
      });
    }
  };

  const handleExportProject = () => {
    const script = generateWindowsBootstrapScript();
    const blob = new Blob([script], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'create_aegis_vpn_project.ps1';
    a.click();
    URL.revokeObjectURL(url);
  };

  const activeNav = NAV_ITEMS.find((item) => item.key === activeTab) ?? NAV_ITEMS[0];

  return (
    <div className="min-h-screen bg-[#f5f7fa] text-slate-900 flex flex-col lg:flex-row">
      {/* Left Sidebar (260px) */}
      <aside className="w-full lg:w-[260px] bg-white border-b lg:border-b-0 lg:border-r border-slate-200/90 shrink-0 flex flex-col">
        <div className="px-5 py-4 border-b border-slate-200/80 flex items-center gap-3">
          <img
            src="/assets/aegistun-icon.png"
            alt="AegisTUN"
            className="w-9 h-9 rounded-[10px] shrink-0 shadow-xs"
          />
          <div className="min-w-0">
            <div className="flex items-baseline gap-2">
              <span className="text-[17px] font-bold tracking-tight text-slate-900 whitespace-nowrap leading-tight">
                AegisTUN
              </span>
              <span className="text-[11px] font-mono text-slate-400">v1.0.28</span>
            </div>
            <div className="text-xs text-slate-500 mt-0.5 truncate">
              Windows L3 TUN · WFP 断网锁
            </div>
          </div>
        </div>

        <nav className="p-3 flex lg:flex-col gap-1 overflow-x-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.key;
            return (
              <button
                key={item.key}
                onClick={() => setActiveTab(item.key)}
                className={`flex items-start gap-3 px-3 py-2.5 rounded-lg text-left transition-colors shrink-0 lg:w-full ${
                  isActive
                    ? 'bg-slate-900 text-white shadow-xs'
                    : 'text-slate-700 hover:bg-slate-100/90'
                }`}
              >
                <Icon
                  className={`w-4 h-4 mt-0.5 shrink-0 ${
                    isActive ? 'text-emerald-400' : 'text-slate-400'
                  }`}
                />
                <div className="min-w-0">
                  <div className="text-sm font-semibold whitespace-nowrap">{item.label}</div>
                  <div
                    className={`hidden lg:block text-xs mt-0.5 leading-snug ${
                      isActive ? 'text-slate-300' : 'text-slate-500'
                    }`}
                  >
                    {item.desc}
                  </div>
                </div>
              </button>
            );
          })}
        </nav>

        <div className="hidden lg:block mt-auto p-5 border-t border-slate-200/80 bg-slate-50/50 text-xs text-slate-500 space-y-2">
          <div className="font-semibold text-slate-800">Windows 发布包 · v1.0.28</div>
          <div className="space-y-1 font-mono text-[11px] text-slate-600">
            <div>安装版: AegisTUN-Setup.exe (27.09 MB)</div>
            <div>便携版: AegisTUN-Portable.zip (23.77 MB)</div>
          </div>
          <div className="leading-relaxed">
            纯原生 Win32 API 安装器（零 PowerShell）+ 完整 PE 版本信息，内置全协议 sing-box 与中国分流规则
          </div>
          <button
            onClick={handleExportProject}
            className="mt-2 w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-semibold text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-100 hover:border-slate-300 transition-colors whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5 shrink-0" />
            <span>导出 Go 源码工程 (.ps1)</span>
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar: Breadcrumb on left, Windows download button on right */}
        <header className="bg-white border-b border-slate-200/90 px-4 sm:px-6 py-3.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-sm min-w-0">
            <span className="text-slate-500 whitespace-nowrap hidden sm:inline">AegisTUN</span>
            <span className="text-slate-300 hidden sm:inline">/</span>
            <span className="font-semibold text-slate-900 truncate">{activeNav.label}</span>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => void handleDownloadArtifact('portable')}
              disabled={downloadState.status === 'downloading'}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 hover:border-slate-300 disabled:opacity-70 transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5 shrink-0 text-slate-500" />
              <span>
                {downloadState.status === 'downloading' && downloadState.kind === 'portable'
                  ? downloadState.message || `正在下载 ${downloadState.progress}%`
                  : '绿色便携版 (.zip)'}
              </span>
            </button>
            <button
              type="button"
              onClick={() => void handleDownloadArtifact('setup')}
              disabled={downloadState.status === 'downloading'}
              className="inline-flex items-center gap-1.5 px-3 sm:px-3.5 py-2 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-70 transition-colors whitespace-nowrap shrink-0 shadow-xs"
            >
              <Download className="w-3.5 h-3.5 shrink-0 text-emerald-400" />
              <span>
                {downloadState.status === 'downloading' && downloadState.kind === 'setup'
                  ? downloadState.message || `正在下载 ${downloadState.progress}%`
                  : '下载 Windows 安装包'}
              </span>
            </button>
          </div>
        </header>

        {downloadState.status === 'downloading' && (
          <div className="h-0.5 bg-slate-100 overflow-hidden">
            <div
              className="h-full bg-emerald-600 transition-all duration-200"
              style={{ width: `${Math.max(5, downloadState.progress)}%` }}
            />
          </div>
        )}

        {downloadState.status === 'error' && downloadState.message && (
          <div className="bg-red-50 border-b border-red-200 px-4 sm:px-6 py-2.5 text-xs text-red-700">
            下载失败：{downloadState.message}
          </div>
        )}
        {downloadState.status === 'done' && downloadState.message && (
          <div className="bg-emerald-50 border-b border-emerald-200 px-4 sm:px-6 py-2.5 text-xs text-emerald-800">
            {downloadState.filename || 'AegisTUN-Setup.exe'} v1.0.28 下载完成（{downloadState.message}）
            {downloadState.filename?.endsWith('.zip')
              ? '，解压后双击 AegisTUN.exe 即可免安装运行。'
              : '，请确认文件完整后双击安装。'}
          </div>
        )}

        {/* Main Workspace Canvas */}
        <main className="p-4 sm:p-6 max-w-6xl w-full mx-auto flex-1">
          {activeTab === 'preview' && <ClientSimulator />}
          {activeTab === 'code' && <CodeExplorer />}
          {activeTab === 'wfp' && <WfpMatrix />}
          {activeTab === 'verify' && <VerificationGuide />}
        </main>
      </div>
    </div>
  );
}
