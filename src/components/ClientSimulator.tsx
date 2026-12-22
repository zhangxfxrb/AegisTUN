import { useEffect, useRef, useState } from 'react';
import {
  Activity,
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  Check,
  ChevronDown,
  ChevronUp,
  ClipboardPaste,
  Download,
  Globe,
  Power,
  RefreshCw,
  Search,
  Skull,
  Star,
  Terminal,
  Trash2,
  Unplug,
  Upload,
  Wifi,
} from 'lucide-react';
import {
  fetchAndImportHttpsUrl,
  isSingleHttpsUrl,
  parseImportedConfig,
  type SubscriptionRecord,
  type VpnProfile,
  type VpnProtocol,
} from '../utils/configImporter';

type VpnState = 'disconnected' | 'connecting' | 'connected' | 'reconnecting' | 'kill_locked';
type CockpitTheme = 'aurora' | 'cyber' | 'crystal';
type NodeFilterTab = 'all' | 'backup' | 'fast';

interface SpeedPoint {
  rxBps: number;
  txBps: number;
}

interface NodeLatencyInfo {
  latencyMs: number;
  status: 'ok' | 'timeout' | 'blocked';
  updatedAt: number;
}

const STORAGE_KEY = 'aegistun_saved_profiles_v1';
const SUBS_STORAGE_KEY = 'aegistun_saved_subscriptions_v1';
const THEME_STORAGE_KEY = 'aegistun_ui_theme';
const BACKUP_STORAGE_KEY = 'aegistun_backup_ids_v1';

const DEFAULT_PROFILES: VpnProfile[] = [
  {
    id: 'default-jp-vless',
    name: '东京 BGP 01（示例主节点）',
    protocol: 'vless',
    server: '203.0.113.42',
    serverPort: 443,
    uuid: '9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d',
    sni: 'edge.aegistun.example',
    remoteDns: 'https://1.1.1.1/dns-query',
  },
  {
    id: 'default-sg-hy2',
    name: '新加坡 QUIC 02（示例备用）',
    protocol: 'hysteria2',
    server: '198.51.100.24',
    serverPort: 8443,
    password: 'demo-hy2-password',
    sni: 'sg-quic.aegistun.example',
    remoteDns: 'https://1.1.1.1/dns-query',
  },
  {
    id: 'default-hk-ss',
    name: '香港 IEPL 03（示例备用）',
    protocol: 'shadowsocks',
    server: '198.51.100.88',
    serverPort: 8388,
    method: '2022-blake3-aes-128-gcm',
    password: 'demo-ss-password',
    remoteDns: 'https://1.1.1.1/dns-query',
  },
];

const SAMPLE_IMPORTS: { label: string; payload: string }[] = [
  {
    label: 'VLESS 链接',
    payload:
      'vless://a1b2c3d4-e5f6-4789-abcd-ef0123456789@198.51.100.18:443?security=tls&sni=sg-edge.example.com#新加坡-VLESS',
  },
  {
    label: 'Shadowsocks 链接',
    payload:
      'ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206cGFzc3dvcmQxMjM0@198.51.100.88:8388#香港-SS2022',
  },
  {
    label: 'WireGuard .conf',
    payload: `[Interface]
PrivateKey = cF9wcml2YXRlX2tleV9leGFtcGxlXzEyMzQ1Njc4OTA=
Address = 10.66.66.2/32, fd42:42:42::2/128
DNS = 1.1.1.1

[Peer]
PublicKey = cF9wdWJsaWNfa2V5X2V4YW1wbGVfOTg3NjU0MzIxMA=
Endpoint = 192.0.2.77:51820
AllowedIPs = 0.0.0.0/0, ::/0`,
  },
  {
    label: 'Clash YAML',
    payload: `proxies:
  - name: "美国西海岸-Clash"
    type: vless
    server: 198.51.100.55
    port: 443
    uuid: 22223333-4444-5555-6666-777788889999
    servername: us-west.example.net`,
  },
];

const THEME_META: Record<
  CockpitTheme,
  {
    label: string;
    shellBg: string;
    titleBarBg: string;
    glass: string;
    glassInset: string;
    border: string;
    borderSoft: string;
    ink: string;
    inkMuted: string;
    inkFaint: string;
    accentText: string;
    rxColor: string;
    txColor: string;
    primaryBtn: string;
    activeNode: string;
    idleNode: string;
    gridColor: string;
    orbPrimary: string;
    orbSecondary: string;
    isLight: boolean;
  }
> = {
  aurora: {
    label: '深空极光',
    shellBg: 'bg-[#060a14] text-slate-100 border-slate-800/90',
    titleBarBg: 'bg-[#090f1f]/90 border-slate-800/80 text-slate-400',
    glass: 'bg-[#0e1526]/75 border-slate-700/45 shadow-[0_14px_40px_rgba(0,0,0,0.42)]',
    glassInset: 'bg-[#080d19]/70 border-slate-700/40',
    border: 'border-slate-700/45',
    borderSoft: 'border-slate-800/70',
    ink: 'text-slate-100',
    inkMuted: 'text-slate-400',
    inkFaint: 'text-slate-500',
    accentText: 'text-emerald-400',
    rxColor: '#10b981',
    txColor: '#38bdf8',
    primaryBtn:
      'bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 shadow-[0_8px_24px_rgba(16,185,129,0.28)]',
    activeNode:
      'bg-emerald-500/12 border-emerald-400/50 shadow-[0_0_20px_rgba(16,185,129,0.12)]',
    idleNode: 'bg-[#090f1e]/55 border-slate-800/80 hover:bg-[#14203b]/70 hover:border-slate-600/60',
    gridColor: 'rgba(148, 163, 184, 0.06)',
    orbPrimary: '#10b981',
    orbSecondary: '#06b6d4',
    isLight: false,
  },
  cyber: {
    label: '赛博霓虹',
    shellBg: 'bg-[#070516] text-slate-50 border-violet-900/80',
    titleBarBg: 'bg-[#0d0924]/90 border-violet-900/70 text-indigo-300/70',
    glass: 'bg-[#120e2a]/78 border-violet-500/25 shadow-[0_16px_46px_rgba(3,0,20,0.58)]',
    glassInset: 'bg-[#0a081a]/75 border-violet-500/20',
    border: 'border-violet-500/25',
    borderSoft: 'border-violet-900/55',
    ink: 'text-slate-50',
    inkMuted: 'text-indigo-200/75',
    inkFaint: 'text-indigo-400/60',
    accentText: 'text-cyan-300',
    rxColor: '#22d3ee',
    txColor: '#c084fc',
    primaryBtn:
      'bg-gradient-to-r from-cyan-400 via-violet-500 to-fuchsia-500 hover:from-cyan-300 hover:via-violet-400 hover:to-fuchsia-400 text-white shadow-[0_8px_26px_rgba(168,85,247,0.36)]',
    activeNode:
      'bg-cyan-400/12 border-cyan-400/55 shadow-[0_0_22px_rgba(34,211,238,0.16)]',
    idleNode: 'bg-[#0c0920]/60 border-violet-900/55 hover:bg-[#1d1542]/75 hover:border-violet-500/45',
    gridColor: 'rgba(167, 139, 250, 0.085)',
    orbPrimary: '#a855f7',
    orbSecondary: '#22d3ee',
    isLight: false,
  },
  crystal: {
    label: '琉璃浅色',
    shellBg: 'bg-[#eef4fb] text-slate-900 border-slate-300/80',
    titleBarBg: 'bg-white/80 border-slate-200/90 text-slate-500',
    glass: 'bg-white/80 border-slate-200/90 shadow-[0_12px_32px_rgba(15,23,42,0.08)]',
    glassInset: 'bg-slate-100/80 border-slate-200/90',
    border: 'border-slate-200/90',
    borderSoft: 'border-slate-200/70',
    ink: 'text-slate-900',
    inkMuted: 'text-slate-600',
    inkFaint: 'text-slate-400',
    accentText: 'text-emerald-600',
    rxColor: '#059669',
    txColor: '#0284c7',
    primaryBtn:
      'bg-gradient-to-r from-emerald-600 to-sky-600 hover:from-emerald-500 hover:to-sky-500 text-white shadow-[0_8px_22px_rgba(5,150,105,0.24)]',
    activeNode:
      'bg-emerald-50/90 border-emerald-500/55 shadow-[0_4px_16px_rgba(5,150,105,0.12)]',
    idleNode: 'bg-white/75 border-slate-200/85 hover:bg-slate-50 hover:border-slate-300',
    gridColor: 'rgba(15, 23, 42, 0.045)',
    orbPrimary: '#10b981',
    orbSecondary: '#38bdf8',
    isLight: true,
  },
};

function formatSpeed(bps: number): string {
  if (bps >= 1048576) return `${(bps / 1048576).toFixed(2)} MB/s`;
  if (bps >= 1024) return `${(bps / 1024).toFixed(1)} KB/s`;
  return `${bps} B/s`;
}

function formatBytes(bytes: number): string {
  if (bytes >= 1073741824) return `${(bytes / 1073741824).toFixed(2)} GB`;
  if (bytes >= 1048576) return `${(bytes / 1048576).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

function loadInitialProfiles(): VpnProfile[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as VpnProfile[];
      if (Array.isArray(parsed) && parsed.length > 0) return parsed;
    }
  } catch {
    // ignore storage errors
  }
  return DEFAULT_PROFILES;
}

function loadInitialSubscriptions(): SubscriptionRecord[] {
  try {
    const raw = localStorage.getItem(SUBS_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as SubscriptionRecord[];
      if (Array.isArray(parsed)) return parsed;
    }
  } catch {
    // ignore storage errors
  }
  return [];
}

function loadInitialTheme(): CockpitTheme {
  try {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === 'aurora' || saved === 'cyber' || saved === 'crystal') {
      return saved;
    }
  } catch {
    // ignore storage errors
  }
  return 'aurora';
}

function loadInitialBackups(): string[] {
  try {
    const raw = localStorage.getItem(BACKUP_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as string[];
      if (Array.isArray(parsed)) return parsed;
    }
  } catch {
    // ignore
  }
  return ['default-sg-hy2'];
}

function SignalBars({ latency, isLight }: { latency?: NodeLatencyInfo; isLight: boolean }) {
  let filled = 0;
  let barColor = isLight ? 'bg-slate-300' : 'bg-slate-700';

  if (latency && latency.status === 'ok' && latency.latencyMs >= 0) {
    if (latency.latencyMs < 90) {
      filled = 4;
      barColor = 'bg-emerald-400';
    } else if (latency.latencyMs < 180) {
      filled = 3;
      barColor = 'bg-emerald-400';
    } else if (latency.latencyMs < 320) {
      filled = 2;
      barColor = 'bg-amber-400';
    } else {
      filled = 1;
      barColor = 'bg-rose-400';
    }
  } else if (latency && latency.status === 'timeout') {
    filled = 0;
    barColor = 'bg-rose-500';
  }

  const idleBar = isLight ? 'bg-slate-200' : 'bg-slate-700/70';

  return (
    <span className="inline-flex items-end gap-[2px] h-3.5 shrink-0" aria-hidden="true">
      {[4, 7, 10, 13].map((h, idx) => (
        <span
          key={h}
          className={`w-[3px] rounded-full transition-colors ${idx < filled ? barColor : idleBar}`}
          style={{ height: `${h}px` }}
        />
      ))}
    </span>
  );
}

export function ClientSimulator() {
  const [theme, setTheme] = useState<CockpitTheme>(loadInitialTheme);
  const [vpnState, setVpnState] = useState<VpnState>('disconnected');
  const [softwareEnabled, setSoftwareEnabled] = useState(false);
  const [autoReconnect, setAutoReconnect] = useState(true);
  const [allowLanDirect, setAllowLanDirect] = useState(true);
  const [bypassCN, setBypassCN] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem('aegistun_bypass_cn_v1');
      return saved === null ? true : saved === 'true';
    } catch {
      return true;
    }
  });
  const [reconnectAttempts, setReconnectAttempts] = useState(0);
  const [tunnelOutageSimulated, setTunnelOutageSimulated] = useState(false);
  const [backupIds, setBackupIds] = useState<string[]>(loadInitialBackups);
  const [nodeFilterTab, setNodeFilterTab] = useState<NodeFilterTab>('all');

  const connectTimersRef = useRef<number[]>([]);
  const tunnelOutageRef = useRef(false);
  const autoReconnectRef = useRef(true);
  const bypassCNRef = useRef(bypassCN);
  const waveCanvasRef = useRef<HTMLCanvasElement>(null);
  const auditSectionRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    try {
      localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // ignore
    }
  }, [theme]);

  useEffect(() => {
    try {
      localStorage.setItem(BACKUP_STORAGE_KEY, JSON.stringify(backupIds));
    } catch {
      // ignore
    }
  }, [backupIds]);

  useEffect(() => {
    tunnelOutageRef.current = tunnelOutageSimulated;
  }, [tunnelOutageSimulated]);

  useEffect(() => {
    autoReconnectRef.current = autoReconnect;
  }, [autoReconnect]);

  useEffect(() => {
    bypassCNRef.current = bypassCN;
    try {
      localStorage.setItem('aegistun_bypass_cn_v1', String(bypassCN));
    } catch {
      // ignore storage errors
    }
  }, [bypassCN]);

  useEffect(() => {
    return () => {
      connectTimersRef.current.forEach((id) => window.clearTimeout(id));
      connectTimersRef.current = [];
    };
  }, []);

  const [profiles, setProfiles] = useState<VpnProfile[]>(loadInitialProfiles);
  const [subscriptions, setSubscriptions] = useState<SubscriptionRecord[]>(
    loadInitialSubscriptions
  );
  const [selectedId, setSelectedId] = useState<string>(() => loadInitialProfiles()[0].id);

  const initial = loadInitialProfiles()[0];
  const [protocolMode, setProtocolMode] = useState<'auto' | VpnProtocol>('auto');
  const [detectedProtocol, setDetectedProtocol] = useState<VpnProtocol>(initial.protocol);
  const [server, setServer] = useState(initial.server);
  const [port, setPort] = useState(String(initial.serverPort));
  const [uuid, setUuid] = useState(initial.uuid || '');
  const [sni, setSni] = useState(initial.sni || '');
  const [method, setMethod] = useState(initial.method || '2022-blake3-aes-128-gcm');
  const [password, setPassword] = useState(initial.password || '');
  const [wgPrivateKey, setWgPrivateKey] = useState(initial.wgPrivateKey || '');
  const [wgPeerPublicKey, setWgPeerPublicKey] = useState(initial.wgPeerPublicKey || '');
  const [wgLocalAddress, setWgLocalAddress] = useState(
    initial.wgLocalAddress || '10.66.66.2/32'
  );
  const [wgPresharedKey, setWgPresharedKey] = useState(initial.wgPresharedKey || '');
  const [remoteDns, setRemoteDns] = useState(initial.remoteDns || 'https://1.1.1.1/dns-query');

  const effectiveProtocol: VpnProtocol =
    protocolMode !== 'auto'
      ? protocolMode
      : detectedProtocol ||
        (wgPrivateKey.trim() || wgPeerPublicKey.trim()
          ? 'wireguard'
          : method.trim() && password.trim() && !uuid.trim()
          ? 'shadowsocks'
          : uuid.trim()
          ? 'vless'
          : password.trim()
          ? 'trojan'
          : 'vless');

  const [httpsUrlInput, setHttpsUrlInput] = useState('');
  const [isFetchingUrl, setIsFetchingUrl] = useState(false);
  const [showImportDrawer, setShowImportDrawer] = useState(false);
  const [showAdvancedParams, setShowAdvancedParams] = useState(false);
  const [nodeSearch, setNodeSearch] = useState('');
  const [importText, setImportText] = useState('');
  const [importFeedback, setImportFeedback] = useState<{
    type: 'ok' | 'err';
    message: string;
  } | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [rxBps, setRxBps] = useState(0);
  const [txBps, setTxBps] = useState(0);
  const [totalRx, setTotalRx] = useState(0);
  const [totalTx, setTotalTx] = useState(0);
  const [history, setHistory] = useState<SpeedPoint[]>(() =>
    Array.from({ length: 28 }, () => ({ rxBps: 0, txBps: 0 }))
  );
  const [latencies, setLatencies] = useState<Record<string, NodeLatencyInfo>>({});
  const [autoPing, setAutoPing] = useState(true);
  const [isProbingLatency, setIsProbingLatency] = useState(false);
  const probeRunIdRef = useRef(0);
  const probeAbortRef = useRef<AbortController | null>(null);
  const failStreakRef = useRef<Record<string, number>>({});
  const [events, setEvents] = useState<string[]>([
    '[INFO] 就绪：AegisTUN v1.0.28 双栏极光驾驶舱已加载，点击左侧护盾核心即可启用 WFP 断网锁与全局隧道',
  ]);

  const T = THEME_META[theme];

  // State-reactive reactor colors
  const reactorColors =
    vpnState === 'connected'
      ? { a: T.orbPrimary, b: T.orbSecondary, glow: `${T.orbPrimary}66` }
      : vpnState === 'connecting'
      ? { a: '#f59e0b', b: '#fbbf24', glow: 'rgba(245, 158, 11, 0.48)' }
      : vpnState === 'reconnecting' || vpnState === 'kill_locked'
      ? { a: '#f43f5e', b: '#f97316', glow: 'rgba(244, 63, 94, 0.52)' }
      : { a: '#38bdf8', b: '#6366f1', glow: 'rgba(56, 189, 248, 0.32)' };

  // Smooth HiDPI Dual-Wave Bézier Canvas Oscilloscope
  useEffect(() => {
    const canvas = waveCanvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const dpr = window.devicePixelRatio || 1;
    const width = canvas.clientWidth || 320;
    const height = canvas.clientHeight || 68;
    if (canvas.width !== Math.round(width * dpr) || canvas.height !== Math.round(height * dpr)) {
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);

    // Subtle horizontal guide lines
    ctx.strokeStyle = T.isLight ? 'rgba(15, 23, 42, 0.06)' : 'rgba(148, 163, 184, 0.1)';
    ctx.lineWidth = 1;
    for (let g = 1; g <= 2; g++) {
      const gy = Math.round((height / 3) * g) + 0.5;
      ctx.beginPath();
      ctx.moveTo(0, gy);
      ctx.lineTo(width, gy);
      ctx.stroke();
    }

    const maxVal = Math.max(
      1_200_000,
      ...history.map((p) => Math.max(p.rxBps, p.txBps))
    );

    const drawWave = (values: number[], strokeHex: string, fillAlpha: number) => {
      const count = values.length;
      if (count < 2) return;
      const stepX = width / (count - 1);
      const pts = values.map((v, idx) => {
        const norm = vpnState === 'connected' ? Math.min(1, v / maxVal) : 0;
        const y = height - 6 - norm * (height - 14);
        return { x: idx * stepX, y };
      });

      ctx.beginPath();
      ctx.moveTo(pts[0].x, pts[0].y);
      for (let i = 0; i < pts.length - 1; i++) {
        const cx = (pts[i].x + pts[i + 1].x) / 2;
        const cy = (pts[i].y + pts[i + 1].y) / 2;
        ctx.quadraticCurveTo(pts[i].x, pts[i].y, cx, cy);
      }
      ctx.lineTo(pts[pts.length - 1].x, pts[pts.length - 1].y);

      // Stroke with subtle neon glow
      ctx.save();
      ctx.strokeStyle = strokeHex;
      ctx.lineWidth = 2;
      ctx.shadowColor = strokeHex;
      ctx.shadowBlur = T.isLight ? 4 : 10;
      ctx.stroke();
      ctx.restore();

      // Translucent area fill
      ctx.lineTo(width, height);
      ctx.lineTo(0, height);
      ctx.closePath();
      const grad = ctx.createLinearGradient(0, 0, 0, height);
      grad.addColorStop(0, `${strokeHex}${Math.round(fillAlpha * 255).toString(16).padStart(2, '0')}`);
      grad.addColorStop(1, `${strokeHex}00`);
      ctx.fillStyle = grad;
      ctx.fill();
    };

    drawWave(
      history.map((h) => h.txBps),
      T.txColor,
      T.isLight ? 0.16 : 0.22
    );
    drawWave(
      history.map((h) => h.rxBps),
      T.rxColor,
      T.isLight ? 0.22 : 0.3
    );
  }, [history, vpnState, theme, T.isLight, T.rxColor, T.txColor]);

  const probeAllNodeLatencies = async (targetProfiles: VpnProfile[], isManual = false) => {
    if (targetProfiles.length === 0) return;
    if (vpnState === 'connecting' || vpnState === 'reconnecting' || vpnState === 'kill_locked') {
      probeAbortRef.current?.abort();
      const blocked: Record<string, NodeLatencyInfo> = {};
      const now = Date.now();
      for (const p of targetProfiles) {
        blocked[p.id] = { latencyMs: -1, status: 'blocked', updatedAt: now };
      }
      setLatencies(blocked);
      setIsProbingLatency(false);
      return;
    }

    probeAbortRef.current?.abort();
    const controller = new AbortController();
    probeAbortRef.current = controller;
    const runId = ++probeRunIdRef.current;

    setIsProbingLatency(true);
    const BATCH_SIZE = 8;

    const applyIncoming = (incoming: Record<string, NodeLatencyInfo>) => {
      setLatencies((prev) => {
        const next = { ...prev };
        for (const [id, info] of Object.entries(incoming)) {
          if (info.status === 'ok') {
            failStreakRef.current[id] = 0;
            next[id] = info;
          } else {
            const streak = (failStreakRef.current[id] || 0) + 1;
            failStreakRef.current[id] = streak;
            if (isManual || streak >= 2 || !prev[id] || prev[id].status !== 'ok') {
              next[id] = info;
            }
          }
        }
        return next;
      });
    };

    try {
      for (let i = 0; i < targetProfiles.length; i += BATCH_SIZE) {
        if (controller.signal.aborted || runId !== probeRunIdRef.current) return;
        const batch = targetProfiles.slice(i, i + BATCH_SIZE);
        const batchTimeout = new AbortController();
        const onParentAbort = () => batchTimeout.abort();
        controller.signal.addEventListener('abort', onParentAbort, { once: true });
        const timerId = window.setTimeout(() => batchTimeout.abort(), 14_000);

        try {
          const res = await fetch('/api/probe-nodes', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            signal: batchTimeout.signal,
            body: JSON.stringify({
              nodes: batch.map((p) => ({
                id: p.id,
                server: p.server,
                port: p.serverPort,
                protocol: p.protocol,
              })),
            }),
          });
          if (controller.signal.aborted || runId !== probeRunIdRef.current) return;
          if (res.ok) {
            const data = (await res.json()) as { latencies?: Record<string, NodeLatencyInfo> };
            const incoming = data.latencies || {};
            const now = Date.now();
            const normalized: Record<string, NodeLatencyInfo> = {};
            for (const p of batch) {
              normalized[p.id] = incoming[p.id] || {
                latencyMs: -1,
                status: 'timeout',
                updatedAt: now,
              };
            }
            applyIncoming(normalized);
          } else {
            const now = Date.now();
            const fallback: Record<string, NodeLatencyInfo> = {};
            for (const p of batch) {
              fallback[p.id] = { latencyMs: -1, status: 'timeout', updatedAt: now };
            }
            applyIncoming(fallback);
          }
        } catch {
          if (controller.signal.aborted || runId !== probeRunIdRef.current) return;
          const now = Date.now();
          const fallback: Record<string, NodeLatencyInfo> = {};
          for (const p of batch) {
            fallback[p.id] = { latencyMs: -1, status: 'timeout', updatedAt: now };
          }
          applyIncoming(fallback);
        } finally {
          window.clearTimeout(timerId);
          controller.signal.removeEventListener('abort', onParentAbort);
        }
      }
    } finally {
      if (runId === probeRunIdRef.current) {
        setIsProbingLatency(false);
      }
    }
  };

  const profileIdsKey = profiles
    .map((p) => p.id)
    .slice()
    .sort()
    .join(',');

  useEffect(() => {
    void probeAllNodeLatencies(profiles, false);
    if (!autoPing) {
      return () => {
        probeAbortRef.current?.abort();
      };
    }
    const id = window.setInterval(() => {
      void probeAllNodeLatencies(profiles, false);
    }, 30_000);
    return () => {
      window.clearInterval(id);
      probeAbortRef.current?.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [profileIdsKey, autoPing, vpnState]);

  const handleSortByLatency = () => {
    const score = (id: string) => {
      const info = latencies[id];
      if (!info || info.status !== 'ok' || info.latencyMs < 0) return 999999;
      return info.latencyMs;
    };
    setProfiles((prev) => [...prev].sort((a, b) => score(a.id) - score(b.id)));
  };

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(profiles));
      localStorage.setItem(SUBS_STORAGE_KEY, JSON.stringify(subscriptions));
    } catch {
      // ignore quota errors
    }
  }, [profiles, subscriptions]);

  const appendEvent = (msg: string, level: 'INFO' | 'WARN' | 'ERR' = 'INFO') => {
    const ts = new Date().toLocaleTimeString('zh-CN', { hour12: false });
    setEvents((prev) => [`[${ts}] [${level}] ${msg}`, ...prev].slice(0, 14));
  };

  const applyProfileToForm = (p: VpnProfile) => {
    setSelectedId(p.id);
    setProtocolMode('auto');
    setDetectedProtocol(p.protocol);
    setServer(p.server);
    setPort(String(p.serverPort));
    setUuid(p.uuid || '');
    setSni(p.sni || '');
    setMethod(p.method || '2022-blake3-aes-128-gcm');
    setPassword(p.password || '');
    setWgPrivateKey(p.wgPrivateKey || '');
    setWgPeerPublicKey(p.wgPeerPublicKey || '');
    setWgLocalAddress(p.wgLocalAddress || '10.66.66.2/32');
    setWgPresharedKey(p.wgPresharedKey || '');
    setRemoteDns(p.remoteDns || 'https://1.1.1.1/dns-query');
  };

  const toggleBackupNode = (id: string) => {
    setBackupIds((prev) => {
      const exists = prev.includes(id);
      const next = exists ? prev.filter((x) => x !== id) : [...prev, id];
      appendEvent(
        exists ? `已移出故障转移备用节点池` : `已加入故障转移备用节点池（当前 ${next.length} 个备用）`
      );
      return next;
    });
  };

  const hotSwitchToProfile = (p: VpnProfile) => {
    clearConnectTimers();
    setTunnelOutageSimulated(false);
    tunnelOutageRef.current = false;
    setSoftwareEnabled(true);
    setReconnectAttempts(0);
    setVpnState('connecting');
    const targetProto = p.protocol.toUpperCase();
    appendEvent(`热切节点：保持 WFP 断网锁不松开，预解析新节点 ${p.name} (${p.server}:${p.serverPort})`);
    const t1 = window.setTimeout(() => {
      appendEvent(`WFP 原子事务：单事务替换目标白名单至 ${p.server}:${p.serverPort}（兜底阻断零毫秒不中断）`);
    }, 240);
    const t2 = window.setTimeout(() => {
      setVpnState('connected');
      appendEvent(
        bypassCNRef.current
          ? `热切完成：已切换至 ${p.name}（${targetProto}），国内直连 · 海外走新隧道`
          : `热切完成：已切换至 ${p.name}（${targetProto}），全局 0.0.0.0/0 隧道生效`
      );
    }, 620);
    connectTimersRef.current = [t1, t2];
  };

  const handleSelectOrHotSwitchProfile = (p: VpnProfile) => {
    if (vpnState === 'connecting') return;
    const isAlreadyActive = p.id === selectedId && vpnState === 'connected';
    applyProfileToForm(p);
    if (isAlreadyActive) return;
    if (vpnState === 'connected' || vpnState === 'reconnecting' || vpnState === 'kill_locked') {
      hotSwitchToProfile(p);
    }
  };

  const handleImportHttpsUrl = async (targetUrl: string) => {
    const cleaned = targetUrl.trim();
    if (!cleaned) return;
    if (vpnState === 'kill_locked' || vpnState === 'reconnecting') {
      setImportFeedback({
        type: 'err',
        message: 'WFP 断网锁正锁定物理网卡，请先点击“停用此软件”后再拉取 HTTPS 链接。',
      });
      return;
    }

    setIsFetchingUrl(true);
    setImportFeedback(null);
    try {
      const { profiles: imported, subscription } = await fetchAndImportHttpsUrl(cleaned);
      setProfiles((prev) => [...imported, ...prev.filter((p) => p.sourceUrl !== cleaned)]);
      setSubscriptions((prev) => {
        const exists = prev.some((s) => s.url === cleaned);
        if (exists) {
          return prev.map((s) =>
            s.url === cleaned
              ? {
                  ...s,
                  name: subscription.name,
                  nodeCount: subscription.nodeCount,
                  updatedAt: subscription.updatedAt,
                }
              : s
          );
        }
        return [subscription, ...prev];
      });
      applyProfileToForm(imported[0]);
      setHttpsUrlInput('');
      setShowImportDrawer(false);
      setImportFeedback({
        type: 'ok',
        message: `已从 HTTPS 链接成功导入 ${imported.length} 个节点（来源：${subscription.name}）`,
      });
      appendEvent(`HTTPS 订阅拉取成功：导入 ${imported.length} 个节点`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : '拉取 HTTPS 链接失败';
      setImportFeedback({ type: 'err', message: msg });
      appendEvent(`HTTPS 订阅导入失败：${msg}`, 'ERR');
    } finally {
      setIsFetchingUrl(false);
    }
  };

  const runImport = async (raw: string, sourceLabel: string) => {
    if (isSingleHttpsUrl(raw)) {
      await handleImportHttpsUrl(raw);
      return;
    }
    try {
      const imported = parseImportedConfig(raw);
      setProfiles((prev) => [...imported, ...prev]);
      applyProfileToForm(imported[0]);
      setImportFeedback({
        type: 'ok',
        message: `从${sourceLabel}成功导入 ${imported.length} 个节点（已选中：${imported[0].name}）`,
      });
      setImportText('');
      setShowImportDrawer(false);
      appendEvent(`配置导入：解析 ${imported.length} 个节点并写入本地配置库`);
    } catch (err) {
      setImportFeedback({
        type: 'err',
        message: err instanceof Error ? err.message : '导入失败，请检查配置格式',
      });
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      void runImport(String(reader.result || ''), `文件 ${file.name}`);
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  const handleDeleteProfile = (id: string) => {
    setProfiles((prev) => {
      const next = prev.filter((p) => p.id !== id);
      if (id === selectedId && next.length > 0) {
        applyProfileToForm(next[0]);
      }
      return next;
    });
    setBackupIds((prev) => prev.filter((x) => x !== id));
  };

  const handleDeleteSubscription = (sub: SubscriptionRecord) => {
    setSubscriptions((prev) => prev.filter((s) => s.id !== sub.id));
    setProfiles((prev) => {
      const next = prev.filter((p) => p.sourceUrl !== sub.url);
      if (next.length > 0 && !next.some((p) => p.id === selectedId)) {
        applyProfileToForm(next[0]);
      }
      return next;
    });
  };

  const handleExportProfilesJson = () => {
    const blob = new Blob([JSON.stringify(profiles, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'aegistun-profiles.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  useEffect(() => {
    if (vpnState !== 'connected') {
      setRxBps(0);
      setTxBps(0);
      return;
    }

    const timer = window.setInterval(() => {
      const nextRx = Math.round(1_200_000 + Math.random() * 4_600_000);
      const nextTx = Math.round(180_000 + Math.random() * 920_000);
      setRxBps(nextRx);
      setTxBps(nextTx);
      setTotalRx((prev) => prev + nextRx);
      setTotalTx((prev) => prev + nextTx);
      setHistory((prev) => [...prev.slice(1), { rxBps: nextRx, txBps: nextTx }]);
    }, 1000);

    return () => window.clearInterval(timer);
  }, [vpnState]);

  const clearConnectTimers = () => {
    connectTimersRef.current.forEach((id) => window.clearTimeout(id));
    connectTimersRef.current = [];
  };

  const startConnectionSequence = (isAutoReconnect = false) => {
    if (!server.trim()) return;
    clearConnectTimers();
    setSoftwareEnabled(true);
    setVpnState('connecting');

    if (isAutoReconnect) {
      appendEvent(`自动重连：检测到物理网关与节点 (${server}:${port}) 恢复可用，保持 WFP 锁定并重建隧道`);
    } else {
      appendEvent(`1/4 解析节点公网 IPv4 (${server}) 并探测物理网关 (Ethernet0 -> 192.168.1.1)`);
    }

    const t1 = window.setTimeout(() => {
      if (!isAutoReconnect) {
        appendEvent(`2/4 激活 WFP 持久化断网锁：放行 ${server}:${port}、DHCP、127.0.0.1，阻断其余 IPv4/IPv6`);
      }
    }, 260);

    const t2 = window.setTimeout(() => {
      appendEvent(`3/4 写入防环静态路由 ${server}/32 -> 192.168.1.1 并启动 ${effectiveProtocol.toUpperCase()} + Wintun`);
    }, 560);

    const t3 = window.setTimeout(() => {
      if (tunnelOutageRef.current) {
        if (autoReconnectRef.current) {
          setVpnState('reconnecting');
          setReconnectAttempts((prev) => Math.max(1, prev + 1));
          appendEvent('节点握手失败：保持 WFP 持久化断网锁，进入自动重连轮询', 'WARN');
        } else {
          setVpnState('kill_locked');
          appendEvent('节点握手失败：保持 WFP 持久化断网锁（全系统断网）', 'ERR');
        }
        return;
      }

      setVpnState('connected');
      setReconnectAttempts(0);
      appendEvent(
        bypassCNRef.current
          ? '4/4 分流模式生效：内置 geoip-cn/geosite-cn 规则加载完成（国内直连，海外走隧道）'
          : '4/4 已按 NET_LUID 放行 AegisTUN，全局 0.0.0.0/0 接管与加密 DNS 生效'
      );
    }, 880);

    connectTimersRef.current = [t1, t2, t3];
  };

  useEffect(() => {
    if (vpnState !== 'reconnecting' || !softwareEnabled || !autoReconnect) {
      return;
    }

    const timer = window.setInterval(() => {
      if (!tunnelOutageRef.current) {
        startConnectionSequence(true);
        return;
      }
      setReconnectAttempts((prev) => {
        const next = prev + 1;
        appendEvent(`自动重连探测第 ${next} 次：保持 WFP 断网锁，持续等待隧道或备用节点恢复`, 'WARN');
        return next;
      });
    }, 3000);

    return () => window.clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [vpnState, softwareEnabled, autoReconnect, server, port, effectiveProtocol]);

  const handleConnect = () => startConnectionSequence(false);

  const handleDisconnect = () => {
    clearConnectTimers();
    setSoftwareEnabled(false);
    setTunnelOutageSimulated(false);
    tunnelOutageRef.current = false;
    setReconnectAttempts(0);
    setVpnState('disconnected');
    setRxBps(0);
    setTxBps(0);
    appendEvent('已停用此软件：停止自动重连与 sing-box TUN，移除 /32 路由，清空 WFP 规则恢复本地直连');
  };

  const killSwitchLocked =
    vpnState === 'connecting' ||
    vpnState === 'connected' ||
    vpnState === 'reconnecting' ||
    vpnState === 'kill_locked';
  const formLocked =
    vpnState === 'connected' || vpnState === 'connecting' || vpnState === 'reconnecting';

  const handleToggleSoftware = () => {
    if (softwareEnabled || killSwitchLocked) {
      handleDisconnect();
    } else {
      startConnectionSequence(false);
    }
  };

  const handleToggleBypassCN = (nextBypass: boolean) => {
    setBypassCN(nextBypass);
    bypassCNRef.current = nextBypass;
    appendEvent(
      nextBypass
        ? '分流模式切换为【绕过中国大陆】：国内域名/IP/局域网直连，海外强制走 VPN 隧道'
        : '分流模式切换为【全局代理】：全部流量强制经由 VPN 隧道转发'
    );
  };

  const handleToggleAutoReconnect = (checked: boolean) => {
    setAutoReconnect(checked);
    autoReconnectRef.current = checked;
    if (!checked && vpnState === 'reconnecting') {
      setVpnState('kill_locked');
      appendEvent('已关闭自动重连：保持 WFP 全系统断网锁定', 'WARN');
    } else if (checked && vpnState === 'kill_locked' && softwareEnabled) {
      setVpnState('reconnecting');
      setReconnectAttempts((prev) => Math.max(1, prev));
      appendEvent('已开启自动重连：每 3 秒探测隧道恢复');
    }
  };

  const handleFaultDrop = () => {
    if (vpnState !== 'connected') return;
    clearConnectTimers();
    setTunnelOutageSimulated(true);
    tunnelOutageRef.current = true;
    setRxBps(0);
    setTxBps(0);
    if (autoReconnect) {
      setVpnState('reconnecting');
      setReconnectAttempts(1);
      appendEvent('故障注入：隧道不可用 — 已死守 WFP 断网锁并进入自动重连 / 主备故障转移探测', 'WARN');
    } else {
      setVpnState('kill_locked');
      appendEvent('故障注入：隧道不可用 — 死守 WFP 持久化断网锁（电脑完全断网）', 'ERR');
    }
  };

  const handleRestoreTunnel = () => {
    setTunnelOutageSimulated(false);
    tunnelOutageRef.current = false;
    if (vpnState === 'reconnecting' && softwareEnabled && autoReconnect) {
      startConnectionSequence(true);
    } else if (vpnState === 'kill_locked') {
      appendEvent('链路监测：节点已恢复可达，但当前未开启自动重连，电脑仍维持 WFP 断网锁定', 'WARN');
    }
  };

  const handleSimulateKillProcess = () => {
    if (vpnState !== 'connected' && vpnState !== 'reconnecting') return;
    clearConnectTimers();
    setSoftwareEnabled(false);
    setVpnState('kill_locked');
    setRxBps(0);
    setTxBps(0);
    appendEvent('故障注入：模拟 taskkill /F 强杀主进程 — BFE 内核持久化规则持续阻断直连', 'ERR');
  };

  const selectedProfile = profiles.find((p) => p.id === selectedId);
  const reachableCount = profiles.filter((p) => {
    const l = latencies[p.id];
    return l && l.status === 'ok' && l.latencyMs >= 0;
  }).length;

  const searchQuery = nodeSearch.trim().toLowerCase();
  const filteredProfiles = profiles.filter((p) => {
    if (nodeFilterTab === 'backup' && !backupIds.includes(p.id)) return false;
    if (nodeFilterTab === 'fast') {
      const lat = latencies[p.id];
      if (!lat || lat.status !== 'ok' || lat.latencyMs < 0 || lat.latencyMs >= 150) return false;
    }
    if (!searchQuery) return true;
    return `${p.name} ${p.server} ${p.protocol}`.toLowerCase().includes(searchQuery);
  });

  const inputSurfaceClass = T.isLight
    ? 'bg-white/90 border-slate-300/90 text-slate-900 placeholder:text-slate-400 focus:border-emerald-600 focus:ring-2 focus:ring-emerald-500/20'
    : 'bg-[#070b16]/80 border-slate-700/60 text-slate-100 placeholder:text-slate-500 focus:border-emerald-400/70 focus:ring-2 focus:ring-emerald-400/15';

  const secondaryBtnClass = T.isLight
    ? 'bg-white/90 hover:bg-slate-100 text-slate-700 border-slate-300/90'
    : 'bg-slate-800/60 hover:bg-slate-700/70 text-slate-200 border-slate-700/70';

  return (
    <div className="space-y-6">
      {/* =====================================================================
          1. FULL-WIDTH WINDOWS v1.0.19 REACTIVE AURORA GLASS DESKTOP COCKPIT
         ===================================================================== */}
      <section
        className={`relative rounded-2xl border overflow-hidden shadow-xl transition-colors duration-300 ${T.shellBg}`}
      >
        {/* Ambient Aurora Orbs + Perspective Grid */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 overflow-hidden"
          style={{
            backgroundImage: `linear-gradient(${T.gridColor} 1px, transparent 1px), linear-gradient(90deg, ${T.gridColor} 1px, transparent 1px)`,
            backgroundSize: '32px 32px',
          }}
        >
          <div
            className="aegis-orb absolute -top-24 -left-16 w-80 h-80 rounded-full blur-[72px] opacity-40 transition-colors duration-700"
            style={{ background: reactorColors.a }}
          />
          <div
            className="aegis-orb-delayed absolute -bottom-24 -right-16 w-80 h-80 rounded-full blur-[76px] opacity-35 transition-colors duration-700"
            style={{ background: reactorColors.b }}
          />
        </div>

        {/* Simulated Windows 11 Desktop Title Bar */}
        <div
          className={`relative z-10 px-4 py-2 border-b flex items-center justify-between gap-3 text-[11px] font-mono backdrop-blur-md ${T.titleBarBg}`}
        >
          <div className="flex items-center gap-2 min-w-0">
            <img
              src="/assets/aegistun-icon.png"
              alt="AegisTUN"
              className="w-4 h-4 rounded-sm shrink-0"
            />
            <span className="truncate">
              AegisTUN Global VPN · Windows 桌面端 v1.0.28 实机视觉预览（980 × 730 宽屏双栏）
            </span>
          </div>
          <div className="hidden sm:flex items-center gap-3 opacity-60 shrink-0">
            <span>WebView2 · 127.0.0.1</span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-slate-500/40" />
              <span className="w-2.5 h-2.5 rounded-full bg-slate-500/40" />
              <span className="w-2.5 h-2.5 rounded-full bg-rose-500/60" />
            </span>
          </div>
        </div>

        {/* Cockpit Shell */}
        <div className="relative z-10 p-3.5 sm:p-4 space-y-3.5">
          {/* Top Command Header */}
          <div
            className={`px-4 py-3 rounded-xl border backdrop-blur-xl flex flex-wrap items-center justify-between gap-3 ${T.glass}`}
          >
            <div className="flex items-center gap-3 min-w-0">
              <div
                className="relative w-10 h-10 rounded-xl p-[2px] shrink-0"
                style={{
                  background: `linear-gradient(135deg, ${reactorColors.a}, ${reactorColors.b})`,
                  boxShadow: `0 0 18px ${reactorColors.glow}`,
                }}
              >
                <img
                  src="/assets/aegistun-icon.png"
                  alt="AegisTUN"
                  className="w-full h-full rounded-[10px] object-cover"
                />
              </div>
              <div className="min-w-0">
                <div className="flex items-baseline gap-2">
                  <span className={`text-base font-extrabold tracking-tight ${T.ink}`}>
                    AegisTUN
                  </span>
                  <span className={`text-[11px] font-mono font-semibold ${T.accentText}`}>
                    v1.0.28
                  </span>
                </div>
                <div className={`text-[11px] truncate ${T.inkMuted}`}>
                  Wintun L3 TUN · 独立核心守护 · 主备故障转移 · WFP 断网锁
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              {/* 3-Theme Switcher */}
              <div
                role="group"
                aria-label="桌面主题切换"
                className={`inline-flex items-center p-0.5 rounded-lg border ${T.glassInset}`}
              >
                {(['aurora', 'cyber', 'crystal'] as CockpitTheme[]).map((key) => {
                  const active = theme === key;
                  return (
                    <button
                      key={key}
                      type="button"
                      onClick={() => setTheme(key)}
                      className={`px-2.5 py-1 text-[11px] font-semibold rounded-md transition-all whitespace-nowrap ${
                        active
                          ? T.isLight
                            ? 'bg-slate-900 text-white shadow-xs'
                            : 'bg-white/15 text-white shadow-xs'
                          : `${T.inkMuted} hover:opacity-100 opacity-80`
                      }`}
                    >
                      {THEME_META[key].label}
                    </button>
                  );
                })}
              </div>

              <button
                type="button"
                onClick={() =>
                  auditSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })
                }
                className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold rounded-lg border transition-colors whitespace-nowrap ${secondaryBtnClass}`}
              >
                <Terminal className="w-3.5 h-3.5" />
                <span>运行日志</span>
              </button>

              <button
                type="button"
                onClick={handleToggleSoftware}
                aria-pressed={softwareEnabled || killSwitchLocked}
                className={`inline-flex items-center gap-2 px-3 py-1.5 text-xs font-semibold rounded-lg border transition-all whitespace-nowrap ${
                  softwareEnabled || killSwitchLocked
                    ? vpnState === 'kill_locked' || vpnState === 'reconnecting'
                      ? 'bg-rose-600 text-white border-rose-500 hover:bg-rose-500 shadow-[0_0_18px_rgba(244,63,94,0.35)]'
                      : 'bg-emerald-500 text-slate-950 border-emerald-400 hover:bg-emerald-400 shadow-[0_0_18px_rgba(16,185,129,0.35)]'
                    : secondaryBtnClass
                }`}
              >
                <span
                  className={`w-7 h-4 rounded-full relative transition-colors shrink-0 ${
                    softwareEnabled || killSwitchLocked
                      ? 'bg-black/25'
                      : T.isLight
                      ? 'bg-slate-300'
                      : 'bg-slate-700'
                  }`}
                >
                  <span
                    className={`absolute top-0.5 w-3 h-3 rounded-full bg-white transition-transform ${
                      softwareEnabled || killSwitchLocked ? 'translate-x-3.5' : 'translate-x-0.5'
                    }`}
                  />
                </span>
                <span>{softwareEnabled || killSwitchLocked ? '已启用 · 点击停用' : '启用此软件'}</span>
              </button>
            </div>
          </div>

          {/* 2-Column Cockpit Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-[360px_1fr] gap-3.5 items-stretch">
            {/* LEFT COLUMN: Kinetic Shield Reactor + Dual-Wave Oscilloscope + Controls */}
            <div
              className={`rounded-xl border backdrop-blur-xl p-4 flex flex-col justify-between gap-4 relative overflow-hidden ${T.glass}`}
            >
              {/* Top luminous rim accent */}
              <div
                aria-hidden="true"
                className="absolute inset-x-0 top-0 h-[2px] transition-all duration-500"
                style={{
                  background: `linear-gradient(90deg, transparent, ${reactorColors.a}, ${reactorColors.b}, transparent)`,
                }}
              />

              {/* Kinetic SVG Shield Power Reactor */}
              <div className="flex flex-col items-center text-center pt-1">
                <button
                  type="button"
                  onClick={handleToggleSoftware}
                  title="点击快速启用或停用 AegisTUN"
                  className="group relative w-[148px] h-[148px] flex items-center justify-center rounded-full focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 cursor-pointer"
                >
                  {/* Breathing Halo */}
                  <div
                    aria-hidden="true"
                    className="aegis-pulse-halo absolute inset-3 rounded-full blur-xl transition-colors duration-500"
                    style={{ background: reactorColors.glow }}
                  />

                  {/* Dual Counter-Rotating Orbital SVG Rings */}
                  <svg
                    viewBox="0 0 144 144"
                    fill="none"
                    aria-hidden="true"
                    className="absolute inset-0 w-full h-full"
                  >
                    <defs>
                      <linearGradient
                        id="simRingGrad"
                        x1="0"
                        y1="0"
                        x2="144"
                        y2="144"
                        gradientUnits="userSpaceOnUse"
                      >
                        <stop offset="0%" stopColor={reactorColors.a} />
                        <stop offset="100%" stopColor={reactorColors.b} />
                      </linearGradient>
                    </defs>
                    <g
                      className={
                        vpnState === 'connecting' || vpnState === 'reconnecting'
                          ? 'aegis-orbit-cw-fast'
                          : 'aegis-orbit-cw'
                      }
                    >
                      <circle
                        cx="72"
                        cy="72"
                        r="66"
                        stroke="url(#simRingGrad)"
                        strokeWidth="2.2"
                        strokeDasharray="54 22 14 22"
                        strokeLinecap="round"
                        opacity="0.92"
                      />
                    </g>
                    <g
                      className={
                        vpnState === 'connecting' || vpnState === 'reconnecting'
                          ? 'aegis-orbit-ccw-fast'
                          : 'aegis-orbit-ccw'
                      }
                    >
                      <circle
                        cx="72"
                        cy="72"
                        r="56"
                        stroke={reactorColors.b}
                        strokeWidth="1.5"
                        strokeDasharray="8 12"
                        strokeLinecap="round"
                        opacity="0.68"
                      />
                    </g>
                  </svg>

                  {/* Center Power Core */}
                  <div
                    className={`relative z-10 w-[94px] h-[94px] rounded-full flex flex-col items-center justify-center border transition-transform duration-200 group-hover:scale-[1.04] group-active:scale-[0.97] ${
                      T.isLight
                        ? 'bg-white/95 border-slate-200 shadow-lg'
                        : 'bg-[#0b1224]/95 border-white/15 shadow-[inset_0_1px_0_rgba(255,255,255,0.16),0_10px_28px_rgba(0,0,0,0.5)]'
                    }`}
                    style={{
                      boxShadow: `0 0 28px ${reactorColors.glow}`,
                    }}
                  >
                    <Power
                      className="w-7 h-7 transition-colors duration-300"
                      style={{ color: reactorColors.a }}
                    />
                    <span className={`mt-1 text-[11px] font-bold tracking-wide ${T.ink}`}>
                      {vpnState === 'connected'
                        ? '已安全连接'
                        : vpnState === 'connecting'
                        ? '正在锁定...'
                        : vpnState === 'reconnecting'
                        ? `重连 #${reconnectAttempts}`
                        : vpnState === 'kill_locked'
                        ? '已断网锁'
                        : '点击连接'}
                    </span>
                  </div>
                </button>

                <div className={`mt-3 text-sm font-bold tracking-tight ${T.ink}`}>
                  {vpnState === 'connected' &&
                    (bypassCN
                      ? '智能分流已生效（国内直连 · 海外走隧道）'
                      : '全局 TUN 已接管（0.0.0.0/0）')}
                  {vpnState === 'connecting' && 'WFP 预连接锁定并建立隧道中...'}
                  {vpnState === 'reconnecting' &&
                    `隧道不可用 · 断网锁定（自动重连第 ${reconnectAttempts} 次）`}
                  {vpnState === 'kill_locked' && '隧道已断开 — 全系统已断网锁定'}
                  {vpnState === 'disconnected' && '已停用（本地物理网卡直连）'}
                </div>

                <div className={`mt-1 text-[11.5px] font-mono flex items-center gap-1.5 ${T.inkMuted}`}>
                  <span>WFP 内核断网锁</span>
                  <span aria-hidden="true">·</span>
                  <span
                    className="font-semibold"
                    style={{ color: killSwitchLocked ? reactorColors.a : undefined }}
                  >
                    {vpnState === 'kill_locked'
                      ? '持久化阻断生效中'
                      : vpnState === 'reconnecting'
                      ? '全系统断网锁定中'
                      : killSwitchLocked
                      ? bypassCN
                        ? '已激活 · 海外零泄露'
                        : '已激活 · 全局零泄露'
                      : '未激活'}
                  </span>
                </div>
              </div>

              {/* Connect / Disconnect Action Row */}
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={handleConnect}
                  disabled={formLocked}
                  className={`px-3 py-2 text-xs font-bold rounded-xl transition-all disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap ${T.primaryBtn}`}
                >
                  {bypassCN ? '启用分流隧道' : '启用全局隧道'}
                </button>
                <button
                  type="button"
                  onClick={handleDisconnect}
                  disabled={!killSwitchLocked && !softwareEnabled}
                  className={`px-3 py-2 text-xs font-bold rounded-xl border transition-colors disabled:opacity-35 disabled:cursor-not-allowed whitespace-nowrap ${
                    T.isLight
                      ? 'bg-rose-50 text-rose-700 border-rose-200 hover:bg-rose-100'
                      : 'bg-rose-500/12 text-rose-300 border-rose-500/35 hover:bg-rose-500/20'
                  }`}
                >
                  断开并解锁
                </button>
              </div>

              {/* Throughput Metrics + HiDPI Smooth Dual-Wave Oscilloscope */}
              <div className={`rounded-xl border p-3 space-y-2.5 ${T.glassInset}`}>
                <div className="grid grid-cols-2 gap-3">
                  <div className="min-w-0">
                    <div className={`flex items-center gap-1 text-[11px] ${T.inkMuted}`}>
                      <ArrowDown className="w-3 h-3 shrink-0" style={{ color: T.rxColor }} />
                      <span>下载速率</span>
                    </div>
                    <div
                      className={`text-lg font-bold font-mono tabular-nums tracking-tight whitespace-nowrap ${T.ink}`}
                    >
                      {formatSpeed(rxBps)}
                    </div>
                    <div className={`text-[10.5px] font-mono tabular-nums ${T.inkFaint}`}>
                      累计 {formatBytes(totalRx)}
                    </div>
                  </div>
                  <div className="min-w-0">
                    <div className={`flex items-center gap-1 text-[11px] ${T.inkMuted}`}>
                      <ArrowUp className="w-3 h-3 shrink-0" style={{ color: T.txColor }} />
                      <span>上传速率</span>
                    </div>
                    <div
                      className={`text-lg font-bold font-mono tabular-nums tracking-tight whitespace-nowrap ${T.ink}`}
                    >
                      {formatSpeed(txBps)}
                    </div>
                    <div className={`text-[10.5px] font-mono tabular-nums ${T.inkFaint}`}>
                      累计 {formatBytes(totalTx)}
                    </div>
                  </div>
                </div>

                {/* Smooth Dual-Wave Canvas */}
                <div className="h-[68px] w-full rounded-lg overflow-hidden">
                  <canvas
                    ref={waveCanvasRef}
                    className="w-full h-full block"
                    aria-label="实时双曲线上下行流量示波器"
                  />
                </div>

                <div className={`text-[10.5px] font-mono truncate ${T.inkFaint}`}>
                  模式: {bypassCN ? '绕过中国大陆' : '全局隧道'} · 物理出口: Ethernet0 · 虚拟网卡: AegisTUN
                </div>
              </div>

              {/* Split-Tunnel Segmented Control + Tactile Switches */}
              <div className="space-y-2.5">
                <div className={`grid grid-cols-2 gap-1 p-1 rounded-xl border ${T.glassInset}`}>
                  <button
                    type="button"
                    onClick={() => handleToggleBypassCN(true)}
                    className={`px-2.5 py-1.5 text-xs font-semibold rounded-lg transition-all whitespace-nowrap ${
                      bypassCN
                        ? T.isLight
                          ? 'bg-slate-900 text-white shadow-xs'
                          : 'bg-white/15 text-white shadow-xs'
                        : T.inkMuted
                    }`}
                  >
                    绕过中国大陆
                  </button>
                  <button
                    type="button"
                    onClick={() => handleToggleBypassCN(false)}
                    className={`px-2.5 py-1.5 text-xs font-semibold rounded-lg transition-all whitespace-nowrap ${
                      !bypassCN
                        ? T.isLight
                          ? 'bg-slate-900 text-white shadow-xs'
                          : 'bg-white/15 text-white shadow-xs'
                        : T.inkMuted
                    }`}
                  >
                    全局代理
                  </button>
                </div>

                <div className={`rounded-xl border divide-y ${T.glassInset} ${T.borderSoft}`}>
                  <label className="px-3 py-2 flex items-center justify-between gap-2 text-xs cursor-pointer select-none">
                    <span className={`font-medium ${T.ink}`}>断线保持断网锁 · 自动重连</span>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={autoReconnect}
                      onClick={() => handleToggleAutoReconnect(!autoReconnect)}
                      className={`w-8 h-[18px] rounded-full relative transition-colors shrink-0 ${
                        autoReconnect
                          ? 'bg-emerald-500'
                          : T.isLight
                          ? 'bg-slate-300'
                          : 'bg-slate-700'
                      }`}
                    >
                      <span
                        className={`absolute top-[2px] w-3.5 h-3.5 rounded-full bg-white shadow-xs transition-transform ${
                          autoReconnect ? 'translate-x-[15px]' : 'translate-x-[2px]'
                        }`}
                      />
                    </button>
                  </label>

                  <label className="px-3 py-2 flex items-center justify-between gap-2 text-xs cursor-pointer select-none">
                    <span className={`font-medium ${T.ink}`}>允许局域网 / 远程控制直连</span>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={allowLanDirect}
                      onClick={() => {
                        const next = !allowLanDirect;
                        setAllowLanDirect(next);
                        appendEvent(
                          next
                            ? '已放行 RFC1918 局域网与远程运维（RDP/RustDesk/ToDesk）直连'
                            : '已收紧局域网直连，仅保留 127.0.0.1 与 DHCP'
                        );
                      }}
                      className={`w-8 h-[18px] rounded-full relative transition-colors shrink-0 ${
                        allowLanDirect
                          ? 'bg-emerald-500'
                          : T.isLight
                          ? 'bg-slate-300'
                          : 'bg-slate-700'
                      }`}
                    >
                      <span
                        className={`absolute top-[2px] w-3.5 h-3.5 rounded-full bg-white shadow-xs transition-transform ${
                          allowLanDirect ? 'translate-x-[15px]' : 'translate-x-[2px]'
                        }`}
                      />
                    </button>
                  </label>
                </div>
              </div>
            </div>

            {/* RIGHT COLUMN: Node Command Center */}
            <div
              className={`rounded-xl border backdrop-blur-xl p-4 flex flex-col gap-3 min-w-0 ${T.glass}`}
            >
              {/* Section Header + Import Actions */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-baseline gap-2.5 min-w-0">
                  <h3 className={`text-sm font-extrabold tracking-tight whitespace-nowrap ${T.ink}`}>
                    节点控制中心
                  </h3>
                  <span className={`text-[11.5px] font-mono tabular-nums whitespace-nowrap ${T.inkMuted}`}>
                    {profiles.length} 节点 · {reachableCount} 可达 · {backupIds.length} 备用
                  </span>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept=".json,.conf,.txt,.yaml,.yml"
                    onChange={handleFileChange}
                    className="hidden"
                  />
                  <button
                    type="button"
                    onClick={() => fileInputRef.current?.click()}
                    disabled={formLocked}
                    className={`inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-semibold rounded-lg border transition-colors disabled:opacity-40 whitespace-nowrap ${secondaryBtnClass}`}
                  >
                    <Upload className="w-3.5 h-3.5" />
                    <span>导入文件</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setShowImportDrawer((v) => !v);
                      setImportFeedback(null);
                    }}
                    disabled={formLocked}
                    className={`inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-semibold rounded-lg border transition-colors disabled:opacity-40 whitespace-nowrap ${secondaryBtnClass}`}
                  >
                    <ClipboardPaste className="w-3.5 h-3.5" />
                    <span>粘贴文本</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleExportProfilesJson}
                    disabled={profiles.length === 0}
                    className={`inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-semibold rounded-lg border transition-colors disabled:opacity-40 whitespace-nowrap ${secondaryBtnClass}`}
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>导出</span>
                  </button>
                </div>
              </div>

              {/* HTTPS Subscription Input */}
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void handleImportHttpsUrl(httpsUrlInput);
                }}
                className="flex items-center gap-2"
              >
                <div className="relative flex-1 min-w-0">
                  <Globe
                    className={`w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none ${T.inkFaint}`}
                  />
                  <input
                    type="url"
                    value={httpsUrlInput}
                    onChange={(e) => setHttpsUrlInput(e.target.value)}
                    disabled={formLocked || isFetchingUrl}
                    placeholder="输入 https:// 订阅或配置链接 (Clash / Base64 / JSON / WireGuard)..."
                    className={`w-full pl-8 pr-3 py-2 text-xs font-mono border rounded-xl focus:outline-none disabled:opacity-50 ${inputSurfaceClass}`}
                  />
                </div>
                <button
                  type="submit"
                  disabled={formLocked || isFetchingUrl || !httpsUrlInput.trim()}
                  className={`px-3.5 py-2 text-xs font-bold rounded-xl transition-all disabled:opacity-40 whitespace-nowrap shrink-0 ${T.primaryBtn}`}
                >
                  {isFetchingUrl ? '拉取中...' : '拉取 HTTPS'}
                </button>
              </form>

              {/* Collapsible Paste Drawer */}
              {showImportDrawer && (
                <div className={`p-3 rounded-xl border space-y-2.5 ${T.glassInset}`}>
                  <div className="flex flex-wrap items-center gap-1.5 text-xs">
                    <span className={T.inkMuted}>快速填充样例：</span>
                    {SAMPLE_IMPORTS.map((s) => (
                      <button
                        key={s.label}
                        type="button"
                        onClick={() => setImportText(s.payload)}
                        className={`px-2 py-1 text-[11px] font-semibold rounded-md border transition-colors whitespace-nowrap ${secondaryBtnClass}`}
                      >
                        {s.label}
                      </button>
                    ))}
                  </div>
                  <textarea
                    value={importText}
                    onChange={(e) => setImportText(e.target.value)}
                    rows={3}
                    placeholder="粘贴 https:// 链接、vless:// / ss:// 分享链接、WireGuard .conf、Clash YAML 或 sing-box JSON..."
                    className={`w-full p-2.5 text-xs font-mono border rounded-xl focus:outline-none ${inputSurfaceClass}`}
                  />
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={isFetchingUrl}
                      onClick={() => void runImport(importText, '剪贴板文本')}
                      className={`px-3.5 py-1.5 text-xs font-bold rounded-lg disabled:opacity-40 whitespace-nowrap ${T.primaryBtn}`}
                    >
                      解析并导入节点
                    </button>
                    <button
                      type="button"
                      onClick={() => setShowImportDrawer(false)}
                      className={`px-3 py-1.5 text-xs font-semibold rounded-lg border whitespace-nowrap ${secondaryBtnClass}`}
                    >
                      取消
                    </button>
                  </div>
                </div>
              )}

              {importFeedback && (
                <div
                  className={`text-xs px-3 py-2 rounded-xl border font-medium ${
                    importFeedback.type === 'ok'
                      ? T.isLight
                        ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                        : 'bg-emerald-500/12 border-emerald-400/35 text-emerald-300'
                      : T.isLight
                      ? 'bg-rose-50 border-rose-200 text-rose-700'
                      : 'bg-rose-500/12 border-rose-400/35 text-rose-300'
                  }`}
                >
                  {importFeedback.message}
                </div>
              )}

              {/* Saved Subscriptions */}
              {subscriptions.length > 0 && (
                <div className={`divide-y rounded-xl border ${T.glassInset} ${T.borderSoft}`}>
                  {subscriptions.map((sub) => (
                    <div
                      key={sub.id}
                      className="px-3 py-2 flex items-center justify-between gap-2 text-xs"
                    >
                      <div className="min-w-0">
                        <div className={`font-bold truncate ${T.ink}`}>HTTPS 订阅 · {sub.name}</div>
                        <div className={`font-mono text-[11px] truncate ${T.inkMuted}`}>
                          {sub.nodeCount} 个节点 · {sub.url}
                        </div>
                      </div>
                      <div className="flex items-center gap-1 shrink-0">
                        <button
                          type="button"
                          disabled={formLocked || isFetchingUrl}
                          onClick={() => void handleImportHttpsUrl(sub.url)}
                          className={`inline-flex items-center gap-1 px-2 py-1 text-[11px] font-semibold rounded-md border disabled:opacity-40 ${secondaryBtnClass}`}
                        >
                          <RefreshCw className="w-3 h-3" />
                          <span>刷新</span>
                        </button>
                        <button
                          type="button"
                          disabled={formLocked}
                          onClick={() => handleDeleteSubscription(sub)}
                          aria-label={`删除订阅 ${sub.name}`}
                          className="p-1.5 text-slate-400 hover:text-rose-400 disabled:opacity-30"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {/* Search + Speed Test + Filter Tabs */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="relative flex-1 min-w-[170px]">
                  <Search
                    className={`w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none ${T.inkFaint}`}
                  />
                  <input
                    type="text"
                    value={nodeSearch}
                    onChange={(e) => setNodeSearch(e.target.value)}
                    placeholder="搜索节点名称、地区或协议..."
                    className={`w-full pl-8 pr-3 py-1.5 text-xs border rounded-lg focus:outline-none ${inputSurfaceClass}`}
                  />
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    disabled={isProbingLatency || profiles.length === 0}
                    onClick={() => void probeAllNodeLatencies(profiles, true)}
                    className={`inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-semibold rounded-lg border disabled:opacity-40 whitespace-nowrap ${secondaryBtnClass}`}
                  >
                    <Activity className="w-3 h-3" />
                    <span>{isProbingLatency ? '测速中...' : '立即测速'}</span>
                  </button>
                  <button
                    type="button"
                    disabled={profiles.length < 2}
                    onClick={handleSortByLatency}
                    className={`inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-semibold rounded-lg border disabled:opacity-40 whitespace-nowrap ${secondaryBtnClass}`}
                  >
                    <ArrowUpDown className="w-3 h-3" />
                    <span>按延迟排序</span>
                  </button>
                </div>
              </div>

              {/* Filter Segmented Tabs + Auto Ping */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className={`inline-flex items-center p-0.5 rounded-lg border ${T.glassInset}`}>
                  {(
                    [
                      { key: 'all', label: `全部节点 (${profiles.length})` },
                      { key: 'backup', label: `已设备用 (${backupIds.length})` },
                      { key: 'fast', label: '低延迟 <150ms' },
                    ] as { key: NodeFilterTab; label: string }[]
                  ).map((tab) => (
                    <button
                      key={tab.key}
                      type="button"
                      onClick={() => setNodeFilterTab(tab.key)}
                      className={`px-2.5 py-1 text-[11px] font-semibold rounded-md transition-colors whitespace-nowrap ${
                        nodeFilterTab === tab.key
                          ? T.isLight
                            ? 'bg-slate-900 text-white'
                            : 'bg-white/15 text-white'
                          : T.inkMuted
                      }`}
                    >
                      {tab.label}
                    </button>
                  ))}
                </div>

                <label className={`flex items-center gap-1.5 text-[11px] cursor-pointer select-none ${T.inkMuted}`}>
                  <input
                    type="checkbox"
                    checked={autoPing}
                    onChange={(e) => setAutoPing(e.target.checked)}
                    className="w-3.5 h-3.5 accent-emerald-500 rounded"
                  />
                  <span>30s 自动测速</span>
                </label>
              </div>

              {/* Node List */}
              <div className="space-y-1.5 max-h-[270px] overflow-y-auto pr-0.5 flex-1">
                {profiles.length === 0 ? (
                  <div className={`px-4 py-8 text-center text-xs rounded-xl border ${T.glassInset} ${T.inkMuted}`}>
                    暂无已保存节点，请在上方输入 https:// 订阅链接或导入本地配置文件。
                  </div>
                ) : filteredProfiles.length === 0 ? (
                  <div className={`px-4 py-8 text-center text-xs rounded-xl border ${T.glassInset} ${T.inkMuted}`}>
                    当前筛选条件下暂无匹配节点。
                  </div>
                ) : (
                  filteredProfiles.map((p) => {
                    const isActive = p.id === selectedId;
                    const isBackup = backupIds.includes(p.id);
                    const lat = latencies[p.id];
                    let latText = '测速中...';
                    let latClass = T.inkFaint;
                    if (lat) {
                      if (lat.status === 'blocked') {
                        latText = '已锁';
                        latClass = T.inkFaint;
                      } else if (lat.status === 'timeout' || lat.latencyMs < 0) {
                        latText = '超时';
                        latClass = 'text-rose-400';
                      } else {
                        latText = `${lat.latencyMs} ms`;
                        latClass =
                          lat.latencyMs < 120
                            ? T.isLight
                              ? 'text-emerald-600'
                              : 'text-emerald-400'
                            : lat.latencyMs < 260
                            ? 'text-amber-400'
                            : 'text-rose-400';
                      }
                    }

                    return (
                      <div
                        key={p.id}
                        onClick={() => handleSelectOrHotSwitchProfile(p)}
                        className={`px-3 py-2.5 rounded-xl border flex flex-col sm:flex-row sm:items-center justify-between gap-2 sm:gap-2.5 text-xs transition-all ${
                          vpnState === 'connecting' ? 'cursor-wait opacity-70' : 'cursor-pointer'
                        } ${isActive ? T.activeNode : T.idleNode}`}
                      >
                        <div className="flex items-start sm:items-center gap-2.5 min-w-0 flex-1">
                          <span
                            className={`mt-0.5 sm:mt-0 w-4 h-4 rounded-full border flex items-center justify-center shrink-0 transition-colors ${
                              isActive
                                ? 'bg-emerald-500 border-emerald-400 text-slate-950'
                                : T.isLight
                                ? 'border-slate-300 text-transparent'
                                : 'border-slate-600 text-transparent'
                            }`}
                          >
                            <Check className="w-2.5 h-2.5 stroke-[3]" />
                          </span>
                          <div className="min-w-0 flex-1">
                            <div className={`font-bold sm:truncate break-words ${T.ink}`}>{p.name}</div>
                            <div className={`text-[11px] font-mono truncate ${T.inkMuted}`}>
                              {p.protocol.toUpperCase()} · {p.server}:{p.serverPort}
                              {isBackup ? ' · 备用池' : ''}
                            </div>
                          </div>
                        </div>

                        <div className="flex items-center justify-between sm:justify-end gap-2 pl-6 sm:pl-0 shrink-0">
                          <SignalBars latency={lat} isLight={T.isLight} />
                          <span
                            className={`font-mono tabular-nums font-bold min-w-[50px] text-right ${latClass}`}
                          >
                            {latText}
                          </span>
                          <button
                            type="button"
                            onClick={(ev) => {
                              ev.stopPropagation();
                              toggleBackupNode(p.id);
                            }}
                            title={isBackup ? '移出备用节点' : '设为故障转移备用节点'}
                            aria-label={isBackup ? `移出备用 ${p.name}` : `设为备用 ${p.name}`}
                            className={`p-1.5 rounded-md transition-colors ${
                              isBackup
                                ? 'text-amber-400 hover:text-amber-300'
                                : `${T.inkFaint} hover:text-amber-400`
                            }`}
                          >
                            <Star className={`w-3.5 h-3.5 ${isBackup ? 'fill-amber-400' : ''}`} />
                          </button>
                          <button
                            type="button"
                            disabled={formLocked}
                            onClick={(ev) => {
                              ev.stopPropagation();
                              handleDeleteProfile(p.id);
                            }}
                            aria-label={`删除 ${p.name}`}
                            className={`p-1.5 hover:text-rose-400 disabled:opacity-30 shrink-0 ${T.inkFaint}`}
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>

              {/* Collapsible Node Parameters */}
              <div className={`pt-2.5 border-t ${T.borderSoft}`}>
                <button
                  type="button"
                  onClick={() => setShowAdvancedParams((v) => !v)}
                  className="w-full flex items-center justify-between gap-2 text-left"
                >
                  <div className="min-w-0">
                    <div className={`text-xs font-bold ${T.ink}`}>当前节点参数（自动匹配协议）</div>
                    <div className={`text-[11px] font-mono truncate mt-0.5 ${T.inkMuted}`}>
                      {selectedProfile?.name || '手动节点'} · {effectiveProtocol.toUpperCase()} ·{' '}
                      {server || '未填写'}:{port || '443'}
                    </div>
                  </div>
                  <span
                    className={`inline-flex items-center gap-1 text-xs font-semibold whitespace-nowrap shrink-0 ${T.inkMuted}`}
                  >
                    <span>{showAdvancedParams ? '收起' : '编辑参数'}</span>
                    {showAdvancedParams ? (
                      <ChevronUp className="w-4 h-4" />
                    ) : (
                      <ChevronDown className="w-4 h-4" />
                    )}
                  </span>
                </button>

                {showAdvancedParams && (
                  <div className={`mt-3 pt-3 border-t grid grid-cols-1 sm:grid-cols-2 gap-2.5 ${T.borderSoft}`}>
                    <div>
                      <label className={`block text-[11px] font-semibold mb-1 ${T.inkMuted}`}>
                        隧道协议（当前：{effectiveProtocol.toUpperCase()}）
                      </label>
                      <select
                        value={protocolMode}
                        onChange={(e) => setProtocolMode(e.target.value as 'auto' | VpnProtocol)}
                        disabled={formLocked}
                        className={`w-full px-2.5 py-1.5 text-xs border rounded-lg focus:outline-none ${inputSurfaceClass}`}
                      >
                        <option value="auto">自动匹配（根据节点）</option>
                        <option value="vless">手动：VLESS + TLS</option>
                        <option value="vmess">手动：VMess</option>
                        <option value="trojan">手动：Trojan</option>
                        <option value="hysteria2">手动：Hysteria2 (UDP)</option>
                        <option value="tuic">手动：TUIC (UDP)</option>
                        <option value="shadowsocks">手动：Shadowsocks</option>
                        <option value="wireguard">手动：WireGuard</option>
                      </select>
                    </div>
                    <div>
                      <label className={`block text-[11px] font-semibold mb-1 ${T.inkMuted}`}>
                        隧道内加密 DNS
                      </label>
                      <input
                        value={remoteDns}
                        onChange={(e) => setRemoteDns(e.target.value)}
                        disabled={formLocked}
                        className={`w-full px-2.5 py-1.5 text-xs font-mono border rounded-lg focus:outline-none ${inputSurfaceClass}`}
                      />
                    </div>
                    <div>
                      <label className={`block text-[11px] font-semibold mb-1 ${T.inkMuted}`}>
                        服务器地址
                      </label>
                      <input
                        value={server}
                        onChange={(e) => setServer(e.target.value)}
                        disabled={formLocked}
                        className={`w-full px-2.5 py-1.5 text-xs font-mono border rounded-lg focus:outline-none ${inputSurfaceClass}`}
                      />
                    </div>
                    <div>
                      <label className={`block text-[11px] font-semibold mb-1 ${T.inkMuted}`}>
                        端口
                      </label>
                      <input
                        value={port}
                        onChange={(e) => setPort(e.target.value)}
                        disabled={formLocked}
                        className={`w-full px-2.5 py-1.5 text-xs font-mono border rounded-lg focus:outline-none ${inputSurfaceClass}`}
                      />
                    </div>

                    {(effectiveProtocol === 'vless' ||
                      effectiveProtocol === 'vmess' ||
                      effectiveProtocol === 'tuic') && (
                      <>
                        <div>
                          <label className={`block text-[11px] font-semibold mb-1 ${T.inkMuted}`}>
                            UUID
                          </label>
                          <input
                            value={uuid}
                            onChange={(e) => setUuid(e.target.value)}
                            disabled={formLocked}
                            className={`w-full px-2.5 py-1.5 text-xs font-mono border rounded-lg focus:outline-none ${inputSurfaceClass}`}
                          />
                        </div>
                        <div>
                          <label className={`block text-[11px] font-semibold mb-1 ${T.inkMuted}`}>
                            TLS SNI
                          </label>
                          <input
                            value={sni}
                            onChange={(e) => setSni(e.target.value)}
                            disabled={formLocked}
                            className={`w-full px-2.5 py-1.5 text-xs font-mono border rounded-lg focus:outline-none ${inputSurfaceClass}`}
                          />
                        </div>
                      </>
                    )}

                    {(effectiveProtocol === 'trojan' || effectiveProtocol === 'hysteria2') && (
                      <>
                        <div>
                          <label className={`block text-[11px] font-semibold mb-1 ${T.inkMuted}`}>
                            Auth 密码
                          </label>
                          <input
                            type="password"
                            value={password}
                            onChange={(e) => setPassword(e.target.value)}
                            disabled={formLocked}
                            className={`w-full px-2.5 py-1.5 text-xs font-mono border rounded-lg focus:outline-none ${inputSurfaceClass}`}
                          />
                        </div>
                        <div>
                          <label className={`block text-[11px] font-semibold mb-1 ${T.inkMuted}`}>
                            TLS SNI
                          </label>
                          <input
                            value={sni}
                            onChange={(e) => setSni(e.target.value)}
                            disabled={formLocked}
                            className={`w-full px-2.5 py-1.5 text-xs font-mono border rounded-lg focus:outline-none ${inputSurfaceClass}`}
                          />
                        </div>
                      </>
                    )}

                    {effectiveProtocol === 'shadowsocks' && (
                      <>
                        <div>
                          <label className={`block text-[11px] font-semibold mb-1 ${T.inkMuted}`}>
                            加密套件
                          </label>
                          <input
                            value={method}
                            onChange={(e) => setMethod(e.target.value)}
                            disabled={formLocked}
                            className={`w-full px-2.5 py-1.5 text-xs font-mono border rounded-lg focus:outline-none ${inputSurfaceClass}`}
                          />
                        </div>
                        <div>
                          <label className={`block text-[11px] font-semibold mb-1 ${T.inkMuted}`}>
                            密码 / PSK
                          </label>
                          <input
                            type="password"
                            value={password}
                            onChange={(e) => setPassword(e.target.value)}
                            disabled={formLocked}
                            className={`w-full px-2.5 py-1.5 text-xs font-mono border rounded-lg focus:outline-none ${inputSurfaceClass}`}
                          />
                        </div>
                      </>
                    )}

                    {effectiveProtocol === 'wireguard' && (
                      <>
                        <div>
                          <label className={`block text-[11px] font-semibold mb-1 ${T.inkMuted}`}>
                            PrivateKey
                          </label>
                          <input
                            type="password"
                            value={wgPrivateKey}
                            onChange={(e) => setWgPrivateKey(e.target.value)}
                            disabled={formLocked}
                            className={`w-full px-2.5 py-1.5 text-xs font-mono border rounded-lg focus:outline-none ${inputSurfaceClass}`}
                          />
                        </div>
                        <div>
                          <label className={`block text-[11px] font-semibold mb-1 ${T.inkMuted}`}>
                            Peer PublicKey
                          </label>
                          <input
                            value={wgPeerPublicKey}
                            onChange={(e) => setWgPeerPublicKey(e.target.value)}
                            disabled={formLocked}
                            className={`w-full px-2.5 py-1.5 text-xs font-mono border rounded-lg focus:outline-none ${inputSurfaceClass}`}
                          />
                        </div>
                        <div>
                          <label className={`block text-[11px] font-semibold mb-1 ${T.inkMuted}`}>
                            接口内网 IPv4
                          </label>
                          <input
                            value={wgLocalAddress}
                            onChange={(e) => setWgLocalAddress(e.target.value)}
                            disabled={formLocked}
                            className={`w-full px-2.5 py-1.5 text-xs font-mono border rounded-lg focus:outline-none ${inputSurfaceClass}`}
                          />
                        </div>
                        <div>
                          <label className={`block text-[11px] font-semibold mb-1 ${T.inkMuted}`}>
                            PresharedKey（可选）
                          </label>
                          <input
                            type="password"
                            value={wgPresharedKey}
                            onChange={(e) => setWgPresharedKey(e.target.value)}
                            disabled={formLocked}
                            className={`w-full px-2.5 py-1.5 text-xs font-mono border rounded-lg focus:outline-none ${inputSurfaceClass}`}
                          />
                        </div>
                      </>
                    )}
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* =====================================================================
          2. FAULT INJECTION & KERNEL EVENT TERMINAL STRIP
         ===================================================================== */}
      <section ref={auditSectionRef} className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
        <div className="lg:col-span-6 bg-white border border-slate-200/90 rounded-xl shadow-2xs p-5 flex flex-col justify-between gap-4">
          <div className="space-y-3">
            <div>
              <h3 className="text-sm font-bold text-slate-900">断网锁与自动重连故障演练</h3>
              <p className="text-xs text-slate-500 mt-1 leading-relaxed">
                先在上方点击护盾核心建立连接，再触发以下故障按钮，即可实时观察极光驾驶舱切换为红色警戒态与自动重连行为。
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <button
                type="button"
                onClick={handleFaultDrop}
                disabled={vpnState !== 'connected'}
                className="flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-semibold text-amber-800 bg-amber-50/90 border border-amber-200 rounded-lg hover:bg-amber-100 disabled:opacity-40 disabled:cursor-not-allowed transition-colors whitespace-nowrap"
              >
                <Unplug className="w-3.5 h-3.5 shrink-0" />
                <span>模拟隧道断连</span>
              </button>
              <button
                type="button"
                onClick={handleRestoreTunnel}
                disabled={
                  vpnState !== 'reconnecting' && !(vpnState === 'kill_locked' && tunnelOutageSimulated)
                }
                className="flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-semibold text-emerald-800 bg-emerald-50/90 border border-emerald-200 rounded-lg hover:bg-emerald-100 disabled:opacity-40 disabled:cursor-not-allowed transition-colors whitespace-nowrap"
              >
                <Wifi className="w-3.5 h-3.5 shrink-0" />
                <span>模拟恢复可用</span>
              </button>
              <button
                type="button"
                onClick={handleSimulateKillProcess}
                disabled={vpnState !== 'connected' && vpnState !== 'reconnecting'}
                className="flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-semibold text-rose-800 bg-rose-50/90 border border-rose-200 rounded-lg hover:bg-rose-100 disabled:opacity-40 disabled:cursor-not-allowed transition-colors whitespace-nowrap"
              >
                <Skull className="w-3.5 h-3.5 shrink-0" />
                <span>模拟强杀进程</span>
              </button>
            </div>
          </div>

          <div className="pt-3 border-t border-slate-200/80 text-xs divide-y divide-slate-100">
            <div className="py-1.5 flex justify-between items-baseline gap-3">
              <span className="text-slate-500">防直连泄露保护（WFP）</span>
              <span
                className={`font-mono font-semibold ${
                  vpnState === 'connected'
                    ? 'text-emerald-700'
                    : vpnState === 'kill_locked' || vpnState === 'reconnecting'
                    ? 'text-rose-700'
                    : killSwitchLocked
                    ? 'text-amber-700'
                    : 'text-slate-500'
                }`}
              >
                {vpnState === 'connected'
                  ? '已开启（禁止绕过隧道）'
                  : vpnState === 'kill_locked' || vpnState === 'reconnecting'
                  ? '全系统断网锁定中'
                  : killSwitchLocked
                  ? '预连接锁定中'
                  : '未开启（本地直连）'}
              </span>
            </div>
            <div className="py-1.5 flex justify-between items-baseline gap-3">
              <span className="text-slate-500">防 IPv6 泄露保护</span>
              <span
                className={`font-mono font-semibold ${
                  killSwitchLocked ? 'text-emerald-700' : 'text-slate-500'
                }`}
              >
                {killSwitchLocked ? '已拦截原生 IPv6 出站' : '系统默认'}
              </span>
            </div>
            <div className="pt-1.5 flex justify-between items-baseline gap-3">
              <span className="text-slate-500">分流与 DNS 策略</span>
              <span className="font-mono font-semibold text-slate-700">
                {vpnState === 'connected'
                  ? bypassCN
                    ? '国内直连 · 海外 1.1.1.1/8.8.8.8 DoH'
                    : '全局隧道 · 1.1.1.1/8.8.8.8 DoH'
                  : '等待启用'}
              </span>
            </div>
          </div>
        </div>

        <div className="lg:col-span-6 bg-[#060b16] border border-slate-800 rounded-xl shadow-xs p-5 flex flex-col">
          <div className="flex items-center justify-between gap-2 mb-3">
            <div className="flex items-center gap-2">
              <Terminal className="w-4 h-4 text-emerald-400" />
              <h3 className="text-sm font-bold text-slate-100">内核时序诊断终端</h3>
            </div>
            <span className="text-[11px] font-mono tabular-nums text-slate-400">
              最近 {events.length} 条
            </span>
          </div>
          <div className="space-y-1.5 font-mono text-[11.5px] max-h-52 overflow-y-auto pr-1 flex-1">
            {events.map((line, i) => {
              const tone = line.includes('[ERR]')
                ? 'text-rose-400'
                : line.includes('[WARN]')
                ? 'text-amber-300'
                : 'text-emerald-300/90';
              return (
                <div
                  key={i}
                  className={`pb-1.5 border-b border-slate-800/80 last:border-b-0 last:pb-0 leading-relaxed ${tone}`}
                >
                  {line}
                </div>
              );
            })}
          </div>
        </div>
      </section>
    </div>
  );
}
