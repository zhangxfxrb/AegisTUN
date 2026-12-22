import crypto from 'node:crypto';
import dgram from 'node:dgram';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import express from 'express';
import { createServer as createViteServer } from 'vite';

const PORT = 3000;
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MB
const MAX_REDIRECTS = 3;
const FETCH_TIMEOUT_MS = 10_000;

function isPrivateOrRestrictedIPv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a >= 224) return true; // multicast & reserved
  return false;
}

function isPrivateOrRestrictedIP(rawIp: string): boolean {
  const ip = rawIp.toLowerCase();
  if (net.isIPv4(ip)) {
    return isPrivateOrRestrictedIPv4(ip);
  }
  if (net.isIPv6(ip)) {
    if (ip === '::' || ip === '::1') return true;
    if (ip.startsWith('::ffff:')) {
      const mapped = ip.slice(7);
      if (net.isIPv4(mapped)) return isPrivateOrRestrictedIPv4(mapped);
      return true;
    }
    if (ip.startsWith('fc') || ip.startsWith('fd')) return true; // fc00::/7 ULA
    if (ip.startsWith('fe8') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb')) {
      return true; // fe80::/10 link-local
    }
    if (ip.startsWith('ff')) return true; // multicast
    return false;
  }
  return true;
}

interface ResolvedPublicTarget {
  url: URL;
  pinnedIp: string;
  family: 4 | 6;
}

async function validateAndResolvePublicHttpsUrl(rawUrl: string): Promise<ResolvedPublicTarget> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error('无效的 HTTPS 链接格式');
  }

  if (parsed.protocol !== 'https:') {
    throw new Error('仅支持导入 https:// 加密链接');
  }
  if (!parsed.hostname) {
    throw new Error('HTTPS 链接缺少主机名');
  }
  if (parsed.username || parsed.password) {
    throw new Error('HTTPS 链接不允许包含内嵌认证凭据');
  }
  const hostLower = parsed.hostname.toLowerCase();
  const bareHost = hostLower.startsWith('[') && hostLower.endsWith(']') ? hostLower.slice(1, -1) : hostLower;
  if (bareHost === 'localhost' || bareHost.endsWith('.local') || bareHost.endsWith('.internal')) {
    throw new Error('拒绝访问本机或内网域名');
  }

  const ipVer = net.isIP(bareHost);
  if (ipVer === 4 || ipVer === 6) {
    if (isPrivateOrRestrictedIP(bareHost)) {
      throw new Error('拒绝访问内网、回环或保留 IP 地址');
    }
    return { url: parsed, pinnedIp: bareHost, family: ipVer };
  }

  const records = await dns.lookup(bareHost, { all: true });
  if (!records.length) {
    throw new Error('无法解析目标主机域名');
  }
  for (const rec of records) {
    if (isPrivateOrRestrictedIP(rec.address)) {
      throw new Error('目标域名解析到了受限的内网或回环地址');
    }
  }
  const chosen = records.find((r) => r.family === 4) || records[0];
  return {
    url: parsed,
    pinnedIp: chosen.address,
    family: chosen.family === 6 ? 6 : 4,
  };
}

function httpsGetPinned(
  target: ResolvedPublicTarget
): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: Buffer }> {
  return new Promise((resolve, reject) => {
    const bareHost = target.url.hostname.replace(/^\[|\]$/g, '');
    const req = https.request(
      {
        protocol: 'https:',
        hostname: bareHost,
        port: target.url.port ? Number(target.url.port) : 443,
        path: `${target.url.pathname}${target.url.search}`,
        method: 'GET',
        servername: net.isIP(bareHost) ? undefined : bareHost,
        timeout: FETCH_TIMEOUT_MS,
        headers: {
          Host: target.url.host,
          'User-Agent': 'clash-verge/v2.4.7 clash.meta',
          Accept: 'application/yaml, text/yaml, application/json, text/plain, */*',
        },
        lookup: (_hostname, options, cb) => {
          if (typeof options === 'object' && options !== null && options.all) {
            cb(null, [{ address: target.pinnedIp, family: target.family }]);
          } else {
            cb(null, target.pinnedIp, target.family);
          }
        },
      },
      (res) => {
        const status = res.statusCode ?? 0;
        const contentLength = Number(res.headers['content-length'] || 0);
        if (contentLength > MAX_RESPONSE_BYTES) {
          res.destroy();
          reject(new Error('远程配置文件超过 2MB 大小限制'));
          return;
        }
        const chunks: Buffer[] = [];
        let total = 0;
        res.on('data', (chunk: Buffer) => {
          total += chunk.byteLength;
          if (total > MAX_RESPONSE_BYTES) {
            res.destroy();
            reject(new Error('远程配置文件超过 2MB 大小限制'));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          resolve({
            status,
            headers: res.headers,
            body: Buffer.concat(chunks),
          });
        });
        res.on('error', reject);
      }
    );
    req.on('timeout', () => {
      req.destroy(new Error('拉取远程 HTTPS 链接超时'));
    });
    req.on('error', reject);
    req.end();
  });
}

async function fetchPublicHttpsText(initialUrl: string): Promise<{ text: string; finalUrl: string; filename?: string }> {
  let current = await validateAndResolvePublicHttpsUrl(initialUrl);

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const resp = await httpsGetPinned(current);

    if (resp.status >= 300 && resp.status < 400) {
      const rawLoc = resp.headers['location'];
      const location = Array.isArray(rawLoc) ? rawLoc[0] : rawLoc;
      if (!location) {
        throw new Error(`HTTP ${resp.status} 重定向缺少 Location`);
      }
      if (hop === MAX_REDIRECTS) {
        throw new Error('HTTPS 重定向次数超过上限');
      }
      const nextUrl = new URL(location, current.url).toString();
      current = await validateAndResolvePublicHttpsUrl(nextUrl);
      continue;
    }

    if (resp.status < 200 || resp.status >= 300) {
      throw new Error(`远程服务器返回错误状态：HTTP ${resp.status}`);
    }

    const rawDisp = resp.headers['content-disposition'];
    const disp = Array.isArray(rawDisp) ? rawDisp[0] || '' : rawDisp || '';
    const match = disp.match(/filename\*?=(?:UTF-8'')?["']?([^"';]+)["']?/i);
    let filename: string | undefined;
    if (match) {
      try {
        filename = decodeURIComponent(match[1].trim());
      } catch {
        filename = match[1].trim();
      }
    }

    return {
      text: resp.body.toString('utf-8'),
      finalUrl: current.url.toString(),
      filename,
    };
  }

  throw new Error('HTTPS 拉取失败');
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '512kb' }));

  app.post('/api/fetch-https', async (req, res) => {
    const rawUrl = typeof req.body?.url === 'string' ? req.body.url : '';
    if (!rawUrl.trim()) {
      res.status(400).json({ error: '请输入要导入的 https:// 链接' });
      return;
    }
    try {
      const result = await fetchPublicHttpsText(rawUrl);
      res.json(result);
    } catch (err) {
      const message = err instanceof Error ? err.message : '拉取 HTTPS 链接失败';
      res.status(400).json({ error: message });
    }
  });

  const isDocExampleIPv4 = (host: string): boolean =>
    host.startsWith('203.0.113.') || host.startsWith('198.51.100.') || host.startsWith('192.0.2.');

  const resolvePublicIPv4List = async (host: string): Promise<string[]> => {
    const cleanHost = host.trim();
    if (!cleanHost) return [];
    if (net.isIP(cleanHost)) {
      if (net.isIPv4(cleanHost) && !isPrivateOrRestrictedIP(cleanHost)) {
        return [cleanHost];
      }
      return [];
    }
    const lower = cleanHost.toLowerCase();
    if (lower === 'localhost' || lower.endsWith('.local') || lower.endsWith('.internal')) {
      return [];
    }
    try {
      const records = await dns.lookup(lower, { family: 4, all: true });
      const unique = Array.from(
        new Set(
          records
            .map((r) => r.address)
            .filter((addr) => net.isIPv4(addr) && !isPrivateOrRestrictedIP(addr))
        )
      ).sort(); // 固定排序，防止 DNS 轮询在不同 IP 间随机跳动
      return unique.slice(0, 4);
    } catch {
      return [];
    }
  };

  const singleTcpAttemptMs = (ip: string, port: number, timeoutMs: number): Promise<number | null> =>
    new Promise((resolve) => {
      const start = Date.now();
      const sock = net.createConnection({ host: ip, port, family: 4 });
      let settled = false;
      const done = (val: number | null) => {
        if (settled) return;
        settled = true;
        if (val !== null) {
          sock.end();
        }
        sock.destroy();
        resolve(val);
      };
      sock.setTimeout(timeoutMs);
      sock.once('connect', () => done(Math.max(1, Date.now() - start)));
      sock.once('timeout', () => done(null));
      sock.once('error', () => done(null));
    });

  const sleepMs = (ms: number) => new Promise((r) => setTimeout(r, ms));

  // RFC 9000 QUIC Version Negotiation 探测：向 Hysteria2 / TUIC 等纯 UDP 节点发送 1200 字节保留版本 QUIC Initial，
  // 服务端会立即回复 Version Negotiation UDP 包，从而在不依赖 ICMP/TCP 的情况下精准测出真实 UDP 延迟。
  const singleQuicUdpAttemptMs = (ip: string, port: number, timeoutMs: number): Promise<number | null> =>
    new Promise((resolve) => {
      const pkt = Buffer.alloc(1200);
      pkt[0] = 0xc0; // Long Header + Fixed Bit
      pkt[1] = 0x0a;
      pkt[2] = 0x0a;
      pkt[3] = 0x0a;
      pkt[4] = 0x0a; // Reserved GREASE QUIC version -> triggers immediate Version Negotiation
      pkt[5] = 0x08; // DCID len = 8
      crypto.randomBytes(8).copy(pkt, 6);
      pkt[14] = 0x08; // SCID len = 8
      crypto.randomBytes(8).copy(pkt, 15);

      const sock = dgram.createSocket('udp4');
      let settled = false;
      const done = (val: number | null) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try {
          sock.close();
        } catch {
          // ignore close errors
        }
        resolve(val);
      };
      const timer = setTimeout(() => done(null), timeoutMs);
      const start = Date.now();
      sock.once('message', () => done(Math.max(1, Date.now() - start)));
      sock.once('error', () => done(null));
      sock.send(pkt, port, ip, (err) => {
        if (err) done(null);
      });
    });

  const probeEndpointStable = async (
    protocol: string,
    host: string,
    port: number,
    dnsCache: Map<string, string[]>
  ): Promise<{ latencyMs: number; status: 'ok' | 'timeout' }> => {
    const cleanHost = host.trim();
    if (!cleanHost || !Number.isInteger(port) || port < 1 || port > 65535) {
      return { latencyMs: -1, status: 'timeout' };
    }
    if (isDocExampleIPv4(cleanHost)) {
      let hash = 0;
      for (let i = 0; i < cleanHost.length; i++) hash = (hash * 31 + cleanHost.charCodeAt(i)) % 97;
      const jitter = Math.floor(Math.random() * 6) - 3;
      return { latencyMs: Math.max(18, 34 + (hash % 85) + jitter), status: 'ok' };
    }

    const cacheKey = cleanHost.toLowerCase();
    let ips = dnsCache.get(cacheKey);
    if (!ips) {
      ips = await resolvePublicIPv4List(cleanHost);
      dnsCache.set(cacheKey, ips);
    }
    if (!ips.length) {
      return { latencyMs: -1, status: 'timeout' };
    }

    const proto = protocol.toLowerCase();
    if (proto === 'hysteria2' || proto === 'hy2' || proto === 'tuic') {
      const q1 = await singleQuicUdpAttemptMs(ips[0], port, 2000);
      if (q1 !== null) {
        return { latencyMs: q1, status: 'ok' };
      }
      await sleepMs(120);
      const q2 = await singleQuicUdpAttemptMs(ips.length > 1 ? ips[1] : ips[0], port, 2000);
      if (q2 !== null) {
        return { latencyMs: q2, status: 'ok' };
      }
      // 部分节点可能同端口开启 TCP 或带混淆，兜底测一次 TCP
      const tcpFallback = await singleTcpAttemptMs(ips[0], port, 1800);
      if (tcpFallback !== null) {
        return { latencyMs: tcpFallback, status: 'ok' };
      }
      return { latencyMs: -1, status: 'timeout' };
    }

    // TCP 节点：首次探测（2200ms）；若单次丢包或遇多 IP 节点，自动间隔 150ms 重试/切换备用 IPv4（2400ms）
    const first = await singleTcpAttemptMs(ips[0], port, 2200);
    if (first !== null) {
      return { latencyMs: first, status: 'ok' };
    }

    await sleepMs(150);
    const secondIp = ips.length > 1 ? ips[1] : ips[0];
    const second = await singleTcpAttemptMs(secondIp, port, 2400);
    if (second !== null) {
      return { latencyMs: second, status: 'ok' };
    }

    return { latencyMs: -1, status: 'timeout' };
  };

  app.post('/api/probe-nodes', async (req, res) => {
    const rawNodes = Array.isArray(req.body?.nodes) ? req.body.nodes : [];
    const nodes = rawNodes.slice(0, 120) as { id?: string; server?: string; port?: number; protocol?: string }[];
    const results: Record<string, { latencyMs: number; status: 'ok' | 'timeout'; updatedAt: number }> = {};

    // 1. 去重并发解析所有唯一域名的全部 IPv4
    const dnsCache = new Map<string, string[]>();
    const uniqueHosts = Array.from(
      new Set(
        nodes
          .map((n) => (typeof n?.server === 'string' ? n.server.trim() : ''))
          .filter((h) => h && !isDocExampleIPv4(h))
      )
    );
    await Promise.all(
      uniqueHosts.map(async (h) => {
        dnsCache.set(h.toLowerCase(), await resolvePublicIPv4List(h));
      })
    );

    // 2. 按 protocol|host:port 精确去重，同一地址端口只测一次
    const endpointToIds = new Map<string, { protocol: string; host: string; port: number; ids: string[] }>();
    for (const item of nodes) {
      if (!item?.id || typeof item.server !== 'string') continue;
      const protocol = typeof item.protocol === 'string' ? item.protocol.trim().toLowerCase() : 'tcp';
      const host = item.server.trim();
      const port = Number(item.port) || 443;
      const epKey = `${protocol}|${host.toLowerCase()}:${port}`;
      const existing = endpointToIds.get(epKey);
      if (existing) {
        existing.ids.push(item.id);
      } else {
        endpointToIds.set(epKey, { protocol, host, port, ids: [item.id] });
      }
    }

    // 3. 按目标 IP 分组：每个 IP 最多 3 并发（轻度 40ms 错峰启动，既防限流又不会因死端口串行卡死），全局最多 12 并发
    const hostGroups = new Map<string, { protocol: string; host: string; port: number; ids: string[] }[]>();
    for (const ep of endpointToIds.values()) {
      const ips = dnsCache.get(ep.host.toLowerCase());
      const groupKey = ips && ips.length > 0 ? ips[0] : ep.host.toLowerCase();
      const list = hostGroups.get(groupKey) || [];
      list.push(ep);
      hostGroups.set(groupKey, list);
    }

    let globalActive = 0;
    const globalWaiters: (() => void)[] = [];
    const acquireGlobal = async () => {
      if (globalActive < 12) {
        globalActive++;
        return;
      }
      await new Promise<void>((resolve) => globalWaiters.push(resolve));
      globalActive++;
    };
    const releaseGlobal = () => {
      globalActive--;
      const next = globalWaiters.shift();
      if (next) next();
    };

    const runGroup = async (group: { protocol: string; host: string; port: number; ids: string[] }[]) => {
      const perHostConc = Math.min(3, group.length);
      let idx = 0;
      const worker = async (workerSlot: number) => {
        if (workerSlot > 0) await sleepMs(workerSlot * 40);
        while (idx < group.length) {
          const ep = group[idx++];
          await acquireGlobal();
          try {
            const r = await probeEndpointStable(ep.protocol, ep.host, ep.port, dnsCache);
            const now = Date.now();
            for (const id of ep.ids) {
              results[id] = { ...r, updatedAt: now };
            }
          } finally {
            releaseGlobal();
          }
        }
      };
      await Promise.all(Array.from({ length: perHostConc }, (_, slot) => worker(slot)));
    };

    await Promise.all(Array.from(hostGroups.values()).map((g) => runGroup(g)));
    res.json({ latencies: results });
  });

  const DOWNLOAD_CHUNK_SIZE = 1024 * 1024; // 1 MB per chunk
  const downloadMetaCache = new Map<
    string,
    { filePath: string; size: number; mtimeMs: number; sha256: string; totalChunks: number }
  >();

  const getDownloadMeta = (filename: string) => {
    const candidates = [
      path.resolve(import.meta.dirname, 'public', 'downloads', filename),
      path.resolve(import.meta.dirname, 'dist', 'downloads', filename),
    ];
    const filePath = candidates.find((p) => fs.existsSync(p));
    if (!filePath) return null;
    const stat = fs.statSync(filePath);
    const cached = downloadMetaCache.get(filename);
    if (
      cached &&
      cached.filePath === filePath &&
      cached.size === stat.size &&
      cached.mtimeMs === stat.mtimeMs
    ) {
      return cached;
    }
    const sha256 = crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
    const next = {
      filePath,
      size: stat.size,
      mtimeMs: stat.mtimeMs,
      sha256,
      totalChunks: Math.ceil(stat.size / DOWNLOAD_CHUNK_SIZE),
    };
    downloadMetaCache.set(filename, next);
    return next;
  };

  const serveMeta = (filename: string, res: express.Response) => {
    const meta = getDownloadMeta(filename);
    if (!meta) {
      res.status(404).json({ error: '安装包文件不存在' });
      return;
    }
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      filename,
      size: meta.size,
      sha256: meta.sha256,
      chunkSize: DOWNLOAD_CHUNK_SIZE,
      totalChunks: meta.totalChunks,
    });
  };

  const serveChunk = async (filename: string, req: express.Request, res: express.Response) => {
    const meta = getDownloadMeta(filename);
    if (!meta) {
      res.status(404).json({ error: '安装包文件不存在' });
      return;
    }
    const idx = Number(req.query.index);
    if (!Number.isInteger(idx) || idx < 0 || idx >= meta.totalChunks) {
      res.status(400).json({ error: '无效的分片索引' });
      return;
    }
    const start = idx * DOWNLOAD_CHUNK_SIZE;
    const length = Math.min(DOWNLOAD_CHUNK_SIZE, meta.size - start);
    const buf = Buffer.allocUnsafe(length);
    const fh = await fs.promises.open(meta.filePath, 'r');
    try {
      const { bytesRead } = await fh.read(buf, 0, length, start);
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('Cache-Control', 'no-store');
      res.send(buf.subarray(0, bytesRead));
    } finally {
      await fh.close();
    }
  };

  app.get('/api/setup-meta', (_req, res) => serveMeta('AegisTUN-Setup.exe', res));
  app.get('/api/setup-chunk', (req, res) => void serveChunk('AegisTUN-Setup.exe', req, res));
  app.get('/api/download/AegisTUN-Setup.exe', (_req, res) => {
    const meta = getDownloadMeta('AegisTUN-Setup.exe');
    if (!meta) {
      res.status(404).json({ error: '安装包文件不存在' });
      return;
    }
    res.download(meta.filePath, 'AegisTUN-Setup.exe');
  });

  app.get('/api/portable-meta', (_req, res) => serveMeta('AegisTUN-Portable.zip', res));
  app.get('/api/portable-chunk', (req, res) => void serveChunk('AegisTUN-Portable.zip', req, res));
  app.get('/api/download/AegisTUN-Portable.zip', (_req, res) => {
    const meta = getDownloadMeta('AegisTUN-Portable.zip');
    if (!meta) {
      res.status(404).json({ error: '绿色便携版文件不存在' });
      return;
    }
    res.download(meta.filePath, 'AegisTUN-Portable.zip');
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: false,
        ws: false,
      },
      appType: 'spa',
    });

    // Vite 8 injects /@vite/client even when hmr/ws are disabled in middlewareMode,
    // which attempts to open a WebSocket and throws "WebSocket closed without opened.".
    // Serve a clean WebSocket-free shim that preserves CSS injection and module HMR hooks.
    app.get('/@vite/client', (_req, res) => {
      res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
      res.setHeader('Cache-Control', 'no-cache');
      res.send(`
const sheetsMap = new Map();
let lastInsertedStyle;

export function updateStyle(id, content) {
  let style = sheetsMap.get(id);
  if (!style) {
    style = document.createElement('style');
    style.setAttribute('type', 'text/css');
    style.setAttribute('data-vite-dev-id', id);
    style.textContent = content;
    if (!lastInsertedStyle) {
      document.head.appendChild(style);
      setTimeout(() => { lastInsertedStyle = undefined; }, 0);
    } else {
      lastInsertedStyle.insertAdjacentElement('afterend', style);
    }
    lastInsertedStyle = style;
  } else if (style.textContent !== content) {
    style.textContent = content;
  }
  sheetsMap.set(id, style);
}

export function removeStyle(id) {
  const style = sheetsMap.get(id);
  if (style) {
    document.head.removeChild(style);
    sheetsMap.delete(id);
  }
}

export function createHotContext() {
  const noop = () => {};
  return {
    data: {},
    accept: noop,
    acceptExports: noop,
    dispose: noop,
    prune: noop,
    decline: noop,
    invalidate: noop,
    on: noop,
    off: noop,
    send: noop,
  };
}

export function injectQuery(url, queryToInject) {
  if (url[0] !== '.' && url[0] !== '/') return url;
  const pathname = url.replace(/[?#].*$/, '');
  const { search, hash } = new URL(url, 'http://vite.dev');
  return pathname + '?' + queryToInject + (search ? '&' + search.slice(1) : '') + (hash || '');
}

export class ErrorOverlay extends HTMLElement {}
`);
    });

    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(import.meta.dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`AegisTUN Workbench running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
