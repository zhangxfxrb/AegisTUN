export type VpnProtocol =
  | 'vless'
  | 'vmess'
  | 'trojan'
  | 'shadowsocks'
  | 'hysteria2'
  | 'tuic'
  | 'wireguard';

export interface VpnProfile {
  id: string;
  name: string;
  protocol: VpnProtocol;
  server: string;
  serverPort: number;
  uuid?: string;
  sni?: string;
  tlsEnabled?: boolean;
  insecure?: boolean;
  network?: string; // tcp | ws | grpc
  wsPath?: string;
  wsHost?: string;
  grpcServiceName?: string;
  flow?: string;
  realityPublicKey?: string;
  realityShortId?: string;
  fingerprint?: string;
  obfs?: string;
  obfsPassword?: string;
  method?: string;
  password?: string;
  wgPrivateKey?: string;
  wgPeerPublicKey?: string;
  wgPresharedKey?: string;
  wgLocalAddress?: string;
  remoteDns: string;
  sourceUrl?: string;
}

export interface SubscriptionRecord {
  id: string;
  name: string;
  url: string;
  nodeCount: number;
  updatedAt: number;
}

function makeId(): string {
  return Math.random().toString(36).slice(2, 10);
}

function safeDecodeURIComponent(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

// 正确处理多行换行符、URL-safe 字符与 UTF-8 中文节点名
function decodeBase64UTF8(input: string): string | null {
  const clean = input.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (!clean || !/^[A-Za-z0-9+/=]+$/.test(clean)) return null;
  const padded = clean + '='.repeat((4 - (clean.length % 4)) % 4);
  try {
    const bin = atob(padded);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  } catch {
    return null;
  }
}

function splitHostPort(rawHostPort: string): { host: string; port: number } | null {
  const cleaned = rawHostPort.trim().replace(/\/+$/, '');
  if (!cleaned) return null;
  // IPv6 [::1]:443
  if (cleaned.startsWith('[')) {
    const close = cleaned.indexOf(']');
    if (close < 0) return null;
    const host = cleaned.slice(1, close);
    const rest = cleaned.slice(close + 1);
    const port = rest.startsWith(':') ? Number(rest.slice(1)) : 443;
    return host && port > 0 && port <= 65535 ? { host, port } : null;
  }
  const idx = cleaned.lastIndexOf(':');
  if (idx <= 0) return null;
  const host = cleaned.slice(0, idx);
  const port = Number(cleaned.slice(idx + 1));
  return host && port > 0 && port <= 65535 ? { host, port } : null;
}

function parseVlessUri(raw: string): VpnProfile | null {
  try {
    const u = new URL(raw);
    const port = Number(u.port) || 443;
    const security = (u.searchParams.get('security') || 'tls').toLowerCase();
    const sni = u.searchParams.get('sni') || u.searchParams.get('host') || u.hostname;
    const network = (u.searchParams.get('type') || 'tcp').toLowerCase();
    const wsPath = u.searchParams.get('path') || '';
    const wsHost = u.searchParams.get('host') || '';
    const grpcServiceName = u.searchParams.get('serviceName') || '';
    const flow = u.searchParams.get('flow') || '';
    const realityPublicKey = u.searchParams.get('pbk') || '';
    const realityShortId = u.searchParams.get('sid') || '';
    const fingerprint = u.searchParams.get('fp') || '';
    const insecure =
      u.searchParams.get('allowInsecure') === '1' ||
      u.searchParams.get('insecure') === '1';
    const name = u.hash
      ? safeDecodeURIComponent(u.hash.slice(1))
      : `VLESS ${u.hostname}:${port}`;
    const uuid = safeDecodeURIComponent(u.username);
    if (!u.hostname || !uuid) return null;
    return {
      id: makeId(),
      name,
      protocol: 'vless',
      server: u.hostname,
      serverPort: port,
      uuid,
      sni,
      tlsEnabled: security !== 'none',
      insecure,
      network,
      wsPath,
      wsHost,
      grpcServiceName,
      flow,
      realityPublicKey,
      realityShortId,
      fingerprint,
      remoteDns: 'https://1.1.1.1/dns-query',
    };
  } catch {
    return null;
  }
}

function parseVmessUri(raw: string): VpnProfile | null {
  const payload = raw.slice('vmess://'.length).trim();
  const decoded = decodeBase64UTF8(payload);
  if (!decoded) return null;
  try {
    const obj = JSON.parse(decoded) as Record<string, unknown>;
    const server = String(obj.add || obj.server || '').trim();
    const port = Number(obj.port || 0);
    const uuid = String(obj.id || obj.uuid || '').trim();
    if (!server || !port || !uuid) return null;
    const tlsStr = String(obj.tls || '').toLowerCase();
    const netType = String(obj.net || 'tcp').toLowerCase();
    const hostHeader = String(obj.host || '');
    const sni = String(obj.sni || hostHeader || server);
    return {
      id: makeId(),
      name: String(obj.ps || obj.name || `VMess ${server}:${port}`),
      protocol: 'vmess',
      server,
      serverPort: port,
      uuid,
      sni,
      tlsEnabled: tlsStr === 'tls' || tlsStr === 'true' || tlsStr === '1',
      insecure: String(obj.skipCertVerify || obj.insecure || '') === 'true',
      network: netType,
      wsPath: String(obj.path || ''),
      wsHost: hostHeader,
      remoteDns: 'https://1.1.1.1/dns-query',
    };
  } catch {
    return null;
  }
}

function parseTrojanUri(raw: string): VpnProfile | null {
  try {
    const u = new URL(raw);
    const port = Number(u.port) || 443;
    const password = safeDecodeURIComponent(u.username);
    if (!u.hostname || !password) return null;
    const sni = u.searchParams.get('sni') || u.searchParams.get('peer') || u.hostname;
    const insecure =
      u.searchParams.get('allowInsecure') === '1' ||
      u.searchParams.get('insecure') === '1';
    const network = (u.searchParams.get('type') || 'tcp').toLowerCase();
    const wsPath = u.searchParams.get('path') || '';
    const wsHost = u.searchParams.get('host') || '';
    const name = u.hash
      ? safeDecodeURIComponent(u.hash.slice(1))
      : `Trojan ${u.hostname}:${port}`;
    return {
      id: makeId(),
      name,
      protocol: 'trojan',
      server: u.hostname,
      serverPort: port,
      password,
      sni,
      tlsEnabled: true,
      insecure,
      network,
      wsPath,
      wsHost,
      remoteDns: 'https://1.1.1.1/dns-query',
    };
  } catch {
    return null;
  }
}

function parseHysteria2Uri(raw: string): VpnProfile | null {
  try {
    const normalized = raw.replace(/^hy2:\/\//i, 'hysteria2://');
    const u = new URL(normalized);
    const port = Number(u.port) || 443;
    const password = safeDecodeURIComponent(
      u.password ? `${u.username}:${u.password}` : u.username
    );
    if (!u.hostname || !password) return null;
    const sni = u.searchParams.get('sni') || u.hostname;
    const insecure =
      u.searchParams.get('insecure') === '1' ||
      u.searchParams.get('allowInsecure') === '1';
    const obfs = u.searchParams.get('obfs') || '';
    const obfsPassword = u.searchParams.get('obfs-password') || '';
    const name = u.hash
      ? safeDecodeURIComponent(u.hash.slice(1))
      : `Hysteria2 ${u.hostname}:${port}`;
    return {
      id: makeId(),
      name,
      protocol: 'hysteria2',
      server: u.hostname,
      serverPort: port,
      password,
      sni,
      tlsEnabled: true,
      insecure,
      obfs,
      obfsPassword,
      remoteDns: 'https://1.1.1.1/dns-query',
    };
  } catch {
    return null;
  }
}

function parseTuicUri(raw: string): VpnProfile | null {
  try {
    const u = new URL(raw);
    const port = Number(u.port) || 443;
    const uuid = safeDecodeURIComponent(u.username);
    const password = safeDecodeURIComponent(u.password || '');
    if (!u.hostname || !uuid) return null;
    const sni = u.searchParams.get('sni') || u.hostname;
    const insecure =
      u.searchParams.get('allow_insecure') === '1' ||
      u.searchParams.get('insecure') === '1';
    const name = u.hash
      ? safeDecodeURIComponent(u.hash.slice(1))
      : `TUIC ${u.hostname}:${port}`;
    return {
      id: makeId(),
      name,
      protocol: 'tuic',
      server: u.hostname,
      serverPort: port,
      uuid,
      password,
      sni,
      tlsEnabled: true,
      insecure,
      remoteDns: 'https://1.1.1.1/dns-query',
    };
  } catch {
    return null;
  }
}

function parseShadowsocksUri(raw: string): VpnProfile | null {
  let body = raw.slice('ss://'.length).trim();
  let name = '';
  const hashIdx = body.indexOf('#');
  if (hashIdx >= 0) {
    name = safeDecodeURIComponent(body.slice(hashIdx + 1));
    body = body.slice(0, hashIdx);
  }
  const qIdx = body.indexOf('?');
  if (qIdx >= 0) {
    body = body.slice(0, qIdx);
  }

  let method = '';
  let password = '';
  let host = '';
  let port = 443;

  if (body.includes('@')) {
    const at = body.lastIndexOf('@');
    const userPart = body.slice(0, at);
    const hostPart = body.slice(at + 1);
    const decodedUser = userPart.includes(':')
      ? safeDecodeURIComponent(userPart)
      : decodeBase64UTF8(userPart);
    if (!decodedUser || !decodedUser.includes(':')) return null;
    const colon = decodedUser.indexOf(':');
    method = decodedUser.slice(0, colon);
    password = decodedUser.slice(colon + 1);
    const hp = splitHostPort(hostPart);
    if (!hp) return null;
    host = hp.host;
    port = hp.port;
  } else {
    const decoded = decodeBase64UTF8(body);
    if (!decoded || !decoded.includes('@')) return null;
    const at = decoded.lastIndexOf('@');
    const userPart = decoded.slice(0, at);
    const hostPart = decoded.slice(at + 1);
    const colon = userPart.indexOf(':');
    if (colon <= 0) return null;
    method = userPart.slice(0, colon);
    password = userPart.slice(colon + 1);
    const hp = splitHostPort(hostPart);
    if (!hp) return null;
    host = hp.host;
    port = hp.port;
  }

  if (!host || !port || !method) return null;

  return {
    id: makeId(),
    name: name || `SS ${host}:${port}`,
    protocol: 'shadowsocks',
    server: host,
    serverPort: port,
    method,
    password,
    remoteDns: 'https://1.1.1.1/dns-query',
  };
}

function parseWireGuardConf(raw: string): VpnProfile | null {
  let section = '';
  let server = '';
  let port = 51820;
  let wgPrivateKey = '';
  let wgPeerPublicKey = '';
  let wgPresharedKey = '';
  let wgLocalAddress = '10.66.66.2/32';

  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    if (line.startsWith('[') && line.endsWith(']')) {
      section = line.slice(1, -1).trim().toLowerCase();
      continue;
    }
    const eq = line.indexOf('=');
    if (eq < 0) continue;
    const key = line.slice(0, eq).trim().toLowerCase();
    const val = line.slice(eq + 1).trim();

    if (section === 'interface') {
      if (key === 'privatekey') wgPrivateKey = val;
      if (key === 'address') {
        const ipv4 = val
          .split(',')
          .map((s) => s.trim())
          .find((s) => s && !s.includes(':'));
        if (ipv4) wgLocalAddress = ipv4;
      }
    } else if (section === 'peer') {
      if (key === 'publickey') wgPeerPublicKey = val;
      if (key === 'presharedkey') wgPresharedKey = val;
      if (key === 'endpoint') {
        const hp = splitHostPort(val);
        if (hp) {
          server = hp.host;
          port = hp.port;
        }
      }
    }
  }

  if (!server || !wgPrivateKey || !wgPeerPublicKey) return null;

  return {
    id: makeId(),
    name: `WG ${server}:${port}`,
    protocol: 'wireguard',
    server,
    serverPort: port,
    wgPrivateKey,
    wgPeerPublicKey,
    wgPresharedKey,
    wgLocalAddress,
    remoteDns: 'https://1.1.1.1/dns-query',
  };
}

function parseInlineYamlObject(inner: string): Record<string, string> {
  const map: Record<string, string> = {};
  let depth = 0;
  let inQuote: string | null = null;
  let start = 0;
  const pairs: string[] = [];

  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (inQuote) {
      if (ch === inQuote && inner[i - 1] !== '\\') inQuote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      inQuote = ch;
    } else if (ch === '{' || ch === '[') {
      depth++;
    } else if (ch === '}' || ch === ']') {
      depth--;
    } else if (ch === ',' && depth === 0) {
      pairs.push(inner.slice(start, i));
      start = i + 1;
    }
  }
  pairs.push(inner.slice(start));

  for (const pair of pairs) {
    const colon = pair.indexOf(':');
    if (colon > 0) {
      const k = pair
        .slice(0, colon)
        .trim()
        .replace(/^["']|["']$/g, '')
        .toLowerCase();
      const rawVal = pair.slice(colon + 1).trim();
      if (rawVal.startsWith('{') && rawVal.endsWith('}')) {
        const nested = parseInlineYamlObject(rawVal.slice(1, -1));
        for (const [nk, nv] of Object.entries(nested)) {
          map[`${k}.${nk}`] = nv;
          if (!map[nk]) map[nk] = nv;
        }
      } else {
        const v = rawVal.replace(/^["']|["']$/g, '');
        map[k] = v;
      }
    }
  }
  return map;
}

function parseClashYamlProxies(raw: string): VpnProfile[] {
  const out: VpnProfile[] = [];
  let inProxies = false;
  let current: Record<string, string> | null = null;
  let subSection = '';

  const stripQuotes = (s: string) => s.trim().replace(/^["']|["']$/g, '');

  const flush = () => {
    if (!current) return;
    const type = (current.type || '').toLowerCase();
    const server = current.server || '';
    const port = Number(current.port || 0);
    if (!server || !port) {
      current = null;
      subSection = '';
      return;
    }
    const insecure = current['skip-cert-verify'] === 'true';
    const wsPath = current['ws-opts.path'] || current.path || '';
    const wsHost = current['ws-opts.headers.host'] || current['ws-opts.host'] || current.host || '';
    const grpcServiceName = current['grpc-opts.grpc-service-name'] || current['grpc-service-name'] || '';
    const realityPub = current['reality-opts.public-key'] || '';
    const realitySid = current['reality-opts.short-id'] || '';

    if (type === 'vless' && current.uuid) {
      out.push({
        id: makeId(),
        name: current.name || `VLESS ${server}:${port}`,
        protocol: 'vless',
        server,
        serverPort: port,
        uuid: current.uuid,
        sni: current.servername || current.sni || server,
        tlsEnabled: current.tls !== 'false',
        insecure,
        network: current.network || 'tcp',
        wsPath,
        wsHost,
        grpcServiceName,
        flow: current.flow || '',
        realityPublicKey: realityPub,
        realityShortId: realitySid,
        fingerprint: current['client-fingerprint'] || '',
        remoteDns: 'https://1.1.1.1/dns-query',
      });
    } else if (type === 'vmess' && current.uuid) {
      out.push({
        id: makeId(),
        name: current.name || `VMess ${server}:${port}`,
        protocol: 'vmess',
        server,
        serverPort: port,
        uuid: current.uuid,
        sni: current.servername || current.sni || server,
        tlsEnabled: current.tls === 'true',
        insecure,
        network: current.network || 'tcp',
        wsPath,
        wsHost,
        grpcServiceName,
        remoteDns: 'https://1.1.1.1/dns-query',
      });
    } else if (type === 'trojan' && current.password) {
      out.push({
        id: makeId(),
        name: current.name || `Trojan ${server}:${port}`,
        protocol: 'trojan',
        server,
        serverPort: port,
        password: current.password,
        sni: current.sni || current.servername || server,
        tlsEnabled: true,
        insecure,
        network: current.network || 'tcp',
        wsPath,
        wsHost,
        grpcServiceName,
        remoteDns: 'https://1.1.1.1/dns-query',
      });
    } else if ((type === 'hysteria2' || type === 'hy2') && (current.password || current['auth-str'])) {
      out.push({
        id: makeId(),
        name: current.name || `Hysteria2 ${server}:${port}`,
        protocol: 'hysteria2',
        server,
        serverPort: port,
        password: current.password || current['auth-str'] || '',
        sni: current.sni || current.servername || server,
        tlsEnabled: true,
        insecure,
        obfs: current.obfs || '',
        obfsPassword: current['obfs-password'] || '',
        remoteDns: 'https://1.1.1.1/dns-query',
      });
    } else if (type === 'tuic' && current.uuid) {
      out.push({
        id: makeId(),
        name: current.name || `TUIC ${server}:${port}`,
        protocol: 'tuic',
        server,
        serverPort: port,
        uuid: current.uuid,
        password: current.password || '',
        sni: current.sni || current.servername || server,
        tlsEnabled: true,
        insecure,
        remoteDns: 'https://1.1.1.1/dns-query',
      });
    } else if (type === 'ss' || type === 'shadowsocks') {
      out.push({
        id: makeId(),
        name: current.name || `SS ${server}:${port}`,
        protocol: 'shadowsocks',
        server,
        serverPort: port,
        method: current.cipher || '2022-blake3-aes-128-gcm',
        password: current.password || '',
        remoteDns: 'https://1.1.1.1/dns-query',
      });
    } else if (type === 'wireguard' && current['private-key'] && current['public-key']) {
      const ip = current.ip || '10.66.66.2/32';
      out.push({
        id: makeId(),
        name: current.name || `WG ${server}:${port}`,
        protocol: 'wireguard',
        server,
        serverPort: port,
        wgPrivateKey: current['private-key'],
        wgPeerPublicKey: current['public-key'],
        wgPresharedKey: current['pre-shared-key'] || '',
        wgLocalAddress: ip.includes('/') ? ip : `${ip}/32`,
        remoteDns: 'https://1.1.1.1/dns-query',
      });
    }
    current = null;
    subSection = '';
  };

  for (const rawLine of raw.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (!rawLine.startsWith(' ') && !rawLine.startsWith('\t') && !rawLine.startsWith('-')) {
      if (trimmed.startsWith('proxies:')) {
        inProxies = true;
        continue;
      }
      if (inProxies) {
        flush();
        inProxies = false;
      }
      continue;
    }
    if (!inProxies) continue;

    if (trimmed.startsWith('- {') && trimmed.endsWith('}')) {
      flush();
      current = parseInlineYamlObject(trimmed.slice(3, -1));
      flush();
      continue;
    }

    let lineBody = trimmed;
    const indent = rawLine.length - rawLine.trimStart().length;
    if (lineBody.startsWith('- ')) {
      flush();
      current = {};
      subSection = '';
      lineBody = lineBody.slice(2).trim();
    }
    if (current) {
      const colon = lineBody.indexOf(':');
      if (colon > 0) {
        const key = stripQuotes(lineBody.slice(0, colon)).toLowerCase();
        const rawVal = lineBody.slice(colon + 1).trim();
        if (!rawVal) {
          if (key === 'ws-opts' || key === 'grpc-opts' || key === 'reality-opts') {
            subSection = key;
          } else if (key === 'headers' && subSection === 'ws-opts') {
            subSection = 'ws-opts.headers';
          }
          continue;
        }
        if (rawVal.startsWith('{') && rawVal.endsWith('}')) {
          const nested = parseInlineYamlObject(rawVal.slice(1, -1));
          for (const [nk, nv] of Object.entries(nested)) {
            current[`${key}.${nk}`] = nv;
            if (!current[nk]) current[nk] = nv;
          }
          continue;
        }
        const val = stripQuotes(rawVal);
        if (indent <= 4) subSection = '';
        if (subSection) {
          current[`${subSection}.${key}`] = val;
        }
        if (!current[key] || !subSection) {
          current[key] = val;
        }
      }
    }
  }
  flush();
  return out;
}

function mapOutboundObject(ob: Record<string, unknown>): VpnProfile | null {
  const type = String(ob.type || ob.protocol || '').toLowerCase();
  const server = String(ob.server || '').trim();
  const serverPort = Number(ob.server_port || ob.serverPort || ob.port || 0);
  if (!server || !serverPort) return null;

  const tls = (ob.tls as Record<string, unknown> | undefined) || {};
  const transport = (ob.transport as Record<string, unknown> | undefined) || {};
  const transportHeaders = (transport.headers as Record<string, unknown> | undefined) || {};

  if (type === 'vless') {
    const uuid = String(ob.uuid || '');
    if (!uuid) return null;
    return {
      id: String(ob.id || makeId()),
      name: String(ob.name || ob.tag || `VLESS ${server}:${serverPort}`),
      protocol: 'vless',
      server,
      serverPort,
      uuid,
      sni: String(ob.sni || tls.server_name || server),
      tlsEnabled: tls.enabled !== false,
      insecure: Boolean(tls.insecure || ob.insecure),
      network: String(transport.type || ob.network || 'tcp'),
      wsPath: String(transport.path || ob.wsPath || ''),
      wsHost: String(transportHeaders.Host || ob.wsHost || ''),
      remoteDns: String(ob.remote_dns || ob.remoteDns || 'https://1.1.1.1/dns-query'),
    };
  }
  if (type === 'vmess') {
    const uuid = String(ob.uuid || '');
    if (!uuid) return null;
    return {
      id: String(ob.id || makeId()),
      name: String(ob.name || ob.tag || `VMess ${server}:${serverPort}`),
      protocol: 'vmess',
      server,
      serverPort,
      uuid,
      sni: String(ob.sni || tls.server_name || server),
      tlsEnabled: Boolean(tls.enabled || ob.tlsEnabled),
      insecure: Boolean(tls.insecure || ob.insecure),
      network: String(transport.type || ob.network || 'tcp'),
      wsPath: String(transport.path || ob.wsPath || ''),
      wsHost: String(transportHeaders.Host || ob.wsHost || ''),
      remoteDns: String(ob.remote_dns || ob.remoteDns || 'https://1.1.1.1/dns-query'),
    };
  }
  if (type === 'trojan') {
    const password = String(ob.password || '');
    if (!password) return null;
    return {
      id: String(ob.id || makeId()),
      name: String(ob.name || ob.tag || `Trojan ${server}:${serverPort}`),
      protocol: 'trojan',
      server,
      serverPort,
      password,
      sni: String(ob.sni || tls.server_name || server),
      tlsEnabled: true,
      insecure: Boolean(tls.insecure || ob.insecure),
      network: String(transport.type || ob.network || 'tcp'),
      wsPath: String(transport.path || ob.wsPath || ''),
      wsHost: String(transportHeaders.Host || ob.wsHost || ''),
      remoteDns: String(ob.remote_dns || ob.remoteDns || 'https://1.1.1.1/dns-query'),
    };
  }
  if (type === 'hysteria2' || type === 'hy2') {
    const password = String(ob.password || '');
    if (!password) return null;
    const obfsObj = (ob.obfs as Record<string, unknown> | undefined) || {};
    return {
      id: String(ob.id || makeId()),
      name: String(ob.name || ob.tag || `Hysteria2 ${server}:${serverPort}`),
      protocol: 'hysteria2',
      server,
      serverPort,
      password,
      sni: String(ob.sni || tls.server_name || server),
      tlsEnabled: true,
      insecure: Boolean(tls.insecure || ob.insecure),
      obfs: String(obfsObj.type || ''),
      obfsPassword: String(obfsObj.password || ''),
      remoteDns: String(ob.remote_dns || ob.remoteDns || 'https://1.1.1.1/dns-query'),
    };
  }
  if (type === 'tuic') {
    const uuid = String(ob.uuid || '');
    if (!uuid) return null;
    return {
      id: String(ob.id || makeId()),
      name: String(ob.name || ob.tag || `TUIC ${server}:${serverPort}`),
      protocol: 'tuic',
      server,
      serverPort,
      uuid,
      password: String(ob.password || ''),
      sni: String(ob.sni || tls.server_name || server),
      tlsEnabled: true,
      insecure: Boolean(tls.insecure || ob.insecure),
      remoteDns: String(ob.remote_dns || ob.remoteDns || 'https://1.1.1.1/dns-query'),
    };
  }
  if (type === 'shadowsocks' || type === 'ss') {
    return {
      id: String(ob.id || makeId()),
      name: String(ob.name || ob.tag || `SS ${server}:${serverPort}`),
      protocol: 'shadowsocks',
      server,
      serverPort,
      method: String(ob.method || ob.cipher || '2022-blake3-aes-128-gcm'),
      password: String(ob.password || ''),
      remoteDns: String(ob.remote_dns || ob.remoteDns || 'https://1.1.1.1/dns-query'),
    };
  }
  if (type === 'wireguard') {
    const localAddrs = Array.isArray(ob.local_address) ? ob.local_address : [];
    const wgPrivateKey = String(ob.private_key || ob.wg_private_key || ob.wgPrivateKey || '');
    const wgPeerPublicKey = String(
      ob.peer_public_key || ob.wg_peer_public_key || ob.wgPeerPublicKey || ''
    );
    if (!wgPrivateKey || !wgPeerPublicKey) return null;
    return {
      id: String(ob.id || makeId()),
      name: String(ob.name || ob.tag || `WG ${server}:${serverPort}`),
      protocol: 'wireguard',
      server,
      serverPort,
      wgPrivateKey,
      wgPeerPublicKey,
      wgPresharedKey: String(ob.pre_shared_key || ob.wg_preshared_key || ob.wgPresharedKey || ''),
      wgLocalAddress: String(
        localAddrs[0] || ob.wg_local_address || ob.wgLocalAddress || '10.66.66.2/32'
      ),
      remoteDns: String(ob.remote_dns || ob.remoteDns || 'https://1.1.1.1/dns-query'),
    };
  }
  return null;
}

export function isSingleHttpsUrl(raw: string): boolean {
  const trimmed = raw.trim();
  if (!/^https:\/\/\S+$/i.test(trimmed)) return false;
  try {
    const u = new URL(trimmed);
    return u.protocol === 'https:' && Boolean(u.hostname);
  } catch {
    return false;
  }
}

export async function fetchAndImportHttpsUrl(
  rawUrl: string
): Promise<{ profiles: VpnProfile[]; subscription: SubscriptionRecord }> {
  const trimmed = rawUrl.trim();
  if (!isSingleHttpsUrl(trimmed)) {
    throw new Error('仅允许导入有效的 https:// 加密链接');
  }

  const res = await fetch('/api/fetch-https', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: trimmed }),
  });

  const data = (await res.json().catch(() => ({}))) as {
    text?: string;
    finalUrl?: string;
    filename?: string;
    error?: string;
  };

  if (!res.ok) {
    throw new Error(data.error || `HTTPS 链接拉取失败（HTTP ${res.status}）`);
  }

  const parsed = parseImportedConfig(data.text || '');
  const u = new URL(data.finalUrl || trimmed);
  const subName = data.filename || u.hostname;

  const tagged = parsed.map((p) => ({ ...p, sourceUrl: trimmed }));
  return {
    profiles: tagged,
    subscription: {
      id: `sub-${makeId()}`,
      name: subName,
      url: trimmed,
      nodeCount: tagged.length,
      updatedAt: Date.now(),
    },
  };
}

export function parseImportedConfig(raw: string): VpnProfile[] {
  // 去除 UTF-8 BOM 及首尾空白
  let text = raw.replace(/^\uFEFF/, '').trim();
  if (!text) {
    throw new Error('远程返回内容为空（请检查订阅 token 是否有效或节点是否已过期）');
  }

  // 检测返回了 HTML 页面（如订阅过期页、Cloudflare 拦截页或登录页）
  if (/^<!doctype\s+html|^<html[\s>]/i.test(text)) {
    throw new Error('链接返回的是 HTML 网页而非订阅配置（可能 token 失效或触发了防爬虫拦截）');
  }

  // 1. JSON (AegisTUN or sing-box)
  if (text.startsWith('{') || text.startsWith('[')) {
    try {
      const parsed: unknown = JSON.parse(text);
      const items: VpnProfile[] = [];
      if (Array.isArray(parsed)) {
        for (const el of parsed) {
          if (el && typeof el === 'object') {
            const p = mapOutboundObject(el as Record<string, unknown>);
            if (p) items.push(p);
          }
        }
      } else if (parsed && typeof parsed === 'object') {
        const obj = parsed as Record<string, unknown>;
        if (Array.isArray(obj.outbounds)) {
          for (const ob of obj.outbounds) {
            if (ob && typeof ob === 'object') {
              const p = mapOutboundObject(ob as Record<string, unknown>);
              if (p) items.push(p);
            }
          }
        } else {
          const p = mapOutboundObject(obj);
          if (p) items.push(p);
        }
      }
      if (items.length > 0) return items;
      throw new Error(
        'JSON 解析成功但未找到支持的节点（支持 vless / vmess / trojan / shadowsocks / hysteria2 / wireguard）'
      );
    } catch (e) {
      if (e instanceof Error && e.message.startsWith('JSON 解析成功')) throw e;
    }
  }

  // 2. WireGuard .conf
  if (text.includes('[Interface]') && text.includes('[Peer]')) {
    const wg = parseWireGuardConf(text);
    if (wg) return [wg];
  }

  // 3. Clash YAML proxies
  if (text.includes('proxies:')) {
    const yamlItems = parseClashYamlProxies(text);
    if (yamlItems.length > 0) return yamlItems;
  }

  // 4. Base64 订阅内容解码（支持多行 Base64 与 UTF-8 节点名）
  if (!text.includes('://')) {
    const decoded = decodeBase64UTF8(text);
    if (decoded && decoded.includes('://')) {
      text = decoded;
    }
  }

  // 5. 逐行解析分享链接（vless / vmess / trojan / ss / hysteria2 / hy2）
  const profiles: VpnProfile[] = [];
  const seenUnknownSchemes = new Set<string>();

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const lower = line.toLowerCase();
    let p: VpnProfile | null = null;
    if (lower.startsWith('vless://')) {
      p = parseVlessUri(line);
    } else if (lower.startsWith('vmess://')) {
      p = parseVmessUri(line);
    } else if (lower.startsWith('trojan://')) {
      p = parseTrojanUri(line);
    } else if (lower.startsWith('hysteria2://') || lower.startsWith('hy2://')) {
      p = parseHysteria2Uri(line);
    } else if (lower.startsWith('tuic://')) {
      p = parseTuicUri(line);
    } else if (lower.startsWith('ss://')) {
      p = parseShadowsocksUri(line);
    } else {
      const m = line.match(/^([a-z0-9+.-]+):\/\//i);
      if (m) seenUnknownSchemes.add(m[1].toLowerCase());
    }
    if (p) profiles.push(p);
  }

  if (profiles.length > 0) {
    return profiles;
  }

  if (seenUnknownSchemes.size > 0) {
    throw new Error(
      `订阅返回的协议暂不支持（检测到：${Array.from(seenUnknownSchemes).join(', ')}；当前支持 vless / vmess / trojan / ss / hysteria2 / tuic / wireguard）`
    );
  }

  const preview = text.slice(0, 60).replace(/\s+/g, ' ');
  throw new Error(`未能识别订阅返回的配置格式（内容前段：“${preview}…”）`);
}
