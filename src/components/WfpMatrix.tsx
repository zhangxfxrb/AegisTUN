const WFP_RULES = [
  {
    weight: 15,
    layer: 'ALE_AUTH_CONNECT_V4',
    name: 'Permit Loopback Flag V4',
    condition: 'FWPM_CONDITION_FLAGS == IS_LOOPBACK',
    action: 'PERMIT',
    phase: '预连接激活',
    purpose: '保障 127.0.0.1 WebView2 控制通道与本机进程通信',
  },
  {
    weight: 15,
    layer: 'ALE_AUTH_CONNECT_V4',
    name: 'Permit 127.0.0.0/8 V4',
    condition: 'IP_REMOTE_ADDRESS == 127.0.0.0/8',
    action: 'PERMIT',
    phase: '预连接激活',
    purpose: '兜底放行显式回环网段目标地址',
  },
  {
    weight: 15,
    layer: 'ALE_AUTH_CONNECT_V6',
    name: 'Permit Loopback Flag V6',
    condition: 'FWPM_CONDITION_FLAGS == IS_LOOPBACK (::1)',
    action: 'PERMIT',
    phase: '预连接激活',
    purpose: '仅放行本机 IPv6 回环，不影响系统组件 IPC',
  },
  {
    weight: 14,
    layer: 'ALE_AUTH_CONNECT_V4',
    name: 'Permit DHCP Renewal V4',
    condition: 'UDP · LocalPort=68 · RemotePort=67',
    action: 'PERMIT',
    phase: '预连接激活',
    purpose: '维持物理网卡局域网 DHCP 租约续期不掉线',
  },
  {
    weight: 13,
    layer: 'ALE_AUTH_CONNECT_V4',
    name: 'Permit VPN Server Endpoint',
    condition: 'IP_REMOTE_ADDRESS == <ServerIP> & Port',
    action: 'PERMIT',
    phase: '预连接激活',
    purpose: '仅放行发往 VPN 服务器真实公网 IP 的加密隧道报文',
  },
  {
    weight: 12,
    layer: 'ALE_AUTH_CONNECT_V4',
    name: 'Permit Wintun Interface V4',
    condition: 'IP_LOCAL_INTERFACE == &tunLuid / 172.19.0.0/30',
    action: 'PERMIT',
    phase: 'TUN 就绪后追加',
    purpose: '放行电脑所有软件进入 AegisTUN 虚拟网卡的流量（断线立即撤销）',
  },
  {
    weight: 12,
    layer: 'ALE_AUTH_CONNECT_V4',
    name: 'Permit Self Process CN Direct V4',
    condition: 'ALE_APP_ID == AegisTUN.exe (仅绕过中国模式)',
    action: 'PERMIT',
    phase: 'TUN 就绪后追加',
    purpose: '仅放行 AegisTUN 本进程将中国大陆/局域网流量直连发出；断线时与 TUN 规则原子撤销',
  },
  {
    weight: 1,
    layer: 'ALE_AUTH_CONNECT_V4',
    name: 'Block All Other Outbound V4',
    condition: '无条件匹配全部 IPv4 出站',
    action: 'BLOCK',
    phase: '预连接激活',
    purpose: '禁止任何其他程序绕过 AegisTUN 直连物理网卡，杜绝海外 IP/DNS 泄露',
  },
  {
    weight: 1,
    layer: 'ALE_AUTH_CONNECT_V6',
    name: 'Block All Outbound V6',
    condition: '无条件匹配全部非回环 IPv6 出站',
    action: 'BLOCK',
    phase: '预连接激活',
    purpose: '在内核层直接封死原生 IPv6 出口，根除双栈泄露',
  },
];

const ROUTE_ROWS = [
  {
    prefix: '<VPN_SERVER_IP>/32',
    nexthop: '物理路由网关 (如 192.168.1.1)',
    iface: 'Ethernet0 / Wi-Fi',
    metric: '1',
    role: '路由防环：加密隧道包直走物理网卡，避免再次钻入 TUN 死循环',
  },
  {
    prefix: 'geosite-cn / geoip-cn / LAN',
    nexthop: 'sing-box direct (默认绕过中国模式)',
    iface: '物理网卡 + 223.5.5.5 DoH',
    metric: 'Route Rule #5-6',
    role: '中国大陆域名、国内 IP 段与私有局域网全部直连本地网络，不经 VPN 转发',
  },
  {
    prefix: '除中国以外全部流量 (Final)',
    nexthop: 'sing-box proxy + 1.1.1.1 DoH',
    iface: 'AegisTUN (Wintun L3)',
    metric: 'Final Rule',
    role: '所有海外域名解析与 TCP/UDP 流量强制进入加密隧道，彻底零泄露',
  },
];

export function WfpMatrix() {
  return (
    <div className="space-y-8">
      {/* WFP Persistent Filter Weight Table */}
      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex flex-wrap items-baseline justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              WFP 内核持久化过滤规则矩阵（SubLayer Weight = 0xFFFF）
            </h2>
            <p className="text-xs text-slate-500 mt-1">
              会话标志 Flags=0（非 DYNAMIC），全部规则均携带 FWPM_FILTER_FLAG_PERSISTENT 写入 BFE 服务，进程崩溃后规则不消失。
            </p>
          </div>
          <span className="text-xs font-mono text-slate-500">fwpuclnt.dll · amd64</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                <th className="py-2.5 px-4 text-right whitespace-nowrap">权重</th>
                <th className="py-2.5 px-4 whitespace-nowrap">WFP 过滤层</th>
                <th className="py-2.5 px-4 whitespace-nowrap">匹配条件</th>
                <th className="py-2.5 px-4 whitespace-nowrap">动作</th>
                <th className="py-2.5 px-4 whitespace-nowrap">激活阶段</th>
                <th className="py-2.5 px-4">防护目的</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {WFP_RULES.map((r) => (
                <tr key={r.name} className="hover:bg-slate-50/70">
                  <td className="py-3 px-4 text-right font-mono tabular-nums font-semibold text-slate-900">
                    {r.weight}
                  </td>
                  <td className="py-3 px-4 font-mono text-slate-700 whitespace-nowrap">
                    {r.layer}
                  </td>
                  <td className="py-3 px-4 font-mono text-slate-700">{r.condition}</td>
                  <td
                    className={`py-3 px-4 font-mono font-semibold whitespace-nowrap ${
                      r.action === 'BLOCK' ? 'text-red-700' : 'text-emerald-700'
                    }`}
                  >
                    {r.action}
                  </td>
                  <td className="py-3 px-4 text-slate-600 whitespace-nowrap">{r.phase}</td>
                  <td className="py-3 px-4 text-slate-600">{r.purpose}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Routing Table & Anti-Loop Matrix */}
      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200">
          <h2 className="text-base font-semibold text-slate-900">
            L3 路由防环与 DNS/IPv6 零泄露转发链路
          </h2>
          <p className="text-xs text-slate-500 mt-1">
            通过“域名预解析固定 IPv4 + /32 主机路由绑定物理网关 + sing-box strict_route + WFP 兜底拦截”实现四重闭环。
          </p>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                <th className="py-2.5 px-4 whitespace-nowrap">目标前缀 / 流量</th>
                <th className="py-2.5 px-4 whitespace-nowrap">下一跳 (NextHop)</th>
                <th className="py-2.5 px-4 whitespace-nowrap">出口接口</th>
                <th className="py-2.5 px-4 whitespace-nowrap">优先级</th>
                <th className="py-2.5 px-4">架构作用</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {ROUTE_ROWS.map((row) => (
                <tr key={row.prefix} className="hover:bg-slate-50/70">
                  <td className="py-3 px-4 font-mono font-semibold text-slate-900 whitespace-nowrap">
                    {row.prefix}
                  </td>
                  <td className="py-3 px-4 font-mono text-slate-700 whitespace-nowrap">
                    {row.nexthop}
                  </td>
                  <td className="py-3 px-4 font-mono text-slate-700 whitespace-nowrap">
                    {row.iface}
                  </td>
                  <td className="py-3 px-4 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                    {row.metric}
                  </td>
                  <td className="py-3 px-4 text-slate-600">{row.role}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
