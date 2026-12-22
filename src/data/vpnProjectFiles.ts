import goModRaw from '../vpn-mvp/go.mod?raw';
import configImporterRaw from '../vpn-mvp/internal/config/importer.go?raw';
import wfpTypesRaw from '../vpn-mvp/internal/wfp/types.go?raw';
import wfpKillSwitchRaw from '../vpn-mvp/internal/wfp/killswitch.go?raw';
import routeWindowsRaw from '../vpn-mvp/internal/route/route_windows.go?raw';
import statsMonitorRaw from '../vpn-mvp/internal/stats/monitor_windows.go?raw';
import tunnelEngineRaw from '../vpn-mvp/internal/tunnel/engine.go?raw';
import tunnelLatencyRaw from '../vpn-mvp/internal/tunnel/latency.go?raw';
import tunnelRulesRaw from '../vpn-mvp/internal/tunnel/rules.go?raw';
import uiServerRaw from '../vpn-mvp/internal/ui/server.go?raw';
import uiIndexHtmlRaw from '../vpn-mvp/internal/ui/assets/index.html?raw';
import mainGoRaw from '../vpn-mvp/cmd/aegis-vpn/main.go?raw';
import appManifestRaw from '../vpn-mvp/app.manifest?raw';
import buildPs1Raw from '../vpn-mvp/build.ps1?raw';

export interface ProjectFile {
  path: string;
  language: 'go' | 'html' | 'xml' | 'powershell' | 'text';
  category: 'core' | 'wfp' | 'ui' | 'build';
  summary: string;
  content: string;
}

export const VPN_PROJECT_FILES: ProjectFile[] = [
  {
    path: 'go.mod',
    language: 'text',
    category: 'build',
    summary: 'Go 模块定义与零 CGo 核心依赖清单（sing-box、winipcfg、go-webview2、x/sys）',
    content: goModRaw,
  },
  {
    path: 'internal/config/importer.go',
    language: 'go',
    category: 'core',
    summary: '多格式与 HTTPS 订阅链接导入解析与持久化存储（https://、vless://、ss://、WireGuard .conf、Clash YAML、sing-box JSON）',
    content: configImporterRaw,
  },
  {
    path: 'internal/wfp/types.go',
    language: 'go',
    category: 'wfp',
    summary: 'Windows Filtering Platform (fwpuclnt.dll) amd64 ABI 结构体、Layer/Condition GUID 与常量定义',
    content: wfpTypesRaw,
  },
  {
    path: 'internal/wfp/killswitch.go',
    language: 'go',
    category: 'wfp',
    summary: '基于 fwpuclnt.dll 的内核级持久化 WFP 断网锁实现（事务写入、预连接锁定、TUN 放行与崩溃后恢复清理）',
    content: wfpKillSwitchRaw,
  },
  {
    path: 'internal/route/route_windows.go',
    language: 'go',
    category: 'core',
    summary: '物理网卡网关自动探测与 /32 主机静态路由防环模块（基于 winipcfg / iphlpapi.dll）',
    content: routeWindowsRaw,
  },
  {
    path: 'internal/stats/monitor_windows.go',
    language: 'go',
    category: 'core',
    summary: '每秒轮询 Wintun 虚拟网卡 GetIfEntry2 精确统计上传/下载速率与累计流量',
    content: statsMonitorRaw,
  },
  {
    path: 'internal/tunnel/engine.go',
    language: 'go',
    category: 'core',
    summary: 'sing-box TUN 核心引擎：软件总开关、预连接 WFP 锁定、防环静态路由、故障全系统断网与恢复后自动重连',
    content: tunnelEngineRaw,
  },
  {
    path: 'internal/tunnel/latency.go',
    language: 'go',
    category: 'core',
    summary: '并发实时节点延迟探测模块：TCP 三次握手 RTT + UDP 节点隐藏式 ICMP 测速（兼容 WFP 锁定态）',
    content: tunnelLatencyRaw,
  },
  {
    path: 'internal/tunnel/rules.go',
    language: 'go',
    category: 'core',
    summary: '离线内置 SagerNet 官方 geoip-cn.srs 与 geosite-cn.srs 二进制规则集自动解压与完整性校验模块',
    content: tunnelRulesRaw,
  },
  {
    path: 'internal/ui/server.go',
    language: 'go',
    category: 'ui',
    summary: '绑定 127.0.0.1 的本地控制 API 与 SSE 实时推送服务（含软件总开关 /api/toggle 与 CSRF Token 校验）',
    content: uiServerRaw,
  },
  {
    path: 'internal/ui/assets/index.html',
    language: 'html',
    category: 'ui',
    summary: '嵌入 WebView2 的轻量级桌面端 UI（软件启用/停用总开关、自动重连、WFP 断网锁指示与实时上下行速率）',
    content: uiIndexHtmlRaw,
  },
  {
    path: 'cmd/aegis-vpn/main.go',
    language: 'go',
    category: 'core',
    summary: '程序入口：管理员权限 UAC 强校验、控制器初始化、本地 UI 服务与 WebView2 桌面窗口启动',
    content: mainGoRaw,
  },
  {
    path: 'app.manifest',
    language: 'xml',
    category: 'build',
    summary: 'Windows UAC 管理员提权清单（requireAdministrator）与高分屏 PerMonitorV2 声明',
    content: appManifestRaw,
  },
  {
    path: 'build.ps1',
    language: 'powershell',
    category: 'build',
    summary: '一键编译脚本：拉取 Wintun 驱动 DLL、生成 UAC 资源 .syso 并编译零 CGo Windows 可执行文件',
    content: buildPs1Raw,
  },
];
