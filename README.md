# AegisTUN

**AegisTUN** 是一款面向 Windows 桌面端的轻量级全局 / 智能分流 VPN 客户端。核心基于 **sing-box + Wintun L3 TUN + Windows WFP 内核级断网锁** 构建，专注于高稳定、防 IP/DNS 泄露与长期挂机不断流体验。

---

## 核心特性

### 1. 内核级防泄露与断网保护（Kill Switch）
- **WFP 持久化断网锁**：连接建立前即锁定本机非隧道流量，即便进程异常崩溃或节点突然掉线，也不会回落到本地物理网卡直连泄露真实 IP。
- **`/32` 静态防环路由**：自动探测真实物理网卡与默认网关，为当前节点写入精确主机路由，杜绝路由回环。
- **无泄露节点热切换**：切换节点、切换分流/全局模式或跟随 DDNS IP 变更期间全程保持 WFP 锁定，不出现明文泄露窗口。

### 2. 长期挂机与高可用自愈
- **独立守护进程**：核心隧道与 UI 窗口分离运行，关闭界面后后台继续守护，核心异常退出自动拉起并恢复断连前状态。
- **主备自动故障转移与防乒乓回切**：支持自定义多个备用节点优先级；主节点持续不可用时自动无缝切换至备用节点，主节点恢复并通过真实代理握手校验后平滑回切。
- **DDNS 多 DNS 交叉检测与防抖动**：结合多组公共 DNS 交叉解析与真实代理握手预检，自动跟随节点动态 IP 变更，同时对多 IP CDN 节点做防误切与冷却保护。
- **防休眠与网卡防节能断流**：启用 Windows 电源保持请求（兼容 S0 现代待机）并防止插电无线网卡进入节能休眠导致长连接断流。
- **Windows 11 任务栏状态优化**：在创建 `AegisTUN` 虚拟网卡前预置 NDIS 端点标识（`*NdisDeviceType = 1`），消除任务栏“无法访问 Internet”误报。

### 3. 智能分流、订阅同步与局域网直连
- **绕过中国大陆 / 全局代理双模式**：内置官方 `geoip-cn.srs` 与 `geosite-cn.srs` 离线规则集，支持**一键在线更新**及按 3 / 7 / 14 天**定期自动更新**（多镜像兜底、SRS 格式校验与原子替换，更新后无泄露热重载生效）。
- **HTTPS 订阅定时自动刷新**：支持每 6 / 12 / 24 小时后台自动同步订阅并保留原有备用节点优先级；若当前运行节点的域名或端口在订阅中发生变更，自动热切至最新参数。
- **允许局域网与远程控制直连**：可选放行内网网段与常见远程协助工具（ToDesk / 向日葵 / RustDesk 等），避免开启隧道后远控掉线。

---

## 支持的协议与导入方式

- **代理协议**：`VLESS (TLS / Reality)`、`VMess`、`Trojan`、`Hysteria2`、`TUIC`、`Shadowsocks`、`WireGuard`
- **配置导入**：
  - HTTPS 订阅链接（Clash YAML / Base64 / sing-box JSON / WireGuard）
  - 本地配置文件（`.yaml` / `.yml` / `.json` / `.conf` / `.txt`）
  - 节点分享链接与原始文本粘贴

---

## Windows 快速安装与使用

### 系统要求
- **操作系统**：Windows 10 / Windows 11（64 位 `amd64`）
- **运行权限**：需要管理员权限（用于创建 Wintun 虚拟网卡、配置路由表与 WFP 断网锁规则）
- **界面组件**：依赖系统内置 Microsoft Edge WebView2（Windows 11 默认自带）

### 安装步骤（当前版本：**v1.0.28**）
提供两种官方发布包，按需二选一：
- **标准安装版（`AegisTUN-Setup.exe`）**：采用纯 Windows 原生 Win32 API 编写（零 PowerShell / 零命令行脚本），自动安装到 `C:\Program Files\AegisTUN` 并创建桌面与开始菜单快捷方式，可在系统「已安装的应用」中一键卸载。
- **绿色便携版（`AegisTUN-Portable.zip`，推荐给杀毒软件较严格的环境）**：不含自解压行为，解压到任意目录后直接双击 `AegisTUN.exe` 运行即可，删除文件夹即彻底清理。

1. 前往本仓库 **Releases** 页面下载 `AegisTUN-Setup.exe` 或 `AegisTUN-Portable.zip`。
2. （可选）在 PowerShell 中核对 SHA-256 校验值：
   ```powershell
   Get-FileHash .\AegisTUN-Setup.exe -Algorithm SHA256
   Get-FileHash .\AegisTUN-Portable.zip -Algorithm SHA256
   ```
3. 运行程序并按 UAC 提示授予管理员权限。
   > **安全提示**：当前发布版本尚未获得代码签名。如果 Windows 或安全软件发出警告，请暂缓执行并核验来源与 SHA-256；不要关闭安全保护。
4. 启动后导入你的 HTTPS 订阅链接或节点配置，按需勾选备用节点与“绕过中国大陆”，点击主开关即可启用。

### 卸载与日志位置
- **常规卸载**：在 Windows「设置 → 应用 → 已安装的应用」中找到 **AegisTUN Global VPN** 卸载即可（请先在软件内点击“断开并解锁”以释放 WFP 断网锁）。
- **本地配置与轮转日志**：
  - 配置文件：`%APPDATA%\AegisTUN\profiles.json`
  - 诊断日志：`%APPDATA%\AegisTUN\aegistun.log`（亦可在软件右上角「运行日志」窗口内查看或一键复制）
  - 分流规则缓存：`%APPDATA%\AegisTUN\rules\`

---

## 从源码构建

### 1. 构建 Windows 桌面端核心（`AegisTUN.exe`）

前置要求：**Go 1.23+**、[`go-winres`](https://github.com/tc-hib/go-winres) 以及 [Wintun 0.14.1](https://www.wintun.net/) 对应 `amd64/wintun.dll`。

可直接运行 `src/vpn-mvp/build.ps1`，或通过本仓库的 GitHub Actions 流水线（`.github/workflows/release.yml`）全自动编译产出 `AegisTUN.exe`、`AegisTUN-Setup.exe` 与 `AegisTUN-Portable.zip`：

```powershell
cd src/vpn-mvp

# 生成图标、PE 版本信息 (VERSIONINFO) 与管理员权限清单资源（.syso）
go install github.com/tc-hib/go-winres@latest
go-winres make --in winres/winres.json --out cmd/aegis-vpn/rsrc --arch amd64

# 编译 Windows 64 位无控制台窗口可执行文件
$env:GOOS="windows"; $env:GOARCH="amd64"; $env:CGO_ENABLED="0"
go build -trimpath `
  -tags "with_gvisor,with_quic,with_utls,with_wireguard,with_grpc,with_ech" `
  -ldflags "-H windowsgui" `
  -o dist/AegisTUN.exe `
  ./cmd/aegis-vpn
```

将编译得到的 `AegisTUN.exe` 与官方签名的 `wintun.dll` 放置在同一目录下，以管理员权限运行即可。

### 2. 启动 Web 工作台与下载页（可选）

前置要求：**Node.js 20+**。

```bash
npm install
npm run dev
```

默认监听 `http://localhost:3000`。

---

## 目录结构

```text
.
├── src/
│   ├── vpn-mvp/               # Windows Go 客户端核心源码
│   │   ├── cmd/aegis-vpn/     # Windows 入口、守护进程与系统托盘
│   │   └── internal/
│   │       ├── config/        # 订阅拉取、多协议解析与本地持久化
│   │       ├── diaglog/       # 自动轮转本地诊断日志
│   │       ├── killswitch/    # Windows WFP 内核级断网锁
│   │       ├── route/         # 物理网关探测、/32 防环路由与 NDIS Endpoint 预配置
│   │       ├── stats/         # 虚拟网卡实时吞吐监控
│   │       ├── tunnel/        # sing-box 引擎、看门狗、主备自愈、多 DNS 校验与 CN 规则更新
│   │       └── ui/            # 本机安全控制接口与内嵌 WebView2 驾驶舱界面
│   └── ...                    # Web 工作台与可视化预览前端
├── server.ts                  # Web 工作台 Express 服务端与安装包分片下载接口
├── LICENSE                    # GNU General Public License v3.0
└── README.md
```

---

## 致谢与上游项目

本项目核心网络与虚拟网卡能力受益于以下优秀开源项目：
- [SagerNet/sing-box](https://github.com/SagerNet/sing-box) & [SagerNet/sing-tun](https://github.com/SagerNet/sing-tun)（GPL-3.0）
- [SagerNet/sing-geoip](https://github.com/SagerNet/sing-geoip) & [SagerNet/sing-geosite](https://github.com/SagerNet/sing-geosite)
- [WireGuard/wintun](https://www.wintun.net/)（GPL-2.0）
- [go-webview2](https://github.com/jchv/go-webview2)

---

## 代码签名政策（Code Signing Policy）

SignPath Foundation application is pending. Proposed attribution after approval: Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

官方 Windows 发布包均通过本仓库公开的 GitHub Actions 流水线（[`.github/workflows/release.yml`](./.github/workflows/release.yml)）从源码自动构建，详见 [CODE_SIGNING_POLICY.md](./CODE_SIGNING_POLICY.md)。

---

## 开源协议与免责声明

- 本项目采用 **[GNU General Public License v3.0 (GPL-3.0)](./LICENSE)** 开源协议发布（与上游 `sing-box` 协议保持兼容）。
- 本项目仅作为网络加密隧道与安全研究工具提供，不内置、不提供任何代理节点或订阅服务；请在使用及二次分发时严格遵守所在地法律法规。
