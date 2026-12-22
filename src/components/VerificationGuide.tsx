import { useState } from 'react';
import { CheckSquare, Square } from 'lucide-react';

interface VerifyStep {
  id: string;
  phase: string;
  title: string;
  command: string;
  expected: string;
}

const VERIFY_STEPS: VerifyStep[] = [
  {
    id: 'build',
    phase: '步骤 1 · 编译打包',
    title: '嵌入 UAC 提权清单、拉取官方签名 wintun.dll 并编译零 CGo 二进制',
    command: 'powershell -ExecutionPolicy Bypass -File .\\build.ps1',
    expected: '生成 dist\\aegis-vpn.exe 与同目录 dist\\wintun.dll，双击自动弹出 Windows UAC 管理员授权框。',
  },
  {
    id: 'wfp-inspect',
    phase: '步骤 2 · 检查 WFP 内核规则',
    title: '连接 VPN 后导出 Windows BFE 实时过滤规则表确认持久化标志生效',
    command: 'netsh wfp show filters file=filters.xml && findstr /i "Aegis" filters.xml',
    expected: '可检索到 AegisTUN SubLayer 下全部 8 条规则，且 flags 包含 FWPM_FILTER_FLAG_PERSISTENT。',
  },
  {
    id: 'ipleak',
    phase: '步骤 3 · 零 IP / DNS / IPv6 泄露验证',
    title: '同时测试浏览器 ipleak.net 与命令行强制直连运营商 DNS（53 端口）',
    command: 'curl.exe -s https://api.ipify.org && nslookup whoami.akamai.net 114.114.114.114',
    expected: '浏览器 ipleak.net 显示 IPv4 均为 VPN 出口 IP、IPv6 无泄露、DNS 列表仅显示隧道内 DoH 节点；命令行强制指定 114.114.114.114 也被 TUN 劫持走 VPN 隧道。',
  },
  {
    id: 'kill-process',
    phase: '步骤 4 · 强杀主进程压测断网锁',
    title: '在管理员终端强制杀死主进程，验证系统是否保持 100% 断网状态',
    command: 'taskkill /F /IM aegis-vpn.exe && ping -n 3 1.1.1.1 && curl.exe -m 4 https://api.ipify.org',
    expected: 'ping 返回“一般故障 (General failure)”且 curl 立即超时失败；物理网卡绝不回退直连。重新打开 aegis-vpn.exe，界面自动识别为“全系统已断网锁定”，点击“断开并关闭断网锁”后网络瞬间恢复。',
  },
  {
    id: 'unplug',
    phase: '步骤 5 · 拔网线 / 禁用物理网卡恢复测试',
    title: '连接状态下拔掉网线或断开 Wi-Fi 等待 12 秒，再重新插回网线',
    command: 'netsh interface set interface "Ethernet0" disable && timeout 15 && netsh interface set interface "Ethernet0" enable',
    expected: '看门狗连续探测节点超时后撤销 TUN 放行并进入 kill_locked 状态；重新联网后 DHCP(68->67) 正常获取内网 IP，但所有公网访问仍被 WFP 死死拦截，确保零泄露。',
  },
];

export function VerificationGuide() {
  const [checked, setChecked] = useState<Record<string, boolean>>({});

  const toggle = (id: string) => {
    setChecked((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const completedCount = Object.values(checked).filter(Boolean).length;

  return (
    <div className="space-y-6">
      <div className="bg-white border border-slate-200 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-slate-900">
            Windows 10 / 11 编译与零泄露验收清单
          </h2>
          <p className="text-xs text-slate-500 mt-1">
            前置环境：Windows 10/11 x64、Go 1.23+、Microsoft Edge WebView2 Runtime（Win11 内置）、管理员权限。
          </p>
        </div>
        <div className="text-xs font-mono tabular-nums text-slate-700 font-semibold">
          已完成验证 {completedCount} / {VERIFY_STEPS.length}
        </div>
      </div>

      <div className="space-y-4">
        {VERIFY_STEPS.map((step) => {
          const isDone = Boolean(checked[step.id]);
          return (
            <div
              key={step.id}
              className="bg-white border border-slate-200 rounded-xl p-5 transition-colors"
            >
              <div className="flex items-start gap-3">
                <button
                  onClick={() => toggle(step.id)}
                  className="mt-0.5 text-slate-500 hover:text-slate-900 shrink-0"
                  aria-label={`标记 ${step.title} 为已完成`}
                >
                  {isDone ? (
                    <CheckSquare className="w-5 h-5 text-emerald-600" />
                  ) : (
                    <Square className="w-5 h-5" />
                  )}
                </button>
                <div className="min-w-0 flex-1 space-y-2.5">
                  <div>
                    <div className="text-xs text-slate-500 font-medium">{step.phase}</div>
                    <h3
                      className={`text-sm font-semibold mt-0.5 ${
                        isDone ? 'line-through text-slate-400' : 'text-slate-900'
                      }`}
                    >
                      {step.title}
                    </h3>
                  </div>
                  <pre className="bg-slate-950 text-slate-100 rounded-lg p-3 text-xs font-mono overflow-x-auto">
                    <code>{step.command}</code>
                  </pre>
                  <div className="text-xs text-slate-600 leading-relaxed">
                    <span className="font-semibold text-slate-900">预期验收结果：</span>
                    {step.expected}
                  </div>
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
