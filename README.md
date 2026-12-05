<div align="center">
  <img src="docs/images/icon.png" alt="Claude Network Guard" width="104" />

  # Claude Network Guard

  **让 Mac 上的 Claude 留在你选定的网络，而不是随着系统自动换线。**

  为新加坡留学生的短期旅行场景设计的轻量 macOS 网络保护工具。

  ![Version](https://img.shields.io/badge/version-0.9.3-475569) ![Status](https://img.shields.io/badge/status-preview-E0A458) ![Platform](https://img.shields.io/badge/macOS-Apple%20Silicon-111827) ![License](https://img.shields.io/badge/license-MIT-16A34A)

  **简体中文** · [English](README.en.md)

  [为什么做它](#为什么做它) · [四种模式](#四种模式) · [安装与使用](#安装与使用) · [使用边界](#使用边界) · [实测状态](#实测状态)

  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/running-dark.png">
    <img src="docs/images/running.png" alt="Claude Network Guard 保护会话界面" width="840" />
  </picture>

  <sub>界面截图使用示例数据；版本 0.9.3 为预览版。</sub>
</div>

> [!IMPORTANT]
> 本项目是独立、非官方的网络线路管理工具，不是 VPN、代理节点服务或账号保护工具。**不保证零泄漏、不保证账号不受限制，也不能改变 Claude 的服务地区或使用资格。** 请先阅读 [使用边界](#使用边界) 和 Anthropic 的 [支持地区政策](https://www.anthropic.com/legal/supported-regions)、[服务条款](https://www.anthropic.com/legal)。新加坡属于支持地区，中国大陆不在支持地区列表中；即使漫游出口显示新加坡，也不代表在中国大陆使用 Claude 获得授权。

## 为什么做它

在 NTU、NUS 等新加坡高校学习的同学，常在假期、短期返乡或旅行时继续携带新加坡 SIM 卡与 Mac。国际漫游使手机在境外仍可能通过原运营商出口联网，但具体出口取决于运营商、套餐、漫游网络及路由策略，并非所有漫游都会获得新加坡 IP。

Mac 同时连接手机、Wi-Fi 和 VPN 时，可能因 USB 松动、热点消失、VPN 重连或路由变化而自动使用另一条网络。对于希望维持一致网络出口的人，这种无感切换很难察觉。

Claude Network Guard 的设计目标很简单：**在允许使用 Claude 的场景内，让用户先检查并认可线路，再由本机保护机制减少意外换线风险。** 不修改 Claude、不提供网络节点，不需要将聊天内容交给第三方中转服务。

<table>
<tr>
<td width="33%"><strong>独立线路</strong><br>USB 模式让受控 Claude 使用 iPhone 线路，其他 Mac 应用通常继续使用原网络。</td>
<td width="33%"><strong>先检查，再启动</strong><br>核对出口 IP、线路和隔离组件，由用户决定是否认可。</td>
<td width="33%"><strong>异常阻断</strong><br>检测到线路异常时尝试阻断；恢复需要重新检查，不自动放宽保护。</td>
</tr>
</table>

## 四种模式

| 模式 | Claude 的线路 | Mac 其他应用 | Guard 的行为 |
| --- | --- | --- | --- |
| 当前网络（普通） | Mac 当前网络 | 正常使用 | 不提供严格线路隔离 |
| **iPhone USB 专线** | 指定 iPhone USB | 通常仍用 Wi-Fi / VPN；不连时也走 USB | 进程隔离、USB 转发、PF 规则、出口复核 |
| iPhone 无线热点 | Mac 当前的手机热点 | 也使用热点 | 锁定所选线路并监测出口 |
| Mac VPN | Mac 当前全局 VPN | 通常也使用 VPN | 锁定所选线路并监测出口 |

USB 模式下 Mac 另有 Wi‑Fi / VPN 时，会拿它作隔离对照，两个出口必须不同（Wi‑Fi 不能连同一台手机的热点）；不连 Wi‑Fi、只插 USB 也可以启动，这时整台 Mac 都走手机。无线热点模式下整台 Mac 可能消耗漫游流量；USB 模式也可能因严格 DNS、自检等产生额外流量，并非只有聊天数据走手机。

<details>
<summary><strong>技术原理：为什么不只是检查 IP？</strong></summary>

```mermaid
flowchart LR
  A["Guard 界面"] --> B["后台守护进程"]
  B --> C["PF 防火墙 / 线路监测"]
  A --> D["受控 Claude Desktop"]
  D --> E["受控子进程"]
  D --> F["USB 转发器"]
  E --> C
  F --> G["选定的 iPhone USB"]
  C --> G
  H["其他 Mac 应用"] --> I["原网络"]
```

USB 模式结合受限进程组、进程级限制、macOS PF 防火墙及绑定网卡的转发器。VPN / 热点模式则使用所选系统线路的锁定策略。后台独立于界面运行；恢复期间暂停受控进程，完成检查后再继续。以上是设计与源码行为，不等同于所有异常情况下的零泄漏证明。

更多实现细节见 [技术架构](ARCHITECTURE_USB.md)。

</details>

## 安装与使用

### 环境要求

| 项目 | 当前范围 |
| --- | --- |
| Mac | Apple Silicon；开发记录主要来自 M1 Pro、macOS 27.2/27.2.1 |
| macOS | 代码最低目标 macOS 13；其他系统版本未完成兼容性验证 |
| 手机 | iPhone，支持个人热点；Android 未适配 |
| 浏览器（USB 模式） | 首次认可 USB 出口需要 Chrome、Edge、Brave 等 Chromium 浏览器打开检测网站；只有 Safari 时无法完成这一步 |
| Claude | 已安装的官方签名 Claude Desktop；不是网页版或独立 CLI |
| 安装 | Xcode Command Line Tools、管理员权限；不需要 Apple 开发者账号或自建服务器 |

### 1. 安装

先完全退出 Claude（⌘Q）；从可信来源获取并审查代码，再在系统终端执行：

```bash
git clone https://github.com/z3Ra1n/claude-network-guard.git ~/ClaudeNetworkGuard
cd ~/ClaudeNetworkGuard
./install.sh
```

安装脚本在本机编译 App、安装具有管理员权限的后台组件和系统服务。请自行输入管理员密码，不要将密码交给 AI 或他人。若系统提示安装命令行工具，安装完成后重新执行。首次打开后保留 Guard 的后台项目，按需启用通知。

> 当前为源码安装预览版，不宣称已通过 Apple 公证。安装前可审查 [安装脚本](install.sh) 和 [后台组件脚本](scripts/install-component.sh)。

### 2. 开始保护

1. 在符合服务地区和条款要求的环境中，确认 Claude Desktop 已正常登录，并完全退出。
2. 选择线路模式，点击「检查线路」。iPhone USB 需解锁、信任电脑并开启个人热点；使用漫游前自行确认套餐和费用。
3. 点击「打开检测网站」，查看实际出口及相关信息。USB 检测使用临时空白浏览器资料，不是你的日常浏览器会话；不要在其中登录任何账号。
4. 确认检查结果符合自己的要求，再点击「认可并启动」。只有通过启动检查后才打开受控 Claude。
5. 若状态变红，停止继续操作，检查原因；根据界面提示恢复或结束会话。用完点击「停止并退出 Claude」。

<table>
<tr><td width="50%" align="center"><b>启动前 · 核对出口</b></td><td width="50%" align="center"><b>异常时 · 阻断并等待处理</b></td></tr>
<tr><td><img src="docs/images/approve.png" alt="认可出口界面" width="420"/></td><td><img src="docs/images/cut.png" alt="断线界面" width="420"/></td></tr>
</table>

## 使用边界

### 只保护从 Guard 启动的 Claude Desktop

| 场景 | 保护范围 |
| --- | --- |
| 桌面聊天、内置浏览器、Code、内置终端及继承隔离身份的命令 | 主要保护对象；历史版本有部分实测 |
| 本地 MCP、子代理、Cowork | 取决于实际执行位置及进程身份；云端任务由服务方执行，本地虚拟机及所有 MCP 实现未全面验证 |
| Chrome、ego（Egolet）、Safari 等外部浏览器；Claude in Chrome 等扩展 | **不属于受控 Claude 会话** |
| 手机 Claude App、网页登录、Dock/Spotlight 独立启动、独立 Terminal / VS Code CLI | **不属于保护范围** |
| Computer Use 或 AppleScript 打开的其他 App、系统服务、模拟器 | 不保证继承隔离；仍可能使用原网络 |

> [!WARNING]
> **保护期间不要在 Chrome、ego（Egolet）或其他外部浏览器、插件、手机 App 中登录或使用 Claude，也不要把临时检测浏览器当作登录窗口。** 第三方 OAuth、SSO、重新认证、账号登录记录等流程可能离开受控进程，Guard 不保证它们的网络出口。若 Claude 要求重新登录，请停止保护并在符合服务条款的正常环境中完成认证。建议关闭 Claude 开机自启，并退出外部 Claude 标签页和扩展。

服务地址拦截是额外的尽力防护，不是浏览器级隔离；共享 CDN、外部代理和未覆盖地址可能绕过它。即便某次实测成功拦截 ego，也不意味着 Chrome 或任意浏览器全部受保护。

### 网络与安全限制

- **物理线路断开与公网 IP 改变不同。** 当前后台调度周期为 250 ms，出口复核名义周期约 5 秒；实际发现、阻断时间受任务排队和网络请求影响，不是硬实时上限。
- 手机运营商常同时用几个出口 IP、按连接轮换。Guard 检查时会多读几轮，把这组都列出来；只有全部属于同一运营商、同一地区才允许整组认可。之后出现组外的新 IP 一律断网，由你判断要不要放行（同运营商、同地区才给放行选项）。
- 网卡仍连接但出口变成认可那组以外的 IP 时，可能在检测到之前已有流量发出。0.9.1 起在连续检测不到出口达到约 60 秒时尝试阻断，不能保证恰好 60 秒内断网。
- PF 被其他软件清空、系统扩展接管 DNS / 网络流量、未登记的本地代理端口、共享 CDN、进程豁免等都可能形成保护缺口。
- 严格 DNS 会影响系统解析路径；断线时为其他应用恢复默认 DNS。IPv6、UDP、QUIC、部分直连、内网服务可能受限，实际兼容性因环境而异。
- Guard 不控制 macOS 推送、证书查询、外部应用、截图或文件中包含的 IP / 位置信息，也不隐藏设备指纹、登录身份或账号历史。
- 界面崩溃后后台可能继续保护，但重开只能识别并结束遗留会话，不能完整接管。USB 原代理端口无法复用时需要重新启动 Claude。
- 本地存储认可记录和会话状态；界面默认隐藏 IP 不代表系统文件或诊断数据不存在 IP。分享日志与截图前请自行脱敏。

详见 [完整边界说明](BOUNDARIES.md)。本项目不承诺零泄漏、固定出口、账号安全、订阅持续可用或流量费用。

## 实测状态

**功能已实现不等于完成发布验收。** 当前源码为 0.9.3，已在新加坡本地手机线路上实测 USB 与热点的主要流程；其余项目以历史版本记录为主，不能直接作为新版所有修复的验收证明。

| 项目 | 目前证据 |
| --- | --- |
| USB、无线热点基本保护 | 0.9.3 实机：检查、认可、启动、停止均通过 |
| 全局 VPN 基本保护 | 历史版本有实机记录；0.9.2 之后未复测 |
| USB 下聊天、Code、内置浏览器、部分命令 | 历史版本有实机记录；0.9.3 USB 会话连续使用约 2 小时 |
| 0.9.3 整组认可出口 IP（运营商轮换出口） | 0.9.3 实机：认可 2 个轮换出口、USB 检测网站窗口、启动自检通过 |
| 0.9.3 组外新 IP 交由用户放行 | 已有代码，实机尚未遇到 |
| 停止后清理、普通模式恢复 | 0.9.3 实机通过（残留的受保护进程由后台结束后才撤销规则） |
| USB 断线 / 恢复（0.9.1 起改为先暂停、检查通过再放行） | 0.9.3 实机：拔线约 1 秒内断网；插回后检查、暂停受保护进程、自检通过再放行，恢复后出口仍在认可组内。0.9.3 整体抓包待复验 |
| 原端口恢复、遗留会话处理、升级回滚、组件构建号核对 | 升级与构建号核对已在多次安装中走通；其余待完整实机验收 |
| 公网 IP 真实变化、睡眠唤醒、重启、长期运行、原生 IPv6 | 未完成验证 |
| 真实跨境漫游及不同运营商 / 套餐 | 未完成验证；不承诺新加坡出口 |

### Claude 订阅与账号

| 套餐 | 验证范围 |
| --- | --- |
| Pro | 作者日常使用的套餐；历史记录来自已登录桌面会话。尚未完成 0.9.3 跨境漫游验证 |
| Max / Ultra | 未专项验证，不保证兼容性 |
| Free / Team / Enterprise 等 | 未专项验证，不保证兼容性 |

Guard 不针对套餐提供账号级保护，**Pro 也不例外**。任何短期网络测试只能说明对应条件下观察到的网络行为，不能证明账号不会被限制。不要为了测试而违反服务地区政策或条款。

测试细节：[历史实测](VERIFICATION.md) · [复现实机验收](ACCEPTANCE.md)。

## 常见问题

<details>
<summary>为什么检测到新加坡 IP 不等于安全或获得访问资格？</summary>

IP 检测只是对当前网络出口的观察，不是身份或地区合规证明，也不是服务商的风控评估。运营商可以改变路由，服务方也可能依据其他信号判断使用资格。
</details>

<details>
<summary>为什么认可的是“一组” IP？</summary>

手机网络（例如 Singtel）往往同时用好几个出口 IP，访问不同网站、甚至同一网站的两次连接，看到的 IP 都可能不同。只认一个 IP 会让启动和恢复反复失败。Guard 因此在检查时多读几轮，把同一条线路的出口都找出来，确认全部同一运营商、同一地区后整组认可。组外的新 IP 不会自动放行。
</details>

<details>
<summary>USB 专线能与 Mac 的 VPN 并行吗？</summary>

一款整机 VPN 有历史实测记录，但其他 VPN、透明代理、DNS 扩展可能发生冲突。若自检失败，停止保护，不要强行跳过检查。
</details>

<details>
<summary>软件变红、界面崩溃或无法恢复怎么办？</summary>

先查看界面提示。恢复需重新检查；若旧代理端口无法恢复，或界面提示后台遗留会话，结束会话后重新启动。无法确认保护状态时，不要继续使用 Claude。
</details>

<details>
<summary>Guard 会上传数据吗？</summary>

项目不提供自己的中转服务器或遥测服务。出口检查会访问 Cloudflare、AWS checkip、ipify、icanhazip 等公开服务；手动检测网站和试连 Claude 也会向对应服务发出请求。第三方会看到请求的出口 IP。具体数据处理以源码与第三方政策为准。
</details>

## 更新与卸载

停止会话、退出 Guard 和 Claude 后，在源码目录执行：

```bash
git pull --ff-only
./install.sh
```

卸载：

```bash
./uninstall.sh
```

0.9.1 起加入安装失败回滚与部分中断恢复逻辑，但不是所有系统故障都能自动恢复；若安装中断或版本不一致，请检查状态并重新安装，不要在未确认组件可用时启动严格模式。

## 项目文档

| 文档 | 内容 |
| --- | --- |
| [BOUNDARIES.md](BOUNDARIES.md) | 已知限制、外部应用与网络边界 |
| [ARCHITECTURE_USB.md](ARCHITECTURE_USB.md) | USB、PF、DNS 与守护进程实现 |
| [VERIFICATION.md](VERIFICATION.md) | 按版本记录的实测证据 |
| [ACCEPTANCE.md](ACCEPTANCE.md) | 可复现的验收步骤 |

## 开源与反馈

欢迎通过 [Issue](https://github.com/z3Ra1n/claude-network-guard/issues) 报告问题，提交时请注明 Guard 版本、macOS 版本、网络模式和脱敏后的日志。欢迎 PR；如果项目对你有帮助，也欢迎 Star。

本项目使用 [MIT License](LICENSE)，按原样提供。Claude 为 Anthropic 的商标；本项目与 Anthropic、NTU、NUS 或任何运营商无隶属、合作或背书关系。
