# IPPurityBar (macOS 菜单栏常驻 App)

基于原生 SwiftUI `MenuBarExtra`（macOS 13+，零第三方依赖）构建，不占 Dock 图标。运行时按以下顺序自动选择检测引擎：**设置的仓库目录（`python3 -m ip_purity_check --json`）→ `PATH` 中的 `ip-purity-check --json` → App 内置的零依赖 Python 模块**。若 `.app` 位于 `<repo>/macos/dist/IPPurityBar.app`，会自动回推并默认使用该仓库目录。

## 功能

- 菜单栏常驻显示状态盾牌图标 + 当前评分（绿 `PASS` / 黄 `WARN` / 红 `FAIL` / 灰 `UNKNOWN` 或 `—`）；**启动即测**，默认每 **15 分钟**自动刷新
- **四维评分条（v2.0）**：紧凑展示 **信誉 35% / 服务 35% / 网络 15% / 一致 15%**，兼容读取旧版 v1 JSON 报告
- **2×2 Agent 服务状态卡片**：优先读取 Python 统一输出的 `services` 状态（保留 v1 fallback），独立展示 **Codex / Claude / Gemini / Antigravity** 状态与 API 延迟
- **内置 Safari 内核探测**：使用临时 `WKWebView`（`.nonPersistent()`）对 `claude.ai` 做只读探测，**与 `curl` 证据并存保留**（新增 `claude_web_safari` 检测项，不覆盖 `claude_api` 自身的 `warn`/`fail` 状态）。*注：自定义代理在 macOS 14+ 下通过 `ProxyConfiguration` 生效（支持 `http/https/socks5` 及账密）；macOS 13 或代理格式无法解析时自动跳过 `WKWebView` 探测，避免直连结果误判。*
- **默认折叠检测详情**（固定窗口尺寸不跳动），展开可查看 AbuseIPDB / Scamalytics / IPQS 与全部 8 个 AI 端点明细
- **出口漂移提醒 + 历史持久化**：仅在相同 `scoringVersion` 与 `proxyMode` 的最近 5 条记录间对比（避免跨网络/跨评分版本混算）；仅在成功获取 IPv4 时写入 `~/Library/Application Support/IPPurityBar/history.json`（保留 30 天 / 最多 100 条，弹窗内展示最近 20 条，重装不丢失）
- **多语言与外观主题**：支持 **跟随系统 / 中文 / English** 与 **跟随系统 / 明亮 / 暗黑**，实时切换无需重启（*注：英文模式目前覆盖 App 界面外壳、按钮、标签与漂移提醒，底层检测摘要及 CLI JSON 保持中文*）
- 一键复制当前 IP、底部固定快捷补检链接（`ping0.cc` / `Scamalytics` / `AbuseIPDB` / `BrowserLeaks`）
- 独立「设置」页：定时刷新（手动 / 5m / 15m / 30m）、代理地址、仓库目录，以及可选 **AbuseIPDB / Scamalytics / IPQS** Key（合并为单条记录存入系统钥匙串，优先级高于 `.env`；内置模式下自动尝试读取 `~/.config/ip-purity-check/.env`）
- 打包时已**内置零依赖 Python 模块**，拖入 `/Applications` 即可开箱即用

## 编译与运行

```bash
cd macos
chmod +x build_app.sh
./build_app.sh

# 启动常驻菜单栏
open dist/IPPurityBar.app

# 或打开生成的安装包（内含拖拽到 Applications 的快捷方式）
open dist/IPPurityBar-0.2.1.dmg
```

如需开机自启：将 `dist/IPPurityBar.app` 拖入 `/Applications`，再到「系统设置 → 通用 → 登录项」添加即可。
