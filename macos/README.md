# IPPurityBar (macOS 菜单栏常驻 App)

基于原生 SwiftUI `MenuBarExtra`（macOS 13+，零第三方依赖）构建，不占 Dock 图标。运行时按以下顺序自动选择检测引擎：**设置的仓库目录（`python3 -m ip_purity_check --json`）→ `PATH` 中的 `ip-purity-check --json` → App 内置的零依赖 Python 模块**。若 `.app` 位于 `<repo>/macos/dist/IPPurityBar.app`，会自动回推并默认使用该仓库目录。

## 功能

- 菜单栏常驻显示状态盾牌图标 + 当前评分（绿 `PASS` / 黄 `WARN` / 红 `FAIL` / 灰 `UNKNOWN` 或 `—`）；**启动即测**，默认每 **15 分钟**自动刷新
- **四维评分条（v2.1）与速度档位**：顶栏同步展示结论与速度档位胶囊（`极速 / 流畅 / 偏慢 / 卡顿`），四维条紧凑展示 **信誉 35% / 服务 30% / 网络 25% / 一致 10%**（自动兼容旧版 v2.0 与 v1 JSON 报告），点击任意维度卡可直达聚焦查看对应分组及冷/热连接耗时拆解
- **2×2 Agent 服务状态卡片**：优先读取 Python 统一输出的 `services` 状态（保留 v1 fallback），独立展示 **Codex / Claude / Gemini / Antigravity** 状态与 API 延迟
- **内置 Safari 内核探测**：使用临时 `WKWebView`（`.nonPersistent()`）对 `claude.ai` 做只读探测，**与 `curl` 证据并存保留**（新增 `claude_web_safari` 检测项，不覆盖 `claude_api` 自身的 `warn`/`fail` 状态）。*注：自定义代理在 macOS 14+ 下通过 `ProxyConfiguration` 支持 `http` / `socks5`（含账密）。Safari 探测也接受 `socks5h`，按 `socks5` 配置处理，不保证与 curl 的 DNS 解析行为一致。`https://` 自定义代理暂不支持 WKWebView TLS 配置，会显式写入 `skip` 记录（仅保留 CLI 检测结果）。macOS 13 下若设置自定义代理则跳过 `WKWebView` 探测，未设置自定义代理时仍会执行。*
- **默认折叠检测详情**（固定窗口尺寸不跳动），展开可查看 AbuseIPDB / Scamalytics / IPQS 与全部 8 个 AI 端点明细
- **出口漂移提醒 + 历史持久化**：仅在相同 `scoringVersion`、`proxyMode` 与无凭据 `proxyIdentity` 的最近 5 条记录间对比（避免跨网络/跨评分版本/跨自定义代理混算）；仅在成功获取 IPv4 时写入 `~/Library/Application Support/IPPurityBar/history.json`（保留 30 天 / 最多 100 条，弹窗内展示最近 20 条，重装不丢失）
- **多语言与外观主题**：支持 **跟随系统 / 中文 / English** 与 **跟随系统 / 明亮 / 暗黑**，实时切换无需重启（App 界面、顶栏结论胶囊、2×2 Agent 卡片、全部检测明细与错误提示均随语言即时切换，底层 CLI JSON 保持向后兼容）
- 一键复制当前 IP、底部固定快捷补检链接（`ping0.cc` / `Scamalytics` / `AbuseIPDB` / `BrowserLeaks`）
- 独立「设置」页：定时刷新（手动 / 5m / 15m / 30m）、代理地址、仓库目录，以及可选 **AbuseIPDB / Scamalytics / IPQS** Key（合并为单条记录存入系统钥匙串，优先级高于 `.env`；内置模式下自动尝试读取 `~/.config/ip-purity-check/.env`）
- 打包时已**内置零依赖 Python 模块**，拖入 `/Applications` 即可开箱即用

## 检测与保存行为

- 代理、仓库目录和风险库凭据在保存成功后生效，返回时放弃未保存的修改。更换 Scamalytics 地址会清空草稿中的旧密钥，请重新填写。保存后清除当前评分和出口显示，保留历史记录。
- 主检测 CLI 最多等待 60 秒，离线重算最多等待 10 秒，两者的时限均涵盖管道读写与进程退出。主检测超时会提示错误，离线重算超时会使用本地回退逻辑。
- Safari 结合主文档 HTTP 状态、挑战响应头和页面内容判定。未确认 Claude 域名或页面为空时不能判定通过。页面加载完成后有独立的 3 秒检查时间，页面检查超时不算连接失败。
- 检测中点击「保存并检测」会在当前任务结束后按最新保存的配置重测。过期结果不会更新界面或写入历史。
- 若启动时未能读取钥匙串，保存前会重试读取。读取仍失败时不会写入。若恢复了旧凭据，设置页会先回填并提示重新填写改动，避免用不完整的表单覆盖已有记录。

## 编译与运行

```bash
cd macos
chmod +x build_app.sh
./build_app.sh

# 启动常驻菜单栏
open dist/IPPurityBar.app

# 或打开生成的安装包（内含拖拽到 Applications 的快捷方式）
open dist/IPPurityBar-0.2.2.dmg
```

如需开机自启：将 `dist/IPPurityBar.app` 拖入 `/Applications`，再到「系统设置 → 通用 → 登录项」添加即可。
