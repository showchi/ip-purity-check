# IP Purity Check (`ip-purity-check`)

零第三方依赖（仅使用 Python 3 标准库，优先复用系统 `curl`）的快速体检 CLI，专门检查当前代理出口是否适合 **Codex / OpenAI、Claude / Anthropic、Antigravity / Google** 等 AI Agent 服务，并直接给出 `PASS` / `WARN` / `FAIL` 结论。

## 文档导航

- **[测试项目、依据与 Agent 用户提醒](docs/methodology.md)**：为什么这样测、每项指标的原理、评分阈值、已知局限与避坑清单
- **[API Key 配置说明](docs/api-keys.md)**：哪些检测免 Key、哪些可选需要 Key、怎么申请与安全配置
- **[Homebrew 发行指南](docs/homebrew-release.md)**：从 GitHub Release 到 `brew tap && brew install` 的完整发布步骤
- **[macOS 菜单栏 App (`IPPurityBar`)](macos/README.md)**：原生 SwiftUI `MenuBarExtra` 常驻客户端、DMG 打包与开机自启

## 安装方式

### 本地安装为 CLI（立即可用）

```bash
pip install --editable .
# 或仅运行源码：
python3 -m ip_purity_check
```

### Homebrew 发行（发布到 Tap 后）

```bash
brew tap <YOUR_GITHUB_USER>/tap
brew install ip-purity-check
```

## 快速使用

```bash
# 1. 默认检测（自动读取 HTTP_PROXY / HTTPS_PROXY / ALL_PROXY，或测 TUN 模式）
ip-purity-check

# 2. 显式指定代理（支持 http / https / socks5 / socks5h）
ip-purity-check --proxy http://127.0.0.1:7890
ip-purity-check --proxy socks5h://127.0.0.1:1080

# 3. 强制直连对比 / JSON 输出 / 查看版本 / 调整超时 / 禁用颜色
ip-purity-check --direct
ip-purity-check --json
ip-purity-check --version
ip-purity-check --timeout 5
ip-purity-check --no-color
```

退出码：`PASS` / `WARN` 返回 `0`，`FAIL` 返回 `2`。

## 可选：接入真实欺诈分 API

默认**不需要任何 API Key**即可完成核心体检。若希望自动纳入历史举报和欺诈分，详见 [docs/api-keys.md](docs/api-keys.md)：

```bash
export ABUSEIPDB_API_KEY="你的_key"
export SCAMALYTICS_API_URL="https://api11.scamalytics.com/v3/<你的用户名>/"
export SCAMALYTICS_API_KEY="你的_key"
export IPQS_API_KEY="你的_key"
ip-purity-check
```

## 结论说明

- **PASS（80–100 分，无关键项失败）**：推荐用于 Codex / Claude / Antigravity 等 Agent 服务。
- **WARN（55–79 分，无关键项失败）**：可用，但建议留意风控/弹盾频率或考虑更干净的固定节点。
- **FAIL（< 55 分或命中关键项失败）**：不推荐用于主力账号（如受限地区、IPv6 泄漏、核心 API 断连）。

## 运行测试

```bash
python3 -m unittest discover -s tests -v
```
