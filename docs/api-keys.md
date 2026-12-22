# API Key 配置说明

`ip-purity-check` 默认**零 API Key 也能完整运行**，但接入第三方风险库 API 后，可以把原本需要点开网页人工核对的“欺诈分 / 历史滥用举报次数”自动化纳入总分计算。

---

## 一、免 Key vs 需要 Key 的项目总览

| 检测模块 | 是否需要 API Key | 默认数据源 | 未配置 Key 时的行为 |
| :--- | :--- | :--- | :--- |
| 出口 IP / 国家 / 城市 / ASN / 时区 | **不需要** | `ipinfo.io/json`（兜底 `ipwho.is` / `api.ipify.org`） | 正常运行（免费公开额度） |
| IP 类型（`hosting` / `proxy` / `mobile`） | **不需要** | `ip-api.com/json` + 关键词交叉规则 | 正常运行（免费公开额度） |
| IPv6 泄漏检测 | **不需要** | `curl -6 ipinfo.io/json` | 正常运行 |
| AI Agent 8 大端点连通性与风控探测 | **不需要** | 官方 Web / API 端点无鉴权探测 | 正常运行 |
| **AbuseIPDB 历史滥用举报** | **需要（可选）** | `api.abuseipdb.com/api/v2/check` | 自动标为 `[SKIP]`，末尾附上带当前 IP 的网页直达链接 |
| **Scamalytics 欺诈分** | **需要（可选）** | 用户专属 endpoint（如 `api11.scamalytics.com/v3/<user>`） | 自动标为 `[SKIP]`，末尾附上 Scamalytics 网页直达链接 |
| **IPQualityScore (IPQS) 欺诈分** | **需要（可选）** | `ipqualityscore.com/api/json/ip` | 自动标为 `[SKIP]`，末尾附上网页直达链接 |

> **说明**：我们**不会**要求你提供 OpenAI、Anthropic 或 Google 的 API Key。对官方 API 的连通性探测只发送无鉴权请求，利用 HTTP `401 / 404 / 405` 即可判断网络层可达且未被地区/WAF 拦截，零账号风险、零 Token 费用。

---

## 二、需要你自行申请的可选 Key

### 1. AbuseIPDB（`ABUSEIPDB_API_KEY`）

- **查什么**：过去 90 天内该出口 IP 被全球管理员/防火墙举报的恶意行为次数与置信分（`abuseConfidenceScore`，0–100）。
- **申请方式**：在 [AbuseIPDB](https://www.abuseipdb.com/) 注册免费账号，进入 Account → API 创建 Key。
- **免费额度**：通常支持每日约 1,000 次免费查询（以官网最新策略为准），个人日常体检完全用不完。
- **评分规则（v2.0 信誉维度内）**：
  - `abuseConfidenceScore >= 50`：`[FAIL]` 高风险（扣 25 分，`REPUTATION_HIGH_RISK`）
  - `abuseConfidenceScore >= 15` 或 举报次数 `>= 5`：`[WARN]` 轻中度历史举报（扣 10 分）
  - 缺失/非数字/超出 `0–100` 范围：`[UNKNOWN]`（`DATA_QUALITY`）；网络/429/鉴权/HTTP 异常：`[WARN]`（扣 0 分，`DATA_QUALITY`）
  - 其他：`[PASS]` 干净（不扣分）

### 2. Scamalytics（`SCAMALYTICS_API_URL` + `SCAMALYTICS_API_KEY`）

- 地址和密钥需在同一处成对配置。进程环境已提供任一字段时，不从 `.env` 补齐另一项。外层或内层返回错误、状态或风险等级类型异常时，记录 `DATA_QUALITY`，不计入查询成功数。
- **查什么**：IP 欺诈分（`0–100`）与风险等级（`low` / `medium` / `high` / `very high`），支持 v3 嵌套 JSON 与扁平 JSON 两种返回格式。
- **申请方式**：在 [Scamalytics](https://scamalytics.com/) 申请免费 API Key（每月约 5,000 次，以官网最新政策为准），批准后从邮件获取专属 API URL（**强制 `https://`**，请勿包含 `?key=...&ip=...`，工具会自动拼接参数）和 API Key。
- **评分规则（v2.0 信誉维度内）**：
  - `score >= 75` 或 `risk` 为 `"very high"` / `"very_high"`：`[FAIL]` 高风险（扣 25 分，`REPUTATION_HIGH_RISK`）
  - `score >= 40` 或 `risk == "high"`：`[WARN]` 偏高风险（扣 12 分）
  - `score >= 20` 或 `risk == "medium"`：`[WARN]` 中度风险（扣 5 分）
  - 缺失/非数字/超出 `0–100` 范围：`[UNKNOWN]`（`DATA_QUALITY`）；网络/`429`/`401/403`/非 `200`/非 `https://`/含查询参数：`[WARN]`（扣 `0` 分，`DATA_QUALITY`）
  - 其他：`[PASS]` 低风险（不扣分）。

### 3. IPQualityScore（`IPQS_API_KEY`）

- **查什么**：对代理/VPN/Tor 识别非常严格的综合欺诈分（`fraud_score`，0–100），以及 `proxy` / `vpn` / `tor` / `recent_abuse` 布尔标记。
- **申请方式**：在 [IPQualityScore](https://www.ipqualityscore.com/) 注册免费账号，在控制台获取 API Key。
- **免费额度**：一般按月提供免费额度（以官网最新策略为准）。
- **评分规则（v2.0 信誉维度内，避免对正常代理过度判定）**：
  - `recent_abuse == true` 或 `fraud_score >= 90`：`[FAIL]` 高风险（扣 25 分，`REPUTATION_HIGH_RISK`）
  - `fraud_score >= 85`：`[WARN]` 偏高风险（扣 12 分）
  - `fraud_score >= 70` 或命中任一 `proxy/vpn/tor` 标记：`[WARN]` 中度风险/代理特征（扣 6 分）
  - 缺失/非数字/超出 `0–100` 范围：`[UNKNOWN]`（`DATA_QUALITY`）；网络/`429`/非 `200`/API 失败：`[WARN]`（扣 0 分，`DATA_QUALITY`）
  - 其他：`[PASS]` 低风险（不扣分）

> 多风险库组合计分采用去重有限累积策略：`最高单源扣分 + 次高源扣分 × 25%`（封顶 45 分），不无限叠加同一风险。

---

## 三、如何安全地配置环境变量

仅在需要时于终端导出，或放在本地 `.env` 文件中（权限建议 `chmod 600 .env`，工具启动时会自动加载当前目录 `.env` 中白名单内的 `ABUSEIPDB_API_KEY`、`SCAMALYTICS_API_URL`、`SCAMALYTICS_API_KEY` 与 `IPQS_API_KEY`；在 macOS 菜单栏 App 内置模式下若未填写仓库目录，也会自动尝试读取 `~/.config/ip-purity-check/.env`），**不要把 Key 写死到代码或提交进 Git 仓库**：

```bash
# 临时生效（当前终端窗口）
export ABUSEIPDB_API_KEY="你的_abuseipdb_key"
export SCAMALYTICS_API_URL="https://api11.scamalytics.com/v3/<你的用户名>/"
export SCAMALYTICS_API_KEY="你的_scamalytics_key"
export IPQS_API_KEY="你的_ipqs_key"

ip-purity-check
```

若想长期使用，可写入你本地的 `~/.zshrc` 或 `~/.bashrc`，然后执行 `source ~/.zshrc`。

---

## 四、未来若扩展的可能数据源（均可选）

- **ipinfo.io Token（`IPINFO_TOKEN`）**：目前免 Token 足够个人使用；若未来面向团队高频调用触发限流，再补充即可。
