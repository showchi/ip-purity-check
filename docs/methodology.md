# 测试项目、依据与 Agent 用户提醒

本文解释 `ip-purity-check` 的每一项测试**在测什么、依据是什么、为什么能反映网络是否适合 Codex / Claude / Antigravity 等 AI Agent**，以及工具本身的边界与避坑建议。

---

## 一、为什么单看“某一个欺诈分网站”不够？

很多用户只打开一个查分站，看到“欺诈分 0”就认为绝对安全，但在使用 AI Agent 时依然遇到 **403、频繁人机验证、CLI 连不上、甚至账号风控**。原因在于 AI Agent 实际同时受 **4 层因素**影响：

1. **合规层**：出口国家/地区是否在服务官方支持列表内。
2. **信誉层**：IP 是住宅/ISP 还是共享云机房/WARP？是否被公共库标为 Proxy/VPN 或近期有滥用举报？
3. **泄漏层**：IPv4 走了代理，但 IPv6 / DNS / WebRTC 是否直连暴露了真实地区？
4. **链路层**：目标平台（Web 端、推理 API、OAuth 登录回调）的真实连通性、延迟和 WAF 质询表现如何？

因此本工具把这 4 层拆成可独立归因的检查项并并发执行。

---

## 二、逐项说明：测什么、依据与判断原理

### 1. 出口 IP 与地区合规性
- **测试方法**：强制 IPv4（`curl -4`）并发请求主源 `https://ipinfo.io/json` 与分类补充源 `http://ip-api.com/json`，主源缺少 IP 或国家时再并发兜底 `https://ipwho.is/` 与 `https://api.ipify.org?format=json`，获取真实出口 IP、国家码、城市、ASN、组织名称与时区。
- **判断依据**：
  - 主流支持地区（`US`、`JP`、`SG`、`GB`、`DE`、`NL`、`CA`、`AU`、`KR`、`TW`、`FR`）判 `[PASS]`；
  - 常见受限地区（`CN`、`HK`、`MO`、`RU`、`BY`、`IR`、`KP`、`SY`、`CU`、`VE`）：若由 **HTTPS 源** 确认则判 `[FAIL]`（关键项，扣 40 分，`COUNTRY_RESTRICTED`）；若仅由 **明文 HTTP 源**（如 `ip-api.com`）报告则降权为 `[WARN]`（扣 15 分，非关键项，`COUNTRY_UNVERIFIED_HTTP`），不单独判 `FAIL`；
  - HTTPS 出口查询源不允许重定向到 HTTP。ipwho.is 返回 `success` 字段时仅接受布尔值 `true`，缺少该字段时仍校验 IP 和国家码。
  - 多源返回不同 IP 或不同国家时，禁止跨 IP 合并属性并标记冲突（`IP_SOURCE_MISMATCH`）；
  - 其余非主流地区判 `[WARN]`（扣 6 分，提醒人工确认目标平台支持列表）；
  - 所有 IP 查询源均失败时，若至少一个目标服务可达，出口项为 `WARN`，并附各源报错详情。只有所选服务的核心 API 全部明确发生传输故障，且没有目标 HTTP 响应证据时，才将出口项判为关键 `FAIL`（扣 40 分）。仅有辅助端点超时、代理认证或探测能力不足时，出口项为 `UNKNOWN`。已确认的核心 API 失败仍独立决定总评。
- **为什么有效**：即使你的 IP 干净、延迟极低，只要出口落在 `HK` 等受限地区，OpenAI / Claude 等服务仍会直接拦截或超时（实测中 HK 节点即为 `10/100 FAIL`）。

### 2. IP 类型判定（住宅/ISP vs 机房 IDC vs Proxy/VPN）
- **测试方法**：交叉 `ip-api.com` 的 `hosting` / `proxy` / `mobile` 字段与 ASN/ISP 关键词表（AWS、Oracle、Akamai/Linode、G-Core Labs、Cloudflare、DigitalOcean、Vultr 等）。
- **判断依据（v2.1 轻权重静态属性，适配代理用户定位）**：
  - `isp/residential` / `mobile`：`[PASS]`（0 扣分）
  - `hosting`（机房/云厂商段）：`[WARN]`（信誉维度内扣 8 分，`HOSTING_NETWORK`）
  - `proxy/vpn`（被公共库标为代理/VPN）：`[WARN]`（信誉维度内扣 12 分，`PROXY_TAGGED`）
  - `unknown`（未能识别）：`[UNKNOWN]`（0 扣分，标注 `ASN_UNKNOWN`）
- **为什么有效**：AI 平台对“大量未知用户共用同一云厂商或 WARP 出口”最为敏感。公共库标为 `proxy/vpn` 的 IP 通常同时出现在商业风控情报里。

### 3. IPv6 泄漏检测
- **测试方法**：强制 IPv6（`curl -6`）优先请求 `https://v6.ipinfo.io/json`（超时 4s）；遇到非 200 HTTP 响应（如部分机房段触发 `HTTP 406`）时自动回退独立源 `https://api6.ipify.org?format=json`。
- **判断依据（v2.1）**：
  - 无 IPv6 出口 → `[PASS]`（无泄漏风险）；
  - 有 IPv6 且与 IPv4 国家一致 → `[PASS]`；
  - 有 IPv6 但国家信息缺失 → `[UNKNOWN]`（`IPV6_UNVERIFIED`，不误判为一致）；
  - 有 IPv6 且与 IPv4 **国家不一致** → `[WARN]`（扣 15 分，非关键项，`IPV6_COUNTRY_MISMATCH`）。
- **为什么有效**：不少代理客户端只接管了 IPv4，浏览器或 CLI 却优先走了本地直连的 IPv6，导致目标平台直接看到你的真实地区，造成“明明开了代理还是被判地区不符”。

### 4. 目标 AI Agent 服务并发探测（无需 API Key）

| 探测端点 | 类型 | 覆盖场景 | 通过条件 |
| :--- | :--- | :--- | :--- |
| `https://chatgpt.com/` | Web | ChatGPT 网页登录与对话 | `200/3xx` 且 `< 3s` |
| `https://api.openai.com/v1/models` | API | Codex / OpenAI API | `200/400/401/404/405` 且 `< 2.5s` |
| `https://claude.ai/` | Web | Claude 网页端与账号登录 | `200/3xx` 且 `< 3s`（未触发 CF 质询） |
| `https://api.anthropic.com/v1/messages` | API | Claude Code / Anthropic API | `200/400/401/404/405` 且 `< 2.5s` |
| `https://generativelanguage.googleapis.com/` | API | Gemini API | `200/400/401/404/405` 且 `< 2.5s` |
| `https://cloudcode-pa.googleapis.com/` | API | Antigravity 控制面 API | `200/400/401/404/405` 且 `< 2.5s` |
| `https://daily-cloudcode-pa.googleapis.com/` | API | Antigravity Daily API | `200/400/401/404/405` 且 `< 2.5s` |
| `https://accounts.google.com/` | Web | Google OAuth 登录回调 | `200/3xx` 且 `< 3s` |

> **Antigravity 说明**：Antigravity 使用 `cloudcode-pa.googleapis.com` / `daily-cloudcode-pa.googleapis.com`，与普通 Gemini API 不同。无鉴权探测只能确认**网络可达、延迟和分流是否正确**；“Google 账号归属地区是否合规”需登录后才能判定。

- **为什么不带 Key 返回 `401/404/405` 也算 PASS？**  
  因为这些状态码证明你的 TCP/TLS/代理/地区**已经成功穿过平台边缘防火墙到达业务鉴权层**；如果被地区限制、代理丢包、TLS 重置或 Cloudflare 拦截，你根本拿不到业务层的 `401/405`，而是会收到超时、`TLS connect error`、`403` 或 `cf-mitigated: challenge`。
- **延迟、限流与异常状态码**：API 探测 `>= 2.5s` 或 Web 探测 `>= 3s` 判 `[WARN]`（扣 3 分，`SLOW_RESPONSE`）；`HTTP 429` 判 `[WARN]`（扣 4 分，`SERVICE_RATE_LIMITED`，不降低 IP 信誉）；`HTTP 5xx` 判 `[WARN]`（扣 4 分，`SERVICE_UNAVAILABLE`，不降低 IP 信誉）；其余非预期状态码判 `[WARN]`（扣 4 分，`PROBE_ERROR`）。
- **代理认证**：HTTP 407 或 CONNECT 认证失败时，单项提示 `PROXY_AUTH_REQUIRED`（L1，WARN）。代理响应时间不计入目标 API 延迟或超时，也不补足目标覆盖。缺少核心 API 证据且无已确认关键失败时，总评为 `UNKNOWN`。
- urllib 按 CONNECT 返回的 407 状态码识别代理认证，兼容空白和自定义原因短语。
- **冲突证据**：未命中代理认证或明确挑战时，若 HTTP 429 或 5xx 的完整 JSON 在有效错误字段中包含明确的地区拒绝码（如 `error.code = unsupported_country`），按地区拒绝判定。普通文字、示例数据或截断 JSON 保留限流或服务异常结论。
- curl 与可比的 Safari 探测合计最多覆盖一个 Claude Web 端点。设备离线、探测器异常等本地告警保留在报告中，不能补足 Web 覆盖。
- 重算保留原始检查记录，汇总与建议按原因码归属处理。Antigravity Daily 使用 API 类原因码，Google OAuth 和 Claude Safari 使用 Web 类原因码。
- **地区错误解析**：JSON 超过解析预算且未能确认地区拒绝时，核心 API 标为 `UNKNOWN`，辅助端点（包括 Antigravity Daily）标为 `WARN`。两者均记录 `PROBE_ERROR`，不补足端点覆盖。urllib 读取中断时保留已收到的 HTTP 状态、响应头和可恢复的正文，已确认的地区拒绝、限流和服务异常仍按对应规则判断。
- 重算会根据 IPv6 地址与国家重新判断可比观测。已取消或标记为 `supplemental` 的 IPv6 检查保持原标记，不计入一致性评分。
- **服务分层（L1 / L2 / L3）**：当前工具仅验证 **L1 网络可达性** 与已取得证据的 **L2 访问限制/质询**，不验证 L3 账号登录权限与实际模型推理调用（如 Antigravity `404` 明确标注“仅网关可达，未验证地区/账号资格”）。
- **Cloudflare 质询识别（已针对 `curl` 指纹做降权优化）**：检测响应头 `cf-mitigated: challenge` 及页面特征（如 `Just a moment...`、`challenge-platform`）。
  - **默认 `curl` 模式下**：由于 `claude.ai` 等站点对非浏览器 TLS/HTTP2 指纹（JA3/JA4）极其敏感，连干净出口也经常触发质询。因此工具将其判定为 **`[WARN]`（仅扣 2 分）**，明确标注 `[curl 指纹]`，避免“假阳性固定扣分”掩盖节点本身 API 表现优异的事实。
  - **可选 `curl_cffi` 浏览器 TLS 指纹模式下**（用户按需 `pip install curl_cffi`，非强制依赖）：若模拟浏览器 TLS 指纹后仍触发 Cloudflare 质询，则判定为 **`[FAIL]`（扣 10 分）**。
  - **真实拦截不受影响**：超时、`TLS connect error`、非 Cloudflare 质询的 `403` / `451` / `unsupported_country` 在任何模式下都保持 **`[FAIL]`**。
  - **macOS 菜单栏 App 增强**：`IPPurityBar` 会额外使用临时 `WKWebView`（Safari 内核，`.nonPersistent()`）对 `claude.ai` 做只读探测，并**同时保留 `curl` 与 `WKWebView` 双证据**（不删除原有 `claude_web` 检测项，也不粗暴覆盖 `claude_api` 自身的 `warn`/`fail`）；未设置自定义代理时，macOS 13 及以上均执行探测。设置自定义代理时，macOS 13 跳过探测，macOS 14 及以上仅支持带端口的 `http` 和 `socks5` 代理。Safari 探测也接受 `socks5h`，按 `socks5` 配置处理，不保证与 curl 的 DNS 解析行为一致。自定义 `https` 代理会显式记录为 `skip`，其他不支持的协议或无效配置也跳过探测，避免直连结果误判。详见 [macOS 客户端说明](../macos/README.md)。

### 5. 可选第三方风险库（AbuseIPDB / Scamalytics / IPQS）
- 详见 [api-keys.md](api-keys.md)。有 IPv4 时按有效查询结果计分，未配置的库标为 `[SKIP]`。缺少 IPv4 时不发送风险库请求，仍记录已配置的库和未查询原因。
- AbuseIPDB 的举报次数必须为非负整数。IPQS 的成功标志及返回的风险标志必须为布尔值。格式错误或单库异常记为 `DATA_QUALITY`，不计入成功查询数。

---

## 三、v2.1 四维综合评分与结论阈值

评分引擎输出 `schema_version: 2` / `scoring_version: "2.1"`，将检测划分为四个独立维度，**任一维度不可计算时不重分配权重**（总分输出 `null`）：

| 维度 | 权重 | PASS 最低门槛 | 说明 |
| :--- | :---: | :---: | :--- |
| `reputation`（IP 信誉） | 35% | 70 | 静态网络属性 + 去重组合的风险库情报（`top + 0.25 * second`，上限 45） |
| `services`（服务可达） | 30% | 80 | 仅统计 `--services` 目标服务，共享端点（如 `google_oauth`）不重复计分 |
| `network`（网络质量） | 25% | 60 | 基于核心 API 传输失败比例、冷连均延平滑 Apdex、尾延迟毛刺与同连接热复用均延 |
| `consistency`（出口一致） | 10% | 80 | 多源 IP/国家冲突与 IPv4/IPv6 一致性 |

### 测量精准度与网络质量刻度（v2.1）
- **两波并发隔离**：先以最多 4 路干净并发探测核心 API（启用同进程 `curl -K -` `next` 连接复用热测速，并通过 `curl -w` 拆解 `TCP / TLS / TTFB / 热连`），再并发探测 IPv4/IPv6 与其余 Web 端点，避免并发冷握手风暴自我抬高延迟。
- **`network` 维度评分**：
  - 传输失败按观测比例扣分（`100 × 失败数 / 观测数`，全部超时归 `0`）；
  - 冷连均延连续分段线性扣分（`≤500ms` 满分，`500→900ms` 扣 `0→18`，`900→1500ms` 扣 `18→42`，`1500→2500ms` 扣 `42→65`，`2500→4000ms` 扣 `65→75`，`>4000ms` 封顶扣 `75`）；
  - 尾延迟毛刺惩罚（最慢核心 API `>1500ms` 扣 `6`、`>2200ms` 扣 `12`，捕捉 TCP SYN 丢包重传）；
  - 真实复用连接（`reused == true`）的热连均延底噪扣分（`≤250ms` 扣 `0`，`250→500ms` 扣 `0→10`，`500→1000ms` 扣 `10→22`，`1000→1500ms` 扣 `22→25`，`>1500ms` 封顶扣 `25`）。
- **速度档位分层**：按 `network` 维度分同步展示直观速度档位——`极速`（≥90）、`流畅`（80–89）、`偏慢`（60–79）、`卡顿`（<60）。
- **网络短板软封顶（木桶约束）**：四维分数按整数百分比加权后统一除以 100 取整；当 `network < 60`（卡顿）时，综合分施加软封顶 `min(加权分, max(58, network + 24))`，防止其余长板把明显卡顿节点拉回 85+，同时保留 58 分下限避免单纯偏慢误杀为 `< 55 FAIL`。

评估模式（`assessment_mode`）：`basic`（未配置可选风险库，本身不触发 `WARN`）、`enriched`（已配置且全部成功）、`partial`（已配置但部分查询失败/数据异常，限制推荐结论为 `WARN`）。

- **`PASS`（退出码 `0`）**：必要证据完整、综合分 ≥ 80、全部适用维度达标、无关键失败与重要警告。
- **`WARN`（退出码 `0`）**：综合分 55–79，或任一适用维度低于门槛、`assessment_mode == "partial"`、存在重要提示。
- **`FAIL`（退出码 `2`）**：命中已确认关键失败（保留原始综合分，不强压至 54），或证据充分且综合分 < 55。关键失败仅针对当前 `--services` 所选的目标服务及 HTTPS 确认的受限地区。
- **`UNKNOWN`（退出码 `3`）**：缺少必要证据（有效 IPv4 / 国家 / 目标核心 API）且无已确认关键失败。

---

## 四、已知局限（诚实说明）

1. **`curl` TLS 指纹比真实浏览器更严格**：部分节点在 `curl` 下访问 `claude.ai` 会触发 Cloudflare 质询，但在真实 Chrome/Safari 里可能只是无感过盾或偶发弹盾。**所以 `Claude Web` 弹盾应结合实际浏览器体验交叉判断**，不要把它当成唯一一票否决项。
2. **终端脚本测不到浏览器 WebRTC 泄漏**：若用于新号注册/登录，建议打开报告末尾附带的 `BrowserLeaks` 链接补检一次。
3. **DNS 泄漏未做主动多域探测**：后续如需增强，可考虑增加自建或公开 DNS 回显检测。
4. **单次测速有波动**：云厂商/国际出口链路会受晚高峰波动影响，建议选定候选节点后隔时段复测一次。

---

## 五、给 AI Agent 用户的核心提醒（避坑清单）

1. **长期固定 > 盲目追 0 分**：同一个国家、同一个节点稳定用几个月，远比今天用 0 分美国、明天切新加坡、后天跳韩国安全得多。频繁切换国家是触发账号风控和二步验证的常见诱因。
2. **区分“浏览器代理”和“终端/桌面代理”**：装了浏览器扩展**不会**让 Codex CLI、Claude Code、Antigravity 等终端或桌面进程自动走代理。务必开启 **TUN 模式** 或在终端配置 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`。
3. **关注 `Google OAuth` 而不只是 `API`**：很多工具实测中推理 API 通畅（< 1s），但 `accounts.google.com` 超时（> 8s），这会直接卡死登录和 Token 刷新。
4. **远离万人骑 WARP / 超低价共享出口**：如实测中连续遇到的 `104.28.x.x` Cloudflare WARP 出口，不仅被公共库标为 `Proxy/VPN`，在 Claude 侧还可能直接出现 `TLS connect error` 或频繁弹盾。
5. **保持分流出口一致**：避免“登录/OAuth 走美国、推理 API 走日本、网页端走新加坡”。AI 相关域名尽量收敛到同一个选定的代理策略组。
