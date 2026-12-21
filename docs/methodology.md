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
- **测试方法**：强制 IPv4（`curl -4`）依次请求主源 `https://ipinfo.io/json`、HTTPS 兜底源 `https://ipwho.is/`、分类补充源 `http://ip-api.com/json` 以及纯 IP 兜底源 `https://api.ipify.org?format=json`，获取真实出口 IP、国家码、城市、ASN、组织名称与时区。
- **判断依据**：
  - 主流支持地区（`US`、`JP`、`SG`、`GB`、`DE`、`NL`、`CA`、`AU`、`KR`、`TW`、`FR`）判 `[PASS]`；
  - 常见受限地区（`CN`、`HK`、`MO`、`RU`、`BY`、`IR`、`KP`、`SY`、`CU`、`VE`）判 `[FAIL]`（关键项，扣 40 分，直接决定总评为 `FAIL`）；
  - 其余非主流地区判 `[WARN]`（扣 6 分，提醒人工确认目标平台支持列表）；
  - 若所有 IP 查询源均失败：若**至少 1 个 AI 服务可达**（多为共享 IP 触发查询接口 `429` 限流），判 `[WARN]`（扣 15 分，非关键项）并附各源报错详情；若**全部 AI 服务也不可达**，判 `[FAIL]`（关键项，扣 40 分）。
- **为什么有效**：即使你的 IP 干净、延迟极低，只要出口落在 `HK` 等受限地区，OpenAI / Claude 等服务仍会直接拦截或超时（实测中 HK 节点即为 `10/100 FAIL`）。

### 2. IP 类型判定（住宅/ISP vs 机房 IDC vs Proxy/VPN）
- **测试方法**：交叉 `ip-api.com` 的 `hosting` / `proxy` / `mobile` 字段与 ASN/ISP 关键词表（AWS、Oracle、Akamai/Linode、G-Core Labs、Cloudflare、DigitalOcean、Vultr 等）。
- **判断依据**：
  - `isp/residential` / `mobile`：`[PASS]`（0 扣分）
  - `hosting`（机房/云厂商段）：`[WARN]`（扣 15 分）
  - `proxy/vpn`（被公共库直接标为代理/VPN）：`[FAIL]`（扣 20 分，非关键项；若其余项全满分则仍为 `80/100 PASS`，请结合自身主力号风控容忍度权衡）
  - `unknown`（未能识别）：`[WARN]`（扣 5 分）
- **为什么有效**：AI 平台对“大量未知用户共用同一云厂商或 WARP 出口”最为敏感。公共库标为 `proxy/vpn` 的 IP 通常同时出现在商业风控情报里。

### 3. IPv6 泄漏检测
- **测试方法**：强制 IPv6（`curl -6`）请求 `https://ipinfo.io/json`（超时 4s）。
- **判断依据**：
  - 无 IPv6 出口 → `[PASS]`（无泄漏风险）；
  - 有 IPv6 且与 IPv4 国家一致 → `[PASS]`；
  - 有 IPv6 且与 IPv4 **国家不一致** → `[FAIL]`（关键项，扣 25 分，直接 `FAIL`）。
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
- **延迟与异常状态码**：API 探测 `>= 2.5s` 或 Web 探测 `>= 3s` 判 `[WARN]`（扣 3 分）；其余非预期状态码判 `[WARN]`（扣 4 分）。
- **Cloudflare 质询识别（已针对 `curl` 指纹做降权优化）**：检测响应头 `cf-mitigated: challenge` 及页面特征（如 `Just a moment...`、`challenge-platform`）。
  - **默认 `curl` 模式下**：由于 `claude.ai` 等站点对非浏览器 TLS/HTTP2 指纹（JA3/JA4）极其敏感，连干净出口也经常触发质询。因此工具将其判定为 **`[WARN]`（仅扣 2 分）**，明确标注 `[curl 指纹]`，避免“假阳性固定扣分”掩盖节点本身 API 表现优异的事实。
  - **可选 `curl_cffi` 浏览器 TLS 指纹模式下**（用户按需 `pip install curl_cffi`，非强制依赖）：若模拟浏览器 TLS 指纹后仍触发 Cloudflare 质询，则判定为 **`[FAIL]`（扣 10 分）**。
  - **真实拦截不受影响**：超时、`TLS connect error`、非 Cloudflare 质询的 `403` / `451` / `unsupported_country` 在任何模式下都保持 **`[FAIL]`**。
  - **macOS 菜单栏 App 增强**：`IPPurityBar` 会额外使用临时 `WKWebView`（Safari 内核，`.nonPersistent()`）对 `claude.ai` 做只读探测并覆盖 `Claude Web` 评分（正常 `0`、触发人机验证 `[WARN] -8`、地区/策略拦截 `[FAIL] -12`、超时/连接失败 `[FAIL] -6`、页面脚本读取异常 `[WARN] 0` 避免误判通过）；在 macOS 13 或自定义代理协议/格式无法解析（如缺端口、非 `http/https/socks5`）时自动跳过该覆盖，避免直连结果误判。

### 5. 可选第三方风险库（AbuseIPDB / Scamalytics / IPQS）
- 详见 [api-keys.md](api-keys.md)。配置后自动扣分，未配置则 `[SKIP]` 并生成含当前 IP 的直达网页链接。

---

## 三、综合评分与结论阈值

从满分 **100** 开始累加扣分：

- **`PASS`（80–100 且无关键项失败）**：推荐用于 Codex / Claude / Antigravity 等 Agent 服务。
- **`WARN`（55–79 且无关键项失败）**：可用，但通常存在机房 IP、高延迟或网页端弹盾，建议留意风控或挑选更干净节点。
- **`FAIL`（< 55 或命中任一关键项失败）**：不推荐用于主力账号。关键项包括：无法获取出口、位于受限地区、IPv6 地区泄漏、`openai_api`/`claude_api` 断连或 403/451 拦截。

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
