# 可选风险库与本地缓存

默认检测无需密钥。IP 信息、各服务网络探测、地区比对和测速均可独立运行。默认无需 OpenAI、Anthropic 或 Google 的账号和模型 API Key。只有显式启用 [`--verify`](methodology.md#本机客户端实测) 才会尝试通过本机客户端调用模型，可能消耗账号额度。

需要核对历史举报、欺诈分或代理标记时，可以单独配置下列服务。每次未命中缓存的查询会将检测到的 IPv4 提交给对应供应商，可能消耗其查询额度。价格、额度和可用字段请查阅供应商账户。

## 配置方法

| 数据源 | 配置字段 | 查询内容 |
| --- | --- | --- |
| [AbuseIPDB](https://www.abuseipdb.com/) | `ABUSEIPDB_API_KEY` | 过去 90 天的滥用置信分和举报次数 |
| [Scamalytics](https://scamalytics.com/) | `SCAMALYTICS_API_URL` 和 `SCAMALYTICS_API_KEY` | 欺诈分和风险等级，兼容扁平及嵌套响应 |
| [IPQualityScore](https://www.ipqualityscore.com/) | `IPQS_API_KEY` | 欺诈分及 `proxy`、`vpn`、`tor`、`recent_abuse` 标记 |

CLI 从进程环境及当前工作目录的 `.env` 读取这些字段。环境变量优先。以下为 `.env` 示例，可只填写需要的库。使用真实密钥时请限制文件权限，例如 `chmod 600 .env`，并确保不会将其提交到 Git。

```dotenv
ABUSEIPDB_API_KEY=替换为自己的密钥
SCAMALYTICS_API_URL=https://api11.scamalytics.com/v3/替换为自己的用户名/
SCAMALYTICS_API_KEY=替换为自己的密钥
IPQS_API_KEY=替换为自己的密钥
```

Scamalytics 地址和密钥需来自同一配置来源。进程环境只要提供了其中任意一项，就不会从 `.env` 补齐另一项。使用供应商分配的 HTTPS 地址，不要添加查询参数，工具按需附加凭据和 IP。

macOS 菜单栏客户端可在设置中填写并保存到系统钥匙串。内置引擎模式未指定仓库时，可使用 `~/.config/ip-purity-check/.env`。自动刷新也会遵循风险库缓存规则。

## 如何看单库结果

下表为工具 v3.1 采用的阈值，先检查高危，再检查提示。其余有效数据记为通过。单库结果只参与 IP 风险判定。

| 数据源 | 高危 `fail` | 提示 `warn` |
| --- | --- | --- |
| AbuseIPDB | 置信分 ≥50 | 置信分 ≥15，或有任何历史举报。保留实际举报次数 |
| Scamalytics | 分数 ≥75，或等级 `very high` / `very_high` | 分数 ≥20，或等级 `medium` / `high`。分数 ≥40 或 `high` 单列偏高 |
| IPQS | 分数 ≥90，或 `recent_abuse=true` | 分数 ≥70，或存在代理、VPN、Tor 标记。分数 ≥85 单列偏高 |

所有分值须为 0–100 的整数。AbuseIPDB 举报次数必须是非负整数，若返回中明确包含 `ipAddress`，还要与查询 IPv4 相同。IPQS 的成功标志及返回的风险标记须为布尔值。网络失败、配额不足、鉴权错误、异常结构和单库故障会记录 `DATA_QUALITY`，不计为成功。未配置的风险库跳过，缺少 IPv4 时不发起查询。

应用分别展示有效库数与已配置库数。只配置一个库，即使该库查分为 0，仍不足以确认低风险。详见[风险等级和参考分](methodology.md)。

同一次请求还可取得以下可选属性，无需再发请求。只保留已知类型与明确的布尔值，字段缺失或不识别时不补成阴性。

- [AbuseIPDB](https://docs.abuseipdb.com/api/v2) 的 `usageType`、`isTor` 用于提示网络类型和 Tor 出口。
- [IPQS](https://www.ipqualityscore.com/documentation/proxy-detection-api/response-parameters) 的 `connection_type`、`shared_connection` 用于提示网络类型和可能共享。字段取决于供应商返回内容及账号方案。住宅特征无法证明独享，可能共享也不能证明存在滥用。

## 可选的 Spur 查询

仅当显式指定 `--spur`，且进程环境中有 `SPUR_TOKEN` 并取得 IPv4 时，工具才把该地址提交到 [Spur Context API](https://docs.spur.us/context-api)。请通过可信的环境变量管理方式传入令牌。工具不从当前工作目录的 `.env` 加载这个令牌，也不提供明文命令行参数。

每次启用都可能使用一次查询额度，结果不进入三库缓存，也不改变 `2/3`、`3/3` 的分母。工具核对返回的 IP 后只保留可识别的网络类型、匿名隧道标记和 `client.count` 等观测。[Spur 对该计数的说明](https://docs.spur.us/knowledgebase/faqs/what-does-client-count-mean-in-spurs-data)解释了为什么无法据此推算人数。缺少令牌、配额耗尽或响应无法核对时提示缺证。

## 缓存与隐私

- 每个库按 IPv4、供应商和配置独立复用有效结果，期限 **12 小时**。高危结果也会缓存。更换凭据或 Scamalytics 地址会隔离旧记录。
- 缓存只存放观测时间、数值、风险等级、规范化网络属性或标记及完整性校验信息，不保存明文密钥、IP、完整 URL、响应正文或原始错误。文件名从配置与地址派生。它是本地文件，不能当作加密保险箱。
- 在 macOS 默认位于 `~/Library/Caches/ip-purity-check/risk-v1/`，其他平台默认为 `~/.cache/ip-purity-check/risk-v1/`。若 `XDG_CACHE_HOME` 指向绝对路径则优先使用该目录。POSIX 系统要求应用目录和文件属于当前用户且无组或其他用户权限。不可用时回退到实时查询。
- 每次成功写入时清理过期或超出 256 条的本版本缓存。过期记录不会命中。`checks[].meta.cached` 标记是否命中，`observed_at` 是原始观测的 Unix 秒数。已缓存的结果在有效期内可能落后于供应商。
- `ip-purity-check --no-cache` 仅本次跳过读写，同时保留已有缓存。下一次普通检测仍可能使用有效期内的旧观测。`--recompute` 完全离线，不读取凭据或刷新数据。
- 服务 API、Web、Google 账号入口、出口及测速不使用该缓存。`--history` 的本机样本和 macOS 检测历史单独存储。历史、报告和网页补检链接可能包含 IP、地区和代理主机等信息，分享前请自行脱敏。
