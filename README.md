# IP Purity Check

用 Python 3.9+ 和系统 `curl` 检查当前网络到 Codex、Claude、Gemini 和 Antigravity 的访问情况。默认无需 API Key，也不需要安装第三方 Python 库。

## 读懂 v3.1 报告

| 你关心的问题 | 先看哪里 | 能确认的范围 |
| --- | --- | --- |
| 服务能用吗？ | 接口可达、仅网关可达、网页或账号入口、地区提示 | 默认只确认网络与访问限制。显式选择 `--verify` 才会尝试用本机客户端获得一次真实回答 |
| 这个出口适合主力账号吗？ | 已有信誉记录、风险库覆盖、网络属性及出口变化 | 可识别举报、欺诈、代理或共享信号。历史质询只代表本机探测，无法预测账号验证频率或封控概率 |
| 哪个服务快？ | 各主探测的冷连、热连及各自档位 | 首字节时间优先，缺少时单列总耗时。模型首字和生成速度未测 |

以下摘自同一出口第四次 `--history` 检测的脱敏回放。四个主探测都收到预期响应，其中两个只测到网关，标为 `[GATE]`。两家风险库的结果来自缓存，第三家额度不足。

```text
① 服务可用性  接口可达 2 · 仅网关可达 2  |  账号登录、模型调用未验证
② IP 纯净度   暂未发现明显风险  |  验证频率和封控风险未知
   证据完整度  部分（2/3） · 缓存 2 项 · 共享程度未知 · IPv6 未验证 · 固定宽带 ISP
   信誉记录    AbuseIPDB 近 90 天举报 0 次 · Scamalytics 0/100 · IPQS 额度不足
③ 网络速度    首字节  冷连 746–866ms 流畅 · 热连 243–276ms 极速至流畅
   当前 IP 历史  平均冷连 840ms · 平均热连 259ms（curl · 首字节 · 16 对）

日常 Agent        主探测网络正常
浏览器使用        Claude Web 连续 4 次 curl 探测触发质询，请优先确认日常浏览器是否也反复要求验证
主力账号长期使用  继续观察出口稳定性和共享情况

各服务探测  冷连和热连优先显示主探测首字节耗时，未测模型生成速度或登录耗时
[PASS] Codex        API 可达 (HTTP 401) · Web 可达  |  冷连 812ms 流畅 · 热连 276ms 流畅
[WARN] Claude       API 可达 (HTTP 405) · Web 质询 (HTTP 403)  |  冷连 785ms 流畅 · 热连 246ms 极速
[GATE] Gemini       仅网关可达 · Google 账号入口 可达  |  冷连 746ms 流畅 · 热连 243ms 极速
[GATE] Antigravity  仅网关可达 · Daily 仅网关可达  |  冷连 866ms 流畅 · 热连 257ms 流畅
       地区 US / CA 候选地区均在列 · 实际分流可能不同 · Antigravity 另查账号关联地区和方案资格

本机探测历史  当前 IP 4 次 · 观察跨度 1小时1分钟 · 样本积累中
出口变化  同代理配置 4 次 · IP 0 (n=4) · ASN 0 (n=4)
地区定位  连续 2 次出现 US / CA 定位分歧，未计入国家变化（早期 2 次缺少可比定位）
首次请求  32/32 次收到响应
Claude Web (curl)  连续 4 次触发质询 4/4（样本不足）
探测质询率不能推断账号验证频率 · 加 --verbose 查看诊断、端点明细和补检链接
```

首次与末次检测相隔约一小时。四次都记录了 Claude Web 的 curl 质询，只有后两次保存了候选地区，因此两项连续次数不同。

v3 保留每项证据，取消综合分。同一 IPv4 被定位到 US 和 CA 时，报告标注定位分歧，并逐项比对两个候选地区。只有观测地址确实不同时，才直接报告 IP 不一致。旧报告缺少分来源记录时保留原有不确定性。[判断依据与样例](docs/methodology.md)

## 运行

在仓库根目录直接运行当前源码，或在自己的 Python 环境安装为命令。

```bash
PYTHONPATH=src python3 -m ip_purity_check
python3 -m pip install --editable .
```

Homebrew 用户可用 `brew tap showchi/tap`、`brew install ip-purity-check` 安装已发布版本。报告协议和软件包版本分别演进，已安装的旧版可能仍使用 v2.1。

```bash
ip-purity-check
ip-purity-check --services codex,claude
ip-purity-check --proxy http://127.0.0.1:7890
ip-purity-check --proxy socks5h://127.0.0.1:1080
ip-purity-check --direct
ip-purity-check --timeout 5 --no-color
ip-purity-check --verbose
ip-purity-check --history
ip-purity-check --history --verbose
ip-purity-check --no-cache
ip-purity-check --detect-clients --json
ip-purity-check --version
```

默认按 `--direct` → `--proxy` → 环境变量（`ALL_PROXY`、`HTTPS_PROXY`、`HTTP_PROXY`，兼容小写）→ macOS 系统代理 → 默认网络/TUN 的优先级选择出口。开启 macOS 系统代理时自动遵循 HTTP/HTTPS/SOCKS 端口及系统绕过列表，终端显示 `[macOS 系统代理]`（JSON 中 `proxy_source` 为 `system (macOS)`）；若仅启用了 PAC 自动代理，CLI 无法执行 PAC 脚本，会明确标示并走默认网络。注意：未设置终端环境变量且未开 TUN 时，部分本机 CLI 或 SDK 可能不遵循 macOS 系统代理。`--direct` 忽略显式代理、环境变量与 macOS 系统代理；系统 TUN、分流和透明代理仍可能影响实际出口。`--services` 选择参与结论和终端展示的服务，实时探测仍采集全部端点，便于离线切换目标。

### 三个可选开关

以下示例从仓库根目录运行。三个开关均只用于实时 v3 检测，可以单独使用。

- `PYTHONPATH=src python3 -m ip_purity_check --history` 将本次可归属的样本写入本机历史，摘要显示出口变化、首次请求响应数和异常端点。例如两次 Claude Web 质询显示 `2/2（样本不足）`。每项分母满 20 才显示百分比。最多保留 30 天、1000 次。[历史范围与隐私](docs/methodology.md#本机探测历史)
- `PYTHONPATH=src python3 -m ip_purity_check --services codex,claude --verify codex` 只对 Codex 做一次本机客户端实测。**会发送短提示词，可能计费或消耗账号额度。** 可选 `codex,claude,gemini,antigravity`，须在目标范围内。仅在信任本机客户端及其配置时开启。[执行方式与边界](docs/methodology.md#本机客户端实测)
- `PYTHONPATH=src python3 -m ip_purity_check --spur` 使用进程环境的 `SPUR_TOKEN` 查询出口网络属性，可能消耗 Spur 额度。[字段与配置](docs/api-keys.md#可选的-spur-查询)

默认终端报告把每项服务的状态和冷、热连耗时放在同一行。加 `--verbose` 可查看风险库明细及缓存时间、出口诊断、逐服务地区信息、TCP/TLS 耗时和网页补检链接。配合 `--history` 可查看逐端点统计、中位数和样本充足时的 P95。单独使用 `--verbose` 不记录历史。每次运行 `--history` 都会重新检测并尝试记录一次。

## 机器可读报告和旧版兼容

```bash
ip-purity-check --json > report.json
ip-purity-check --recompute < report.json
ip-purity-check --recompute --services antigravity < report.json
ip-purity-check --schema-version 2 --json
```

- 默认输出 `schema_version=3`、`scoring_version="3.1"`、`score=null`、`dimensions={}`。读取 `services[].probe_scope`、`expected_response`、`speed` 及 `risk.observation`、`risk.level`、`coverage`、`checks[]`。`usage` 给出三个场景的建议。可选结果分别位于 `client_checks`、`history` 和 `spur`。`--verbose` 不改变 JSON 内容。
- `--recompute` 从标准输入读取报告并输出 JSON。它只使用报告中的观测和本地规则，不加载 `.env`，不联网，不启动客户端，不读写缓存或历史。v3.0 观测按 v3.1 重算，历史汇总不沿用。v1/v2 输入沿用 v2.1 规则。旧版消费方实时检测可显式指定 `--schema-version 2`。
- JSON 和网页补检链接包含出口 IP。保存、转发前请留意地址、代理主机、地区和原始错误信息。

| 结论 | 退出码 | v3.1 含义 |
| --- | ---: | --- |
| `PASS` | 0 | 所选服务的网络探测通过。无 Key 时仍可能缺少 IP 风险证据 |
| `WARN` | 0 | 有地区、渠道、速度、风险或证据缺口提示，需查看具体服务 |
| `FAIL` | 2 | 至少一个所选主 API 在本次探测中确认连接失败或被拒绝 |
| `UNKNOWN` | 3 | 缺少必要的出口或主 API 证据，且未确认上述失败 |

解析错误也返回 2，脚本应先确认标准输出是有效报告，再读取 `verdict`。不要用退出码 0 代替主力账号安全判断。

## 进一步了解

- [检测方法与版本差异](docs/methodology.md) 解释服务分层、风险证据、地区来源、速度刻度和判断优先级。
- [风险库配置](docs/api-keys.md) 说明 AbuseIPDB、Scamalytics 和 IPQS 的可选配置、12 小时缓存及隐私边界。
- [macOS 菜单栏客户端](macos/README.md) 提供双语界面、Safari 补测和本地历史。
- [Homebrew 发行指南](docs/homebrew-release.md) 说明已发布版本的维护流程。

## 本地测试

```bash
python3 -m unittest discover -s tests
swift test --package-path macos
```
