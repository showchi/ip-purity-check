import SwiftUI

struct SemanticPalette {
    let colorScheme: ColorScheme

    var positive: Color { colorScheme == .dark ? .green : Color(red: 0.02, green: 0.46, blue: 0.31) }
    var warning: Color { colorScheme == .dark ? .orange : Color(red: 0.64, green: 0.31, blue: 0.02) }
    var failure: Color { colorScheme == .dark ? .red : Color(red: 0.75, green: 0.16, blue: 0.15) }
    var gateway: Color { colorScheme == .dark ? .cyan : Color(red: 0.02, green: 0.37, blue: 0.71) }
}

struct ReadinessView: View {
    let report: PurityReport
    let l: L10n
    var history: HistoryStatistics? = nil
    var inventory: ClientInventory? = nil
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var expandedService: String?
    @State private var showingRiskEvidence = false

    private var palette: SemanticPalette { SemanticPalette(colorScheme: colorScheme) }
    private var positive: Color { palette.positive }
    private var warning: Color { palette.warning }
    private var failure: Color { palette.failure }
    private var gateway: Color { palette.gateway }

    var body: some View {
        let notices = l.channelNotices(report, history: history)
        let account = l.accountRecommendation(report, history: history)
        VStack(alignment: .leading, spacing: 7) {
            if account.isFailure { reputationSection(account) }
            if !report.targetServices.isEmpty { serviceComparisonTable }
            if !notices.isEmpty { noticeCard(notices, account: account) }
            if !account.isFailure { reputationSection(account) }
        }
    }

    @ViewBuilder
    private func reputationSection(_ account: L10n.AccountRecommendation) -> some View {
        if let risk = report.risk, risk.observation != nil, let card = l.compactRiskSummary(report) {
            reputationCard(risk, card, account: account)
        } else if let risk = report.risk, let coverage = report.coverage {
            HStack(spacing: 6) {
                Image(systemName: risk.level == "unknown" ? "questionmark.circle" : "shield")
                Text(l.riskLabel(risk)).fontWeight(.semibold)
                if let score = risk.score {
                    Text(l.en ? "Reputation \(score)/100" : "信誉 \(score)/100")
                }
                Spacer(minLength: 0)
                Text(l.riskCoverage(risk, coverage: coverage))
                    .foregroundStyle(.secondary)
            }
            .font(.caption)
            .padding(.horizontal, 8)
            .padding(.vertical, 6)
            .background(riskColor(risk.level).opacity(0.12), in: RoundedRectangle(cornerRadius: 7))
            .help(l.en ? "\(coverage.reputationConfigured) databases configured" : "已配置 \(coverage.reputationConfigured) 个风险库")
        }
    }

    private var serviceComparisonTable: some View {
        let services = report.targetServices
        let timings = l.timingGroups(report)
        return VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text(l.en ? "Connections" : "服务连接")
                    .font(.headline)
                    .fixedSize()
                Spacer(minLength: 0)
                if report.usage?["agent"]?.code != "responded", let agent = l.agentSummary(report) {
                    Text("Agent · " + agent)
                        .font(.subheadline)
                        .multilineTextAlignment(.trailing)
                        .fixedSize(horizontal: false, vertical: true)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.bottom, 7)
            tableHeading(metrics: Set(timings.map(\.id)))
            ForEach(services) { service in
                Divider()
                serviceRow(service)
            }
            Divider()
            timingRows(timings)
            if let unlisted = l.unlistedServices(report) {
                Text(unlisted)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(failure)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 4)
            }
            scope
        }
        .padding(.horizontal, 11)
        .padding(.vertical, 9)
        .panelBackground()
    }

    private func tableHeading(metrics: Set<String>) -> some View {
        let basis: String
        if metrics == ["total"] { basis = l.en ? "Total duration" : "请求总耗时" }
        else if metrics.count > 1 { basis = l.en ? "TTFB unless marked Total" : "首字节耗时，回退项标注总耗时" }
        else { basis = l.en ? "Time to first byte" : "首字节耗时" }
        return HStack(spacing: 5) {
            Text(l.en ? "Service" : "服务").frame(width: 86, alignment: .leading)
            Text(l.en ? "Primary probe" : "主探测").frame(maxWidth: .infinity, alignment: .leading)
            Text(l.en ? "New" : "新建连接").frame(width: 58, alignment: .trailing)
            Text(l.en ? "Reused" : "复用连接").frame(width: 58, alignment: .trailing)
            Color.clear.frame(width: 9, height: 1)
        }
        .font(.subheadline.weight(.medium))
        .foregroundStyle(.secondary)
        .padding(.bottom, 4)
        .help(basis)
    }

    private func serviceRow(_ service: ServiceReport) -> some View {
        let row = l.serviceTableRow(service, in: report)
        let open = expandedService == service.id
        return VStack(alignment: .leading, spacing: 2) {
            Button {
                withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.16)) {
                    expandedService = open ? nil : service.id
                }
            } label: {
                HStack(spacing: 5) {
                    Text(service.title)
                        .fontWeight(.semibold)
                        .lineLimit(1)
                        .minimumScaleFactor(0.85)
                        .frame(width: 86, alignment: .leading)
                    HStack(spacing: 4) {
                        Image(systemName: symbol(row.scopeTone))
                            .frame(width: 13)
                        Text(row.scopeLabel)
                            .fixedSize(horizontal: false, vertical: true)
                        if let note = row.metricNote {
                            Text(note).font(.caption.weight(.medium)).fixedSize().foregroundStyle(Color.secondary)
                        }
                    }
                    .foregroundStyle(toneColor(row.scopeTone))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    latency(row.newConnText, tone: row.newConnTone)
                    latency(row.reusedConnText, tone: row.reusedConnTone)
                    Image(systemName: "chevron.right")
                        .font(.caption2.weight(.semibold))
                        .rotationEffect(.degrees(open ? 90 : 0))
                        .frame(width: 9)
                        .foregroundStyle(.secondary)
                }
                .font(.system(size: 12))
                .padding(.horizontal, 4)
                .padding(.vertical, 2)
                .hoverHighlight(cornerRadius: 5)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help(row.tooltip)
            .accessibilityLabel(serviceAccessibilityLabel(service, row: row, open: open))
            .accessibilityHint(l.en ? "Show or hide channel and region details" : "展开或收起入口和地区详情")

            if let region = row.regionNote {
                Text(region)
                    .font(.caption.weight(row.regionNoteIsAlert ? .medium : .regular))
                    .foregroundStyle(row.regionNoteIsAlert ? failure : Color.secondary)
            }
            if let test = report.clientChecks?[service.id] {
                Text(l.clientResult(test))
                    .font(.caption)
                    .foregroundStyle(test.status == "verified" ? positive : warning)
            }
            if open {
                VStack(alignment: .leading, spacing: 3) {
                    Text(row.detailText)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                    if let url = row.policySourceURL {
                        Link(destination: url) {
                            HStack(spacing: 3) {
                                Text(l.en ? "Official region policy" : "查看官方地区说明")
                                Image(systemName: "arrow.up.right.square")
                            }
                            .font(.caption)
                        }
                        .help(url.absoluteString)
                    }
                }
                .padding(.vertical, 3)
            }
        }
        .padding(.vertical, 4)
    }

    private func serviceAccessibilityLabel(_ service: ServiceReport, row: L10n.ServiceTableRowPresentation, open: Bool) -> String {
        let state = open ? (l.en ? "expanded" : "已展开") : (l.en ? "collapsed" : "已收起")
        return l.en
            ? "\(service.title), \(row.scopeLabel), new \(row.newConnText), reused \(row.reusedConnText), \(state)"
            : "\(service.title)，\(row.scopeLabel)，新建 \(row.newConnText)，复用 \(row.reusedConnText)，\(state)"
    }

    private func latency(_ value: String, tone: String) -> some View {
        Text(value)
            .monospacedDigit()
            .lineLimit(1)
            .minimumScaleFactor(0.83)
            .foregroundStyle(tone == "normal" ? Color.primary : toneColor(tone))
            .frame(width: 58, alignment: .trailing)
    }

    private func timingRows(_ timings: [L10n.TimingGroup]) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            if timings.isEmpty {
                Text(l.en ? "Speed · No valid timing" : "网络速度 · 暂无有效计时")
                    .foregroundStyle(.secondary)
            }
            ForEach(timings) { group in
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(l.en ? "Speed" : "网络速度").fontWeight(.semibold).fixedSize()
                    if let scope = group.scope {
                        Text(scope).foregroundStyle(.secondary).fixedSize()
                    } else if let tier = group.displayTier {
                        Text((l.en ? "Reused " : "复用") + l.speedTierLabel(tier))
                            .fontWeight(.semibold)
                            .foregroundStyle(tier == .sluggish ? failure : tier == .slow ? warning : positive)
                            .fixedSize()
                    }
                    Text(group.summary)
                        .monospacedDigit()
                        .fixedSize(horizontal: false, vertical: true)
                }
                .help(group.detail + (l.en ? "\nOverall tier reflects reused connections when all services have valid reuse timings; single slow cold connections stay highlighted above. Model speed untested."
                                           : "\n全部服务复用计时有效时按复用最慢档位概括，单次新建连接偏慢见上表，未测模型生成速度。"))
            }
        }
        .font(.subheadline)
        .padding(.top, 6)
    }

    private var scope: some View {
        let hasClient = report.targetServices.contains { report.clientChecks?[$0.id] != nil }
        let label = hasClient ? l.clientScope(report, inventory: inventory)
            : (l.en ? "Network only · Sign-in and inference untested" : "仅测网络，未验证登录和模型调用")
        let web = report.usage?["browser"]?.code == "responded"
            ? (l.en ? "Web responded" : "网页入口有响应") : nil
        let parts = [l.commonPolicy(report), web, label].compactMap { $0 }
        return Text(parts.joined(separator: "   ·   "))
            .font(.caption)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 4)
            .help(l.en ? "Region lists use the observed IP. Actual service routes may differ."
                       : "支持名单按查询出口比对，服务实际分流可能不同。")
    }

    private func noticeCard(_ notices: [L10n.ChannelNotice], account: L10n.AccountRecommendation) -> some View {
        let isFailure = notices.contains(where: \.isFailure)
        let hasChallenge = notices.contains { $0.kind == .challenge }
        let tint = isFailure ? failure : warning
        return VStack(alignment: .leading, spacing: 5) {
            ForEach(Array(notices.enumerated()), id: \.offset) { _, notice in
                HStack(alignment: .firstTextBaseline, spacing: 7) {
                    Image(systemName: notice.isFailure ? "exclamationmark.octagon" :
                            notice.kind == .slow ? "clock" : "exclamationmark.triangle")
                        .frame(width: 13)
                        .foregroundStyle(notice.isFailure ? failure : warning)
                    Text(notice.text)
                        .fontWeight(notice.kind == .slow ? .regular : .medium)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            if hasChallenge && !account.includesBrowserCheck {
                Text(l.en ? "Check in your usual browser." : "请用日常浏览器复核。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.leading, 20)
            }
        }
        .font(.system(size: 12).monospacedDigit())
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 11)
        .padding(.vertical, 8)
        .background(tint.opacity(0.07), in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(tint.opacity(0.22), lineWidth: 0.7))
    }

    private func reputationFact(_ title: String, _ value: String, tone: Color? = nil, icon: String? = nil) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(title).foregroundStyle(.secondary).frame(width: l.en ? 76 : 62, alignment: .leading)
            HStack(alignment: .firstTextBaseline, spacing: 4) {
                if let icon, let tone {
                    Image(systemName: icon)
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(tone)
                }
                Text(value)
                    .fontWeight(tone == nil ? .regular : .medium)
                    .foregroundStyle(tone ?? Color.primary)
                    .monospacedDigit()
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func reputationCard(_ risk: IPRisk, _ card: L10n.CompactRiskPresentation,
                                account: L10n.AccountRecommendation) -> some View {
        let color = riskColor(risk.level)
        return VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 6) {
                Text(l.groupReputationTitle).font(.headline)
                Text(card.badge)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(color)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1)
                    .background(color.opacity(0.11), in: Capsule())
                Spacer(minLength: 3)
                Text(card.coverageShort)
                    .font(.subheadline.monospacedDigit())
                    .foregroundStyle(.secondary)
                Button {
                    showingRiskEvidence.toggle()
                } label: {
                    Image(systemName: "info.circle")
                }
                .buttonStyle(.plain)
                .accessibilityLabel(l.en ? "Reputation evidence" : "信誉记录与来源")
                .help(card.tooltip)
                .popover(isPresented: $showingRiskEvidence) {
                    Text(card.tooltip)
                        .font(.subheadline)
                        .frame(width: 312, alignment: .leading)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                        .padding()
                }
            }
            let recordTone: Color? = risk.observation == "high" ? failure
                : (risk.observation == "warning" ? warning : nil)
            let recordIcon: String? = risk.observation == "high" ? "exclamationmark.octagon"
                : (risk.observation == "warning" ? "exclamationmark.triangle" : nil)
            reputationFact(l.en ? "Records" : "信誉记录", card.records, tone: recordTone, icon: recordIcon)
                .help(history.map(l.reputationHistory) ?? card.tooltip)
            reputationFact(l.en ? "Network" : "网络属性", card.network)
            reputationFact(l.en ? "Stability" : "出口稳定性", l.stabilitySummary(history, report: report))
                .help(l.en ? "Requires at least 20 observations of the same IP and ASN over 24 hours or more on the same configuration."
                           : "按同一配置比较 IP 和 ASN，至少 20 次可比观测且跨度满 24 小时才判断稳定性。")
            Divider()
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text(l.en ? "Primary account" : "主力账号").fontWeight(.semibold).fixedSize()
                Text(account.action + " · " + account.reason)
                    .foregroundStyle(account.isFailure ? failure : Color.primary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .font(.system(size: 12))
        .padding(.horizontal, 11)
        .padding(.vertical, 9)
        .panelBackground()
    }

    private func symbol(_ tone: String) -> String {
        switch tone {
        case "pass": return "checkmark.circle"
        case "gateway": return "globe"
        case "warn": return "exclamationmark.triangle"
        case "fail": return "xmark.octagon"
        default: return "questionmark.circle"
        }
    }

    private func toneColor(_ tone: String) -> Color {
        switch tone {
        case "pass", "fast": return positive
        case "gateway": return gateway
        case "warn": return warning
        case "fail": return failure
        default: return .secondary
        }
    }

    private func riskColor(_ level: String) -> Color {
        switch level {
        case "low": return positive
        case "elevated": return warning
        case "high", "critical": return failure
        default: return .secondary
        }
    }
}

private struct HoverHighlightModifier: ViewModifier {
    let cornerRadius: CGFloat
    @Environment(\.isEnabled) private var isEnabled
    @State private var isHovered = false

    func body(content: Content) -> some View {
        content
            .contentShape(RoundedRectangle(cornerRadius: cornerRadius))
            .background(
                Color.primary.opacity(isEnabled && isHovered ? 0.055 : 0),
                in: RoundedRectangle(cornerRadius: cornerRadius)
            )
            .onHover { hovering in
                isHovered = hovering
            }
    }
}

private struct PanelBackgroundModifier: ViewModifier {
    @Environment(\.colorScheme) private var colorScheme

    func body(content: Content) -> some View {
        content
            .background(
                Color.primary.opacity(colorScheme == .dark ? 0.055 : 0.035),
                in: RoundedRectangle(cornerRadius: 10)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10)
                    .stroke(Color.primary.opacity(colorScheme == .dark ? 0.12 : 0.08), lineWidth: 0.6)
            )
    }
}

extension View {
    func hoverHighlight(cornerRadius: CGFloat = 6) -> some View {
        modifier(HoverHighlightModifier(cornerRadius: cornerRadius))
    }

    func panelBackground() -> some View {
        modifier(PanelBackgroundModifier())
    }
}
