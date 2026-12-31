import SwiftUI

struct ReadinessView: View {
    let report: PurityReport
    let l: L10n
    var history: HistoryStatistics? = nil

    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            if let risk = report.risk, let compact = l.compactRiskSummary(report), risk.observation != nil {
                VStack(alignment: .leading, spacing: 5) {
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Text(compact.badge)
                            .font(.caption2.bold())
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                            .foregroundStyle(riskColor(risk.level))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1.5)
                            .background(riskColor(risk.level).opacity(0.14), in: Capsule())
                        Text(compact.summary)
                            .font(.caption.weight(.medium))
                            .fixedSize(horizontal: false, vertical: true)
                        Spacer(minLength: 4)
                        Text(compact.coverageShort)
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: true, vertical: false)
                        Image(systemName: "info.circle")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .help(compact.tooltip)
                    }
                    if !compact.detail.isEmpty {
                        Text(compact.detail)
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(risk.sharing == "likely_shared" ? Color.orange : Color.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if report.usage != nil {
                        Divider()
                            .padding(.vertical, 1)
                        VStack(alignment: .leading, spacing: 4) {
                            if let agent = l.usageLabel("agent", in: report) {
                                answer("terminal", l.en ? "Agent" : "日常 Agent", agent)
                            }
                            if let browser = l.compactBrowserAdvice(report, history: history) {
                                answer("safari", l.en ? "Browser" : "浏览器", browser)
                            }
                            if let account = l.usageLabel("account", in: report) {
                                answer("person.crop.circle", l.en ? "Primary" : "主力账号", account)
                            }
                        }
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.primary.opacity(0.10), lineWidth: 0.5))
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

            let hasClientChecks = report.targetServices.contains { report.clientChecks?[$0.id] != nil }
            let common = l.commonPolicy(report)
            if hasClientChecks || common != nil {
                HStack(spacing: 6) {
                    if let common {
                        Text(common)
                    }
                    if hasClientChecks {
                        if common != nil { Text("·") }
                        Text(l.clientScope(report))
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 0)
                }
                .font(.caption2)
                .foregroundStyle(.secondary)
            }

            if !report.targetServices.isEmpty {
                serviceComparisonTable
            }

            let notes = l.readinessNotes(report, history: history)
            if !notes.isEmpty {
                DisclosureGroup(l.en ? "Further checks (\(notes.count))" : "进一步排查（\(notes.count)）") {
                    VStack(alignment: .leading, spacing: 5) {
                        ForEach(notes, id: \.self) { note in
                            Label(note, systemImage: "info.circle")
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, 4)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                }
                .font(.caption.weight(.medium))
            }
        }
    }

    private func answer(_ icon: String, _ title: String, _ text: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Image(systemName: icon)
                .frame(width: 14)
                .foregroundStyle(.secondary)
            Text(title)
                .fontWeight(.semibold)
                .fixedSize()
            Text(text)
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .font(.caption.monospacedDigit())
    }

    private var serviceComparisonTable: some View {
        let services = report.targetServices
        let metrics = Set(services.compactMap { $0.speed?.metric }.filter { $0 == "ttfb" || $0 == "total" })
        let allTotal = metrics == ["total"]
        let mixedMetrics = metrics.count > 1
        let newConnHelp: String
        let reusedConnHelp: String
        if allTotal {
            newConnHelp = l.en ? "First request total latency (cold connection)" : "首次请求总耗时（冷连接）"
            reusedConnHelp = l.en ? "Second request total latency (reused connection)" : "复用连接总耗时（热连接）"
        } else if mixedMetrics {
            newConnHelp = l.en ? "First request latency (TTFB or total fallback)" : "首次请求耗时（TTFB，部分回退总耗时）"
            reusedConnHelp = l.en ? "Reused connection latency (TTFB or total fallback)" : "复用连接耗时（TTFB，部分回退总耗时）"
        } else {
            newConnHelp = l.en ? "First request TTFB (cold connection)" : "首次请求首字节耗时（冷连接 TTFB）"
            reusedConnHelp = l.en ? "Second request TTFB (warm reused connection)" : "复用连接首字节耗时（热连接 TTFB）"
        }
        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 6) {
                Text(l.en ? "Service" : "服务")
                    .frame(width: 84, alignment: .leading)
                Text(l.en ? "Reach" : "连接范围")
                    .frame(maxWidth: .infinity, alignment: .leading)
                Text(l.en ? "New conn" : "新建连接")
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
                    .frame(width: 56, alignment: .trailing)
                    .help(newConnHelp)
                Text(l.en ? "Reused" : "复用连接")
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
                    .frame(width: 56, alignment: .trailing)
                    .help(reusedConnHelp)
            }
            .font(.caption2.weight(.semibold))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 10)
            .padding(.vertical, 6)

            Divider()

            ForEach(Array(services.enumerated()), id: \.element.id) { index, service in
                serviceTableRowView(service)
                if index < services.count - 1 {
                    Divider()
                        .padding(.leading, 10)
                }
            }
        }
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.primary.opacity(0.10), lineWidth: 0.5))
    }

    private func serviceTableRowView(_ service: ServiceReport) -> some View {
        let row = l.serviceTableRow(service, in: report)
        let dotColor = toneColor(row.scopeTone)

        return VStack(alignment: .leading, spacing: 2) {
            HStack(alignment: .center, spacing: 6) {
                HStack(spacing: 5) {
                    Circle().fill(dotColor).frame(width: 7, height: 7)
                    Text(service.title)
                        .font(.caption.weight(.semibold))
                        .lineLimit(1)
                }
                .frame(width: 84, alignment: .leading)

                Text(row.scopeLabel)
                    .font(.caption)
                    .foregroundStyle(scopeTextColor(row.scopeTone))
                    .lineLimit(1)
                    .frame(maxWidth: .infinity, alignment: .leading)

                Text(row.newConnText)
                    .font(.caption.monospacedDigit())
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
                    .foregroundStyle(latencyColor(row.newConnTone))
                    .frame(width: 56, alignment: .trailing)

                Text(row.reusedConnText)
                    .font(.caption.monospacedDigit())
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
                    .foregroundStyle(latencyColor(row.reusedConnTone))
                    .frame(width: 56, alignment: .trailing)
            }

            if let regionNote = row.regionNote {
                Text(regionNote)
                    .font(.caption2.weight(row.regionNoteIsAlert ? .medium : .regular))
                    .foregroundStyle(row.regionNoteIsAlert ? Color.red : Color.secondary)
                    .padding(.leading, 12)
            }

            if let test = report.clientChecks?[service.id] {
                let verified = test.status == "verified"
                Text("\(l.clientCheckLabel(test.status)) · \(test.elapsedMs)ms")
                    .font(.caption2)
                    .foregroundStyle(verified ? Color.green : Color.orange)
                    .padding(.leading, 12)
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .contentShape(Rectangle())
        .help(row.tooltip)
    }

    private func toneColor(_ tone: String) -> Color {
        switch tone {
        case "pass": return .green
        case "gateway": return .blue
        case "warn": return .orange
        case "fail": return .red
        default: return .gray
        }
    }

    private func scopeTextColor(_ tone: String) -> Color {
        switch tone {
        case "gateway": return .blue
        case "warn": return .orange
        case "fail": return .red
        case "unknown": return .secondary
        default: return .primary
        }
    }

    private func latencyColor(_ tone: String) -> Color {
        switch tone {
        case "fast": return .green
        case "warn": return .orange
        case "fail": return .red
        default: return .primary
        }
    }

    private func riskColor(_ level: String) -> Color {
        switch level {
        case "low": return .green
        case "elevated": return .orange
        case "high", "critical": return .red
        default: return .secondary
        }
    }
}
