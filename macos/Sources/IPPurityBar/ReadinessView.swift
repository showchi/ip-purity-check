import SwiftUI

struct ReadinessView: View {
    let report: PurityReport
    let l: L10n
    var history: HistoryStatistics? = nil

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let risk = report.risk, let coverage = report.coverage, risk.observation != nil {
                VStack(alignment: .leading, spacing: 6) {
                    answer("network", l.en ? "Access" : "服务", l.accessSummary(report))
                    answer("shield", l.en ? "IP reputation" : "IP 纯净度", l.riskObservation(risk))
                    HStack(spacing: 8) {
                        if ["elevated", "high", "critical"].contains(risk.level) {
                            Text(l.riskLabel(risk)).foregroundStyle(riskColor(risk.level))
                        }
                        Text(l.riskCoverage(risk, coverage: coverage, checks: report.primaryChecks))
                            .fixedSize(horizontal: false, vertical: true)
                        if let score = risk.score {
                            Text(l.en ? "Reference \(score)/100" : "参考 \(score)/100")
                        }
                    }.font(.caption2).padding(.leading, 22)
                    let facts = l.riskFacts(report)
                    if !facts.isEmpty {
                        Text(facts).font(.caption2.monospacedDigit()).padding(.leading, 22)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Text(l.networkContext(report))
                        .font(.caption2).padding(.leading, 22)
                        .foregroundStyle(risk.sharing == "likely_shared" ? Color.orange : Color.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    answer("timer", l.en ? "Speed" : "网速", l.timingSummary(report))
                    Text(l.en ? "Verification frequency, account restrictions and model speed are unknown."
                              : "验证频率和封控风险未知，未测模型生成速度。")
                        .font(.caption2).foregroundStyle(.secondary)
                    if report.usage != nil {
                        Divider()
                        if let agent = l.usageLabel("agent", in: report) {
                            answer("terminal", l.en ? "Daily use" : "日常 Agent", agent)
                        }
                        if let browser = l.usageLabel("browser", in: report, history: history) {
                            answer("safari", l.en ? "Browser" : "浏览器使用", browser)
                        }
                        if let account = l.usageLabel("account", in: report) {
                            answer("person.crop.circle", l.en ? "Primary account" : "主力账号长期使用", account)
                        }
                    }
                }
                .padding(9)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 8))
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

            HStack {
                Text(l.clientScope(report))
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
                if let coverage = report.coverage {
                    let count = "\(coverage.corePassed)/\(coverage.coreTotal)"
                    Text(l.en ? "Coverage \(count)" : "证据覆盖 \(count)")
                }
            }
            .font(.caption2)
            .foregroundStyle(.secondary)
            if let common = l.commonPolicy(report) {
                Text(common).font(.caption2).foregroundStyle(.secondary)
            }
            ForEach(report.targetServices) { service in
                serviceCard(service)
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
            Image(systemName: icon).frame(width: 16).foregroundStyle(.secondary)
            Text(title).fontWeight(.semibold).fixedSize()
            Text(text).fixedSize(horizontal: false, vertical: true)
        }
        .font(.caption.monospacedDigit())
    }

    private func serviceCard(_ service: ServiceReport) -> some View {
        let gateway = l.gatewayBadge(service)
        let tint = gateway == nil ? serviceColor(service.status) : Color.blue
        let adviceTint = adviceColor(service.advice)
        return VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 5) {
                Circle().fill(tint).frame(width: 7, height: 7)
                Text(service.title)
                    .font(.subheadline.bold())
                if let gateway {
                    Text(gateway)
                        .fontWeight(.medium)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(tint.opacity(0.14), in: Capsule())
                }
                Spacer(minLength: 4)
                if l.commonPolicy(report) == nil {
                    Text(l.policyLabel(service.regionPolicy))
                        .foregroundStyle(service.regionPolicy?.status == "unsupported" ? Color.primary : Color.secondary)
                        .help(policySource(service.regionPolicy))
                } else {
                    if service.regionPolicy?.basis == "account" {
                        Text(l.en ? "Check account region" : "账号关联地区待核").foregroundStyle(.secondary)
                    }
                    Image(systemName: "info.circle").foregroundStyle(.secondary)
                        .help(policySource(service.regionPolicy))
                        .accessibilityLabel(policySource(service.regionPolicy))
                }
                if report.usage == nil || !["reachable", "caution"].contains(service.advice ?? "") {
                    Text(l.adviceLabel(service.advice))
                        .fontWeight(.medium)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(adviceTint.opacity(0.14), in: Capsule())
                }
            }
            .font(.caption2)
            Text(l.serviceChannels(service, in: report))
                .font(.caption)
                .fixedSize(horizontal: false, vertical: true)
            if let test = report.clientChecks?[service.id] {
                let verified = test.status == "verified"
                Text("\(l.clientCheckLabel(test.status)) · \(test.elapsedMs)ms")
                    .font(.caption2).foregroundStyle(verified ? Color.green : Color.orange)
            }
            HStack(spacing: 6) {
                Text(l.speedLabel(service.speed))
                    .foregroundStyle(.secondary)
                Spacer(minLength: 0)
                if let label = l.speedScoreLabel(service.speed) {
                    Text(label)
                        .fontWeight(.medium)
                }
            }
            .font(.caption2.monospacedDigit())
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 7)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(tint.opacity(0.28), lineWidth: 0.6))
    }

    private func policySource(_ policy: RegionPolicy?) -> String {
        guard let policy else { return l.unknownRegion }
        let basis = policy.basis == "account"
            ? (l.en ? "Account region also required" : "还需核实账号所属地区")
            : (l.en ? "Based on the observed egress" : "按检测到的出口地区比对")
        return "\(basis) · \(policy.checkedAt)\n\(policy.source)"
    }

    private func riskColor(_ level: String) -> Color {
        switch level {
        case "low": return .green
        case "elevated": return .orange
        case "high", "critical": return .red
        default: return .secondary
        }
    }

    private func adviceColor(_ advice: String?) -> Color {
        switch advice {
        case "blocked", "policy_risk": return .red
        case "caution": return .orange
        case "reachable": return .green
        default: return .secondary
        }
    }

    private func serviceColor(_ status: String) -> Color {
        switch status {
        case "pass": return .green
        case "warn": return .orange
        case "fail": return .red
        default: return .gray
        }
    }
}
