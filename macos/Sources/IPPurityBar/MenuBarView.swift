import AppKit
import SwiftUI

private final class AppearanceAnchorView: NSView {
    var targetAppearance: NSAppearance? {
        didSet { applyIfNeeded() }
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        applyIfNeeded()
    }

    private func applyIfNeeded() {
        guard let window else { return }
        if window.appearance?.name != targetAppearance?.name {
            window.appearance = targetAppearance
        }
    }
}

private struct WindowAppearanceBridge: NSViewRepresentable {
    let theme: AppTheme

    func makeNSView(context: Context) -> AppearanceAnchorView {
        let view = AppearanceAnchorView(frame: .zero)
        view.targetAppearance = theme.nsAppearance
        return view
    }

    func updateNSView(_ nsView: AppearanceAnchorView, context: Context) {
        nsView.targetAppearance = theme.nsAppearance
    }
}

struct MenuBarView: View {
    @ObservedObject var service: CheckerService
    @State private var showDetails = false
    @State private var showSettings = false
    @State private var showHistory = false

    private var l: L10n { service.l10n }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if showSettings {
                ScrollView {
                    settingsPage
                        .padding(.trailing, 2)
                }
            } else {
                headerSection
                ScrollView {
                    mainScrollContent
                        .padding(.trailing, 2)
                }
                if let report = service.report, !report.manualLinks.isEmpty {
                    manualLinksRow(report)
                }
            }

            Divider()
            footerActions
        }
        .padding(14)
        .frame(width: 370, height: 460, alignment: .top)
        .background(WindowAppearanceBridge(theme: service.appTheme))
    }

    private var mainScrollContent: some View {
        VStack(alignment: .leading, spacing: 10) {
            if let err = service.errorMessage {
                banner(text: err, color: .red, icon: "exclamationmark.triangle.fill")
            }

            if let drift = service.driftMessage {
                banner(text: drift, color: .orange, icon: "arrow.left.arrow.right.circle.fill")
            }

            if let report = service.report {
                summaryCard(report)
                if let dims = report.dimensions, !dims.isEmpty {
                    dimensionsRow(dims)
                }
                agentStatusGrid(report)
                detailsToggleRow(report)

                if showDetails {
                    checksList(report)
                }
            } else if service.isChecking {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text(l.checkingText)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .center)
                .padding(.vertical, 24)
            } else {
                Text(l.emptyText)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding(.vertical, 20)
            }

            if showHistory && !service.history.isEmpty {
                historySection
            }
        }
    }

    private var settingsPage: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Button {
                    service.discardSettingsDraft()
                    showSettings = false
                } label: {
                    HStack(spacing: 3) {
                        Image(systemName: "chevron.left")
                            .font(.caption.bold())
                        Text(l.back)
                            .font(.subheadline.weight(.medium))
                    }
                }
                .buttonStyle(.plain)
                .foregroundStyle(.primary)

                Spacer()

                Text(l.settings)
                    .font(.headline)

                Spacer()

                Color.clear.frame(width: 44, height: 1)
            }

            Divider()

            if let err = service.errorMessage {
                banner(text: err, color: .red, icon: "exclamationmark.triangle.fill")
            }

            HStack {
                Text(l.languageLabel)
                    .font(.caption)
                Spacer()
                Picker("", selection: $service.appLanguageRaw) {
                    ForEach(AppLanguage.allCases) { opt in
                        Text(opt.label(isEnglish: l.en)).tag(opt.rawValue)
                    }
                }
                .labelsHidden()
                .pickerStyle(.menu)
                .controlSize(.small)
                .frame(width: 150)
            }

            HStack {
                Text(l.appearanceLabel)
                    .font(.caption)
                Spacer()
                Picker("", selection: $service.appThemeRaw) {
                    ForEach(AppTheme.allCases) { opt in
                        Text(opt.label(isEnglish: l.en)).tag(opt.rawValue)
                    }
                }
                .labelsHidden()
                .pickerStyle(.menu)
                .controlSize(.small)
                .frame(width: 150)
            }

            HStack {
                Text(l.refreshIntervalLabel)
                    .font(.caption)
                Spacer()
                Picker("", selection: $service.refreshIntervalSeconds) {
                    ForEach(RefreshInterval.allCases) { opt in
                        Text(l.refreshLabel(opt)).tag(opt.rawValue)
                    }
                }
                .labelsHidden()
                .pickerStyle(.menu)
                .controlSize(.small)
                .frame(width: 150)
                .onChange(of: service.refreshIntervalSeconds) { _ in
                    service.rescheduleTimer()
                }
            }

            VStack(alignment: .leading, spacing: 3) {
                Text(l.proxyTitle)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                TextField("http://127.0.0.1:7890", text: $service.customProxy)
                    .textFieldStyle(.roundedBorder)
                    .font(.caption)
            }

            VStack(alignment: .leading, spacing: 3) {
                Text(l.repoTitle)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                TextField("/Users/.../ip-purity-check", text: $service.repoPath)
                    .textFieldStyle(.roundedBorder)
                    .font(.caption)
            }

            VStack(alignment: .leading, spacing: 3) {
                Text(l.abuseTitle)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                SecureField(l.keyPlaceholder, text: $service.abuseIPDBKey)
                    .textFieldStyle(.roundedBorder)
                    .font(.caption)
            }

            VStack(alignment: .leading, spacing: 3) {
                Text(l.scamURLTitle)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                TextField(l.keyPlaceholder, text: $service.scamalyticsURL)
                    .textFieldStyle(.roundedBorder)
                    .font(.caption)
            }

            VStack(alignment: .leading, spacing: 3) {
                Text(l.scamKeyTitle)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                SecureField(l.keyPlaceholder, text: $service.scamalyticsKey)
                    .textFieldStyle(.roundedBorder)
                    .font(.caption)
            }

            VStack(alignment: .leading, spacing: 3) {
                Text(l.ipqsTitle)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                SecureField(l.keyPlaceholder, text: $service.ipqsKey)
                    .textFieldStyle(.roundedBorder)
                    .font(.caption)
            }
        }
    }

    private var headerSection: some View {
        HStack(alignment: .center, spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(l.appTitle)
                        .font(.headline)
                    if let report = service.report {
                        Text(report.verdict)
                            .font(.caption2.bold())
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(service.statusColor.opacity(0.18))
                            .foregroundStyle(service.statusColor)
                            .clipShape(Capsule())
                    }
                }
                if let updated = service.lastUpdated {
                    Text("\(l.updatedPrefix) \(updated, style: .time) · \(l.elapsedLabel) \(service.report?.elapsedMs ?? 0)\(l.elapsedUnit)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                } else {
                    Text(l.subtitleDefault)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }

            Spacer()

            if let report = service.report {
                Text(report.score.map(String.init) ?? "—")
                    .font(.system(size: 28, weight: .bold, design: .rounded))
                    .foregroundStyle(service.statusColor)
            }

            Button {
                Task { await service.runCheck() }
            } label: {
                Group {
                    if service.isChecking {
                        ProgressView().controlSize(.small)
                    } else {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 13, weight: .semibold))
                    }
                }
                .frame(width: 24, height: 24)
                .contentShape(Rectangle())
            }
            .buttonStyle(.borderless)
            .disabled(service.isChecking)
            .help(l.refreshHelp)
        }
    }

    private func summaryCard(_ report: PurityReport) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(report.ipv4.isEmpty ? l.noIPv4 : report.ipv4)
                    .font(.system(.subheadline, design: .monospaced).bold())
                if !report.ipv4.isEmpty {
                    Button {
                        service.copyIP(report.ipv4)
                    } label: {
                        Image(systemName: service.copiedIP ? "checkmark" : "doc.on.doc")
                            .font(.caption2)
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(service.copiedIP ? .green : .secondary)
                    .help(l.copyIPHelp)
                }
                Spacer()
                Text(l.ipTypeLabel(report.ipType))
                    .font(.caption2)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Color.primary.opacity(0.08))
                    .clipShape(Capsule())
            }
            HStack(spacing: 8) {
                Label(report.locationSummary.isEmpty ? l.unknownRegion : report.locationSummary, systemImage: "globe")
                if !report.providerSummary.isEmpty {
                    Text("·")
                    Text(report.providerSummary).lineLimit(1)
                }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        .padding(10)
        .background(Color.primary.opacity(0.05))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private func dimensionsRow(_ dims: [String: DimensionScore]) -> some View {
        let items: [(String, String, String)] = [
            ("reputation", l.dimRep, "35%"),
            ("services", l.dimSvc, "35%"),
            ("network", l.dimNet, "15%"),
            ("consistency", l.dimCon, "15%"),
        ]
        return HStack(spacing: 6) {
            ForEach(items, id: \.0) { key, label, weight in
                let dim = dims[key]
                let dimColor = color(for: dim?.status ?? "unknown")
                VStack(spacing: 2) {
                    Text(dim?.score.map(String.init) ?? "—")
                        .font(.caption.bold().monospacedDigit())
                        .foregroundStyle(dimColor)
                    Text("\(label) \(weight)")
                        .font(.system(size: 9))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 5)
                .background(dimColor.opacity(0.08))
                .overlay(
                    RoundedRectangle(cornerRadius: 6)
                        .stroke(dimColor.opacity(0.20), lineWidth: 0.5)
                )
                .clipShape(RoundedRectangle(cornerRadius: 6))
            }
        }
    }

    private func agentStatusGrid(_ report: PurityReport) -> some View {
        let columns = [
            GridItem(.flexible(), spacing: 8),
            GridItem(.flexible(), spacing: 8),
        ]
        return LazyVGrid(columns: columns, spacing: 8) {
            ForEach(report.agentStatuses(l10n: l)) { agent in
                HStack(spacing: 6) {
                    Circle()
                        .fill(color(for: agent.status))
                        .frame(width: 7, height: 7)
                    Text(agent.title)
                        .font(.caption.bold())
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    Text(agent.detail)
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .padding(.horizontal, 9)
                .padding(.vertical, 7)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(color(for: agent.status).opacity(0.09))
                .overlay(
                    RoundedRectangle(cornerRadius: 7)
                        .stroke(color(for: agent.status).opacity(0.22), lineWidth: 0.5)
                )
                .clipShape(RoundedRectangle(cornerRadius: 7))
            }
        }
    }

    private func detailsToggleRow(_ report: PurityReport) -> some View {
        let primary = report.primaryChecks
        let extraCount = report.checks.count - primary.count
        let failCount = primary.filter { $0.status == "fail" }.count
        let warnCount = primary.filter { $0.status == "warn" }.count
        let unknownCount = primary.filter { $0.status == "unknown" }.count
        let skipCount = primary.filter { $0.status == "skip" }.count
        let passCount = primary.filter { $0.status == "pass" }.count

        return Button {
            showDetails.toggle()
        } label: {
            HStack(spacing: 6) {
                Image(systemName: showDetails ? "chevron.down" : "chevron.right")
                    .font(.caption2.bold())
                    .foregroundStyle(.secondary)
                    .frame(width: 10)
                Text(showDetails ? l.collapseDetails : l.expandDetails)
                    .font(.caption.weight(.medium))
                Text(l.itemsCount(primary.count))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                if extraCount > 0 {
                    Text(l.supplementalCount(extraCount))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if failCount > 0 {
                    badge(l.failBadge(failCount), color: .red)
                }
                if warnCount > 0 {
                    badge(l.warnBadge(warnCount), color: .orange)
                }
                if unknownCount > 0 {
                    badge(l.unknownBadge(unknownCount), color: .gray)
                }
                if skipCount > 0 {
                    badge(l.skipBadge(skipCount), color: .secondary)
                }
                if extraCount == 0 && !primary.isEmpty && passCount == primary.count {
                    badge(l.allPassBadge, color: .green)
                }
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 6)
            .background(Color.primary.opacity(0.04))
            .clipShape(RoundedRectangle(cornerRadius: 6))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func badge(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.caption2)
            .padding(.horizontal, 5)
            .padding(.vertical, 1)
            .background(color.opacity(0.15))
            .foregroundStyle(color)
            .clipShape(Capsule())
    }

    private func checksList(_ report: PurityReport) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            checkRows(report.primaryChecks)
            let extra = report.supplementalChecks
            if !extra.isEmpty {
                Divider()
                Text(l.supplementalTitle)
                    .font(.caption.bold())
                    .foregroundStyle(.secondary)
                checkRows(extra)
            }
        }
        .padding(.horizontal, 4)
        .padding(.vertical, 2)
    }

    private func checkRows(_ checks: [CheckItem]) -> some View {
        ForEach(checks) { item in
            HStack(alignment: .top, spacing: 8) {
                Circle()
                    .fill(color(for: item.status))
                    .frame(width: 7, height: 7)
                    .padding(.top, 4)
                VStack(alignment: .leading, spacing: 1) {
                    HStack(spacing: 4) {
                        Text(item.name)
                            .font(.caption.weight(.medium))
                            .lineLimit(1)
                        Spacer(minLength: 4)
                        if item.layer != "supplemental", let pen = item.penalty, pen > 0 {
                            Text("-\(pen)")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                    Text(item.summary)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    private func manualLinksRow(_ report: PurityReport) -> some View {
        HStack(spacing: 6) {
            ForEach(report.manualLinks) { link in
                if let url = URL(string: link.url) {
                    Link(destination: url) {
                        Text(link.shortName)
                            .font(.caption2)
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                }
            }
        }
    }

    private var historySection: some View {
        VStack(alignment: .leading, spacing: 4) {
            Divider()
            HStack {
                Text(l.recentHistoryTitle)
                    .font(.caption.bold())
                    .foregroundStyle(.secondary)
                Spacer()
                Button(l.clear) {
                    service.clearHistory()
                }
                .buttonStyle(.plain)
                .font(.caption2)
                .foregroundStyle(.secondary)
            }
            ForEach(service.history.prefix(20)) { snap in
                HStack(spacing: 6) {
                    Text(snap.timestamp, format: .dateTime.month(.twoDigits).day(.twoDigits).hour().minute())
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                    Text(snap.ipv4)
                        .font(.caption2.monospaced())
                    Spacer()
                    Text(snap.asn.isEmpty ? snap.country : snap.asn)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    Text(snap.score.map(String.init) ?? "—")
                        .font(.caption2.bold().monospacedDigit())
                        .foregroundStyle(color(for: snap.verdict.lowercased()))
                }
            }
        }
    }

    private var footerActions: some View {
        HStack {
            if showSettings {
                Button(l.saveAndCheck) {
                    if service.saveCredentials() {
                        showSettings = false
                        service.requestCheckAfterSave()
                    }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            } else {
                Button(showHistory ? l.hideHistory : l.showHistory(service.history.count)) {
                    showHistory.toggle()
                }
                .buttonStyle(.plain)
                .font(.caption)
                .foregroundStyle(.secondary)

                Button(l.settings) {
                    service.discardSettingsDraft()
                    showSettings = true
                }
                .buttonStyle(.plain)
                .font(.caption)
                .foregroundStyle(.secondary)
            }

            Spacer()

            Button(l.quit) {
                NSApplication.shared.terminate(nil)
            }
            .buttonStyle(.plain)
            .font(.caption)
            .foregroundStyle(.secondary)
        }
    }

    private func banner(text: String, color: Color, icon: String) -> some View {
        HStack(alignment: .top, spacing: 6) {
            Image(systemName: icon)
                .font(.caption)
                .foregroundStyle(color)
                .padding(.top, 1)
            Text(text)
                .font(.caption2)
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(color.opacity(0.12))
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }

    private func color(for status: String) -> Color {
        switch status {
        case "pass": return .green
        case "warn": return .orange
        case "fail": return .red
        default: return .gray
        }
    }
}
