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

private struct NonGreedyMaxWidthLayout: Layout {
    let maxWidth: CGFloat

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        guard let child = subviews.first else { return .zero }
        let capped = proposal.width.map { min($0, maxWidth) } ?? maxWidth
        let size = child.sizeThatFits(ProposedViewSize(width: capped, height: proposal.height))
        return CGSize(width: min(size.width, maxWidth), height: size.height)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        guard let child = subviews.first else { return }
        child.place(at: bounds.origin, proposal: ProposedViewSize(bounds.size))
    }
}

struct MenuBarView: View {
    @ObservedObject var service: CheckerService
    @State private var detailMode: DetailMode = .collapsed
    @State private var showUnscored = false
    private enum Page { case overview, details, history, settings, verification }
    @State private var page: Page = .overview
    @State private var confirmClear = false
    @State private var confirmQuit = false

    private var l: L10n { service.l10n }
    @Environment(\.colorScheme) private var colorScheme
    private var isV3: Bool { service.report?.isV3 == true }

    var body: some View {
        VStack(alignment: .leading, spacing: isV3 ? 8 : 10) {
            switch page {
            case .verification:
                pageHeader(l.en ? "Client check" : "客户端实测")
                ScrollView {
                    ClientVerificationView(
                        l: l,
                        busy: !service.canStartVerification,
                        inventory: service.clientInventory,
                        isScanning: service.isScanningClients,
                        scanFallback: service.clientScanFallback,
                        rescan: { Task { await service.scanInstalledClients() } }
                    ) { batch in
                        guard service.startVerification(batch) else { return false }
                        page = .overview
                        return true
                    }
                    .task {
                        if service.clientInventory == nil {
                            await service.scanInstalledClients()
                        }
                    }
                }
            case .details:
                pageHeader(l.en ? "Details" : "检测详情")
                ScrollView {
                    if let report = service.report {
                        detailsPage(report, history: historySummary).padding(.trailing, 2)
                    }
                }
            case .settings:
                pageHeader(l.settings)
                ScrollView {
                    settingsPage.padding(.trailing, 2)
                }
            case .history:
                pageHeader(l.recentHistoryTitle)
                ScrollView {
                    historySection(historySummary).padding(.trailing, 2)
                }
            case .overview:
                headerSection
                ScrollView {
                    mainScrollContent.padding(.trailing, 2)
                }
                if let report = service.report, !report.isV3, !report.manualLinks.isEmpty {
                    manualLinksRow(report)
                }
            }

            Divider()
            footerActions
        }
        .padding(.horizontal, 14)
        .padding(.vertical, isV3 ? 12 : 14)
        .frame(width: isV3 ? 436 : 370, height: isV3 ? 590 : 460, alignment: .top)
        .background(Color(nsColor: .windowBackgroundColor))
        .background(WindowAppearanceBridge(theme: service.appTheme))
        .onChange(of: detailMode) { _ in
            showUnscored = false
        }
        .onChange(of: isV3) { _ in
            detailMode = .collapsed
            showUnscored = false
            if page == .details || page == .verification { page = .overview }
        }
    }

    private var historySummary: HistoryStatistics? {
        guard let report = service.report, report.supportsEgressHistory,
              let latest = service.history.first, latest.ipv4 == report.ipv4,
              latest.scoringVersion == report.scoringVersion else { return nil }
        return HistoryStatistics(service.history, targets: Set(report.targetServices.map(\.id)))
    }

    private var mainScrollContent: some View {
        let stats = historySummary
        return VStack(alignment: .leading, spacing: isV3 ? 8 : 10) {
            if service.isVerifying {
                banner(text: l.en ? "Running client checks. Showing the previous report." : "客户端实测中，下方仍是上次体检结果。",
                       color: .blue, icon: "hourglass")
            }
            if let err = service.errorMessage {
                banner(text: err, color: .red, icon: "exclamationmark.triangle.fill")
            }

            if !isV3, let drift = service.driftMessage {
                banner(text: drift, color: .orange, icon: "arrow.left.arrow.right.circle.fill")
            }

            if let report = service.report {
                summaryCard(report)
                if report.isV3 {
                    ReadinessView(report: report, l: l, history: stats)
                } else {
                    if let dims = report.dimensions, !dims.isEmpty {
                        dimensionsRow(dims, scoringVersion: report.scoringVersion)
                    }
                    agentStatusGrid(report)
                    detailsToggleRow(report)
                    if detailMode.isExpanded {
                        checksList(report)
                    }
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
        }
    }

    private func pageHeader(_ title: String) -> some View {
        VStack(spacing: 8) {
            ZStack {
                Text(title).font(.headline)
                HStack {
                    Button {
                        if page == .settings { service.discardSettingsDraft() }
                        page = .overview
                    } label: {
                        Label(l.back, systemImage: "chevron.left")
                    }
                    .buttonStyle(.plain)
                    .font(.subheadline.weight(.medium))
                    Spacer()
                }
            }
            Divider()
        }
    }

    private var settingsPage: some View {
        VStack(alignment: .leading, spacing: 10) {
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
            if let report = service.report, report.isV3 {
                let verdict = l.readinessLabel(report.verdict)
                let warning = l.headerWarningSummary(report)
                Image(systemName: service.menuBarSymbol)
                    .font(.headline)
                    .foregroundStyle(service.statusColor)
                    .accessibilityLabel(verdict)
                Text(l.appTitle).font(.headline).fixedSize()
                let warningColor: Color = colorScheme == .dark ? .orange : Color(red: 0.68, green: 0.33, blue: 0.0)
                if let risk = report.risk, ["high", "critical"].contains(risk.level) {
                    let detail = warning.map { "\($0.detail)\n" } ?? ""
                    Text(l.riskLabel(risk))
                        .font(.subheadline.bold())
                        .foregroundStyle(.red)
                        .lineLimit(1)
                        .help(verdict + " · " + detail + coverageHelp(report))
                } else if let warning {
                    Text("\(verdict) · \(warning.short)")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(warningColor)
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .help("\(verdict)\(l.en ? ": " : "：")\(warning.detail)\n\(coverageHelp(report))")
                } else {
                    let verdictColor: Color = report.verdict == "FAIL" ? .red
                        : (report.verdict == "WARN" ? warningColor
                            : (report.verdict == "PASS" ? (colorScheme == .dark ? .green : Color(red: 0.02, green: 0.46, blue: 0.31)) : .secondary))
                    Text(verdict)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(verdictColor)
                        .lineLimit(1)
                        .help(coverageHelp(report))
                }
                Spacer(minLength: 3)
                if let updated = service.lastUpdated {
                    Text("\(l.updatedPrefix) \(updated, style: .time)")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .help("\(l.elapsedLabel) \(report.elapsedMs)\(l.elapsedUnit)")
                }
            } else {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(l.appTitle).font(.headline).lineLimit(1)
                        if let report = service.report {
                            badge(l.verdictLabel(report.verdict), color: service.statusColor)
                            if let tier = report.speedTier {
                                badge(l.speedTierLabel(tier), color: speedTierColor(tier))
                            }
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
            }

            if let report = service.report, !report.isV3 {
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

    private func coverageHelp(_ report: PurityReport) -> String {
        guard let cov = report.coverage else { return l.clientScope(report) }
        let count = "\(cov.corePassed)/\(cov.coreTotal)"
        return (l.en ? "Evidence \(count)" : "证据覆盖 \(count)") + " · " + l.clientScope(report)
    }

    @ViewBuilder
    private func summaryCard(_ report: PurityReport) -> some View {
        let location = report.locationSummary.isEmpty ? l.unknownRegion : report.locationSummary
        if report.isV3 {
            let route = l.proxyRoutePresentation(report, manual: service.usedManualProxy)
            let isNeutralRoute = !route.isWarning
                && (report.proxySource.hasPrefix("system/TUN") || report.proxySource == "direct (--direct)")
            let routeColor: Color = route.isWarning ? .orange
                : (isNeutralRoute ? .secondary : (colorScheme == .dark ? .cyan : .accentColor))
            let routeBg: Color = isNeutralRoute ? Color.primary.opacity(0.08) : routeColor.opacity(0.10)
            let mismatch = report.reasonCodes?.contains("IPV6_COUNTRY_MISMATCH") == true
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 7) {
                    Text(location)
                        .font(.system(size: 16, weight: .semibold))
                        .lineLimit(1)
                        .help(location)
                    address(report)
                    Spacer(minLength: 0)
                    NonGreedyMaxWidthLayout(maxWidth: 155) {
                        Label(route.label, systemImage: "network")
                            .font(.subheadline.weight(.medium))
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .foregroundStyle(routeColor)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 3)
                            .background(routeBg, in: Capsule())
                            .help(route.tooltip)
                    }
                    .layoutPriority(1)
                }
                HStack(spacing: 6) {
                    Text(report.providerSummary).lineLimit(1).help(report.providerSummary)
                    Spacer(minLength: 0)
                    Text(l.ipv6Label(report))
                        .fixedSize()
                        .foregroundStyle(mismatch ? Color.orange : Color.secondary)
                }
                .font(.subheadline)
                .foregroundStyle(.secondary)
                if let hint = l.egressStatusHint(report) {
                    let hintColor: Color = hint.isConflict
                        ? (colorScheme == .dark ? .orange : Color(red: 0.68, green: 0.33, blue: 0.0))
                        : .secondary
                    Label(hint.label, systemImage: "exclamationmark.circle")
                        .font(.caption.weight(hint.isConflict ? .medium : .regular))
                        .foregroundStyle(hintColor)
                        .fixedSize(horizontal: false, vertical: true)
                        .help(hint.tooltip)
                }
                if let drift = service.driftMessage {
                    Label(drift, systemImage: "arrow.left.arrow.right.circle")
                        .font(.subheadline)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        } else {
            VStack(alignment: .leading, spacing: 5) {
                HStack {
                    address(report)
                    Spacer()
                    badge(l.ipTypeLabel(report.ipType), color: .secondary)
                }
                HStack(spacing: 6) {
                    Label(location, systemImage: "globe").lineLimit(1)
                    if !report.providerSummary.isEmpty {
                        Text("·")
                        Text(report.providerSummary).lineLimit(1)
                    }
                    Spacer(minLength: 0)
                }
                .font(.caption)
                .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
        }
    }

    private func address(_ report: PurityReport) -> some View {
        HStack(spacing: 5) {
            Text(report.ipv4.isEmpty ? l.noIPv4 : report.ipv4)
                .font(.system(.subheadline, design: .monospaced).weight(.semibold))
                .lineLimit(1)
            if !report.ipv4.isEmpty {
                Button {
                    service.copyIP(report.ipv4)
                } label: {
                    Image(systemName: service.copiedIP ? "checkmark" : "doc.on.doc")
                        .font(.subheadline)
                }
                .buttonStyle(.plain)
                .foregroundStyle(service.copiedIP ? .green : .secondary)
                .accessibilityLabel(l.copyIPHelp)
                .help(l.copyIPHelp)
            }
        }
        .fixedSize()
    }

    private func dimensionsRow(_ dims: [String: DimensionScore], scoringVersion: String?) -> some View {
        let isLegacyV20 = scoringVersion == "2.0"
        let items: [(DetailDimension, String, String)] = [
            (.reputation, l.dimRep, "35%"),
            (.services, l.dimSvc, isLegacyV20 ? "35%" : "30%"),
            (.network, l.dimNet, isLegacyV20 ? "15%" : "25%"),
            (.consistency, l.dimCon, isLegacyV20 ? "15%" : "10%"),
        ]
        return HStack(spacing: 6) {
            ForEach(items, id: \.0) { dimKey, label, weight in
                let dim = dims[dimKey.rawValue]
                let dimColor = color(for: dim?.status ?? "unknown")
                let isSelected = detailMode == .dimension(dimKey)
                Button {
                    detailMode = detailMode.togglingDimension(dimKey)
                } label: {
                    VStack(spacing: 2) {
                        Text(dim?.score.map(String.init) ?? "—")
                            .font(.caption.bold().monospacedDigit())
                            .foregroundStyle(dimColor)
                        Text("\(label) \(weight)")
                            .font(.system(size: 9))
                            .foregroundStyle(isSelected ? .primary : .secondary)
                            .lineLimit(1)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 5)
                    .background(dimColor.opacity(isSelected ? 0.18 : 0.08))
                    .overlay(
                        RoundedRectangle(cornerRadius: 6)
                            .stroke(dimColor.opacity(isSelected ? 0.85 : 0.20), lineWidth: isSelected ? 1.2 : 0.5)
                    )
                    .clipShape(RoundedRectangle(cornerRadius: 6))
                    .contentShape(RoundedRectangle(cornerRadius: 6))
                }
                .buttonStyle(.plain)
                .help(l.dimensionCardHelp(l.dimensionFullName(dimKey)))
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
                let statusColor = color(for: agent.status)
                HStack(spacing: 6) {
                    Circle()
                        .fill(statusColor)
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
                .background(statusColor.opacity(0.09))
                .overlay(
                    RoundedRectangle(cornerRadius: 7)
                        .stroke(statusColor.opacity(0.22), lineWidth: 0.5)
                )
                .clipShape(RoundedRectangle(cornerRadius: 7))
                .contentShape(RoundedRectangle(cornerRadius: 7))
                .help(agent.detail)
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

        return HStack(spacing: 6) {
            Button {
                detailMode = detailMode.togglingDetailsRow()
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: detailMode.isExpanded ? "chevron.down" : "chevron.right")
                        .font(.caption2.bold())
                        .foregroundStyle(.secondary)
                        .frame(width: 10)
                    if let activeDim = detailMode.activeDimension {
                        let slice = ReportDetailGroups.build(from: report).slice(for: activeDim)
                        Text(l.filteringDimension(l.dimensionFullName(activeDim)))
                            .font(.caption.weight(.medium))
                            .lineLimit(1)
                        Text(l.itemsCount(slice.scored.count))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        if !slice.notableAlerts.isEmpty {
                            Text(l.supplementalCount(slice.notableAlerts.count))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Spacer(minLength: 4)
                    } else {
                        Text(detailMode.isExpanded ? l.collapseDetails : l.expandDetails)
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
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if detailMode.activeDimension != nil {
                Button {
                    detailMode = .all
                } label: {
                    Text(l.showAllDetails)
                        .font(.caption2.weight(.medium))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.accentColor.opacity(0.14))
                        .foregroundStyle(Color.accentColor)
                        .clipShape(Capsule())
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
        .background(Color(nsColor: .controlBackgroundColor))
        .overlay(
            RoundedRectangle(cornerRadius: 6)
                .stroke(Color.primary.opacity(0.08), lineWidth: 0.5)
        )
        .clipShape(RoundedRectangle(cornerRadius: 6))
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

    private func detailsPage(_ report: PurityReport, history: HistoryStatistics?) -> some View {
        let notes = l.readinessNotes(report, history: history)
        return VStack(alignment: .leading, spacing: 10) {
            if !notes.isEmpty {
                VStack(alignment: .leading, spacing: 5) {
                    Text(l.en ? "Further checks (\(notes.count))" : "进一步排查（\(notes.count)）")
                        .font(.caption.bold())
                        .foregroundStyle(.secondary)
                    ForEach(notes, id: \.self) { note in
                        Label(note, systemImage: "info.circle")
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(8)
                .font(.caption)
                .foregroundStyle(.secondary)
                .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
            }
            checksList(report)
        }
    }

    private func checksList(_ report: PurityReport) -> some View {
        let groups = ReportDetailGroups.build(from: report)
        let dims = report.isV3 ? [:] : report.dimensions ?? [:]

        return VStack(alignment: .leading, spacing: 8) {
            if !report.isV3, let activeDim = detailMode.activeDimension {
                focusedDimensionSection(activeDim, groups: groups, dims: dims, report: report)
            } else {
                allGroupedSections(groups: groups, dims: dims, report: report)
            }
            if report.isV3 && !report.manualLinks.isEmpty {
                Divider()
                Text(l.en ? "External verification" : "外部网页补检")
                    .font(.caption2.bold())
                    .foregroundStyle(.secondary)
                manualLinksRow(report)
            }
        }
        .padding(.horizontal, 4)
        .padding(.vertical, 2)
    }

    @ViewBuilder
    private func allGroupedSections(
        groups: ReportDetailGroups,
        dims: [String: DimensionScore],
        report: PurityReport
    ) -> some View {
        let elevateEgress = report.isV3 && l.egressStatusHint(report) != nil
        if elevateEgress, !groups.consistency.isEmpty {
            checkGroupSection(
                title: l.groupConsistencyTitle,
                scoreBadges: [dimensionScoreChip(label: nil, score: dims[DetailDimension.consistency.rawValue])],
                checks: groups.consistency,
                report: report
            )
        }
        if !groups.reputation.isEmpty {
            checkGroupSection(
                title: l.groupReputationTitle,
                scoreBadges: [dimensionScoreChip(label: nil, score: dims[DetailDimension.reputation.rawValue])],
                checks: groups.reputation,
                report: report
            )
        }
        if !groups.servicesAndNetwork.isEmpty {
            let dominantRoute = dominantServiceRoute(groups.servicesAndNetwork)
            let routeSubtitle: String? = report.isV3
                ? dominantRoute.flatMap { code in
                    let sample = CheckItem(checkId: nil, name: "", status: "pass", summary: "", details: "",
                                           meta: CheckMeta(probeRoute: code))
                    guard let label = l.probeRoute(sample) else { return nil }
                    return l.en ? "Probe route: \(label) · Actual service egress unverified"
                                : "探测路径：\(label) · 服务实际出口未确认"
                }
                : nil
            checkGroupSection(
                title: l.groupServicesNetworkTitle,
                subtitle: routeSubtitle,
                scoreBadges: [
                    dimensionScoreChip(label: l.dimSvc, score: dims[DetailDimension.services.rawValue]),
                    dimensionScoreChip(label: l.dimNet, score: dims[DetailDimension.network.rawValue]),
                ],
                checks: groups.servicesAndNetwork,
                report: report,
                commonRoute: dominantRoute
            )
        }
        if !elevateEgress, !groups.consistency.isEmpty {
            checkGroupSection(
                title: l.groupConsistencyTitle,
                scoreBadges: [dimensionScoreChip(label: nil, score: dims[DetailDimension.consistency.rawValue])],
                checks: groups.consistency,
                report: report
            )
        }
        unscoredFooterSection(
            notableAlerts: groups.notableSupplementalAlerts,
            collapsedItems: groups.collapsedUnscored,
            report: report
        )
    }

    private func dominantServiceRoute(_ checks: [CheckItem]) -> String? {
        let routes = checks.compactMap { item -> String? in
            guard !item.mayBypassProxy, !item.proxyFailureConfirmed,
                  let route = item.meta?.probeRoute, !route.hasPrefix("webkit_") else { return nil }
            return route
        }
        guard !routes.isEmpty else { return nil }
        let counts = Dictionary(grouping: routes, by: { $0 }).mapValues(\.count)
        return counts.max(by: { lhs, rhs in
            lhs.value != rhs.value ? lhs.value < rhs.value : lhs.key > rhs.key
        })?.key
    }

    @ViewBuilder
    private func focusedDimensionSection(
        _ dim: DetailDimension,
        groups: ReportDetailGroups,
        dims: [String: DimensionScore],
        report: PurityReport
    ) -> some View {
        let slice = groups.slice(for: dim)
        let subtitle: String? = {
            guard dim == .network else { return nil }
            if let avg = slice.averageLatencyMs, let warm = slice.warmAverageLatencyMs {
                return "\(l.networkLatencyBasis) · \(l.networkColdAvgLatency(avg)) · \(l.networkWarmAvgLatency(warm))"
            }
            if let avg = slice.averageLatencyMs {
                return "\(l.networkLatencyBasis) · \(l.networkAvgLatency(avg))"
            }
            return l.networkLatencyBasis
        }()

        VStack(alignment: .leading, spacing: 6) {
            groupHeader(
                title: l.dimensionFullName(dim),
                subtitle: subtitle,
                scoreBadges: [dimensionScoreChip(label: nil, score: dims[dim.rawValue])]
            )
            if slice.scored.isEmpty {
                Text(l.emptyDimensionChecks)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 2)
            } else {
                checkRows(slice.scored, report: report, showPenalty: dim != .network)
            }
        }

        unscoredFooterSection(
            notableAlerts: slice.notableAlerts,
            collapsedItems: slice.collapsedUnscored,
            report: report
        )
    }

    private func checkGroupSection(
        title: String,
        subtitle: String? = nil,
        scoreBadges: [(String, Color)],
        checks: [CheckItem],
        report: PurityReport,
        commonRoute: String? = nil
    ) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            groupHeader(title: title, subtitle: subtitle, scoreBadges: scoreBadges)
            checkRows(checks, report: report, commonRoute: commonRoute)
        }
    }

    private func groupHeader(
        title: String,
        subtitle: String?,
        scoreBadges: [(String, Color)]
    ) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 6) {
                Text(title)
                    .font(.caption2.bold())
                    .foregroundStyle(.secondary)
                Spacer(minLength: 4)
                ForEach(Array(scoreBadges.enumerated()), id: \.offset) { _, entry in
                    if !entry.0.isEmpty {
                        Text(entry.0)
                            .font(.caption2.bold().monospacedDigit())
                            .foregroundStyle(entry.1)
                    }
                }
            }
            if let subtitle {
                Text(subtitle)
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.top, 2)
    }

    private func dimensionScoreChip(label: String?, score: DimensionScore?) -> (String, Color) {
        guard let score else { return ("", .secondary) }
        let valText = score.score.map(String.init) ?? "—"
        let text = label.map { "\($0) \(valText)" } ?? valText
        return (text, color(for: score.status))
    }

    @ViewBuilder
    private func unscoredFooterSection(
        notableAlerts: [CheckItem],
        collapsedItems: [CheckItem],
        report: PurityReport
    ) -> some View {
        if !notableAlerts.isEmpty {
            Divider()
            Text(l.supplementalTitle)
                .font(.caption2.bold())
                .foregroundStyle(.secondary)
            checkRows(notableAlerts, report: report, showPenalty: false)
        }
        if !collapsedItems.isEmpty {
            Divider()
            Button {
                showUnscored.toggle()
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: showUnscored ? "chevron.down" : "chevron.right")
                        .font(.system(size: 9, weight: .bold))
                        .foregroundStyle(.secondary)
                        .frame(width: 9)
                    Text(l.groupUnscoredShort(collapsedItems.count))
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .contentShape(Rectangle())
                .padding(.vertical, 2)
            }
            .buttonStyle(.plain)

            if showUnscored {
                checkRows(collapsedItems, report: report, showPenalty: false)
            }
        }
    }

    private func checkRows(_ checks: [CheckItem], report: PurityReport, showPenalty: Bool = true,
                           commonRoute: String? = nil) -> some View {
        ForEach(checks) { item in
            HStack(alignment: .top, spacing: 8) {
                Circle()
                    .fill(color(for: item.status))
                    .frame(width: 7, height: 7)
                    .padding(.top, 4)
                VStack(alignment: .leading, spacing: 1) {
                    HStack(spacing: 4) {
                        Text(CheckLocalization.localizedName(for: item, l10n: l))
                            .font(.caption.weight(.medium))
                            .lineLimit(1)
                        Spacer(minLength: 4)
                        if !report.isV3, showPenalty, item.layer != "supplemental", let pen = item.penalty, pen > 0 {
                            Text("-\(pen)")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                    Text(CheckLocalization.localizedSummary(for: item, in: report, l10n: l))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    if report.isV3, item.checkId == "egress_ip", let sources = item.meta?.ipSources, !sources.isEmpty {
                        ForEach(Array(sources.enumerated()), id: \.offset) { _, src in
                            let isBypass = src.probeRoute == "system_bypass" || src.probeRoute == "no_proxy"
                            Text(l.ipSourceEvidenceLine(src))
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(isBypass ? Color.orange : .secondary)
                                .textSelection(.enabled)
                        }
                    }
                    if report.isV3, let route = l.probeRoute(item),
                       item.mayBypassProxy || item.proxyFailureConfirmed || item.meta?.probeRoute != commonRoute {
                        Text(route + (l.en ? " · Service egress unverified" : " · 服务实际出口未确认"))
                            .font(.caption2)
                            .foregroundStyle(item.mayBypassProxy || item.proxyFailureConfirmed ? Color.orange : .secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if report.isV3, item.meta?.cached == true {
                        HStack(spacing: 3) {
                            Text(l.en ? "Cached" : "缓存结果")
                            if let observed = item.meta?.observedAt {
                                Text(Date(timeIntervalSince1970: TimeInterval(observed)), format: .dateTime.month().day().hour().minute())
                            }
                        }
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    }
                    if let timingLine = item.timing?.compactSummary(l10n: l, diagnosticsOnly: report.isV3) {
                        Text(timingLine)
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(.tertiary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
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

    private func historySection(_ stats: HistoryStatistics?) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            if service.history.isEmpty {
                Label(l.en ? "No local history yet" : "暂无本机检测记录", systemImage: "clock")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 20)
            } else if let report = service.report, report.supportsEgressHistory {
                if let stats {
                    HistoryStatisticsView(stats: stats, l: l)
                    Text(l.en ? "Recent runs" : "最近检测记录")
                        .font(.caption.bold())
                    historyRows
                } else {
                    Text(l.en ? "No comparable egress history." : "当前出口或代理路径未经确认，暂无可比统计。")
                        .font(.caption2).foregroundStyle(.secondary)
                    historyRows
                }
            } else {
                historyRows
            }
        }
    }

    private var historyRows: some View {
        VStack(alignment: .leading, spacing: 4) {
            ForEach(service.history.prefix(20)) { snap in
                HStack(spacing: 6) {
                    Text(snap.timestamp, format: .dateTime.month(.twoDigits).day(.twoDigits).hour().minute())
                        .font(.subheadline.monospacedDigit())
                        .foregroundStyle(.secondary)
                    Text(snap.ipv4.isEmpty ? l.noIPv4 : snap.ipv4)
                        .font(.subheadline.monospaced())
                    Spacer()
                    let location = snap.geoCandidates?.joined(separator: " / ") ?? (snap.locationVerified == false ? "?" : snap.country)
                    Text([snap.asn, location]
                        .filter { !$0.isEmpty }.joined(separator: " · "))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    Text(snap.endpointSamples == nil ? snap.score.map(String.init) ?? "—" : l.readinessLabel(snap.verdict))
                        .font(.caption2.bold().monospacedDigit())
                        .foregroundStyle(color(for: snap.verdict.lowercased()))
                }
            }
        }
    }

    private var footerActions: some View {
        HStack(spacing: isV3 ? 11 : 15) {
            switch page {
            case .details:
                if let report = service.report {
                    Text(l.itemsCount(report.primaryChecks.count))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            case .verification:
                Text(l.en ? "Manual only" : "仅手动执行").font(.caption).foregroundStyle(.secondary)
            case .settings:
                Button(l.saveAndCheck) {
                    if service.saveCredentials() {
                        page = .overview
                        service.requestCheckAfterSave()
                    }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(service.isVerifying)
                if service.isVerifying {
                    Text(l.en ? "Save after the client check" : "请等客户端实测结束后再保存").font(.caption)
                }
            case .history:
                Button(l.en ? "Clear history" : "清空记录") { confirmClear = true }
                    .buttonStyle(.plain)
                    .disabled(service.history.isEmpty)
                    .confirmationDialog(l.en ? "Clear all local history?" : "清空全部本机检测记录？",
                                        isPresented: $confirmClear, titleVisibility: .visible) {
                        Button(l.clear, role: .destructive) { service.clearHistory() }
                        Button(l.en ? "Cancel" : "取消", role: .cancel) {}
                    }
            case .overview:
                if isV3 {
                    Button {
                        showUnscored = false
                        page = .details
                    } label: {
                        Label(l.en ? "Details" : "检测详情", systemImage: "list.bullet.rectangle")
                    }
                    .buttonStyle(.plain)
                    .font(.subheadline.weight(.medium))
                    Button(l.en ? "Test clients" : "客户端实测") {
                        page = .verification
                    }
                    .buttonStyle(.plain)
                    .font(.subheadline)
                    .disabled(!service.canStartVerification)
                    .help(l.en ? "Choose clients and review possible charges" : "选择客户端并查看费用提示")
                }
                Button {
                    page = .history
                } label: {
                    Label(l.showHistory(service.history.count), systemImage: "clock.arrow.circlepath")
                }
                .buttonStyle(.plain)
                .font(.subheadline)

                Spacer(minLength: 0)
                Button {
                    service.discardSettingsDraft()
                    page = .settings
                } label: {
                    Label(l.settings, systemImage: "gearshape")
                }
                .buttonStyle(.plain)
                .font(.subheadline)
            }

            if page != .overview { Spacer() }

            Text(AppVersion.current)
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.tertiary)

            Button(l.quit) {
                if service.isVerifying { confirmQuit = true }
                else { NSApplication.shared.terminate(nil) }
            }
            .buttonStyle(.plain)
            .font(.caption)
            .foregroundStyle(.secondary)
            .confirmationDialog(l.en ? "Client requests may continue and incur charges after quitting."
                                      : "退出后客户端仍可能继续运行并计费。",
                                isPresented: $confirmQuit, titleVisibility: .visible) {
                Button(l.quit, role: .destructive) { NSApplication.shared.terminate(nil) }
                Button(l.en ? "Cancel" : "取消", role: .cancel) {}
            }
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

    private func speedTierColor(_ tier: SpeedTier) -> Color {
        switch tier {
        case .fast: return .green
        case .smooth: return .teal
        case .slow: return .orange
        case .sluggish: return .red
        }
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
