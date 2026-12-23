import AppKit
import SwiftUI

private final class AppearanceAnchorView: NSView {
    var targetAppearance: NSAppearance? {
        didSet { applyIfNeeded() }
    }
    var onResignKey: (() -> Void)?
    private var resignObserver: NSObjectProtocol?

    deinit {
        if let resignObserver { NotificationCenter.default.removeObserver(resignObserver) }
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        applyIfNeeded()
        if let resignObserver { NotificationCenter.default.removeObserver(resignObserver) }
        guard let window else {
            resignObserver = nil
            DispatchQueue.main.async { [weak self] in
                guard let self, self.window == nil else { return }
                self.onResignKey?()
            }
            return
        }
        resignObserver = NotificationCenter.default.addObserver(
            forName: NSWindow.didResignKeyNotification, object: window, queue: .main
        ) { [weak self] _ in self?.onResignKey?() }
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
    var onResignKey: () -> Void = {}

    func makeNSView(context: Context) -> AppearanceAnchorView {
        let view = AppearanceAnchorView(frame: .zero)
        view.targetAppearance = theme.nsAppearance
        view.onResignKey = onResignKey
        return view
    }

    func updateNSView(_ nsView: AppearanceAnchorView, context: Context) {
        nsView.targetAppearance = theme.nsAppearance
        nsView.onResignKey = onResignKey
    }
}

struct MenuBarView: View {
    @ObservedObject var service: CheckerService
    @State private var detailMode: DetailMode = .collapsed
    @State private var showUnscored = false
    @State private var showSettings = false
    @State private var showHistory = false
    @State private var hoveredAgentId: String?

    private static let popoverSpace = "agentPopover"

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
                .transformAnchorPreference(key: AgentTooltipKey.self, value: .bounds) { value, anchor in
                    value.viewport = anchor
                }
                if let report = service.report, !report.manualLinks.isEmpty {
                    manualLinksRow(report)
                }
            }

            Divider()
            footerActions
        }
        .padding(AgentTooltipLayout.edgeInset)
        .frame(width: 370, height: 460, alignment: .top)
        .coordinateSpace(name: Self.popoverSpace)
        .overlayPreferenceValue(AgentTooltipKey.self) { prefs in
            GeometryReader { proxy in
                if !showSettings, let tip = prefs.tip, let viewport = prefs.viewport,
                   let placement = AgentTooltipLayout.placement(
                       card: proxy[tip.anchor], viewport: proxy[viewport], container: proxy.size) {
                    agentTooltipBubble(tip, placement)
                }
            }
            .allowsHitTesting(false)
        }
        .background(WindowAppearanceBridge(theme: service.appTheme, onResignKey: { hoveredAgentId = nil }))
        .onChange(of: detailMode) { _ in
            showUnscored = false
        }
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

                if detailMode.isExpanded {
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
        let items: [(DetailDimension, String, String)] = [
            (.reputation, l.dimRep, "35%"),
            (.services, l.dimSvc, "35%"),
            (.network, l.dimNet, "15%"),
            (.consistency, l.dimCon, "15%"),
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
                let isHovered = hoveredAgentId == agent.id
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
                .background(statusColor.opacity(isHovered ? 0.14 : 0.09))
                .overlay(
                    RoundedRectangle(cornerRadius: 7)
                        .stroke(statusColor.opacity(isHovered ? 0.42 : 0.22), lineWidth: isHovered ? 0.8 : 0.5)
                )
                .clipShape(RoundedRectangle(cornerRadius: 7))
                .contentShape(RoundedRectangle(cornerRadius: 7))
                .onHover { hovering in
                    hoveredAgentId = AgentHover.next(current: hoveredAgentId, agentId: agent.id, hovering: hovering)
                }
                // 内容滚动时光标不动，系统不会补发 hover 事件；卡片位置变化即视为指向结束。
                .background(
                    GeometryReader { geo in
                        Color.clear.onChange(of: geo.frame(in: .named(Self.popoverSpace)).minY) { _ in
                            hoveredAgentId = AgentHover.next(current: hoveredAgentId, agentId: agent.id, hovering: false)
                        }
                    }
                )
                .onDisappear {
                    hoveredAgentId = AgentHover.next(current: hoveredAgentId, agentId: agent.id, hovering: false)
                }
                .anchorPreference(key: AgentTooltipKey.self, value: .bounds) { anchor in
                    guard isHovered, !agent.detail.isEmpty else { return AgentTooltipPrefs() }
                    return AgentTooltipPrefs(tip: HoveredAgentTooltip(status: agent.status, detail: agent.detail, anchor: anchor))
                }
            }
        }
    }

    private func agentTooltipBubble(_ tip: HoveredAgentTooltip, _ placement: AgentTooltipLayout.Placement) -> some View {
        let alignment = Alignment(horizontal: placement.isRightColumn ? .trailing : .leading,
                                  vertical: placement.showsAbove ? .bottom : .top)
        return Color.clear
            .frame(width: placement.width, height: placement.height, alignment: alignment)
            .overlay(alignment: alignment) {
                HStack(alignment: .top, spacing: 6) {
                    Circle()
                        .fill(color(for: tip.status))
                        .frame(width: 6, height: 6)
                        .padding(.top, 4)
                    Text(tip.detail)
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.primary)
                        .multilineTextAlignment(.leading)
                }
                .padding(.horizontal, 9)
                .padding(.vertical, AgentTooltipLayout.bubbleVerticalPadding)
                .frame(maxWidth: placement.width, maxHeight: placement.height, alignment: alignment)
                .background(
                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                        .fill(Color(nsColor: .windowBackgroundColor))
                        .shadow(color: .black.opacity(0.22), radius: 6, x: 0, y: 2)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                        .stroke(Color.primary.opacity(0.18), lineWidth: 0.5)
                )
            }
            .offset(x: placement.originX, y: placement.originY)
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
        .background(Color.primary.opacity(0.04))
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

    private func checksList(_ report: PurityReport) -> some View {
        let groups = ReportDetailGroups.build(from: report)
        let dims = report.dimensions ?? [:]

        return VStack(alignment: .leading, spacing: 8) {
            if let activeDim = detailMode.activeDimension {
                focusedDimensionSection(activeDim, groups: groups, dims: dims)
            } else {
                allGroupedSections(groups: groups, dims: dims)
            }
        }
        .padding(.horizontal, 4)
        .padding(.vertical, 2)
    }

    @ViewBuilder
    private func allGroupedSections(groups: ReportDetailGroups, dims: [String: DimensionScore]) -> some View {
        if !groups.reputation.isEmpty {
            checkGroupSection(
                title: l.groupReputationTitle,
                scoreBadges: [dimensionScoreChip(label: nil, score: dims[DetailDimension.reputation.rawValue])],
                checks: groups.reputation
            )
        }
        if !groups.servicesAndNetwork.isEmpty {
            checkGroupSection(
                title: l.groupServicesNetworkTitle,
                scoreBadges: [
                    dimensionScoreChip(label: l.dimSvc, score: dims[DetailDimension.services.rawValue]),
                    dimensionScoreChip(label: l.dimNet, score: dims[DetailDimension.network.rawValue]),
                ],
                checks: groups.servicesAndNetwork
            )
        }
        if !groups.consistency.isEmpty {
            checkGroupSection(
                title: l.groupConsistencyTitle,
                scoreBadges: [dimensionScoreChip(label: nil, score: dims[DetailDimension.consistency.rawValue])],
                checks: groups.consistency
            )
        }
        unscoredFooterSection(
            notableAlerts: groups.notableSupplementalAlerts,
            collapsedItems: groups.collapsedUnscored
        )
    }

    @ViewBuilder
    private func focusedDimensionSection(
        _ dim: DetailDimension,
        groups: ReportDetailGroups,
        dims: [String: DimensionScore]
    ) -> some View {
        let slice = groups.slice(for: dim)
        let subtitle: String? = {
            guard dim == .network else { return nil }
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
                checkRows(slice.scored, showPenalty: dim != .network)
            }
        }

        unscoredFooterSection(
            notableAlerts: slice.notableAlerts,
            collapsedItems: slice.collapsedUnscored
        )
    }

    private func checkGroupSection(
        title: String,
        scoreBadges: [(String, Color)],
        checks: [CheckItem]
    ) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            groupHeader(title: title, subtitle: nil, scoreBadges: scoreBadges)
            checkRows(checks)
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
    private func unscoredFooterSection(notableAlerts: [CheckItem], collapsedItems: [CheckItem]) -> some View {
        if !notableAlerts.isEmpty {
            Divider()
            Text(l.supplementalTitle)
                .font(.caption2.bold())
                .foregroundStyle(.secondary)
            checkRows(notableAlerts, showPenalty: false)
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
                checkRows(collapsedItems, showPenalty: false)
            }
        }
    }

    private func checkRows(_ checks: [CheckItem], showPenalty: Bool = true) -> some View {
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
                        if showPenalty, item.layer != "supplemental", let pen = item.penalty, pen > 0 {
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

            Text(AppVersion.current)
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.tertiary)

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
