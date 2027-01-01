import SwiftUI

enum VerificationClient: String, CaseIterable, Identifiable {
    case codex, claude, gemini, antigravity
    var id: String { rawValue }
    var title: String { rawValue.capitalized }
    var command: String { self == .antigravity ? "agy" : rawValue }
}

/// Only the confirmation button can create a non-empty plan. Never saved in settings or history.
struct VerificationPlan {
    let clients: [VerificationClient]

    init(_ selected: Set<VerificationClient> = []) {
        clients = VerificationClient.allCases.filter(selected.contains)
    }

    var arguments: [String] {
        clients.isEmpty ? [] : ["--verify", clients.map(\.rawValue).joined(separator: ",")]
    }

    // The Python engine runs each client serially with a 45-second timeout.
    var timeout: TimeInterval { 60 + TimeInterval(clients.count) * 50 }

    func accepts(_ report: PurityReport) -> Bool {
        let results = report.clientChecks ?? [:]
        guard !clients.isEmpty else { return results.isEmpty }
        let expected = Set(clients.map(\.rawValue))
        let allowedReasons: Set<String> = [
            "invalid_flag", "auth_required", "quota_exceeded",
            "rate_limited", "network_error", "permission_denied"
        ]
        return report.isV3 && Set(results.keys) == expected
            && expected.isSubset(of: report.targetServices.map(\.id))
            && results.values.allSatisfy {
                ["verified", "missing", "timeout", "failed", "unexpected", "unavailable"].contains($0.status)
                    && (0...Int(Int32.max)).contains($0.elapsedMs)
                    && ($0.reason == nil || ($0.status == "failed" && allowedReasons.contains($0.reason!)))
            }
    }
}

struct InstalledClientInfo: Codable, Equatable {
    let cliInstalled: Bool
    let cliCommand: String
    let cliSource: String?
    let desktopApps: [String]
    let verifiable: Bool

    enum CodingKeys: String, CodingKey {
        case cliInstalled = "cli_installed"
        case cliCommand = "cli_command"
        case cliSource = "cli_source"
        case desktopApps = "desktop_apps"
        case verifiable
    }
}

struct ClientInventory: Codable, Equatable {
    let clients: [String: InstalledClientInfo]

    var verifiableClients: [VerificationClient] {
        VerificationClient.allCases.filter { clients[$0.rawValue]?.verifiable == true }
    }

    var desktopOnlyClients: [(client: VerificationClient, apps: [String])] {
        VerificationClient.allCases.compactMap { client in
            guard let info = clients[client.rawValue], !info.verifiable, !info.desktopApps.isEmpty else { return nil }
            return (client, info.desktopApps)
        }
    }

    var missingClients: [VerificationClient] {
        VerificationClient.allCases.filter { client in
            guard let info = clients[client.rawValue] else { return true }
            return !info.verifiable && info.desktopApps.isEmpty
        }
    }

    func desktopApps(for client: VerificationClient) -> [String] {
        clients[client.rawValue]?.desktopApps ?? []
    }

    func sourceLabel(for client: VerificationClient, en: Bool) -> String? {
        guard let raw = clients[client.rawValue]?.cliSource else { return nil }
        switch raw {
        case "homebrew": return "Homebrew"
        case "usr-local": return "/usr/local/bin"
        case "local-bin": return "~/.local/bin"
        case "npm-global": return "~/.npm-global/bin"
        case "volta": return "Volta"
        case "nvm": return "nvm"
        case "asdf": return "asdf"
        case "mise": return "mise"
        case "bun": return "Bun"
        case "antigravity": return "~/.antigravity"
        case "path": return "PATH"
        default: return en ? "Detected" : "已找到"
        }
    }
}

struct ClientVerificationView: View {
    let l: L10n
    let busy: Bool
    var inventory: ClientInventory? = nil
    var isScanning: Bool = false
    var scanFallback: Bool = false
    var rescan: () -> Void = {}
    let confirm: (Set<VerificationClient>) -> Bool
    @State private var selected = Set<VerificationClient>()
    @State private var showMissing = false

    private var selectableClients: [VerificationClient] {
        if let inventory { return inventory.verifiableClients }
        return scanFallback ? VerificationClient.allCases : []
    }

    private var canConfirm: Bool {
        !busy && !selected.isEmpty && !selectableClients.isEmpty
            && selected.isSubset(of: Set(selectableClients))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline) {
                Text(l.en ? "Test a real model reply" : "验证客户端能否收到模型回答")
                    .font(.headline)
                Spacer()
                Button {
                    rescan()
                } label: {
                    HStack(spacing: 4) {
                        if isScanning {
                            ProgressView().controlSize(.mini)
                        } else {
                            Image(systemName: "arrow.clockwise")
                        }
                        Text(l.en ? "Rescan" : "重新扫描")
                    }
                    .font(.caption)
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)
                .disabled(isScanning || busy)
            }
            Text(l.en ? "Only installed local CLIs can run automatic checks. Each uses its CLI login or API key to send a short prompt."
                      : "仅对已安装的本机命令行客户端开放自动实测。每项使用其登录账号或 API Key 发送简短提示词，核对回答是否匹配随机短串。")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            if scanFallback {
                Label(l.en ? "The current CLI does not support client detection. Showing all options."
                           : "当前 CLI 版本不支持自动探测已安装客户端，已显示全部可选项。",
                      systemImage: "exclamationmark.circle")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if inventory == nil && !scanFallback {
                HStack(spacing: 8) {
                    if isScanning { ProgressView().controlSize(.small) }
                    Text(isScanning
                         ? (l.en ? "Scanning installed clients…" : "正在扫描本机已安装客户端…")
                         : (l.en ? "Waiting to scan installed clients. Tap Rescan to start."
                                 : "等待扫描本机已安装客户端，可点击“重新扫描”。"))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .center)
                .padding(.vertical, 18)
                .panelBackground()
            } else {
                clientSections
            }

            VStack(alignment: .leading, spacing: 4) {
                Label(l.en ? "May use quota or incur charges." : "可能消耗账号额度或产生费用。",
                      systemImage: "exclamationmark.triangle")
                    .font(.subheadline.weight(.semibold))
                Text(l.en ? "Sequential, up to 45s per client. Timeouts or quitting may leave requests running and billable. This selection applies once; regular refreshes replace these results."
                          : "逐项运行，每项最多等待 45 秒。超时或退出后请求仍可能继续并计费。选择仅本次有效，下次普通刷新会替换结果。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HStack {
                if busy {
                    Text(l.en ? "A check is running" : "正在检测，请稍候")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button(l.en ? "Confirm and run (\(selected.count))" : "确认并实测（\(selected.count)）") {
                    guard canConfirm else { return }
                    if confirm(selected) { selected.removeAll() }
                }
                .buttonStyle(.borderedProminent)
                .disabled(!canConfirm)
            }
        }
        .padding(.vertical, 4)
        .padding(.trailing, 2)
        .onChange(of: inventory) { updated in
            guard let updated else { return }
            selected.formIntersection(Set(updated.verifiableClients))
        }
    }

    @ViewBuilder
    private var clientSections: some View {
        let verifiable = selectableClients
        let desktopOnly = inventory?.desktopOnlyClients ?? []
        let missing = inventory?.missingClients ?? []

        if !verifiable.isEmpty {
            VStack(alignment: .leading, spacing: 0) {
                if inventory != nil {
                    HStack {
                        Text(l.en ? "Installed CLIs (\(verifiable.count))" : "已安装 CLI（\(verifiable.count)）")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        Spacer()
                        if verifiable.count > 1 {
                            let allSelected = Set(verifiable).isSubset(of: selected)
                            Button(allSelected ? (l.en ? "Clear all" : "取消全选") : (l.en ? "Select all" : "全选")) {
                                if allSelected {
                                    selected.removeAll()
                                } else {
                                    selected = Set(verifiable)
                                }
                            }
                            .buttonStyle(.plain)
                            .font(.caption)
                            .foregroundStyle(Color.accentColor)
                            .disabled(busy)
                        }
                    }
                    .padding(.vertical, 6)
                    Divider()
                }
                ForEach(Array(verifiable.enumerated()), id: \.element.id) { idx, client in
                    if idx > 0 { Divider() }
                    Toggle(isOn: Binding(
                        get: { selected.contains(client) },
                        set: { enabled in
                            if enabled { selected.insert(client) } else { selected.remove(client) }
                        }
                    )) {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(client.title).fontWeight(.medium)
                                if let src = inventory?.sourceLabel(for: client, en: l.en) {
                                    Text(src)
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(Color.primary.opacity(0.06), in: Capsule())
                                }
                                Spacer()
                                Text(client.command)
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(.secondary)
                            }
                            if let apps = inventory?.desktopApps(for: client), !apps.isEmpty {
                                Text((l.en ? "Desktop: " : "同时检测到桌面端：") + apps.joined(separator: ", "))
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                    .toggleStyle(.checkbox)
                    .padding(.vertical, 8)
                }
            }
            .disabled(busy)
            .padding(.horizontal, 12)
            .panelBackground()
        } else {
            VStack(alignment: .leading, spacing: 4) {
                Label(l.en ? "No verifiable CLI clients found" : "未检测到可自动实测的 CLI 客户端",
                      systemImage: "terminal")
                    .font(.subheadline.weight(.medium))
                Text(l.en ? "Install codex, claude, gemini, or agy CLI, or check your PATH."
                          : "请先安装 codex、claude、gemini 或 agy 命令行工具，或检查自定义 PATH。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(12)
            .panelBackground()
        }

        if !desktopOnly.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                Text(l.en ? "Desktop apps only (manual check)" : "仅检测到桌面端（暂不支持自动实测）")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                ForEach(desktopOnly, id: \.client.id) { entry in
                    HStack(alignment: .firstTextBaseline) {
                        Text(entry.apps.joined(separator: ", "))
                            .font(.subheadline.weight(.medium))
                        Spacer()
                        Text(l.en ? "No headless CLI" : "无对应 CLI")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .panelBackground()
        }

        if !missing.isEmpty {
            DisclosureGroup(
                l.en ? "Not detected (\(missing.count))" : "未检测到（\(missing.count)）",
                isExpanded: $showMissing
            ) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(missing.map { "\($0.title) (\($0.command))" }.joined(separator: " · "))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Text(l.en ? "Only installed CLIs can be selected. Custom paths outside standard locations may require PATH setup."
                              : "未检测到的客户端默认隐藏。如安装于非标准目录，请配置 PATH 或在终端执行 --verify。")
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.top, 4)
            }
            .font(.caption.weight(.medium))
            .foregroundStyle(.secondary)
        }
    }
}
