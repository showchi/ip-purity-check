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
        return report.isV3 && Set(results.keys) == expected
            && expected.isSubset(of: report.targetServices.map(\.id))
            && results.values.allSatisfy {
                ["verified", "missing", "timeout", "failed", "unexpected", "unavailable"].contains($0.status)
                    && (0...Int(Int32.max)).contains($0.elapsedMs)
            }
    }
}

struct ClientVerificationView: View {
    let l: L10n
    let busy: Bool
    let confirm: (Set<VerificationClient>) -> Bool
    @State private var selected = Set<VerificationClient>()

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(l.en ? "Test a real model reply" : "验证客户端能否收到模型回答").font(.headline)
            Text(l.en ? "Choose trusted local clients. Each uses its CLI login or API key to send a short prompt and check the reply against a random string."
                      : "仅选择可信的本机命令行客户端。每项使用其登录账号或 API Key 发送简短提示词，核对回答是否匹配随机短串。")
                .fixedSize(horizontal: false, vertical: true)
            VStack(spacing: 0) {
                ForEach(VerificationClient.allCases) { client in
                    if client != .codex { Divider() }
                    Toggle(isOn: Binding(
                        get: { selected.contains(client) },
                        set: { enabled in
                            if enabled { selected.insert(client) } else { selected.remove(client) }
                        }
                    )) {
                        HStack {
                            Text(client.title).fontWeight(.medium)
                            Spacer()
                            Text(client.command).font(.system(.body, design: .monospaced)).foregroundStyle(.secondary)
                        }
                    }
                    .toggleStyle(.checkbox)
                    .padding(.vertical, 10)
                }
            }
            .disabled(busy)
            .padding(.horizontal, 12)
            .panelBackground()

            Label(l.en ? "May use quota or incur charges." : "可能消耗账号额度或产生费用。", systemImage: "exclamationmark.triangle")
                .fontWeight(.semibold)
            Text(l.en ? "Clients may retry, load settings and keep logs. Timeouts or quitting may leave requests running and billable. Routes can differ from network probes."
                      : "客户端可能自行重试、加载配置或保留日志。超时或退出后，请求仍可能继续并计费。客户端出口可能与网络探测不同。")
            Text(l.en ? "Sequential, up to 45 seconds per client. This selection applies once. Regular refreshes only check the network and replace these results."
                      : "逐项运行，每项最多等待 45 秒。选择仅本次有效。下次普通刷新只做网络体检，并替换本次结果。")
                .foregroundStyle(.secondary)
            HStack {
                if busy { Text(l.en ? "A check is running" : "正在检测，请稍候").foregroundStyle(.secondary) }
                Spacer()
                Button(l.en ? "Confirm and run (\(selected.count))" : "确认并实测（\(selected.count)）") {
                    guard !busy, !selected.isEmpty else { return }
                    if confirm(selected) { selected.removeAll() }
                }
                .buttonStyle(.borderedProminent)
                .disabled(selected.isEmpty || busy)
            }
        }
        .font(.body)
        .padding(.vertical, 6)
        .padding(.trailing, 2)
    }
}
