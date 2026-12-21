import SwiftUI

@main
struct IPPurityBarApp: App {
    @StateObject private var service = CheckerService()

    var body: some Scene {
        MenuBarExtra {
            MenuBarView(service: service)
                .preferredColorScheme(service.appTheme.colorScheme)
        } label: {
            HStack(spacing: 4) {
                Image(systemName: service.menuBarSymbol)
                    .symbolRenderingMode(.palette)
                    .foregroundStyle(service.statusColor, Color.primary)
                Text(service.menuBarTitle)
                    .font(.system(size: 12, weight: .semibold, design: .rounded))
            }
        }
        .menuBarExtraStyle(.window)
    }
}
