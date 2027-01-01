import SwiftUI

@main
struct IPPurityBarApp: App {
    @StateObject private var service = CheckerService()

    var body: some Scene {
        MenuBarExtra {
            MenuBarView(service: service)
        } label: {
            HStack(spacing: 4) {
                if service.menuBarMonochrome {
                    Image(systemName: service.menuBarSymbol)
                        .symbolRenderingMode(.monochrome)
                } else {
                    Image(systemName: service.menuBarSymbol)
                        .symbolRenderingMode(.palette)
                        .foregroundStyle(service.statusColor, Color.primary)
                }
                Text(service.menuBarTitle)
                    .font(.system(size: 12, weight: .medium).monospacedDigit())
            }
        }
        .menuBarExtraStyle(.window)
    }
}
