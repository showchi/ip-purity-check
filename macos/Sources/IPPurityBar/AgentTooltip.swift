import SwiftUI

/// 当前悬停的服务卡片及其完整文案。
struct HoveredAgentTooltip {
    let status: String
    let detail: String
    let anchor: Anchor<CGRect>
}

/// 同一偏好值同时携带悬停卡片与滚动区可视范围，便于判断卡片是否真正可见。
struct AgentTooltipPrefs {
    var tip: HoveredAgentTooltip?
    var viewport: Anchor<CGRect>?
}

struct AgentTooltipKey: PreferenceKey {
    static var defaultValue: AgentTooltipPrefs { AgentTooltipPrefs() }

    static func merge<Tip, Viewport>(
        tip: inout Tip?,
        viewport: inout Viewport?,
        nextTip: Tip?,
        nextViewport: Viewport?
    ) {
        if let nextTip { tip = nextTip }
        if let nextViewport { viewport = nextViewport }
    }

    static func reduce(value: inout AgentTooltipPrefs, nextValue: () -> AgentTooltipPrefs) {
        let next = nextValue()
        merge(tip: &value.tip, viewport: &value.viewport, nextTip: next.tip, nextViewport: next.viewport)
    }
}

enum AgentHover {
    /// 快速从 A 卡移到 B 卡时，B 的进入事件可能先于 A 的离开事件，离开只清理自己。
    static func next(current: String?, agentId: String, hovering: Bool) -> String? {
        if hovering { return agentId }
        return current == agentId ? nil : current
    }
}

enum AgentTooltipLayout {
    static let edgeInset: CGFloat = 14      // 与弹窗外边距一致
    static let gap: CGFloat = 5
    static let minWidth: CGFloat = 80
    static let maxWidth: CGFloat = 300
    static let bubbleVerticalPadding: CGFloat = 5
    static let preferredAboveRoom: CGFloat = 56  // 约 2-3 行文案 + 上下内边距，避免顶部贴边强行截断

    struct Placement: Equatable {
        let isRightColumn: Bool
        let showsAbove: Bool
        let originX: CGFloat
        let width: CGFloat
        let originY: CGFloat
        let height: CGFloat
    }

    /// 依据滚动区实际可视范围决定是否显示气泡及其位置；卡片完全不可见时返回 nil。
    static func placement(card: CGRect, viewport: CGRect, container: CGSize) -> Placement? {
        guard card.maxY > viewport.minY, card.minY < viewport.maxY else { return nil }

        let rightLimit = max(edgeInset, container.width - edgeInset)
        let availableSpan = max(0, rightLimit - edgeInset)
        let effectiveMinWidth = min(minWidth, availableSpan)

        let isRightColumn = card.midX >= container.width / 2
        let leading = isRightColumn
            ? edgeInset
            : max(edgeInset, min(card.minX, rightLimit - effectiveMinWidth))
        let trailing = isRightColumn
            ? min(max(card.maxX, edgeInset + effectiveMinWidth), rightLimit)
            : rightLimit
        let width = min(maxWidth, max(effectiveMinWidth, trailing - leading))
        let originX = isRightColumn ? trailing - width : leading

        let topBound = max(edgeInset, viewport.minY)
        let bottomBound = min(max(topBound, container.height - edgeInset), viewport.maxY)
        let belowAnchorY = max(card.maxY, topBound)
        let roomAbove = max(0, card.minY - gap - topBound)
        let roomBelow = max(0, bottomBound - belowAnchorY - gap)
        guard max(roomAbove, roomBelow) > 0 else { return nil }
        let showsAbove = roomAbove >= preferredAboveRoom || roomAbove >= roomBelow

        return Placement(
            isRightColumn: isRightColumn,
            showsAbove: showsAbove,
            originX: originX,
            width: width,
            originY: showsAbove ? topBound : belowAnchorY + gap,
            height: showsAbove ? roomAbove : roomBelow
        )
    }
}
