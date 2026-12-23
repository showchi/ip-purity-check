import XCTest
@testable import IPPurityBar

final class AgentTooltipTests: XCTestCase {
    private let container = CGSize(width: 370, height: 460)
    // 模拟滚动区：顶部头部之下、底部固定栏之上
    private let viewport = CGRect(x: 14, y: 58, width: 342, height: 340)

    func testHoverStateSurvivesFastMoveBetweenCards() {
        var hovered = AgentHover.next(current: nil, agentId: "codex", hovering: true)
        XCTAssertEqual(hovered, "codex")
        hovered = AgentHover.next(current: hovered, agentId: "claude", hovering: true)
        hovered = AgentHover.next(current: hovered, agentId: "codex", hovering: false)
        XCTAssertEqual(hovered, "claude")
        hovered = AgentHover.next(current: hovered, agentId: "claude", hovering: false)
        XCTAssertNil(hovered)
    }

    func testCardOutsideOrTangentToViewportHasNoTooltip() {
        let underHeader = CGRect(x: 14, y: 20, width: 167, height: 30)
        let tangentTop = CGRect(x: 14, y: viewport.minY - 30, width: 167, height: 30)
        let tangentBottom = CGRect(x: 14, y: viewport.maxY, width: 167, height: 30)
        let underFooter = CGRect(x: 14, y: 410, width: 167, height: 30)
        XCTAssertNil(AgentTooltipLayout.placement(card: underHeader, viewport: viewport, container: container))
        XCTAssertNil(AgentTooltipLayout.placement(card: tangentTop, viewport: viewport, container: container))
        XCTAssertNil(AgentTooltipLayout.placement(card: tangentBottom, viewport: viewport, container: container))
        XCTAssertNil(AgentTooltipLayout.placement(card: underFooter, viewport: viewport, container: container))
    }

    func testRightColumnAlignsToCardTrailingEdgeAndStaysInsideWindow() throws {
        let card = CGRect(x: 189, y: 200, width: 167, height: 30)
        let p = try XCTUnwrap(AgentTooltipLayout.placement(card: card, viewport: viewport, container: container))
        XCTAssertTrue(p.isRightColumn)
        XCTAssertTrue(p.showsAbove)
        XCTAssertEqual(p.originX + p.width, card.maxX, accuracy: 0.01)
        XCTAssertGreaterThanOrEqual(p.originX, AgentTooltipLayout.edgeInset)
        XCTAssertLessThanOrEqual(p.width, AgentTooltipLayout.maxWidth)
    }

    func testLeftColumnStartsAtCardLeadingEdgeAndExtendsRight() throws {
        let card = CGRect(x: 14, y: 200, width: 167, height: 30)
        let p = try XCTUnwrap(AgentTooltipLayout.placement(card: card, viewport: viewport, container: container))
        XCTAssertFalse(p.isRightColumn)
        XCTAssertEqual(p.originX, card.minX, accuracy: 0.01)
        XCTAssertEqual(p.width, AgentTooltipLayout.maxWidth, accuracy: 0.01)
        XCTAssertLessThanOrEqual(p.originX + p.width, container.width - AgentTooltipLayout.edgeInset)
    }

    func testPartiallyOccludedUnderHeaderFlipsBelowWithoutCoveringHeader() throws {
        let card = CGRect(x: 14, y: 40, width: 167, height: 30) // 仅露出头部下沿
        let p = try XCTUnwrap(AgentTooltipLayout.placement(card: card, viewport: viewport, container: container))
        XCTAssertFalse(p.showsAbove)
        XCTAssertGreaterThanOrEqual(p.originY, viewport.minY)
        XCTAssertEqual(p.originY, card.maxY + AgentTooltipLayout.gap, accuracy: 0.01)
        XCTAssertLessThanOrEqual(p.originY + p.height, viewport.maxY)
    }

    func testPartiallyOccludedUnderFooterStaysAboveWithoutCoveringFooter() throws {
        let card = CGRect(x: 14, y: viewport.maxY - 12, width: 167, height: 30) // 仅露出底栏上沿
        let p = try XCTUnwrap(AgentTooltipLayout.placement(card: card, viewport: viewport, container: container))
        XCTAssertTrue(p.showsAbove)
        XCTAssertGreaterThanOrEqual(p.originY, viewport.minY)
        XCTAssertLessThanOrEqual(p.originY + p.height, card.minY)
    }

    func testAboveBoxNeverLeavesViewportTop() throws {
        let card = CGRect(x: 14, y: 120, width: 167, height: 30)
        let p = try XCTUnwrap(AgentTooltipLayout.placement(card: card, viewport: viewport, container: container))
        XCTAssertTrue(p.showsAbove)
        XCTAssertGreaterThanOrEqual(p.originY, viewport.minY)
        XCTAssertLessThanOrEqual(p.originY + p.height, card.minY)
    }

    func testPicksLargerSideWhenBothSidesBelowMinRoom() throws {
        let tightViewport = CGRect(x: 14, y: 100, width: 342, height: 70)
        let cardCloserToTop = CGRect(x: 14, y: 112, width: 167, height: 30) // roomAbove=7, roomBelow=23
        let pBelow = try XCTUnwrap(AgentTooltipLayout.placement(card: cardCloserToTop, viewport: tightViewport, container: container))
        XCTAssertFalse(pBelow.showsAbove)
        XCTAssertEqual(pBelow.height, 23, accuracy: 0.01)

        let cardCloserToBottom = CGRect(x: 14, y: 128, width: 167, height: 30) // roomAbove=23, roomBelow=7
        let pAbove = try XCTUnwrap(AgentTooltipLayout.placement(card: cardCloserToBottom, viewport: tightViewport, container: container))
        XCTAssertTrue(pAbove.showsAbove)
        XCTAssertEqual(pAbove.height, 23, accuracy: 0.01)
    }

    func testNarrowContainerClampsWidthWithinMargins() throws {
        let narrow = CGSize(width: 90, height: 300)
        let narrowViewport = CGRect(x: 14, y: 40, width: 62, height: 220)
        let card = CGRect(x: 14, y: 120, width: 62, height: 30)
        let p = try XCTUnwrap(AgentTooltipLayout.placement(card: card, viewport: narrowViewport, container: narrow))
        XCTAssertGreaterThanOrEqual(p.originX, AgentTooltipLayout.edgeInset)
        XCTAssertLessThanOrEqual(p.originX + p.width, narrow.width - AgentTooltipLayout.edgeInset)
    }

    func testCrampedTopFlipsBelowWhenBelowHasMoreRoom() throws {
        let card = CGRect(x: 14, y: viewport.minY + 35, width: 167, height: 30) // roomAbove=30 (<56), roomBelow=270
        let p = try XCTUnwrap(AgentTooltipLayout.placement(card: card, viewport: viewport, container: container))
        XCTAssertFalse(p.showsAbove)
        XCTAssertGreaterThan(p.height, 200)
    }

    func testZeroAvailableSpaceReturnsNil() {
        let tinyViewport = CGRect(x: 14, y: 100, width: 342, height: 30)
        let card = CGRect(x: 14, y: 100, width: 167, height: 30) // roomAbove=0, roomBelow=0
        XCTAssertNil(AgentTooltipLayout.placement(card: card, viewport: tinyViewport, container: container))
    }

    func testPreferenceMergePreservesExistingValuesOnPartialUpdate() {
        var tip: String? = "existing-tip"
        var vp: CGRect? = CGRect(x: 0, y: 0, width: 100, height: 200)
        // 仅更新 viewport 时保留已有 tip
        let newVP = CGRect(x: 14, y: 58, width: 342, height: 340)
        AgentTooltipKey.merge(tip: &tip, viewport: &vp, nextTip: nil, nextViewport: newVP)
        XCTAssertEqual(tip, "existing-tip")
        XCTAssertEqual(vp, newVP)
        // 仅更新 tip 时保留已有 viewport
        AgentTooltipKey.merge(tip: &tip, viewport: &vp, nextTip: "new-tip", nextViewport: nil)
        XCTAssertEqual(tip, "new-tip")
        XCTAssertEqual(vp, newVP)
    }
}
