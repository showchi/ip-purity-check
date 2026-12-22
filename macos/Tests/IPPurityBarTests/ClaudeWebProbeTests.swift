import XCTest
@testable import IPPurityBar

final class ClaudeWebProbeTests: XCTestCase {
    private func response(_ code: Int, challenge: Bool = false) -> HTTPURLResponse {
        HTTPURLResponse(url: URL(string: "https://claude.ai/")!, statusCode: code,
                        httpVersion: nil, headerFields: challenge ? ["CF-Mitigated": "challenge"] : nil)!
    }

    func testDocumentStatusAndChallenge() {
        for (code, status, reason) in [
            (403, "fail", "WEB_ACCESS_DENIED"), (451, "fail", "WEB_ACCESS_DENIED"),
            (429, "warn", "SERVICE_RATE_LIMITED"), (503, "warn", "SERVICE_UNAVAILABLE"),
            (407, "warn", "PROXY_AUTH_REQUIRED"), (200, "pass", "WEB_OK")
        ] {
            let result = ClaudeWebProbe.classifyPage(response(code), title: "", text: "Page", ms: 100)
            XCTAssertEqual(result.status, status)
            XCTAssertEqual(result.reasonCode, reason)
        }
        XCTAssertEqual(ClaudeWebProbe.classifyPage(response(403, challenge: true), title: "", text: "", ms: 1).reasonCode, "WEB_CHALLENGE")
        XCTAssertEqual(ClaudeWebProbe.classifyPage(response(503), title: "Just a moment", text: "", ms: 1).reasonCode, "WEB_CHALLENGE")
        XCTAssertEqual(ClaudeWebProbe.classifyPage(response(200), title: "", text: "Access Denied", ms: 1).status, "fail")
    }

    func testChallengeEvidenceDoesNotMaskHTTPFailures() {
        for (code, expected) in [(403, "WEB_ACCESS_DENIED"), (451, "WEB_ACCESS_DENIED"),
                                 (429, "SERVICE_RATE_LIMITED"), (503, "SERVICE_UNAVAILABLE")] {
            let result = ClaudeWebProbe.classifyPage(response(code), title: "Attention required",
                                                      text: "Access denied", ms: 10)
            XCTAssertEqual(result.reasonCode, expected)
            let header = ClaudeWebProbe.classifyPage(response(code, challenge: true), title: "", text: "", ms: 10)
            XCTAssertEqual(header.reasonCode, "WEB_CHALLENGE")
        }
        for (code, expected) in [(403, "WEB_CHALLENGE"), (451, "WEB_ACCESS_DENIED"),
                                 (429, "SERVICE_RATE_LIMITED"), (503, "WEB_CHALLENGE")] {
            let result = ClaudeWebProbe.classifyPage(response(code), title: "Attention required! | Cloudflare",
                                                      text: "Checking your browser", ms: 10)
            XCTAssertEqual(result.reasonCode, expected)
        }
    }

    func testBlankOrMissingResponseDoesNotConfirmAccess() {
        for http in [nil, response(200)] {
            let result = ClaudeWebProbe.classifyPage(http, title: "Claude", text: "  ", ms: 1)
            XCTAssertEqual(result.layer, "detector")
            XCTAssertEqual(result.reasonCode, "PROBE_ERROR")
        }
    }

    func testUnrelatedDocumentCannotSupplyClaudeEvidence() {
        for code in [200, 403, 429, 503] {
            let other = HTTPURLResponse(url: URL(string: "https://other.invalid/")!, statusCode: code,
                                        httpVersion: nil, headerFields: nil)
            let result = ClaudeWebProbe.classifyPage(other, title: "Just a moment", text: "Access denied", ms: 1)
            XCTAssertEqual(result.layer, "detector")
            XCTAssertEqual(result.reasonCode, "PROBE_ERROR")
        }
    }

    func testInspectionDeadlineDoesNotImplyNavigationTimeout() {
        var state = ClaudeWebProbe.PageState()
        XCTAssertEqual(state.timeout(ms: 8000).reasonCode, "WEB_TIMEOUT")
        state.response = response(200)
        state.loaded = true
        XCTAssertEqual(state.timeout(ms: 8000).layer, "detector")
        state.response = response(451)
        XCTAssertEqual(state.timeout(ms: 8000).reasonCode, "WEB_ACCESS_DENIED")
    }
}
