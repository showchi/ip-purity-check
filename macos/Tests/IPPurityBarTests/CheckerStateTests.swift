import XCTest
@testable import IPPurityBar

final class CheckerStateTests: XCTestCase {
    @MainActor
    func testDraftAndFailedSaveDoNotChangeActiveConfiguration() async {
        let service = CheckerService(credentials: StoredCredentials(scamalyticsURL: "https://a.invalid",
                                                                    scamalyticsKey: "original"))
        let originalProxy = service.customProxy
        service.customProxy = "http://example.invalid:80"
        service.scamalyticsURL = "https://b.invalid"
        XCTAssertTrue(service.scamalyticsKey.isEmpty)
        XCTAssertFalse(service.saveCredentials(save: { _ in XCTFail(); return 0 }))
        service.scamalyticsKey = "draft"
        XCTAssertFalse(service.saveCredentials(save: { _ in -1 }))
        await service.runChecks(using: { config in
            XCTAssertTrue(config.proxy == originalProxy)
            XCTAssertEqual(config.credentials.scamalyticsURL, "https://a.invalid")
            XCTAssertEqual(config.credentials.scamalyticsKey, "original")
            throw CancellationError()
        }, persist: { _ in XCTFail() })
        service.discardSettingsDraft()
        XCTAssertTrue(service.customProxy == originalProxy)
        XCTAssertEqual(service.scamalyticsKey, "original")
        XCTAssertEqual(service.scamalyticsURL, "https://a.invalid")
    }

    @MainActor
    func testFailedReadProtectsExistingCredentialsUntilRestored() async {
        let service = CheckerService(credentials: nil)
        var writes: [StoredCredentials] = []
        func save(_ value: StoredCredentials) -> OSStatus {
            writes.append(value)
            return 0
        }
        XCTAssertFalse(service.saveCredentials(reload: { nil }, save: save))
        service.ipqsKey = "draft"
        XCTAssertFalse(service.saveCredentials(reload: { nil }, save: save))
        let existing = StoredCredentials(abuseIPDBKey: "existing", scamalyticsURL: "https://example.invalid",
                                         scamalyticsKey: "paired")
        XCTAssertFalse(service.saveCredentials(reload: { existing }, save: save))
        XCTAssertTrue(writes.isEmpty)
        XCTAssertEqual(service.abuseIPDBKey, "existing")
        XCTAssertEqual(service.scamalyticsKey, "paired")
        service.ipqsKey = "replacement"
        XCTAssertTrue(service.saveCredentials(reload: { XCTFail(); return nil }, save: save))
        XCTAssertEqual(writes.first?.abuseIPDBKey, "existing")
        XCTAssertEqual(writes.first?.ipqsKey, "replacement")
    }

    @MainActor
    func testSavesCoalesceAndSupersededResultIsNeverPublished() async {
        let service = CheckerService(credentials: StoredCredentials(ipqsKey: "original"))
        var seen: [String] = []
        var persisted: [String] = []
        await service.runChecks(using: { configuration in
            seen.append(configuration.credentials.ipqsKey)
            if seen.count == 1 {
                service.ipqsKey = "first"
                XCTAssertTrue(service.saveCredentials(save: { _ in 0 }))
                service.requestCheckAfterSave()
                service.ipqsKey = "latest"
                XCTAssertTrue(service.saveCredentials(save: { _ in 0 }))
                service.requestCheckAfterSave()
                service.ipqsKey = "unsaved"
            }
            XCTAssertNil(service.report)
            XCTAssertNil(service.lastUpdated)
            XCTAssertTrue(service.history.isEmpty)
            return PurityReport(
                proxyUsed: "", proxySource: "", schemaVersion: 2, scoringVersion: "2.0",
                assessmentMode: nil, ipv4: "192.0.2.\(seen.count)", country: "US", region: "", city: "",
                asn: "", isp: "", org: "", ipType: "", timezone: "", ipv6: "", ipv6Country: "",
                score: 100, verdict: "PASS", verdictLabel: "", reasonCodes: [], dimensions: nil,
                services: [], coverage: nil, checks: [], recommendations: [], manualLinks: [], elapsedMs: 0
            )
        }, persist: { persisted.append(contentsOf: $0.map(\.ipv4)) })
        XCTAssertEqual(seen, ["original", "latest"])
        XCTAssertEqual(service.report?.ipv4, "192.0.2.2")
        XCTAssertEqual(persisted, ["192.0.2.2"])
        XCTAssertFalse(service.isChecking)

        service.ipqsKey = "next"
        XCTAssertTrue(service.saveCredentials(save: { _ in 0 }))
        await service.runChecks(using: { config in
            XCTAssertEqual(config.credentials.ipqsKey, "next")
            throw CancellationError()
        }, persist: { _ in XCTFail() })
        XCTAssertNotNil(service.errorMessage)
        XCTAssertNil(service.report)
        XCTAssertNil(service.lastUpdated)
        XCTAssertEqual(service.menuBarTitle, "—")
        XCTAssertEqual(service.history.count, 1)
    }
}
