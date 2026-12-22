import XCTest
@testable import IPPurityBar

final class ProcessRunnerTests: XCTestCase {
    private func shell(_ script: String) -> Process {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", script]
        process.environment = ["PATH": "/bin:/usr/bin"]
        return process
    }

    func testDrainsBothPipesWhileFeedingInput() throws {
        let payload = Data(repeating: 65, count: 256 * 1024)
        let process = shell("cat >&2 <<EOF\nlog\nEOF\ncat; exit 3")
        let output = try ProcessRunner.run(process, input: payload, timeout: 5)
        XCTAssertEqual(output.stdout, payload)
        XCTAssertEqual(output.stderr, Data("log\n".utf8))
        XCTAssertEqual(process.terminationStatus, 3)
    }

    func testDeadlineIncludesProcessAfterBothOutputsClose() {
        let process = shell("exec 1>&- 2>&-; exec /bin/sleep 4")
        let start = Date()
        XCTAssertThrowsError(try ProcessRunner.run(process, timeout: 0.25)) {
            XCTAssertEqual(($0 as NSError).code, 124)
        }
        XCTAssertLessThan(Date().timeIntervalSince(start), 3)
        XCTAssertFalse(process.isRunning)
    }

    func testUnreadInputCannotBlockTimeout() {
        let process = shell("exec /bin/sleep 4")
        let start = Date()
        XCTAssertThrowsError(try ProcessRunner.run(process, input: Data(count: 512 * 1024), timeout: 0.25)) {
            XCTAssertEqual(($0 as NSError).code, 124)
        }
        XCTAssertLessThan(Date().timeIntervalSince(start), 3)
        XCTAssertFalse(process.isRunning)
    }
}
