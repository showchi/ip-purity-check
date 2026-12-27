import Darwin
import Foundation

enum ProcessRunnerError: Error, CustomNSError, LocalizedError {
    case timedOut(isRecompute: Bool)

    static var errorDomain: String { "IPPurityBar" }

    var errorCode: Int {
        switch self {
        case .timedOut: return 124
        }
    }

    var errorUserInfo: [String: Any] {
        [NSLocalizedDescriptionKey: errorDescription ?? ""]
    }

    var errorDescription: String? {
        switch self {
        case .timedOut(let isRecompute):
            return isRecompute ? "recompute timed out" : L10n(en: AppLanguage.system.isEnglish).cliTimedOutError
        }
    }
}

enum ProcessRunner {
    /// 三条管道与子进程退出共享单调时钟截止时间。即使后代继承管道，也不会留下阻塞的读写任务。
    static func run(_ process: Process, input: Data? = nil, timeout: TimeInterval) throws -> (stdout: Data, stderr: Data) {
        let deadline = DispatchTime.now() + timeout
        let stdout = Pipe(), stderr = Pipe()
        let stdin = input == nil ? nil : Pipe()
        process.standardOutput = stdout
        process.standardError = stderr
        process.standardInput = stdin ?? FileHandle.nullDevice
        let reader = stdout.fileHandleForReading
        let errors = stderr.fileHandleForReading
        let writer = stdin?.fileHandleForWriting
        defer {
            try? reader.close()
            try? errors.close()
            try? writer?.close()
        }
        for handle in [reader, errors, writer].compactMap({ $0 }) {
            let fd = handle.fileDescriptor
            let flags = fcntl(fd, F_GETFL)
            guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
        }
        if let writer, fcntl(writer.fileDescriptor, F_SETNOSIGPIPE, 1) != 0 {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        let exited = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in exited.signal() }
        try process.run()
        let timeoutError = ProcessRunnerError.timedOut(isRecompute: input != nil)
        do {
            var pipes = [
                pollfd(fd: reader.fileDescriptor, events: Int16(POLLIN), revents: 0),
                pollfd(fd: errors.fileDescriptor, events: Int16(POLLIN), revents: 0),
                pollfd(fd: writer?.fileDescriptor ?? -1, events: Int16(POLLOUT), revents: 0)
            ]
            var output = [Data(), Data()]
            var buffer = [UInt8](repeating: 0, count: 32768)
            var written = 0
            while pipes.contains(where: { $0.fd >= 0 }) {
                guard DispatchTime.now() < deadline else { throw timeoutError }
                let ready = poll(&pipes, 3, 50)
                if ready < 0 {
                    if errno == EINTR { continue }
                    throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
                }
                for i in 0...1 where pipes[i].revents != 0 {
                    let count = Darwin.read(pipes[i].fd, &buffer, buffer.count)
                    if count == 0 {
                        pipes[i].fd = -1
                    } else if count > 0 {
                        output[i].append(contentsOf: buffer.prefix(count))
                    } else if errno != EAGAIN && errno != EINTR {
                        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
                    }
                }
                if let input, pipes[2].revents != 0 {
                    if written < input.count {
                        let count = input.withUnsafeBytes { bytes in
                            Darwin.write(pipes[2].fd, bytes.baseAddress!.advanced(by: written), bytes.count - written)
                        }
                        if count > 0 { written += count }
                        if count < 0 && errno != EINTR && errno != EAGAIN {
                            // 旧版 CLI 不接受 --recompute 时可能已提前关闭 stdin。
                            if errno != EPIPE { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
                            written = input.count
                        }
                    }
                    if written == input.count {
                        try? writer?.close()
                        pipes[2].fd = -1
                    }
                }
            }
            guard exited.wait(timeout: deadline) == .success else { throw timeoutError }
            return (output[0], output[1])
        } catch {
            if process.isRunning {
                process.terminate()
                if exited.wait(timeout: .now() + 0.5) == .timedOut, process.isRunning {
                    kill(process.processIdentifier, SIGKILL)
                    _ = exited.wait(timeout: .now() + 0.5)
                }
            }
            throw error
        }
    }
}
