import Darwin
import Foundation

@main
struct SSHInputTests {
    static func makePipe() -> [Int32] {
        var result: [Int32] = [-1, -1]
        precondition(result.withUnsafeMutableBufferPointer { pipe($0.baseAddress!) } == 0)
        return result
    }

    static func readToEOF(_ fd: Int32) -> [UInt8] {
        defer { Darwin.close(fd) }
        var result = [UInt8]()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while true {
            let count = buffer.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
            if count < 0 && errno == EINTR { continue }
            precondition(count >= 0)
            if count == 0 { return result }
            result.append(contentsOf: buffer.prefix(count))
        }
    }

    static func main() {
        signal(SIGPIPE, SIG_DFL)
        do {
            let pipe = makePipe()
            let writer = KGSSHInputWriter(fd: pipe[1], limit: 30_000)!
            precondition(writer.append([UInt8](repeating: 65, count: 10_000)))
            precondition(writer.append([UInt8](repeating: 66, count: 10_000)))
            writer.finish()
            precondition(!writer.append([67]))
            let result = readToEOF(pipe[0])
            precondition(result == [UInt8](repeating: 65, count: 10_000) + [UInt8](repeating: 66, count: 10_000))
        }
        for _ in 0..<40 {
            let pipe = makePipe()
            let writer = KGSSHInputWriter(fd: pipe[1], limit: 524_288)!
            precondition(writer.append([UInt8](repeating: 88, count: 262_144)))
            writer.cancel() // Must unblock even if no reader was draining the pipe.
            let result = readToEOF(pipe[0])
            precondition(result.count <= 262_144 && result.allSatisfy { $0 == 88 })
        }
        do {
            let pipe = makePipe()
            let writer = KGSSHInputWriter(fd: pipe[1], limit: 8)!
            precondition(!writer.append([UInt8](repeating: 65, count: 9)))
            writer.finish()
            precondition(readToEOF(pipe[0]).isEmpty) // No silently truncated prefix.
        }
        do {
            let pipe = makePipe()
            let closed = DispatchSemaphore(value: 0)
            let writer = KGSSHInputWriter(fd: pipe[1], onClose: { closed.signal() })!
            Darwin.close(pipe[0])
            precondition(writer.append([1, 2, 3]))
            writer.finish() // EPIPE must not terminate this process.
            precondition(closed.wait(timeout: .now() + 5) == .success)
        }
        precondition(KGSSHInputWriter(fd: -1) == nil)
        print("PASS: SSH stdin ordering, graceful EOF, bounded overload, cancellation and broken reader")
    }
}
