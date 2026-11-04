import Darwin
import Foundation

/// Owns a pipe writer. Only its serial I/O queue closes the descriptor; cancel
/// wakes a blocked write via short nonblocking polls, not cross-thread close.
/// The size limit is an explicit overload rejection, never silent truncation.
final class KGSSHInputWriter {
    private let queue = DispatchQueue(label: "jp.amania.kagura.ssh.input")
    private let lock = NSLock()
    private var accepting = true
    private var canceled = false
    private var pending = 0
    private var fd: Int32
    private let limit: Int
    private var onClose: (() -> Void)?

    /// Consumes fd on both success and failure.
    init?(fd: Int32, limit: Int = 1_048_576, onClose: (() -> Void)? = nil) {
        self.fd = fd
        self.limit = limit
        self.onClose = onClose
        let flags = fcntl(fd, F_GETFL)
        guard flags >= 0, limit > 0,
              fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0,
              fcntl(fd, F_SETNOSIGPIPE, 1) == 0 else {
            if fd >= 0 { Darwin.close(fd) }
            self.fd = -1
            return nil
        }
    }

    deinit { if fd >= 0 { Darwin.close(fd) } }

    @discardableResult
    func append(_ bytes: [UInt8]) -> Bool {
        lock.lock()
        guard accepting, bytes.count <= limit - pending else { lock.unlock(); return false }
        pending += bytes.count
        queue.async {
            defer { self.lock.lock(); self.pending -= bytes.count; self.lock.unlock() }
            bytes.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                var offset = 0
                while offset < raw.count {
                    self.lock.lock(); let stopped = self.canceled; self.lock.unlock()
                    if stopped || self.fd < 0 { return }
                    let count = Darwin.write(self.fd, base.advanced(by: offset), raw.count - offset)
                    if count > 0 { offset += count; continue }
                    if count < 0 && errno == EINTR { continue }
                    if count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                        var readiness = pollfd(fd: self.fd, events: Int16(POLLOUT), revents: 0)
                        if Darwin.poll(&readiness, 1, 100) >= 0 || errno == EINTR { continue }
                    }
                    self.lock.lock(); self.canceled = true; self.accepting = false; self.lock.unlock()
                    self.closeOwnedFD()
                    return
                }
            }
        }
        lock.unlock()
        return true
    }

    /// Drain accepted input and then send EOF. Ordering with append is locked.
    func finish() { end(cancel: false) }
    /// Discard queued input and close on the writer queue within a poll interval.
    func cancel() { end(cancel: true) }

    private func end(cancel: Bool) {
        lock.lock()
        accepting = false
        if cancel { canceled = true }
        queue.async { self.closeOwnedFD() }
        lock.unlock()
    }

    private func closeOwnedFD() {
        if fd >= 0 {
            Darwin.close(fd)
            fd = -1
            let completion = onClose
            onClose = nil
            completion?()
        }
    }
}
