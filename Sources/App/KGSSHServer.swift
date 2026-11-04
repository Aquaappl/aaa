import Crypto
import Darwin
import Foundation
import NIOCore
import NIOPosix
import NIOSSH
import UIKit

/// A small OpenSSH-compatible server built on SwiftNIO SSH. It intentionally does not
/// try to be a general-purpose daemon: one authenticated user, local network only, and
/// commands run through KAGURA's in-process exec bridge rather than a real fork.
@objcMembers
final class KGSSHServer: NSObject {
    static let shared = KGSSHServer()

    private let stateQueue = DispatchQueue(label: "jp.amania.kagura.ssh.state")
    private var group: MultiThreadedEventLoopGroup?
    private var serverChannel: Channel?
    private var hostKey: NIOSSHPrivateKey?
    private(set) var isRunning = false
    private(set) var statusText = "Off"
    private(set) var lastError: String?

    private override init() { super.init() }

    var username: String { "mobile" }
    var password: String { KGSSHServer.storedPassword() }
    var port: Int32 { 2222 }

    @discardableResult
    func start() -> Bool {
        var result = false
        stateQueue.sync {
            if isRunning { result = true; return }
            guard let key = loadHostKey() else {
                statusText = "Host key unavailable"
                return
            }
            hostKey = key
            // Host-side shells (SSH) spawn apt/dpkg through the in-process
            // bridge; the registry for apt lives here, not in the appex.
            // Staging is idempotent and runs off the main thread.
            KGAPTPayloadInstall()
            let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
            let auth = KGSSHAuthDelegate(username: username, password: password)
            let bootstrap = ServerBootstrap(group: group)
                .serverChannelOption(ChannelOptions.socket(SocketOptionLevel(SOL_SOCKET), SO_REUSEADDR), value: 1)
                .serverChannelOption(ChannelOptions.socket(SocketOptionLevel(IPPROTO_TCP), TCP_NODELAY), value: 1)
                .childChannelInitializer { channel in
                    channel.eventLoop.makeCompletedFuture {
                        try channel.pipeline.syncOperations.addHandler(
                            NIOSSHHandler(
                                role: .server(
                                    SSHServerConfiguration(
                                        hostKeys: [key],
                                        userAuthDelegate: auth
                                    )
                                ),
                                allocator: channel.allocator,
                                inboundChildChannelInitializer: { child, type in
                                    guard case .session = type else {
                                        return child.eventLoop.makeFailedFuture(KGSSHError.unsupportedChannel)
                                    }
                                    return child.eventLoop.makeCompletedFuture {
                                        try child.pipeline.syncOperations.addHandler(KGSSHSessionHandler())
                                    }
                                }
                            )
                        )
                    }
                }
            do {
                let channel = try bootstrap.bind(host: "0.0.0.0", port: Int(port)).wait()
                self.group = group
                self.serverChannel = channel
                self.isRunning = true
                self.lastError = nil
                self.statusText = "Listening on \(KGSSHServer.localIPv4()):\(port)"
                NSLog("[ssh] listening on 0.0.0.0:%d (%@)", port, KGSSHServer.localIPv4())
                DispatchQueue.main.async { UIApplication.shared.isIdleTimerDisabled = true }
                result = true
            } catch {
                self.lastError = error.localizedDescription
                self.statusText = "Failed: \(error.localizedDescription)"
                NSLog("[ssh] bind failed: %@", error.localizedDescription)
                try? group.syncShutdownGracefully()
                result = false
            }
        }
        return result
    }

    func stop() {
        stateQueue.sync {
            if let channel = serverChannel { channel.close(promise: nil) }
            serverChannel = nil
            if let group = group { try? group.syncShutdownGracefully() }
            group = nil
            isRunning = false
            statusText = "Off"
            DispatchQueue.main.async { UIApplication.shared.isIdleTimerDisabled = false }
        }
    }

    // MARK: - Host key / credentials

    private func loadHostKey() -> NIOSSHPrivateKey? {
        let defaults = UserDefaults.standard
        if let data = defaults.data(forKey: "KAGURA_SSH_HOST_KEY"),
           let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: data) {
            return NIOSSHPrivateKey(ed25519Key: key)
        }
        let key = Curve25519.Signing.PrivateKey()
        defaults.set(key.rawRepresentation, forKey: "KAGURA_SSH_HOST_KEY")
        return NIOSSHPrivateKey(ed25519Key: key)
    }

    private static func storedPassword() -> String {
        let defaults = UserDefaults.standard
        if let value = defaults.string(forKey: "KAGURA_SSH_PASSWORD"), value.count >= 8 {
            return value
        }
        let alphabet = Array("abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789")
        let value = String((0..<16).map { _ in alphabet.randomElement()! })
        defaults.set(value, forKey: "KAGURA_SSH_PASSWORD")
        return value
    }

    static func localIPv4() -> String {
        var address = "device-ip"
        var ifaddrsPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrsPtr) == 0, let first = ifaddrsPtr else { return address }
        defer { freeifaddrs(ifaddrsPtr) }
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let entry = cursor {
            let interface = entry.pointee
            if interface.ifa_addr?.pointee.sa_family == UInt8(AF_INET) {
                let name = String(cString: interface.ifa_name)
                if name == "en0" || name == "en1" {
                    var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    if getnameinfo(interface.ifa_addr, socklen_t(interface.ifa_addr.pointee.sa_len),
                                   &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                        address = String(cString: host)
                        break
                    }
                }
            }
            cursor = entry.pointee.ifa_next
        }
        return address
    }

    static func connectionHint() -> String {
        "ssh -p \(2222) mobile@\(localIPv4())"
    }
}

private final class KGSSHAuthDelegate: NIOSSHServerUserAuthenticationDelegate {
    let username: String
    let password: String

    init(username: String, password: String) {
        self.username = username
        self.password = password
    }

    var supportedAuthenticationMethods: NIOSSHAvailableUserAuthenticationMethods { .password }

    func requestReceived(
        request: NIOSSHUserAuthenticationRequest,
        responsePromise: EventLoopPromise<NIOSSHUserAuthenticationOutcome>
    ) {
        guard request.username == username,
              case .password(let passwordRequest) = request.request,
              passwordRequest.password == password else {
            responsePromise.succeed(.failure)
            return
        }
        responsePromise.succeed(.success)
    }
}

private enum KGSSHError: Error {
    case unsupportedChannel
    case pipeFailed
}

/// Handles one SSH session channel. Commands are run through KGExecBridgeRunCaptured so
/// stdout/stderr stay inside the SSH channel and the rest of KAGURA keeps running.
private final class KGSSHSessionHandler: ChannelDuplexHandler {
    typealias InboundIn = SSHChannelData
    typealias InboundOut = ByteBuffer
    typealias OutboundIn = ByteBuffer
    typealias OutboundOut = SSHChannelData

    private var environment: [String: String] = [:]
    private var shellMode = false
    private var shellStarted = false
    private var shellPid: pid_t = -1
    private var shellIn: Int32 = -1
    private var shellInput: KGSSHInputWriter?
    private var commandInput: KGSSHInputWriter?
    private var requestStarted = false
    private var pendingShellInput = [UInt8]()
    private var inputClosed = false
    private var inputLine = [UInt8]()
    private var currentDirectory = "/var/jb"
    private let commandQueue = DispatchQueue(label: "jp.amania.kagura.ssh.command")
    // Debounced prompt: bash on a pipe prints none, so emit ours after the command
    // output goes quiet instead of immediately (which put it before the output).
    private var promptTask: Scheduled<Void>?
    // Event-loop confined. A timeout ends the channel, not the native worker.
    private var commandRunning = false
    private var commandGeneration: UInt64 = 0

    func handlerAdded(context: ChannelHandlerContext) {
        context.channel.setOption(ChannelOptions.allowRemoteHalfClosure, value: true).whenFailure {
            context.fireErrorCaught($0)
        }
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        switch event {
        case let request as SSHChannelRequestEvent.PseudoTerminalRequest:
            if request.wantReply { context.triggerUserOutboundEvent(ChannelSuccessEvent(), promise: nil) }
        case let request as SSHChannelRequestEvent.WindowChangeRequest:
            _ = request
        case let request as SSHChannelRequestEvent.EnvironmentRequest:
            environment[request.name] = request.value
        case let request as SSHChannelRequestEvent.ExecRequest:
            guard !requestStarted else {
                if request.wantReply { context.triggerUserOutboundEvent(ChannelFailureEvent(), promise: nil) }
                return
            }
            requestStarted = true
            shellMode = false
            if request.wantReply { context.triggerUserOutboundEvent(ChannelSuccessEvent(), promise: nil) }
            run(request.command, context: context, closeWhenDone: true)
        case let request as SSHChannelRequestEvent.ShellRequest:
            guard !requestStarted else {
                if request.wantReply { context.triggerUserOutboundEvent(ChannelFailureEvent(), promise: nil) }
                return
            }
            requestStarted = true
            shellMode = true
            if request.wantReply { context.triggerUserOutboundEvent(ChannelSuccessEvent(), promise: nil) }
            startShell(context: context)
        case is SSHChannelRequestEvent.SignalRequest:
            break
        case let channelEvent as ChannelEvent:
            if case .inputClosed = channelEvent {
                inputClosed = true
                shellInput?.finish()
                commandInput?.finish()
                shellIn = -1
            } else { context.fireUserInboundEventTriggered(event) }
        default:
            context.fireUserInboundEventTriggered(event)
        }
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let channelData = unwrapInboundIn(data)
        guard case .byteBuffer(let bytes) = channelData.data, case .channel = channelData.type else {
            context.fireErrorCaught(KGSSHError.unsupportedChannel)
            return
        }
        guard shellMode else {
            if commandInput?.append(Array(bytes.readableBytesView)) == false {
                sendError("kagura: input buffer full or command stdin closed\r\n", context: context)
                context.close(promise: nil)
            }
            return
        }
        if !shellStarted {
            guard bytes.readableBytes <= 65_536 - pendingShellInput.count else {
                sendError("kagura: shell startup input buffer full\r\n", context: context)
                context.close(promise: nil)
                return
            }
            pendingShellInput.append(contentsOf: bytes.readableBytesView)
            return
        }
        handleInput(bytes, context: context)
    }

    func write(context: ChannelHandlerContext, data: NIOAny, promise: EventLoopPromise<Void>?) {
        let buffer = unwrapOutboundIn(data)
        context.write(wrapOutboundOut(SSHChannelData(type: .channel, data: .byteBuffer(buffer))), promise: promise)
    }

    // MARK: - Input

    private func handleInput(_ bytes: ByteBuffer, context: ChannelHandlerContext) {
        var buffer = bytes
        while let byte = buffer.readInteger(as: UInt8.self) {
            switch byte {
            case 0x0D, 0x0A:
                send("\r\n", context: context)
                let line = String(decoding: inputLine, as: UTF8.self)
                inputLine.removeAll(keepingCapacity: true)
                if shellStarted {
                    shellLine(line, context: context)
                } else {
                    handleLine(line, context: context)
                }
            case 0x7F, 0x08:
                if !inputLine.isEmpty {
                    inputLine.removeLast()
                    send("\u{8} \u{8}", context: context)
                }
            case 0x03:
                inputLine.removeAll(keepingCapacity: true)
                send("^C (native command interruption is not supported)\r\n", context: context)
            case 0x04:
                if inputLine.isEmpty {
                    if shellStarted {
                        shellLine("exit", context: context)
                    } else {
                        context.close(promise: nil)
                    }
                }
            case 0x20...0x7E:
                guard inputLine.count < 65_536 else {
                    sendError("kagura: interactive input line too long\r\n", context: context)
                    context.close(promise: nil)
                    return
                }
                inputLine.append(byte)
                send(String(UnicodeScalar(byte)), context: context)
            default:
                break
            }
        }
    }

    private func startShell(context: ChannelHandlerContext) {
        // ChannelHandlerContext is event-loop confined. Capture thread-safe
        // channel/eventLoop references before dispatching shell cleanup.
        let eventLoop = context.eventLoop
        let startupTimer = eventLoop.scheduleTask(in: .seconds(45)) { [weak self] in
            guard let self = self, !self.shellStarted, context.channel.isActive else { return }
            self.sendError("kagura: native shell startup timed out; closing this channel\r\n", context: context)
            context.close(promise: nil)
        }
        commandQueue.async {
            var inFd: Int32 = -1
            var outFd: Int32 = -1
            var errFd: Int32 = -1
            var pid: pid_t = -1
            let result = KGExecBridgeSpawnBashShell(&inFd, &outFd, &errFd, &pid)
            let endpoints = (inFd, outFd, errFd, pid)
            eventLoop.execute {
                startupTimer.cancel()
                self.finishStartingShell(context: context, result: result,
                    inFd: endpoints.0, outFd: endpoints.1, errFd: endpoints.2, pid: endpoints.3)
            }
        }
    }

    private func finishStartingShell(context: ChannelHandlerContext, result: Int32,
                                     inFd: Int32, outFd: Int32, errFd: Int32, pid: pid_t) {
        let channel = context.channel
        let eventLoop = context.eventLoop
        guard channel.isActive else {
            if inFd >= 0 { Darwin.close(inFd) }
            if outFd >= 0 { Darwin.close(outFd) }
            if errFd >= 0 { Darwin.close(errFd) }
            if pid > 0 { DispatchQueue.global(qos: .utility).async { KGExecBridgeShellClose(pid) } }
            return
        }
        guard result == 0, pid > 0 else {
            if result == EBUSY {
                sendError("kagura: a previous command is still running on this device. "
                    + "Restart KAGURA to release it, then reconnect.\r\n", context: context)
            } else {
                sendError("Unable to start bash (error \(result)). Check BashPayload and kagura logs.\r\n", context: context)
            }
            context.close(promise: nil)
            return
        }
        shellPid = pid
        shellIn = inFd
        guard let input = KGSSHInputWriter(fd: inFd) else {
            shellIn = -1
            Darwin.close(outFd); Darwin.close(errFd)
            DispatchQueue.global(qos: .utility).async { KGExecBridgeShellClose(pid) }
            sendError("Unable to initialize shell input\r\n", context: context)
            context.close(promise: nil)
            return
        }
        shellInput = input
        shellStarted = true
        send("KAGURA SSH (bash)\r\nType 'exit' to disconnect.\r\n\r\n", context: context)
        schedulePrompt(context: context)
        let group = DispatchGroup()
        group.enter()
        pump(outFd, context: context, type: .channel) { group.leave() }
        group.enter()
        pump(errFd, context: context, type: .stdErr) { group.leave() }
        DispatchQueue.global(qos: .userInitiated).async {
            group.wait()
            let status = KGExecBridgeShellWait(pid)
            eventLoop.execute {
                channel.triggerUserOutboundEvent(SSHChannelRequestEvent.ExitStatus(exitStatus: status < 0 ? 255 : Int(status)))
                    .whenComplete { _ in channel.close(promise: nil) }
            }
        }
        if !pendingShellInput.isEmpty {
            var buffered = channel.allocator.buffer(capacity: pendingShellInput.count)
            buffered.writeBytes(pendingShellInput)
            pendingShellInput.removeAll()
            handleInput(buffered, context: context)
        }
        if inputClosed { shellInput?.finish(); shellIn = -1 }
    }

    private func shellLine(_ line: String, context: ChannelHandlerContext) {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard shellIn >= 0 else { return }
        if trimmed == "exit" || trimmed == "logout" {
            writeShell("exit\n", context: context)
            shellInput?.finish()
            shellIn = -1
            send("logout\r\n", context: context)
            return
        }
        writeShell(line + "\n", context: context)
        schedulePrompt(context: context)
    }

    private func writeShell(_ text: String, context: ChannelHandlerContext) {
        guard shellIn >= 0 else { return }
        if shellInput?.append(Array(text.utf8)) != true {
            sendError("kagura: input buffer full or shell stdin closed\r\n", context: context)
            context.close(promise: nil)
        }
    }

    private func closeShellInput() {
        shellInput?.cancel()
        shellInput = nil
        shellIn = -1
    }

    func channelInactive(context: ChannelHandlerContext) {
        inputClosed = true
        cancelPendingPrompt()
        closeShellInput()
        pendingShellInput.removeAll()
        commandInput?.cancel()
        commandInput = nil
        commandRunning = false
        commandGeneration &+= 1
        context.fireChannelInactive()
    }

    private func handleLine(_ line: String, context: ChannelHandlerContext) {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { prompt(context: context); return }
        if trimmed == "exit" || trimmed == "logout" {
            send("logout\r\n", context: context)
            context.close(promise: nil)
            return
        }
        if trimmed == "pwd" {
            send(currentDirectory + "\r\n", context: context)
            prompt(context: context)
            return
        }
        if trimmed == "cd" {
            currentDirectory = "/var/jb"
            prompt(context: context)
            return
        }
        if trimmed.hasPrefix("cd ") {
            let target = String(trimmed.dropFirst(3)).trimmingCharacters(in: .whitespaces)
            currentDirectory = target.hasPrefix("/") ? target : currentDirectory + "/" + target
            prompt(context: context)
            return
        }
        run(trimmed, context: context, closeWhenDone: false) { [weak self] in
            self?.prompt(context: context)
        }
    }

    /// Show the prompt once output has been quiet for a moment, so it lands after
    /// the command's own output rather than before it.
    private func schedulePrompt(context: ChannelHandlerContext) {
        promptTask?.cancel()
        promptTask = context.eventLoop.scheduleTask(in: .milliseconds(180)) { [weak self] in
            guard let self = self, self.shellStarted else { return }
            self.prompt(context: context)
        }
    }
    private func cancelPendingPrompt() {
        promptTask?.cancel()
        promptTask = nil
    }

    private func prompt(context: ChannelHandlerContext) {
        if shellStarted {
            send("kagura$ ", context: context)
        } else {
            send("kagura:\(currentDirectory)# ", context: context)
        }
    }

    // MARK: - Command execution

    private func run(_ command: String, context: ChannelHandlerContext,
                      closeWhenDone: Bool, completion: (() -> Void)? = nil) {
        guard !commandRunning else {
            sendError("kagura: a command is already running on this channel\r\n", context: context)
            return
        }
        let channel = context.channel
        let eventLoop = context.eventLoop
        var outPipe: [Int32] = [0, 0]
        var errPipe: [Int32] = [0, 0]
        var inPipe: [Int32] = [0, 0]
        let inOK = inPipe.withUnsafeMutableBufferPointer { pipe($0.baseAddress!) == 0 }
        let outOK = outPipe.withUnsafeMutableBufferPointer { pipe($0.baseAddress!) == 0 }
        let errOK = errPipe.withUnsafeMutableBufferPointer { pipe($0.baseAddress!) == 0 }
        guard inOK, outOK, errOK else {
            if inOK { Darwin.close(inPipe[0]); Darwin.close(inPipe[1]) }
            if outOK { Darwin.close(outPipe[0]); Darwin.close(outPipe[1]) }
            if errOK { Darwin.close(errPipe[0]); Darwin.close(errPipe[1]) }
            sendError("Unable to create pipes.\r\n", context: context)
            if closeWhenDone { channel.close(promise: nil) }
            return
        }
        guard let input = KGSSHInputWriter(fd: inPipe[1]) else {
            Darwin.close(inPipe[0])
            Darwin.close(outPipe[0]); Darwin.close(outPipe[1])
            Darwin.close(errPipe[0]); Darwin.close(errPipe[1])
            sendError("Unable to initialize command stdin.\r\n", context: context)
            channel.close(promise: nil)
            return
        }
        commandInput = input

        let group = DispatchGroup()
        group.enter()
        pump(outPipe[0], context: context, type: .channel) { group.leave() }
        group.enter()
        pump(errPipe[0], context: context, type: .stdErr) { group.leave() }

        let fullCommand = "cd \(shellQuote(currentDirectory)) && \(command)"
        commandRunning = true
        commandGeneration &+= 1
        let generation = commandGeneration
        let requested = Double(ProcessInfo.processInfo.environment["KAGURA_SSH_TIMEOUT"] ?? "") ?? 45
        let timeout = requested.isFinite && requested > 0 ? min(requested, 86_400) : 45
        let timer = eventLoop.scheduleTask(in: .milliseconds(Int64(timeout * 1000))) { [weak self] in
            guard let self = self, self.commandGeneration == generation, self.commandRunning else { return }
            self.commandRunning = false
            self.commandInput?.cancel()
            self.commandInput = nil
            self.sendError("kagura: command timed out after \(Int(timeout))s; closing this channel. "
                + "The native command may still be running and retain the execution slot.\r\n", context: context)
            // Do not close the worker's write descriptors here. Its dup2/private
            // copies still exist; closing a reused number can corrupt another job.
            channel.close(promise: nil)
        }
        commandQueue.async {
            // Restrictive fast path first: audited builtins, quoting + pipes
            // only. EINVAL/ENOENT/ENOTSUP mean "not for this path" — nothing
            // ran, so the full bash fallback is safe. Any other error means
            // side effects may have happened; do NOT re-run in bash.
            var status: Int32 = -1
            var fallback = true
            var virtualError: Int32 = 0
            var handled = false
            if KGExecBridgeRunVirtualCommand(command, self.currentDirectory,
                                             inPipe[0], outPipe[1], errPipe[1], &status) == 0 {
                fallback = false
                handled = true
            } else {
                virtualError = errno
                if virtualError != EINVAL && virtualError != ENOENT && virtualError != ENOTSUP {
                    fallback = false
                }
            }
            let result: Int32
            let error: Int32
            if fallback {
                let bashResult = KGSSHRunShellCommandWithInput(fullCommand, inPipe[0], outPipe[1], errPipe[1])
                result = bashResult
                error = bashResult < 0 ? errno : 0
            } else if handled {
                // The session API reports a waitpid-style word; SSH carries the
                // plain exit code (0..255), so decode it rather than truncating.
                result = Int32((status >> 8) & 0xff)
                error = 0
            } else {
                result = -1
                error = virtualError
            }
            // Only the worker owns/closes these original writers. Output pumps
            // own their readers and stop on channel closure without an EOF wait.
            Darwin.close(outPipe[1])
            Darwin.close(errPipe[1])
            Darwin.close(inPipe[0])
            group.notify(queue: self.commandQueue) {
                eventLoop.execute {
                    guard self.commandGeneration == generation, self.commandRunning else { return }
                    self.commandRunning = false
                    self.commandInput?.cancel()
                    self.commandInput = nil
                    timer.cancel()
                    if result < 0 {
                        self.sendError("kagura: unable to execute command (errno \(error)); "
                            + "another native session may still be busy\r\n", context: context)
                    }
                    if closeWhenDone {
                        channel.triggerUserOutboundEvent(SSHChannelRequestEvent.ExitStatus(exitStatus: result < 0 ? 126 : Int(result)))
                            .whenComplete { _ in channel.close(promise: nil) }
                    } else { completion?() }
                }
            }
        }
    }

    private func pump(_ fd: Int32, context: ChannelHandlerContext, type: SSHChannelData.DataType,
                       completion: @escaping () -> Void) {
        let channel = context.channel
        let eventLoop = context.eventLoop
        // Interactive shells write through a pipe, so bash emits bare LF; a real
        // PTY would apply ONLCR. Translate here (interactive sessions only: exec
        // output must stay byte-exact for pipes and files).
        let interactive = shellMode
        // bash -i warns that a pipe is not a terminal; drop just those two
        // startup lines from stderr (interactive only, first 1 KiB).
        var warningBudget = type == .stdErr && interactive ? 1024 : 0
        var newlineState = false
        DispatchQueue.global(qos: .userInitiated).async {
            defer { Darwin.close(fd); completion() }
            let flags = fcntl(fd, F_GETFL)
            guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else { return }
            var bytes = [UInt8](repeating: 0, count: 4096)
            while channel.isActive {
                let count = bytes.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
                if count == 0 { return }
                if count < 0 {
                    if errno == EINTR { continue }
                    if errno == EAGAIN || errno == EWOULDBLOCK {
                        var readiness = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                        if Darwin.poll(&readiness, 1, 100) < 0 && errno != EINTR { return }
                        continue
                    }
                    return
                }
                var slice = bytes[0..<count]
                if warningBudget > 0 {
                    let filtered = Self.dropBashStartupWarnings(slice, budget: &warningBudget)
                    slice = filtered[filtered.startIndex..<filtered.endIndex]
                }
                if interactive && count > 0 {
                    eventLoop.execute { self.schedulePrompt(context: context) }
                }
                let chunk = interactive ? Self.terminalNewlines(slice, state: &newlineState) : Array(slice)
                let written = eventLoop.makePromise(of: Void.self)
                eventLoop.execute {
                    guard channel.isActive else { written.fail(ChannelError.ioOnClosedChannel); return }
                    var buffer = channel.allocator.buffer(capacity: chunk.count)
                    buffer.writeBytes(chunk)
                    let payload = SSHChannelData(type: type, data: .byteBuffer(buffer))
                    context.writeAndFlush(self.wrapOutboundOut(payload), promise: written)
                }
                // Bounded outstanding output: never enqueue an unbounded stream
                // onto a slow SSH peer. This wait is on the I/O worker, NOT NIO.
                do { try written.futureResult.wait() } catch { return }
            }
        }
    }

    /// Drops bash -i's "not a terminal" warnings, which only appear because the
    /// SSH shell's stdin/stdout are pipes. Bounded so later stderr is untouched.
    private static func dropBashStartupWarnings(_ slice: ArraySlice<UInt8>, budget: inout Int) -> [UInt8] {
        let prefixes = [
            Array("bash: cannot set terminal process group".utf8),
            Array("bash: no job control in this shell".utf8),
        ]
        var output = [UInt8]()
        var cursor = slice.startIndex
        while cursor < slice.endIndex && budget > 0 {
            var matched = false
            for prefix in prefixes where slice[cursor...].starts(with: prefix) {
                // Skip to end of the warning line.
                var scan = cursor
                while scan < slice.endIndex && slice[scan] != 0x0A { scan += 1 }
                if scan < slice.endIndex { scan += 1 }
                budget -= (scan - cursor)
                cursor = scan
                matched = true
                break
            }
            if matched { continue }
            output.append(slice[cursor])
            budget -= 1
            cursor += 1
        }
        if cursor < slice.endIndex {
            output.append(contentsOf: slice[cursor...])
            budget = 0
        }
        return output
    }

    /// LF -> CRLF for terminal display, equivalent to a PTY's ONLCR. CRLF split
    /// across reads is preserved by tracking whether the last byte was CR.
    private static func terminalNewlines(_ slice: ArraySlice<UInt8>, state: inout Bool) -> [UInt8] {
        var output = [UInt8]()
        output.reserveCapacity(slice.count + slice.count / 16)
        for byte in slice {
            if byte == 0x0A && !state {
                output.append(0x0D)
            }
            output.append(byte)
            state = byte == 0x0D
        }
        return output
    }

    private func send(_ text: String, context: ChannelHandlerContext) {
        assert(context.eventLoop.inEventLoop)
        var buffer = context.channel.allocator.buffer(capacity: text.utf8.count)
        buffer.writeString(text)
        context.writeAndFlush(wrapOutboundOut(SSHChannelData(type: .channel, data: .byteBuffer(buffer))), promise: nil)
    }

    private func sendError(_ text: String, context: ChannelHandlerContext) {
        assert(context.eventLoop.inEventLoop)
        var buffer = context.channel.allocator.buffer(capacity: text.utf8.count)
        buffer.writeString(text)
        context.writeAndFlush(wrapOutboundOut(SSHChannelData(type: .stdErr, data: .byteBuffer(buffer))), promise: nil)
    }

    private func shellQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}
