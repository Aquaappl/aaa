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
    private var inputLine = [UInt8]()
    private var currentDirectory = "/var/jb"
    private let commandQueue = DispatchQueue(label: "jp.amania.kagura.ssh.command")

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
            shellMode = false
            if request.wantReply { context.triggerUserOutboundEvent(ChannelSuccessEvent(), promise: nil) }
            run(request.command, context: context, closeWhenDone: true)
        case let request as SSHChannelRequestEvent.ShellRequest:
            shellMode = true
            if request.wantReply { context.triggerUserOutboundEvent(ChannelSuccessEvent(), promise: nil) }
            startShell(context: context)
        case is SSHChannelRequestEvent.SignalRequest:
            break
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
        guard shellMode else { return }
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
                send("^C\r\n", context: context)
                prompt(context: context)
            case 0x04:
                if inputLine.isEmpty {
                    if shellStarted {
                        shellLine("exit", context: context)
                    } else {
                        context.close(promise: nil)
                    }
                }
            case 0x20...0x7E:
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
        let channel = context.channel
        let eventLoop = context.eventLoop
        var inFd: Int32 = -1
        var outFd: Int32 = -1
        var errFd: Int32 = -1
        var pid: pid_t = -1
        let result = KGExecBridgeSpawnBashShell(&inFd, &outFd, &errFd, &pid)
        guard result == 0, pid > 0 else {
            sendError("Unable to start bash (error \(result)). Check BashPayload and kagura logs.\r\n", context: context)
            context.close(promise: nil)
            return
        }
        shellPid = pid
        shellIn = inFd
        shellStarted = true
        send("KAGURA SSH (bash)\r\nType 'exit' to disconnect.\r\n\r\n", context: context)
        let group = DispatchGroup()
        group.enter()
        pump(outFd, context: context, type: .channel) { group.leave() }
        group.enter()
        pump(errFd, context: context, type: .stdErr) { group.leave() }
        DispatchQueue.global(qos: .userInitiated).async {
            group.wait()
            KGExecBridgeShellClose(pid)
            eventLoop.execute {
                channel.triggerUserOutboundEvent(SSHChannelRequestEvent.ExitStatus(exitStatus: 0))
                    .whenComplete { _ in channel.close(promise: nil) }
            }
        }
        prompt(context: context)
    }

    private func shellLine(_ line: String, context: ChannelHandlerContext) {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard shellIn >= 0 else { return }
        if trimmed == "exit" || trimmed == "logout" {
            writeShell("exit\n")
            closeShellInput()
            send("logout\r\n", context: context)
            return
        }
        writeShell(line + "\n")
        prompt(context: context)
    }

    private func writeShell(_ text: String) {
        guard shellIn >= 0 else { return }
        let bytes = Array(text.utf8)
        bytes.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var offset = 0
            while offset < raw.count {
                let written = Darwin.write(shellIn, base.advanced(by: offset), raw.count - offset)
                if written <= 0 {
                    if errno == EINTR { continue }
                    return
                }
                offset += written
            }
        }
    }

    private func closeShellInput() {
        if shellIn >= 0 {
            Darwin.close(shellIn)
            shellIn = -1
        }
    }

    func channelInactive(context: ChannelHandlerContext) {
        closeShellInput()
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
        let channel = context.channel
        var outPipe: [Int32] = [0, 0]
        var errPipe: [Int32] = [0, 0]
        let outOK = outPipe.withUnsafeMutableBufferPointer { pipe($0.baseAddress!) == 0 }
        let errOK = errPipe.withUnsafeMutableBufferPointer { pipe($0.baseAddress!) == 0 }
        guard outOK, errOK else {
            if outOK { Darwin.close(outPipe[0]); Darwin.close(outPipe[1]) }
            if errOK { Darwin.close(errPipe[0]); Darwin.close(errPipe[1]) }
            sendError("Unable to create pipes.\r\n", context: context)
            if closeWhenDone { channel.close(promise: nil) }
            return
        }

        let group = DispatchGroup()
        group.enter()
        pump(outPipe[0], context: context, type: .channel) { group.leave() }
        group.enter()
        pump(errPipe[0], context: context, type: .stdErr) { group.leave() }

        let fullCommand = "cd \(shellQuote(currentDirectory)) && \(command)"
        var status: Int32 = -1
        commandQueue.async {
            // The captured run serializes on a process-wide lock and its "child"
            // is a thread, so a wedged command cannot be killed safely. Bound the
            // wait instead: report the timeout to the client and free the channel;
            // the captured thread finishes (or the app restart clears it) on its own.
            let timeout = Double(ProcessInfo.processInfo.environment["KAGURA_SSH_TIMEOUT"] ?? "")
                ?? 45.0
            let work = DispatchWorkItem {
                status = KGSSHRunShellCommand(fullCommand, outPipe[1], errPipe[1])
            }
            DispatchQueue.global(qos: .utility).async(execute: work)
            if work.wait(timeout: .now() + timeout) == .timedOut {
                self.sendError("kagura: command timed out after \(Int(timeout))s and was abandoned; "
                    + "the server may stay busy until it finishes\r\n", context: context)
                status = 124
            }
            Darwin.close(outPipe[1])
            Darwin.close(errPipe[1])
            group.wait()
            if closeWhenDone {
                channel.eventLoop.execute {
                    channel.triggerUserOutboundEvent(SSHChannelRequestEvent.ExitStatus(exitStatus: Int(status)))
                        .whenComplete { _ in channel.close(promise: nil) }
                }
            } else {
                channel.eventLoop.execute { completion?() }
            }
        }
    }

    private func pump(_ fd: Int32, context: ChannelHandlerContext, type: SSHChannelData.DataType,
                      completion: @escaping () -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            defer { Darwin.close(fd); completion() }
            var bytes = [UInt8](repeating: 0, count: 4096)
            while true {
                let count = bytes.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
                if count <= 0 { return }
                let chunk = Array(bytes[0..<count])
                context.eventLoop.execute {
                    var buffer = context.channel.allocator.buffer(capacity: chunk.count)
                    buffer.writeBytes(chunk)
                    let payload = SSHChannelData(type: type, data: .byteBuffer(buffer))
                    context.writeAndFlush(self.wrapOutboundOut(payload), promise: nil)
                }
            }
        }
    }

    private func send(_ text: String, context: ChannelHandlerContext) {
        var buffer = context.channel.allocator.buffer(capacity: text.utf8.count)
        buffer.writeString(text)
        context.writeAndFlush(wrapOutboundOut(SSHChannelData(type: .channel, data: .byteBuffer(buffer))), promise: nil)
    }

    private func sendError(_ text: String, context: ChannelHandlerContext) {
        var buffer = context.channel.allocator.buffer(capacity: text.utf8.count)
        buffer.writeString(text)
        context.writeAndFlush(wrapOutboundOut(SSHChannelData(type: .stdErr, data: .byteBuffer(buffer))), promise: nil)
    }

    private func shellQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}
