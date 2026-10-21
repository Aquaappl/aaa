import Foundation
import Darwin

// These are Swift-ABI replacements, NOT C-callable functions. Keep each
// initializer/method on the same Foundation value type and with the same
// argument ownership as the matching imported SDK symbol. The host executable's
// import slots are never rebound, so calls below enter the original Foundation.
private func mappedFileURL(_ url: URL, writing: Bool) -> URL {
    guard url.isFileURL,
          let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "KGBindfsMapPath") else { return url }
    typealias Mapper = @convention(c) (UnsafePointer<CChar>, UnsafeMutablePointer<CChar>, UInt, Int32) -> UnsafePointer<CChar>?
    let map = unsafeBitCast(symbol, to: Mapper.self)
    var buffer = [CChar](repeating: 0, count: 4096)
    return url.path.withCString { path in
        buffer.withUnsafeMutableBufferPointer { output in
            guard let base = output.baseAddress,
                  let mapped = map(path, base, UInt(output.count), writing ? 1 : 0) else { return url }
            let result = String(cString: mapped)
            return result == url.path ? url : URL(fileURLWithPath: result, isDirectory: url.hasDirectoryPath)
        }
    }
}
private func traceSwiftRead(_ url: URL, count: Int) {
    guard let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "KGTraceSwiftFileRead") else { return }
    typealias Trace = @convention(c) (UnsafePointer<CChar>, UInt) -> Void
    url.path.withCString { unsafeBitCast(symbol, to: Trace.self)($0, UInt(count)) }
}

extension Data {
    @_silgen_name("KGSwiftMappedDataRead")
    public init(kgMappedContentsOf url: __shared URL, options: NSData.ReadingOptions) throws {
        self = try Data(contentsOf: mappedFileURL(url, writing: false), options: options)
        traceSwiftRead(url, count: count)
    }

    @_silgen_name("KGSwiftMappedDataWrite")
    public func kgMappedWrite(to url: URL, options: NSData.WritingOptions) throws {
        try write(to: mappedFileURL(url, writing: true), options: options)
    }
}

extension String {
    @_silgen_name("KGSwiftMappedStringRead")
    public init(kgMappedContentsOf url: __shared URL, encoding: String.Encoding) throws {
        self = try String(contentsOf: mappedFileURL(url, writing: false), encoding: encoding)
    }
    @_silgen_name("KGSwiftMappedStringAutoRead")
    public init(kgMappedContentsOf url: __shared URL) throws {
        self = try String(contentsOf: mappedFileURL(url, writing: false))
    }
}

extension URL {
    @_silgen_name("KGSwiftMappedResolveLinks")
    public func kgMappedResolvingSymlinksInPath() -> URL {
        let mapped = mappedFileURL(self, writing: false)
        let resolved = mapped.resolvingSymlinksInPath()
        guard mapped.path != path,
              let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "KGBindfsRoot") else { return resolved }
        typealias Root = @convention(c) () -> UnsafePointer<CChar>?
        guard let pointer = unsafeBitCast(symbol, to: Root.self)() else { return resolved }
        let root = String(cString: pointer)
        let aliases = root.hasPrefix("/private/var/") ? [root, String(root.dropFirst(8))]
            : (root.hasPrefix("/var/") ? [root, "/private" + root] : [root])
        for prefix in aliases where !prefix.isEmpty && resolved.path.hasPrefix(prefix + "/") {
            return URL(fileURLWithPath: String(resolved.path.dropFirst(prefix.count)), isDirectory: resolved.hasDirectoryPath)
        }
        return resolved
    }
}
