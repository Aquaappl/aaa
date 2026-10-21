import Foundation
import Darwin

@objc(KGFilesystemProbe)
final class FilesystemProbe: NSObject {
    private static func cRead(_ path: String) -> Data? {
        guard let file = fopen(path, "rb") else { return nil }
        defer { fclose(file) }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while true {
            let count = buffer.withUnsafeMutableBytes { fread($0.baseAddress, 1, $0.count, file) }
            if count == 0 { return ferror(file) == 0 ? data : nil }
            if data.count + count > 16 * 1024 * 1024 { return nil }
            data.append(contentsOf: buffer.prefix(count))
        }
    }

    private static func readers(_ url: URL, expected: Data) -> [String: Any] {
        var report = [String: Any]()
        func check(_ name: String, _ read: () throws -> Data) {
            do { report[name] = try read() == expected }
            catch { let e = error as NSError; report[name] = "\(e.domain):\(e.code)" }
        }
        check("swiftData") { try Data(contentsOf: url) }
        check("swiftDataMapped") { try Data(contentsOf: url, options: .mappedIfSafe) }
        check("nsData") { try NSData(contentsOf: url, options: []) as Data }
        check("fileHandleURL") {
            let handle = try FileHandle(forReadingFrom: url)
            defer { try? handle.close() }
            return try handle.readToEnd() ?? Data()
        }
        if let handle = FileHandle(forReadingAtPath: url.path) {
            report["fileHandlePath"] = handle.readDataToEndOfFile() == expected
            handle.closeFile()
        } else { report["fileHandlePath"] = false }
        check("stringURL") { Data(try String(contentsOf: url, encoding: .utf8).utf8) }
        check("stringAutoEncoding") { Data(try String(contentsOf: url).utf8) }
        report["cStdio"] = cRead(url.path) == expected
        return report
    }

    @objc(runAtVirtualRoot:physicalRoot:)
    static func run(virtualRoot: String, physicalRoot: String) -> NSDictionary {
        let fm = FileManager.default
        guard !fm.fileExists(atPath: physicalRoot) else { return ["error": "Probe directory already exists"] }
        var report = [String: Any]()
        do {
            try fm.createDirectory(atPath: physicalRoot, withIntermediateDirectories: true)
            defer { try? fm.removeItem(atPath: physicalRoot) }
            let physical = URL(fileURLWithPath: physicalRoot).appendingPathComponent("sample")
            let virtual = URL(fileURLWithPath: virtualRoot).appendingPathComponent("sample")
            let alias = URL(fileURLWithPath: virtualRoot).appendingPathComponent("alias")
            let first = Data("first\n".utf8), second = Data("second\n".utf8)
            try first.write(to: physical, options: .atomic)
            try fm.createSymbolicLink(atPath: physicalRoot + "/alias", withDestinationPath: "sample")
            report["physicalBaseline"] = readers(physical, expected: first)
            report["virtualBefore"] = readers(virtual, expected: first)
            report["aliasBefore"] = readers(alias, expected: first)
            report["resolvedAlias"] = alias.resolvingSymlinksInPath().path
            report["resolvedNamespace"] = alias.resolvingSymlinksInPath().path == virtual.path
            do {
                try second.write(to: virtual, options: .atomic)
                report["virtualAtomicWrite"] = (try Data(contentsOf: physical)) == second
            } catch { report["virtualAtomicWrite"] = (error as NSError).description }
            report["aliasAfterAtomicReplace"] = readers(alias, expected: second)
            let missing = URL(fileURLWithPath: virtualRoot).appendingPathComponent("absent")
            do { _ = try Data(contentsOf: missing); report["missingRejected"] = false }
            catch { let e = error as NSError; report["missingRejected"] = e.domain == NSCocoaErrorDomain && e.code == NSFileReadNoSuchFileError }
        } catch { report["error"] = (error as NSError).description }
        return report as NSDictionary
    }

    @objc(snapshotPaths:)
    static func snapshot(paths: [String]) -> NSDictionary {
        var report = [String: Any]()
        for path in paths {
            var entry = [String: Any]()
            let native = cRead(path)
            entry["cBytes"] = native?.count ?? -1
            do {
                let data = try Data(contentsOf: URL(fileURLWithPath: path))
                entry["swiftBytes"] = data.count
                entry["sameBytes"] = data == native
                entry["packageRecords"] = String(decoding: data, as: UTF8.self).components(separatedBy: "\n").filter { $0.hasPrefix("Package: ") }.count
            } catch { entry["swiftError"] = (error as NSError).description }
            report[path] = entry
        }
        return report as NSDictionary
    }
}
