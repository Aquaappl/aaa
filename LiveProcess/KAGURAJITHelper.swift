// KAGURA built-in StikJIT helper.
//
// The host launches a separate LiveProcess instance for this work (a process
// cannot debug itself), passes it the pairing data and the JIT script, and
// StikJIT attaches to the host over LocalDevVPN. The entry points are called
// from LiveProcess/main.m through the generated LiveProcess-Swift.h.
//
// StikJIT is MPL-2.0 (with idevice under MIT); see ThirdParty/StikJIT/.
// This file is AGPL-3.0, like the rest of KAGURA.

import Foundation
import StikJIT

@objc(KAGURAJITHelper)
public final class KAGURAJITHelper: NSObject {
    private static func ddiPaths() -> DDIPaths {
        let manager = FileManager.default
        let root = manager.urls(for: .libraryDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("StikJIT", isDirectory: true)
        try? manager.createDirectory(at: root, withIntermediateDirectories: true)
        return DDIPaths.default(in: root)
    }

    private static func configuration(port: Int) -> StikJIT.Configuration {
        var configuration = StikJIT.Configuration.default
        if port > 0 && port <= Int(UInt16.max) {
            configuration.rsdPort = UInt16(port)
        }
        return configuration
    }

    @objc public static func prepare(pairingData: Data, rsdPort: Int) -> String {
        let manager = FileManager.default
        let root = manager.urls(for: .libraryDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("StikJIT", isDirectory: true)
        try? manager.createDirectory(at: root, withIntermediateDirectories: true)
        let pairingURL = root.appendingPathComponent("pairing-\(UUID().uuidString).plist")
        do {
            try pairingData.write(to: pairingURL, options: .atomic)
        } catch {
            return "Could not write the pairing file: \(error.localizedDescription)"
        }
        defer { try? manager.removeItem(at: pairingURL) }
        let readiness = StikJIT.prepareDevice(
            pairingFile: pairingURL,
            paths: ddiPaths(),
            configuration: configuration(port: rsdPort),
            progress: { NSLog("[KAGURA-JIT] prepare: %@", String(describing: $0)) })
        switch readiness {
        case .ready:
            return "ready"
        case .unreachable(let reason):
            return "unreachable: \(reason)"
        case .preparationFailed(let reason):
            return "failed: \(reason)"
        @unknown default:
            return "unknown preparation state"
        }
    }

    @objc public static func enable(targetPID: Int32, pairingData: Data, scriptBase64: String, rsdPort: Int) -> String {
        let manager = FileManager.default
        let root = manager.urls(for: .libraryDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("StikJIT", isDirectory: true)
        try? manager.createDirectory(at: root, withIntermediateDirectories: true)
        let pairingURL = root.appendingPathComponent("pairing-\(UUID().uuidString).plist")
        do {
            try pairingData.write(to: pairingURL, options: .atomic)
        } catch {
            return "Could not write the pairing file: \(error.localizedDescription)"
        }
        defer { try? manager.removeItem(at: pairingURL) }
        do {
            try StikJIT.enableJIT(
                targetPID: targetPID,
                pairingFile: pairingURL,
                ddiPaths: ddiPaths(),
                configuration: configuration(port: rsdPort),
                script: .customBase64(scriptBase64),
                forceScript: true,
                preparationProgress: { NSLog("[KAGURA-JIT] prepare: %@", String(describing: $0)) },
                progress: { NSLog("[KAGURA-JIT] %@", $0) })
            return "detached"
        } catch {
            return "failed: \(error.localizedDescription)"
        }
    }
}
