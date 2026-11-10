// On-device pairing for the built-in StikJIT flow.
//
// iOS 27 can pair with a computer it finds on the local network, started from
// the iPhone: Settings > Privacy & Security > Developer Mode lists every
// `_remotepairing-pairable-host._tcp` service. KAGURA plays that computer for
// its own iPhone: libhusk_rppairing listens on a port and runs the pairing,
// this file publishes it through mDNSResponder and stores the resulting
// RPPairing plist at Documents/StikJIT/pairingFile.plist.
//
// The user pairs from Settings, so the app has to keep running in the
// background. A BGContinuedProcessingTask (iOS 26+) shows the PIN in the
// system progress UI; the short background grace is the fallback.
//
// libhusk_rppairing: GPL-2.0-or-later (Husk, src/rppairing-ios).
// idevice: MIT. See docs/06-built-in-jit.md in Husk.

import BackgroundTasks
import Foundation
import UIKit
import UserNotifications
import dnssd

private let kPairingHostName = "KAGURA"
private let kPairingServiceType = "_remotepairing-pairable-host._tcp"
private let kPairingTimeout: TimeInterval = 300

@objc(KGPairingController)
public final class KGPairingController: NSObject {
    private static let shared = KGPairingController()

    private var session: OpaquePointer?
    private var registration: DNSServiceRef?
    private var alert: UIAlertController?
    private var background: UIBackgroundTaskIdentifier = .invalid
    private var continued: AnyObject?
    private var deadline: Timer?
    private var active = false

    @objc public static func start() {
        shared.begin()
    }

    private func begin() {
        guard !active else { return }
        var error: UnsafeMutablePointer<CChar>?
        guard let session = husk_rppairing_new(kPairingHostName, &error) else {
            presentFailure(take(error) ?? "Could not open the pairing port.")
            return
        }
        self.session = session
        active = true
        guard publish(session) else {
            husk_rppairing_free(session)
            self.session = nil
            active = false
            return
        }
        showWaiting()
        beginBackground()
        deadline = Timer.scheduledTimer(withTimeInterval: kPairingTimeout, repeats: false) { [weak self] _ in
            self?.cancel("Pairing timed out. Try again when you are ready.")
        }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            var bytes: UnsafeMutablePointer<UInt8>?
            var length = 0
            var device: UnsafeMutablePointer<CChar>?
            var failure: UnsafeMutablePointer<CChar>?
            let status = husk_rppairing_accept(
                session,
                { pin, context in
                    guard let pin, let context else { return }
                    let controller = Unmanaged<KGPairingController>
                        .fromOpaque(context).takeUnretainedValue()
                    controller.showPin(String(cString: pin))
                },
                Unmanaged.passUnretained(self).toOpaque(),
                &bytes, &length, &device, &failure)
            let data = bytes.map { Data(bytes: $0, count: length) }
            if let bytes { husk_rppairing_bytes_free(bytes, length) }
            let deviceName = self.take(device)
            let message = self.take(failure)
            DispatchQueue.main.async {
                self.finished(status: status, data: data, device: deviceName, message: message)
            }
        }
    }

    private func take(_ string: UnsafeMutablePointer<CChar>?) -> String? {
        guard let string else { return nil }
        defer { husk_rppairing_string_free(string) }
        return String(cString: string)
    }

    // MARK: Alert UI

    private func topViewController() -> UIViewController? {
        for scene in UIApplication.shared.connectedScenes {
            guard let windowScene = scene as? UIWindowScene else { continue }
            let key = windowScene.windows.first(where: { $0.isKeyWindow }) ?? windowScene.windows.first
            var controller = key?.rootViewController
            while let presented = controller?.presentedViewController { controller = presented }
            if let controller { return controller }
        }
        return nil
    }

    private func present(_ title: String, message: String, cancel: Bool) {
        DispatchQueue.main.async {
            self.alert?.dismiss(animated: false)
            let sheet = UIAlertController(title: title, message: message, preferredStyle: .alert)
            if cancel {
                sheet.addAction(UIAlertAction(title: "Cancel", style: .cancel) { _ in
                    self.cancel(nil)
                })
            }
            self.alert = sheet
            self.topViewController()?.present(sheet, animated: true)
        }
    }

    private func showWaiting() {
        present("Pair on this iPhone",
                message: "Settings > Privacy & Security > Developer Mode > Pair with \(kPairingHostName).\n\n"
                       + "The pairing code will appear here.",
                cancel: true)
    }

    private func showPin(_ pin: String) {
        guard active else { return }
        present("Pairing code \(pin)",
                message: "Enter this code in Settings > Privacy & Security > Developer Mode > "
                       + "Pair with \(kPairingHostName).",
                cancel: true)
        notify("KAGURA pairing code: \(pin)",
               body: "Enter it in Settings > Privacy & Security > Developer Mode to pair with KAGURA.")
        if #available(iOS 26.0, *), let task = continued as? BGContinuedProcessingTask {
            task.updateTitle("Pairing code \(pin)", subtitle: "Enter it on this iPhone")
            task.progress.completedUnitCount = 1
        }
    }

    private func presentFailure(_ message: String) {
        present("Pairing failed", message: message, cancel: false)
    }

    private func finished(status: Int32, data: Data?, device: String?, message: String?) {
        if let session { husk_rppairing_free(session) }
        session = nil
        stopAdvertising()
        deadline?.invalidate()
        deadline = nil
        active = false
        endBackground(success: status == 0)
        guard status == 0, let data else {
            presentFailure(message ?? "Pairing failed. Try again.")
            return
        }
        do {
            try storePairing(data)
            present("Paired", message: "KAGURA is paired with \(device ?? "this iPhone"). Starting JIT setup…",
                    cancel: false)
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) {
                KGJITSetup.enable()
            }
        } catch {
            presentFailure("Paired, but the pairing file could not be saved.")
        }
    }

    private func storePairing(_ data: Data) throws {
        let home = NSHomeDirectory()
        let directory = (home as NSString).appendingPathComponent("Documents/StikJIT")
        try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)
        let path = (directory as NSString).appendingPathComponent("pairingFile.plist")
        try data.write(to: URL(fileURLWithPath: path), options: .atomic)
        NSLog("[KAGURA-JIT] pairing stored at %@", path)
    }

    private func cancel(_ reason: String?) {
        guard active else { return }
        if let session { husk_rppairing_cancel(session) }
        stopAdvertising()
        deadline?.invalidate()
        deadline = nil
        active = false
        endBackground(success: false)
        if let reason { presentFailure(reason) } else { alert?.dismiss(animated: true) }
    }

    // MARK: Bonjour

    private func publish(_ session: OpaquePointer) -> Bool {
        var txt = TXTRecordRef()
        TXTRecordCreate(&txt, 0, nil)
        defer { TXTRecordDeallocate(&txt) }
        for index in 0..<husk_rppairing_txt_count(session) {
            guard let key = husk_rppairing_txt_key(session, index),
                  let value = husk_rppairing_txt_value(session, index) else { continue }
            TXTRecordSetValue(&txt, key, UInt8(clamping: strlen(value)), value)
        }
        var ref: DNSServiceRef?
        let error = DNSServiceRegister(
            &ref, 0, 0,
            husk_rppairing_service_name(session),
            kPairingServiceType, nil, nil,
            husk_rppairing_port(session).bigEndian,
            TXTRecordGetLength(&txt), TXTRecordGetBytesPtr(&txt),
            nil, nil)
        guard error == kDNSServiceErr_NoError, let ref else {
            presentFailure("Could not announce the pairing service on the local network.")
            return false
        }
        DNSServiceSetDispatchQueue(ref, .main)
        registration = ref
        return true
    }

    private func stopAdvertising() {
        if let registration { DNSServiceRefDeallocate(registration) }
        registration = nil
    }

    // MARK: Background

    private var taskIdentifier: String? {
        let permitted = Bundle.main.object(forInfoDictionaryKey: "BGTaskSchedulerPermittedIdentifiers")
            as? [String] ?? []
        guard let wildcard = permitted.first(where: { $0.hasSuffix(".pairing.*") }) else { return nil }
        return String(wildcard.dropLast()) + "session"
    }

    private func beginBackground() {
        background = UIApplication.shared.beginBackgroundTask(withName: "KAGURA pairing") { [weak self] in
            self?.cancel("iOS stopped KAGURA in the background before pairing finished.")
        }
        if #available(iOS 26.0, *) { submitContinued() }
    }

    @available(iOS 26.0, *)
    private func submitContinued() {
        guard let identifier = taskIdentifier else { return }
        let ok = BGTaskScheduler.shared.register(forTaskWithIdentifier: identifier, using: .main) { task in
            guard let continuedTask = task as? BGContinuedProcessingTask else {
                task.setTaskCompleted(success: false)
                return
            }
            self.attach(continuedTask)
        }
        guard ok else { return }
        let request = BGContinuedProcessingTaskRequest(
            identifier: identifier,
            title: "Pairing with KAGURA",
            subtitle: "Settings > Privacy & Security > Developer Mode")
        request.strategy = .fail
        try? BGTaskScheduler.shared.submit(request)
    }

    @available(iOS 26.0, *)
    private func attach(_ task: BGContinuedProcessingTask) {
        guard active else { task.setTaskCompleted(success: false); return }
        continued = task
        task.progress.totalUnitCount = 2
        task.expirationHandler = { [weak self] in
            DispatchQueue.main.async { self?.cancel("iOS stopped the pairing in the background.") }
        }
    }

    private func endBackground(success: Bool) {
        if #available(iOS 26.0, *), let task = continued as? BGContinuedProcessingTask {
            task.progress.completedUnitCount = task.progress.totalUnitCount
            task.setTaskCompleted(success: success)
        }
        continued = nil
        if background != .invalid {
            UIApplication.shared.endBackgroundTask(background)
            background = .invalid
        }
    }

    // MARK: Notifications

    private func notify(_ title: String, body: String) {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        UNUserNotificationCenter.current().add(UNNotificationRequest(
            identifier: "kagura.pairing.\(UUID().uuidString)", content: content, trigger: nil))
    }
}

@_cdecl("KGPairingStart")
public func KGPairingStart() {
    KGPairingController.start()
}
