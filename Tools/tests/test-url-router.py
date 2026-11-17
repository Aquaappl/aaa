"""URL routing contract: python3 Tools/tests/test-url-router.py

These are source-level checks for the two-process URL bridge. The behaviour that
needs a running device is covered separately; what is asserted here is that the
contract between the host router and the guest hook cannot silently drift.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HOST = (ROOT / "Sources/App/main.m").read_text()
GUEST = (ROOT / "LiveProcess/main.m").read_text()


def block(source, start, end):
    begin = source.index(start)
    return source[begin:source.index(end, begin)]


class GuestHook(unittest.TestCase):
    def test_intercepts_the_public_open_entry_points(self):
        hook = block(GUEST, "static void KGURLBridgeInstall", "\nint LiveProcessMain")
        self.assertIn("@selector(openURL:options:completionHandler:)", hook)
        self.assertIn("@selector(openURL:)", hook)
        self.assertIn("@selector(canOpenURL:)", hook)
        self.assertIn("method_setImplementation", hook)

    def test_requests_are_written_before_the_system_sees_them(self):
        hook = block(GUEST, "static void hKGOpenURL", "static BOOL hKGOpenURLLegacy")
        self.assertIn("KGURLBridgeWriteRequest(url)", hook)
        # The original implementation must only run for file URLs. Anything else
        # has to stay inside KAGURA - including during the delivery window.
        self.assertIn("url.isFileURL", hook)
        guard = block(GUEST, "static BOOL KGURLBridgeLoopGuardURL", "static void hKGOpenURL")
        self.assertIn("gKGDeliveringURL", guard)
        self.assertIn("gKGDeliveredURL", guard)
        # Same-URL recursion is swallowed (YES), never forwarded and never re-bridged.
        self.assertIn("completion(YES)", hook)
        legacy = block(GUEST, "static BOOL hKGOpenURLLegacy", "static BOOL hKGCanOpenURL")
        self.assertIn("return YES", legacy)

    def test_guest_requests_travel_over_loopback_tcp_first(self):
        send = block(GUEST, "static BOOL KGURLBridgeSendTCP", "static BOOL KGURLBridgeWritePayload")
        self.assertIn("htons(gKGURLBridgePort)", send)
        self.assertIn("htonl(INADDR_LOOPBACK)", send)
        writer = block(GUEST, "static BOOL KGURLBridgeWritePayload", "// Hand a delivered URL")
        # TCP is the primary transport; the request file is only a fallback.
        self.assertLess(writer.index("KGURLBridgeSendTCP(data)"), writer.index("writeToFile:path"))
        port = block(GUEST, "static void KGURLBridgeInstall", "Class appClass")
        self.assertIn('appInfo[@"urlBridgePort"]', port)

    def test_can_open_reports_accepted_so_links_are_not_skipped(self):
        can_open = block(GUEST, "static BOOL hKGCanOpenURL", "static void KGURLBridgeInstall")
        self.assertIn("return YES", can_open)

    def test_installed_before_the_guest_main_runs(self):
        main = GUEST[GUEST.index("int LiveProcessMain"):]
        self.assertLess(main.index("KGURLBridgeInstall(appInfo)"),
                        main.index("LiveProcessMain(argc, argv)"))

    def test_secondary_escape_paths_are_bridged(self):
        secondary = block(GUEST, "static void KGURLBridgeInstallSecondaryHooks", "static void KGURLBridgeInstall(")
        # SFSafariViewController's "open in Safari" runs in SafariViewService, a
        # process these hooks cannot reach, so the sheet must never be created.
        self.assertIn('NSClassFromString(@"SFSafariViewController")', secondary)
        self.assertIn("@selector(initWithURL:)", secondary)
        self.assertIn("@selector(initWithURL:configuration:)", secondary)
        # Apps that bypass UIApplication go through LSApplicationWorkspace.
        self.assertIn('NSClassFromString(@"LSApplicationWorkspace")', secondary)
        self.assertIn('NSSelectorFromString(@"openURL:withOptions:error:")', secondary)
        install = block(GUEST, "static void KGURLBridgeInstall(NSDictionary *appInfo)", "Class appClass")
        self.assertIn("KGURLBridgeInstallSecondaryHooks()", install)

    def test_delivery_failure_returns_to_the_host(self):
        deliver = block(GUEST, "static void KGURLBridgeDeliver(void)", "static void hKGOpenURL")
        self.assertIn('@"unhandled": @YES', deliver)
        # The guest must not call the real -openURL: when delivery fails; that is
        # what used to hand the link to Safari outside KAGURA.
        self.assertNotIn("gKGOriginalOpenURL", deliver)

    def test_deliveries_are_not_replayed(self):
        # The guest sandbox cannot delete the host's delivery files, so both sides
        # must defend against replaying an already-consumed delivery.
        deliver = block(GUEST, "static void KGURLBridgeDeliver(void)", "static void hKGOpenURL")
        self.assertIn("[consumed containsObject:name]", deliver)
        guesthost = (ROOT / "Sources/Guest/GuestHost.m").read_text()
        self.assertIn("timeIntervalSinceNow > 10.0", guesthost)

    def test_delivery_uses_the_app_delegate_before_the_system(self):
        deliver = block(GUEST, "static BOOL KGURLBridgeDeliverToApp", "static void KGURLBridgeDeliver")
        self.assertIn("@selector(application:openURL:options:)", deliver)
        self.assertIn("@selector(scene:openURLContexts:)", deliver)
        self.assertLess(deliver.index("application:openURL:options:"),
                        deliver.index("connectedScenes"))


class HostPolicy(unittest.TestCase):
    def test_guest_and_host_agree_on_the_request_directory(self):
        host_dir = re.search(r'stringByAppendingPathComponent:@"(Documents/Library/KAGURA/URLRequests)"\]', HOST)
        guest_dir = re.search(r'stringByAppendingPathComponent:@"(Documents/Library/KAGURA/URLRequests)"\]', GUEST)
        self.assertIsNotNone(host_dir)
        self.assertEqual(host_dir.group(1), guest_dir.group(1))

    def test_http_uses_the_remembered_internal_browser(self):
        http = block(HOST, "static void KGURLRouterOpenHTTP", "static void KGURLRouterOpenCustom")
        self.assertIn("KGInternalBrowserDefaultsKey", http)
        self.assertIn("KGURLRouterLaunchRecord(selected", http)
        self.assertIn("KGURLRouterOpenExternally", http)

    def test_cold_launches_show_progress(self):
        launch = block(HOST, "static BOOL KGURLRouterLaunchRecord", "static void KGURLRouterChoose")
        # Same wait card as the home-icon launch path.
        self.assertIn("sbh_show_launch_wait", launch)
        self.assertIn("sbh_hide_launch_wait", launch)
        # A visible guest resumes instantly; the spinner would only flash.
        self.assertIn('session[@"visible"]', launch)
        self.assertIn("alreadyVisible", launch)

    def test_host_icon_rounding_yields_to_themes_and_tweaks(self):
        # KAGURA re-applies its squircle after every image update, which must not
        # erase a shape set by whichever theme or tweak owns the icon's look.
        squircle = block(HOST, "static void sbh_iciv_apply_squircle", "static void sbh_iciv_seticon")
        self.assertIn("appliedRadiusKey", squircle)
        self.assertIn("applied ? fabs(current - applied.doubleValue) > 0.5 : current > 0.5", squircle)
        self.assertNotIn("Snow", squircle)

    def test_unknown_scheme_never_leaves_kagura_automatically(self):
        custom = block(HOST, "static void KGURLRouterOpenCustom", "static void KGURLRouterProcessNext")
        # UI text now comes from the localization table, keyed by English.
        self.assertIn('KGLocalizedText(@"Open in an external app", nil)', custom)
        # The external action is one item inside a confirmation sheet; there is no
        # path that opens the URL without an explicit choice.
        self.assertLess(custom.index("KGURLRouterChoose"), custom.index("KGURLRouterOpenExternally"))
        chooser = block(HOST, "static void KGURLRouterChoose", "static void KGURLRouterOpenHTTP")
        self.assertIn('KGLocalizedText(@"Cancel", nil)', chooser)
        self.assertIn("UIAlertControllerStyleActionSheet", chooser)

    def test_external_open_is_an_explicit_bypass(self):
        external = block(HOST, "static void KGURLRouterOpenExternally", "static BOOL KGURLRouterLaunchRecord")
        self.assertIn("g_sbh_url_allow_external = YES", external)
        hook = block(HOST, "static void hKGHostOpenURL", "static void KGURLRouterInstallHostHook")
        self.assertIn("g_sbh_url_allow_external", hook)
        self.assertLess(hook.index("g_sbh_url_allow_external"), hook.index("KGURLRouterEnqueue"))

    def test_kagura_scheme_is_an_internal_command(self):
        process = block(HOST, "static void KGURLRouterProcessNext", "static void KGURLRouterDrainRequests")
        self.assertIn('routerScheme', process)
        self.assertIn('@"kagura"', process)
        self.assertIn('@"kagurafree"', process)
        self.assertIn("KGHandleIPAURL(url)", process)
        settings = block(HOST, "static BOOL KGHandleIPAURL", "NSString *remote = nil;")
        self.assertIn('isEqualToString:@"browser"', settings)
        self.assertIn("KGURLRouterPresentBrowserSettings()", settings)

    def test_store_certificate_callback_imports_through_the_validated_path(self):
        settings = block(HOST, "static BOOL KGHandleIPAURL", "NSString *remote = nil;")
        self.assertIn('isEqualToString:@"certificate"', settings)
        # The route hands the decoded payload to the shared callback importer,
        # which goes through KGEnvironmentStore (never straight to the signer),
        # so team/validity/key checks stay in one place.
        self.assertIn("KGImportP12Callback", settings)
        importer = block(HOST, "static BOOL KGImportP12Callback", "static BOOL KGHandleIPAURL")
        self.assertIn("importIdentity:", importer)
        # '+' can arrive as a form-encoded space from the store's substitution.
        decoder = block(HOST, "static NSData *KGDecodeP12CallbackValue", "static BOOL KGImportP12Callback")
        self.assertIn('stringByReplacingOccurrencesOfString:@" " withString:@"+"', decoder)
        bootloader = (ROOT / "Sources/Runtime/KGBootloader.m").read_text()
        bootloader = (ROOT / "Sources/Runtime/KGBootloader.m").read_text()
        self.assertIn("callback_template=", bootloader)
        # Both store schemes are offered; the URL is built from the scheme argument.
        self.assertIn('importIdentityFromStoreScheme:@"sidestore"', bootloader)
        self.assertIn('importIdentityFromStoreScheme:@"altstore-classic"', bootloader)
        self.assertIn('%@://certificate?callback_template=%@', bootloader)
        # The callback template must target the scheme this build registers, or
        # the store cannot hand the certificate back to this app.
        self.assertIn("KGAppURLScheme()", bootloader)
        self.assertIn("%@%%3A%%2F%%2Fcertificate", bootloader)
        info = (ROOT / "AppInfo.plist").read_text()
        self.assertIn("<key>KAGURAURLScheme</key>", info)
        self.assertIn("<string>$(KAGURA_URL_SCHEME)</string>", info)

    def test_large_or_malformed_requests_are_discarded(self):
        drain = block(HOST, "static void KGURLRouterDrainRequests", "static void KGURLRouterStart")
        self.assertIn("info.st_size > 16384", drain)
        self.assertIn("NSJSONSerialization", drain)
        self.assertIn("removeItemAtPath:path", drain)

    def test_host_listens_on_loopback_for_guest_requests(self):
        accept = block(HOST, "static void KGURLRouterAcceptConnection", "static void KGURLRouterStartListener")
        self.assertIn("data.length > 16384", accept)
        self.assertIn("NSJSONSerialization", accept)
        self.assertIn("KGURLRouterEnqueuePayload(payload)", accept)
        listener = block(HOST, "static void KGURLRouterStartListener", "// Code running inside the host")
        self.assertIn("htonl(INADDR_LOOPBACK)", listener)
        self.assertIn("g_sbh_url_port = ntohs(addr.sin_port)", listener)
        # The port has to reach each guest request, or the guest cannot connect.
        header = (ROOT / "Sources/Guest/GuestHost.h").read_text()
        self.assertIn("uint16_t KGHostURLBridgePort(void);", header)
        guesthost = (ROOT / "Sources/Guest/GuestHost.m").read_text()
        self.assertIn('userInfo[@"urlBridgePort"]', guesthost)


if __name__ == "__main__":
    unittest.main()
