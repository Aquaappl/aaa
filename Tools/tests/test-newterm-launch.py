#!/usr/bin/env python3
"""NewTerm launch contracts: scene-delegate fallback and window retention."""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
APPEX = (ROOT / "LiveProcess/main.m").read_text()
HOST = (ROOT / "Sources/Guest/GuestHost.m").read_text()


class NewTermLaunchTests(unittest.TestCase):
    def test_scene_manifest_delegate_builds_the_window(self):
        driver = APPEX.split("static void KGBuildGuestUIInAppex(void)", 1)[1]
        self.assertIn("UIApplicationSceneManifest", driver)
        self.assertIn("UISceneDelegateClassName", driver)
        self.assertIn('sceneDelegate, willConnect', driver)
        self.assertIn("scene delegate did not create a window", driver)

    def test_presented_scene_survives_request_end(self):
        hook = HOST.split("- (void)noteExtensionRequestEnded:(NSString *)reason", 1)[1].split(
            "\n}", 1)[0]
        self.assertIn("if (g_guestScenePresented) {", hook)
        self.assertIn("return;", hook)
        self.assertIn("[self terminateGuest];", hook)
        block = HOST.split("setRequestCancellationBlock:^(NSUUID *uuid, NSError *error) {", 1)[1].split("}];", 1)[0]
        self.assertIn('noteExtensionRequestEnded:@"cancelled"', block)
        self.assertNotIn("tearDownGuestWindow", block)


if __name__ == "__main__":
    unittest.main()
