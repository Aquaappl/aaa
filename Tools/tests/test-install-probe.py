#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("probe", Path(__file__).with_name("check-install-probe.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.result = dict(outcome="success", aptExitStatus=0, package=probe.PACKAGE,
                           version="1.0", payloadMatches=True, dpkgRegistered=True)
        self.status = f"Package: {probe.PACKAGE}\nVersion: 1.0\nStatus: install ok installed\n"
        self.payload = b"kagura-real-dpkg-placement-v1\n"
        self.files = probe.PAYLOAD_PATH + "\n"

    def verify(self):
        probe.verify(self.result, self.status, self.payload, self.files)

    def test_complete_evidence(self):
        self.verify()

    def test_nonzero_exit(self):
        self.result["aptExitStatus"] = 100
        with self.assertRaises(AssertionError): self.verify()

    def test_not_configured(self):
        self.status = self.status.replace("install ok installed", "install ok unpacked")
        with self.assertRaises(AssertionError): self.verify()

    def test_wrong_payload(self):
        self.payload = b"wrong\n"
        with self.assertRaises(AssertionError): self.verify()

    def test_missing_file_registration(self):
        self.files = ""
        with self.assertRaises(AssertionError): self.verify()

    def test_duplicate_status(self):
        self.status += "\n" + self.status
        with self.assertRaises(AssertionError): self.verify()


if __name__ == "__main__":
    unittest.main()
