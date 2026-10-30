"""IPA Open In registration: python3 Tools/tests/test-ipa-document-types.py."""
import plistlib
from pathlib import Path
import unittest


class IPADocumentTypes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.info = plistlib.loads(
            (Path(__file__).resolve().parents[2] / "AppInfo.plist").read_bytes()
        )

    def test_ipa_is_an_alternate_viewer(self):
        documents = self.info["CFBundleDocumentTypes"]
        ipa = next(d for d in documents if "com.apple.itunes.ipa" in d["LSItemContentTypes"])
        self.assertEqual(ipa["LSHandlerRank"], "Alternate")
        self.assertEqual(ipa["CFBundleTypeRole"], "Viewer")
        self.assertNotIn("public.zip-archive", ipa["LSItemContentTypes"])

    def test_imported_type_maps_only_ipa_extension(self):
        types = self.info["UTImportedTypeDeclarations"]
        ipa = next(t for t in types if t["UTTypeIdentifier"] == "com.apple.itunes.ipa")
        self.assertEqual(ipa["UTTypeTagSpecification"]["public.filename-extension"], ["ipa"])
        self.assertIn("public.zip-archive", ipa["UTTypeConformsTo"])
        self.assertTrue(self.info["LSSupportsOpeningDocumentsInPlace"])


if __name__ == "__main__":
    unittest.main()
