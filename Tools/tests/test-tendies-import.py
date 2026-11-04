"""Regression checks for safe .tendies import and document registration."""
import plistlib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class TendiesImportContract(unittest.TestCase):
    def test_document_registration(self):
        info = plistlib.loads((ROOT / "AppInfo.plist").read_bytes())
        declaration = next(x for x in info["UTImportedTypeDeclarations"]
                           if "tendies" in x["UTTypeTagSpecification"]["public.filename-extension"])
        self.assertTrue(any(declaration["UTTypeIdentifier"] in x["LSItemContentTypes"]
                            for x in info["CFBundleDocumentTypes"]))

    def test_archive_extraction_rejects_symlinks(self):
        source = (ROOT / "Sources/Poster/KGTendiesImporter.m").read_text()
        self.assertIn("extractZIP:url toDirectory:stageURL allowSymlinks:NO", source)

    def test_import_does_not_rewrite_descriptor_identifiers(self):
        source = (ROOT / "Sources/Poster/KGTendiesImporter.m").read_text()
        entry = source[source.index("+ (void)importTendiesAtURL:"):]
        self.assertNotIn("randomizeIdentifierInDescriptor:", entry)
        self.assertIn("isDirectory.boolValue", entry)


if __name__ == "__main__":
    unittest.main()
