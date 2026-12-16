"""Static file triage, no external tools required."""
import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock, patch

from analizator import documents
from analizator.worker.tasks.documents import indicators, pdf_actions, report


class DocumentTests(unittest.TestCase):
    def test_grouping(self):
        for name, category in zip(("report.DOCM", "x.pdf", "read.MD", "a.ost", "History",
                                   "x.sqlite3", "invoice.PDF.exe"), documents.CATEGORIES, strict=True):
            self.assertIn(category, documents.categories("/one.two/" + name))
        self.assertIn("Databases", documents.categories("places.sqlite"))
        self.assertIn("Browser history", documents.categories("places.sqlite"))
        for name in (".gitignore", ".hidden.txt", "a.2024.pdf", "file"):
            self.assertNotIn("DoubleExt", documents.categories(name))
        self.assertFalse(documents.categories("image.jpg"))

    def test_review_is_not_malware(self):
        rows = [dict(module="detect.clamav", kind="clamav_match", severity="high"),
                dict(module="detect.hashlist", kind="ioc_hash_match"),
                dict(module="detect.clamav", kind="clamav_match", severity="medium"),
                dict(module="detect.signature", kind="extension_mismatch", severity="high")]
        self.assertEqual(documents.detections(rows), rows[:2])

    def test_office_indicators(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("word/vbaProject.bin", b"fixture")
            archive.writestr("word/_rels/doc.xml.rels", b'<Relationship TargetMode="External"/>')
        text, review = indicators(stream.getvalue())
        self.assertTrue(review)
        self.assertIn("word/vbaProject.bin", text)
        self.assertIn("External relationship", text)
        self.assertFalse(indicators(b"ordinary text")[1])

    def test_pdf(self):
        try:
            from pypdf import PdfWriter
            from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject
        except ImportError:
            self.skipTest("requires pypdf")
        writer = PdfWriter()
        writer.add_blank_page(width=200, height=200)
        script = DecodedStreamObject()
        script.set_data(b"/* sample marker */")
        action = DictionaryObject({NameObject("/S"): NameObject("/JavaScript"),
                                   NameObject("/JS"): writer._add_object(script.flate_encode())})
        writer.root_object[NameObject("/OpenAction")] = writer._add_object(action)
        writer.add_attachment("example.txt", b"test")
        stream = io.BytesIO()
        writer.write(stream)
        data = stream.getvalue()
        self.assertNotIn(b"sample marker", data)
        text, review = pdf_actions(data)
        self.assertTrue(review)
        self.assertIn("example.txt", text)
        self.assertIn("sample marker", text)
        self.assertEqual(documents.tools_for("file.bin", data)[-3:], ["pdfid.py", "pdf-parser.py", "pdfdetach"])

    def test_tools(self):
        self.assertTrue(set(documents.OLE).issubset(documents.tools_for("/doc.rtf", b"")))
        with tempfile.TemporaryDirectory() as root:
            script = Path(root, "pdf-parser.py")
            script.write_text("import sys\nprint(sys.argv[1])\n", encoding="utf-8")
            self.assertEqual(report(script.name, Path(root)), ("Exit 0\n-a\n", False))
            with self.assertRaises(ValueError):
                report("unknown.py", Path(root))

    def test_analysis(self):
        fs = Mock()
        fs.read.return_value = b"example"
        with (patch.object(documents, "inspect_one", return_value=("report", True)),
              patch.object(documents, "antivirus", side_effect=["Heuristics.Example", "Test.Example"])):
            for expected in ["", "Test.Example"]:
                text, review, hit = documents.analyze(fs, "/test.md", 7, lambda: False)
                self.assertIn("SHA-256", text)
                self.assertTrue(review)
                self.assertEqual(hit, expected)
        with self.assertRaises(InterruptedError):
            documents.analyze(fs, "/test", 7, lambda: True)
        with self.assertRaises(ValueError):
            documents.analyze(fs, "/test", documents.MAX_DOCUMENT + 1, lambda: False)
        with self.assertRaises(OSError):
            documents.analyze(fs, "/test", 8, lambda: False)
