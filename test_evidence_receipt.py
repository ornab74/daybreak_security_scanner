import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.report = self.root / "private.sarif"
        self.report.write_bytes(b'{"version":"2.1.0","runs":[]}')
        self.output = self.root / "receipt.json"

    def cli(self, action, *options, expected=0):
        result = subprocess.run(
            [sys.executable, Path(__file__).with_name("evidence_receipt.py"),
             action, self.output, "--report", self.report, *options],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, expected, result.stderr)
        return result.stdout

    def test_paging(self):
        self.report.write_bytes(b"a" * (12 * 1024 * 1024) + b"z")
        self.cli("create")
        out = self.cli("check", "--page", "2")
        self.assertIn("Page 2/2", out)
        self.assertIn(hashlib.sha256(b"z").hexdigest()[:16], out)
        self.assertNotIn("\033", out)
        self.cli("check", "--page", "3", expected=2)

    def test_round_trip_and_privacy(self):
        self.cli("create")
        content = self.output.read_text()
        self.assertNotIn("private", content)
        self.assertNotIn("runs", content)
        data = self.report.read_bytes()
        self.assertEqual(json.loads(content)["artifacts"], {
            "report": {"blocks": [hashlib.sha256(data).hexdigest()], "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        })
        self.cli("check")
        self.report.write_bytes(data.replace(b"2.1", b"2.0"))
        self.cli("check", expected=1)

    def test_roles_and_multiple_chunks(self):
        tests = self.root / "tests"
        review = self.root / "notes"
        tests.write_bytes(b"x" * (1024 * 1024) + b"1")
        review.write_bytes(b"")
        args = ["--tests", tests, "--review", review]
        self.cli("create", *args)
        self.cli("check", *args)
        self.cli("check", "--tests", tests, expected=1)
        self.cli("check", "--tests", review, "--review", tests, expected=1)
        tests.write_bytes(b"x" * (1024 * 1024) + b"2")
        self.cli("check", *args, expected=1)

    def test_no_overwrite_and_invalid_receipt(self):
        self.output.write_bytes(b"invalid")
        self.cli("create", expected=2)
        self.assertEqual(self.output.read_bytes(), b"invalid")
        self.cli("check", expected=1)

    def test_missing_input(self):
        self.cli("create", "--review", self.root / "missing", expected=2)
        self.assertFalse(self.output.exists())
