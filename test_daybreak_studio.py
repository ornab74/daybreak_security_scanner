"""Offline launcher checks. These tests never start the scanner or a browser."""

import io
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import daybreak_studio as studio


class StudioTests(unittest.TestCase):
    def test_export_does_not_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            target = Path(tmp) / "review.html"
            self.assertEqual(studio.main(["--export-html", str(target)]), 0)
            self.assertEqual(target.read_bytes(), studio.HTML.encode("utf-8"))
            target.write_bytes(b"existing")
            with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
                studio.main(["--export-html", str(target)])
            self.assertEqual(target.read_bytes(), b"existing")

    def test_stable_offline_url(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Studio files"
            root.mkdir()
            with patch.object(studio, "_cache_directory", return_value=root), \
                 patch.object(studio, "_open_browser") as launch, \
                 redirect_stdout(io.StringIO()) as output:
                self.assertEqual(studio.main(["--no-browser"]), 0)
                launch.assert_not_called()
                self.assertEqual(output.getvalue().strip(), studio.studio_url())
                self.assertEqual((root / "studio.html").read_text(encoding="utf-8"), studio.HTML)

    def test_review_tab_opens_only_on_click(self):
        app = SimpleNamespace(tabs=Mock())
        widgets = Mock()
        with patch.dict(sys.modules, {"customtkinter": widgets}), \
             patch.object(studio, "studio_url", return_value="file:///review.html"), \
             patch.object(studio, "_open_browser") as launch:
            tab = studio.attach_to_daybreak(app)
            self.assertIs(studio.attach_to_daybreak(app), tab)
            app.tabs.add.assert_called_once_with("Review Studio")
            launch.assert_not_called()
            widgets.CTkButton.call_args.kwargs["command"]()
            launch.assert_called_once_with("file:///review.html")


if __name__ == "__main__":
    unittest.main()
