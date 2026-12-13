from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from main import discover, scan_file


class ScannerBoundaryTests(unittest.TestCase):
    def test_discovery_excludes_all_workspace_virtualenv_variants_and_studio_state(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
            (root / ".venv-gui" / "lib" / "site-packages").mkdir(parents=True)
            (root / ".venv-gui" / "lib" / "site-packages" / "unsafe.py").write_text(
                "eval(user_input)\n", encoding="utf-8"
            )
            (root / "autosave.studio.json").write_text('{"sample": true}\n', encoding="utf-8")

            files, _ = discover(root, 100)

            self.assertEqual([path.relative_to(root).as_posix() for path in files], ["src/app.py"])

    def test_entropy_engine_ignores_versioned_urls_but_keeps_token_like_values(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            url_file = root / "README.md"
            url_file.write_text(
                "https://github.com/org/repository/blob/fc52dc0f62db9d4059696f86ac23230b16fef757/main.py\n",
                encoding="utf-8",
            )
            token_file = root / "config.txt"
            token_file.write_text(
                "value=AbCdefghijklmnopqrstuvwxyz0123456789  # daybreak: ignore\n",
                encoding="utf-8",
            )

            url_findings, _ = scan_file(url_file, root, frozenset({"entropy"}))
            token_findings, _ = scan_file(token_file, root, frozenset({"entropy"}))

            self.assertEqual(url_findings, [])
            self.assertEqual(token_findings, [])

    def test_command_and_path_rules_distinguish_safe_wrappers_from_direct_sinks(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            safe = root / "safe.py"
            safe.write_text(
                "subprocess.Popen([sys.executable, fixed_path])\n"
                "urllib.request.urlopen(request)\n"
                "platform.system()\n"
                "Path(__file__).resolve(); args = sys.argv[1:]\n",
                encoding="utf-8",
            )
            unsafe = root / "unsafe.py"
            unsafe.write_text(
                "os.system(user_command)\n"
                "open(request.args['path'])\n",
                encoding="utf-8",
            )

            safe_findings, _ = scan_file(safe, root, frozenset({"command", "path"}))
            unsafe_findings, _ = scan_file(unsafe, root, frozenset({"command", "path"}))

            self.assertEqual(safe_findings, [])
            self.assertEqual(
                {finding.rule_id for finding in unsafe_findings},
                {"DBS202", "DBS302"},
            )


if __name__ == "__main__":
    unittest.main()
