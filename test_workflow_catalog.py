from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import secure_store
from workflow_catalog import WorkflowCatalog


class WorkflowCatalogTests(unittest.TestCase):
    def test_html_export_escapes_untrusted_finding_fields(self):
        from main import Finding, render_html

        finding = Finding(rule_id="<svg/onload=alert(1)>", engine="test",
                          severity="high' onclick='alert(1)", confidence=1.0,
                          title="<script>alert(1)</script>", path="a<&>.py", line=1,
                          column=1, evidence="<img src=x onerror=alert(1)>",
                          guidance="Use <safe> text")
        output = render_html([finding], {"note": "<script>alert(1)</script>"})
        self.assertIn("class='unknown'", output)
        self.assertNotIn("onclick=", output)
        self.assertNotIn("<script>", output)
        self.assertNotIn("<img src=x", output)

    def test_encrypted_reference_index_search_and_idempotent_import(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "aws_probe.py"
            marker = "SENSITIVE-WORKFLOW-MARKER"
            source.write_text(f'def nested_vmx_probe():\n    return "{marker}"\n', encoding="utf-8")
            vault = root / "vault.sqlite3"
            index = root / "vectors.lancedb"
            with patch.object(secure_store, "_get_or_create_master_key", return_value=b"W" * 32):
                catalog = WorkflowCatalog(vault, index)
                first = catalog.import_file(source, mission="kvmctf", title="Nested VMX probe",
                                            purpose="Bounded event state check", runtime="aws",
                                            tags=["vm-entry", "event-state"])
                second = catalog.import_file(source, mission="kvmctf", title="Duplicate title",
                                             purpose="Same source", runtime="aws")
                self.assertEqual(first["id"], second["id"])
                version = catalog.import_file(source, mission="kvmctf", title="Control matrix",
                                              purpose="Bounded event state check", runtime="aws",
                                              parent_id=first["id"], contract={
                                                  "required_capabilities": ["nested virtualization"],
                                                  "matched_controls": ["same event without the transition"],
                                                  "max_runtime_minutes": 5,
                                              })
                self.assertNotEqual(first["id"], version["id"])
                self.assertEqual(version["parent_id"], first["id"])
                self.assertEqual(first["review_state"], "reference_only")
                self.assertNotIn("source", first)
                self.assertEqual(catalog.rebuild_index(), 2)
                hits = catalog.search("nested VMX event", mission="kvmctf")
                self.assertEqual(hits[0]["id"], first["id"])
                self.assertNotIn("source", hits[0])
                self.assertEqual(catalog.search("nested VMX", mission="other"), [])
                self.assertIn(marker, catalog.get(first["id"], include_source=True)["source"])
            self.assertNotIn(marker.encode(), vault.read_bytes())
            self.assertNotIn(marker.encode(), (root / "workflow-vectors.sqlite3").read_bytes())

    def test_reject_symlink_bad_source_and_cross_mission_parent(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "base.py"
            source.write_text("x = 1\n", encoding="utf-8")
            link = root / "linked.py"
            link.symlink_to(source)
            with patch.object(secure_store, "_get_or_create_master_key", return_value=b"W" * 32):
                catalog = WorkflowCatalog(root / "vault.sqlite3")
                with self.assertRaises(ValueError):
                    catalog.import_file(link, mission="kvmctf", title="Link", purpose="Check",
                                        runtime="aws")
                first = catalog.import_file(source, mission="kvmctf", title="Base",
                                            purpose="Check", runtime="aws")
                source.write_text("def broken(:\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    catalog.import_file(source, mission="kvmctf", title="Bad",
                                        purpose="Check", runtime="aws")
                source.write_text("x = 2\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    catalog.import_file(source, mission="different", title="Other",
                                        purpose="Check", runtime="docker", parent_id=first["id"])

    def test_index_cannot_return_unvaulted_workflow(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "one.py"
            source.write_text("def xsave_state(): pass\n", encoding="utf-8")
            with patch.object(secure_store, "_get_or_create_master_key", return_value=b"W" * 32):
                catalog = WorkflowCatalog(root / "vault.sqlite3", root / "vectors.lancedb")
                record = catalog.import_file(source, mission="kvmctf", title="XSAVE",
                                             purpose="State", runtime="aws")
                catalog.rebuild_index()
                with catalog._vector_db() as db:
                    db.execute("INSERT INTO vectors(id,vector) VALUES(?,?)",
                               ("0" * 32, b"\x00" * (192 * 4)))
                hits = catalog.search("xsave", mission="kvmctf")
                self.assertEqual([item["id"] for item in hits], [record["id"]])


if __name__ == "__main__":
    unittest.main()
