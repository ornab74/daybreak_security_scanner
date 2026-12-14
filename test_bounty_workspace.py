import json
import tempfile
import unittest
from pathlib import Path

from bounty_workspace import BountyStore, INTEGRATIONS, VECTOR_DIM, chroma, embed
from bounty_dashboard import hackerone_scope_flags


class BountyWorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = BountyStore(Path(self.temp.name))

    def tearDown(self):
        self.temp.cleanup()

    def test_shared_store_builds_retrievable_context(self):
        engagement = self.store.add_engagement("HackerOne", "Example", handle="example")
        self.store.add_scope(engagement, "domain", "example.com", notes="authorized passive testing")
        self.store.add_run("Header review", engagement_id=engagement, target="example.com", engine="Daybreak")
        self.store.add_report("Cache report", engagement_id=engagement, platform="HackerOne",
                              severity="Medium", body="Cache boundary reproduction")
        stats = self.store.stats()
        self.assertEqual((stats["engagements"], stats["scopes"], stats["runs"], stats["reports"]), (1, 1, 1, 1))
        pack = self.store.context_pack("authorized scope cache report", limit=4, char_budget=1000)
        self.assertLessEqual(pack["characters"], 1000)
        self.assertTrue(any(entry["kind"] == "scope" for entry in pack["entries"]))
        self.assertIn("untrusted context", pack["note"])

    def test_platform_sync_is_idempotent(self):
        snapshot = {"platforms": {
            "hackerone": {"programs": [{"id": "1", "handle": "alpha", "name": "Alpha"}],
                          "reports": [{"id": "10", "title": "H1 report", "state": "triaged", "severity": "high"}]},
            "bugcrowd": {"submissions": [{"id": "20", "title": "BC report", "state": "open"}]},
        }}
        self.store.ingest_platform_snapshot(snapshot)
        self.store.ingest_platform_snapshot(snapshot)
        self.assertEqual(len(self.store.list("engagements")), 1)
        self.assertEqual(len(self.store.list("reports")), 2)

    def test_atlas_bridge_and_private_library(self):
        report = self.store.add_report("Draft", platform="Bugcrowd", severity="Low", body="Evidence")
        atlas = self.store.atlas_report(report)
        row = json.loads(atlas.read_text())[0]
        self.assertEqual(row["sourceId"], report)
        destination = Path(self.temp.name) / "library.json"
        self.store.export_library(destination)
        self.assertEqual(destination.stat().st_mode & 0o777, 0o600)

    def test_memory_primitives_and_integration_catalog(self):
        self.assertEqual(len(embed("same input")), VECTOR_DIM)
        self.assertEqual(embed("same input"), embed("same input"))
        self.assertEqual(chroma("same input"), chroma("same input"))
        self.assertGreaterEqual(len(INTEGRATIONS), 20)
        self.assertTrue({"hackerone", "bugcrowd", "sarif", "openai"}.issubset({row["id"] for row in INTEGRATIONS}))

    def test_hybrid_memory_is_deduplicated_diverse_and_tracks_use(self):
        self.store.remember("decision", "v6", "Vector six decision",
                            "KVMCTF active vector requires a matched control", ["kvmctf", "decision"])
        self.store.remember("duplicate", "v6-copy", "Vector six decision",
                            "KVMCTF active vector requires a matched control", ["kvmctf", "decision"])
        self.store.remember("scope", "google", "Authorized KVM scope",
                            "Google KVMCTF authorized scope and stop conditions", ["scope"])
        self.store.remember("run", "receipt", "Runtime receipt",
                            "KVMCTF evidence next check and cleanup receipt", ["evidence"])
        overview = self.store.memory_overview()
        self.assertTrue(overview["fts"])
        self.assertEqual(overview["cards"], 4)
        pack = self.store.context_pack("KVMCTF active vector evidence decision", limit=4)
        self.assertEqual(pack["schema"], "daybreak.bounty-context.v3")
        self.assertTrue(pack["retrieval"]["deduplicated"])
        self.assertEqual(len({entry["title"] for entry in pack["entries"]}), len(pack["entries"]))
        self.assertGreaterEqual(len({entry["kind"] for entry in pack["entries"]}), 2)
        used = [row for row in self.store.list("memories") if row["access_count"]]
        self.assertTrue(used)
        self.assertTrue(all("signals" in entry and entry["ref_id"] for entry in pack["entries"]))
        self.assertTrue(all(entry["chroma_profile"]["code"].startswith("C1:") for entry in pack["entries"]))
        self.assertLessEqual(pack["token_plan"]["packed_estimate"], pack["token_plan"]["full_text_estimate"])
        delta = self.store.context_pack(
            "KVMCTF active vector evidence decision",
            known_versions=pack["delta"]["return_versions"],
        )
        self.assertGreater(delta["delta"]["skipped_unchanged"], 0)
        expanded = self.store.expand_memory(pack["entries"][0]["citation"], char_budget=300)
        self.assertEqual(expanded["version"], pack["entries"][0]["version"])

    def test_hackerone_submission_scope_fails_closed(self):
        self.assertEqual(
            hackerone_scope_flags({"eligible_for_submission": False, "eligible_for_bounty": True}),
            (False, True),
        )
        self.assertEqual(
            hackerone_scope_flags({"eligible_for_submission": True, "eligible_for_bounty": False}),
            (True, False),
        )
        self.assertEqual(hackerone_scope_flags({}), (False, None))
        engagement = self.store.add_engagement("HackerOne", "Example")
        scope = self.store.add_scope(engagement, "domain", "example.com", in_scope=False, bounty_eligible=True)
        row = self.store.get("scopes", scope)
        self.assertEqual((row["in_scope"], row["bounty_eligible"]), (0, 1))


if __name__ == "__main__":
    unittest.main()
