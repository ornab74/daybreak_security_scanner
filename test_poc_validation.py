import tempfile
import unittest
import subprocess
from pathlib import Path

from poc_fleet import FleetConfig, FleetStore
from poc_validation import ValidationPlanner
from test_poc_fleet import candidate


class ValidationPlannerTests(unittest.TestCase):
    def test_related_instances_cluster_and_metrics_do_not_claim_confirmation(self):
        with tempfile.TemporaryDirectory() as directory:
            store = FleetStore(Path(directory) / "fleet.sqlite3")
            config = FleetConfig(
                models=("gpt-5.6-luna",), workers=2, duration_seconds=5, budget_usd=1,
                max_output_tokens=128, input_usd_per_million=1, output_usd_per_million=1,
                input_reserve_tokens=512, request_interval_seconds=.01,
            )
            campaign = store.create_campaign(config, jobs=2); store.start(campaign)
            for index in range(2):
                job = store.claim_job(campaign, str(index))
                document = candidate(
                    f"vmfail-{index}",
                    "nested VMX VM-entry failure retry preserves VMfail flags and instruction error state",
                )
                document["source_anchor"] = "arch/x86/kvm/vmx/nested.c nested_vmx_run"
                document["observable"] = "compare VMfail flags and instruction error across direct and retry paths"
                store.accept_candidate(campaign, job["id"], document, .99)
            store.auto_review_pending()
            planner = ValidationPlanner(store)
            metrics = planner.plan()
            self.assertEqual(metrics["approved_candidates"], 2)
            self.assertLessEqual(metrics["root_cause_clusters"], 2)
            self.assertEqual(metrics["confirmed_vulnerabilities"], 0)
            self.assertEqual(metrics["executed_cases"], 0)
            self.assertEqual(metrics["decisive_cases"], 0)
            self.assertEqual(metrics["invalid_candidates"], 0)
            self.assertEqual(metrics["validation_rate"], 0)
            with store.connect() as db:
                db.execute("UPDATE validation_cases SET state='harness_required'")
                db.commit()
            held = planner.metrics()
            self.assertEqual(held["in_progress_cases"], 0)
            self.assertEqual(held["awaiting_harness_cases"], held["root_cause_clusters"])

            source = Path(directory) / "linux"
            (source / "arch/x86/kvm/vmx").mkdir(parents=True)
            (source / "arch/x86/kvm/vmx/nested.c").write_text(
                "int nested_vmx_run(void) { return 0; }\n")
            subprocess.run(["git", "init", "-q", str(source)], check=True)
            subprocess.run(["git", "-C", str(source), "add", "."], check=True)
            subprocess.run([
                "git", "-C", str(source), "-c", "user.name=Test", "-c",
                "user.email=test@example.invalid", "commit", "-qm", "fixture"], check=True)
            binding = planner.bind_source(source, 2)
            self.assertGreaterEqual(binding["source_bound"], 1)
            case = planner.top_cases(1)[0]
            planner.record_runtime(
                case["id"], state="runtime_exploratory", disposition="deferred",
                method="non-target-control", evidence={"proves": "control executed"},
            )
            self.assertEqual(planner.metrics()["executed_cases"], 1)
            self.assertEqual(planner.metrics()["decisive_cases"], 0)
            self.assertEqual(planner.chainable_cases(), [])

    def test_priority_queue_lease_is_exclusive_resumable_and_audited(self):
        with tempfile.TemporaryDirectory() as directory:
            store = FleetStore(Path(directory) / "fleet.sqlite3")
            config = FleetConfig(
                models=("gpt-5.6-luna",), workers=2, duration_seconds=5,
                budget_usd=1, max_output_tokens=128, input_usd_per_million=1,
                output_usd_per_million=1, input_reserve_tokens=512,
                request_interval_seconds=.01,
            )
            campaign = store.create_campaign(config, jobs=2)
            store.start(campaign)
            for index in range(2):
                job = store.claim_job(campaign, str(index))
                document = candidate(
                    f"queue-{index}",
                    f"distinct queue mechanism {index} with independent control {index}",
                )
                accepted, candidate_id, _score = store.accept_candidate(
                    campaign, job["id"], document, .9999,
                )
                self.assertTrue(accepted)
                store.review(candidate_id, True)
            planner = ValidationPlanner(store)
            planner.plan()
            first = planner.claim_next("direct-manager", lease_seconds=60)
            second = planner.claim_next("other-manager", lease_seconds=60)
            self.assertIsNotNone(first)
            self.assertIsNotNone(second)
            self.assertNotEqual(first["id"], second["id"])
            planner.queue_event(
                first["id"], "direct-manager", phase="local_compile",
                kind="started", detail="building bounded harness",
            )
            with self.assertRaises(PermissionError):
                planner.queue_event(
                    first["id"], "wrong-owner", phase="aws",
                    kind="started",
                )
            planner.release_claim(first["id"], "direct-manager", detail="checkpoint")
            resumed = planner.claim_next("direct-manager", lease_seconds=60)
            self.assertEqual(resumed["id"], first["id"])
            snapshot = planner.queue_snapshot()
            self.assertEqual(len(snapshot["active"]), 2)
            self.assertTrue(any(event["kind"] == "released" for event in snapshot["events"]))


if __name__ == "__main__":
    unittest.main()
