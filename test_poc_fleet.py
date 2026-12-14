import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path

from poc_fleet import (CodexCLIProvider, FleetConfig, FleetRunner, FleetStore,
                       FleetSupervisor, candidate_review, fingerprint)


def candidate(name="alpha", mechanism="nested VMX recovery path"):
    return {
        "title": f"Candidate {name}",
        "mechanism": mechanism,
        "source_anchor": f"arch/x86/kvm/vmx/{name}.c",
        "guest_trigger": f"bounded guest ioctl sequence {name}",
        "observable": f"counter delta {name}",
        "negative_control": f"same sequence without {name}",
        "stop_condition": "stop on first kernel warning or 5 seconds",
        "novelty_key": name,
    }


class FakeProvider:
    def __init__(self, *, duplicate=False, delay=0):
        self.duplicate, self.delay = duplicate, delay
        self.lock = threading.Lock()
        self.calls = 0

    def generate(self, *, model, prompt, max_output_tokens, emit):
        with self.lock:
            self.calls += 1
            number = self.calls
        if self.delay:
            time.sleep(self.delay)
        document = candidate("same" if self.duplicate else f"lane-{number}")
        raw = json.dumps(document)
        emit(raw[:20]); emit(raw[20:])
        return document, len(prompt) // 4, len(raw) // 4


class POCFleetTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = FleetStore(Path(self.temp.name) / "fleet.sqlite3")

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def config(**values):
        base = dict(
            models=("gpt-5.6-luna",), workers=4, duration_seconds=5,
            budget_usd=1.0, max_output_tokens=128,
            input_usd_per_million=1.0, output_usd_per_million=1.0,
            request_interval_seconds=.01,
        )
        base.update(values)
        return FleetConfig(**base)

    def test_configuration_fails_closed_without_verified_prices(self):
        with self.assertRaisesRegex(ValueError, "prices"):
            FleetConfig(models=("gpt-5.6-luna",)).validate()
        with self.assertRaisesRegex(ValueError, "Workers"):
            self.config(workers=41).validate()
        with self.assertRaisesRegex(ValueError, "at most"):
            self.config(budget_usd=20.01).validate()
        with self.assertRaisesRegex(ValueError, "Daybreak Blue"):
            self.config(cyber_access_program="standard").validate()

    def test_leases_are_atomic_and_expired_lease_is_recoverable(self):
        campaign = self.store.create_campaign(self.config(workers=2), jobs=2)
        self.store.start(campaign)
        first = self.store.claim_job(campaign, "one", lease_seconds=0)
        recovered = self.store.claim_job(campaign, "two")
        self.assertEqual(first["id"], recovered["id"])
        with self.store.connect() as db:
            row = db.execute("SELECT attempts,lease_owner FROM jobs WHERE id=?", (first["id"],)).fetchone()
        self.assertEqual(row["attempts"], 2)
        self.assertEqual(row["lease_owner"], "two")

    def test_exact_and_vector_duplicates_are_rejected_transactionally(self):
        campaign = self.store.create_campaign(self.config(workers=2), jobs=2)
        self.store.start(campaign)
        first = self.store.claim_job(campaign, "one")
        second = self.store.claim_job(campaign, "two")
        accepted, candidate_id, _ = self.store.accept_candidate(campaign, first["id"], candidate(), .88)
        duplicate, matched, score = self.store.accept_candidate(campaign, second["id"], candidate(), .88)
        self.assertTrue(accepted)
        self.assertFalse(duplicate)
        self.assertEqual(matched, candidate_id)
        self.assertEqual(score, 1.0)
        self.assertEqual(len(self.store.candidates(campaign)), 1)

    def test_streams_persist_and_forty_worker_bound_is_enforced(self):
        config = self.config(workers=8, budget_usd=2.0)
        campaign = self.store.create_campaign(config, jobs=16)
        events = []
        result = FleetRunner(self.store, FakeProvider(),
                             emit=lambda job, kind, delta: events.append((job, kind, delta))).run(campaign, config)
        self.assertEqual(result["workers"], 8)
        self.assertGreater(result["candidate_count"], 1)
        self.assertTrue(result["generation_only"])
        with self.store.connect() as db:
            count = db.execute("SELECT COUNT(*) FROM stream_events").fetchone()[0]
        self.assertGreaterEqual(count, result["candidate_count"] * 2)
        self.assertTrue(any(kind == "accepted" for _, kind, _ in events))

    def test_logical_lanes_can_use_a_smaller_process_pool(self):
        config = self.config(workers=40, budget_usd=2.0)
        campaign = self.store.create_campaign(config, jobs=40)
        result = FleetRunner(self.store, FakeProvider(delay=.001), parallelism=8).run(
            campaign, config)
        self.assertEqual(result["workers"], 40)
        self.assertEqual(result["parallelism"], 8)
        self.assertGreater(result["candidate_count"], 8)

    def test_activity_survives_controller_reconnect(self):
        config = self.config(workers=1)
        campaign = self.store.create_campaign(config, jobs=1)
        self.store.start(campaign)
        job = self.store.claim_job(campaign, "one")
        self.store.append_event(campaign, job["id"], 1, "token", "live tail")
        rows = self.store.activity(campaign)
        self.assertEqual(rows[0]["delta"], "live tail")
        self.assertEqual(rows[0]["state"], "leased")
        self.assertEqual(self.store.summary()["total"], 0)

    def test_stop_and_rate_limit_cooldown_block_new_leases(self):
        config = self.config(workers=1)
        campaign = self.store.create_campaign(config, jobs=2)
        self.store.start(campaign)
        self.store.request_stop("operator")
        self.assertIsNone(self.store.claim_job(campaign, "blocked"))
        self.store.clear_stop()
        self.assertIsNotNone(self.store.claim_job(campaign, "allowed"))
        cooldown = self.store.record_rate_limit("429")
        self.assertEqual(cooldown["cooldown_seconds"], 300)
        self.assertIsNone(self.store.claim_job(campaign, "cooldown"))

    def test_budget_reservation_stops_before_overspend(self):
        config = self.config(
            workers=4, budget_usd=.001, max_output_tokens=128,
            input_usd_per_million=1.0, output_usd_per_million=5.0,
        )
        campaign = self.store.create_campaign(config, jobs=100)
        provider = FakeProvider()
        result = FleetRunner(self.store, provider).run(campaign, config)
        self.assertLessEqual(result["reserved_usd_upper_bound"], config.budget_usd)
        self.assertLess(provider.calls, 100)

    def test_supervisor_is_resumable_and_globally_budgeted(self):
        config = self.config(workers=8, budget_usd=.2, input_reserve_tokens=512)
        result = FleetSupervisor(self.store, FakeProvider(), parallelism=4).run(
            config, target_unique=100, batch_jobs=100, max_campaigns=2,
            total_budget_usd=.3, auto_review=True)
        self.assertGreater(result["new_unique"], 0)
        self.assertLessEqual(result["reserved_usd_upper_bound"], .3)
        self.assertTrue(result["generation_only"])
        self.assertEqual(self.store.summary()["pending"], 0)

    def test_validation_claim_requires_individual_approval_and_is_single_use(self):
        campaign = self.store.create_campaign(self.config(workers=1), jobs=1)
        self.store.start(campaign)
        job = self.store.claim_job(campaign, "one")
        _, candidate_id, _ = self.store.accept_candidate(campaign, job["id"], candidate(), .88)
        with self.assertRaises(PermissionError):
            self.store.claim_for_validation(candidate_id)
        self.store.vote(candidate_id, 1)
        self.store.review(candidate_id, True)
        claimed = self.store.claim_for_validation(candidate_id)
        self.assertEqual(claimed["id"], candidate_id)
        with self.assertRaises(PermissionError):
            self.store.claim_for_validation(candidate_id)

    def test_fingerprint_ignores_title_wording(self):
        left, right = candidate(), candidate()
        right["title"] = "Completely different prose"
        self.assertEqual(fingerprint(left), fingerprint(right))

    def test_fail_closed_auto_review_separates_rating_from_execution(self):
        good = candidate(mechanism="nested VMX recovery path with bounded state transition accounting")
        self.assertTrue(candidate_review(good)["approved"])
        bad = candidate()
        bad["stop_condition"] = "keep running"
        bad["mechanism"] = "guaranteed escape"
        review = candidate_review(bad)
        self.assertFalse(review["approved"])
        self.assertEqual(review["rating"], -1)

        campaign = self.store.create_campaign(self.config(workers=1), jobs=1)
        self.store.start(campaign)
        job = self.store.claim_job(campaign, "one")
        self.store.accept_candidate(campaign, job["id"], good, .88)
        result = self.store.auto_review_pending()
        self.assertEqual(result, {"reviewed": 1, "approved": 1, "rejected": 0})

    def test_codex_cli_provider_uses_jsonl_without_shell_or_api_key(self):
        executable = Path(self.temp.name) / "codex-fake"
        document = json.dumps(candidate("cli"))
        executable.write_text(
            "#!/usr/bin/env python3\n"
            "import json,sys\n"
            "assert '--cyber-access-program' in sys.argv and 'daybreak_blue' in sys.argv\n"
            "prompt=sys.stdin.read()\n"
            f"print(json.dumps({{'type':'item.completed','item':{{'type':'agent_message','text':{document!r}}}}}))\n"
            "print(json.dumps({'type':'turn.completed','usage':{'input_tokens':12,'output_tokens':34}}))\n"
        )
        os.chmod(executable, 0o700)
        provider = CodexCLIProvider(executable=str(executable), cwd=Path(self.temp.name))
        deltas = []
        result, input_tokens, output_tokens = provider.generate(
            model="gpt-5.6-luna", prompt="bounded", max_output_tokens=128, emit=deltas.append)
        self.assertEqual(result["novelty_key"], "cli")
        self.assertEqual((input_tokens, output_tokens), (12, 34))
        self.assertEqual(len(deltas), 1)


if __name__ == "__main__":
    unittest.main()
