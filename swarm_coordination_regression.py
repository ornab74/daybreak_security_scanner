"""Public offline coordination regressions with synthetic records only."""
import concurrent.futures
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from swarm_runtime import SwarmRuntime
from swarm_memory import SharedAgentMemory
from agent_context import codex_exec_command
from orchestra_swarm import branch_descriptor


class CoordinationTests(unittest.TestCase):
    def test_only_one_campaign_can_run_and_history_survives_reopening(self):
        from poc_fleet import FleetConfig, FleetStore
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'poc-fleet.sqlite3'
            store = FleetStore(path)
            config = FleetConfig(models=('offline-test',), billing_mode='codex_plan', workers=77).validate()
            first = store.create_campaign(config, jobs=77)
            second = store.create_campaign(config, jobs=77)
            store.start(first)
            with self.assertRaises(ValueError):
                store.start(second)
            reopened = FleetStore(path)
            self.assertEqual(reopened.latest_campaign()['id'], first)
            self.assertEqual(reopened.latest_campaign()['jobs'], {'queued': 77})
    def test_dynamic_task_prompts_do_not_retain_the_previous_mission(self):
        from fleet_repository import review_prompt, assignments
        task_a = {'label': 'Parser project', 'objective': 'Review parser access boundaries',
                  'repository_path': '/repo/parser', 'severity_filter': ['high', 'critical']}
        task_b = {'label': 'Storage project', 'objective': 'Review storage permissions',
                  'repository_path': '/repo/storage', 'severity_filter': ['high', 'critical']}
        prompt_a = review_prompt(task_a, 0, 77, [], {'starting_paths': ['src/parser.rs']})
        prompt_b = review_prompt(task_b, 1, 77, [], {'starting_paths': ['service/store.py']})
        self.assertIn('parser access boundaries', prompt_a)
        self.assertIn('src/parser.rs', prompt_a)
        self.assertIn('storage permissions', prompt_b)
        self.assertNotIn('/repo/parser', prompt_b)
        self.assertNotIn('KVM', prompt_b)
        self.assertNotIn('GitLab', prompt_b)
        with patch('fleet_repository.subprocess.check_output', return_value=
                   b'backend/a.py\0frontend/b.ts\0tests/fixture.py\0vendor/third.py\0'):
            parts = assignments('/repo/storage', 77)
        self.assertEqual(len(parts), 77)
        paths = [path for part in parts for path in part['starting_paths']]
        self.assertEqual(set(paths), {'backend/a.py', 'frontend/b.ts'})

    def test_frozen_task_snapshot_and_honest_no_finding(self):
        from poc_fleet import FleetConfig, FleetStore, FleetRunner
        from dataclasses import replace
        class OfflineProvider:
            def generate(self, **kwargs):
                self.last_prompt = kwargs['prompt']
                return {'status': 'no_finding', 'summary': 'Checked synthetic access controls.'}, 1, 1
        with tempfile.TemporaryDirectory() as directory:
            store = FleetStore(Path(directory) / 'poc-fleet.sqlite3')
            config = FleetConfig(models=('offline-test',), workers=77, duration_seconds=30,
                                 billing_mode='codex_plan', task_label='Task A',
                                 task_objective='Review Task A permissions', request_interval_seconds=0.01).validate()
            campaign = store.create_campaign(config, jobs=77)
            changed_ui = replace(config, task_label='Task B', task_objective='New GUI task')
            self.assertEqual(store.campaign_config(campaign).task_label, 'Task A')
            self.assertEqual(changed_ui.task_label, 'Task B')
            provider = OfflineProvider()
            with patch.object(store, 'claim_job', wraps=store.claim_job) as claim:
                result = FleetRunner(store, provider, parallelism=4).run(campaign, config)
            self.assertTrue(all(call.kwargs['lease_seconds'] > config.duration_seconds for call in claim.call_args_list))
            self.assertIn('Review Task A permissions', provider.last_prompt)
            self.assertNotIn('New GUI task', provider.last_prompt)
            self.assertEqual(result['job_counts'], {'no_finding': 77})
            self.assertEqual(result['candidate_count'], 0)
            self.assertFalse(result['api_cost_estimate_available'])
            with self.assertRaises(ValueError):
                replace(config, billing_mode='api').validate()

    def test_repository_anchor_rejects_missing_lines_and_outside_paths(self):
        from fleet_repository import validate_candidate
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'repo'; root.mkdir()
            (root / 'source.py').write_text('allowed = True\n')
            (root.parent / 'outside.py').write_text('outside\n')
            candidate = {'severity': 'high', 'evidence': 'Synthetic source evidence', 'source_anchor': 'source.py:1'}
            validate_candidate(root, candidate)
            for anchor in ('source.py:2', '../outside.py:1', 'missing.py:1'):
                with self.assertRaises((ValueError, OSError)):
                    validate_candidate(root, {**candidate, 'source_anchor': anchor})

    def test_gitlab_repository_intake_preserves_pending_scope(self):
        from bounty_workspace import BountyStore
        with tempfile.TemporaryDirectory() as directory:
            store = BountyStore(Path(directory))
            for repository in ('https://gitlab.com/gitlab-org/gitlab',
                               'https://gitlab.com/group/subgroup/project',
                               'https://github.com/owner/project'):
                engagement = store.add_repository_engagement(
                    platform='HackerOne', program='Synthetic program',
                    repository_url=repository, rules_url='https://hackerone.com/synthetic')
                self.assertEqual(store.get('engagements', engagement)['status'],
                                 'scope_verification_pending')
                scope = next(row for row in store.list('scopes')
                             if row['engagement_id'] == engagement)
                self.assertEqual(scope['asset'], repository)
                self.assertIsNone(scope['bounty_eligible'])
            for repository in ('http://gitlab.com/group/project',
                               'https://gitlab.com.evil.test/group/project',
                               'https://user@gitlab.com/group/project',
                               'https://gitlab.com:8443/group/project'):
                with self.assertRaises(ValueError):
                    store.add_repository_engagement(
                        platform='HackerOne', program='Synthetic program',
                        repository_url=repository, rules_url='https://hackerone.com/synthetic')

    def test_runner_uses_shared_memory_without_provider_network(self):
        from poc_fleet import FleetConfig, FleetStore, FleetRunner, REQUIRED_FIELDS
        class OfflineProvider:
            def generate(self, **kwargs):
                return {key: 'Synthetic documentation example ' + key for key in REQUIRED_FIELDS}, 1, 1
        with tempfile.TemporaryDirectory() as directory:
            store = FleetStore(Path(directory) / 'poc-fleet.sqlite3')
            config = FleetConfig(models=('offline-test',), workers=128, duration_seconds=5,
                                 input_usd_per_million=1, output_usd_per_million=1,
                                 request_interval_seconds=0.01).validate()
            campaign = store.create_campaign(config, jobs=8)
            with patch.object(FleetRunner, 'prompt', return_value='Synthetic documentation review'):
                result = FleetRunner(store, OfflineProvider(), parallelism=4).run(campaign, config)
            self.assertEqual(result['workers'], 128)
            self.assertEqual(result['parallelism'], 4)
            self.assertEqual(result['memory_errors'], 0)
            self.assertEqual(result['candidate_count'], 1)
            self.assertEqual(result['stop_reason'], 'jobs exhausted')
            memory = SharedAgentMemory(Path(directory), campaign)
            self.assertEqual(memory.table.count_rows(), 1)

    def test_capacity_and_admission(self):
        settings = SwarmRuntime().validate()
        self.assertEqual(settings.workers, 128)
        self.assertTrue(1 <= settings.admitted_parallelism() <= 128)
        self.assertEqual(SwarmRuntime(adaptive=False).admitted_parallelism(), 128)
        for settings in (SwarmRuntime(workers=129), SwarmRuntime(parallelism=0),
                         SwarmRuntime(workers=16, parallelism=32)):
            with self.assertRaises(ValueError):
                settings.validate()

    def test_no_recursive_fleet(self):
        command = codex_exec_command('codex', allow_subagents=False)
        self.assertIn('agents.enabled=false', command)
        self.assertIn('features.multi_agent_v2=false', command)
        self.assertEqual(command[-1], '-')

    def test_topology(self):
        branches = [branch_descriptor(i, 128) for i in range(128)]
        self.assertEqual(len({b['branch_id'] for b in branches}), 128)
        self.assertEqual(len({b['cell'] for b in branches}), 8)

    def test_77_worker_topology_repeats_without_branch_collisions(self):
        first_wave = [branch_descriptor(i, 77) for i in range(77)]
        self.assertEqual(len({b['branch_id'] for b in first_wave}), 77)
        self.assertEqual(len({b['cell'] for b in first_wave}), 5)
        for i in range(400):
            self.assertEqual(branch_descriptor(i, 77), first_wave[i % 77])

    def test_77_worker_offline_campaign_and_recoverable_worker_error(self):
        from poc_fleet import FleetConfig, FleetStore, FleetRunner, REQUIRED_FIELDS
        import threading

        class OfflineProvider:
            def __init__(self):
                self.calls = 0
                self.lock = threading.Lock()

            def generate(self, **kwargs):
                with self.lock:
                    self.calls += 1
                    call = self.calls
                if call == 1:
                    raise ValueError('synthetic recoverable worker failure')
                return {key: 'Synthetic documentation example ' + key for key in REQUIRED_FIELDS}, 1, 1

        with tempfile.TemporaryDirectory() as directory:
            store = FleetStore(Path(directory) / 'poc-fleet.sqlite3')
            config = FleetConfig(models=('offline-test',), workers=77, duration_seconds=120,
                                 input_usd_per_million=1, output_usd_per_million=1,
                                 request_interval_seconds=0.01).validate()
            campaign = store.create_campaign(config, jobs=77)
            provider = OfflineProvider()
            events = []
            with patch.object(FleetRunner, 'prompt', return_value='Synthetic documentation review'):
                result = FleetRunner(store, provider, parallelism=4,
                                     emit=lambda job, kind, delta: events.append(kind)).run(campaign, config)
            self.assertEqual(provider.calls, 77)
            self.assertEqual(result['workers'], 77)
            self.assertEqual(result['parallelism'], 4)
            self.assertEqual(result['candidate_count'], 1)
            self.assertEqual(result['memory_errors'], 0)
            self.assertEqual(events.count('duplicate'), 75)
            self.assertEqual(events.count('worker_error'), 1)
            self.assertNotIn('error', events)
            self.assertEqual(result['stop_reason'], 'jobs exhausted')

    def test_budget_refusal_before_first_request_reports_budget_ceiling(self):
        from poc_fleet import FleetConfig, FleetStore, FleetRunner
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as directory:
            store = FleetStore(Path(directory) / 'poc-fleet.sqlite3')
            config = FleetConfig(models=('offline-test',), workers=1, duration_seconds=5,
                                 budget_usd=0.001, input_usd_per_million=1,
                                 output_usd_per_million=1).validate()
            campaign = store.create_campaign(config, jobs=1)
            provider = Mock()
            with patch.object(FleetRunner, 'prompt', return_value='Synthetic documentation review'):
                result = FleetRunner(store, provider, parallelism=1).run(campaign, config)
            provider.generate.assert_not_called()
            self.assertEqual(result['reserved_usd_upper_bound'], 0)
            self.assertEqual(result['stop_reason'], 'budget ceiling')

    def test_concurrent_memory_isolation_recovery_and_storage(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            memory = SharedAgentMemory(path, 'offline-test')
            secret_marker = 'PRIVATE_SYNTHETIC_RECORD_9f7b'
            def publish(i):
                memory.publish(str(i), f'{secret_marker} documentation review {i}',
                               cell=i // 16 + 1, role=f'role-{i % 8}')
            with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
                list(pool.map(publish, range(128)))
            self.assertEqual(memory.table.count_rows(), 128)
            self.assertEqual(set(memory.table.schema.names), {'id', 'vector'})
            rows = memory.retrieve('documentation review', cell=1, limit=4)
            self.assertEqual(len(rows), 4)
            self.assertTrue(all(row['cell'] != 1 for row in rows))
            self.assertEqual(len({row['role'] for row in rows}), 4)
            memory.publish('0', 'Updated synthetic review', cell=1, role='updated')
            self.assertEqual(memory.table.count_rows(), 128)
            restored = SharedAgentMemory(path, 'offline-test')
            self.assertEqual(restored.table.count_rows(), 128)
            other = SharedAgentMemory(path, 'different-campaign')
            self.assertEqual(other.retrieve('review', cell=1), [])
            for file in path.rglob('*'):
                if file.is_file():
                    self.assertNotIn(secret_marker.encode(), file.read_bytes())


if __name__ == '__main__':
    unittest.main()
