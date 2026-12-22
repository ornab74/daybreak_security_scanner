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
import os
import subprocess
import json


def source_fixture(directory):
    root = Path(directory) / 'source'
    root.mkdir()
    env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_CONFIG')}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1')
    def git(*args):
        return subprocess.check_output(['git', '-c', 'core.hooksPath=' + os.devnull,
            '-c', 'user.name=Synthetic Test', '-c', 'user.email=synthetic@example.invalid',
            '-c', 'commit.gpgsign=false', '-C', str(root), *args], env=env, stderr=subprocess.DEVNULL)
    git('init', '--template=')
    for relative in ('api/route.py', 'service/worker.py', 'service/guard.py'):
        path = root / relative
        path.parent.mkdir(exist_ok=True)
        path.write_text('allowed = True\n')
    git('add', '.')
    git('commit', '-m', 'Synthetic source fixture')
    return root, git


class CoordinationTests(unittest.TestCase):
    def test_balanced_assignments_cover_all_paths_without_repetition(self):
        from fleet_repository import assignments
        paths = [f'api/route_{index}.py' for index in range(137)] + [f'service/worker_{index}.py' for index in range(48)]
        parts = assignments('/unused', 77, paths=paths)
        assigned = [path for part in parts for path in part['starting_paths']]
        self.assertEqual(set(assigned), set(paths))
        self.assertEqual(len(assigned), len(paths))
        self.assertTrue(all(part['starting_paths'] for part in parts))
        self.assertLessEqual(max(len(p['starting_paths']) for p in parts)-min(len(p['starting_paths']) for p in parts), 3)
        filtered = assignments('/unused', 3, paths=paths, scopes=('api',))
        self.assertTrue(all(path.startswith('api/') for part in filtered for path in part['starting_paths']))
        self.assertEqual(parts, assignments('/unused', 77, paths=paths))
        self.assertNotEqual(parts, assignments('/unused', 77, paths=paths, seed=1))

    def test_scope_and_source_revision_checks(self):
        from fleet_review import normalize_scope, tracked_sources, source_identity, assert_source, SourceChanged
        with tempfile.TemporaryDirectory() as directory:
            root, git = source_fixture(directory)
            self.assertEqual(normalize_scope(root, ('api',)), ('api',))
            self.assertEqual(tracked_sources(root, ('api',)), ['api/route.py'])
            for scope in ('../outside', '/etc', '.git'):
                with self.assertRaises((ValueError, OSError)):
                    normalize_scope(root, (scope,))
            with self.assertRaises(ValueError):
                tracked_sources(root, ('missing',))
            expected = source_identity(root)
            (root / 'api/route.py').write_text('allowed = False\n')
            with self.assertRaises(SourceChanged):
                assert_source(root, expected)
            git('add', '.')
            git('commit', '-m', 'Changed synthetic source')
            with self.assertRaises(SourceChanged):
                assert_source(root, expected)

    def test_conservative_read_observations_exclude_patterns_and_external_paths(self):
        from fleet_review import read_paths
        with tempfile.TemporaryDirectory() as directory:
            root, git = source_fixture(directory)
            self.assertEqual(read_paths("sed -n '1,4p' api/route.py", root), ['api/route.py'])
            self.assertEqual(read_paths("/bin/bash -lc 'cat service/guard.py'", root), ['service/guard.py'])
            self.assertEqual(read_paths('rg -n allowed api/route.py', root), ['api/route.py'])
            self.assertEqual(read_paths('rg -n api/route.py', root), [])
            self.assertEqual(read_paths('rg --files api', root), [])
            self.assertEqual(read_paths('rg -g api/route.py allowed .', root), [])
            self.assertEqual(read_paths('cat /etc/passwd', root), [])
            self.assertEqual(read_paths('cat api/route.py ; false', root), [])
            self.assertEqual(read_paths('cat api/route.py;true', root), [])
            self.assertEqual(read_paths(f'cd {root} && cat api/route.py', root), ['api/route.py'])
            self.assertEqual(read_paths('cd . && cat api/route.py', root), ['api/route.py'])
            self.assertEqual(read_paths('cat --help api/route.py', root), [])
            self.assertEqual(read_paths('cat # api/route.py', root), [])
            self.assertEqual(read_paths(f'cd / && cat {root}/api/route.py', root), [])
            self.assertEqual(read_paths(f'cd {root} && cat api/route.py && true', root), [])
            self.assertEqual(read_paths('python3 -c "print(1)"', root), [])

    def test_gap_planner_separates_reported_observed_and_outside_paths(self):
        from fleet_review import coverage_gaps
        manifest = {'eligible_paths': ['api/a.py', 'api/b.py', 'service/c.py', '../outside.py', '/absolute.py']}
        records = [{'reported_paths': ['api/a.py', 'outside/extra.py'],
                    'observed_paths': ['api/b.py'], 'unresolved_questions': ['Check caller', 'Check caller']},
                   {'reported_paths': ['api/a.py'], 'observed_paths': [], 'unresolved_questions': 'bad shape'}]
        gaps = coverage_gaps(manifest, records)
        self.assertEqual(gaps['eligible'], 3)
        self.assertEqual(gaps['reported_eligible'], 1)
        self.assertEqual(gaps['observed_eligible'], 1)
        self.assertEqual(gaps['paths_without_report'], ['api/b.py', 'service/c.py'])
        self.assertEqual(gaps['paths_without_observation'], ['api/a.py', 'service/c.py'])
        self.assertEqual(gaps['unresolved_questions'], ['Check caller'])
        self.assertEqual(sum(row['eligible'] for row in gaps['directories']), 3)

    def test_followup_requires_same_clean_revision_and_missing_report(self):
        from fleet_review import coverage_gaps, prepare_followup, source_identity, SourceChanged
        with tempfile.TemporaryDirectory() as directory:
            root, _ = source_fixture(directory)
            manifest = {'task': {'repository_path': str(root), 'revision': source_identity(root)},
                        'eligible_paths': ['api/route.py', 'service/guard.py']}
            records = [{'reported_paths': ['api/route.py']}]
            plan = prepare_followup(manifest, records, root, 'service', 7)
            self.assertEqual(plan['source_scopes'], ('service',))
            self.assertEqual(plan['assignment_seed'], 8)
            self.assertIn('service/guard.py', plan['objective'])
            with self.assertRaises(ValueError):
                prepare_followup(manifest, records, root, 'api', 7)
            with self.assertRaises(ValueError):
                prepare_followup(manifest, records, Path(directory), 'service', 7)
            (root / 'service/guard.py').write_text('changed = True\n')
            with self.assertRaises(SourceChanged):
                prepare_followup(manifest, records, root, 'service', 7)

    def test_review_ledger_keeps_private_text_out_of_plaintext_index(self):
        from fleet_review import ReviewLedger
        with tempfile.TemporaryDirectory() as directory:
            marker = 'SYNTHETIC_REVIEW_CONTENT_f83d'
            ledger = ReviewLedger(Path(directory), 'synthetic-review')
            ledger.save_manifest({'eligible_paths': ['source.py']})
            ledger.save('job', {'status': 'no_finding', 'summary': marker,
                               'observed_paths': ['source.py'], 'reported_paths': ['source.py']})
            self.assertEqual(ledger.manifest()['eligible_paths'], ['source.py'])
            self.assertEqual(ledger.summary(['source.py'])['observed_eligible_paths'], 1)
            self.assertEqual(ledger.records()[0]['summary'], marker)
            for path in Path(directory).rglob('*'):
                if path.is_file(): self.assertNotIn(marker.encode(), path.read_bytes())

    def test_repository_review_records_actual_and_reported_paths_separately(self):
        from poc_fleet import FleetConfig, FleetRunner, FleetStore
        from fleet_review import ReviewLedger
        class OfflineProvider:
            def generate(self, **kwargs):
                kwargs['observe']({'command': 'cat api/route.py', 'exit_code': 0})
                return {'status': 'no_finding', 'summary': 'Synthetic control checked',
                        'reviewed_paths': ['service/guard.py']}, 12, 7
        with tempfile.TemporaryDirectory() as directory:
            root, git = source_fixture(directory)
            store = FleetStore(Path(directory) / 'fleet.sqlite3')
            config = FleetConfig(models=('offline-test',), workers=1, duration_seconds=30,
                repository_path=str(root), billing_mode='codex_plan', task_objective='Review synthetic code').validate()
            campaign = store.create_campaign(config, jobs=1)
            result = FleetRunner(store, OfflineProvider(), parallelism=1).run(campaign, config)
            self.assertEqual(result['job_counts'], {'no_finding': 1})
            record = ReviewLedger(Path(directory), campaign).records()[0]
            self.assertEqual(record['observed_paths'], ['api/route.py'])
            self.assertEqual(record['reported_paths'], ['service/guard.py'])
            self.assertEqual(record['input_tokens'], 12)
            self.assertEqual(result['review_ledger']['eligible_paths'], 3)
            memory = SharedAgentMemory(Path(directory), campaign)
            self.assertEqual(memory.table.count_rows(), 1)

    def test_source_review_rejects_transport_without_local_file_tools(self):
        from poc_fleet import FleetConfig
        with tempfile.TemporaryDirectory() as directory:
            root, _ = source_fixture(directory)
            with self.assertRaisesRegex(ValueError, 'requires Codex CLI'):
                FleetConfig(models=('offline-test',), repository_path=str(root),
                            billing_mode='api', input_usd_per_million=1,
                            output_usd_per_million=1).validate()

    def test_oversized_assignment_hints_are_explicit_and_do_not_mutate_manifest(self):
        from fleet_repository import _bounded_packet
        paths = [f'component/{index}/' + 'a' * 160 + '.py' for index in range(400)]
        assignment = {'starting_paths': paths, 'directories': ['component']}
        packet = json.loads(_bounded_packet({'assignment': assignment}))
        rendered = packet['assignment']
        self.assertEqual(len(paths), 400)
        self.assertEqual(assignment['starting_paths'], paths)
        self.assertEqual(rendered['assigned_path_count'], 400)
        self.assertGreater(rendered['unshown_path_count'], 0)
        self.assertEqual(len(rendered['starting_paths']) + rendered['unshown_path_count'], 400)
        self.assertLess(len(json.dumps(packet)), 28000)

    def test_repository_empty_review_is_inconclusive_not_a_negative_finding(self):
        from poc_fleet import FleetConfig, FleetRunner, FleetStore
        class OfflineProvider:
            def generate(self, **kwargs):
                return {'status': 'no_finding', 'summary': 'Could not inspect source'}, 1, 1
        with tempfile.TemporaryDirectory() as directory:
            root, git = source_fixture(directory)
            store = FleetStore(Path(directory) / 'fleet.sqlite3')
            config = FleetConfig(models=('offline-test',), workers=1, duration_seconds=30,
                repository_path=str(root), billing_mode='codex_plan', task_objective='Review synthetic code').validate()
            campaign = store.create_campaign(config, jobs=1)
            result = FleetRunner(store, OfflineProvider()).run(campaign, config)
            self.assertEqual(result['job_counts'], {'inconclusive': 1})

    def test_source_drift_holds_the_result_and_stops_admission(self):
        from poc_fleet import FleetConfig, FleetRunner, FleetStore
        with tempfile.TemporaryDirectory() as directory:
            root, git = source_fixture(directory)
            class OfflineProvider:
                def generate(self, **kwargs):
                    (root / 'api/route.py').write_text('changed = True\n')
                    return {'status': 'no_finding', 'summary': 'Synthetic result', 'reviewed_paths': ['api/route.py']}, 1, 1
            store = FleetStore(Path(directory) / 'fleet.sqlite3')
            config = FleetConfig(models=('offline-test',), workers=1, duration_seconds=30,
                repository_path=str(root), billing_mode='codex_plan', task_objective='Review synthetic code').validate()
            campaign = store.create_campaign(config, jobs=2)
            result = FleetRunner(store, OfflineProvider()).run(campaign, config)
            self.assertEqual(result['stop_reason'], 'source changed')
            self.assertEqual(result['job_counts'], {'inconclusive': 1, 'queued': 1})

    @unittest.skipUnless(os.name == 'posix', 'POSIX subprocess fixture')
    def test_cli_drains_stderr_and_reports_command_metadata_without_source_output(self):
        from poc_fleet import CodexCLIProvider
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory) / 'fake-codex'
            events = [
                {'type': 'item.completed', 'item': {'type': 'command_execution', 'command': 'cat source.py',
                    'exit_code': 0, 'aggregated_output': 'SYNTHETIC_SOURCE_NOT_A_RECEIPT'}},
                {'type': 'item.completed', 'item': {'type': 'agent_message', 'text': json.dumps({'status': 'no_finding'})}},
                {'type': 'turn.completed', 'usage': {'input_tokens': 12, 'output_tokens': 7}}]
            fake.write_text('#!/usr/bin/env python3\nimport sys,json\nsys.stdin.read()\nsys.stderr.write("x"*150000)\nsys.stderr.flush()\n'
                            + 'events='+repr(events)+'\nfor event in events: print(json.dumps(event),flush=True)\n')
            fake.chmod(0o700)
            observed = []
            provider = CodexCLIProvider(executable=str(fake), cwd=Path(directory))
            document, input_tokens, output_tokens = provider.generate(model='offline-test', prompt='Synthetic',
                max_output_tokens=128, emit=lambda _: None, observe=observed.append)
            self.assertEqual(document['status'], 'no_finding')
            self.assertEqual((input_tokens, output_tokens), (12, 7))
            self.assertEqual(observed, [{'command': 'cat source.py', 'exit_code': 0}])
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
