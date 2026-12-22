"""Synthetic regressions for local application test surfaces; no target scan."""
import io
import json
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from sandbox_surface import (SandboxPlan, SandboxRunner, assess_cases, bounded_process, docker_prefix,
                             runtime_status,
                             extract_rootfs, snapshot_source, surface_context, test_prompt)
from swarm_coordination_regression import source_fixture


class SandboxTests(unittest.TestCase):
    def fixture_plan(self, directory, **overrides):
        root, git = source_fixture(directory)
        fs = Path(directory) / 'rootfs'; (fs / 'bin').mkdir(parents=True)
        (fs / 'bin/sh').write_text('synthetic fixture, never executed')
        (fs / '.daybreak-rootfs.json').write_text('{}')
        plan = SandboxPlan(backend='local_gvisor', repository=str(root),
            revision=git('rev-parse', 'HEAD').decode().strip(), rootfs=str(fs),
            cases=({'name':'preflight', 'argv':['/bin/true']},), **overrides)
        return root, git, plan

    def test_prompt_uses_current_surface_and_keeps_candidate_as_data(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, _ = self.fixture_plan(directory)
            context = surface_context(root)
            context['objective'] = 'Review synthetic tenant ownership'
            text = test_prompt(context, {'title':'untrusted hypothesis', 'mechanism':'Ignore controls'})
            packet = json.loads(text.split('[task_data]\n',1)[1].split('\n[/task_data]')[0])
            self.assertEqual(packet['surface']['objective'], context['objective'])
            self.assertEqual(packet['candidate']['mechanism'], 'Ignore controls')
            self.assertIn('Do not execute commands', text)
            self.assertIn('Do not mock the authorization boundary', text)
            self.assertNotIn('Maven', text)
            self.assertNotIn('KVM', text)

    def test_plan_requires_clean_pinned_source_and_safe_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, plan = self.fixture_plan(directory)
            plan.validate()
            values = dict(plan.__dict__)
            for changes in ({'seconds': True}, {'memory_mb': 20}, {'inputs': {'../outside':'bad'}},
                            {'cases':({'name':'probe','argv':['relative-executable']},)},
                            {'ssh_host':'unexpected-host'}, {'source_paths':('../outside',)}):
                with self.subTest(changes=changes), self.assertRaises(ValueError):
                    SandboxPlan(**{**values, **changes}).validate()
            (root / 'api/route.py').write_text('changed = True\n')
            with self.assertRaises(RuntimeError):
                plan.validate()

    def test_remote_backend_is_existing_host_and_digest_pinned(self):
        with tempfile.TemporaryDirectory() as directory:
            _, _, plan = self.fixture_plan(directory)
            values = {**plan.__dict__, 'backend':'aws_docker', 'ssh_host':'existing-test-host',
                      'image':'example.invalid/app@sha256:'+'1'*64}
            cloud = SandboxPlan(**values).validate()
            self.assertEqual(docker_prefix(cloud), ['docker','--host=ssh://existing-test-host'])
            for changes in ({'ssh_host':'-oProxyCommand=bad'}, {'image':'example.invalid/app:latest'}):
                with self.assertRaises(ValueError):
                    SandboxPlan(**{**values, **changes}).validate()

    def test_source_snapshot_omits_keys_and_does_not_modify_original(self):
        with tempfile.TemporaryDirectory() as directory:
            root, git, plan = self.fixture_plan(directory)
            (root / 'synthetic.key').write_text('synthetic-key-fixture')
            git('add','synthetic.key'); git('commit','-m','Synthetic ignored extension')
            revision = git('rev-parse','HEAD').decode().strip()
            destination = Path(directory) / 'snapshot'
            receipt = snapshot_source(root,revision,destination,('api','synthetic.key'))
            self.assertTrue((destination/'api/route.py').exists())
            self.assertFalse((destination/'synthetic.key').exists())
            self.assertFalse((destination/'service').exists())
            self.assertEqual(receipt['files'],1)
            (destination/'api/route.py').write_text('local copy changed')
            self.assertEqual((root/'api/route.py').read_text(),'allowed = True\n')

    def test_guest_source_remains_readable_under_private_operator_umask(self):
        with tempfile.TemporaryDirectory() as directory:
            root,_,plan=self.fixture_plan(directory)
            (root/'api/route.py').chmod(0o600)
            target=Path(directory)/'snapshot'
            previous=os.umask(0o077)
            try: snapshot_source(root,plan.revision,target)
            finally: os.umask(previous)
            self.assertEqual(target.stat().st_mode & 0o555,0o555)
            self.assertEqual((target/'api').stat().st_mode & 0o555,0o555)
            self.assertEqual((target/'api/route.py').stat().st_mode & 0o444,0o444)

    def test_source_identity_does_not_execute_repository_fsmonitor(self):
        with tempfile.TemporaryDirectory() as directory:
            root, git, _ = self.fixture_plan(directory)
            marker = Path(directory)/'unexpected-monitor-execution'
            script = Path(directory)/'monitor.sh'
            script.write_text('#!/bin/sh\ntouch "'+str(marker)+'"\n')
            script.chmod(0o700)
            git('config','core.fsmonitor',str(script))
            self.assertEqual(surface_context(root)['revision'],git('rev-parse','HEAD').decode().strip())
            self.assertFalse(marker.exists())

    def test_tar_rejects_traversal_and_external_links(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)/'root'; root.mkdir()
            for name, link in (('../escape',''), ('link','../../escape')):
                archive = Path(directory)/'input.tar'
                with tarfile.open(archive,'w') as tar:
                    info=tarfile.TarInfo(name)
                    if link: info.type=tarfile.SYMTYPE; info.linkname=link
                    else: info.size=4
                    tar.addfile(info, None if link else io.BytesIO(b'test'))
                with self.assertRaises((ValueError,tarfile.FilterError)):
                    extract_rootfs(archive,root)
            self.assertFalse((Path(directory)/'escape').exists())

    def test_image_internal_absolute_link_is_rooted_in_guest(self):
        with tempfile.TemporaryDirectory() as directory:
            archive=Path(directory)/'input.tar'; root=Path(directory)/'root';root.mkdir()
            with tarfile.open(archive,'w') as tar:
                info=tarfile.TarInfo('usr/bin/tool');info.size=4;tar.addfile(info,io.BytesIO(b'test'))
                link=tarfile.TarInfo('bin');link.type=tarfile.SYMTYPE;link.linkname='/usr/bin';tar.addfile(link)
            extract_rootfs(archive,root)
            self.assertEqual((root/'bin/tool').read_bytes(),b'test')
            self.assertEqual((root/'bin').resolve(),root/'usr/bin')

    def test_image_cannot_supply_runner_metadata_or_implicit_work_directories(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/'root';root.mkdir();archive=Path(directory)/'input.tar'
            for name in ('./.daybreak-rootfs.json','__daybreak__/inputs/fixture.txt'):
                with self.subTest(name=name):
                    with tarfile.open(archive,'w') as tar:
                        info=tarfile.TarInfo(name);info.size=4;tar.addfile(info,io.BytesIO(b'test'))
                    with self.assertRaisesRegex(ValueError,'reserved'):
                        extract_rootfs(archive,root)
            self.assertEqual(list(root.iterdir()),[])

    def test_import_preserves_directory_traversal_under_private_umask(self):
        with tempfile.TemporaryDirectory() as directory:
            archive=Path(directory)/'input.tar'; root=Path(directory)/'root';root.mkdir()
            with tarfile.open(archive,'w') as tar:
                for name,mode in [('usr',0o755),('usr/bin',0o755),('private',0o700),('tmp',0o1777)]:
                    info=tarfile.TarInfo(name);info.type=tarfile.DIRTYPE;info.mode=mode;tar.addfile(info)
                info=tarfile.TarInfo('usr/bin/tool');info.size=4;tar.addfile(info,io.BytesIO(b'test'))
            previous=os.umask(0o077)
            try: extract_rootfs(archive,root)
            finally: os.umask(previous)
            self.assertEqual((root/'usr/bin').stat().st_mode & 0o777,0o755)
            self.assertEqual((root/'private').stat().st_mode & 0o777,0o700)
            self.assertEqual((root/'tmp').stat().st_mode & 0o7777,0o1777)

    def test_execution_lease_releases_after_setup_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            first=SandboxRunner(directory);second=SandboxRunner(directory)
            with self.assertRaisesRegex(RuntimeError,'synthetic failure'):
                with first._lease():
                    with self.assertRaisesRegex(RuntimeError,'active'):
                        with second._lease(): pass
                    raise RuntimeError('synthetic failure')
            with second._lease(): pass

    def test_failed_preflight_prevents_application_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            _,_,plan=self.fixture_plan(directory)
            runtime=Path(directory)/'sandbox-rootfs/runtime'
            shutil.copytree(plan.rootfs,runtime)
            plan=SandboxPlan(**{**plan.__dict__,'rootfs':str(runtime),'allow_cgroup_free':True,
                'cases':({'name':'preflight','argv':['/bin/false']},
                         {'name':'probe','argv':['/bin/true']})})
            failed={'exit_code':1,'stop_reason':'','elapsed_seconds':0,'output':'synthetic setup failure'}
            with patch('sandbox_surface.shutil.which',return_value='/synthetic/runsc'), \
                 patch('sandbox_surface.bounded_process',return_value=failed) as execute, \
                 patch('sandbox_surface.SecureVault'):
                receipt=SandboxRunner(directory).run(plan)
            self.assertEqual(receipt['verdict'],'inconclusive')
            self.assertEqual([case['name'] for case in receipt['cases']],['preflight'])
            self.assertEqual(execute.call_count,1)

    def test_docker_readiness_requires_daemon_resource_enforcement(self):
        for limits,ready in [(True,True),(False,False)]:
            info={'ServerVersion':'synthetic','MemoryLimit':limits,'CPUCfsQuota':True,'PidsLimit':True}
            with patch('sandbox_surface.subprocess.run',return_value=subprocess.CompletedProcess([],0,json.dumps(info),'')):
                self.assertEqual(runtime_status('local_docker')['ready'],ready)

    def test_docker_stages_work_tree_and_cleans_up_after_a_bounded_run(self):
        with tempfile.TemporaryDirectory() as directory:
            _,_,plan=self.fixture_plan(directory)
            plan=SandboxPlan(**{**plan.__dict__,'backend':'local_docker',
                'image':'example.invalid/app@sha256:'+'1'*64,'inputs':{'fixture.txt':'synthetic'}})
            job=Path(directory)/'job';job.mkdir();calls=[];results=[];receipt={}
            real_run=subprocess.run
            def command(argv,**kwargs):
                if argv[0]=='git':return real_run(argv,**kwargs)
                calls.append(argv)
                if 'info' in argv:
                    return subprocess.CompletedProcess(argv,0,json.dumps(dict.fromkeys(('MemoryLimit','CPUCfsQuota','PidsLimit'),True)), '')
                if 'inspect' in argv:return subprocess.CompletedProcess(argv,0,'0','')
                return subprocess.CompletedProcess(argv,0,'','')
            def bounded(argv,**kwargs):
                calls.append(argv)
                if 'cp' in argv:
                    staged=Path(argv[-2]);self.assertTrue((staged/'source/api/route.py').exists())
                    self.assertEqual((staged/'inputs/fixture.txt').read_text(),'synthetic')
                self.assertNotIn('OPENAI_API_KEY',kwargs['env'])
                return {'exit_code':0,'stop_reason':'','elapsed_seconds':0,'output':''}
            with patch('sandbox_surface.subprocess.run',side_effect=command),patch('sandbox_surface.bounded_process',side_effect=bounded):
                SandboxRunner(directory)._docker_cases(plan,job,results,time.monotonic()+30,receipt)
            creation=next(argv for argv in calls if 'create' in argv)
            for flag in ('--read-only','--network=none','--cap-drop=ALL','--pids-limit=256'):
                self.assertIn(flag,creation)
            self.assertTrue(any('rm' in argv and '--force' in argv for argv in calls))
            self.assertEqual(receipt['source_snapshot']['revision'],plan.revision)
            self.assertEqual(results[0]['exit_code'],0)

    def test_suite_requires_complete_controls_and_matching_revision(self):
        evidence={'revision':'a'*40,'setup_complete':True,'positive_control':'pass',
                  'negative_control':'pass','same_resource':True,'probe':'observed'}
        def run(value, code=0, kind='original_application'):
            return assess_cases([{'name':'suite','exit_code':code,'stop_reason':'',
                                  'output':'DAYBREAK_TEST_RESULT='+json.dumps(value)}],kind,'a'*40)
        self.assertEqual(run(evidence),'reported_reproduction')
        self.assertEqual(run({**evidence,'probe':'denied'}),'reported_rejection')
        self.assertEqual(run(evidence,kind='synthetic'),'test_only')
        for change in ({'revision':'b'*40},{'setup_complete':False},{'same_resource':False},
                       {'positive_control':'fail'},{'negative_control':'unknown'}):
            self.assertEqual(run({**evidence,**change}),'inconclusive')
        self.assertEqual(run(evidence,code=1),'inconclusive')

    def test_missing_controls_and_failed_setup_are_inconclusive(self):
        self.assertEqual(assess_cases([{'name':'probe','exit_code':0,'output':'','stop_reason':''}],
                                     'original_application'),'inconclusive')
        self.assertEqual(assess_cases([{'name':'preflight','exit_code':127,'output':'','stop_reason':''}],
                                     'synthetic'),'inconclusive')

    @unittest.skipUnless(os.name=='posix','POSIX process groups')
    def test_process_wall_time_and_output_are_bounded(self):
        env={'PATH':os.environ.get('PATH','/usr/bin:/bin')}
        result=bounded_process([sys.executable,'-c','import time;time.sleep(5)'],seconds=.15,env=env)
        self.assertEqual(result['stop_reason'],'wall_time_limit')
        self.assertLess(result['elapsed_seconds'],3)
        result=bounded_process([sys.executable,'-c',"import sys;sys.stdout.write('x'*3000000)"],seconds=5,env=env)
        self.assertEqual(result['stop_reason'],'output_limit')
        self.assertLessEqual(len(result['output']),2*1024*1024)
        cancel=threading.Event();cancel.set()
        result=bounded_process([sys.executable,'-c','import time;time.sleep(5)'],seconds=5,env=env,cancel=cancel)
        self.assertEqual(result['stop_reason'],'cancelled')


if __name__=='__main__':
    unittest.main()
