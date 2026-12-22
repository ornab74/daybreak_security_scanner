"""Offline Tk workflow checks with synthetic data and no target execution.

Run inside the project environment with a display (or xvfb-run) and an isolated
DAYBREAK_DATA_DIR. No model provider or sandbox runtime is started.
"""
import json
import subprocess
import tempfile
import threading
import tkinter as tk
import unittest
import time
from pathlib import Path
from unittest.mock import patch

from bounty_dashboard import BountyDashboard
from swarm_coordination_regression import source_fixture


class DashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tk.Tk(); cls.root.withdraw()

    @classmethod
    def tearDownClass(cls):
        cls.root.destroy()

    def setUp(self):
        self.messages = []
        self.dashboard = BountyDashboard(self.root, notify=self.messages.append)
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.addCleanup(self.dashboard.destroy)

    def fixture(self, name='fixture'):
        folder=Path(self.scratch.name)/name;folder.mkdir()
        return source_fixture(folder)[0]

    def put_plan(self, **changes):
        source=self.fixture()
        plan={'backend':'local_docker','repository':str(source),
              'revision':subprocess.check_output(['git','-C',str(source),'rev-parse','HEAD'],text=True).strip(),
              'image':'example.invalid/application@sha256:'+'1'*64,
              'cases':[{'name':'preflight','argv':['/bin/true']}],**changes}
        key='sandbox/plan/synthetic-gui-example'
        self.dashboard._sandbox_vault.put(key,json.dumps(plan).encode())
        self.dashboard.sandbox_saved.set(key)
        return plan

    def test_refresh_keeps_selected_engagement_and_scope_filter(self):
        d=self.dashboard
        a=d.store.add_engagement('manual','Synthetic alpha')
        b=d.store.add_engagement('manual','Synthetic beta')
        scope=d.store.add_scope(a,'repository','https://example.invalid/alpha')
        d.store.add_scope(b,'repository','https://example.invalid/beta')
        d.refresh(force=True);d.engagement_tree.selection_set(a);d.refresh_scopes()
        d.scope_tree.selection_set(scope)
        d.store.add_report('Synthetic draft')
        d.refresh(force=True)
        self.root.update()
        self.assertEqual(d.engagement_tree.selection(),(a,))
        self.assertEqual(d.scope_tree.get_children(),(scope,))
        self.assertEqual(d.scope_tree.selection(),(scope,))

    def test_busy_sandbox_keeps_reviewed_plan_and_display(self):
        d=self.dashboard;self.put_plan()
        d.sandbox_plan.insert('1.0','original reviewed plan')
        d._sandbox_render_output('active operation output')
        before=(d.sandbox_plan.get('1.0','end-1c'),d.sandbox_output.get('1.0','end-1c'))
        d._sandbox_busy=True
        for callback in (d._sandbox_load,d._sandbox_build_plan,d._sandbox_show_prompt):
            callback()
            self.assertEqual((d.sandbox_plan.get('1.0','end-1c'),d.sandbox_output.get('1.0','end-1c')),before)
        d._sandbox_busy=False

    def test_saved_plan_sets_prompt_repository_and_clears_old_scopes(self):
        d=self.dashboard;plan=self.put_plan()
        d.fleet_repository.set(str(self.fixture('other')));d.fleet_scope.set('old/component')
        d._sandbox_load()
        prompt=d._sandbox_prompt()
        data=json.loads(prompt.split('[task_data]\n',1)[1].split('\n[/task_data]',1)[0])
        self.assertEqual(data['surface']['repository'],plan['repository'])
        self.assertEqual(d.fleet_scope.get(),'')

    def test_docker_plan_does_not_use_a_local_python_rootfs(self):
        d=self.dashboard;source=self.fixture()
        root=Path(self.scratch.name)/'python-root';root.mkdir()
        (root/'.daybreak-rootfs.json').write_text(json.dumps({'executable':'/host-specific/python'}))
        d.fleet_repository.set(str(source));d.sandbox_backend.set('local_docker')
        d.sandbox_rootfs.set(str(root));d.sandbox_ssh.set('old-remote-host')
        d._sandbox_build_plan()
        plan=json.loads(d.sandbox_plan.get('1.0','end-1c'))
        self.assertEqual(plan['cases'][0]['argv'][0],'/bin/sh')
        self.assertEqual(plan['ssh_host'],'')
        self.assertEqual(plan['rootfs'],'')

    def test_unreadable_receipt_is_reported_without_callback_exception(self):
        d=self.dashboard
        with patch('secure_store.get_app_setting',return_value='sandbox/run/synthetic'), \
             patch.object(d._sandbox_vault,'get',side_effect=RuntimeError('Synthetic unavailable vault')):
            d._sandbox_view_receipt()
        self.assertTrue(any('unavailable vault' in text for text in self.messages))

    def test_bad_preferences_do_not_drop_completed_output_or_later_events(self):
        d=self.dashboard;d._sandbox_busy=True
        d._events.put(('sandbox_result',{'operation':'Synthetic completed test',
            'result':{'schema':'daybreak.sandbox-run.v1','id':'synthetic','verdict':'test_only'}}))
        d._events.put(('notify','later message'))
        with patch('secure_store.set_app_setting',side_effect=RuntimeError('Synthetic preference failure')):
            d._drain_events()
        self.assertFalse(d._sandbox_busy)
        self.assertIn('test_only',d.sandbox_output.get('1.0','end-1c'))
        self.assertIn('later message',self.messages)

    def test_cancel_request_remains_visible_during_polling(self):
        d=self.dashboard
        d._sandbox_busy=True;d._sandbox_started=time.monotonic()
        d._sandbox_operation='Synthetic operation';d._sandbox_cancel.set()
        d.after_cancel(d._poll)
        d._poll_revision()
        self.assertIn('stopping',d.sandbox_status.cget('text').lower())
        d._sandbox_busy=False

    def test_async_controls_restore_without_making_receipts_editable(self):
        d=self.dashboard;release=threading.Event()
        try:
            d._sandbox_action('Synthetic offline operation',lambda: release.wait(2))
            self.assertEqual(str(d.sandbox_plan.cget('state')),'disabled')
            self.assertEqual(str(d._sandbox_candidate_combo.cget('state')),'disabled')
            self.assertEqual(str(d._sandbox_stop_button.cget('state')),'normal')
        finally:release.set()
        deadline=time.monotonic()+3
        while d._sandbox_busy and time.monotonic()<deadline:
            d._drain_events();time.sleep(.01)
        self.assertFalse(d._sandbox_busy)
        self.assertEqual(str(d.sandbox_plan.cget('state')),'normal')
        self.assertEqual(str(d._sandbox_candidate_combo.cget('state')),'readonly')
        self.assertEqual(str(d.sandbox_output.cget('state')),'disabled')
        self.assertEqual(str(d._sandbox_stop_button.cget('state')),'disabled')

    def test_new_and_deleted_candidates_are_not_silently_replaced_in_prompts(self):
        d=self.dashboard;d.fleet_repository.set(str(self.fixture()))
        document={'title':'Synthetic new hypothesis'}
        with patch.object(d.fleet_store,'recent_candidates',return_value=[
                {'id':'synthetic-new-candidate','document_json':json.dumps(document)}]):
            d.sandbox_candidate.set('synthetic-new-candidate')
            self.assertIn('Synthetic new hypothesis',d._sandbox_prompt())
        d.sandbox_candidate.set('synthetic-missing-candidate')
        with patch.object(d.fleet_store,'recent_candidates',return_value=[]), \
             patch.object(d.fleet_store,'focus_candidate',side_effect=KeyError('missing')):
            with self.assertRaisesRegex(ValueError,'unavailable'):d._sandbox_prompt()

    def test_checkbox_edits_survive_paging_until_explicit_apply(self):
        d=self.dashboard;d._fleet_page_size=1
        rows=[{'id':'synthetic-alpha','title':'Synthetic alpha','review_state':'pending'},
              {'id':'synthetic-beta','title':'Synthetic beta','review_state':'pending'}]
        for row in rows:row.update(nearest_score=0.0,rating=0,execution_state='blocked')
        with patch.object(d.fleet_store,'candidate_count',return_value=2), \
             patch.object(d.fleet_store,'recent_candidates',side_effect=lambda limit,offset=0:rows[offset:offset+limit]), \
             patch.object(d.fleet_store,'review') as review:
            d._refresh_fleet()
            d._fleet_checks['synthetic-alpha'][0].set(True)
            d._refresh_fleet()
            self.assertTrue(d._fleet_checks['synthetic-alpha'][0].get())
            d._change_fleet_page(1)
            review.assert_not_called()
            d._apply_fleet_reviews()
            review.assert_called_once_with('synthetic-alpha',True)

    def test_backend_completion_waits_for_worker_and_final_ui_events(self):
        d=self.dashboard;d._fleet_active=True;d.fleet_run.configure(state='disabled')
        with patch.object(d,'_sync_fleet_progress',return_value=True), \
             patch.object(d,'_fleet_worker_thread') as worker:
            worker.is_alive.return_value=True
            d._poll_fleet()
            self.assertTrue(d._fleet_active)
            self.assertEqual(str(d.fleet_run.cget('state')),'disabled')
            worker.is_alive.return_value=False
            d._fleet_queue.put(('error','synthetic-campaign','Synthetic final failure'))
            d.after_cancel(d._fleet_poll)
            d._fleet_poll=None
            d._poll_fleet()
            self.assertFalse(d._fleet_active)
            self.assertTrue(d.fleet_status.cget('text').startswith('FAILED'))


if __name__=='__main__':unittest.main()
