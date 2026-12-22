"""Tk dashboard for Daybreak's shared BountySubmission workspace."""
from __future__ import annotations

from private_poc_loader import install_private_modules, load_private_capability
from poc_artifact_store import PocArtifactStore
install_private_modules()

import json
import hashlib
import os
import queue
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
import tkinter as tk

from bounty_workspace import BountyStore, INTEGRATIONS
from poc_fleet import CodexCLIProvider, FleetConfig, FleetRunner, FleetStore, OpenAIStreamProvider
from orchestra_swarm import MODE_CAPACITY, PAUSE_POLICIES, SWARM_MODES
from swarm_runtime import SwarmRuntime


DEFAULT_COLORS = {
    "bg": "#090f18", "panel": "#101a28", "deep": "#0c1420", "edge": "#263444",
    "fg": "#e5edf8", "muted": "#94a8c1", "mint": "#58e5b5", "cyan": "#61c9f7",
    "orange": "#fb915a", "red": "#fa5777", "purple": "#b899ff",
}


def hackerone_scope_flags(attributes):
    """Fail closed on authorization while preserving reward eligibility."""
    submission = attributes.get("eligible_for_submission")
    bounty = attributes.get("eligible_for_bounty")
    return submission is True, bounty is True if bounty is not None else None


def lifecycle_age(row):
    raw_start = row.get("opened_at") or ""
    raw_end = row.get("closed_at") or (row.get("last_activity_at") if row.get("lifecycle") == "closed" else "")
    try:
        start = datetime.fromisoformat(raw_start.replace("Z", "+00:00"))
        end = datetime.fromisoformat(raw_end.replace("Z", "+00:00")) if raw_end else datetime.now(timezone.utc)
        seconds = max(0, int((end - start).total_seconds()))
    except (TypeError, ValueError):
        return "unknown"
    days, remainder = divmod(seconds, 86400)
    hours = remainder // 3600
    if days >= 365:
        return f"{days // 365}y {days % 365}d"
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h"
    return f"{max(1, seconds // 60)}m"


class BountyDashboard(tk.Frame):
    """Unified dashboard. It polls the shared revision so CLI writes appear live."""

    def __init__(self, parent, *, notify=None, report_open=None, colors=None, task_context_provider=None):
        self.colors = dict(DEFAULT_COLORS, **(colors or {}))
        super().__init__(parent, bg=self.colors["bg"])
        self.notify = notify or (lambda _message: None)
        self.report_open = report_open
        self.task_context_provider = task_context_provider
        self.store = BountyStore()
        self._events = queue.Queue()
        self._revision = -1
        self._poll = None
        self._memory_loaded = False
        self._memory_busy = False
        self._build()
        self.refresh(force=True)
        self._schedule_poll()

    def destroy(self):
        if hasattr(self, '_sandbox_cancel'):
            self._sandbox_cancel.set()
        if getattr(self, '_sandbox_runner', None) is not None:
            self._sandbox_runner.cancel.set()
        if self._poll is not None:
            try:
                self.after_cancel(self._poll)
            except tk.TclError:
                pass
        if getattr(self, '_fleet_poll', None) is not None:
            try:
                self.after_cancel(self._fleet_poll)
            except tk.TclError:
                pass
        super().destroy()

    def _label(self, parent, text, size=12, color=None, bold=False, **kwargs):
        return tk.Label(parent, text=text, bg=parent["bg"], fg=color or self.colors["fg"],
                        anchor="w", justify="left", font=("TkDefaultFont", -size, "bold" if bold else "normal"),
                        **kwargs)

    def _button(self, parent, text, command, primary=False):
        color = self.colors["mint"] if primary else "#1c2a3f"
        foreground = "#082b23" if primary else self.colors["fg"]
        return tk.Button(parent, text=text, command=command, bg=color, fg=foreground,
                         activebackground=self.colors["cyan"], activeforeground="#082b23",
                         relief="flat", bd=0, padx=11, pady=7, cursor="hand2",
                         font=("TkDefaultFont", -11, "bold"))

    def _card(self, parent, padding=12):
        return tk.Frame(parent, bg=self.colors["panel"], highlightbackground=self.colors["edge"],
                        highlightthickness=1, padx=padding, pady=padding)

    def _build(self):
        header = self._card(self, 14)
        header.pack(fill="x", pady=(0, 12))
        self._label(header, "BOUNTY SUBMISSION  /  SHARED OPERATIONS GRAPH", 11, self.colors["mint"], True).pack(anchor="w")
        self._label(header,
                    "Engagements, authorized scopes, run receipts, report drafts, and retrieval memory share one local source of truth. "
                    "Platform synchronization is read-only; Daybreak never submits a report automatically.",
                    12, wraplength=980).pack(anchor="w", pady=(5, 8))
        buttons = tk.Frame(header, bg=header["bg"]); buttons.pack(fill="x")
        self._button(buttons, "Sync HackerOne + Bugcrowd", self.sync_platforms, True).pack(side="left")
        self._button(buttons, "Refresh", lambda: self.refresh(force=True)).pack(side="left", padx=7)
        self._button(buttons, "Export library", self.export_library).pack(side="left")
        self.backend_label = self._label(buttons, "", 11, self.colors["cyan"], True)
        self.backend_label.pack(side="right")

        style = ttk.Style(self)
        style.configure("Bounty.TNotebook", background=self.colors["bg"], borderwidth=0)
        style.configure("Bounty.TNotebook.Tab", background=self.colors["deep"], foreground=self.colors["muted"], padding=(12, 7))
        style.map("Bounty.TNotebook.Tab", background=[("selected", "#17352f")], foreground=[("selected", self.colors["mint"])])
        self.tabs = ttk.Notebook(self, style="Bounty.TNotebook")
        self.tabs.pack(fill="both", expand=True)
        self.pages = {}
        for name in ("Overview", "Engagements & Scope", "Run Surfaces", "Report Library",
                     "Memory Surface", "POC Fleet", "Test Sandbox", "Integrations"):
            page = tk.Frame(self.tabs, bg=self.colors["bg"], padx=3, pady=10)
            self.tabs.add(page, text=name)
            self.pages[name] = page
        self._build_overview()
        self._build_engagements()
        self._build_runs()
        self._build_reports()
        self._build_memory()
        self._build_poc_fleet()
        self._build_test_sandbox()
        self._build_integrations()
        self.tabs.bind("<<NotebookTabChanged>>", self._on_tab_changed)

    def _tree(self, parent, columns, widths=None):
        tree = ttk.Treeview(parent, columns=[key for key, _ in columns], show="headings", height=12)
        for index, (key, title) in enumerate(columns):
            tree.heading(key, text=title)
            tree.column(key, width=(widths or {}).get(key, 135 if index else 175), anchor="w")
        scroll = ttk.Scrollbar(parent, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        return tree

    def _build_test_sandbox(self):
        from sandbox_surface import BACKENDS
        from secure_store import get_app_setting
        page = self.pages['Test Sandbox']
        self._label(page, 'LOCAL-FIRST APPLICATION TEST SURFACE', 15, self.colors['mint'], True).pack(anchor='w')
        self._label(page, 'Run reviewed plans in an isolated filesystem. Prompts follow the selected task and source. '
                    'Runtime outcomes do not approve findings or establish severity.', 10,
                    self.colors['muted'], wraplength=900).pack(anchor='w', pady=7)
        self.sandbox_backend = tk.StringVar(value='local_gvisor')
        self.sandbox_rootfs = tk.StringVar(value=get_app_setting('sandbox.rootfs', ''))
        self.sandbox_image = tk.StringVar(value='')
        self.sandbox_ssh = tk.StringVar(value='')
        controls = tk.Frame(page, bg=self.colors['bg']); controls.pack(fill='x')
        ttk.Combobox(controls, textvariable=self.sandbox_backend, values=BACKENDS, state='readonly', width=25).pack(side='left')
        self._button(controls, 'Runtime status', self._sandbox_probe).pack(side='left', padx=5)
        self._button(controls, 'Prepare Python rootfs', self._sandbox_python_rootfs).pack(side='left', padx=5)
        self._button(controls, 'Import application image', self._sandbox_image_rootfs).pack(side='left', padx=5)
        for title, variable in (('Rootfs directory (gVisor)', self.sandbox_rootfs),
                                ('Image reference (import) / digest-pinned image (Docker)', self.sandbox_image),
                                ('Existing SSH host alias (AWS / DigitalOcean only)', self.sandbox_ssh)):
            row = tk.Frame(page, bg=self.colors['bg']); row.pack(fill='x', pady=3)
            self._label(row, title, 9, self.colors['muted']).pack(anchor='w')
            tk.Entry(row, textvariable=variable, bg=self.colors['deep'], fg=self.colors['fg'],
                     insertbackground=self.colors['mint']).pack(fill='x')
        self.sandbox_candidate = tk.StringVar(value='Active GUI task')
        candidates = self.fleet_store.recent_candidates(limit=80)
        self._sandbox_candidates = {row['id']: json.loads(row['document_json']) for row in candidates}
        self._sandbox_candidate_combo = ttk.Combobox(page, textvariable=self.sandbox_candidate,
                     values=['Active GUI task', *self._sandbox_candidates], state='readonly')
        self._sandbox_candidate_combo.pack(fill='x', pady=5)
        from secure_store import SecureVault
        self._sandbox_vault = SecureVault(self.fleet_store.path.parent / 'daybreak-vault.sqlite3')
        saved = tk.Frame(page, bg=self.colors['bg']); saved.pack(fill='x')
        self.sandbox_saved = tk.StringVar(value='')
        self._sandbox_saved_combo = ttk.Combobox(saved, textvariable=self.sandbox_saved,
            values=self._sandbox_vault.list_keys('sandbox/plan/'), state='readonly')
        self._sandbox_saved_combo.pack(side='left', fill='x', expand=True)
        self._button(saved, 'Load saved plan', self._sandbox_load).pack(side='left', padx=4)
        self._button(saved, 'Save reviewed plan', self._sandbox_save).pack(side='left', padx=4)
        buttons = tk.Frame(page, bg=self.colors['bg']); buttons.pack(fill='x', pady=4)
        self._button(buttons, 'Build plan', self._sandbox_build_plan).pack(side='left')
        self._button(buttons, 'Generate task prompt', self._sandbox_show_prompt).pack(side='left', padx=4)
        self._button(buttons, 'Propose tests (Codex CLI)', self._sandbox_propose).pack(side='left', padx=4)
        self._button(buttons, 'Run reviewed plan', self._sandbox_run, True).pack(side='left', padx=4)
        self._sandbox_stop_button = self._button(buttons, 'Stop', self._sandbox_stop)
        self._sandbox_stop_button.pack(side='left', padx=4)
        self._button(buttons, 'View last receipt', self._sandbox_view_receipt).pack(side='left', padx=4)
        self.sandbox_status = self._label(page, 'Idle', 10, self.colors['cyan'])
        self.sandbox_status.pack(anchor='w')
        self.sandbox_plan = self._sandbox_text(page, height=11, wrap='none', undo=True)
        self.sandbox_output = self._sandbox_text(page, height=8, wrap='word')
        self.sandbox_output.configure(state='disabled')
        self._sandbox_busy = False; self._sandbox_cancel = threading.Event(); self._sandbox_runner = None
        self._sandbox_control_states = {}
        def remember_controls(widget):
            for child in widget.winfo_children():
                if child.winfo_class() in {'Button', 'Entry', 'TCombobox', 'Text'}:
                    self._sandbox_control_states[child] = str(child.cget('state'))
                remember_controls(child)
        remember_controls(page)
        self._sandbox_set_busy(False)
        self._sandbox_render_output('Select a clean checkout in POC Fleet. Choose a backend and prepare or select a rootfs. '
                                   'AWS and DigitalOcean use existing trusted SSH hosts; no resources are provisioned.\n')

    def _sandbox_text(self, page, **options):
        frame = tk.Frame(page, bg=self.colors['bg']); frame.pack(fill='both', expand=True, pady=5)
        text = tk.Text(frame, bg=self.colors['deep'], fg=self.colors['fg'],
                       insertbackground=self.colors['mint'], **options)
        vertical = ttk.Scrollbar(frame, orient='vertical', command=text.yview)
        text.configure(yscrollcommand=vertical.set)
        vertical.pack(side='right', fill='y')
        if options.get('wrap') == 'none':
            horizontal = ttk.Scrollbar(frame, orient='horizontal', command=text.xview)
            text.configure(xscrollcommand=horizontal.set)
            horizontal.pack(side='bottom', fill='x')
        text.pack(side='left', fill='both', expand=True)
        return text

    def _sandbox_render_output(self, text):
        self.sandbox_output.configure(state='normal')
        try:
            self.sandbox_output.delete('1.0', 'end'); self.sandbox_output.insert('end', text)
        finally:
            self.sandbox_output.configure(state='disabled')

    def _sandbox_set_busy(self, busy):
        self._sandbox_busy = busy
        for widget, state in self._sandbox_control_states.items():
            widget.configure(state='disabled' if busy else state)
        self._sandbox_stop_button.configure(state='normal' if busy else 'disabled')

    def _sandbox_available(self):
        if self._sandbox_busy:
            self.notify('Wait for the current sandbox operation or stop it.')
            return False
        return True

    def _sandbox_refresh_choices(self):
        rows = self.fleet_store.recent_candidates(limit=80)
        self._sandbox_candidates = {row['id']: json.loads(row['document_json']) for row in rows}
        selected = self.sandbox_candidate.get()
        if selected != 'Active GUI task' and selected not in self._sandbox_candidates:
            try:
                self._sandbox_candidates[selected] = self.fleet_store.focus_candidate(selected)['document']
            except KeyError:
                # Keep the missing selection visible; prompting must report it.
                pass
        values = ['Active GUI task', *self._sandbox_candidates]
        if selected not in values: values.append(selected)
        self._sandbox_candidate_combo.configure(values=values)
        self._sandbox_saved_combo.configure(values=self._sandbox_vault.list_keys('sandbox/plan/'))

    def _sandbox_context(self):
        from sandbox_surface import surface_context
        context = surface_context(self.fleet_repository.get().strip())
        context['objective'] = self.fleet_objective.get().strip()
        return context

    def _sandbox_save(self):
        if not self._sandbox_available(): return
        from sandbox_surface import SandboxPlan
        import uuid
        try:
            data = json.loads(self.sandbox_plan.get('1.0', 'end-1c'))
            SandboxPlan.from_dict(data)
            key = 'sandbox/plan/' + uuid.uuid4().hex
            self._sandbox_vault.put(key, json.dumps(data).encode())
            self._sandbox_saved_combo.configure(values=self._sandbox_vault.list_keys('sandbox/plan/'))
            self.sandbox_saved.set(key)
        except Exception as exc:
            self.notify(str(exc))

    def _sandbox_load(self):
        if not self._sandbox_available(): return
        try:
            key = self.sandbox_saved.get()
            if not key.startswith('sandbox/plan/'):
                return self.notify('Choose a saved local plan first.')
            data = json.loads(self._sandbox_vault.get(key))
            if not isinstance(data, dict) or not isinstance(data.get('repository'), str):
                raise ValueError('Saved plan is missing its repository.')
            if data['repository'] != self.fleet_repository.get():
                self.fleet_repository.set(data['repository']); self.fleet_scope.set('')
            self.sandbox_backend.set(data.get('backend', 'local_gvisor'))
            self.sandbox_rootfs.set(data.get('rootfs', ''))
            self.sandbox_image.set(data.get('image', ''))
            self.sandbox_ssh.set(data.get('ssh_host', ''))
            self.sandbox_plan.delete('1.0', 'end'); self.sandbox_plan.insert('end', json.dumps(data, indent=2))
            self._sandbox_render_output('Saved plan loaded, not executed. Review its code and runtime limits before running.\n')
        except Exception as exc:
            self.notify(str(exc))

    def _sandbox_action(self, label, function):
        if self._sandbox_busy:
            return self.notify('Wait for the current sandbox operation or stop it.')
        self._sandbox_set_busy(True); self._sandbox_cancel.clear()
        self._sandbox_started = time.monotonic(); self._sandbox_operation = label
        self.sandbox_status.configure(text=label + ' · running')
        self._sandbox_render_output(label + ' ...\n')
        def worker():
            try:
                value = function()
                self._events.put(('sandbox_result', {'operation': label, 'result': value}))
            except Exception as exc:
                self._events.put(('sandbox_result', {'operation': label, 'error': type(exc).__name__ + ': ' + str(exc)[:700]}))
        # Normal window shutdown requests cancellation; keep the process alive
        # until the worker finishes guest teardown and stores its receipt.
        threading.Thread(target=worker, daemon=False, name='daybreak-test-surface').start()

    def _sandbox_probe(self):
        from sandbox_surface import runtime_status
        backend, host = self.sandbox_backend.get(), self.sandbox_ssh.get().strip()
        self._sandbox_action('Runtime status', lambda: runtime_status(backend, host))

    def _sandbox_python_rootfs(self):
        from sandbox_surface import prepare_python_rootfs
        destination = self.fleet_store.path.parent / 'sandbox-rootfs' / ('python-' + str(time.time_ns()))
        self._sandbox_action('Prepare Python rootfs', lambda: {
            'manifest': prepare_python_rootfs(destination), 'rootfs': str(destination)})

    def _sandbox_image_rootfs(self):
        from sandbox_surface import prepare_image_rootfs
        image = self.sandbox_image.get().strip()
        destination = self.fleet_store.path.parent / 'sandbox-rootfs' / ('image-' + str(time.time_ns()))
        crane = self.fleet_store.path.parent / 'tools' / 'crane'
        self._sandbox_action('Import application image', lambda: {
            'manifest': prepare_image_rootfs(image, destination, str(crane) if crane.is_file() else 'crane',
                                            cancel=self._sandbox_cancel),
            'rootfs': str(destination)})

    def _sandbox_build_plan(self):
        if not self._sandbox_available(): return
        try:
            context = self._sandbox_context()
            backend = self.sandbox_backend.get()
            rootfs = self.sandbox_rootfs.get().strip() if backend == 'local_gvisor' else ''
            executable = '/bin/sh'
            if rootfs and (Path(rootfs) / '.daybreak-rootfs.json').is_file():
                manifest = json.loads((Path(rootfs) / '.daybreak-rootfs.json').read_text())
                executable = manifest.get('executable', '/bin/sh')
            argv = [executable, '-I', '-S', '-c', "print('Runtime probe only; application controls still required')"] if 'python' in Path(executable).name else [executable, '-c', "printf 'Runtime probe only; application controls still required\\n'"]
            plan = {'backend': backend, 'repository': context['repository'],
                    'revision': context['revision'], 'rootfs': rootfs, 'image': self.sandbox_image.get().strip(),
                    'ssh_host': self.sandbox_ssh.get().strip() if backend in {'aws_docker','digitalocean_docker'} else '',
                    'seconds': 300, 'memory_mb': 4096,
                    'test_kind': 'synthetic', 'allow_cgroup_free': False,
                    'cases': [{'name': 'preflight', 'argv': argv}]}
            self.sandbox_plan.delete('1.0', 'end'); self.sandbox_plan.insert('end', json.dumps(plan, indent=2))
            self._sandbox_render_output(
                'This is an unexecuted runtime probe. Replace it with reviewed original-application controls. '
                'Cgroup-free mode must be declared explicitly and has no hard memory ceiling.\n')
        except Exception as exc:
            self.notify(str(exc))

    def _sandbox_prompt(self):
        from sandbox_surface import test_prompt
        self._sandbox_refresh_choices()
        selected = self.sandbox_candidate.get()
        if selected != 'Active GUI task' and selected not in self._sandbox_candidates:
            raise ValueError('The selected candidate is unavailable. Choose an existing candidate or Active GUI task.')
        return test_prompt(self._sandbox_context(), self._sandbox_candidates.get(selected))

    def _sandbox_show_prompt(self):
        if not self._sandbox_available(): return
        try:
            prompt = self._sandbox_prompt()
            self._sandbox_render_output(prompt)
        except Exception as exc:
            self.notify(str(exc))

    def _sandbox_propose(self):
        if not self._sandbox_available(): return
        try:
            prompt = self._sandbox_prompt(); repository = Path(self.fleet_repository.get().strip())
            model = self.fleet_model.get().strip()
        except Exception as exc:
            return self.notify(str(exc))
        def propose():
            provider = CodexCLIProvider(cwd=repository, timeout_seconds=180)
            try:
                document, inputs, outputs = provider.generate(model=model, prompt=prompt,
                    max_output_tokens=4000, emit=lambda _delta: None,
                    should_stop=self._sandbox_cancel.is_set)
                return {'proposal_unexecuted': document, 'input_tokens': inputs, 'output_tokens': outputs}
            finally:
                provider.close()
        self._sandbox_action('Propose tests (unexecuted)', propose)

    def _sandbox_run(self):
        from sandbox_surface import SandboxPlan, SandboxRunner
        if self._sandbox_busy:
            return self.notify('A sandbox operation is already active.')
        try:
            plan = SandboxPlan.from_dict(json.loads(self.sandbox_plan.get('1.0', 'end-1c')))
        except Exception as exc:
            return self.notify(str(exc))
        runner = SandboxRunner(self.fleet_store.path.parent); self._sandbox_runner = runner
        self._sandbox_action('Execute reviewed sandbox plan', lambda: runner.run(plan))

    def _sandbox_stop(self):
        if not self._sandbox_busy: return
        self._sandbox_cancel.set()
        self.sandbox_status.configure(text=self._sandbox_operation + ' · stopping…')
        if self._sandbox_runner is not None:
            self._sandbox_runner.cancel.set()

    def _sandbox_view_receipt(self):
        if self._sandbox_busy:
            return self.notify('Wait for the current operation or stop it before opening a receipt.')
        try:
            from secure_store import get_app_setting
            key = get_app_setting('sandbox.last_receipt', '')
            raw = self._sandbox_vault.get(key) if key.startswith('sandbox/run/') else None
            if raw is None:
                return self.notify('No completed sandbox receipt has been selected yet.')
            self._sandbox_render_output(json.dumps(json.loads(raw), indent=2))
        except Exception as exc:
            self.notify('Could not open the sandbox receipt: ' + str(exc)[:300])

    @staticmethod
    def _clear_tree(tree):
        for item in tree.get_children():
            tree.delete(item)

    def _build_overview(self):
        page = self.pages["Overview"]
        stats = tk.Frame(page, bg=page["bg"]); stats.pack(fill="x")
        self.stat_labels = {}
        for key, title in (("engagements", "ENGAGEMENTS"), ("scopes", "SCOPE ASSETS"), ("runs", "RUN SURFACES"),
                           ("reports", "REPORTS"), ("memories", "MEMORY CARDS")):
            card = self._card(stats, 12); card.pack(side="left", fill="x", expand=True, padx=(0, 7))
            self._label(card, title, 10, self.colors["muted"], True).pack(anchor="w")
            value = self._label(card, "0", 24, self.colors["mint"], True); value.pack(anchor="w", pady=(3, 0))
            self.stat_labels[key] = value
        flow = self._card(page, 16); flow.pack(fill="x", pady=12)
        self._label(flow, "AUTHORIZED DISCLOSURE FLOW", 14, self.colors["fg"], True).pack(anchor="w")
        self._label(flow,
                    "01 Engage  →  02 Confirm scope  →  03 Run bounded surface  →  04 Preserve receipt  →  "
                    "05 Build report  →  06 Human review  →  07 Submit on platform",
                    13, self.colors["cyan"], wraplength=1050).pack(anchor="w", pady=(8, 2))
        self._label(flow,
                    "The memory layer retrieves context and prior decisions; it never expands authorization and never turns a draft into a submission.",
                    12, self.colors["muted"], wraplength=980).pack(anchor="w", pady=(3, 0))
        recent = self._card(page, 12); recent.pack(fill="both", expand=True)
        self._label(recent, "Recent workspace events", 14, bold=True).pack(anchor="w", pady=(0, 7))
        table = tk.Frame(recent, bg=recent["bg"]); table.pack(fill="both", expand=True)
        self.events_tree = self._tree(table, (("at", "Time"), ("kind", "Kind"), ("detail", "Detail")),
                                      {"at": 175, "kind": 110, "detail": 650})

    def _build_engagements(self):
        page = self.pages["Engagements & Scope"]
        actions = tk.Frame(page, bg=page["bg"]); actions.pack(fill="x", pady=(0, 8))
        self._button(actions, "New engagement", self.add_engagement, True).pack(side="left")
        self._button(actions, "Add scope", self.add_scope).pack(side="left", padx=7)
        self._button(actions, "Sync selected H1 scope", self.sync_selected_scope).pack(side="left")
        split = tk.PanedWindow(page, orient="vertical", bg=page["bg"], sashwidth=6, bd=0)
        split.pack(fill="both", expand=True)
        upper = self._card(split, 10); lower = self._card(split, 10)
        split.add(upper, stretch="always"); split.add(lower, stretch="always")
        self._label(upper, "Engagements", 13, bold=True).pack(anchor="w", pady=(0, 6))
        wrap = tk.Frame(upper, bg=upper["bg"]); wrap.pack(fill="both", expand=True)
        self.engagement_tree = self._tree(wrap, (("platform", "Platform"), ("program", "Program"), ("handle", "Handle"), ("status", "Status")),
                                          {"platform": 110, "program": 330, "handle": 180, "status": 120})
        self.engagement_tree.bind("<<TreeviewSelect>>", lambda _event: self.refresh_scopes())
        self._label(lower, "Authorized scope ledger", 13, bold=True).pack(anchor="w", pady=(0, 6))
        wrap = tk.Frame(lower, bg=lower["bg"]); wrap.pack(fill="both", expand=True)
        self.scope_tree = self._tree(wrap, (("direction", "Boundary"), ("bounty", "Bounty"), ("type", "Asset type"), ("asset", "Asset"), ("severity", "Max severity"), ("source", "Source")),
                                     {"direction": 95, "bounty": 85, "type": 120, "asset": 360, "severity": 105, "source": 105})

    def _build_runs(self):
        page = self.pages["Run Surfaces"]
        actions = tk.Frame(page, bg=page["bg"]); actions.pack(fill="x", pady=(0, 8))
        self._button(actions, "Plan run surface", self.add_run, True).pack(side="left")
        self._label(actions, "Runs are receipts and plans; creating one does not execute a target.", 11, self.colors["muted"]).pack(side="left", padx=12)
        card = self._card(page, 10); card.pack(fill="both", expand=True)
        wrap = tk.Frame(card, bg=card["bg"]); wrap.pack(fill="both", expand=True)
        self.run_tree = self._tree(wrap, (("name", "Run"), ("target", "Target"), ("engine", "Engine"), ("status", "Status"), ("receipt", "Receipt")),
                                   {"name": 230, "target": 330, "engine": 120, "status": 100, "receipt": 260})

    def _build_reports(self):
        page = self.pages["Report Library"]
        actions = tk.Frame(page, bg=page["bg"]); actions.pack(fill="x", pady=(0, 8))
        self._button(actions, "Build report draft", self.add_report, True).pack(side="left")
        self._button(actions, "Edit selected", self.edit_report).pack(side="left", padx=(7, 0))
        self._button(actions, "Export selected Markdown", self.export_report).pack(side="left", padx=7)
        self._button(actions, "Open selected in Atlas", self.open_report_atlas).pack(side="left")
        card = self._card(page, 10); card.pack(fill="both", expand=True)
        wrap = tk.Frame(card, bg=card["bg"]); wrap.pack(fill="both", expand=True)
        self.report_tree = self._tree(wrap, (("title", "Title"), ("platform", "Platform"), ("severity", "Severity"),
                                             ("lifecycle", "Open / closed"), ("age", "Open for"),
                                             ("waiting", "Waiting on"), ("response", "Response / activity"),
                                             ("last", "Last activity")),
                                      {"title": 330, "platform": 105, "severity": 95, "lifecycle": 105,
                                       "age": 90, "waiting": 100, "response": 130, "last": 170})

    def _build_memory(self):
        page = self.pages["Memory Surface"]
        search = self._card(page, 12); search.pack(fill="x", pady=(0, 9))
        row = tk.Frame(search, bg=search["bg"]); row.pack(fill="x")
        self.memory_query = tk.StringVar(value="active research evidence decision")
        entry = tk.Entry(row, textvariable=self.memory_query, bg=self.colors["deep"], fg=self.colors["fg"],
                         insertbackground=self.colors["mint"], relief="flat", bd=7)
        entry.pack(side="left", fill="x", expand=True)
        entry.bind("<Return>", lambda _event: self.search_memory())
        self._button(row, "Retrieve context", self.search_memory, True).pack(side="left", padx=(8, 0))
        self._button(row, "Check memory", self.rebuild_memory).pack(side="left", padx=(8, 0))
        self.memory_health = self._label(search, "Loading memory health…", 11, self.colors["cyan"], True)
        self.memory_health.pack(anchor="w", pady=(8, 0))
        suggestions = tk.Frame(search, bg=search["bg"]); suggestions.pack(fill="x", pady=(7, 0))
        for title, query in (
            ("Active work", "active research evidence decision"),
            ("Scope", "authorized scope constraints"),
            ("Waiting", "open reports waiting response"),
            ("Receipts", "recent run receipts next check"),
        ):
            self._button(suggestions, title, lambda value=query: self._memory_suggestion(value)).pack(
                side="left", padx=(0, 6)
            )
        self._label(search,
                    "Authenticated vault memory is ranked in process by text, features, and recency; results are deduplicated and token-bounded.",
                    11, self.colors["muted"], wraplength=920).pack(anchor="w", pady=(7, 0))
        body = tk.PanedWindow(page, orient="horizontal", bg=page["bg"], bd=0, sashwidth=6)
        body.pack(fill="both", expand=True)
        left = self._card(body, 10); right = self._card(body, 10); body.add(left); body.add(right)
        self._label(left, "Chromographic retrieval", 13, bold=True).pack(anchor="w", pady=(0, 6))
        self.chroma_canvas = tk.Canvas(left, bg=self.colors["deep"], highlightthickness=0, height=210)
        self.chroma_canvas.pack(fill="both", expand=True)
        self._label(right, "Bounded context pack", 13, bold=True).pack(anchor="w", pady=(0, 6))
        self.memory_output = tk.Text(right, bg=self.colors["deep"], fg=self.colors["fg"], insertbackground=self.colors["mint"],
                                     relief="flat", bd=8, wrap="word", height=18)
        self.memory_output.pack(fill="both", expand=True)
        self.memory_output.insert("1.0", "Select a working set or enter a query. Memory loads automatically when this tab opens.")
        self.chroma_canvas.create_text(24, 24, anchor="nw", text="Memory working set will load here.",
                                       fill=self.colors["muted"], font=("TkDefaultFont", -11))

    def _build_poc_fleet(self):
        page = self.pages["POC Fleet"]
        self.fleet_store = FleetStore(self.store.data_dir / "poc-fleet.sqlite3")
        self._fleet_active = False
        self._fleet_worker_thread = None
        self._fleet_poll = None
        self._fleet_terminal_summary = ''
        self._fleet_queue = queue.Queue()
        self._fleet_checks = {}
        self._fleet_review_edits = {}
        self._fleet_page = 0
        self._fleet_page_size = 40
        setup = self._card(page, 11); setup.pack(fill="x", pady=(0, 9))
        self._label(setup, "BOUNDED POC IDEA FLEET", 14, self.colors["mint"], True).pack(anchor="w")
        self._label(
            setup,
            "Generates untrusted, deduplicated hypotheses only. Checking APPROVE changes local review state; "
            "it does not execute a POC. Workers receive the active GUI task captured at launch.",
            11, self.colors["muted"], wraplength=1050,
        ).pack(anchor="w", pady=(4, 8))
        self._label(setup, f"Saved POC database · {self.fleet_store.path}",
                    9, self.colors["muted"], wraplength=1050).pack(anchor="w", pady=(0, 6))
        controls = tk.Frame(setup, bg=setup["bg"]); controls.pack(fill="x")
        from secure_store import get_app_setting
        task = self._current_fleet_task()
        self._fleet_task_label = task['label']
        self.fleet_objective = tk.StringVar(value=task['objective'])
        self.fleet_repository = tk.StringVar(value=get_app_setting('fleet.repository_path', ''))
        self.fleet_scope = tk.StringVar(value=get_app_setting('fleet.source_scopes', ''))
        for title, variable in (('Active task objective', self.fleet_objective),
                                ('Local repository for this task', self.fleet_repository),
                                ('Source focus (comma-separated relative paths; blank reviews all supported source)', self.fleet_scope)):
            row = tk.Frame(setup, bg=setup['bg']); row.pack(fill='x', pady=3, before=controls)
            self._label(row, title, 10, self.colors['muted'], True).pack(anchor='w')
            tk.Entry(row, textvariable=variable, bg=self.colors['deep'], fg=self.colors['fg'],
                     insertbackground=self.colors['mint'], relief='flat', bd=5).pack(side='left', fill='x', expand=True)
            if variable is self.fleet_repository:
                self._button(row, 'Browse', self._choose_fleet_repository).pack(side='right', padx=5)
        self._label(setup, 'Codex CLI uses your signed-in plan and a fixed job/time limit. Dollar prices and budget apply to OpenAI API only.',
                    10, self.colors['muted'], wraplength=1000).pack(anchor='w', pady=4, before=controls)
        self.fleet_model = tk.StringVar(value="gpt-6-sol")
        runtime = SwarmRuntime.load()
        self.fleet_workers = tk.StringVar(value=str(runtime.workers))
        self.fleet_seconds = tk.StringVar(value="1800")
        self.fleet_budget = tk.StringVar(value="15")
        self.fleet_input_price = tk.StringVar(value="")
        self.fleet_output_price = tk.StringVar(value="")
        self.fleet_transport = tk.StringVar(value="Codex CLI")
        self.fleet_seed = tk.StringVar(value='0')
        self.fleet_mode = tk.StringVar(value=next(mode for mode in SWARM_MODES
                                                if MODE_CAPACITY[mode] >= runtime.workers))
        self.fleet_pause_policy = tk.StringVar(value="manual")
        self._fleet_api_boxes = []
        for index, (title, variable, width) in enumerate((
            ("Exact model", self.fleet_model, 22), ("Workers", self.fleet_workers, 6),
            ("Seconds", self.fleet_seconds, 6), ('Pass seed', self.fleet_seed, 7),
            ("API budget $", self.fleet_budget, 7),
            ("API input $/1M", self.fleet_input_price, 10),
            ("API output $/1M", self.fleet_output_price, 10),
        )):
            box = tk.Frame(controls, bg=controls["bg"])
            box.grid(row=index // 4, column=index % 4, sticky='ew', padx=(0, 7), pady=2)
            controls.grid_columnconfigure(index % 4, weight=1)
            if index >= 4:
                self._fleet_api_boxes.append(box)
            self._label(box, title, 9, self.colors["muted"], True).pack(anchor="w")
            tk.Entry(box, textvariable=variable, width=width, bg=self.colors["deep"],
                     fg=self.colors["fg"], insertbackground=self.colors["mint"], relief="flat",
                     bd=5).pack()
        self.fleet_run = self._button(controls, "Generate ideas", self._start_fleet, True)
        self.fleet_run.grid(row=2, column=0, sticky='w', pady=5)
        transport = tk.OptionMenu(controls, self.fleet_transport, "Codex CLI", "OpenAI API",
                                  command=lambda _value: self._show_fleet_api_fields())
        transport.configure(bg=self.colors["deep"], fg=self.colors["fg"], relief="flat", bd=0,
                            activebackground=self.colors["edge"], activeforeground=self.colors["fg"])
        transport["menu"].configure(bg=self.colors["panel"], fg=self.colors["fg"])
        transport.grid(row=2, column=1, sticky='w', padx=5, pady=5)
        mode = tk.OptionMenu(controls, self.fleet_mode, *SWARM_MODES,
                             command=self._fleet_mode_changed)
        mode.configure(bg=self.colors["deep"], fg=self.colors["fg"], relief="flat", bd=0,
                       activebackground=self.colors["edge"], activeforeground=self.colors["fg"])
        mode["menu"].configure(bg=self.colors["panel"], fg=self.colors["fg"])
        mode.grid(row=2, column=2, sticky='w', padx=5, pady=5)
        policy = tk.OptionMenu(controls, self.fleet_pause_policy, *PAUSE_POLICIES)
        policy.configure(bg=self.colors["deep"], fg=self.colors["fg"], relief="flat", bd=0,
                         activebackground=self.colors["edge"], activeforeground=self.colors["fg"])
        policy["menu"].configure(bg=self.colors["panel"], fg=self.colors["fg"])
        policy.grid(row=2, column=3, sticky='w', padx=5, pady=5)
        self._show_fleet_api_fields()
        self.fleet_status = self._label(setup, "IDLE · no paid request prepared", 10, self.colors["cyan"], True)
        self.fleet_status.pack(anchor="w", pady=(8, 0))
        self.fleet_progress = self._label(setup, '', 10, self.colors['muted'], wraplength=1000)
        self.fleet_progress.pack(anchor='w', pady=3)
        self._label(setup, "AUTH · choose signed-in Codex CLI or API-project Daybreak Blue",
                    10, self.colors["purple"], True).pack(anchor="w", pady=(3, 0))

        actions = tk.Frame(page, bg=page["bg"]); actions.pack(fill="x", pady=(0, 7))
        self._button(actions, "Refresh", self._refresh_fleet).pack(side="left")
        self._button(actions, 'Stop fleet', self._stop_fleet).pack(side='left', padx=5)
        self._button(actions, 'Review receipts', self._show_review_receipts).pack(side='left', padx=5)
        self._button(actions, 'Gaps / next pass', self._show_review_gaps).pack(side='left', padx=5)
        self._button(actions, "Apply checkbox reviews", self._apply_fleet_reviews, True).pack(side="left", padx=7)
        self._button(actions, "Older", lambda: self._change_fleet_page(1)).pack(side="right", padx=3)
        self._button(actions, "Newer", lambda: self._change_fleet_page(-1)).pack(side="right", padx=3)
        self.fleet_page_label = self._label(actions, "Loading saved POCs…", 10, self.colors["muted"])
        self.fleet_page_label.pack(side="right", padx=8)
        outer = self._card(page, 8); outer.pack(fill="both", expand=True)
        self.fleet_canvas = tk.Canvas(outer, bg=outer["bg"], highlightthickness=0)
        scrollbar = ttk.Scrollbar(outer, orient="vertical", command=self.fleet_canvas.yview)
        self.fleet_rows = tk.Frame(self.fleet_canvas, bg=outer["bg"])
        self.fleet_rows.bind("<Configure>", lambda _e: self.fleet_canvas.configure(
            scrollregion=self.fleet_canvas.bbox("all")))
        self.fleet_canvas.create_window((0, 0), window=self.fleet_rows, anchor="nw")
        self.fleet_canvas.configure(yscrollcommand=scrollbar.set)
        self.fleet_canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        self._refresh_fleet()
        previous = self.fleet_store.latest_campaign()
        self._fleet_campaign_id = previous['id'] if previous else ''
        self._sync_fleet_progress()
        if previous and previous['state'] == 'running':
            self._fleet_active = True
            self.fleet_run.configure(state='disabled')
            self._schedule_fleet_poll()

    def _stop_fleet(self):
        self.fleet_store.request_stop('operator request from POC Fleet')
        self.fleet_status.configure(text='Stop requested; waiting for active workers to exit.')

    def _show_fleet_api_fields(self):
        for box in self._fleet_api_boxes:
            if self.fleet_transport.get() == 'OpenAI API':
                box.grid()
            else:
                box.grid_remove()

    def _show_review_receipts(self):
        if not self._fleet_campaign_id:
            return self.notify('No fleet campaign is available.')
        from fleet_review import ReviewLedger
        ledger = ReviewLedger(self.fleet_store.path.parent, self._fleet_campaign_id)
        manifest = ledger.manifest()
        records = ledger.records()
        window = tk.Toplevel(self); window.title('Fleet review receipts · unverified observations')
        window.geometry('1000x650')
        view = tk.Text(window, wrap='word', bg=self.colors['deep'], fg=self.colors['fg'])
        view.pack(fill='both', expand=True)
        view.insert('end', json.dumps({'coverage': ledger.summary(manifest.get('eligible_paths', [])),
                                     'task': manifest.get('task'), 'receipts': records}, indent=2))
        if not records:
            view.insert('end', '\nNo receipts were recorded by this campaign version.')
        view.configure(state='disabled')

    def _sync_fleet_progress(self):
        previous = self.fleet_store.latest_campaign()
        if not previous or (self._fleet_campaign_id and previous['id'] != self._fleet_campaign_id):
            return False
        counts = previous['jobs']
        total = sum(counts.values())
        finished = sum(counts.get(key, 0) for key in ('complete', 'duplicate', 'no_finding', 'inconclusive', 'failed'))
        self.fleet_progress.configure(text=(f"{previous['config'].get('task_label') or 'Fleet'} · "
            f"{finished}/{total} finished · {counts.get('leased', 0)} active · {counts.get('queued', 0)} queued · "
            f"{counts.get('no_finding', 0)} no supported finding · {counts.get('inconclusive', 0)} inconclusive · "
            f"{counts.get('complete', 0)} unverified candidates · "
            f"{counts.get('failed', 0)} failed · {previous['state']}"))
        terminal = previous['state'] in {'stopped', 'failed'}
        if terminal and self._fleet_terminal_summary != previous['id']:
            self.fleet_status.configure(text=(f"{previous['state'].upper()} · "
                f"{counts.get('complete', 0)} unverified candidates · {counts.get('no_finding', 0)} no finding · "
                f"{counts.get('failed', 0)} failed · {previous['stop_reason']}"))
        return terminal

    def _show_review_gaps(self):
        if not self._fleet_campaign_id:
            return self.notify('No fleet campaign is available.')
        from fleet_review import ReviewLedger, coverage_gaps, prepare_followup
        ledger = ReviewLedger(self.fleet_store.path.parent, self._fleet_campaign_id)
        manifest, records = ledger.manifest(), ledger.records()
        gaps = coverage_gaps(manifest, records)
        window = tk.Toplevel(self); window.title('Fleet provenance gaps and next pass')
        window.geometry('960x620'); window.configure(bg=self.colors['bg'])
        self._label(window, gaps['meaning'], 11, self.colors['orange'], wraplength=920).pack(padx=12, pady=12)
        self._label(window, f"{gaps['eligible']} eligible paths · {gaps['reported_eligible']} model-reported · "
                    f"{gaps['observed_eligible']} observed command paths", 11, self.colors['fg']).pack(pady=5)
        frame = tk.Frame(window); frame.pack(fill='both', expand=True, padx=12)
        tree = ttk.Treeview(frame, columns=('directory', 'eligible', 'report', 'observation'), show='headings')
        for key, title, width in (('directory', 'Directory', 420), ('eligible', 'Eligible files', 95),
                                  ('report', 'Without report', 130), ('observation', 'Without observation', 155)):
            tree.heading(key, text=title); tree.column(key, width=width)
        scrollbar = ttk.Scrollbar(frame, orient='vertical', command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side='right', fill='y'); tree.pack(side='left', fill='both', expand=True)
        rows = gaps['directories']
        for index, row in enumerate(rows):
            tree.insert('', 'end', iid=str(index), values=(row['directory'], row['eligible'],
                        row['without_report'], row['without_observation']))
        questions = tk.Text(window, height=5, wrap='word', bg=self.colors['deep'], fg=self.colors['muted'])
        questions.pack(fill='x', padx=12, pady=8)
        questions.insert('end', 'Unverified questions from prior workers:\n' +
                         ('\n'.join(gaps['unresolved_questions']) or 'None recorded.'))
        questions.configure(state='disabled')
        def prepare():
            if self._fleet_active:
                return self.notify('Wait for the active campaign to finish before preparing a follow-up.')
            chosen = tree.selection()
            if not chosen:
                return self.notify('Select a directory first.')
            try:
                plan = prepare_followup(manifest, records, self.fleet_repository.get().strip(),
                                        rows[int(chosen[0])]['directory'], int(self.fleet_seed.get()))
            except (OSError, ValueError, RuntimeError) as exc:
                return self.notify(str(exc))
            self.fleet_scope.set(','.join(plan['source_scopes']))
            self.fleet_seed.set(str(plan['assignment_seed']))
            self.fleet_objective.set(plan['objective'])
            self.fleet_status.configure(text='READY · follow-up prepared; Generate ideas starts the bounded pass.')
            window.destroy()
        self._button(window, 'Prepare selected directory (does not start)', prepare, True).pack(pady=12)

    def _fleet_mode_changed(self, mode):
        if mode in MODE_CAPACITY:
            self.fleet_workers.set(str(MODE_CAPACITY[mode]))

    def _fleet_config(self):
        api = self.fleet_transport.get() == 'OpenAI API'
        return FleetConfig(
            models=tuple(item.strip() for item in self.fleet_model.get().split(",") if item.strip()),
            workers=int(self.fleet_workers.get()), duration_seconds=int(self.fleet_seconds.get()),
            budget_usd=float(self.fleet_budget.get()), max_output_tokens=1200,
            input_usd_per_million=float(self.fleet_input_price.get()) if api else 0,
            output_usd_per_million=float(self.fleet_output_price.get()) if api else 0,
            swarm_mode=self.fleet_mode.get(), pause_policy=self.fleet_pause_policy.get(),
            repository_path=self.fleet_repository.get().strip(),
            billing_mode='api' if api else 'codex_plan',
            task_label=self._fleet_task_label, task_objective=self.fleet_objective.get(),
            request_interval_seconds=5 if api else 0.1,
            source_scopes=tuple(part.strip() for part in self.fleet_scope.get().split(',') if part.strip()),
            assignment_seed=int(self.fleet_seed.get()),
        ).validate()

    def _current_fleet_task(self):
        context = self.task_context_provider() if self.task_context_provider else {}
        context = dict(context or {})
        selection = self.engagement_tree.selection()
        engagements = self.store.list('engagements')
        selected = next((row for row in engagements if selection and row['id'] == selection[0]), None)
        if selected is None and len(engagements) == 1:
            selected = engagements[0]
        if selected:
            context = {'label': selected['program'],
                       'objective': selected['program'] + '\n' + (selected.get('summary') or '')}
        return {'label': str(context.get('label') or 'Active source review')[:500],
                'objective': str(context.get('objective') or 'Review the selected repository for supported High/Critical security defects.')[:6000]}

    def _choose_fleet_repository(self):
        path = filedialog.askdirectory(parent=self, title='Repository for the active task')
        if path:
            self.fleet_repository.set(path)
            self.fleet_scope.set('')

    def _start_fleet(self):
        from secure_store import load_api_key
        if self._fleet_active:
            return
        try:
            config = self._fleet_config()
            if not config.task_objective:
                raise ValueError('Enter the active task objective before starting workers.')
            from secure_store import set_app_setting
            set_app_setting('fleet.repository_path', config.repository_path)
            set_app_setting('fleet.source_scopes', ','.join(config.source_scopes))
            runtime = SwarmRuntime.load()
            admitted = min(config.workers, runtime.admitted_parallelism())
            control = self.fleet_store.control_status()
            remaining = control["cooldown_until"] - time.time()
            if remaining > 0:
                raise ValueError(f"Provider cooldown is active for {int(remaining) + 1} more seconds.")
            if control["stop_requested"]:
                self.fleet_store.clear_stop()
            transport = self.fleet_transport.get()
            api_key = ""
            if transport == "OpenAI API":
                api_key = os.getenv("OPENAI_API_KEY", "").strip() or load_api_key()
                if not api_key:
                    raise ValueError("Save an OpenAI API key in Settings first.")
            else:
                CodexCLIProvider(cwd=Path(config.repository_path) if config.repository_path else Path(__file__).resolve().parent).close()
            campaign = self.fleet_store.create_campaign(config, jobs=config.workers)
        except Exception as exc:
            messagebox.showerror("POC Fleet setup", str(exc), parent=self)
            return
        self._fleet_active = True
        self._fleet_campaign_id = campaign
        self._fleet_terminal_summary = ''
        self.fleet_run.configure(state="disabled")
        self.fleet_status.configure(text=f"RUNNING · {config.workers} workers · {admitted} processes · generation only", fg=self.colors["mint"])

        def worker():
            provider = None
            try:
                if transport == "OpenAI API":
                    provider = OpenAIStreamProvider(
                        api_key, cyber_access_program=config.cyber_access_program
                    )
                else:
                    provider = CodexCLIProvider(cwd=Path(config.repository_path) if config.repository_path else Path(__file__).resolve().parent,
                                                timeout_seconds=180)
                result = FleetRunner(
                    self.fleet_store, provider,
                    emit=lambda job, kind, delta: self._fleet_queue.put((kind, job, delta)),
                    parallelism=admitted,
                ).run(campaign, config)
                self._fleet_queue.put(("done", campaign, result))
            except Exception as exc:
                self.fleet_store.fail_campaign(campaign, type(exc).__name__ + ': ' + str(exc)[:400])
                self._fleet_queue.put(("error", campaign, str(exc)[:2000]))
            finally:
                if provider is not None:
                    provider.close()
        self._fleet_worker_thread = threading.Thread(target=worker, daemon=True, name="daybreak-poc-fleet")
        self._fleet_worker_thread.start()
        self._schedule_fleet_poll()

    def _schedule_fleet_poll(self):
        if self._fleet_poll is not None:
            self.after_cancel(self._fleet_poll)
        self._fleet_poll = self.after(150, self._poll_fleet)

    def _poll_fleet(self):
        self._fleet_poll = None
        if not self.winfo_exists():
            return
        terminal = False
        try:
            while True:
                kind, identity, payload = self._fleet_queue.get_nowait()
                if kind in {"accepted", "duplicate"}:
                    self.fleet_status.configure(text=f"RUNNING · last event {kind} · {identity}")
                    self._refresh_fleet()
                elif kind == "done":
                    self._fleet_terminal_summary = identity
                    cost = (f"reserved ≤ ${payload['reserved_usd_upper_bound']:.4f}" if
                            payload.get('api_cost_estimate_available', True) else 'Codex plan usage · API cost N/A')
                    counts = payload.get('job_counts', {})
                    self.fleet_status.configure(
                        text=(f"STOPPED · {payload['candidate_count']} unverified candidates · "
                              f"{counts.get('no_finding', 0)} no finding · {counts.get('failed', 0)} failed · {cost} · "
                              f"{counts.get('inconclusive', 0)} inconclusive · "
                              f"memory errors {payload.get('memory_errors', 0)} · "
                              f"{payload['stop_reason']}"), fg=self.colors["cyan"])
                    terminal = True
                    self._refresh_fleet()
                elif kind == "memory_error":
                    self.fleet_status.configure(text='SHARED MEMORY ERROR · ' + str(payload)[:200],
                                                fg=self.colors['red'])
                elif kind == "worker_error":
                    self.fleet_status.configure(text="RUNNING · worker failed · " + str(payload)[:200],
                                                fg=self.colors["red"])
                elif kind == 'no_finding':
                    self.fleet_status.configure(text='RUNNING · worker finished with no supported finding · ' + identity)
                elif kind == 'inconclusive':
                    self.fleet_status.configure(text='RUNNING · incomplete review held · ' + identity)
                elif kind == "error":
                    self._fleet_terminal_summary = identity
                    self.fleet_status.configure(text="FAILED · " + str(payload)[:300], fg=self.colors["red"])
                    terminal = True
        except queue.Empty:
            pass
        terminal = self._sync_fleet_progress() or terminal
        worker = self._fleet_worker_thread
        # The backend can finish before the worker queues its final summary.
        # Wait until that worker exits and all of its queued UI events drain.
        drained = worker is None or (not worker.is_alive() and self._fleet_queue.empty())
        if terminal and drained:
            self._fleet_active = False
            self.fleet_run.configure(state="normal")
        elif self.winfo_exists():
            self._schedule_fleet_poll()

    def _change_fleet_page(self, direction):
        total = self.fleet_store.candidate_count()
        last_page = max(0, (total - 1) // self._fleet_page_size)
        self._fleet_page = max(0, min(last_page, self._fleet_page + direction))
        self._refresh_fleet()

    def _refresh_fleet(self):
        self._collect_fleet_review_edits()
        for child in self.fleet_rows.winfo_children():
            child.destroy()
        self._fleet_checks = {}
        total = self.fleet_store.candidate_count()
        last_page = max(0, (total - 1) // self._fleet_page_size)
        self._fleet_page = min(self._fleet_page, last_page)
        offset = self._fleet_page * self._fleet_page_size
        self.fleet_page_label.configure(text=(
            f"Saved POCs {offset + 1}-{min(total, offset + self._fleet_page_size)} of {total}"
            if total else "No saved POCs"))
        if not total:
            self._label(self.fleet_rows, "No saved POCs yet.", 11, self.colors["muted"]).pack(anchor="w", padx=8, pady=8)
            return
        for row in self.fleet_store.recent_candidates(limit=self._fleet_page_size, offset=offset):
            card = tk.Frame(self.fleet_rows, bg=self.colors["deep"], padx=8, pady=7,
                            highlightbackground=self.colors["edge"], highlightthickness=1)
            card.pack(fill="x", padx=3, pady=3)
            self._label(card, row['title'], 11, bold=True, wraplength=820).pack(anchor='w', pady=(0, 5))
            actions = tk.Frame(card, bg=card['bg']); actions.pack(fill='x')
            original = row['review_state'] == 'approved'
            selected = tk.BooleanVar(value=self._fleet_review_edits.get(row['id'], original))
            self._fleet_checks[row["id"]] = (selected, original)
            tk.Checkbutton(actions, text="APPROVE", variable=selected, bg=card["bg"], fg=self.colors["mint"],
                           selectcolor=self.colors["panel"], activebackground=card["bg"],
                           activeforeground=self.colors["mint"]).pack(side="left")
            self._button(actions, 'Inspect evidence', lambda record=dict(row): self._inspect_fleet(record)).pack(side='left', padx=8)
            self._button(actions, "Thumbs up", lambda cid=row["id"]: self._vote_fleet(cid, 1)).pack(side="right")
            self._button(actions, "Thumbs down", lambda cid=row["id"]: self._vote_fleet(cid, -1)).pack(side="right", padx=5)
            review_label = ("previously approved · review again" if row["review_state"] == "needs_reapproval"
                            and row.get("prior_state") == "approved" else row["review_state"])
            self._label(actions, f"similarity {row['nearest_score']:.2f} · {review_label} · rating {row['rating']}",
                        9, self.colors["muted"]).pack(side="right", padx=8)

    def _inspect_fleet(self, record):
        try:
            document = json.loads(record['document_json'])
        except (KeyError, TypeError, ValueError):
            return self.notify('The saved candidate document is unavailable or invalid.')
        window = tk.Toplevel(self); window.title('Fleet candidate · source evidence')
        window.geometry('1000x650'); window.configure(bg=self.colors['bg'])
        self._label(window, 'Candidate evidence · model claims require independent validation',
                    12, self.colors['orange'], True).pack(anchor='w', padx=12, pady=12)
        self._button(window, 'Prepare local report draft', lambda: self._report_builder({
            'title': document.get('title', record.get('title', 'Source-review candidate')),
            'severity': 'Unknown', 'status': 'draft',
            'body': self._candidate_draft_body(document),
        })).pack(anchor='w', padx=12, pady=(0, 8))
        frame = tk.Frame(window, bg=self.colors['bg']); frame.pack(fill='both', expand=True, padx=12, pady=(0, 12))
        view = tk.Text(frame, wrap='word', bg=self.colors['deep'], fg=self.colors['fg'])
        scroll = ttk.Scrollbar(frame, orient='vertical', command=view.yview)
        view.configure(yscrollcommand=scroll.set)
        scroll.pack(side='right', fill='y'); view.pack(side='left', fill='both', expand=True)
        view.insert('end', json.dumps({'id': record.get('id'), 'review_state': record.get('review_state'),
                                     'execution_state': record.get('execution_state'), 'document': document}, indent=2))
        view.configure(state='disabled')
        return window

    @staticmethod
    def _candidate_draft_body(document):
        sections = [
            ('Validation status', 'Unverified source-review candidate. No executed reproduction is established by this draft. '
             'Severity, impact and duplicate status require independent review.'),
            ('Summary (model claim)', document.get('mechanism', '')),
            ('Inspected revision', document.get('source_revision', 'Not recorded')),
            ('Source anchor', document.get('source_anchor', '')),
            ('Source evidence (model report)', document.get('evidence', '')),
            ('Proposed trigger (not executed)', document.get('guest_trigger', '')),
            ('Expected observable (not observed)', document.get('observable', '')),
            ('Negative control to verify', document.get('negative_control', '')),
            ('Stop condition', document.get('stop_condition', '')),
            ('Duplicate review', document.get('duplicate_status', 'Not verified')),
            ('Runtime evidence', 'Not recorded. Add actual request results, an authorized control, '
             'an unauthorized control and original-application version before claiming reproduction.'),
        ]
        return '\n\n'.join('## ' + title + '\n\n' + str(value) for title, value in sections) + '\n'

    def _vote_fleet(self, candidate_id, rating):
        self.fleet_store.vote(candidate_id, rating)
        self._refresh_fleet()

    def _apply_fleet_reviews(self):
        self._collect_fleet_review_edits()
        changed = 0; failures = []
        for candidate_id, approved in list(self._fleet_review_edits.items()):
            try:
                self.fleet_store.review(candidate_id, approved)
            except Exception as exc:
                failures.append(str(exc)[:200])
                continue
            self._fleet_review_edits.pop(candidate_id)
            if candidate_id in self._fleet_checks:
                selected, _ = self._fleet_checks[candidate_id]
                self._fleet_checks[candidate_id] = (selected, approved)
            changed += 1
        self.notify(f"Saved {changed} individual POC review changes; no POC was executed")
        if failures:
            self.notify(f'{len(failures)} review changes remain unsaved: ' + failures[0])
        self._refresh_fleet()

    def _collect_fleet_review_edits(self):
        for candidate_id, (selected, original) in self._fleet_checks.items():
            if selected.get() != original:
                self._fleet_review_edits[candidate_id] = selected.get()
            else:
                self._fleet_review_edits.pop(candidate_id, None)

    def _on_tab_changed(self, _event=None):
        try:
            selected = self.tabs.tab(self.tabs.select(), "text")
        except tk.TclError:
            return
        if selected == "Memory Surface" and not self._memory_loaded and not self._memory_busy:
            self.after(50, self.search_memory)
        if selected == 'POC Fleet' and not self._fleet_active:
            context = self._current_fleet_task()
            if context['label'] != self._fleet_task_label:
                self._fleet_task_label = context['label']
                self.fleet_objective.set(context['objective'])
        if selected == 'Test Sandbox' and not self._sandbox_busy:
            try:
                self._sandbox_refresh_choices()
            except Exception as exc:
                self.notify('Could not refresh sandbox choices: ' + str(exc)[:300])

    def _memory_suggestion(self, query):
        self.memory_query.set(query)
        self.search_memory()

    def _refresh_memory_health(self):
        overview = self.store.memory_overview()
        state = "ready"
        backend = "encrypted vault + in-memory ranking"
        kinds = " · ".join(f"{kind} {count}" for kind, count in list(overview["kinds"].items())[:4])
        self.memory_health.configure(
            text=f'{overview["cards"]:,} cards · {backend} · {state} · {overview["used"]} reused'
                 + (f" · {kinds}" if kinds else "")
        )

    def _build_integrations(self):
        page = self.pages["Integrations"]
        summary = self._card(page, 12); summary.pack(fill="x", pady=(0, 9))
        self._label(summary, f"{len(INTEGRATIONS)} integration surfaces", 15, self.colors["mint"], True).pack(anchor="w")
        self._label(summary,
                    "Live-read means implemented read-only API support. Adapter means a typed extension point, not a claim of an active connection.",
                    11, self.colors["muted"], wraplength=940).pack(anchor="w", pady=(4, 0))
        card = self._card(page, 10); card.pack(fill="both", expand=True)
        wrap = tk.Frame(card, bg=card["bg"]); wrap.pack(fill="both", expand=True)
        self.integration_tree = self._tree(wrap, (("name", "Integration"), ("lane", "Lane"), ("mode", "Mode"), ("purpose", "Purpose")),
                                           {"name": 230, "lane": 110, "mode": 120, "purpose": 520})
        for item in INTEGRATIONS:
            self.integration_tree.insert("", "end", iid=item["id"], values=(item["name"], item["lane"], item["mode"], item["purpose"]))

    def _schedule_poll(self):
        self._poll = self.after(2500, self._poll_revision)

    def _poll_revision(self):
        try:
            self._drain_events()
            if self._sandbox_busy:
                state = 'stopping' if self._sandbox_cancel.is_set() else 'running'
                self.sandbox_status.configure(text=f'{self._sandbox_operation} · {state} · {int(time.monotonic()-self._sandbox_started)}s elapsed')
            if self.store.revision() != self._revision:
                self.refresh()
        finally:
            if self.winfo_exists():
                self._schedule_poll()

    def _drain_events(self):
        while True:
            try:
                event = self._events.get_nowait()
            except queue.Empty:
                return
            kind, payload = event[0], event[1]
            if kind == 'sandbox_result':
                self._sandbox_set_busy(False); self._sandbox_runner = None
                result = payload.get('result') or {}
                self.sandbox_status.configure(text=payload['operation'] + ' · ' +
                    (result.get('verdict', 'complete') if isinstance(result, dict) else 'complete')
                    if not payload.get('error') else 'Operation failed')
                # Display the completed operation even if saving a preference
                # fails. A failed preference must not discard later UI events.
                self._sandbox_render_output(json.dumps(payload, indent=2))
                try:
                    from secure_store import set_app_setting
                    if isinstance(result, dict) and result.get('schema') == 'daybreak.sandbox-run.v1':
                        set_app_setting('sandbox.last_receipt', 'sandbox/run/' + result['id'])
                    if isinstance(result, dict) and result.get('rootfs'):
                        self.sandbox_rootfs.set(result['rootfs'])
                        set_app_setting('sandbox.rootfs', result['rootfs'])
                except Exception as exc:
                    self.notify('Result displayed; could not save sandbox preference: ' + str(exc)[:300])
                continue
            if kind == "memory_result":
                self._render_memory(payload)
                continue
            if kind == "memory_error":
                self._memory_busy = False
                self.notify("Memory retrieval failed · " + str(payload)[:180])
                continue
            if kind == "memory_rebuilt":
                self._memory_busy = False
                self._refresh_memory_health()
                self.notify(f"Checked {payload} encrypted memory cards.")
                self.search_memory()
                continue
            if kind == "refresh":
                self.refresh(force=True)
            self.notify(payload)

    def refresh(self, force=False):
        revision = self.store.revision()
        if not force and revision == self._revision:
            return
        self._revision = revision
        stats = self.store.stats()
        for key, label in self.stat_labels.items():
            label.configure(text=f"{stats.get(key, 0):,}")
        self.backend_label.configure(text=f"Encrypted memory ●   /   rev {revision}")
        self._refresh_memory_health()
        self._clear_tree(self.events_tree)
        for row in self.store.list("events", limit=40):
            self.events_tree.insert("", "end", values=(row["at"], row["kind"], row["detail"]))
        engagement_selection = self.engagement_tree.selection()
        self._clear_tree(self.engagement_tree)
        for row in self.store.list("engagements"):
            self.engagement_tree.insert("", "end", iid=row["id"], values=(row["platform"], row["program"], row["handle"], row["status"]))
        self._restore_tree_selection(self.engagement_tree, engagement_selection)
        self.refresh_scopes()
        run_selection = self.run_tree.selection()
        self._clear_tree(self.run_tree)
        for row in self.store.list("runs"):
            self.run_tree.insert("", "end", iid=row["id"], values=(row["name"], row["target"], row["engine"], row["status"], row["receipt_path"]))
        self._restore_tree_selection(self.run_tree, run_selection)
        report_selection = self.report_tree.selection()
        self._clear_tree(self.report_tree)
        for row in self.store.list("reports"):
            self.report_tree.insert("", "end", iid=row["id"], values=(
                row["title"], row["platform"], row["severity"],
                row["lifecycle"] or ("closed" if row["closed_at"] else "unknown"),
                lifecycle_age(row), row["waiting_on"], row["response_state"],
                row["last_activity_at"] or "unknown",
            ))
        self._restore_tree_selection(self.report_tree, report_selection)

    def _selected_engagement(self):
        selection = self.engagement_tree.selection()
        return selection[0] if selection else ""

    def refresh_scopes(self):
        selection = self.scope_tree.selection()
        self._clear_tree(self.scope_tree)
        engagement = self._selected_engagement()
        for row in self.store.list("scopes"):
            if engagement and row["engagement_id"] != engagement:
                continue
            bounty = "—" if row.get("bounty_eligible") is None else "YES" if row["bounty_eligible"] else "NO"
            self.scope_tree.insert("", "end", iid=row["id"], values=("IN" if row["in_scope"] else "OUT", bounty, row["asset_type"], row["asset"], row["max_severity"], row["source"]))
        self._restore_tree_selection(self.scope_tree, selection)

    @staticmethod
    def _restore_tree_selection(tree, selection):
        remaining = tuple(item for item in selection if tree.exists(item))
        if remaining:
            tree.selection_set(remaining)
            tree.focus(remaining[0])

    def add_engagement(self):
        platform = simpledialog.askstring("New engagement", "Platform (HackerOne, Bugcrowd, or other)", parent=self)
        if platform is None: return
        program = simpledialog.askstring("New engagement", "Program name", parent=self)
        if not program: return
        handle = simpledialog.askstring("New engagement", "Program handle (optional)", parent=self) or ""
        try:
            self.store.add_engagement(platform, program, handle=handle)
            self.refresh(force=True); self.notify("Bounty engagement added.")
        except ValueError as exc: messagebox.showerror("Cannot add engagement", str(exc), parent=self)

    def add_scope(self):
        engagement = self._selected_engagement()
        if not engagement:
            return self.notify("Select an engagement before adding scope.")
        asset_type = simpledialog.askstring("Scope asset", "Asset type (URL, domain, mobile, repository, CIDR, other)", parent=self)
        if not asset_type: return
        asset = simpledialog.askstring("Scope asset", "Exact asset", parent=self)
        if not asset: return
        in_scope = messagebox.askyesno("Scope boundary", "Is this asset explicitly in scope?\n\nChoose No to record an exclusion.", parent=self)
        notes = simpledialog.askstring("Scope asset", "Rules or constraints (optional)", parent=self) or ""
        self.store.add_scope(engagement, asset_type, asset, in_scope=in_scope, notes=notes)
        self.refresh(force=True); self.notify("Scope ledger updated.")

    def add_run(self):
        name = simpledialog.askstring("Run surface", "Run name", parent=self)
        if not name: return
        target = simpledialog.askstring("Run surface", "Target or artifact label", parent=self) or ""
        engine = simpledialog.askstring("Run surface", "Engine/tool", parent=self) or "Daybreak"
        self.store.add_run(name, engagement_id=self._selected_engagement(), target=target, engine=engine)
        self.refresh(force=True); self.notify("Planned run surface recorded; nothing was executed.")

    def add_report(self):
        self._report_builder()

    def edit_report(self):
        report = self.store.get("reports", self._selected_report())
        if not report:
            return self.notify("Select a report first.")
        self._report_builder(report)

    def _report_builder(self, report=None):
        report = report or {}
        window = tk.Toplevel(self)
        window.title("Daybreak report builder")
        window.geometry("900x760")
        window.configure(bg=self.colors["bg"], padx=18, pady=16)
        window.transient(self.winfo_toplevel())
        window.grid_columnconfigure(1, weight=1)
        window.grid_rowconfigure(6, weight=1)
        fields = {
            "title": tk.StringVar(value=report.get("title", "")),
            "platform": tk.StringVar(value=report.get("platform", "")),
            "severity": tk.StringVar(value=report.get("severity", "Unknown")),
            "status": tk.StringVar(value=report.get("status", "draft")),
            "external_id": tk.StringVar(value=report.get("external_id", "")),
        }
        self._label(window, "REPORT BUILDER  /  HUMAN-REVIEWED DRAFT", 15, self.colors["mint"], True).grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 10))
        for row, (key, title) in enumerate((("title", "Title"), ("platform", "Platform"),
                                             ("severity", "Severity"), ("status", "Status"),
                                             ("external_id", "External ID")), 1):
            self._label(window, title, 11, self.colors["muted"], True).grid(row=row, column=0, sticky="w", padx=(0, 10), pady=4)
            tk.Entry(window, textvariable=fields[key], bg=self.colors["deep"], fg=self.colors["fg"],
                     insertbackground=self.colors["mint"], relief="flat", bd=7).grid(row=row, column=1, sticky="ew", pady=4)
        body_frame = self._card(window, 10); body_frame.grid(row=6, column=0, columnspan=2, sticky="nsew", pady=(10, 8))
        self._label(body_frame, "Submission body", 12, bold=True).pack(anchor="w", pady=(0, 6))
        body = tk.Text(body_frame, bg=self.colors["deep"], fg=self.colors["fg"], insertbackground=self.colors["mint"],
                       relief="flat", bd=8, wrap="word", undo=True)
        body.pack(fill="both", expand=True)
        template = ("## Summary\n\n\n## Authorized scope and affected asset\n\n\n## Impact\n\n\n"
                    "## Reproduction steps\n\n1. \n\n## Evidence and receipts\n\n\n"
                    "## Suggested remediation\n\n\n## Disclosure timeline\n\n")
        body.insert("1.0", report.get("body") or template)
        actions = tk.Frame(window, bg=window["bg"]); actions.grid(row=7, column=0, columnspan=2, sticky="ew")
        self._button(actions, "Cancel", window.destroy).pack(side="left")

        def save():
            title = fields["title"].get().strip()
            if not title:
                return messagebox.showerror("Report title required", "Enter a report title.", parent=window)
            self.store.save_report_draft(
                title,
                engagement_id=report.get("engagement_id") or self._selected_engagement(),
                platform=fields["platform"].get(), severity=fields["severity"].get(),
                status=fields["status"].get(), external_id=fields["external_id"].get(),
                body=body.get("1.0", "end-1c"),
                report_id=report.get("id"),
            )
            window.destroy(); self.refresh(force=True); self.notify("Report draft saved to the shared library.")

        self._button(actions, "Save draft", save, True).pack(side="right")

    def export_library(self):
        reference = self.store.export_library()
        self.notify("Bounty library saved in the encrypted vault · " + reference)

    def _selected_report(self):
        selection = self.report_tree.selection()
        return selection[0] if selection else ""

    def export_report(self):
        report = self.store.get("reports", self._selected_report())
        if not report: return self.notify("Select a report first.")
        content = (f"# {report['title']}\n\nPlatform: {report['platform'] or 'Unspecified'}\n\n"
                   f"Severity: {report['severity']}\n\nStatus: {report['status']}\n\n## Report\n\n{report['body']}\n")
        payload = content.encode("utf-8")
        logical_name = hashlib.sha256(str(report["id"]).encode("utf-8")).hexdigest()[:16]
        store = PocArtifactStore()
        receipt = store.put("bounty-reports", f"drafts/{logical_name}.md", payload,
                            media_type="text/markdown")
        if store.read("bounty-reports", receipt["artifact_id"]) != payload:
            raise RuntimeError("Encrypted report draft did not verify.")
        self.notify("Report draft saved in the encrypted vault · vault:bounty-reports:" +
                    receipt["artifact_id"])

    def open_report_atlas(self):
        report_id = self._selected_report()
        if not report_id: return self.notify("Select a report first.")
        path = self.store.atlas_report(report_id)
        if callable(self.report_open): self.report_open(path, "Atlas")

    def search_memory(self):
        if self._memory_busy:
            return self.notify("Memory operation already running.")
        query = self.memory_query.get().strip()
        if not query:
            return self.notify("Enter a memory query.")
        self._memory_busy = True
        self.memory_output.delete("1.0", "end")
        self.memory_output.insert("end", "Retrieving a bounded hybrid working set…")
        threading.Thread(target=self._memory_search_worker, args=(query,), daemon=True,
                         name="daybreak-memory-search").start()

    def _memory_search_worker(self, query):
        try:
            self._events.put(("memory_result", self.store.context_pack(query, limit=10, char_budget=7000)))
        except Exception as exc:
            self._events.put(("memory_error", str(exc)))

    def _render_memory(self, pack):
        self._memory_busy = False
        self._memory_loaded = True
        self.memory_output.delete("1.0", "end")
        self.memory_output.insert("end", json.dumps(pack, indent=2))
        self.chroma_canvas.delete("all")
        entries = pack["entries"]
        width = max(500, self.chroma_canvas.winfo_width())
        if not entries:
            self.chroma_canvas.create_text(24, 24, anchor="nw",
                                           text="No matching cards. Try Scope, Waiting, Receipts, or Active KVM.",
                                           fill=self.colors["muted"], font=("TkDefaultFont", -11))
        for index, entry in enumerate(entries):
            profile = entry.get("chroma_profile", {})
            y = 12 + index * 42
            bar = max(55, int((width - 215) * min(1.0, max(0.08, entry["score"]))))
            self.chroma_canvas.create_rectangle(12, y, 12 + bar, y + 27,
                                                fill=profile.get("base", entry["chroma"]), outline="")
            if profile.get("tension", 0):
                self.chroma_canvas.create_rectangle(12, y, 18, y + 27, fill=self.colors["orange"], outline="")
            recency_x = 12 + max(8, int(bar * profile.get("recency", 0) / 100))
            self.chroma_canvas.create_line(recency_x, y, recency_x, y + 27,
                                           fill=self.colors["cyan"], width=2)
            label = f'{entry["read_order"]:02d}  {entry["title"][:34]}  ·  {profile.get("tokens", 0)}t'
            self.chroma_canvas.create_text(23, y + 13, anchor="w", text=label,
                                           fill="#071018", font=("TkDefaultFont", -10, "bold"))
            self.chroma_canvas.create_text(width - 8, y + 13, anchor="e",
                                           text=f'E{profile.get("evidence", 0)} U{profile.get("uncertainty", 0)} X{profile.get("tension", 0)}',
                                           fill=self.colors["muted"], font=("TkDefaultFont", -9))
        self._refresh_memory_health()
        self.notify(f"Retrieved {len(entries)} bounded memory cards.")

    def rebuild_memory(self):
        if self._memory_busy:
            return self.notify("Memory operation already running.")
        self._memory_busy = True
        self.notify("Checking encrypted memory in the background…")
        threading.Thread(target=self._rebuild_memory_worker, daemon=True,
                         name="daybreak-memory-rebuild").start()

    def _rebuild_memory_worker(self):
        try:
            self._events.put(("memory_rebuilt", self.store.rebuild_index()))
        except Exception as exc:
            self._events.put(("memory_error", str(exc)))

    def sync_platforms(self):
        self.notify("Synchronizing read-only bounty platform data…")
        threading.Thread(target=self._sync_worker, daemon=True, name="daybreak-bounty-sync").start()

    def _sync_worker(self):
        snapshot = {"schema": "daybreak.program-snapshot.v1", "platforms": {}}
        lines = []
        try:
            HackerOneClient = load_private_capability("lab").HackerOneClient
            from secure_store import save_platform_snapshot
            client = HackerOneClient()
            reports, programs = client.reports(), client.programs()
            vault_ref = save_platform_snapshot("hackerone", {
                "schema": "daybreak.hackerone-snapshot.v1",
                "reports": reports,
                "programs": programs,
            })
            snapshot["platforms"]["hackerone"] = {
                "reports": reports, "programs": programs, "vault_ref": vault_ref,
            }
            lines.append("HackerOne")
        except Exception as exc: lines.append("HackerOne: " + str(exc)[:180])
        try:
            BugcrowdClient = load_private_capability("lab").BugcrowdClient
            from secure_store import save_platform_snapshot
            submissions = BugcrowdClient().submissions()
            vault_ref = save_platform_snapshot("bugcrowd", {
                "schema": "daybreak.bugcrowd-snapshot.v1",
                "submissions": submissions,
            })
            snapshot["platforms"]["bugcrowd"] = {
                "submissions": submissions,
                "vault_ref": vault_ref,
            }
            lines.append("Bugcrowd")
        except Exception as exc: lines.append("Bugcrowd: " + str(exc)[:180])
        counts = self.store.ingest_platform_snapshot(snapshot) if snapshot["platforms"] else {}
        self._events.put(("refresh", "Read-only sync complete · " + ", ".join(lines) + (f" · {counts}" if counts else "")))

    def sync_selected_scope(self):
        engagement = self.store.get("engagements", self._selected_engagement())
        if not engagement or engagement["platform"].casefold() != "hackerone" or not engagement["handle"]:
            return self.notify("Select a HackerOne engagement with a program handle.")
        self.notify("Reading selected HackerOne structured scope…")
        threading.Thread(target=self._scope_worker, args=(engagement,), daemon=True, name="daybreak-scope-sync").start()

    def _scope_worker(self, engagement):
        try:
            HackerOneClient = load_private_capability("lab").HackerOneClient
            rows = HackerOneClient().structured_scope(engagement["handle"])
            count = 0
            for item in rows:
                attrs = item.get("attributes") if isinstance(item.get("attributes"), dict) else {}
                asset = str(attrs.get("asset_identifier") or attrs.get("asset_value") or item.get("id") or "")
                asset_type = str(attrs.get("asset_type") or "other")
                eligible, bounty_eligible = hackerone_scope_flags(attrs)
                notes = str(attrs.get("instruction") or attrs.get("reference") or "")
                if asset:
                    source_id = str(item.get("id") or asset)
                    scope_id = "scope-h1-" + hashlib.sha256((engagement["id"] + source_id).encode()).hexdigest()[:12]
                    self.store.add_scope(engagement["id"], asset_type, asset, in_scope=eligible,
                                         bounty_eligible=bounty_eligible, notes=notes,
                                         source="HackerOne", scope_id=scope_id)
                    count += 1
            self._events.put(("refresh", f"Imported {count} structured scope assets."))
        except Exception as exc:
            self._events.put(("notify", "Scope sync failed · " + str(exc)[:180]))
