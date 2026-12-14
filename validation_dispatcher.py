#!/usr/bin/env python3
"""Bounded autonomous controller for Daybreak's approved AWS validation queue.

The dispatcher intentionally has a small, explicit workload registry.  It may
run capability preflights on isolated operator-owned AWS nodes, but it never
executes a model-produced harness merely because a planning agent suggested it.
Candidate-specific harnesses enter ``harness_required`` until one is added to
the reviewed registry.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from platformdirs import user_data_dir

from poc_fleet import FleetStore
from poc_validation import ValidationPlanner
from prompt_surfaces import MissionContext, render_mission_overlay
from validation_agent_worker import resolve_codex


ROOT = Path(__file__).resolve().parent
DEFAULT_DB = Path(user_data_dir("DaybreakSecurityScanner", "Local")) / "poc-fleet.sqlite3"
DEFAULT_DATA = Path(user_data_dir("DaybreakSecurityScanner", "Local"))
ALL_LANES = tuple(f"lane-{chr(ord('a') + index)}" for index in range(8))
LANES = ALL_LANES[:2]


def _atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, sort_keys=True, indent=2), encoding="utf-8")
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def _workload_for(case: dict[str, Any]) -> str | None:
    """Map only reviewed, non-invasive capability checks to a case."""
    text = (str(case.get("title", "")) + " " + str(case.get("document_json", ""))).casefold()
    if "ia32_xfd" in text or " xfd" in text:
        return "candidate-xfd-preflight"
    if "xsave" in text or "fxsave" in text or "xrstor" in text:
        return "candidate-xsave-boundary-preflight"
    if "nested vmx" in text or "vm-entry" in text or "vmcs" in text:
        return "exploratory-vmx"
    return None


class Dispatcher:
    def __init__(self, db_path: Path, data_dir: Path):
        self.planner = ValidationPlanner(FleetStore(db_path))
        self.data_dir = data_dir
        self.receipt_dir = data_dir / "aws-kvm"
        self.status_path = self.receipt_dir / "queue-controller.json"

    def _status(self, **extra: Any) -> None:
        _atomic_json(self.status_path, {
            "schema": "daybreak.validation-dispatcher.v1",
            "updated_at": time.time(), "pid": os.getpid(), "lanes": list(LANES), **extra,
        })

    def _case(self, case_id: str) -> dict[str, Any] | None:
        return next((item for item in self.planner.top_cases(200) if item["id"] == case_id), None)

    def _latest_receipt(self, workload: str, after: float) -> dict[str, Any] | None:
        candidates: list[tuple[float, Path]] = []
        for path in self.receipt_dir.glob("aws-kvm-launch-*.json"):
            try:
                if path.stat().st_mtime >= after:
                    candidates.append((path.stat().st_mtime, path))
            except OSError:
                continue
        for _mtime, path in sorted(candidates, reverse=True):
            try:
                receipt = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if receipt.get("workload") == workload:
                receipt["_daybreak_receipt_path"] = str(path)
                return receipt
        return None

    def _mark_harness_required(self, case_id: str, owner: str, *, kind: str, detail: str) -> None:
        self.planner.queue_event(case_id, owner, phase="harness_required", kind=kind, detail=detail)
        with self.planner.store.connect() as db:
            db.execute("UPDATE validation_cases SET state='harness_required',updated_at=? WHERE id=?",
                       (time.time(), case_id))
            db.commit()
        self.planner.release_claim(case_id, owner, detail="reviewed harness template required; advanced queue")

    def _finish_preflight(self, lease: dict[str, Any], receipt: dict[str, Any]) -> None:
        case_id, owner = str(lease.get("case_id") or lease["id"]), str(lease["owner"])
        result = receipt.get("result") or {}
        markers = result.get("markers") or {}
        workload = str(receipt.get("workload", ""))
        receipt_path = str(receipt.get("_daybreak_receipt_path") or receipt.get("receipt") or "")
        passed = bool(result.get("passed"))
        case = self._case(case_id)
        if case is not None:
            family_key, _family_label = self.planner.harness_family(case)
            self.planner.record_family_preflight(
                family_key, workload, receipt_path, passed, {"markers": markers, "cleanup": result.get("cleanup") or {}},
            )
        # A missing XFD CPU capability is an exhausted prerequisite, not a negative finding.
        if workload == "candidate-xfd-preflight" and passed and not markers.get("xfd_feature_available"):
            self.planner.record_runtime(case_id, state="runtime_inconclusive", disposition="deferred",
                method="isolated AWS XFD feature preflight", evidence={
                    "receipt": receipt_path, "markers": markers,
                    "limitation": "Current isolated AWS lane does not expose XFD; exact trigger cannot form.",
                })
            self.planner.queue_event(case_id, owner, phase="blocked_prerequisite", kind="blocked",
                detail="AWS XFD prerequisite unavailable; no candidate verdict was inferred.")
            self.planner.release_claim(case_id, owner, detail="blocked prerequisite; advance lane")
            return
        if passed:
            self._mark_harness_required(case_id, owner, kind="preflight_passed",
                detail=(f"{workload} passed on an isolated AWS node; receipt={receipt_path}. "
                        "Candidate-specific trigger and matched controls still require a reviewed harness."))
        else:
            self._mark_harness_required(case_id, owner, kind="preflight_failed",
                detail=(f"{workload} did not establish the required lab baseline; receipt={receipt_path}. "
                        "No candidate verdict was inferred."))

    def _launch_preflight(self, lease: dict[str, Any], workload: str) -> None:
        case_id, owner = str(lease.get("case_id") or lease["id"]), str(lease["owner"])
        self.planner.queue_event(case_id, owner, phase="aws_preflight", kind="launching",
            detail=f"Launching reviewed {workload} preflight on an isolated AWS node; non-decisive.")
        started = time.time()
        command = [sys.executable, str(ROOT / "aws_kvm_workflow.py"), "launch", "--execute",
                   "--isolated-network", "--workload", workload, "--max-runtime-minutes", "15"]
        # The dispatcher may be restarted independently of the bounded AWS
        # runner.  Put the child in its own process group so an operator
        # restart cannot interrupt cleanup or strand a cloud resource.
        child = subprocess.Popen(command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, start_new_session=True)
        try:
            stdout, stderr = child.communicate(timeout=1_500)
            returncode = child.returncode
        except subprocess.TimeoutExpired:
            child.terminate()
            stdout, stderr = child.communicate(timeout=30)
            returncode = child.returncode
        receipt = self._latest_receipt(workload, started - 5)
        if receipt is None:
            self.planner.queue_event(case_id, owner, phase="aws_preflight", kind="receipt_missing",
                detail=(stderr or stdout or f"AWS command exited {returncode} without a receipt")[-1500:])
            return
        self._finish_preflight(lease, receipt)

    def _plan_template(self, task: dict[str, Any]) -> dict[str, Any]:
        """Create a review-only reusable harness spec when candidate work is depleted."""
        family = str(task["family_key"])
        memory = self.planner.family_vector_memory(family, limit=8)
        context = MissionContext.active()
        prompt = render_mission_overlay(
            role=f"harness-template-planner:{family}", context=context,
            output_contract="Return one compact JSON harness specification; no executable code or shell commands.",
        ) + "\n\n" + (
            "You are Daybreak reusable harness-template planner. Design a REVIEW-ONLY specification for one "
            "mission-scoped family. Do not execute tests, provide exploit code, commands, downloads, or AWS actions. "
            "The specification must preserve distinct root controls and include prerequisites, parameter slots, "
            "matched controls, evidence schema, bounded observable, stop conditions, and approval gates. "
            "Return JSON only with family_key, purpose, shared_prerequisites, parameter_slots, control_matrix, "
            "evidence_schema, stop_conditions, safety_gates, excluded_claim_shapes, and review_checklist.\n\n"
            f"[family]\nkey={family}\nlabel={task['label']}\n[/family]\n"
            f"[representative_memory]\n{json.dumps(memory, sort_keys=True)}\n[/representative_memory]"
        )
        process = subprocess.Popen(
            [resolve_codex(), "exec", "--json", "--ephemeral", "--model", "gpt-5.6-luna",
             "--config", 'model_reasoning_effort="low"', "--cyber-access-program", "daybreak_blue",
             "--sandbox", "read-only", "--skip-git-repo-check", "-"],
            cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace", start_new_session=True,
        )
        assert process.stdin is not None and process.stdout is not None
        process.stdin.write(prompt); process.stdin.close()
        final = ""
        for line in process.stdout:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            item = event.get("item") if isinstance(event.get("item"), dict) else {}
            if event.get("type") in {"item.completed", "item.updated"} and item.get("type") == "agent_message":
                final = str(item.get("text") or final).strip()
        stderr = process.stderr.read(2000) if process.stderr is not None else ""
        code = process.wait(timeout=15)
        if code:
            raise RuntimeError(stderr or f"Template planner exit {code}")
        try:
            spec = json.loads(final)
        except json.JSONDecodeError:
            spec = {"family_key": family, "raw_planner_output": final[:18_000], "parse_error": True}
        self.planner.complete_template_task(family, str(task["owner"]), spec)
        return {"action": "template_review_required", "family_key": family}

    def once(self, lanes: tuple[str, ...] = LANES) -> dict[str, Any]:
        snapshot = self.planner.queue_snapshot(event_limit=10)
        active = {str(item["owner"]): item for item in snapshot["active"]}
        self._status(state="dispatching", active=list(active), metrics=snapshot["metrics"])
        # Existing scheduled lease first.  This gives a GUI restart a reliable recovery path.
        for owner in lanes:
            lease = active.get(owner)
            if not lease:
                continue
            case = self._case(str(lease["case_id"]))
            if case is None:
                continue
            phase = str(lease.get("phase", ""))
            workload = _workload_for(case)
            if phase in {"agent_plan_ready", "aws_build_preflight", "aws_vmx_preflight", "aws_preflight"} and workload:
                family_key, family_label = self.planner.harness_family(case)
                if self.planner.family_preflight_fresh(family_key, workload):
                    self._mark_harness_required(
                        case["id"], owner, kind="preflight_cached",
                        detail=(f"Reused fresh {family_label} capability preflight for {workload}; "
                                "candidate-specific trigger still requires a reviewed harness."),
                    )
                    return {"action": "preflight_cached", "lane": owner, "case_id": case["id"]}
                # Recovery is receipt-first.  A GUI/controller restart must not
                # turn an already-completed bounded run into a duplicate spend.
                existing = self._latest_receipt(workload, float(lease.get("updated_at", 0)) - 5)
                if existing is not None and (existing.get("result") or {}).get("cleanup", {}).get("final_state") in {
                    "terminated", "not-found"
                }:
                    self._finish_preflight(lease, existing)
                    return {"action": "recovered_receipt", "lane": owner, "case_id": case["id"]}
                self._launch_preflight(lease, workload)
                return {"action": "preflight", "lane": owner, "case_id": case["id"]}
            if phase == "aws_harness_authoring":
                self._mark_harness_required(case["id"], owner, kind="awaiting_template",
                    detail="Preflight passed; no reviewed candidate-specific harness is registered. Queue advanced safely.")
                return {"action": "awaiting_template", "lane": owner, "case_id": case["id"]}
        # Claim a fresh case and let its dedicated Codex plan worker run first.
        for owner in lanes:
            if owner in active:
                continue
            case = self.planner.claim_next(owner, phase="codex_analysis", lease_seconds=3_600)
            if case is None:
                continue
            command = [sys.executable, str(ROOT / "validation_agent_worker.py"), case["id"],
                       "--owner", owner, "--db", str(self.planner.store.path),
                       "--model", "gpt-5.6-luna", "--reasoning-effort", "low"]
            completed = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, timeout=600, check=False)
            if completed.returncode:
                self.planner.queue_event(case["id"], owner, phase="codex_analysis", kind="agent_failed",
                    detail=(completed.stderr or completed.stdout or "Codex worker failed")[-1500:])
                self.planner.release_claim(case["id"], owner, detail="agent unavailable; queue may retry")
                return {"action": "agent_failed", "lane": owner, "case_id": case["id"]}
            fresh = self._case(case["id"]) or case
            workload = _workload_for(fresh)
            if workload:
                self._launch_preflight({**case, "owner": owner}, workload)
                return {"action": "planned_and_preflight", "lane": owner, "case_id": case["id"]}
            self._mark_harness_required(case["id"], owner, kind="awaiting_template",
                detail="Planning complete; no reviewed AWS workload template matches this candidate. Queue advanced safely.")
            return {"action": "awaiting_template", "lane": owner, "case_id": case["id"]}
        task = self.planner.claim_template_task("template-" + lanes[0]) if lanes else None
        if task is not None:
            self._status(state="template_planning", family=task["family_key"])
            return self._plan_template(task)
        gated = self.planner.auto_approve_template_tasks()
        if gated["auto_approved"] or gated["template_incomplete"]:
            self._status(state="template_auto_gate", **gated)
            return {"action": "template_auto_gate", **gated}
        self._status(state="awaiting_trusted_runner", metrics=self.planner.metrics())
        return {"action": "awaiting_trusted_runner"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--loop", action="store_true")
    parser.add_argument("--lane", choices=ALL_LANES,
                        help="Run one independently bounded controller lane.")
    parser.add_argument("--interval-seconds", type=int, default=5)
    args = parser.parse_args()
    dispatcher = Dispatcher(args.db, args.data_dir)
    if not args.loop:
        print(json.dumps(dispatcher.once((args.lane,) if args.lane else LANES), sort_keys=True))
        return 0
    stopping = False
    def stop(_signum: int, _frame: Any) -> None:
        nonlocal stopping
        stopping = True
    signal.signal(signal.SIGTERM, stop); signal.signal(signal.SIGINT, stop)
    while not stopping:
        try:
            dispatcher.once((args.lane,) if args.lane else LANES)
        except Exception as exc:
            dispatcher._status(state="error", error=str(exc)[:1000])
        time.sleep(max(2, min(args.interval_seconds, 60)))
    dispatcher._status(state="stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
