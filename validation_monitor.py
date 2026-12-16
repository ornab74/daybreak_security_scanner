"""Read-only validation monitor snapshot; safe to run outside the Tk thread."""
from __future__ import annotations

import re
import time
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from bounty_workspace import _data_dir
from encrypted_json_store import (read_json_receipt, receipt_exists, receipt_glob,
                                  receipt_modified_ns)
from poc_fleet import FleetStore
from poc_validation import ValidationPlanner
from secure_store import SecureStoreError


@lru_cache(maxsize=4)
def _store(path: Path) -> FleetStore:
    return FleetStore(path)


@lru_cache(maxsize=4)
def _planner(path: Path) -> ValidationPlanner:
    return ValidationPlanner(_store(path))


def _time_seconds(value: Any) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return 0.0


def managed_node_activity(item: dict[str, Any], *, now: float | None = None) -> dict[str, Any]:
    """Separate EC2 node uptime from fresh SSM command activity."""
    now = time.time() if now is None else now
    command = item.get("managed_command") or {}
    history = item.get("managed_history") or []
    last = history[-1] if history else command
    last_at = _time_seconds(last.get("recorded_at") or last.get("updated_at"))
    command_at = _time_seconds(command.get("updated_at"))
    command_status = str(command.get("status") or "").lower()
    active_status = command_status in {"pending", "inprogress", "delayed", "cancelling"}
    node_fresh = now - _time_seconds(item.get("updated_at")) <= 45
    node_online = (item.get("state") == "running" and item.get("ssm_online") is True
                   and node_fresh)
    command_fresh = command_at > 0 and now - command_at <= 30
    if node_online and active_status and command_fresh:
        activity = "command_running"
    elif node_online and active_status:
        activity = "command_stale"
    elif node_online:
        activity = "idle"
    else:
        activity = "offline"
    return {
        "activity": activity,
        "node_online": node_online,
        "command_active": activity == "command_running",
        "last_command_age_seconds": max(0, now - last_at) if last_at else None,
        "last_command_status": str(last.get("status") or ""),
        "last_command_response_code": last.get("response_code"),
        "last_command_id": str(last.get("command_id") or ""),
    }


def warm_scheduler_status(raw: dict[str, Any], *, now: float | None = None) -> dict[str, Any]:
    """Expose scheduler counts only while its 15-second heartbeat is fresh."""
    now = time.time() if now is None else now
    recorded = _time_seconds(raw.get("updated_at"))
    age = max(0.0, now - recorded) if recorded else None
    if age is None or age > 45:
        return {"fresh": False, "age_seconds": age}
    def count(name: str) -> int:
        try:
            return max(0, int(raw.get(name) or 0))
        except (TypeError, ValueError):
            return 0
    return {
        "fresh": True, "age_seconds": age,
        "action": str(raw.get("action") or "unknown"),
        "eligible_build_cases": count("eligible_build_cases"),
        "active_nodes_or_launches": count("active_nodes_or_launches"),
        "max_nodes": count("max_nodes"),
    }


def harness_queue_label(metrics: dict[str, Any], leases: list[dict[str, Any]]) -> str:
    """Describe the current automatic harness stage, not an old queue event."""
    phases = [str(item.get("phase") or "") for item in leases]
    for phase, label in (("harness_review", "AUTOMATIC HARNESS REVIEW RUNNING"),
                         ("harness_build", "AWS HARNESS BUILD RUNNING"),
                         ("harness_authoring", "HARNESS AUTHORING RUNNING")):
        count = phases.count(phase)
        if count:
            return f"{label} · {count}"
    states = metrics.get("states") or {}
    for state, label in (("harness_review_required", "AUTOMATIC REVIEW QUEUED"),
                         ("harness_build_required", "AWS BUILD WAITING FOR WARM NODE"),
                         ("harness_reviewed", "AUTO REVIEW PASSED · RUNNER WAITING FOR WARM NODE"),
                         ("harness_blocked", "HARNESS BLOCKED · INSPECT SOURCE OR REVIEW GATE"),
                         ("harness_build_blocked", "AWS HARNESS BUILD BLOCKED"),
                         ("harness_required", "EXECUTABLE HARNESS SOURCE NEEDED")):
        count = int(states.get(state) or 0)
        if count:
            return f"{label} · {count}"
    if leases:
        return f"PREPARING {len(leases)}"
    return "IDLE"


def private_command_reference(receipt_dir: Path, entry: dict[str, Any], *,
                              instance_id: str | None = None) -> dict[str, str] | None:
    """Read only authenticated-output pointers from a local command receipt."""
    if entry.get("private_output") is not True:
        return None
    command_id = str(entry.get("command_id") or "")
    if not re.fullmatch(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}", command_id):
        return None
    try:
        path = Path(str(entry.get("receipt") or "")).resolve()
        if (path.parent != receipt_dir.resolve() or
                path.name != f"managed-command-{command_id}.json" or
                not receipt_exists(path)):
            return None
        receipt = read_json_receipt(path)
    except (OSError, ValueError):
        return None
    if not isinstance(receipt, dict):
        return None
    candidate = str(receipt.get("output_candidate_id") or "")
    artifact_id = str(receipt.get("output_artifact_id") or "")
    digest = str(receipt.get("output_sha256") or "")
    logical = str(receipt.get("output_path") or "")
    if (receipt.get("private_output") is not True or
            receipt.get("command_id") != command_id or
            (instance_id is not None and receipt.get("instance_id") != instance_id) or
            not re.fullmatch(r"poc-[0-9a-f]{16}", candidate) or
            not re.fullmatch(r"[0-9a-f]{32}", artifact_id) or
            not re.fullmatch(r"[0-9a-f]{64}", digest) or
            logical != f"logs/managed-command-{command_id}.json"):
        return None
    return {"candidate_id": candidate, "artifact_id": artifact_id,
            "sha256": digest, "logical_path": logical, "command_id": command_id}


def collect(lane_count: int, data_dir: Path | None = None) -> dict[str, Any]:
    data_dir = (data_dir or _data_dir()).resolve()
    planner = _planner(data_dir / "poc-fleet.sqlite3")
    repository = planner.persistence
    receipt_dir = repository.receipt_dir
    queue_state = planner.queue_snapshot(event_limit=30)
    controllers = [repository.read_json(receipt_dir / f"queue-controller-lane-{chr(ord('a') + index)}.json")
                   for index in range(max(1, min(8, lane_count)))]
    controllers = [item for item in controllers if item]
    if not controllers:
        legacy = repository.read_json(receipt_dir / "queue-controller.json")
        if legacy:
            controllers = [legacy]
    # Current lane files avoid a directory scan as historical receipts accumulate.
    live_states = [item for index in range(8)
                   if (item := repository.read_json(receipt_dir / f"live-lane-{chr(ord('a') + index)}.json"))]
    if not live_states:
        try:
            live_paths = sorted(receipt_glob(receipt_dir, "live-*.json"),
                                key=receipt_modified_ns, reverse=True)[:20]
        except OSError:
            live_paths = []
        live_states = [item for path in live_paths if (item := repository.read_json(path))]
    if not live_states:
        legacy_live = repository.read_json(receipt_dir / "live.json")
        if legacy_live:
            live_states = [legacy_live]
    now = time.time()
    controller_by_lane = {
        str(lane): item for item in controllers
        if now - _time_seconds(item.get("updated_at")) <= 45
        for lane in item.get("lanes", [])
    }
    for item in live_states:
        instance_id = str(item.get("instance_id") or "")
        if instance_id and item.get("workload") == "managed-node":
            command_live = repository.read_json(
                receipt_dir / f"managed-command-live-{instance_id}.json")
            if command_live.get("instance_id") == instance_id:
                item["managed_command"] = command_live
            command_index = repository.read_json(
                receipt_dir / f"managed-command-index-{instance_id}.json")
            if command_index.get("instance_id") == instance_id:
                item["managed_history"] = command_index.get("commands") or []
                for entry in reversed(item["managed_history"]):
                    reference = private_command_reference(receipt_dir, entry,
                                                          instance_id=instance_id)
                    if reference is not None:
                        item["private_output_reference"] = reference
                        break
            item.update(managed_node_activity(item, now=now))
            item["queue_blocker"] = str(controller_by_lane.get(
                str(item.get("dispatch_lane") or ""), {}).get("blocker") or "")
    active_states = [item for item in live_states if item.get("state") in
                     {"accepted", "pending", "running", "shutting-down", "stop-requested"}]
    with planner.store.connect() as db:
        template_tasks = [dict(row) for row in db.execute(
            "SELECT family_key,label,state,owner,updated_at FROM harness_template_tasks "
            "ORDER BY updated_at DESC LIMIT 16")]
        private_runtime_error = ""
        try:
            from workflow_vault import install_workflow_modules
            install_workflow_modules()
            from validation_dispatcher import load_trusted_runners
            runner_ids = tuple(load_trusted_runners(data_dir))
        except (ImportError, SecureStoreError) as exc:
            # The public Studio can inspect its queue without a private lab
            # module. A dispatcher still fails closed before POC execution.
            runner_ids = ()
            private_runtime_error = f"{type(exc).__name__}: {exc}"
        approved_ids = {item["id"] for item in planner.store.approved_candidates()
                        if item["execution_state"] == "ready"}
        runnable_cases = 0
        if runner_ids:
            placeholders = ",".join("?" for _ in runner_ids)
            runnable_cases = sum(row[0] in approved_ids for row in db.execute(
                "SELECT representative_id FROM validation_cases WHERE state IN "
                "('harness_required','harness_review_required','harness_reviewed') "
                "AND representative_id IN (" + placeholders + ")", runner_ids))
        reviewed_ids = [row[0] for row in db.execute(
            "SELECT id FROM validation_cases WHERE state='harness_reviewed' "
            "AND disposition='deferred' ORDER BY priority DESC,id LIMIT 64")]
    try:
        from workflow_vault import install_workflow_modules
        install_workflow_modules()
        from harness_admission import assess_harness
        admitted_reviewed = sum(assess_harness(case_id, data_dir / "poc-fleet.sqlite3",
                                               data_dir).admitted for case_id in reviewed_ids)
    except (ImportError, SecureStoreError):
        admitted_reviewed = 0
    runnable_cases += admitted_reviewed
    return {
        "data_dir": data_dir, "receipt_dir": receipt_dir,
        "supervisor": repository.read_json(receipt_dir / "validation-supervisor.json"),
        "warm_node_scheduler": warm_scheduler_status(repository.read_json(
            receipt_dir / "warm-node-scheduler.json")),
        "queue_state": queue_state, "cases": planner.top_cases(50),
        "metrics": queue_state["metrics"], "controllers": controllers,
        "active_states": active_states, "live_states": live_states,
        "online_managed_nodes": sum(bool(item.get("node_online")) for item in live_states),
        "active_managed_commands": sum(bool(item.get("command_active")) for item in live_states),
        "template_tasks": template_tasks, "runnable_cases": runnable_cases,
        "approved_ready_candidates": len(approved_ids),
        "private_runtime_error": private_runtime_error,
        "runner_count": len(runner_ids), "admitted_reviewed_cases": admitted_reviewed,
        "families": planner.family_backlog(),
        "collected_at": time.time(),
    }


def collect_fleet() -> dict[str, Any]:
    """Read fleet activity for the Studio without blocking its event loop."""
    data_dir = _data_dir().resolve()
    store = _store(data_dir / "poc-fleet.sqlite3")
    campaigns = store.campaigns(1)
    return {
        "store": store,
        "campaigns": campaigns,
        "rows": store.activity(campaigns[0]["id"], 12) if campaigns else [],
        "summary": store.summary(),
        "control": store.control_status(),
        "focus": store.latest_focus_session(campaigns[0]["id"]) if campaigns else None,
    }
