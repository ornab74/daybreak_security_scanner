"""Read-only validation monitor snapshot; safe to run outside the Tk thread."""
from __future__ import annotations

import json
import time
from functools import lru_cache
from pathlib import Path
from typing import Any

from bounty_workspace import _data_dir
from poc_fleet import FleetStore
from poc_validation import ValidationPlanner
from validation_dispatcher import TRUSTED_CANDIDATE_RUNNERS


@lru_cache(maxsize=4)
def _store(path: Path) -> FleetStore:
    return FleetStore(path)


@lru_cache(maxsize=4)
def _planner(path: Path) -> ValidationPlanner:
    return ValidationPlanner(_store(path))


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
            live_paths = sorted(receipt_dir.glob("live-*.json"),
                                key=lambda path: path.stat().st_mtime_ns, reverse=True)[:20]
        except OSError:
            live_paths = []
        live_states = [item for path in live_paths if (item := repository.read_json(path))]
    if not live_states:
        legacy_live = repository.read_json(receipt_dir / "live.json")
        if legacy_live:
            live_states = [legacy_live]
    active_states = [item for item in live_states if item.get("state") in
                     {"accepted", "pending", "running", "shutting-down", "stop-requested"}]
    with planner.store.connect() as db:
        template_tasks = [dict(row) for row in db.execute(
            "SELECT family_key,label,state,owner,updated_at FROM harness_template_tasks "
            "ORDER BY updated_at DESC LIMIT 16")]
        runner_ids = tuple(TRUSTED_CANDIDATE_RUNNERS)
        approved_ids = {item["id"] for item in planner.store.approved_candidates()
                        if item["execution_state"] == "ready"}
        runnable_cases = 0
        if runner_ids:
            placeholders = ",".join("?" for _ in runner_ids)
            runnable_cases = sum(row[0] in approved_ids for row in db.execute(
                "SELECT representative_id FROM validation_cases WHERE state='harness_required' "
                "AND representative_id IN (" + placeholders + ")", runner_ids))
    return {
        "data_dir": data_dir, "receipt_dir": receipt_dir,
        "supervisor": repository.read_json(receipt_dir / "validation-supervisor.json"),
        "queue_state": queue_state, "cases": planner.top_cases(50),
        "metrics": queue_state["metrics"], "controllers": controllers,
        "active_states": active_states, "live_states": live_states,
        "template_tasks": template_tasks, "runnable_cases": runnable_cases,
        "approved_ready_candidates": len(approved_ids),
        "runner_count": len(runner_ids), "families": planner.family_backlog(),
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
    }
