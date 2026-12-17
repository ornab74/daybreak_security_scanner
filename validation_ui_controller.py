"""UI-facing controls for validation services and their health indicator."""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from validation_persistence import ValidationRepository
from poc_fleet import FleetStore


ROOT = Path(__file__).resolve().parent


class ValidationUIController:
    def __init__(self, data_dir: Path, *, project_root: Path = ROOT):
        self.data_dir = Path(data_dir).resolve()
        self.receipt_dir = self.data_dir / "aws-kvm"
        self.db_path = self.data_dir / "poc-fleet.sqlite3"
        self.project_root = Path(project_root).resolve()
        self.repository = ValidationRepository(FleetStore(self.db_path), self.data_dir)

    def start(self, lane_count: int) -> list[str]:
        self.receipt_dir.mkdir(parents=True, exist_ok=True)
        # STOP ACTIVE AWS sets both global controls. A later explicit start
        # must clear them before any lane can safely resume bounded work.
        for name in ("control-all.json", "control.json"):
            self.repository.write_json(self.receipt_dir / name, {
                "stop_requested": False, "reason": "operator started queue",
                "updated_at": time.time()})
        executable = self.project_root / ".venv" / "bin" / "python"
        if not executable.is_file():
            executable = Path(sys.executable)
        started = []
        for index in range(max(1, min(8, int(lane_count)))):
            lane = f"lane-{chr(ord('a') + index)}"
            status = self.repository.read_json(self.receipt_dir / f"queue-controller-{lane}.json")
            if time.time() - float(status.get("updated_at", 0) or 0) < 30:
                continue
            self.repository.write_json(self.receipt_dir / f"control-{lane}.json", {
                "stop_requested": False, "reason": "operator started queue", "updated_at": time.time()})
            subprocess.Popen(
                [str(executable), str(self.project_root / "workflow_vault.py"),
                 "run", "validation_dispatcher",
                 "--loop", "--lane", lane, "--db", str(self.db_path),
                 "--data-dir", str(self.data_dir)],
                cwd=self.project_root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env={**os.environ, "DAYBREAK_DATA_DIR": str(self.data_dir)},
                start_new_session=True)
            started.append(lane)
        supervisor = self.repository.read_json(self.receipt_dir / "validation-supervisor.json")
        if time.time() - float(supervisor.get("updated_at", 0) or 0) >= 45:
            subprocess.Popen(
                [str(executable), str(self.project_root / "workflow_vault.py"),
                 "run", "validation_supervisor",
                 "--data-dir", str(self.data_dir)],
                cwd=self.project_root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env={**os.environ, "DAYBREAK_DATA_DIR": str(self.data_dir)},
                start_new_session=True)
        return started

    def stop(self) -> None:
        self.receipt_dir.mkdir(parents=True, exist_ok=True)
        targets = [self.receipt_dir / f"control-lane-{chr(ord('a') + index)}.json"
                   for index in range(8)]
        targets.extend((self.receipt_dir / "control-all.json", self.receipt_dir / "control.json"))
        for target in targets:
            self.repository.write_json(target, {
                "stop_requested": True,
                "reason": "operator pressed STOP ACTIVE AWS in Orchestra",
                "updated_at": time.time()})

    @staticmethod
    def health_badge(supervisor: dict[str, Any], *, now: float | None = None) -> tuple[str, str]:
        now = time.time() if now is None else now
        fresh = now - float(supervisor.get("updated_at", 0) or 0) <= 45
        if fresh and supervisor.get("light") == "green":
            return "🟢 OPERATIONAL", "#22d3a6"
        faults = supervisor.get("faults") or []
        label = str(faults[0])[:95] if fresh and faults else "SUPERVISOR OFFLINE"
        return "🔴 " + label, "#ff3b1f"
