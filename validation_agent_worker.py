#!/usr/bin/env python3
"""One local Codex queue worker paired with one trusted AWS validation lane."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
from pathlib import Path

from platformdirs import user_data_dir

from poc_fleet import FleetStore
from poc_validation import ValidationPlanner


DEFAULT_DB = Path(user_data_dir("DaybreakSecurityScanner", "Local")) / "poc-fleet.sqlite3"
DEFAULT_MODEL = "gpt-5.6-luna"
DEFAULT_CODEX = Path(
    "/home/user/.vscode/extensions/openai.chatgpt-26.1209.41427-linux-x64/"
    "bin/linux-x86_64/codex"
)


def resolve_codex() -> str:
    requested = os.getenv("DAYBREAK_CODEX_CLI", "").strip()
    if requested:
        path = Path(requested)
        if path.is_file():
            return str(path.resolve())
    found = shutil.which("codex")
    if found:
        return str(Path(found).resolve())
    if DEFAULT_CODEX.is_file():
        return str(DEFAULT_CODEX)
    raise RuntimeError("The signed-in VS Code Codex executable was not found.")


def run_worker(*, case_id: str, owner: str, db_path: Path, model: str,
               reasoning_effort: str = "low") -> dict[str, object]:
    planner = ValidationPlanner(FleetStore(db_path))
    case = next((row for row in planner.top_cases(200) if row["id"] == case_id), None)
    if case is None:
        raise KeyError(case_id)
    planner.queue_event(
        case_id, owner, phase="codex_analysis", kind="agent_started",
        detail=f"model={model}; reasoning={reasoning_effort}; program=daybreak_blue",
    )
    prompt = (
        "You are one local validation-lane monitor for authorized defensive Google kvmCTF "
        "research. Do not run AWS, contact targets, modify files, or claim a vulnerability from "
        "theory. Analyze this one approved candidate and return a concise JSON object with keys "
        "candidate_id, security_property, required_trigger, matched_controls, aws_harness_plan, "
        "decisive_valid_signal, decisive_invalid_signal, prerequisites, stop_conditions, and "
        "next_action. The trusted controller will independently review and execute any harness. "
        "All checkout, build, feature probes, and execution must happen only on a disposable "
        "operator-owned AWS node; do not prescribe local downloads or local compilation.\n\n"
        + json.dumps({
            "case_id": case_id,
            "candidate_id": case["representative_id"],
            "title": case["title"],
            "document": json.loads(case["document_json"]),
            "existing_state": case["state"],
            "existing_method": case["method"],
            "existing_evidence": json.loads(case["evidence_json"] or "{}"),
        }, sort_keys=True)[:24_000]
    )
    process = subprocess.Popen(
        [resolve_codex(), "exec", "--json", "--ephemeral", "--model", model,
         "--config", f'model_reasoning_effort="{reasoning_effort}"',
         "--cyber-access-program", "daybreak_blue", "--sandbox", "read-only",
         "--skip-git-repo-check", "-"],
        cwd=Path(__file__).resolve().parent, stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        encoding="utf-8", errors="replace", shell=False, start_new_session=True,
    )
    assert process.stdin is not None and process.stdout is not None
    process.stdin.write(prompt)
    process.stdin.close()
    final_text = ""
    usage: dict[str, object] = {}
    for line in process.stdout:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        item = event.get("item") if isinstance(event.get("item"), dict) else {}
        if event.get("type") in {"item.completed", "item.updated"} and item.get("type") == "agent_message":
            text = str(item.get("text") or "").strip()
            if text:
                final_text = text
                planner.queue_event(
                    case_id, owner, phase="codex_analysis", kind="agent_output",
                    detail=text,
                )
        elif event.get("type") == "turn.completed":
            usage = event.get("usage") if isinstance(event.get("usage"), dict) else {}
    stderr = process.stderr.read(4000) if process.stderr is not None else ""
    code = process.wait(timeout=10)
    if code != 0:
        planner.queue_event(
            case_id, owner, phase="codex_analysis", kind="agent_failed",
            detail=stderr.strip()[:4000] or f"Codex exit {code}",
        )
        raise RuntimeError(stderr.strip()[:1000] or f"Codex exit {code}")
    planner.queue_event(
        case_id, owner, phase="agent_plan_ready", kind="agent_completed",
        detail=json.dumps({"model": model, "reasoning": reasoning_effort, "usage": usage}),
    )
    return {"case_id": case_id, "owner": owner, "model": model,
            "reasoning_effort": reasoning_effort, "output": final_text, "usage": usage}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case_id")
    parser.add_argument("--owner", required=True, choices=("lane-a", "lane-b"))
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--reasoning-effort", default="low", choices=("minimal", "low", "medium"))
    args = parser.parse_args()
    print(json.dumps(run_worker(
        case_id=args.case_id, owner=args.owner, db_path=args.db,
        model=args.model, reasoning_effort=args.reasoning_effort,
    ), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
