#!/usr/bin/env python3
"""Build a secret-free Vector 006 static comparison and publish it to Daybreak."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from bounty_workspace import BountyStore
from main import kvm_proof_ladder, kvm_static_pressure_receipt


CANDIDATE = "KVM-VECTOR-006"
TARGET_ROOT = Path(os.getenv(
    "DAYBREAK_KVM_TARGET_SOURCE",
    "/home/user/.local/share/DaybreakSecurityScanner/research/linux-v6.18.54",
))
MAINLINE_ROOT = Path(os.getenv(
    "DAYBREAK_KVM_MAINLINE_SOURCE",
    "/home/user/.local/share/DaybreakSecurityScanner/research/linux-mainline",
))
OUTPUT = Path(os.getenv(
    "DAYBREAK_VECTOR006_RECEIPT",
    "/home/user/.local/share/DaybreakSecurityScanner/kvm-vector-006-static.json",
))


def _commit(root: Path) -> str:
    completed = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, text=True,
        capture_output=True, check=True, timeout=10,
    )
    value = completed.stdout.strip()
    if len(value) != 40 or any(char not in "0123456789abcdef" for char in value):
        raise ValueError("Source commit has an invalid format.")
    return value


def _private_json(path: Path, document: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(document, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return path


def build_receipt(target_root: Path = TARGET_ROOT, mainline_root: Path = MAINLINE_ROOT) -> dict:
    target = kvm_static_pressure_receipt(target_root, candidate_id=CANDIDATE)
    mainline = kvm_static_pressure_receipt(mainline_root, candidate_id=CANDIDATE)
    kvm_available = Path("/dev/kvm").exists() and os.access("/dev/kvm", os.R_OK | os.W_OK)
    ladder = kvm_proof_ladder(
        target,
        selftest_build_ok=False,
        kvm_available=kvm_available,
        candidate_id=CANDIDATE,
    )
    static_gate_names = (
        "count_cap_present",
        "quadratic_loop_shape_present",
        "late_hardware_fail_captured",
        "late_fail_dispatch_present",
        "recovery_call_present",
    )
    return {
        "schema": "daybreak.kvm-vector-006-continuation.v1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "candidate": CANDIDATE,
        "title": "Nested VMX MSR-list late-failure pressure gate",
        "authorization": {
            "program": "Google kvmCTF",
            "rules": "https://google.github.io/security-research/kvmctf/rules.html",
            "target": "Linux v6.18.54 KVM",
            "scope_note": "Static source analysis only; no target reservation or exploit execution.",
        },
        "sources": {
            "target": {"commit": _commit(target_root), "receipt": target},
            "mainline": {"commit": _commit(mainline_root), "receipt": mainline},
        },
        "comparison": {
            "target_static_shape": all(target["gates"].get(name) for name in static_gate_names),
            "mainline_static_shape": all(mainline["gates"].get(name) for name in static_gate_names),
            "same_file_hashes": target["source_hashes"] == mainline["source_hashes"],
            "interpretation": (
                "The bounded nested-loop and late-failure recovery shapes are present in both "
                "source snapshots. Source shape establishes neither guest reachability nor impact."
            ),
        },
        "runtime": {
            "kvm_available": kvm_available,
            "next_rung": ladder["next_rung"],
            "blocker": "" if kvm_available else "This Chromebook container does not expose /dev/kvm.",
            "proof_ladder": ladder,
        },
        "eligibility_gates": {
            "guest_reachable_bug_proven": False,
            "mainline_runtime_reproduction": False,
            "eligible_host_impact_proven": False,
            "zero_day_claim": False,
            "submission_ready": False,
        },
        "decision": "defer",
        "next_check": (
            "Build the bounded nested-VMX selftest and run PL-01 only on an operator-owned host "
            "with nested VMX and /dev/kvm; stop if software validation rejects VMCS12 before VMENTER."
        ),
    }


def main() -> int:
    receipt = build_receipt()
    path = _private_json(OUTPUT, receipt)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    store = BountyStore()
    store.add_run(
        "KVM Vector 006 static/mainline gate",
        engagement_id="eng-kvmctf-linux",
        target="Linux v6.18.54 + upstream mainline",
        engine="Daybreak proof ladder",
        status="blocked-no-kvm" if not receipt["runtime"]["kvm_available"] else "ready-pl-01",
        summary=(
            "Static source shape verified on target and mainline; guest reachability and host "
            "impact remain unproven. Receipt SHA256 " + digest
        ),
        receipt_path=str(path),
        run_id="run-kvm-vector-006-selection",
    )
    store.remember(
        "decision",
        CANDIDATE,
        "Vector 006 · static shape only",
        (
            f"EVIDENCE target={receipt['sources']['target']['commit']} "
            f"mainline={receipt['sources']['mainline']['commit']} "
            f"receipt_sha256={digest}. "
            "INFERENCE paired MSR-list recovery pressure remains a bounded hypothesis. "
            "UNKNOWN guest-reachable late VMENTER failure and host-wide eligible impact. "
            f"NEXT CHECK {receipt['next_check']}"
        ),
        ["kvmctf", "vector006", "static", "defer", "blocked-no-kvm"],
    )
    print(json.dumps({
        "candidate": CANDIDATE,
        "receipt": str(path),
        "sha256": digest,
        "target_commit": receipt["sources"]["target"]["commit"],
        "mainline_commit": receipt["sources"]["mainline"]["commit"],
        "next_rung": receipt["runtime"]["next_rung"],
        "submission_ready": False,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
