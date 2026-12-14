"""Pure validation state decisions; no database, cloud, or UI side effects."""
from __future__ import annotations

from typing import Any


RUNTIME_DISPOSITIONS = {
    "runtime_exploratory": {"deferred"},
    "runtime_confirmed": {"reportable"},
    "runtime_rejected": {"suppressed", "not_applicable"},
    "runtime_inconclusive": {"deferred"},
}


def validate_runtime_result(state: str, disposition: str) -> None:
    if disposition not in RUNTIME_DISPOSITIONS.get(state, set()):
        raise ValueError("Unsupported runtime validation state/disposition transition.")


def preflight_next_state(*, workload: str, passed: bool, markers: dict[str, Any],
                         case_text: str) -> str:
    """A capability preflight never makes a POC valid or invalid."""
    xfd_case = "ia32_xfd" in case_text.casefold() or " xfd" in case_text.casefold()
    if (workload in {"candidate-xfd-preflight", "parallel-preflight"} and
            passed and xfd_case and not markers.get("xfd_feature_available")):
        return "runtime_inconclusive"
    return "harness_required"


def verdict_label(state: str, disposition: str = "") -> str:
    if state == "runtime_confirmed" and disposition == "reportable":
        return "VALID"
    if state == "runtime_rejected" and disposition in {"suppressed", "not_applicable"}:
        return "INVALID"
    if state == "runtime_inconclusive":
        return "BLOCKED"
    if state == "harness_required":
        return "NEEDS RUNNER"
    if state == "deferred_missing_source_anchor":
        return "SOURCE GAP"
    return "IN PROGRESS"
