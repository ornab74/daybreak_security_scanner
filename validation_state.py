"""Pure validation state decisions; no database, cloud, or UI side effects."""
from __future__ import annotations

import re
from typing import Any


RUNTIME_DISPOSITIONS = {
    "runtime_exploratory": {"deferred"},
    "runtime_confirmed": {"reportable"},
    "runtime_rejected": {"suppressed", "not_applicable"},
    "runtime_inconclusive": {"deferred"},
}

SOURCE_DISPOSITIONS = {
    "source_rejected": {"suppressed", "not_applicable"},
}


def validate_runtime_result(state: str, disposition: str) -> None:
    if disposition not in RUNTIME_DISPOSITIONS.get(state, set()):
        raise ValueError("Unsupported runtime validation state/disposition transition.")


def validate_source_result(state: str, disposition: str) -> None:
    if disposition not in SOURCE_DISPOSITIONS.get(state, set()):
        raise ValueError("Unsupported source validation state/disposition transition.")


def preflight_next_state(*, workload: str, passed: bool, markers: dict[str, Any],
                         case_text: str) -> str:
    """A capability preflight never makes a POC valid or invalid."""
    case_terms = set(re.findall(r"[a-z0-9]+", case_text.casefold()))
    if passed:
        for name, available in markers.items():
            if not name.endswith("_feature_available") or available is not False:
                continue
            feature_terms = set(re.findall(r"[a-z0-9]+", name.removesuffix(
                "_feature_available").casefold()))
            if feature_terms and feature_terms <= case_terms:
                return "runtime_inconclusive"
    return "harness_required"


def verdict_label(state: str, disposition: str = "") -> str:
    if state == "runtime_confirmed" and disposition == "reportable":
        return "VALID"
    if state == "runtime_rejected" and disposition in {"suppressed", "not_applicable"}:
        return "INVALID"
    if state == "source_rejected" and disposition in {"suppressed", "not_applicable"}:
        return "INVALID"
    if state == "runtime_inconclusive":
        return "BLOCKED"
    if state in {"harness_required", "harness_build_required", "harness_build_blocked",
                 "harness_review_required",
                 "harness_blocked", "harness_reviewed"}:
        return "NEEDS RUNNER"
    if state == "deferred_missing_source_anchor":
        return "SOURCE GAP"
    return "IN PROGRESS"
