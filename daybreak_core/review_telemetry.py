"""Descriptive feedback telemetry for the local review UI.

Feedback supplies three classical input features: the fraction of down ratings,
the fraction in the last three samples, and (when observed) the rate of changes
between adjacent ratings. A bounded statevector simulation turns those features
into a visual distribution. Its entropies describe that constructed distribution;
they do not estimate evidence quality, security confidence, or agent intelligence.

This module has no model, queue, cloud, credential, or execution dependencies.
No profile field is a command or a recommended model setting.
"""
from __future__ import annotations

import math
from typing import Any


PROFILE_SCHEMA = "daybreak.review-entropy.v1"
FEEDBACK_WINDOW = 12


def feedback_entropy_profile(feedback: list[dict]) -> dict[str, Any]:
    """Summarize at most twelve feedback records without inventing missing data.

    Only exact ``up`` and ``down`` ratings count. Invalid or absent records are
    reported separately. NumPy is imported only when a simulation is needed, so a
    missing optional UI dependency never becomes a fabricated entropy measurement.
    """
    records = feedback[-FEEDBACK_WINDOW:] if isinstance(feedback, (list, tuple)) else []
    ratings = [item["rating"] for item in records if isinstance(item, dict)
               and type(item.get("rating")) is str and item["rating"] in ("up", "down")]
    profile: dict[str, Any] = {
        "schema": PROFILE_SCHEMA,
        "mode": "display-only",
        "non_evidentiary": True,
        "classical_simulation": True,
        "sample_window": FEEDBACK_WINDOW,
        "feedback_count": len(ratings),
        "ignored_count": len(records) - len(ratings),
        "status": "no_feedback",
        "backend": None,
        "rgb": None,
        "input_metrics": {},
    }
    if not ratings:
        return profile

    signals = [float(rating == "down") for rating in ratings]
    down_ratio = sum(signals) / len(signals)
    recent_down_ratio = sum(signals[-3:]) / len(signals[-3:])
    alternation = (sum(a != b for a, b in zip(signals, signals[1:])) /
                   (len(signals) - 1)) if len(signals) > 1 else None
    profile["input_metrics"] = {
        "down_ratio": down_ratio,
        "recent_down_ratio": recent_down_ratio,
        "alternation": alternation,
    }
    # A single sample contains no transition observation. Omit that feature
    # rather than manufacturing a zero alternation rate.
    features = [down_ratio, recent_down_ratio]
    if alternation is not None:
        features.append(alternation)
    try:
        from daybreak_core.entropy_circuits import build_entropy_surface

        snapshot = build_entropy_surface(features).to_dict()
    except (ImportError, ValueError, RuntimeError, ArithmeticError):
        profile.update(status="unavailable", reason="backend_unavailable")
        return profile
    profile.update(snapshot)
    profile["status"] = "ready"
    return profile


def _integer(value: Any, lower: int, upper: int) -> int | None:
    return value if type(value) is int and lower <= value <= upper else None


def _number(value: Any, lower: float, upper: float) -> float | None:
    if type(value) not in (int, float):
        return None
    try:
        number = float(value)
    except (OverflowError, ValueError):
        return None
    return number if math.isfinite(number) and lower <= number <= upper else None


def feedback_profile_view(profile: Any) -> dict[str, Any]:
    """Return bounded presentation data for new or archived feedback profiles.

    Archived controller profiles retain their historical RGB swatch, but missing
    entropy measurements remain unknown. Persisted fields are untrusted: text and
    colors are generated here from validated scalars rather than inserted directly
    into Tk widget options.
    """
    view: dict[str, Any] = {
        "status": "unavailable",
        "headline": "ENTROPY SURFACE UNAVAILABLE",
        "detail": "No valid descriptive measurements are available.",
        "rgb": None,
        "metrics": [],
        "matrix": None,
    }
    if not isinstance(profile, dict):
        return view
    rgb = profile.get("rgb")
    if (isinstance(rgb, (list, tuple)) and len(rgb) == 3
            and all(_integer(value, 0, 255) is not None for value in rgb)):
        view["rgb"] = tuple(rgb)

    count = _integer(profile.get("feedback_count"), 0, FEEDBACK_WINDOW)
    if profile.get("schema") != PROFILE_SCHEMA:
        if not profile:
            return view
        view.update(
            status="legacy",
            headline="LEGACY RGB PROFILE" + (f" · {count} samples" if count is not None else ""),
            detail="Entropy measurements were not recorded. Historical tuning metadata is display-only.",
        )
        return view
    if (profile.get("mode") != "display-only" or profile.get("non_evidentiary") is not True
            or profile.get("classical_simulation") is not True or count is None):
        return view
    if profile.get("status") == "no_feedback" and count == 0:
        view.update(
            status="no_feedback", headline=f"NUMPY ENTROPY · 0/{FEEDBACK_WINDOW} feedback samples",
            detail="Awaiting local feedback. No simulated measurements are available yet.",
            rgb=None,
        )
        return view
    if profile.get("status") == "unavailable":
        view["detail"] = "The local NumPy entropy backend is unavailable. Feedback is still recorded."
        return view
    wires = _integer(profile.get("wires"), 2, 8)
    layers = _integer(profile.get("layers"), 1, 6)
    if (profile.get("status") != "ready" or profile.get("backend") != "numpy/statevector"
            or count == 0 or wires is None or layers is None):
        return view

    metrics = []
    for label, key, limit in (
        ("Measurement H", "measurement_entropy_bits", wires),
        ("Collision H₂", "collision_entropy_bits", wires),
        ("Minimum H∞", "min_entropy_bits", wires),
        ("Mean one-wire S", "mean_entanglement_bits", 1),
    ):
        value = _number(profile.get(key), 0.0, float(limit))
        if value is None:
            return view
        metrics.append({"label": label, "value": value, "limit": limit})
    matrix = profile.get("pairwise_mutual_information_bits")
    if (not isinstance(matrix, (list, tuple)) or len(matrix) != wires
            or any(not isinstance(row, (list, tuple)) or len(row) != wires for row in matrix)):
        return view
    sanitized_matrix = [[_number(value, 0.0, 1.0) for value in row] for row in matrix]
    if any(value is None for row in sanitized_matrix for value in row):
        return view
    if any(sanitized_matrix[index][index] != 0.0 for index in range(wires)) or any(
        abs(sanitized_matrix[left][right] - sanitized_matrix[right][left]) > 1e-9
        for left in range(wires) for right in range(left + 1, wires)
    ):
        return view
    view.update(
        status="ready",
        headline=(f"NUMPY ENTROPY · {count}/{FEEDBACK_WINDOW} feedback samples · "
                  f"{wires} wires / {layers} layers"),
        detail="Classical simulation of feedback features · display only · no evidence or approval meaning.",
        metrics=metrics,
        matrix=sanitized_matrix,
    )
    return view
