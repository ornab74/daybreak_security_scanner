"""Bounded, operator-selected parallelism for the validation queue."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from secure_store import SecureStoreError, SecureVault


@dataclass(frozen=True)
class SpeedProfile:
    name: str
    lanes: int
    poll_seconds: int
    desired_aws_nodes: int


PROFILES = {
    item.name: item for item in (
        SpeedProfile("Slow", 1, 15, 1),
        SpeedProfile("Medium", 4, 5, 2),
        SpeedProfile("High", 6, 3, 6),
        SpeedProfile("Ultra", 8, 2, 8),
        SpeedProfile("SuPERNINJA", 8, 1, 8),
    )
}
DEFAULT_PROFILE = "Medium"
_PROFILE_KEY = "settings/validation-speed"


def load_profile(data_dir: Path) -> SpeedProfile:
    del data_dir  # Public API compatibility; settings now live in the vault.
    try:
        raw = SecureVault().get(_PROFILE_KEY)
        if raw is None:
            return PROFILES[DEFAULT_PROFILE]
        value = json.loads(raw)
        return PROFILES[str(value["profile"])]
    except (SecureStoreError, OSError, ValueError, KeyError, TypeError):
        return PROFILES[DEFAULT_PROFILE]


def save_profile(data_dir: Path, name: str) -> SpeedProfile:
    del data_dir
    profile = PROFILES[name]
    SecureVault().put(
        _PROFILE_KEY,
        json.dumps({"profile": name, "schema": "daybreak.validation-speed.v1"}).encode("utf-8"),
        media_type="application/json",
    )
    return profile


def effective_aws_nodes(profile: SpeedProfile) -> int:
    """Never exceed the separately configured account cap (two by default)."""
    try:
        account_cap = int(os.getenv("DAYBREAK_MAX_AWS_NODES", "2"))
    except ValueError:
        account_cap = 2
    return max(1, min(8, profile.desired_aws_nodes, account_cap))
