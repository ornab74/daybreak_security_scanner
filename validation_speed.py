"""Bounded, operator-selected parallelism for the validation queue."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path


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


def profile_path(data_dir: Path) -> Path:
    return Path(data_dir) / "aws-kvm" / "validation-speed.json"


def load_profile(data_dir: Path) -> SpeedProfile:
    try:
        value = json.loads(profile_path(data_dir).read_text(encoding="utf-8"))
        return PROFILES[str(value["profile"])]
    except (OSError, ValueError, KeyError, TypeError):
        return PROFILES[DEFAULT_PROFILE]


def save_profile(data_dir: Path, name: str) -> SpeedProfile:
    profile = PROFILES[name]
    path = profile_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps({"profile": name, "schema": "daybreak.validation-speed.v1"}),
                         encoding="utf-8")
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)
    return profile


def effective_aws_nodes(profile: SpeedProfile) -> int:
    """Never exceed the separately configured account cap (two by default)."""
    try:
        account_cap = int(os.getenv("DAYBREAK_MAX_AWS_NODES", "2"))
    except ValueError:
        account_cap = 2
    return max(1, min(8, profile.desired_aws_nodes, account_cap))
