"""Bounded, local summaries of recorded communications; never a message router.

Only sender, recipient, channel, and status metadata are read. Message bodies,
commands, evidence, and credentials are not consumed or included in the output.
The resulting circuit describes an aggregate distribution, not agent ability,
agreement, authorization, a finding, or a recommended next action.
"""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any

import numpy as np

from daybreak_core.entropy_circuits import build_entropy_surface


MAX_MESSAGES = 512
_LABEL = re.compile(r"[A-Za-z0-9_/.:-]{1,64}\Z")
_STATUSES = frozenset({"completed", "incomplete", "blocked", "unknown"})


def _label(value: object, field: str) -> str:
    if not isinstance(value, str) or _LABEL.fullmatch(value) is None:
        raise ValueError(f"{field} must be a metadata label of 1 to 64 safe characters.")
    return value


def _entropy(counts: Counter) -> tuple[float, float]:
    """Return Shannon bits and entropy normalized by observed category count."""
    values = np.asarray(tuple(counts.values()), dtype=np.float64)
    if values.size <= 1:
        return 0.0, 0.0
    probabilities = values / float(values.sum())
    bits = float(-np.sum(probabilities * np.log2(probabilities)))
    return bits, min(1.0, max(0.0, bits / float(np.log2(values.size))))


def summarize_communications(messages: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Summarize at most 512 recorded envelopes without communicating or acting.

    Each envelope requires ``sender``, ``recipient``, and ``channel`` labels.
    ``status`` is completed, incomplete, blocked, or unknown (the default).
    Extra fields are ignored. Empty input has no circuit state or percentages.
    Counts describe the supplied window only; they do not imply live coverage.
    """
    senders: Counter = Counter()
    recipients: Counter = Counter()
    channels: Counter = Counter()
    statuses: Counter = Counter()
    links: Counter = Counter()
    count = 0
    for index, item in enumerate(messages):
        if index >= MAX_MESSAGES:
            raise ValueError(f"A communication surface accepts at most {MAX_MESSAGES} messages.")
        if not isinstance(item, Mapping):
            raise ValueError("Each communication envelope must be a mapping.")
        sender = _label(item.get("sender"), "sender")
        recipient = _label(item.get("recipient"), "recipient")
        channel = _label(item.get("channel"), "channel")
        status = item.get("status", "unknown")
        if not isinstance(status, str) or status not in _STATUSES:
            raise ValueError("Communication status is unsupported.")
        senders[sender] += 1
        recipients[recipient] += 1
        channels[channel] += 1
        statuses[status] += 1
        links[(sender, recipient, channel)] += 1
        count += 1

    sender_bits, sender_normalized = _entropy(senders)
    channel_bits, channel_normalized = _entropy(channels)
    status_bits, status_normalized = _entropy(statuses)
    circuit = None
    if count:
        # These are visualization inputs only. Never use them to route a message,
        # admit work, reorder a queue, or adjust an agent's instructions.
        features = [sender_normalized, channel_normalized, status_normalized,
                    statuses["completed"] / count, statuses["blocked"] / count,
                    1.0 - statuses["unknown"] / count]
        circuit = build_entropy_surface(features).to_dict()
    return {
        "schema_version": 1,
        "scope": "supplied-metadata-window",
        "informational_only": True,
        "message_count": count,
        "distinct_senders": len(senders),
        "distinct_recipients": len(recipients),
        "channel_counts": dict(sorted(channels.items())),
        "status_counts": {key: statuses[key] for key in sorted(_STATUSES)},
        "links": [{"sender": s, "recipient": r, "channel": c, "count": total}
                  for (s, r, c), total in sorted(links.items())],
        "sender_entropy_bits": sender_bits if count else None,
        "channel_entropy_bits": channel_bits if count else None,
        "status_entropy_bits": status_bits if count else None,
        "circuit": circuit,
    }
