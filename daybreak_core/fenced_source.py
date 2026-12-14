"""Extract one explicitly labelled source block from an authored Markdown artifact.

The Markdown is never executed. Its one complete code block is stored as a
separate authenticated vault artifact before any build or review step.
"""
from __future__ import annotations

import re


_OPEN = re.compile(r"```([A-Za-z][A-Za-z0-9+-]*)[ \t]*\Z")
_CLOSE = re.compile(r"```[ \t]*\Z")
_SUFFIX = {"python": ".py", "py": ".py", "c": ".c",
           "diff": ".patch", "patch": ".patch"}
_MAX_BYTES = {".py": 18_000, ".c": 18_000, ".patch": 16_000}


class FencedSourceError(ValueError):
    """The Markdown does not contain one unambiguous complete source block."""


def extract_fenced_source(markdown: str) -> tuple[str, bytes] | None:
    """Return ``(suffix, exact UTF-8 bytes)`` for a single labelled block.

    A document without any fence is a planning note and returns ``None``.
    Malformed, unsupported, or multiple fences fail closed.
    """
    if not isinstance(markdown, str) or "\x00" in markdown:
        raise FencedSourceError("Markdown source is invalid.")
    blocks: list[tuple[str, bytes]] = []
    suffix = ""
    current: list[str] = []
    for line in markdown.splitlines(keepends=True):
        stripped = line.rstrip("\r\n")
        if stripped.startswith("```"):
            if not suffix:
                opened = _OPEN.fullmatch(stripped)
                if opened is None:
                    raise FencedSourceError("A source fence needs one supported language label.")
                suffix = _SUFFIX.get(opened.group(1).casefold(), "")
                if not suffix:
                    raise FencedSourceError("Source fence language is unsupported.")
                current = []
            else:
                if _CLOSE.fullmatch(stripped) is None:
                    raise FencedSourceError("Nested or malformed source fence.")
                source = "".join(current).encode("utf-8")
                if not source or not source.strip() or len(source) > _MAX_BYTES[suffix]:
                    raise FencedSourceError("Fenced source is empty or exceeds its bounded size.")
                blocks.append((suffix, source))
                suffix = ""
                current = []
        elif suffix:
            current.append(line)
    if suffix:
        raise FencedSourceError("Source fence is incomplete.")
    if len(blocks) > 1:
        raise FencedSourceError("Markdown contains multiple source blocks; select exactly one.")
    return blocks[0] if blocks else None
