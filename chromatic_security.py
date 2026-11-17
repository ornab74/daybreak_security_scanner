from __future__ import annotations

"""Deterministic chromatic coordinates for defensive security evidence.

The address is an acceleration/grouping hint, never proof of exploitability.  Current
repository evidence, validation receipts, and human authorization remain authoritative.
"""

from dataclasses import asdict, dataclass
import hashlib
import json
import re
from pathlib import PurePosixPath
from typing import Any, Iterable, Mapping

CHROMATIC_SECURITY_VERSION = 1
ADDRESS_BYTES = 16

_BOUNDARY_BY_ENGINE = {
    "secrets": "credential",
    "entropy": "credential",
    "injection": "data-to-interpreter",
    "command": "process",
    "path": "filesystem",
    "deserialization": "parser-object",
    "crypto": "cryptographic",
    "tls": "transport",
    "auth": "identity",
    "ssrf": "network-egress",
    "xss": "browser-output",
    "iac": "infrastructure",
    "cicd": "ci-trust",
    "supply-chain": "build-supply-chain",
}

_SINK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("shell", re.compile(r"\b(?:shell|subprocess|os\.system|child_process|popen)\b", re.I)),
    ("sql", re.compile(r"\b(?:sql|execute\s*\(|query\s*\()", re.I)),
    ("dynamic-code", re.compile(r"\b(?:eval|exec)\s*\(", re.I)),
    ("filesystem", re.compile(r"\b(?:open\s*\(|path\s*\(|extract|archive|file)\b", re.I)),
    ("network", re.compile(r"\b(?:https?|request|fetch|socket|url)\b", re.I)),
    ("auth", re.compile(r"\b(?:jwt|session|cookie|auth|token|signature)\b", re.I)),
    ("crypto", re.compile(r"\b(?:aes|sha1|md5|tls|ssl|cipher|random)\b", re.I)),
    ("html", re.compile(r"\b(?:innerhtml|outerhtml|document\.write|html)\b", re.I)),
    ("container", re.compile(r"\b(?:container|docker|privileged|capabilit)\b", re.I)),
    ("workflow", re.compile(r"\b(?:github action|workflow|pull_request_target|uses:)\b", re.I)),
)

_SEVERITY_BYTE = {"info": 24, "low": 64, "medium": 128, "high": 196, "critical": 255}
_VALIDATION_BYTE = {
    "unvalidated": 32,
    "planned": 64,
    "inconclusive": 96,
    "not-reproduced": 128,
    "reproduced": 220,
    "remediated": 255,
}


def _norm_path(value: str) -> str:
    value = value.replace("\\", "/").strip().lstrip("./")
    parts = [part for part in PurePosixPath(value).parts if part not in {"", ".", ".."}]
    return "/".join(parts)[:512]


def _byte(value: str, *, salt: bytes) -> int:
    if not value:
        return 0
    return hashlib.blake2s(value.casefold().encode("utf-8", "ignore"), key=salt, digest_size=1).digest()[0]


def _digest_prefix(value: str, length: int) -> bytes:
    return hashlib.blake2s(value.casefold().encode("utf-8", "ignore"), digest_size=length).digest()


def _sink_class(text: str) -> str:
    for name, pattern in _SINK_PATTERNS:
        if pattern.search(text):
            return name
    return "unknown"


def _surface_tokens(*values: str) -> list[str]:
    text = " ".join(value for value in values if value)
    return re.findall(r"[a-z0-9_.:/+-]{2,}", text.casefold())[:96]


@dataclass(frozen=True, slots=True)
class SecuritySurfaceAddress:
    """Compact 16-byte coordinate for a defensive security observation."""

    address: bytes

    def __post_init__(self) -> None:
        if len(self.address) != ADDRESS_BYTES:
            raise ValueError(f"security surface address must be {ADDRESS_BYTES} bytes")

    @property
    def hex(self) -> str:
        return self.address.hex()

    def distance(self, other: "SecuritySurfaceAddress | bytes") -> float:
        raw = other.address if isinstance(other, SecuritySurfaceAddress) else bytes(other)
        if len(raw) != ADDRESS_BYTES:
            return 1.0
        # Weakness class, trust boundary, sink, validation state and file/symbol scope
        # matter most.  Hash-tail channels are tie-breakers rather than truth.
        weights = (1.8, 1.6, 1.5, 0.9, 0.9, 1.4, 1.2, 1.0, 0.8, 0.8, 0.65, 0.55, 0.45, 0.3, 0.3, 0.3)
        total = sum(weights)
        return sum(
            weight * abs(self.address[index] - raw[index]) / 255.0
            for index, weight in enumerate(weights)
        ) / total


@dataclass(frozen=True, slots=True)
class SecuritySurface:
    fingerprint: str
    rule_id: str
    engine: str
    severity: str
    confidence: float
    path: str
    line: int
    title: str
    weakness_family: str
    trust_boundary: str
    sink_class: str
    validation_status: str
    invariant_kind: str
    package_scope: str
    file_scope: str
    symbol_hint: str
    l0: str
    l1: str
    l2: str
    l3: str
    address: SecuritySurfaceAddress

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["address"] = self.address.hex
        payload["chromatic_security_version"] = CHROMATIC_SECURITY_VERSION
        return payload


class SecuritySurfaceCompiler:
    """Compile scanner findings into multi-resolution defensive security surfaces."""

    @staticmethod
    def compile(
        finding: Mapping[str, Any] | Any,
        *,
        validation_status: str = "unvalidated",
        invariant_kind: str = "security-property",
        symbol_hint: str = "",
    ) -> SecuritySurface:
        def field(name: str, default: Any = "") -> Any:
            if isinstance(finding, Mapping):
                return finding.get(name, default)
            return getattr(finding, name, default)

        engine = str(field("engine", "unknown")).strip().casefold() or "unknown"
        rule_id = str(field("rule_id", "unknown")).strip() or "unknown"
        severity = str(field("severity", "medium")).strip().casefold() or "medium"
        confidence = max(0.0, min(1.0, float(field("confidence", 0.0) or 0.0)))
        path = _norm_path(str(field("path", "")))
        line = max(0, int(field("line", 0) or 0))
        title = str(field("title", "")).strip()[:300]
        evidence = str(field("evidence", ""))[:2000]
        guidance = str(field("guidance", ""))[:2000]
        fingerprint = str(field("fingerprint", "")).strip()
        if not fingerprint:
            identity = f"{rule_id}\0{path}\0{line}\0{evidence.strip()}"
            fingerprint = hashlib.sha256(identity.encode("utf-8", "ignore")).hexdigest()[:20]

        trust_boundary = _BOUNDARY_BY_ENGINE.get(engine, "unknown")
        sink_class = _sink_class(" ".join((title, evidence, guidance)))
        weakness_family = engine
        validation_status = validation_status.strip().casefold() or "unvalidated"
        invariant_kind = invariant_kind.strip().casefold() or "security-property"
        symbol_hint = re.sub(r"[^A-Za-z0-9_.:$-]", "", symbol_hint)[:160]

        parts = path.split("/") if path else []
        package_scope = "/".join(parts[:-1])
        file_scope = path
        l0 = f"security:{weakness_family}"
        l1 = f"{l0}:{trust_boundary}:{sink_class}"
        l2 = f"{l1}:{package_scope or '-'}:{file_scope or '-'}"
        l3 = f"{l2}:{rule_id}:{symbol_hint or '-'}:{invariant_kind}"

        tokens = _surface_tokens(rule_id, title, evidence, guidance, invariant_kind)
        tail = _digest_prefix("\x1f".join(tokens), 4)
        address = SecuritySurfaceAddress(bytes([
            _byte(weakness_family, salt=b"sec-family"),
            _byte(trust_boundary, salt=b"sec-bound"),
            _byte(sink_class, salt=b"sec-sink"),
            _SEVERITY_BYTE.get(severity, 96),
            int(round(confidence * 255)),
            _VALIDATION_BYTE.get(validation_status, 64),
            _byte(package_scope, salt=b"sec-pkg") if package_scope else 0,
            _byte(file_scope, salt=b"sec-file") if file_scope else 0,
            _byte(symbol_hint, salt=b"sec-symbol") if symbol_hint else 0,
            _byte(rule_id, salt=b"sec-rule"),
            _byte(invariant_kind, salt=b"sec-invar"),
            _byte(l1, salt=b"sec-l1"),
            tail[0], tail[1], tail[2], tail[3],
        ]))
        return SecuritySurface(
            fingerprint=fingerprint,
            rule_id=rule_id,
            engine=engine,
            severity=severity,
            confidence=confidence,
            path=path,
            line=line,
            title=title,
            weakness_family=weakness_family,
            trust_boundary=trust_boundary,
            sink_class=sink_class,
            validation_status=validation_status,
            invariant_kind=invariant_kind,
            package_scope=package_scope,
            file_scope=file_scope,
            symbol_hint=symbol_hint,
            l0=l0,
            l1=l1,
            l2=l2,
            l3=l3,
            address=address,
        )

    @classmethod
    def compile_report(
        cls,
        report: Mapping[str, Any],
        *,
        validation_by_fingerprint: Mapping[str, str] | None = None,
    ) -> list[SecuritySurface]:
        statuses = validation_by_fingerprint or {}
        results: list[SecuritySurface] = []
        for finding in report.get("findings", []) if isinstance(report, Mapping) else []:
            fingerprint = str(finding.get("fingerprint", "")) if isinstance(finding, Mapping) else ""
            results.append(cls.compile(finding, validation_status=statuses.get(fingerprint, "unvalidated")))
        return results


def rank_surfaces(query: SecuritySurface, candidates: Iterable[SecuritySurface], *, limit: int = 8) -> list[tuple[SecuritySurface, float]]:
    """Rank related observations after hierarchical candidate collapse.

    Exact L2/L3 candidates are preferred before broader L1/L0 fallbacks.  The final
    score is deterministic and bounded; it is a retrieval score, not exploit likelihood.
    """

    candidates = list(candidates)
    levels = (
        [item for item in candidates if item.l3 == query.l3],
        [item for item in candidates if item.l2 == query.l2],
        [item for item in candidates if item.l1 == query.l1],
        [item for item in candidates if item.l0 == query.l0],
    )
    pool: list[SecuritySurface] = []
    seen: set[str] = set()
    target_pool = max(limit * 6, 24)
    for level in levels:
        for item in level:
            if item.fingerprint in seen:
                continue
            seen.add(item.fingerprint)
            pool.append(item)
            if len(pool) >= target_pool:
                break
        if len(pool) >= target_pool:
            break
    if len(pool) < min(target_pool, len(candidates)):
        for item in candidates:
            if item.fingerprint not in seen:
                pool.append(item)
                seen.add(item.fingerprint)
            if len(pool) >= target_pool:
                break

    ranked: list[tuple[SecuritySurface, float]] = []
    for item in pool:
        proximity = max(0.0, 1.0 - query.address.distance(item.address))
        exact_rule = 1.0 if item.rule_id == query.rule_id else 0.0
        exact_boundary = 1.0 if item.trust_boundary == query.trust_boundary else 0.0
        exact_sink = 1.0 if item.sink_class == query.sink_class else 0.0
        score = 0.62 * proximity + 0.18 * exact_rule + 0.12 * exact_boundary + 0.08 * exact_sink
        ranked.append((item, score))
    ranked.sort(key=lambda pair: (-pair[1], pair[0].path, pair[0].line, pair[0].fingerprint))
    return ranked[: max(1, int(limit))]


def render_surface(surface: SecuritySurface) -> str:
    return json.dumps(surface.to_dict(), indent=2, sort_keys=True)
