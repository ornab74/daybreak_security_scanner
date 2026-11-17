from __future__ import annotations

"""Lightweight validation contracts for Daybreak's isolated PoC laboratory.

The contract proves only observable sandbox properties and expected validation outcomes.
It is not formal verification and does not establish real-world exploitability.
"""

from dataclasses import asdict, dataclass, field
import hashlib
import json
from typing import Any, Mapping


@dataclass(frozen=True, slots=True)
class SecurityInvariant:
    kind: str
    severity: str
    statement: str
    required: bool = True


@dataclass(frozen=True, slots=True)
class ValidationContract:
    contract_id: str
    finding_fingerprint: str
    source_digest: str
    invariants: tuple[SecurityInvariant, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_id": self.contract_id,
            "finding_fingerprint": self.finding_fingerprint,
            "source_digest": self.source_digest,
            "invariants": [asdict(item) for item in self.invariants],
        }


@dataclass(frozen=True, slots=True)
class InvariantCheck:
    kind: str
    status: str
    evidence: str
    blocking: bool


@dataclass(frozen=True, slots=True)
class ValidationProof:
    contract_id: str
    status: str
    gate: bool
    proof_score: float
    checks: tuple[InvariantCheck, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_id": self.contract_id,
            "status": self.status,
            "gate": self.gate,
            "proof_score": self.proof_score,
            "checks": [asdict(item) for item in self.checks],
        }


class SecurityInvariantCompiler:
    @staticmethod
    def compile(job: Mapping[str, Any]) -> ValidationContract:
        finding = job.get("finding") if isinstance(job.get("finding"), Mapping) else {}
        policy = job.get("policy") if isinstance(job.get("policy"), Mapping) else {}
        fingerprint = str(finding.get("fingerprint") or job.get("finding_fingerprint") or "")
        source_digest = str(job.get("source_digest") or "")
        expected = job.get("expected_exit_codes") or [0]
        invariants = (
            SecurityInvariant("immutable-image", "critical", "container image is pinned by sha256 digest"),
            SecurityInvariant("gvisor-runtime", "critical", "validation executes through the runsc OCI runtime"),
            SecurityInvariant("network-isolation", "critical", "PoC container network mode is none"),
            SecurityInvariant("least-privilege", "critical", "all Linux capabilities are dropped and no-new-privileges is set"),
            SecurityInvariant("non-root", "high", "container process runs as an unprivileged numeric uid/gid"),
            SecurityInvariant("read-only-root", "high", "container root filesystem is read-only"),
            SecurityInvariant("read-only-source", "high", "submitted source is mounted read-only"),
            SecurityInvariant("bounded-resources", "high", "CPU, memory, process count, output and wall time are bounded"),
            SecurityInvariant("source-integrity", "critical", f"executed source digest equals {source_digest or '<required>'}"),
            SecurityInvariant("finding-binding", "high", f"receipt remains bound to finding {fingerprint or '<required>'}"),
            SecurityInvariant("expected-outcome", "medium", f"exit code is one of {list(expected)}"),
        )
        material = json.dumps(
            {
                "fingerprint": fingerprint,
                "source_digest": source_digest,
                "policy": policy,
                "expected": list(expected),
                "kinds": [item.kind for item in invariants],
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        contract_id = hashlib.sha256(material).hexdigest()[:24]
        return ValidationContract(contract_id, fingerprint, source_digest, invariants)

    @staticmethod
    def evaluate(contract: ValidationContract | Mapping[str, Any], receipt: Mapping[str, Any]) -> ValidationProof:
        if isinstance(contract, Mapping):
            contract = ValidationContract(
                contract_id=str(contract.get("contract_id", "")),
                finding_fingerprint=str(contract.get("finding_fingerprint", "")),
                source_digest=str(contract.get("source_digest", "")),
                invariants=tuple(SecurityInvariant(**item) for item in contract.get("invariants", [])),
            )
        policy = receipt.get("policy") if isinstance(receipt.get("policy"), Mapping) else {}
        checks: list[InvariantCheck] = []

        def add(kind: str, ok: bool, evidence: str, *, blocking: bool = True) -> None:
            checks.append(InvariantCheck(kind, "pass" if ok else "fail", evidence, blocking and not ok))

        image = str(receipt.get("image") or "")
        add("immutable-image", "@sha256:" in image and len(image.rsplit("@sha256:", 1)[-1]) == 64, image or "missing image")
        add("gvisor-runtime", str(receipt.get("runtime") or "") == "runsc", str(receipt.get("runtime") or "missing runtime"))
        add("network-isolation", str(policy.get("network") or "") == "none", f"network={policy.get('network')!r}")
        add("least-privilege", bool(policy.get("cap_drop_all")) and bool(policy.get("no_new_privileges")),
            f"cap_drop_all={policy.get('cap_drop_all')} no_new_privileges={policy.get('no_new_privileges')}")
        user = str(policy.get("user") or "")
        add("non-root", user not in {"", "0", "0:0", "root"} and user.split(":", 1)[0] != "0", f"user={user!r}")
        add("read-only-root", bool(policy.get("read_only_root")), f"read_only_root={policy.get('read_only_root')}")
        add("read-only-source", bool(policy.get("read_only_source")), f"read_only_source={policy.get('read_only_source')}")
        bounded = all(float(policy.get(name, 0) or 0) > 0 for name in ("cpus", "memory_mb", "pids_limit", "timeout_seconds", "max_output_bytes"))
        add("bounded-resources", bounded, "resource limits present" if bounded else "one or more resource limits missing")
        add("source-integrity", bool(contract.source_digest) and str(receipt.get("source_digest") or "") == contract.source_digest,
            f"expected={contract.source_digest} observed={receipt.get('source_digest', '')}")
        add("finding-binding", bool(contract.finding_fingerprint) and str(receipt.get("finding_fingerprint") or "") == contract.finding_fingerprint,
            f"expected={contract.finding_fingerprint} observed={receipt.get('finding_fingerprint', '')}")
        expected_codes = receipt.get("expected_exit_codes") or []
        exit_code = receipt.get("exit_code")
        outcome_ok = isinstance(exit_code, int) and exit_code in expected_codes
        add("expected-outcome", outcome_ok, f"exit_code={exit_code!r} expected={expected_codes}", blocking=False)

        blocking_failures = sum(1 for item in checks if item.blocking)
        passes = sum(1 for item in checks if item.status == "pass")
        proof_score = passes / max(1, len(checks))
        if blocking_failures:
            status, gate = "fail", False
        elif proof_score == 1.0:
            status, gate = "pass", True
        else:
            status, gate = "warn", True
        return ValidationProof(contract.contract_id, status, gate, proof_score, tuple(checks))
