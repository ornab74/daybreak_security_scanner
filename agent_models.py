from __future__ import annotations

"""Typed handoff contracts for Daybreak's multi-agent security graph.

These models deliberately separate hypotheses, evidence, reproduction plans, patches,
validation observations, and final decisions. An earlier agent cannot silently promote its
own speculation into a later stage's fact.
"""

from typing import Literal
from pydantic import BaseModel, Field, model_validator


Severity = Literal["info", "low", "medium", "high", "critical"]
Verdict = Literal[
    "rejected",
    "unreachable",
    "mitigated",
    "possible",
    "high-confidence-candidate",
    "ready-for-safe-reproduction",
]
Specialist = Literal[
    "trust_graph",
    "identity_authority",
    "parser_differential",
    "temporal",
    "native_memory",
    "supply_chain",
    "infrastructure",
    "network_protocol",
    "cryptographic",
]


class EvidenceItem(BaseModel):
    statement: str
    files: list[str] = Field(default_factory=list, max_length=24)
    symbols: list[str] = Field(default_factory=list, max_length=24)
    confidence: float = Field(ge=0.0, le=1.0)
    kind: Literal["evidence", "counterevidence", "unknown", "assumption"] = "evidence"


class EdgeCandidate(BaseModel):
    edge_id: str
    title: str
    weakness_family: str
    source_subsystem: str
    destination_subsystem: str
    representation_transition: str
    trust_transition: str
    authority_transition: str
    state_transition: str
    files: list[str] = Field(default_factory=list, max_length=24)
    symbols: list[str] = Field(default_factory=list, max_length=32)
    call_chain: list[str] = Field(default_factory=list, max_length=40)
    security_invariant: str
    failure_mechanism: str
    attacker_precondition: str
    reachability: str
    required_privileges: str
    required_configuration: str
    likely_impact: str
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: list[EvidenceItem] = Field(default_factory=list, max_length=40)
    counterevidence: list[EvidenceItem] = Field(default_factory=list, max_length=40)
    why_scanners_miss_it: str
    recommended_specialist: Specialist
    minimum_confirmation_evidence: list[str] = Field(default_factory=list, max_length=20)
    safe_reproduction_concept: str
    chromatic_l0: str
    chromatic_l1: str
    chromatic_l2: str
    chromatic_l3: str


class EdgeDossier(BaseModel):
    repository_summary: str
    security_invariants: list[str] = Field(default_factory=list, max_length=40)
    candidates: list[EdgeCandidate] = Field(default_factory=list, max_length=16)
    top_edge_ids: list[str] = Field(default_factory=list, max_length=5)
    strange_edge_ids: list[str] = Field(default_factory=list, max_length=5)


class FlowStep(BaseModel):
    position: int = Field(ge=0)
    symbol: str
    path: str = ""
    transformation: str
    trust_effect: str = ""
    guard: str = ""
    predicate: str = ""


class SpecialistReport(BaseModel):
    edge_id: str
    specialist: Specialist
    verdict: Verdict
    confidence: float = Field(ge=0.0, le=1.0)
    source_control: str
    sink_class: str
    exact_sensitive_argument: str
    trust_boundary: str
    canonicalization_sequence: list[str] = Field(default_factory=list, max_length=32)
    flow: list[FlowStep] = Field(default_factory=list, max_length=64)
    evidence: list[EvidenceItem] = Field(default_factory=list, max_length=40)
    counterevidence: list[EvidenceItem] = Field(default_factory=list, max_length=40)
    security_invariant: str
    minimum_safe_reproduction_condition: str
    residual_unknowns: list[str] = Field(default_factory=list, max_length=24)


class FalsificationReport(BaseModel):
    edge_id: str
    survives: bool
    confidence_after_falsification: float = Field(ge=0.0, le=1.0)
    strongest_refutation: str
    guards_checked: list[str] = Field(default_factory=list, max_length=32)
    alternate_paths_checked: list[str] = Field(default_factory=list, max_length=32)
    disconfirming_evidence: list[EvidenceItem] = Field(default_factory=list, max_length=32)
    remaining_failure_mechanism: str
    required_next_evidence: list[str] = Field(default_factory=list, max_length=20)


class ReproductionPlan(BaseModel):
    edge_id: str
    objective: str
    security_invariant: str
    fixture_design: str
    argv: list[str] = Field(min_length=1, max_length=64)
    expected_exit_codes: list[int] = Field(default_factory=lambda: [0], min_length=1, max_length=8)
    success_oracle: str
    negative_control: str
    network: Literal["none"] = "none"
    destructive: Literal[False] = False
    external_target_required: Literal[False] = False
    resource_notes: str = ""
    why_this_is_minimal: str

    @model_validator(mode="after")
    def validate_exit_codes(self):
        if any(code < 0 or code > 255 for code in self.expected_exit_codes):
            raise ValueError("expected exit codes must be 0..255")
        return self


class PatchOption(BaseModel):
    name: Literal["minimal", "structural", "defense-in-depth"]
    summary: str
    files: list[str] = Field(default_factory=list, max_length=12)
    security_completeness: str
    regression_risk: str
    compatibility_risk: str
    maintenance_cost: str


class PatchArchitecture(BaseModel):
    edge_id: str
    current_invariant_failure: str
    desired_invariant: str
    root_cause: str
    why_existing_control_failed: str
    options: list[PatchOption] = Field(min_length=3, max_length=3)
    recommended_option: Literal["minimal", "structural", "defense-in-depth"]
    implementation_constraints: list[str] = Field(default_factory=list, max_length=32)
    regression_tests: list[str] = Field(default_factory=list, max_length=24)
    negative_controls: list[str] = Field(default_factory=list, max_length=24)
    compatibility_notes: list[str] = Field(default_factory=list, max_length=24)


class FilePatch(BaseModel):
    target_path: str
    unified_diff: str
    invariant_restored: str


class PatchBundle(BaseModel):
    edge_id: str
    generation: int = Field(ge=1, le=3)
    patches: list[FilePatch] = Field(min_length=1, max_length=4)
    rationale: str
    security_properties_preserved: list[str] = Field(default_factory=list, max_length=32)
    known_residual_risk: list[str] = Field(default_factory=list, max_length=24)


class PatchReview(BaseModel):
    edge_id: str
    generation: int = Field(ge=1, le=3)
    verdict: Literal[
        "patch-accept",
        "patch-accept-with-defense-in-depth",
        "patch-requires-revision",
    ]
    root_cause_addressed: bool
    bypasses: list[str] = Field(default_factory=list, max_length=32)
    alternate_paths: list[str] = Field(default_factory=list, max_length=32)
    new_security_risks: list[str] = Field(default_factory=list, max_length=24)
    regression_risks: list[str] = Field(default_factory=list, max_length=24)
    counterexample_tests: list[str] = Field(default_factory=list, max_length=24)
    summary: str


class SecurityTest(BaseModel):
    test_id: str
    invariant: str
    test_type: Literal[
        "unit",
        "integration",
        "property",
        "grammar-fuzz",
        "coverage-fuzz",
        "state-machine",
        "concurrency",
        "fault-injection",
        "differential",
        "static-rescan",
    ]
    argv: list[str] = Field(default_factory=list, max_length=64)
    expected_exit_codes: list[int] = Field(default_factory=lambda: [0], max_length=8)
    oracle: str
    negative_control: str = ""
    sandbox_required: bool = True
    max_seconds: int = Field(default=120, ge=1, le=900)


class SecurityTestPlan(BaseModel):
    edge_id: str
    tests: list[SecurityTest] = Field(default_factory=list, max_length=16)
    invariant_predicate: str
    coverage_notes: str


class ValidationObservation(BaseModel):
    test_id: str
    outcome: Literal["reproduced", "not-reproduced", "timeout", "error", "skipped"]
    exit_code: int | None = None
    receipt_sha256: str = ""
    source_digest: str = ""
    node_id: str = ""
    notes: str = ""


class RemediationDecision(BaseModel):
    edge_id: str
    generation: int = Field(ge=1, le=3)
    decision: Literal[
        "remediated",
        "remediated-with-residual-risk",
        "repatch-required",
        "patch-regressed-functionality",
        "patch-introduced-new-security-issue",
        "inconclusive",
    ]
    rationale: str
    evidence_convergence: list[str] = Field(default_factory=list, max_length=32)
    residual_risk: list[str] = Field(default_factory=list, max_length=24)
    reopen_conditions: list[str] = Field(default_factory=list, max_length=24)
    next_patch_guidance: list[str] = Field(default_factory=list, max_length=24)


class AgentCase(BaseModel):
    edge: EdgeCandidate
    specialist_report: SpecialistReport
    falsification: FalsificationReport
    reproduction: ReproductionPlan | None = None


class DiscoveryRun(BaseModel):
    run_id: str
    repository_digest: str
    dossier: EdgeDossier
    cases: list[AgentCase] = Field(default_factory=list, max_length=16)


class PatchGeneration(BaseModel):
    generation: int
    architecture: PatchArchitecture
    patch: PatchBundle
    review: PatchReview
    test_plan: SecurityTestPlan
    observations: list[ValidationObservation] = Field(default_factory=list)
    decision: RemediationDecision | None = None
    patched_source_digest: str = ""


class RemediationCaseFile(BaseModel):
    run_id: str
    edge_id: str
    original_source_digest: str
    generations: list[PatchGeneration] = Field(default_factory=list, max_length=3)
    final_status: str
    final_source_digest: str = ""
