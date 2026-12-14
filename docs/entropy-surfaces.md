# NumPy entropy surfaces — prototype

This implementation adds a local, deterministic classical simulation of small
quantum circuits and descriptive summaries for review and communication data.
It does not use quantum hardware, supply randomness, or establish a quantum
advantage. A circuit distribution describes its chosen mathematical encoding;
it does not measure the truth, severity, completeness, or independence of evidence.

## Components

| Component | Responsibility |
| --- | --- |
| `daybreak_core/entropy_circuits.py` | Bounded statevector circuit and immutable entropy snapshots |
| `daybreak_core/review_telemetry.py` | Recorded-feedback adapter and defensive display formatting |
| `daybreak_core/communication_surface.py` | Metadata-window counts, links, and descriptive entropy |
| `main.py` | Existing Orchestra panel and saved descriptive profile |
| `prompt_surfaces.py` | Lazy, bounded, quoted metadata; compatibility helper names |
| `entropy_surface.py` / `risk_gate.py` | Independent evidence calibration with strict finite-input validation |

The new circuit engine requires NumPy, already listed in the application
dependencies. These surfaces no longer require PennyLane. Existing optional
dependencies are retained because private modules absent from this archive may
still use them.

## Circuit model and limits

`CircuitConfig` defaults to six wires and three layers. It accepts two through
eight wires and one through six layers. The upper limit is therefore 256 complex
amplitudes. Features are a nonempty, one-dimensional sequence of at most 64
finite real numbers in `[0, 1]`. Booleans, complex values, non-finite numbers,
out-of-range values, and oversized inputs are rejected.

The implementation applies deterministic single-wire RY, RZ, and RX rotations
and CNOT/CZ entangling gates using NumPy `complex128` arrays. Wire zero is the
most significant basis-state bit. State normalization and finite values are
checked before metrics are emitted. The same input and configuration describe
the same circuit; floating-point results can differ slightly across platforms.
The fingerprint identifies the configuration and rounded simulation bytes; it
does not prove evidence integrity or cross-platform bit-for-bit equivalence.

```python
from daybreak_core.entropy_circuits import CircuitConfig, build_entropy_surface

snapshot = build_entropy_surface(
    [0.2, 0.4, 0.6, 0.8],
    config=CircuitConfig(wires=6, layers=3),
)
document = snapshot.to_dict()
```

This example creates an in-memory descriptive snapshot. It does not launch an
agent, load private modules, perform a scan, or contact a service.

## Metric meanings

All entropies use logarithms to base two and are reported in bits. Let `p` be
the computational-basis measurement distribution of the simulated state.

| Field | Definition | Interpretation |
| --- | --- | --- |
| `measurement_entropy_bits` | `-sum(p * log2(p))`, omitting zero terms | Spread of measurement outcomes, from zero to the wire count |
| `measurement_entropy_normalized` | Shannon bits divided by the wire count | Same descriptive spread on a zero-to-one scale |
| `collision_entropy_bits` | `-log2(sum(p ** 2))` | Order-two Rényi entropy of the measurement distribution |
| `min_entropy_bits` | `-log2(max(p))` | Concentration of the most likely measurement outcome |
| `single_wire_measurement_entropy_bits` | Shannon entropy of each binary measurement marginal | Per-wire measurement uncertainty |
| `single_wire_entropy_bits` | `-sum(lambda * log2(lambda))` for each reduced density matrix | Von Neumann entropy of one wire relative to the rest |
| `mean_entanglement_bits` | Mean of the one-wire reduced-state entropies | Descriptive mean one-wire entanglement; not total multipartite entanglement |
| `pairwise_mutual_information_bits` | `H(X) + H(Y) - H(X, Y)` | Classical information in pairwise measurement marginals; zero diagonal for display |

A pure global state can have nonzero measurement entropy. Its reduced states
can also have nonzero von Neumann entropy. These are different quantities and
must not share an ambiguous “confidence” or “quantum intelligence” label.

RGB encodes normalized measurement entropy, normalized collision entropy, and
mean one-wire entanglement. Color carries no approval or severity semantics.
No claims of better detection or superior algorithms follow from these metrics.

The reduced-state computation uses a Hermitian eigensolver. References:
[NumPy `eigvalsh`](https://numpy.org/doc/stable/reference/generated/numpy.linalg.eigvalsh.html),
[PennyLane von Neumann entropy definition](https://docs.pennylane.ai/en/stable/code/api/pennylane.math.vn_entropy.html),
and [RY gate definition](https://docs.pennylane.ai/en/stable/code/api/pennylane.RY.html).
PennyLane documentation is a mathematical reference here, not a runtime requirement.

## Review panel and old records

The existing Orchestra surface displays descriptive metrics, feedback counts,
and the pairwise information matrix. With no accepted feedback it shows an
unavailable surface. Invalid or older stored profiles do not silently acquire
new entropy measurements. Legacy profile information can be shown with a clear
legacy label and unknown values for metrics that were never recorded.

The former feedback-derived “effective temperature” and exploration-focus
injection are removed. A metric cannot change the prompts, requested scope,
model choice, queue order, AWS admission, or evidence threshold.

## Communications summary

`summarize_communications` reads at most 512 supplied metadata envelopes. It
counts sender/channel/status categories and directed links. It ignores bodies
and extra fields. It is an observation helper, with no message bus, scheduler,
network connection, or background task.

```python
from daybreak_core.communication_surface import summarize_communications

summary = summarize_communications([
    {"sender": "reviewer", "recipient": "editor", "channel": "documentation",
     "status": "completed"},
    {"sender": "editor", "recipient": "reviewer", "channel": "documentation",
     "status": "unknown"},
])
```

Labels are bounded to 64 safe characters. Allowed statuses are `completed`,
`incomplete`, `blocked`, and `unknown`. Missing status remains `unknown`.
An empty window yields zero counts, unknown entropies, and no circuit.
Category entropy is normalized by the categories observed in that window;
comparisons across different populations therefore need that context.
The circuit summarizes the encoded counts and cannot establish the quality or
completeness of an exchange. This helper is available for callers to consume;
it is not wired to an external live-agent transport.

## Prompt data boundary

Legacy public helper names remain callable, including the names containing
`pennylane`. They now produce explicitly labelled NumPy metadata. Mission text
and operator-supplied descriptor strings cannot become circuit-control inputs.
The role/surface label provides a deterministic synthetic identity only.
Prompt data is bounded and quoted. The returned descriptor cannot choose tasks,
adjust exploration, alter grouping, or authorize an action. Grouping and lane
prompts explicitly keep `entropy_used` / `quantum_state_used` false.

## Independent evidence-calibration validation

The existing four-domain calibration equations and gate thresholds remain
separate. Inputs now require finite real strengths/confidences in `[0, 1]`,
positive weights at most one, recognized polarities, at most 256 signals, and
evidence text of at most 8,192 characters per accepted signal. Invalid known-domain
records raise `ValueError`; unknown domains remain ignored. Future-risk horizon
and rating labels are also validated before calibration. Callers must treat a
validation error as invalid input, not as a low-risk result.

## Verification limits

At the user's request, no tests or benchmark suites are written or run for this
prototype. Validation is limited to Python syntax compilation, imports of the
pure helper modules, and static review of the changed integration paths.
The GUI, model APIs, AWS workflows, private modules, and end-to-end application
behavior are not executed. This is not a production-readiness or accuracy claim.
