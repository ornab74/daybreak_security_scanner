"""Bounded NumPy circuit descriptors for local review-surface visualization.

This is a classical, deterministic statevector simulation, not a quantum device
or a source of random bits. No performance advantage is established. Its output
describes a synthetic circuit; it cannot measure evidence quality, vulnerability
likelihood, confidence, authorization, or the safety of an action.

The largest allowed circuit has eight wires (256 complex amplitudes) and six
layers. Only NumPy and the standard library are used. Importing this module does
not read files, make network requests, load private workflows, or run a circuit.
"""
from __future__ import annotations

import hashlib
import math
from collections.abc import Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from numbers import Integral, Real
from typing import Any

import numpy as np


MAX_FEATURES = 64
MAX_SURFACE_KEY_CHARS = 120
_NUMERIC_TOLERANCE = 1e-10
_DESCRIPTOR_VERSION = b"daybreak-numpy-entropy/v1\0"


@dataclass(frozen=True, slots=True)
class CircuitConfig:
    """Finite simulation dimensions, validated before allocating state arrays."""

    wires: int = 6
    layers: int = 3

    def __post_init__(self) -> None:
        for name, lower, upper in (("wires", 2, 8), ("layers", 1, 6)):
            value = getattr(self, name)
            if isinstance(value, (bool, np.bool_)) or not isinstance(value, Integral):
                raise ValueError(f"Circuit {name} must be an integer.")
            if not lower <= value <= upper:
                raise ValueError(f"Circuit {name} must be between {lower} and {upper}.")
            object.__setattr__(self, name, int(value))


@dataclass(frozen=True, slots=True)
class EntropySnapshot:
    """Immutable, non-evidentiary measurements of a simulated pure state.

    All entropies use base-two logarithms. ``single_wire_entropy_bits`` contains
    reduced-density von Neumann entropies, and ``mean_entanglement_bits`` is their
    mean. ``single_wire_measurement_entropy_bits`` instead describes the Shannon
    entropy of each wire's measurement marginal. These quantities differ even
    for simple product states.

    Pairwise mutual information is classical measurement mutual information,
    H(X_i) + H(X_j) - H(X_i, X_j), not quantum mutual information. Its diagonal is
    deliberately zero so a graph has no self-edges; it is not H(X_i).

    RGB encodes, in order, normalized measurement Shannon entropy, normalized
    collision entropy, and mean one-wire entanglement entropy on a 0..255 scale.
    The fingerprint identifies rounded simulation bytes and configuration; it is
    neither an evidence receipt nor an attestation of the input's provenance.
    """

    backend: str
    wires: int
    layers: int
    measurement_entropy_bits: float
    measurement_entropy_normalized: float
    collision_entropy_bits: float
    min_entropy_bits: float
    single_wire_entropy_bits: tuple[float, ...]
    single_wire_measurement_entropy_bits: tuple[float, ...]
    mean_entanglement_bits: float
    pairwise_mutual_information_bits: tuple[tuple[float, ...], ...]
    rgb: tuple[int, int, int]
    probabilities: tuple[float, ...]
    state_fingerprint: str
    non_evidentiary: bool = field(default=True, init=False)

    def to_dict(self) -> dict[str, Any]:
        """Return independent JSON-compatible containers with no NumPy scalars."""
        return {
            "backend": self.backend,
            "wires": self.wires,
            "layers": self.layers,
            "measurement_entropy_bits": self.measurement_entropy_bits,
            "measurement_entropy_normalized": self.measurement_entropy_normalized,
            "collision_entropy_bits": self.collision_entropy_bits,
            "min_entropy_bits": self.min_entropy_bits,
            "single_wire_entropy_bits": list(self.single_wire_entropy_bits),
            "single_wire_measurement_entropy_bits": list(self.single_wire_measurement_entropy_bits),
            "mean_entanglement_bits": self.mean_entanglement_bits,
            "pairwise_mutual_information_bits": [list(row) for row in self.pairwise_mutual_information_bits],
            "rgb": list(self.rgb),
            "probabilities": list(self.probabilities),
            "state_fingerprint": self.state_fingerprint,
            "non_evidentiary": self.non_evidentiary,
        }


def _features(values: Sequence[float] | np.ndarray) -> np.ndarray:
    if isinstance(values, np.ndarray):
        if values.ndim != 1:
            raise ValueError("Circuit features must be a one-dimensional sequence.")
    elif isinstance(values, (str, bytes, bytearray)) or not isinstance(values, Sequence):
        raise ValueError("Circuit features must be a bounded numeric sequence.")
    if not 1 <= len(values) <= MAX_FEATURES:
        raise ValueError(f"Circuit features must contain 1 to {MAX_FEATURES} values.")
    converted = []
    for value in values:
        if isinstance(value, (bool, np.bool_)) or not isinstance(value, Real):
            raise ValueError("Circuit features must be real numbers, not booleans.")
        try:
            number = float(value)
        except (OverflowError, TypeError, ValueError) as exc:
            raise ValueError("Circuit features must be finite numbers in [0, 1].") from exc
        if not math.isfinite(number) or not 0.0 <= number <= 1.0:
            raise ValueError("Circuit features must be finite numbers in [0, 1].")
        converted.append(number)
    return np.asarray(converted, dtype=np.float64)


def _rotation(axis: str, angle: float) -> np.ndarray:
    c, s = math.cos(angle / 2.0), math.sin(angle / 2.0)
    if axis == "Y":
        return np.array(((c, -s), (s, c)), dtype=np.complex128)
    if axis == "Z":
        return np.array(((complex(c, -s), 0.0), (0.0, complex(c, s))), dtype=np.complex128)
    return np.array(((c, complex(0.0, -s)), (complex(0.0, -s), c)), dtype=np.complex128)


def _apply_single(state: np.ndarray, gate: np.ndarray, wire: int, wires: int) -> np.ndarray:
    tensor = state.reshape((2,) * wires)
    front = np.moveaxis(tensor, wire, 0).reshape(2, -1)
    rotated = (gate @ front).reshape((2,) + (2,) * (wires - 1))
    return np.moveaxis(rotated, 0, wire).reshape(-1)


def _apply_cnot(state: np.ndarray, control: int, target: int, wires: int) -> np.ndarray:
    indices = np.arange(state.size)
    control_mask = 1 << (wires - control - 1)
    target_mask = 1 << (wires - target - 1)
    permutation = indices ^ np.where((indices & control_mask) != 0, target_mask, 0)
    return state[permutation]


def _apply_cz(state: np.ndarray, first: int, second: int, wires: int) -> np.ndarray:
    indices = np.arange(state.size)
    first_mask = 1 << (wires - first - 1)
    second_mask = 1 << (wires - second - 1)
    phase = np.where(((indices & first_mask) != 0) & ((indices & second_mask) != 0), -1.0, 1.0)
    return state * phase


def _checked_metric(value: float, maximum: float) -> float:
    """Remove floating-point roundoff only after checking mathematical bounds."""
    value = float(value)
    if not math.isfinite(value) or not -_NUMERIC_TOLERANCE <= value <= maximum + _NUMERIC_TOLERANCE:
        raise FloatingPointError("Simulated entropy is outside its mathematical bounds.")
    return max(0.0, min(maximum, value))


def _shannon(probabilities: np.ndarray, maximum: float) -> float:
    positive = probabilities[probabilities > 0.0]
    return _checked_metric(-float(np.dot(positive, np.log2(positive))), maximum)


def _wire_entanglement(state: np.ndarray, wire: int, wires: int) -> float:
    amplitudes = np.moveaxis(state.reshape((2,) * wires), wire, 0).reshape(2, -1)
    reduced_density = amplitudes @ amplitudes.conj().T
    spectrum = np.linalg.eigvalsh((reduced_density + reduced_density.conj().T) / 2.0)
    if (not np.all(np.isfinite(spectrum)) or
            float(spectrum.min()) < -_NUMERIC_TOLERANCE or
            float(spectrum.max()) > 1.0 + _NUMERIC_TOLERANCE or
            abs(float(spectrum.sum()) - 1.0) > _NUMERIC_TOLERANCE):
        raise FloatingPointError("Simulated reduced density is invalid.")
    # Eigenvalues can be infinitesimally negative from floating-point roundoff.
    spectrum = np.clip(spectrum, 0.0, 1.0)
    spectrum /= spectrum.sum()
    return _shannon(spectrum, 1.0)


def build_entropy_surface(features: Sequence[float] | np.ndarray, *,
                          config: CircuitConfig | None = None) -> EntropySnapshot:
    """Describe a deterministic circuit from 1..64 finite real values in [0, 1].

    Features cycle across RY, RZ and RX rotations, with angles pi * feature.
    Alternating CNOT and CZ bonds form a bounded ring per layer. Wire zero is
    the most significant bit of the probability-vector basis index.

    Shannon entropy is -sum(p * log2(p)); collision (Renyi-2) entropy is
    -log2(sum(p**2)); min-entropy is -log2(max(p)). These describe the simulated
    measurement distribution, not random-source quality. One-wire entanglement
    uses -sum(lambda * log2(lambda)) for the reduced-density eigenvalues.

    Invalid features are rejected rather than silently clipped. Empty input
    means no observation and must be handled as unknown by the calling UI.
    """
    if config is None:
        config = CircuitConfig()
    elif not isinstance(config, CircuitConfig):
        raise ValueError("config must be a CircuitConfig instance.")
    values = _features(features)
    wires = config.wires
    state = np.zeros(1 << wires, dtype=np.complex128)
    state[0] = 1.0
    for layer in range(config.layers):
        for wire in range(wires):
            offset = 3 * (layer * wires + wire)
            for index, axis in enumerate(("Y", "Z", "X")):
                angle = math.pi * float(values[(offset + index) % values.size])
                state = _apply_single(state, _rotation(axis, angle), wire, wires)
        for wire in range(0, wires - 1, 2):
            state = _apply_cnot(state, wire, wire + 1, wires)
        for wire in range(1, wires - 1, 2):
            state = _apply_cz(state, wire, wire + 1, wires)
        state = _apply_cz(state, wires - 1, 0, wires)

    norm_squared = float(np.vdot(state, state).real)
    if (not np.all(np.isfinite(state)) or not math.isfinite(norm_squared) or
            abs(norm_squared - 1.0) > _NUMERIC_TOLERANCE):
        raise FloatingPointError("Simulated state is not finite and unit normalized.")
    state /= math.sqrt(norm_squared)
    probabilities = np.abs(state) ** 2
    probabilities /= probabilities.sum()
    measurement = _shannon(probabilities, float(wires))
    collision = _checked_metric(-math.log2(float(np.dot(probabilities, probabilities))), float(wires))
    minimum = _checked_metric(-math.log2(float(probabilities.max())), float(wires))

    distribution = probabilities.reshape((2,) * wires)
    marginal_entropy = tuple(_shannon(
        distribution.sum(axis=tuple(axis for axis in range(wires) if axis != wire)), 1.0,
    ) for wire in range(wires))
    entanglement = tuple(_wire_entanglement(state, wire, wires) for wire in range(wires))
    mean_entanglement = _checked_metric(math.fsum(entanglement) / wires, 1.0)
    mutual_information = np.zeros((wires, wires), dtype=np.float64)
    for first in range(wires):
        for second in range(first + 1, wires):
            joint = distribution.sum(axis=tuple(
                axis for axis in range(wires) if axis not in (first, second)))
            value = _checked_metric(
                marginal_entropy[first] + marginal_entropy[second] - _shannon(joint.ravel(), 2.0),
                min(marginal_entropy[first], marginal_entropy[second]),
            )
            mutual_information[first, second] = mutual_information[second, first] = value

    normalized = _checked_metric(measurement / wires, 1.0)
    rgb = tuple(int(round(255.0 * value)) for value in (normalized, collision / wires, mean_entanglement))
    rounded = np.stack((state.real, state.imag), axis=1).round(12)
    rounded[rounded == 0.0] = 0.0  # Canonicalize signed zero before hashing.
    fingerprint = hashlib.sha256(
        _DESCRIPTOR_VERSION + bytes((wires, config.layers)) + rounded.astype("<f8").tobytes()
    ).hexdigest()
    return EntropySnapshot(
        backend="numpy/statevector", wires=wires, layers=config.layers,
        measurement_entropy_bits=measurement, measurement_entropy_normalized=normalized,
        collision_entropy_bits=collision, min_entropy_bits=minimum,
        single_wire_entropy_bits=entanglement,
        single_wire_measurement_entropy_bits=marginal_entropy,
        mean_entanglement_bits=mean_entanglement,
        pairwise_mutual_information_bits=tuple(tuple(float(value) for value in row)
                                               for row in mutual_information),
        rgb=rgb, probabilities=tuple(float(value) for value in probabilities),
        state_fingerprint=fingerprint,
    )


@lru_cache(maxsize=64)
def _descriptor_for_key(key: str) -> EntropySnapshot:
    material = hashlib.shake_256(_DESCRIPTOR_VERSION + key.encode("ascii")).digest(64)
    features = np.frombuffer(material, dtype=">u2").astype(np.float64) / 65535.0
    return build_entropy_surface(features)


def descriptor_for_surface(surface_key: str) -> EntropySnapshot:
    """Return a synthetic descriptor for a bounded non-secret display-role label.

    Pass names such as ``review-summary``; do not pass source, objectives,
    credentials, receipts or other private material. Printable ASCII labels of
    1..120 characters are supported. Surrounding spaces are canonicalized.
    SHAKE seeds a reproducible circuit, not a random source. Cached snapshots
    are immutable and the cache retains at most 64 validated role labels.
    """
    if (not isinstance(surface_key, str) or
            not 1 <= len(surface_key) <= MAX_SURFACE_KEY_CHARS or
            any(not 0x20 <= ord(character) <= 0x7E for character in surface_key)):
        raise ValueError("Surface key must be 1 to 120 printable ASCII characters.")
    key = surface_key.strip(" ")
    if not key:
        raise ValueError("Surface key must contain a non-space character.")
    return _descriptor_for_key(key)
