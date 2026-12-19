"""ACIE state-forward twin (deterministic, bounded, fail-closed).

This module implements the ACIE-001..004 fixes as specified by the
state-forward twin contract: finite validation, no twin poisoning,
circular phase distance, and independent integrity/trust gates.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

__all__ = [
    "AcieConfig",
    "MediumMetrics",
    "StateForwardTwin",
    "StateVector",
    "Verdict",
    "chi3_cdf",
    "circular_distance",
    "deg2rad",
    "medium_gamma",
    "wrap_angle",
]


def deg2rad(deg: float) -> float:
    return deg * math.pi / 180.0


def wrap_angle(rad: float) -> float:
    """Wrap to (-pi, pi], deterministic for negative pi."""
    wrapped = (rad + math.pi) % (2.0 * math.pi) - math.pi
    # Python % yields -pi for -pi input; tests expect +pi.
    if wrapped <= -math.pi:
        wrapped += 2.0 * math.pi
    return wrapped


def circular_distance(a: float, b: float) -> float:
    """Smallest absolute angular distance between two angles (radians)."""
    return abs(wrap_angle(a - b))


def chi3_cdf(x: float) -> float:
    """CDF of the chi distribution with 3 degrees of freedom (Maxwell).

    Used for 3D residual magnitude gating.
    """
    if x <= 0.0:
        return 0.0
    # Maxwell CDF: erf(x/sqrt(2)) - sqrt(2/pi) * x * exp(-x^2/2)
    return math.erf(x / math.sqrt(2.0)) - math.sqrt(2.0 / math.pi) * x * math.exp(-(x * x) / 2.0)


@dataclass(frozen=True)
class MediumMetrics:
    c1: float
    c2: float
    c3: float

    def as_tuple(self) -> tuple[float, float, float]:
        return (self.c1, self.c2, self.c3)


@dataclass(frozen=True)
class AcieConfig:
    # Medium model: gamma = (w1*c1 + w2*c2 + w3*c3) / scale
    w_c1: float = 0.35
    w_c2: float = 0.35
    w_c3: float = 0.30
    medium_scale: float = 10.0
    medium_max: float = 10.0

    # Omega component weights (must sum to 1.0)
    w_trajectory: float = 0.40
    w_phase: float = 0.25
    w_entropy: float = 0.20
    w_trust: float = 0.15

    # Decision thresholds (omega is anomaly/discordance: 0 good, 1 bad)
    review_threshold: float = 0.30
    fail_threshold: float = 0.60

    # Trust/integrity hard gates (independent of Omega)
    min_identity: float = 0.50
    min_behavioral: float = 0.50
    min_integrity: float = 0.80

    # Noise / residual scales
    sigma_position_m: float = 2.0
    sigma_phase_rad: float = 0.35
    sigma_entropy: float = 0.15
    sigma_trust: float = 0.10

    # Twin adaptation / anti-poisoning
    medium_jump_gate: float = 0.35
    medium_step_clip: float = 0.10
    medium_alpha: float = 0.15
    inflation_max: float = 4.0
    inflation_gain: float = 2.0

    def __post_init__(self) -> None:
        weight_sum = self.w_trajectory + self.w_phase + self.w_entropy + self.w_trust
        if not math.isfinite(weight_sum) or abs(weight_sum - 1.0) > 1e-9:
            raise ValueError("component weights must sum to 1.0")
        if not (0.0 <= self.review_threshold < self.fail_threshold <= 1.0):
            raise ValueError("require 0 <= review_threshold < fail_threshold <= 1")
        for name in (
            "sigma_position_m",
            "sigma_phase_rad",
            "sigma_entropy",
            "sigma_trust",
            "medium_scale",
            "medium_jump_gate",
            "medium_step_clip",
            "medium_alpha",
            "inflation_max",
            "inflation_gain",
        ):
            value = getattr(self, name)
            if not _is_finite_number(value) or value <= 0.0:
                raise ValueError(f"{name} must be finite and > 0")
        for name in ("min_identity", "min_behavioral", "min_integrity"):
            value = getattr(self, name)
            if not _is_finite_number(value) or not (0.0 <= value <= 1.0):
                raise ValueError(f"{name} must be finite and in [0, 1]")
        for name in ("w_c1", "w_c2", "w_c3"):
            value = getattr(self, name)
            if not _is_finite_number(value) or value < 0.0:
                raise ValueError(f"{name} must be finite and >= 0")
        if not _is_finite_number(self.medium_max) or self.medium_max <= 0.0:
            raise ValueError("medium_max must be finite and > 0")


def _is_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def _finite_in_unit(value: Any) -> bool:
    return _is_finite_number(value) and 0.0 <= float(value) <= 1.0


def _finite_vec3(value: Any) -> tuple[float, float, float] | None:
    if not isinstance(value, (tuple, list)) or len(value) != 3:
        return None
    out: list[float] = []
    for item in value:
        if not _is_finite_number(item):
            return None
        out.append(float(item))
    return (out[0], out[1], out[2])


def medium_gamma(metrics: MediumMetrics, cfg: AcieConfig | None = None) -> float:
    cfg = cfg or AcieConfig()
    raw = (cfg.w_c1 * metrics.c1 + cfg.w_c2 * metrics.c2 + cfg.w_c3 * metrics.c3) / cfg.medium_scale
    # Keep gamma bounded [0, 1] for valid media.
    return max(0.0, min(1.0, raw))


def _validate_medium(metrics: Any, cfg: AcieConfig) -> MediumMetrics | None:
    if not isinstance(metrics, MediumMetrics):
        return None
    for value in metrics.as_tuple():
        if not _is_finite_number(value):
            return None
        v = float(value)
        if v < 0.0 or v > cfg.medium_max:
            return None
    return metrics


@dataclass(frozen=True)
class StateVector:
    timestamp_s: float
    position_m: tuple[float, float, float]
    velocity_mps: tuple[float, float, float]
    acceleration_mps2: tuple[float, float, float]
    phase_rad: float
    angular_rate_rad_s: float
    entropy_norm: float
    trust_identity: float
    trust_behavioral: float
    trust_integrity: float

    def validated(self) -> "StateVector | None":
        if not _is_finite_number(self.timestamp_s):
            return None
        pos = _finite_vec3(self.position_m)
        vel = _finite_vec3(self.velocity_mps)
        acc = _finite_vec3(self.acceleration_mps2)
        if pos is None or vel is None or acc is None:
            return None
        if not _is_finite_number(self.phase_rad) or not _is_finite_number(self.angular_rate_rad_s):
            return None
        if not (_finite_in_unit(self.entropy_norm) and _finite_in_unit(self.trust_identity)
                and _finite_in_unit(self.trust_behavioral) and _finite_in_unit(self.trust_integrity)):
            return None
        return StateVector(
            timestamp_s=float(self.timestamp_s),
            position_m=pos,
            velocity_mps=vel,
            acceleration_mps2=acc,
            phase_rad=float(self.phase_rad),
            angular_rate_rad_s=float(self.angular_rate_rad_s),
            entropy_norm=float(self.entropy_norm),
            trust_identity=float(self.trust_identity),
            trust_behavioral=float(self.trust_behavioral),
            trust_integrity=float(self.trust_integrity),
        )


class Verdict(str, Enum):
    PASS = "PASS"
    REVIEW = "REVIEW"
    FAIL = "FAIL"
    INVALID_DATA = "INVALID_DATA"


@dataclass(frozen=True)
class Assessment:
    verdict: Verdict
    omega: float | None
    twin_updated: bool
    reasons: tuple[str, ...] = ()
    components: dict[str, float] = field(default_factory=dict)
    medium_gamma: float | None = None
class StateForwardTwin:
    """Predict-observe-score-update twin with bounded, fail-closed behavior."""

    def __init__(self, initial_state: StateVector, initial_medium: MediumMetrics, config: AcieConfig | None = None):
        self.cfg = config or AcieConfig()
        init = initial_state.validated()
        med = _validate_medium(initial_medium, self.cfg)
        if init is None:
            raise ValueError("initial_state is invalid")
        if med is None:
            raise ValueError("initial_medium is invalid")
        self._state = init
        self._medium = med
        self._gamma = medium_gamma(med, self.cfg)

    @property
    def trusted_state(self) -> StateVector:
        return self._state

    @property
    def trusted_gamma(self) -> float:
        return self._gamma

    def _inflation(self) -> float:
        # gamma in [0,1]; never allow unbounded desensitization.
        return min(self.cfg.inflation_max, 1.0 + self.cfg.inflation_gain * self._gamma)

    def _predict(self, dt: float) -> StateVector:
        s = self._state
        px = s.position_m[0] + s.velocity_mps[0] * dt + 0.5 * s.acceleration_mps2[0] * dt * dt
        py = s.position_m[1] + s.velocity_mps[1] * dt + 0.5 * s.acceleration_mps2[1] * dt * dt
        pz = s.position_m[2] + s.velocity_mps[2] * dt + 0.5 * s.acceleration_mps2[2] * dt * dt
        vx = s.velocity_mps[0] + s.acceleration_mps2[0] * dt
        vy = s.velocity_mps[1] + s.acceleration_mps2[1] * dt
        vz = s.velocity_mps[2] + s.acceleration_mps2[2] * dt
        phase = wrap_angle(s.phase_rad + s.angular_rate_rad_s * dt)
        return StateVector(
            timestamp_s=s.timestamp_s + dt,
            position_m=(px, py, pz),
            velocity_mps=(vx, vy, vz),
            acceleration_mps2=s.acceleration_mps2,
            phase_rad=phase,
            angular_rate_rad_s=s.angular_rate_rad_s,
            entropy_norm=s.entropy_norm,
            trust_identity=s.trust_identity,
            trust_behavioral=s.trust_behavioral,
            trust_integrity=s.trust_integrity,
        )

    def _score(self, predicted: StateVector, observed: StateVector) -> tuple[float, dict[str, float]]:
        cfg = self.cfg
        infl = self._inflation()
        # Position residual in 3D.
        dx = observed.position_m[0] - predicted.position_m[0]
        dy = observed.position_m[1] - predicted.position_m[1]
        dz = observed.position_m[2] - predicted.position_m[2]
        pos_err = math.sqrt(dx * dx + dy * dy + dz * dz)
        pos_z = pos_err / (cfg.sigma_position_m * infl)
        p_traj = max(0.0, 1.0 - chi3_cdf(pos_z))  # 1 = perfect, 0 = extreme

        # Phase is circular (ACIE-003).
        phase_err = circular_distance(observed.phase_rad, predicted.phase_rad)
        phase_z = phase_err / (cfg.sigma_phase_rad * infl)
        p_phase = math.exp(-0.5 * phase_z * phase_z)

        # Entropy / trust are bounded [0,1].
        ent_err = abs(observed.entropy_norm - predicted.entropy_norm)
        p_entropy = math.exp(-0.5 * ((ent_err / (cfg.sigma_entropy * infl)) ** 2))

        trust_err = (
            abs(observed.trust_identity - predicted.trust_identity)
            + abs(observed.trust_behavioral - predicted.trust_behavioral)
            + abs(observed.trust_integrity - predicted.trust_integrity)
        ) / 3.0
        p_trust = math.exp(-0.5 * ((trust_err / (cfg.sigma_trust * infl)) ** 2))

        # Convert quality [0..1] (1=good) to anomaly/discordance omega [0..1] (0=good).
        quality = (
            cfg.w_trajectory * p_traj
            + cfg.w_phase * p_phase
            + cfg.w_entropy * p_entropy
            + cfg.w_trust * p_trust
        )
        omega = 1.0 - max(0.0, min(1.0, quality))
        return omega, {
            "T": 1.0 - p_traj,
            "P": 1.0 - p_phase,
            "E": 1.0 - p_entropy,
            "R": 1.0 - p_trust,
            "pos_err_m": pos_err,
            "phase_err_rad": phase_err,
            "entropy_err": ent_err,
            "trust_err": trust_err,
            "inflation": infl,
        }

    def _verdict(self, omega: float, observed: StateVector) -> tuple[Verdict, tuple[str, ...]]:
        reasons: list[str] = []
        # ACIE-004: integrity/trust gates are independent of Omega.
        if observed.trust_integrity < self.cfg.min_integrity:
            reasons.append(f"integrity_below_floor:{observed.trust_integrity:.3f}<{self.cfg.min_integrity:.3f}")
        if observed.trust_identity < self.cfg.min_identity:
            reasons.append(f"identity_below_floor:{observed.trust_identity:.3f}<{self.cfg.min_identity:.3f}")
        if observed.trust_behavioral < self.cfg.min_behavioral:
            reasons.append(f"behavioral_below_floor:{observed.trust_behavioral:.3f}<{self.cfg.min_behavioral:.3f}")
        if reasons:
            return Verdict.FAIL, tuple(reasons)

        if omega >= self.cfg.fail_threshold:
            return Verdict.FAIL, (f"omega_above_fail:{omega:.4f}>={self.cfg.fail_threshold:.4f}",)
        if omega >= self.cfg.review_threshold:
            return Verdict.REVIEW, (f"omega_above_review:{omega:.4f}>={self.cfg.review_threshold:.4f}",)
        return Verdict.PASS, ()

    def evaluate(self, observed: StateVector, medium: MediumMetrics) -> Assessment:
        obs = observed.validated() if isinstance(observed, StateVector) else None
        med = _validate_medium(medium, self.cfg)
        if obs is None:
            return Assessment(Verdict.INVALID_DATA, None, False, ("invalid_observation",))
        if med is None:
            return Assessment(Verdict.INVALID_DATA, None, False, ("invalid_medium",))
        dt = obs.timestamp_s - self._state.timestamp_s
        if not _is_finite_number(dt) or dt <= 0.0:
            return Assessment(Verdict.INVALID_DATA, None, False, ("invalid_or_noncausal_timestamp",))

        gamma_obs = medium_gamma(med, self.cfg)
        predicted = self._predict(dt)
        omega, components = self._score(predicted, obs)
        verdict, reasons = self._verdict(omega, obs)

        # ACIE-002: never poison the twin with invalid/failed/anomalous updates.
        twin_updated = False
        medium_jump = abs(gamma_obs - self._gamma)
        if medium_jump > self.cfg.medium_jump_gate:
            # Extreme but valid medium jump: visible but no update.
            reasons = (*reasons, f"medium_jump_review:{medium_jump:.4f}>{self.cfg.medium_jump_gate:.4f}")
            if verdict == Verdict.PASS:
                verdict = Verdict.REVIEW
            return Assessment(verdict, omega, False, reasons, components, gamma_obs)

        if verdict == Verdict.PASS:
            # Bounded medium adaptation.
            step = max(-self.cfg.medium_step_clip, min(self.cfg.medium_step_clip, gamma_obs - self._gamma))
            self._gamma = max(0.0, min(1.0, self._gamma + self.cfg.medium_alpha * step))
            self._state = obs
            self._medium = med
            twin_updated = True

        return Assessment(verdict, omega, twin_updated, reasons, components, gamma_obs)
