import math
import random
import unittest

from acie import (AcieConfig, MediumMetrics, StateForwardTwin, StateVector, Verdict,
                  chi3_cdf, circular_distance, deg2rad, medium_gamma, wrap_angle)


def base_state(t=0.0, **kw):
    d = dict(timestamp_s=t, position_m=(0.0, 0.0, 0.0), velocity_mps=(10.0, 0.0, 0.0),
             acceleration_mps2=(0.0, 0.0, 0.0), phase_rad=0.0, angular_rate_rad_s=0.1,
             entropy_norm=0.30, trust_identity=0.95, trust_behavioral=0.95, trust_integrity=0.98)
    d.update(kw)
    return StateVector(**d)


MED = MediumMetrics(2.0, 2.0, 2.0)


def nominal_obs(t=1.0, **kw):
    d = dict(position_m=(10.0, 0.0, 0.0), phase_rad=0.1)
    d.update(kw)
    return base_state(t, **d)


def fresh():
    return StateForwardTwin(base_state(), MED)


class TestMath(unittest.TestCase):
    def test_medium_equation(self):
        cfg = AcieConfig()
        self.assertAlmostEqual(medium_gamma(MediumMetrics(10, 10, 10), cfg), 1.0)
        self.assertAlmostEqual(medium_gamma(MediumMetrics(4, 2, 0), cfg), (0.35 * 4 + 0.35 * 2) / 10)

    def test_chi3_known_values(self):
        self.assertAlmostEqual(chi3_cdf(1.0), 0.19874804, places=7)
        self.assertAlmostEqual(chi3_cdf(3.0), 0.97070914, places=7)
        self.assertEqual(chi3_cdf(0.0), 0.0)

    def test_circular_distance_wraparound(self):  # ACIE-003
        self.assertAlmostEqual(circular_distance(deg2rad(179.9), deg2rad(-179.9)), deg2rad(0.2), places=9)
        self.assertAlmostEqual(circular_distance(0.0, 2 * math.pi), 0.0, places=12)
        self.assertAlmostEqual(circular_distance(math.pi, -math.pi), 0.0, places=12)
        self.assertLessEqual(circular_distance(0.0, math.pi), math.pi)
        self.assertEqual(wrap_angle(-math.pi), math.pi)

    def test_config_validation(self):
        with self.assertRaises(ValueError):
            AcieConfig(w_trajectory=0.5)               # weights no longer sum to 1
        with self.assertRaises(ValueError):
            AcieConfig(review_threshold=0.8)           # review >= fail
        with self.assertRaises(ValueError):
            AcieConfig(sigma_position_m=float("nan"))

    def test_omega_bounded_fuzz(self):
        rnd = random.Random(7)
        for _ in range(300):
            tw = fresh()
            obs = StateVector(
                1.0, tuple(rnd.uniform(-1e4, 1e4) for _ in range(3)),
                tuple(rnd.uniform(-50, 50) for _ in range(3)),
                tuple(rnd.uniform(-20, 20) for _ in range(3)),
                rnd.uniform(-20, 20), 0.1, rnd.random(), rnd.random(), rnd.random(), rnd.random())
            a = tw.evaluate(obs, MediumMetrics(*(rnd.uniform(0, 10) for _ in range(3))))
            self.assertIsNotNone(a.omega)
            self.assertTrue(0.0 <= a.omega <= 1.0)


class TestDefects(unittest.TestCase):
    def test_acie001_nan_rejected(self):
        tw = fresh()
        before = (tw.trusted_state, tw.trusted_gamma)
        for obs in (nominal_obs(position_m=(float("nan"), 0, 0)),
                    nominal_obs(phase_rad=float("inf")),
                    nominal_obs(entropy_norm=float("nan")),
                    nominal_obs(trust_integrity=1.5),
                    nominal_obs(trust_identity=None),
                    nominal_obs(timestamp_s=None)):
            a = tw.evaluate(obs, MED)
            self.assertEqual(a.verdict, Verdict.INVALID_DATA)
            self.assertIsNone(a.omega)
            self.assertFalse(a.twin_updated)
        self.assertEqual(before, (tw.trusted_state, tw.trusted_gamma))

    def test_acie001_bad_medium_and_time(self):
        tw = fresh()
        for med in (MediumMetrics(float("nan"), 1, 1), MediumMetrics(1, None, 1), MediumMetrics(-1, 1, 1),
                    MediumMetrics(11, 1, 1)):
            self.assertEqual(tw.evaluate(nominal_obs(), med).verdict, Verdict.INVALID_DATA)
        self.assertEqual(tw.evaluate(nominal_obs(t=0.0), MED).verdict, Verdict.INVALID_DATA)   # dt = 0
        self.assertEqual(tw.evaluate(nominal_obs(t=-5.0), MED).verdict, Verdict.INVALID_DATA)  # non-causal

    def test_nominal_pass_and_update(self):
        tw = fresh()
        a = tw.evaluate(nominal_obs(), MED)
        self.assertEqual(a.verdict, Verdict.PASS, a.reasons)
        self.assertTrue(a.twin_updated)
        self.assertEqual(tw.trusted_state.timestamp_s, 1.0)

    def test_acie002_no_poisoning(self):
        tw = fresh()
        g0 = tw.trusted_gamma
        # Invalid medium: twin untouched.
        tw.evaluate(nominal_obs(), MediumMetrics(float("nan"), 1, 1))
        self.assertEqual(tw.trusted_gamma, g0)
        # Extreme-but-valid medium jump: REVIEW, no update at all.
        a = tw.evaluate(nominal_obs(), MediumMetrics(10, 10, 10))
        self.assertEqual(a.verdict, Verdict.REVIEW)
        self.assertFalse(a.twin_updated)
        self.assertEqual(tw.trusted_gamma, g0)
        # Anomalous telemetry (FAIL) must not move the twin.
        s0 = tw.trusted_state
        bad = nominal_obs(position_m=(5000.0, 5000.0, 0.0), phase_rad=3.0)
        self.assertNotEqual(tw.evaluate(bad, MED).verdict, Verdict.PASS)
        self.assertEqual(tw.trusted_state, s0)

    def test_acie002_bounded_influence(self):
        tw = fresh()
        g0 = tw.trusted_gamma
        # Largest gamma that still passes the jump gate -> step is clipped.
        a = tw.evaluate(nominal_obs(), MediumMetrics(5.0, 5.0, 5.0))  # gamma_obs=0.5
        cfg = tw.cfg
        self.assertEqual(a.verdict, Verdict.PASS)
        self.assertLessEqual(abs(tw.trusted_gamma - g0), cfg.medium_step_clip + 1e-12)
        # Noise inflation is capped, so a poisoned gamma cannot desensitise unboundedly.
        tw._gamma = 1.0
        self.assertLessEqual(tw._inflation(), cfg.inflation_max)

    def test_acie003_phase_wraparound_not_anomalous(self):
        st = base_state(phase_rad=deg2rad(179.95), angular_rate_rad_s=0.0)
        tw = StateForwardTwin(st, MED)
        obs = base_state(1.0, position_m=(10.0, 0.0, 0.0), phase_rad=deg2rad(-179.95),
                         angular_rate_rad_s=0.0)
        a = tw.evaluate(obs, MED)
        self.assertLess(a.components["P"], 1e-2)       # naive subtraction would give ~1.0
        self.assertEqual(a.verdict, Verdict.PASS, a.reasons)

    def test_acie004_integrity_gate(self):
        tw = fresh()
        a = tw.evaluate(nominal_obs(trust_integrity=0.0), MED)
        self.assertEqual(a.verdict, Verdict.FAIL)
        self.assertTrue(any("integrity" in r for r in a.reasons))
        self.assertFalse(a.twin_updated)
        # Gate is independent of Omega: even when Omega is tiny, integrity just under floor fails.
        a2 = tw.evaluate(nominal_obs(trust_integrity=0.79), MED)
        self.assertEqual(a2.verdict, Verdict.FAIL)
        self.assertLess(a2.omega, tw.cfg.review_threshold)
        # Identity / behavioural gates still enforced.
        self.assertEqual(tw.evaluate(nominal_obs(trust_identity=0.1), MED).verdict, Verdict.FAIL)
        self.assertEqual(tw.evaluate(nominal_obs(trust_behavioral=0.1), MED).verdict, Verdict.FAIL)


if __name__ == "__main__":
    unittest.main(verbosity=2)
