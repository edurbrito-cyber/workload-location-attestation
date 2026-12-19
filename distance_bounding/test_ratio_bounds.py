import random
from fractions import Fraction as F
import unittest
from ratio_bounds import (
    estimate,
    constant_clock_upper,
    interval_clock_upper,
    constant_clock_error_upper,
)


class RatioBoundsTests(unittest.TestCase):
    def test_unequal_paths_and_independent_constant_clocks(self):
        rng = random.Random(1928)
        lo = F(999960, 1000000)
        hi = F(1000040, 1000000)
        for _ in range(2000):
            flight = rng.randint(1, 10000)
            p1, p2, p3 = [flight + rng.randint(0, 10000) for _ in range(3)]
            da, db = [rng.randint(1, 300000000) for _ in range(2)]
            a, b = [F(rng.randint(999960, 1000040), 1000000) for _ in range(2)]
            ra, rb = p1 + p2 + db, p2 + p3 + da
            measured = (a * ra, b * rb, a * da, b * db)
            actual_ratio = estimate(ra, rb, da, db)
            self.assertGreaterEqual(actual_ratio, flight)
            self.assertGreaterEqual(constant_clock_upper(*measured, lo), flight)
            self.assertGreaterEqual(interval_clock_upper(*measured, lo, hi, lo, hi), flight)

    def test_interval_rates_may_vary(self):
        rng = random.Random(361)
        lo = F(999960, 1000000)
        hi = F(1000040, 1000000)
        for _ in range(1000):
            flight = rng.randint(1, 10000)
            da, db = [rng.randint(1, 300000000) for _ in range(2)]
            rates = [F(rng.randint(999960, 1000040), 1000000) for _ in range(4)]
            measured = tuple(
                x * r for x, r in zip((2 * flight + db, 2 * flight + da, da, db), rates)
            )
            self.assertGreaterEqual(interval_clock_upper(*measured, lo, hi, lo, hi), flight)

    def test_constant_rate_premise_is_necessary(self):
        lo = F(999960, 1000000)
        hi = F(1000040, 1000000)
        flight = 20000
        da = db = 127000000
        values = (lo * (2 * flight + db), lo * (2 * flight + da), hi * da, hi * db)
        self.assertLess(constant_clock_upper(*values, lo), flight)
        self.assertGreaterEqual(interval_clock_upper(*values, lo, hi, lo, hi), flight)

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            estimate(1, 1, 2, 2)
        with self.assertRaises(ValueError):
            constant_clock_upper(2, 2, 1, 1, 0)
        with self.assertRaises(ValueError):
            interval_clock_upper(2, 2, 1, 1, 1, 0, 1, 1)

    def test_constant_clocks_with_unequal_paths_and_adverse_timestamp_errors(self):
        rng = random.Random(1929)
        lo = F(999960, 1000000)
        hi = F(1000040, 1000000)
        for _ in range(3000):
            flight = rng.randint(1, 10000)
            error = rng.randint(0, 10000)
            p1, p2, p3 = [flight + rng.randint(0, 10000) for _ in range(3)]
            da, db = [rng.randint(100000, 300000000) for _ in range(2)]
            a, b = [F(rng.randint(999960, 1000040), 1000000) for _ in range(2)]
            actual = (p1 + p2 + db, p2 + p3 + da, da, db)
            # Round markers can be early by error. Reply markers can overstate
            # their duration by error. Opposite errors need no smaller bound.
            adverse = [rng.randint(-error, 2 * error) for _ in range(2)] + [
                rng.randint(-2 * error, error) for _ in range(2)
            ]
            measured = tuple(
                rate * (duration + delta)
                for rate, duration, delta in zip((a, b, a, b), actual, adverse)
            )
            self.assertGreaterEqual(constant_clock_error_upper(*measured, lo, hi, error), flight)
            e = hi * error
            raw = (measured[0] * measured[1] - measured[2] * measured[3]) / sum(measured)
            self.assertEqual(constant_clock_error_upper(*measured, lo, hi, error), (raw + e) / lo)

    def test_errors_can_make_a_legitimate_nominal_estimate_negative(self):
        # True ToF 1, turnaround 100, all RX markers early by 3 time units.
        self.assertEqual(constant_clock_error_upper(99, 99, 103, 103, 1, 1, 3), 1)
        with self.assertRaises(ValueError):
            estimate(99, 99, 103, 103)

    def test_allowance_clips_reply_lower_bounds_outwards(self):
        upper = constant_clock_error_upper(4, 4, 2, 2, 1, 1, 10)
        self.assertEqual(upper, 7)
        self.assertGreaterEqual(upper, estimate(4, 4, 2, 2))

    def test_error_profile_parameters_are_checked(self):
        for lo, hi, error in [(0, 1, 1), (1, 0, 1), (1, 1, -1)]:
            with self.assertRaises(ValueError):
                constant_clock_error_upper(4, 4, 2, 2, lo, hi, error)


if __name__ == "__main__":
    unittest.main()
