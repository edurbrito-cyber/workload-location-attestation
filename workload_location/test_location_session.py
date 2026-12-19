"""Synthetic unit fixtures for spatial/time/failure decisions, distinct from lab evidence."""

import copy
import random
import unittest
from fractions import Fraction as Q
from protocol import digest, canonical, attempt_id, validate_registration
from location_session_model import validate_location_envelope, cut_request, verify_cut, CUT_DOMAIN
from session_spatial import map_time, permit
from ratio_bounds import correlated_clock_error_upper, constant_clock_error_upper


from synthetic import fixture


class LocationTests(unittest.TestCase):
    def test_longer_registered_procedure_keeps_bounded_lifetime(self):
        registration = fixture()["common"]["registration"]
        registration["policy"]["maximum_job_ms"] = 1200000
        self.assertEqual(validate_registration(registration)["policy"]["maximum_job_ms"], 1200000)
        for invalid in [1200001, 999, True, 1200000.0, -1]:
            registration["policy"]["maximum_job_ms"] = invalid
            with self.subTest(lifetime=invalid), self.assertRaises(ValueError):
                validate_registration(registration)

    def test_lifetime_change_changes_registered_attempt_identity(self):
        registration = fixture()["common"]["registration"]
        original = attempt_id(registration, "12" * 32)
        registration["policy"]["maximum_job_ms"] = 1200000
        self.assertNotEqual(original, attempt_id(registration, "12" * 32))

    def test_supported_round_has_geometry_and_derived_permit(self):
        x = fixture()
        v = x["rounded"]["value"]
        self.assertEqual(v["finding"], "supported")
        self.assertTrue(v["spatial"]["inside_certificate_valid"])
        self.assertEqual(v["coverage_runtime_ns"], [2500000000, 13 * 10**9])
        self.assertLess(v["valid_until_runtime_ns"], 14 * 10**9 + 240 * 10**9)
        state = dict(
            sequence=1, anchor=x["opening"]["value"]["anchor"], last_value=x["opening"]["value"]
        )
        self.assertEqual(validate_location_envelope(x["rounded"], x["profile"], state), v)

    def test_disjoint_zone_is_contradicted_and_has_no_permit(self):
        x = fixture(zone="outside")
        v = x["rounded"]["value"]
        self.assertEqual(v["finding"], "contradicted")
        self.assertEqual(v["valid_until_runtime_ns"], 0)
        self.assertTrue(v["spatial"]["disjoint_from_zone_certificate_valid"])
        self.assertEqual(v["coverage_runtime_ns"], [])

    def test_insufficient_containment_is_inconclusive_not_outside(self):
        x = fixture(zone="room")
        v = x["rounded"]["value"]
        self.assertEqual(v["finding"], "inconclusive")
        self.assertFalse(v["spatial"]["disjoint_from_zone_certificate_valid"])

    def test_proposer_cannot_replace_geometry_verdict(self):
        x = fixture(zone="outside")
        bad = copy.deepcopy(x["rounded"])
        bad["value"]["finding"] = "supported"
        with self.assertRaises(ValueError):
            validate_location_envelope(bad, x["profile"])

    def test_authenticated_worker_stop_contradicts_live_execution(self):
        x = fixture()
        previous = x["rounded"]["value"]
        status = x["signed"](
            "session-status",
            15 * 10**9,
            session_id=x["sid"],
            session_round=1,
            parent_anchor=previous["anchor"],
            worker_returncode=-15,
            runtime_state="running",
        )
        e = dict(started=x["start"], status_record=status)
        env = x["propose"]("FAIL", 1, e, x["hardware"](digest(status), 16 * 10**9, 1), previous)
        self.assertEqual(env["value"]["finding"], "contradicted")
        self.assertEqual(env["value"]["coverage_runtime_ns"], previous["coverage_runtime_ns"])

    def test_quorum_cut_checks_time_context_and_distinct_signers(self):
        x = fixture()
        previous = x["opening"]["value"]
        profile = x["profile"]
        expected = cut_request(
            x["sid"], 1, previous["anchor"], x["before"], profile, x["common"]["clock_map"]
        )
        statements = []
        for m, k in zip(profile["committee"]["members"][:3], x["clock_keys"][:3]):
            b = dict(
                expected,
                schema="era.appraiser-clock-cut.v1",
                address_hex=m["address_hex"],
                reference_time_lower_ns=expected["deadline_reference_ns"],
                reference_time_upper_ns=expected["deadline_reference_ns"] + 2000000,
            )
            statements.append(dict(body=b, signature_hex=k.sign(CUT_DOMAIN + canonical(b)).hex()))
        self.assertTrue(verify_cut(statements, expected, profile["committee"]))
        with self.assertRaises(ValueError):
            verify_cut(statements[:2], expected, profile["committee"])
        with self.assertRaises(ValueError):
            verify_cut([statements[0]] * 3, expected, profile["committee"])
        bad = copy.deepcopy(statements)
        bad[0]["body"]["deadline_reference_ns"] += 1
        with self.assertRaises(Exception):
            verify_cut(bad, expected, profile["committee"])

    def test_reference_clock_map_encloses_origin_and_future_rate_bounds(self):
        m = dict(
            runtime_origin_ns=100,
            reference_low_ns=1000,
            reference_high_ns=1200,
            maximum_relative_rate_ppb=1000000,
        )
        self.assertEqual(map_time(m, 100, 100), [1000, 1200])
        a, b = map_time(m, 100, 1100)
        self.assertLessEqual(a, 1000)
        self.assertGreaterEqual(b, 2201)

    def test_cutoff_can_finalize_missing_hardware_without_renewal(self):
        x = fixture()
        previous = x["opening"]["value"]
        p = x["profile"]
        req = cut_request(x["sid"], 1, previous["anchor"], x["before"], p, x["common"]["clock_map"])
        cuts = []
        for m, k in zip(p["committee"]["members"][:3], x["clock_keys"][:3]):
            b = dict(
                req,
                schema="era.appraiser-clock-cut.v1",
                address_hex=m["address_hex"],
                reference_time_lower_ns=req["deadline_reference_ns"],
                reference_time_upper_ns=req["deadline_reference_ns"] + 2000000,
            )
            cuts.append(dict(body=b, signature_hex=k.sign(CUT_DOMAIN + canonical(b)).hex()))
        status = x["signed"](
            "session-status",
            15 * 10**9,
            session_id=x["sid"],
            session_round=1,
            parent_anchor=previous["anchor"],
            worker_returncode=None,
            runtime_state="running",
        )
        e = dict(started=x["start"], status_record=status, before=x["before"], cut_statements=cuts)
        env = x["propose"]("FAIL", 1, e, None, previous)
        self.assertEqual(env["value"]["finding"], "inconclusive")
        self.assertEqual(env["value"]["valid_until_runtime_ns"], 0)
        self.assertEqual(env["value"]["gap_interval_runtime_ns"][1], req["deadline_runtime_ns"])
        without_runtime = dict(e)
        without_runtime.pop("status_record")
        unresponsive = x["propose"]("FAIL", 1, without_runtime, None, previous)
        self.assertEqual(unresponsive["value"]["finding"], "inconclusive")
        self.assertEqual(unresponsive["value"]["valid_until_runtime_ns"], 0)

    def test_valid_clock_signatures_do_not_hide_an_early_cut(self):
        x = fixture()
        p = x["profile"]
        req = cut_request(
            x["sid"], 1, x["opening"]["value"]["anchor"], x["before"], p, x["common"]["clock_map"]
        )
        cuts = []
        for m, k in zip(p["committee"]["members"][:3], x["clock_keys"][:3]):
            b = dict(
                req,
                schema="era.appraiser-clock-cut.v1",
                address_hex=m["address_hex"],
                reference_time_lower_ns=req["deadline_reference_ns"] - 1,
                reference_time_upper_ns=req["deadline_reference_ns"] + 1999999,
            )
            cuts.append(dict(body=b, signature_hex=k.sign(CUT_DOMAIN + canonical(b)).hex()))
        with self.assertRaisesRegex(ValueError, "not passed"):
            verify_cut(cuts, req, p["committee"])

    def test_motion_can_expire_support_before_the_age_limit(self):
        x = fixture()
        v = x["rounded"]["value"]
        e = x["rounded"]["evidence"]
        p = copy.deepcopy(x["profile"])
        p["spatial_contract"]["maximum_speed_mm_s"] = 10
        horizon = permit(
            v["spatial_constraints"], 14 * 10**9, 13 * 10**9, p, e["geometry_certificate"]
        )
        self.assertGreater(horizon, 13 * 10**9)
        self.assertLess(horizon, v["valid_until_runtime_ns"])


class CorrelatedClockTests(unittest.TestCase):
    def test_zero_variation_matches_constant_rate_contract(self):
        a = (10000, 11000, 9000, 8000)
        lo = Q(999960, 1000000)
        hi = Q(1000040, 1000000)
        self.assertEqual(
            correlated_clock_error_upper(*a, lo, hi, 100, 0),
            constant_clock_error_upper(*a, lo, hi, 100),
        )

    def test_bounded_interval_rate_variation_and_marker_errors(self):
        rng = random.Random(2030)
        lo = Q(999960, 1000000)
        hi = Q(1000040, 1000000)
        nu = Q(100, 10**9)
        for _ in range(1000):
            flight = rng.randint(1, 10000)
            da, db = [rng.randint(10**6, 3 * 10**8) for _ in range(2)]
            paths = [flight + rng.randint(0, 1000) for _ in range(3)]
            physical = (paths[0] + paths[1] + db, paths[1] + paths[2] + da, da, db)
            a, b = [Q(rng.randint(999960, 1000040), 10**6) for _ in range(2)]
            marker = (hi + nu) * 1000
            rates = [k + Q(rng.randint(-100, 100), 10**9) for k in (a, b, a, b)]
            measured = [k * t + marker * rng.choice((-1, 0, 1)) for k, t in zip(rates, physical)]
            self.assertGreaterEqual(
                correlated_clock_error_upper(*measured, lo, hi, 1000, nu), flight
            )


if __name__ == "__main__":
    unittest.main()
