import ctypes
from fractions import Fraction
import random
import tempfile
from pathlib import Path
import subprocess
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from round_protocol import (
    FourWitnessRound,
    Profile,
    sign,
    verify,
    sign_assessment,
    digest,
    paired_upper_ps,
    ceil_fraction,
    derive_radio_key,
    passive_difference_interval,
)

HERE = Path(__file__).parent


class RoundTests(unittest.TestCase):
    def setUp(self):
        self.v = Ed25519PrivateKey.generate()
        self.s = Ed25519PrivateKey.generate()
        self.w = {str(i): Ed25519PrivateKey.generate() for i in range(4)}
        self.manifest = dict(
            session="attempt-1",
            nonce="fresh-test-nonce",
            epoch="lab-1",
            policy="policy-1",
            claim_digest="test-claim",
            references_digest="test-references",
            responder="B02-unconfirmed",
            witnesses=list(self.w),
            profile="test",
            deadline_ns=100,
        )

    def instance(self, profile=None):
        return FourWitnessRound(
            self.manifest,
            self.v,
            {w: k.public_key() for w, k in self.w.items()},
            self.s.public_key(),
            profile or Profile("test"),
        )

    def observation(self, r, w, **updates):
        payload = dict(
            type="observation",
            context=r.context,
            previous=r.head,
            witness=w,
            responder=self.manifest["responder"],
            exchange="exchange-" + w,
            boot="boot-" + w,
            sequence=1,
            outcome="ok",
            timing=dict(
                round_a=1000200000, reply_b=1000000000, round_b=1500200000, reply_a=1500000000
            ),
            diagnostics_digest="diagnostics-not-physically-validated",
        )
        payload.update(updates)
        obs = sign(self.w[w], payload)
        receipt = sign(
            self.s,
            dict(type="exchange-receipt", context=r.context, witness=w, observation=digest(obs)),
        )
        return obs, receipt

    def test_host_signed_round_remains_inconclusive(self):
        r = self.instance()
        for w in self.w:
            r.add(*self.observation(r, w), received_ns=50)
        result = r.close()
        self.assertEqual(result["ranging_finding"], "inconclusive")
        self.assertIn("measurement_signers_are_not_protected_endpoints", result["reasons"])

    def test_conditional_model_round_only_eligible_for_geometry(self):
        r = self.instance(Profile("test", True, True, True, True))
        for w in self.w:
            r.add(*self.observation(r, w), received_ns=50)
        result = r.close()
        self.assertEqual(result["ranging_finding"], "eligible_for_spatial_appraisal")
        self.assertEqual(result["workload_location_finding"], "inconclusive")

    def test_missing_record_and_single_use(self):
        r = self.instance()
        r.add(*self.observation(r, "0"), received_ns=50)
        self.assertEqual(len(r.close()["missing"]), 3)
        with self.assertRaises(ValueError):
            r.close()
        with self.assertRaises(ValueError):
            r.add(*self.observation(r, "1"), received_ns=50)

    def test_duplicate_witness(self):
        r = self.instance()
        record = self.observation(r, "0")
        r.add(*record, received_ns=50)
        with self.assertRaises(ValueError):
            r.add(*record, received_ns=50)

    def test_old_session_rejected(self):
        r = self.instance()
        old = self.observation(r, "0")
        self.manifest["nonce"] = "new-fresh-nonce"
        new = self.instance()
        with self.assertRaises(ValueError):
            new.add(*old, received_ns=50)

    def test_modified_timing_rejected(self):
        r = self.instance()
        obs, receipt = self.observation(r, "0")
        obs["payload"]["timing"]["reply_b"] += 10000
        with self.assertRaises(ValueError):
            r.add(obs, receipt, received_ns=50)

    def test_wrong_responder_receipt_rejected(self):
        r = self.instance()
        obs, receipt = self.observation(r, "0")
        receipt = sign(
            self.s,
            dict(type="exchange-receipt", context=r.context, witness="0", observation="wrong"),
        )
        with self.assertRaises(ValueError):
            r.add(obs, receipt, received_ns=50)

    def test_delayed_delivery_rejected(self):
        r = self.instance()
        with self.assertRaises(ValueError):
            r.add(*self.observation(r, "0"), received_ns=101)

    def test_failed_exchange_preserved(self):
        r = self.instance(Profile("test", True, True, True, True))
        for w in self.w:
            r.add(*self.observation(r, w, outcome="timeout" if w == "2" else "ok"), received_ns=50)
        result = r.close()
        self.assertIn("failed_exchange:2", result["reasons"])
        self.assertNotIn("2", result["bounds"])

    def test_nonfinite_signed_numbers_fail(self):
        r = self.instance()
        with self.assertRaises(ValueError):
            self.observation(r, "0", sequence=float("nan"))

    def test_accepted_records_are_not_mutable_through_caller(self):
        r = self.instance()
        obs, receipt = self.observation(r, "0")
        r.add(obs, receipt, received_ns=50)
        obs["payload"]["timing"]["round_a"] = 0
        self.assertNotEqual(r.records["0"][0]["payload"]["timing"]["round_a"], 0)

    def test_manifest_caller_mutation_does_not_change_round(self):
        r = self.instance()
        self.manifest["witnesses"][0] = "substituted"
        self.assertEqual(r.manifest["witnesses"][0], "0")
        self.assertTrue(verify(self.v.public_key(), r.start))

    def test_wrong_schedule_rejected(self):
        r = self.instance()
        with self.assertRaises(ValueError):
            r.add(*self.observation(r, "1"), received_ns=50)

    def test_wrong_predecessor_rejected_even_with_valid_signatures(self):
        r = self.instance()
        with self.assertRaises(ValueError):
            r.add(*self.observation(r, "0", previous="wrong"), received_ns=50)

    def test_pair_and_predecessor_separate_radio_keys(self):
        r = self.instance()
        material = bytes(range(32))
        k = derive_radio_key(material, r.context, "0", "S", r.head)
        self.assertNotEqual(k, derive_radio_key(material, r.context, "1", "S", r.head))
        self.assertNotEqual(k, derive_radio_key(material, r.context, "0", "S", "other-head"))

    def test_malformed_record_and_negative_receipt_time_rejected(self):
        r = self.instance()
        with self.assertRaises(ValueError):
            r.add([], {}, received_ns=20)
        with self.assertRaises(ValueError):
            r.add(*self.observation(r, "0"), received_ns=-1)

    def test_explicit_failed_measurement_needs_no_fabricated_timestamps(self):
        r = self.instance()
        r.add(*self.observation(r, "0", outcome="rejected", timing=None), received_ns=50)
        self.assertNotIn("0", r.close()["bounds"])

    def test_publicly_verifiable_receipt_binds_complete_finding(self):
        r = self.instance()
        result = r.close()
        receipt = sign_assessment(self.v, self.manifest, result)
        self.assertTrue(verify(self.v.public_key(), receipt))
        receipt["payload"]["result"]["workload_location_finding"] = "supported"
        self.assertFalse(verify(self.v.public_key(), receipt))

    def test_v0_issuer_refuses_unsupported_workload_credential(self):
        r = self.instance()
        result = r.close()
        result["workload_location_finding"] = "supported"
        with self.assertRaises(ValueError):
            sign_assessment(self.v, self.manifest, result)


class NativeBoundsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="era-bounds-")
        lib = Path(cls.tmp.name) / "bounds.so"
        subprocess.run(
            [
                "cc",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-shared",
                "-fPIC",
                str(HERE / "clock_bounds.c"),
                "-o",
                str(lib),
            ],
            check=True,
        )
        cls.lib = ctypes.CDLL(str(lib))
        cls.lib.era_pair_upper_ps.argtypes = (
            [ctypes.c_uint64] * 4
            + [ctypes.c_uint32] * 2
            + [ctypes.c_uint64, ctypes.POINTER(ctypes.c_uint64)]
        )
        cls.lib.era_upper_mm.argtypes = [ctypes.c_uint64, ctypes.POINTER(ctypes.c_uint64)]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_c_matches_exact_reference_10000_cases(self):
        rng = random.Random(20261028)
        for _ in range(10000):
            da = rng.randint(1, 1000000000)
            db = rng.randint(1, 1000000000)
            flight = rng.randint(1, 100000)
            timing = dict(round_a=db + 2 * flight, reply_b=db, round_b=da + 2 * flight, reply_a=da)
            ppm_a = rng.randrange(10001)
            ppm_b = rng.randrange(10001)
            slack = rng.randrange(1000)
            expected = paired_upper_ps(timing, ppm_a, ppm_b, slack)
            actual = ctypes.c_uint64()
            ok = self.lib.era_pair_upper_ps(
                timing["round_a"],
                db,
                timing["round_b"],
                da,
                ppm_a,
                ppm_b,
                slack,
                ctypes.byref(actual),
            )
            self.assertEqual(ok, 1)
            self.assertEqual(actual.value, expected)
            self.assertGreaterEqual(expected, flight)
            mm = ctypes.c_uint64()
            self.assertEqual(self.lib.era_upper_mm(actual.value, ctypes.byref(mm)), 1)
            self.assertEqual(mm.value, ceil_fraction(Fraction(expected * 299792458, 1000000000)))

    def test_overflow_domain_rejected(self):
        value = ctypes.c_uint64()
        self.assertEqual(
            self.lib.era_pair_upper_ps(2**64 - 1, 1, 2, 1, 40, 40, 0, ctypes.byref(value)), 0
        )

    def test_constructed_unequal_clocks_remain_upper_bounds(self):
        rng = random.Random(734)
        for _ in range(2000):
            flight = rng.randint(1, 100000)
            da = rng.randint(1000000, 3000000000)
            db = rng.randint(1000000, 3000000000)
            ppm_a = rng.randint(0, 100)
            ppm_b = rng.randint(0, 100)
            rate_a = Fraction(1000000 + rng.randint(-ppm_a, ppm_a), 1000000)
            rate_b = Fraction(1000000 + rng.randint(-ppm_b, ppm_b), 1000000)
            timing = dict(
                round_a=ceil_fraction((2 * flight + db) * rate_a),
                reply_a=int(da * rate_a),
                round_b=ceil_fraction((2 * flight + da) * rate_b),
                reply_b=int(db * rate_b),
            )
            upper = paired_upper_ps(timing, ppm_a, ppm_b, 0)
            self.assertGreaterEqual(upper, flight)
            value = ctypes.c_uint64()
            self.assertEqual(
                self.lib.era_pair_upper_ps(
                    timing["round_a"],
                    timing["reply_b"],
                    timing["round_b"],
                    timing["reply_a"],
                    ppm_a,
                    ppm_b,
                    0,
                    ctypes.byref(value),
                ),
                1,
            )
            self.assertEqual(value.value, upper)

    def test_inconsistent_timing_rejected(self):
        value = ctypes.c_uint64()
        self.assertEqual(
            self.lib.era_pair_upper_ps(1, 10000, 1, 10000, 0, 0, 0, ctypes.byref(value)), 0
        )


class PassiveModelTests(unittest.TestCase):
    def test_turnaround_cancels_in_ideal_propagation_units(self):
        a, b, between = 1000, 700, 500
        for turnaround in [0, 1000, 10000000]:
            active = 2 * a + turnaround
            passive = a + b - between + turnaround
            self.assertEqual(
                passive_difference_interval(
                    [active, active], [passive, passive], [between, between], Fraction(1)
                ),
                (-300, -300),
            )

    def test_outward_interval_contains_constructed_difference(self):
        low, high = passive_difference_interval(
            [11990, 12020], [11180, 11230], [490, 510], Fraction(1)
        )
        self.assertLessEqual(low, -300)
        self.assertLessEqual(-300, high)

    def test_unequal_excess_paths_break_the_ideal_equality(self):
        low, high = passive_difference_interval(
            [12000, 12000], [12200, 12200], [500, 500], Fraction(1)
        )
        self.assertFalse(
            low <= -300 <= high
        )  # Explicitly demonstrates the missing physical premise.


if __name__ == "__main__":
    unittest.main()
