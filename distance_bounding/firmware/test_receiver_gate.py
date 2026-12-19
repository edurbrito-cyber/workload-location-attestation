"""Exercise the identical C receiver predicate used in the MCU RX callback."""

import ctypes as C
from pathlib import Path
import random
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent


class ReceiverGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        lib = Path(cls.temp.name) / "gate.so"
        subprocess.run(
            [
                "cc",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-shared",
                "-fPIC",
                str(HERE / "receiver_gate.c"),
                "-o",
                str(lib),
            ],
            check=True,
        )
        cls.lib = C.CDLL(str(lib))
        cls.lib.era_rx_gate.argtypes = [
            C.c_uint8,
            C.c_uint32,
            C.c_uint8,
            C.c_uint8,
            C.c_uint16,
            C.c_int16,
            C.c_uint16,
            C.c_uint16,
            C.c_uint16,
            C.c_uint16,
            C.c_uint32,
            C.c_uint32,
            C.c_uint32,
        ]
        cls.lib.era_rx_gate.restype = C.c_uint16

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def gate(self, **kw):
        args = dict(
            profile=1,
            threshold=64,
            length_code=2,
            flags=6,
            length=0,
            quality=126,
            status=0,
            errors=0,
            accumulation=128,
            first_path=22777,
            f1=257,
            f2=0,
            f3=0,
        )
        args.update(kw)
        return self.lib.era_rx_gate(*args.values())

    def test_exact_fast_boundary_and_all_three_peaks(self):
        self.assertEqual(self.gate(), 0)
        self.assertEqual(self.gate(f1=256), 32)
        self.assertEqual(self.gate(f1=0, f2=257), 0)
        self.assertEqual(self.gate(f1=0, f3=257), 0)

    def test_first_path_fixed_point_boundary(self):
        self.assertEqual(self.gate(first_path=511 * 64 - 1), 0)
        self.assertEqual(self.gate(first_path=511 * 64), 16)

    def test_missing_diagnostics_and_error_flags_fail_closed(self):
        for kw, bit in [
            ({"flags": 2}, 2),
            ({"flags": 14}, 2),
            ({"length": 1}, 2),
            ({"quality": 0}, 4),
            ({"quality": -1}, 4),
            ({"status": 1}, 4),
            ({"errors": 1}, 4),
            ({"accumulation": 0}, 8),
        ]:
            self.assertTrue(self.gate(**kw) & bit, kw)

    def test_sts_length_specific_accumulation(self):
        for code in range(3):
            self.assertEqual(self.gate(length_code=code, accumulation=32 << code), 0)
            self.assertTrue(self.gate(length_code=code, accumulation=(32 << code) - 1) & 8)

    def test_invalid_profiles_and_thresholds(self):
        self.assertEqual(self.gate(profile=2), 1)
        self.assertEqual(self.gate(threshold=1048577), 1)
        self.assertEqual(self.gate(profile=0, threshold=1), 1)
        self.assertEqual(self.gate(profile=0, threshold=0), 0)
        self.assertTrue(self.gate(f1=0x400000) & 64)

    def test_maximum_threshold_rejects_every_22_bit_amplitude(self):
        self.assertEqual(self.gate(threshold=1048576, f1=0x3FFFFF), 32)
        self.assertEqual(self.gate(threshold=1048576, f1=0, f2=0, f3=0), 32)

    def test_exact_agreement_with_independent_fast_predicate(self):
        rng = random.Random(42)
        for _ in range(5000):
            fs = [rng.randrange(0x400000) for _ in range(3)]
            threshold = rng.randrange(1048576)
            fp = rng.randrange(32768)
            expected = max(fs) / 4 > threshold and fp / 64 < 511
            self.assertEqual(
                self.gate(threshold=threshold, first_path=fp, f1=fs[0], f2=fs[1], f3=fs[2]) == 0,
                expected,
            )


if __name__ == "__main__":
    unittest.main()
