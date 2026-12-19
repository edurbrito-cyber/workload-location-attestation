"""Native rate comparisons require the same live attempt and signed progress."""

import unittest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from protocol import sign_record
from resident_metrics import progress_window


class ProgressWindowTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.public = (
            self.key.public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            .hex()
        )

    def record(self, time, tokens, requests, phase="token-checkpoint", **changes):
        return sign_record(
            self.key,
            dict(
                attempt="A",
                runtime_state="running",
                worker_returncode=None,
                guest_monotonic_ns=time + 1,
                progress=dict(
                    generated_tokens_total=tokens,
                    completed_requests=requests,
                    engine_event=dict(engine_monotonic_ns=time, phase=phase),
                ),
                **changes,
            ),
        )

    def test_rates_use_engine_clock_and_complete_event_counter(self):
        before = self.record(10**9, 100, 1, "request-complete")
        after = self.record(3 * 10**9, 500, 5)
        result = progress_window(before, after, self.public, "A")
        self.assertEqual(result["tokens_per_second"], 200)
        self.assertEqual(result["completed_requests"], 3)

    def test_no_progress_or_reversed_engine_clock_is_rejected(self):
        before = self.record(10**9, 100, 1)
        for after in [self.record(2 * 10**9, 100, 1), self.record(1, 500, 5)]:
            with self.assertRaisesRegex(ValueError, "Invalid inference-rate window"):
                progress_window(before, after, self.public, "A")

    def test_another_attempt_cannot_supply_the_comparison(self):
        before = self.record(10**9, 100, 1)
        after = self.record(2 * 10**9, 200, 2)
        after["body"]["attempt"] = "B"
        after = sign_record(self.key, after["body"])
        with self.assertRaisesRegex(ValueError, "lost its worker"):
            progress_window(before, after, self.public, "A")


if __name__ == "__main__":
    unittest.main()
