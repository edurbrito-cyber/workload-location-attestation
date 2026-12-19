"""Request scope must be inherited from completed, authenticated parent evidence."""

import copy
import hashlib
from pathlib import Path
import unittest

from request_claims import Parent, statement, verify_request
from session_spatial import map_time


class RequestScopeTests(unittest.TestCase):
    def setUp(self):
        self.output = b"committed output"
        request = dict(request_id=0, request_sha256="request", prompt="registered input")
        event = dict(
            phase="request-complete",
            prompt_sha256="prompt",
            output_sha256=hashlib.sha256(self.output).hexdigest(),
        )
        self.parent = Parent(
            Path("unused"),
            {},
            dict(zone_id="zone", zone_mm=[[0, 1]]),
            dict(
                attempt="attempt",
                sid="session",
                anchor="anchor",
                coverage_runtime_ns=[10, 100],
                assurance_scope="conditional",
            ),
            dict(
                registration=dict(
                    hardware=dict(gpu="enrolled"), workload=dict(model_sha256="model")
                ),
                instance_public_key_hex="instance",
                clock_map=dict(
                    runtime_origin_ns=0,
                    maximum_relative_rate_ppb=0,
                    reference_low_ns=1000,
                    reference_high_ns=1001,
                ),
            ),
            [dict(body=dict(event=dict(phase="request-start"))), dict(body=dict(event=event))],
            [{}, {}],
            {
                0: dict(
                    request=request,
                    event=event,
                    interval_ns=[20, 80],
                    start_checkpoint_index=0,
                    end_checkpoint_index=1,
                )
            },
            "proof",
        )
        self.request = request
        self.claim = statement(self.parent, 0)

    def test_exact_and_enclosing_justified_intervals_are_supported(self):
        for interval in [[20, 80], [10, 100]]:
            claim = copy.deepcopy(self.claim)
            claim["interval_runtime_ns"] = interval
            claim["interval_reference_ns"] = map_time(self.parent.evidence["clock_map"], *interval)
            self.assertEqual(
                verify_request(claim, self.parent, self.request, self.output)["finding"],
                "supported",
            )

    def test_parent_coverage_cannot_be_extended(self):
        for interval in [[9, 100], [10, 101]]:
            claim = copy.deepcopy(self.claim)
            claim["interval_runtime_ns"] = interval
            claim["interval_reference_ns"] = map_time(self.parent.evidence["clock_map"], *interval)
            self.assertEqual(
                verify_request(claim, self.parent, self.request)["finding"], "inconclusive"
            )

    def test_omitting_executed_work_is_rejected(self):
        for interval in [[21, 80], [20, 79]]:
            claim = copy.deepcopy(self.claim)
            claim["interval_runtime_ns"] = interval
            with self.assertRaisesRegex(ValueError, "omits request execution"):
                verify_request(claim, self.parent, self.request)

    def test_context_cannot_be_reassigned_despite_identical_output(self):
        for field in [
            "parent_attempt",
            "parent_sid",
            "parent_anchor",
            "parent_proof_sha256",
            "registration_digest",
            "instance_public_key_hex",
            "model_sha256",
        ]:
            claim = copy.deepcopy(self.claim)
            claim[field] = "other"
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "binding differs"):
                verify_request(claim, self.parent, self.request, self.output)

    def test_incomplete_checkpoint_cannot_certify_completion(self):
        self.claim["end_checkpoint_index"] = 0
        with self.assertRaisesRegex(ValueError, "not a completed request"):
            verify_request(self.claim, self.parent, self.request)

    def test_returned_bytes_and_expected_input_are_checked(self):
        with self.assertRaisesRegex(ValueError, "Returned request output differs"):
            verify_request(self.claim, self.parent, self.request, b"different")
        with self.assertRaisesRegex(ValueError, "Expected input differs"):
            verify_request(self.claim, self.parent, dict(self.request, prompt="other"))

    def test_reference_time_cannot_be_rewritten(self):
        self.claim["interval_reference_ns"][0] -= 1
        with self.assertRaisesRegex(ValueError, "reference-time interval differs"):
            verify_request(self.claim, self.parent, self.request)


if __name__ == "__main__":
    unittest.main()
