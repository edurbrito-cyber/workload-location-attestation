"""Security checks for authenticated configuration and local timing records."""

from pathlib import Path
import tempfile
import unittest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from agent import Agent
from session_agent import SessionAgent
from protocol import authorise, canonical, check_record, digest


class MeasuredSessionTests(unittest.TestCase):
    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.public = (
            self.key.public_key()
            .public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
            .hex()
        )
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.profile = dict(
            appraisal_authority=self.public,
            policy=dict(decision_scope="conditional-workload-location"),
        )
        self.registration = dict(
            workload={"kind": "registered-int32-mlp-stream"},
            session_profile=self.profile,
            session_assets={
                "session-profile.json": digest(self.profile),
                "session_agent.py": "11" * 32,
            },
        )
        self.image = dict(runtime_kind="session", files={"session_agent.py": "11" * 32})

    def prepare(self):
        return authorise(
            self.key, dict(op="prepare", registration=self.registration, challenge_hex="12" * 32)
        )

    def test_modified_authenticated_profile_does_not_match_its_commitment(self):
        self.profile["policy"]["decision_scope"] = "other"
        agent = SessionAgent(self.root, self.public, canonical(self.image))
        with self.assertRaisesRegex(ValueError, "configuration commitment"):
            agent.handle(self.prepare())
        self.assertFalse((self.root / "session-profile.json").exists())

    def test_changed_session_code_is_rejected_before_configuration_write(self):
        self.registration["session_assets"]["session_agent.py"] = "22" * 32
        agent = SessionAgent(self.root, self.public, canonical(self.image))
        with self.assertRaisesRegex(ValueError, "code differs"):
            agent.handle(self.prepare())
        self.assertFalse((self.root / "session-profile.json").exists())

    def test_prepared_attempt_cannot_be_reconfigured(self):
        agent = SessionAgent(self.root, self.public, canonical(self.image))
        agent.state = "prepared"
        with self.assertRaisesRegex(ValueError, "already prepared"):
            agent.handle(self.prepare())

    def test_timing_snapshot_signature_binds_attempt_and_measurements(self):
        agent = Agent(self.root, self.public)
        agent.attempt = "aa" * 32
        agent.registration = {"registered": "test"}
        record = agent.record("test")
        snapshot = agent.timing_snapshot("bb" * 32)
        body = check_record(agent.public, snapshot)
        self.assertEqual(body["registration_digest"], digest(agent.registration))
        self.assertEqual(body["measurements"][0]["record_digest"], digest(record))
        span = body["measurements"][0]
        self.assertEqual(
            span["duration_ns"], span["record_ready_monotonic_ns"] - span["start_monotonic_ns"]
        )
        snapshot["body"]["measurements"][0]["duration_ns"] = 0
        with self.assertRaises(Exception):
            check_record(agent.public, snapshot)


if __name__ == "__main__":
    unittest.main()
