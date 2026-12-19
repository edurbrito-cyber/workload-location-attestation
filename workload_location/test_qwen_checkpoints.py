"""Reject changed or transplanted protected inference checkpoints."""

import copy, hashlib, unittest, base64, gzip
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from protocol import digest, sign_record
from qwen.checkpoint_verify import check_sample, inflate


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        public = (
            self.key.public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            .hex()
        )
        self.context = dict(
            instance_public_key_hex=public,
            attempt="aa" * 32,
            registration={"scope": "registered-test"},
        )
        self.progress = dict(
            generated_tokens_total=16,
            event_index=3,
            trace_head="bb" * 32,
            engine_event=dict(
                generated_tokens=16,
                token_ids=list(range(16)),
                output_bytes_hex=b"tested output".hex(),
                output_sha256=hashlib.sha256(b"tested output").hexdigest(),
            ),
        )
        self.record = sign_record(
            self.key,
            dict(
                stage="execution-checkpoint",
                attempt=self.context["attempt"],
                registration_digest=digest(self.context["registration"]),
                checkpoint_index=2,
                progress=self.progress,
            ),
        )
        self.sample = dict(
            self.progress,
            checkpoint_record=self.record,
            checkpoint_digest=digest(self.record),
            checkpoint_index=2,
        )

    def test_valid_sample(self):
        check_sample(self.sample, self.context)

    def test_changed_output_is_rejected(self):
        changed = copy.deepcopy(self.sample)
        changed["engine_event"]["output_bytes_hex"] = "00"
        with self.assertRaises(Exception):
            check_sample(changed, self.context)

    def test_transplanted_attempt_is_rejected(self):
        changed = dict(self.context, attempt="cc" * 32)
        with self.assertRaisesRegex(ValueError, "subject"):
            check_sample(self.sample, changed)

    def test_changed_progress_counter_is_rejected(self):
        changed = dict(self.sample, generated_tokens_total=32)
        with self.assertRaisesRegex(ValueError, "progress differs"):
            check_sample(changed, self.context)

    def test_replaced_checkpoint_commitment_is_rejected(self):
        changed = dict(self.sample, checkpoint_digest="dd" * 32)
        with self.assertRaisesRegex(ValueError, "commitment"):
            check_sample(changed, self.context)

    def test_compressed_artifacts_have_expansion_and_trailing_data_limits(self):
        encoded = base64.b64encode(gzip.compress(b"a" * 1024)).decode()
        self.assertEqual(inflate(encoded), b"a" * 1024)
        with self.assertRaises(ValueError):
            inflate(encoded, maximum_bytes=256)
        with self.assertRaises(ValueError):
            inflate(base64.b64encode(gzip.compress(b"ok") + b"trailing").decode())
