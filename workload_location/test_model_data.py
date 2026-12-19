"""Authenticate and copy external model bytes before exposing a usable model."""

import hashlib, tempfile, unittest
from pathlib import Path
from image.model_data import load_model


class ModelDataTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.source = self.root / "source"
        self.source.write_bytes(b"registered model bytes")
        expected = hashlib.sha256(self.source.read_bytes()).hexdigest()
        self.policy = dict(
            model_data=dict(
                name="model.gguf",
                device="/dev/vda",
                bytes=self.source.stat().st_size,
                sha256=expected,
            ),
            workload=dict(model_sha256=expected, assets={"model.gguf": expected}),
        )

    def test_valid_model_is_a_separate_read_only_copy(self):
        target, facts = load_model(self.policy, self.root / "private", self.source)
        self.source.write_bytes(b"changed after validation")
        self.assertEqual(target.read_bytes(), b"registered model bytes")
        self.assertEqual(target.stat().st_mode & 0o777, 0o400)
        self.assertEqual(facts["sha256"], self.policy["model_data"]["sha256"])

    def test_changed_or_truncated_model_never_becomes_usable(self):
        for raw in [b"x" * self.policy["model_data"]["bytes"], b"short"]:
            with self.subTest(raw=raw), tempfile.TemporaryDirectory(dir=self.root) as destination:
                self.source.write_bytes(raw)
                with self.assertRaises(ValueError):
                    load_model(self.policy, Path(destination) / "private", self.source)
                self.assertFalse((Path(destination) / "private/model.gguf").exists())
                self.assertFalse((Path(destination) / "private/unverified").exists())

    def test_conflicting_registration_is_rejected(self):
        self.policy["workload"]["model_sha256"] = "00" * 32
        with self.assertRaisesRegex(ValueError, "Unapproved"):
            load_model(self.policy, self.root / "private", self.source)


if __name__ == "__main__":
    unittest.main()
