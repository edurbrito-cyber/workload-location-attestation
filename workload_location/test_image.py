"""Reject ambiguous initramfs input and unsupported execution trust upgrades."""

import gzip
from pathlib import Path
import stat
import tempfile
import unittest
from image.audit_image import inspect_cpio


def archive(entries):
    result = bytearray()
    for i, (name, data) in enumerate(entries + [("TRAILER!!!", b"")]):
        n = name.encode() + b"\0"
        values = [i + 1, stat.S_IFREG | 0o644, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(n), 0]
        result.extend(("070701" + "".join(f"{v:08x}" for v in values)).encode() + n)
        result.extend(b"\0" * (-len(result) % 4))
        result.extend(data)
        result.extend(b"\0" * (-len(result) % 4))
    return gzip.compress(result, mtime=0)


class ImageParsingTests(unittest.TestCase):
    def inspect(self, data, **kwargs):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "image.gz"
            path.write_bytes(data)
            return inspect_cpio(path, **kwargs)

    def test_duplicate_and_traversing_entries_are_rejected(self):
        for entries in [[("init", b"A"), ("init", b"B")], [("../init", b"A")], [("/init", b"A")]]:
            with (
                self.subTest(entries=entries),
                self.assertRaisesRegex(ValueError, "Unsafe or duplicate"),
            ):
                self.inspect(archive(entries))

    def test_concatenated_archive_cannot_hide_an_override(self):
        with self.assertRaisesRegex(ValueError, "after CPIO trailer"):
            self.inspect(archive([("init", b"A")]) + archive([("init", b"B")]))

    def test_truncation_and_expansion_limit_are_rejected(self):
        with self.assertRaises((EOFError, ValueError, OSError)):
            self.inspect(archive([("init", b"A")])[:-10])
        with self.assertRaisesRegex(ValueError, "limit"):
            self.inspect(archive([("init", b"A" * 4096)]), maximum_bytes=512)

    def test_selected_entry_bytes_are_retained_for_independent_comparison(self):
        files, data = self.inspect(archive([("init", b"known-init")]))
        self.assertEqual(files["init"]["bytes"], 10)
        self.assertEqual(data["init"], b"known-init")
