"""Clock-wrap and source-association failures in authenticated timing evidence."""

import hashlib
import secrets
import struct
import unittest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from device_timings import decode_timings, RECORD


class DeviceTimingTests(unittest.TestCase):
    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        public = self.key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        self.info = dict(
            public=public.hex(), boot="01" * 16, factory_id="02" * 8, build_id="03" * 8
        )
        self.challenge = secrets.token_bytes(16)
        self.context = "04" * 32
        self.snapshot = b"\0" + b"accepted source capture" + bytes(64)
        self.records = RECORD.pack(1, 2, 1, 0xFFFFFFFE, 3, 0xFFFFFFF0, 0x30, 24, 123)

    def signed(self, records=None):
        records = self.records if records is None else records
        body = bytearray(168)
        body[:4] = b"ERL1"
        body[4:20] = bytes.fromhex(self.info["boot"])
        body[20:52] = bytes.fromhex(self.context)
        body[52:60] = bytes.fromhex(self.info["factory_id"])
        body[60:68] = bytes.fromhex(self.info["build_id"])
        body[68:84] = self.challenge
        struct.pack_into("<HHIIII", body, 84, 1, 32, 1000, 64000000, 0, 1)
        body[104:136] = hashlib.sha256(self.snapshot[1:-64]).digest()
        body[136:168] = hashlib.sha256(records).digest()
        r, s = utils.decode_dss_signature(self.key.sign(bytes(body), ec.ECDSA(hashes.SHA256())))
        return b"\0" + body + r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def decode(self, raw=None, records=None, snapshot=None, challenge=None):
        return decode_timings(
            self.signed() if raw is None else raw,
            self.records if records is None else records,
            self.info,
            self.challenge if challenge is None else challenge,
            self.context,
            self.snapshot if snapshot is None else snapshot,
        )

    def test_single_wrap_uses_unsigned_elapsed_intervals(self):
        r = self.decode()["records"][0]
        self.assertEqual(r["elapsed_ticks"], 5)
        self.assertEqual(r["elapsed_cycles_mod32"], 64)
        self.assertEqual(r["reported_elapsed_ms"], 5)

    def test_another_capture_cannot_supply_the_timing_reference(self):
        with self.assertRaisesRegex(ValueError, "another source capture"):
            self.decode(snapshot=b"\0different" + bytes(64))

    def test_previous_challenge_cannot_be_replayed(self):
        with self.assertRaisesRegex(ValueError, "fresh context"):
            self.decode(challenge=bytes(16))

    def test_modified_page_is_detected(self):
        changed = bytearray(self.records)
        changed[-1] ^= 1
        with self.assertRaisesRegex(ValueError, "digest differs"):
            self.decode(records=bytes(changed))

    def test_unknown_operation_tag_is_rejected_even_if_signed(self):
        records = RECORD.pack(1, 99, 1, 0, 1, 0, 1, 0, 0)
        with self.assertRaisesRegex(ValueError, "record tag"):
            self.decode(raw=self.signed(records), records=records)

    def test_multiple_wrap_ambiguity_is_rejected(self):
        records = RECORD.pack(1, 2, 1, 0, 0x80000000, 0, 1, 0, 0)
        with self.assertRaisesRegex(ValueError, "Ambiguous elapsed"):
            self.decode(raw=self.signed(records), records=records)


if __name__ == "__main__":
    unittest.main()
