"""Wire-format and signature checks against independently generated fixtures."""

import hashlib
import secrets
import struct
import unittest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
import client
from recovery import recovery_hex


class WireTests(unittest.TestCase):
    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.public = self.key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        self.boot = secrets.token_bytes(16)
        self.context = secrets.token_bytes(32)
        self.info = dict(public=self.public.hex(), boot=self.boot.hex())

    def signed(self, body):
        r, s = utils.decode_dss_signature(self.key.sign(body, ec.ECDSA(hashes.SHA256())))
        return b"\0" + body + r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def test_info_challenge_and_signature(self):
        challenge = secrets.token_bytes(16)
        body = (
            b"ERA1" + self.boot + b"factory!" + self.public + self.public + b"build-id" + challenge
        )
        raw = self.signed(body)
        self.assertTrue(client.decode_info(raw, challenge)["signature_verified"])
        with self.assertRaises(ValueError):
            client.decode_info(raw, b"x" * 16)
        altered = bytearray(raw)
        altered[24] ^= 1
        with self.assertRaises(InvalidSignature):
            client.decode_info(bytes(altered), challenge)

    def test_snapshot_event_and_authentication(self):
        h = bytearray(172)
        h[:4] = b"ERS1"
        h[4:20] = self.boot
        h[20:52] = self.context
        challenge = secrets.token_bytes(16)
        h[156:172] = challenge
        h[148:152] = bytes([1, 96, 48, 1])
        event = bytearray(96)
        struct.pack_into("<IBBH", event, 0, 1, 5, 0, 6)
        event[16:22] = b"report"
        raw = self.signed(bytes(h + event))
        decoded = client.decode_snapshot(raw, self.info, challenge, self.context.hex())
        self.assertEqual(decoded["events"][0]["raw_mac_notification"], b"report".hex())
        modified = bytearray(raw)
        modified[200] ^= 1
        with self.assertRaises(InvalidSignature):
            client.decode_snapshot(bytes(modified), self.info, challenge, self.context.hex())
        with self.assertRaises(ValueError):
            client.decode_snapshot(raw, self.info, b"x" * 16, self.context.hex())

    def test_setup_layout(self):
        from unittest.mock import patch

        peer = dict(public=self.public.hex(), dh_public=self.public.hex())
        with patch.object(client, "authorise", side_effect=lambda domain, info, body: body):
            message = client.setup_message(self.info, peer, self.context.hex(), 1, 123, 7, 2)
        self.assertEqual(len(message), 178)
        self.assertEqual(message[162], 1)
        self.assertEqual(struct.unpack_from("<II", message, 163), (123, 7))
        self.assertEqual(message[171], 2)

    def test_paged_capture_hash_binding(self):
        h = bytearray(172)
        h[:4] = b"ERS2"
        h[4:20] = self.boot
        h[20:52] = self.context
        challenge = secrets.token_bytes(16)
        h[156:172] = challenge
        h[148:152] = bytes([1, 96, 48, 1])
        event = bytearray(96)
        struct.pack_into("<IBBH", event, 0, 1, 1, 0, 24)
        manifest = self.signed(bytes(h) + hashlib.sha256(event).digest())
        decoded = client.decode_snapshot(manifest, self.info, challenge, self.context.hex(), event)
        self.assertEqual(decoded["events"][0]["kind"], 1)
        event[25] ^= 1
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            client.decode_snapshot(manifest, self.info, challenge, self.context.hex(), event)

    def test_receiver_manifest_authentication_and_counters(self):
        h = bytearray(196)
        h[:4] = b"ERS4"
        h[4:20] = self.boot
        h[20:52] = self.context
        challenge = secrets.token_bytes(16)
        h[156:172] = challenge
        h[148:152] = bytes([0, 96, 48, 1])
        struct.pack_into("<I", h, 172, 7)
        h[176] = 1
        struct.pack_into("<HIIII", h, 178, 128, 64, 11, 8, 3)
        raw = self.signed(bytes(h) + hashlib.sha256(b"").digest())
        decoded = client.decode_snapshot(raw, self.info, challenge, self.context.hex(), b"")
        self.assertEqual(decoded["actual_session_handle"], 7)
        self.assertEqual(
            decoded["receiver"],
            dict(
                profile=1, threshold=64, expected_accumulation=128, seen=11, accepted=8, rejected=3
            ),
        )
        changed = bytearray(raw)
        changed[181] ^= 1
        with self.assertRaises(InvalidSignature):
            client.decode_snapshot(bytes(changed), self.info, challenge, self.context.hex(), b"")
        h[184] = 12
        with self.assertRaisesRegex(ValueError, "counter consistency"):
            client.decode_snapshot(
                self.signed(bytes(h) + hashlib.sha256(b"").digest()),
                self.info,
                challenge,
                self.context.hex(),
                b"",
            )

    def test_receiver_setup_fields_are_authorised(self):
        from unittest.mock import patch

        peer = dict(public=self.public.hex(), dh_public=self.public.hex())
        with patch.object(client, "authorise", side_effect=lambda domain, info, body: body):
            message = client.setup_message(
                self.info, peer, self.context.hex(), 1, 123, 7, 2, 1, 702
            )
            self.assertEqual(struct.unpack_from("<IBB", message, 172), (702, 1, 0))
            with self.assertRaises(ValueError):
                client.setup_message(self.info, peer, self.context.hex(), 1, 123, 7, 2, 0, 702)

    def test_rf_probe_manifest_is_source_bound(self):
        h = bytearray(240)
        h[:4] = b"ERS5"
        h[4:20] = self.boot
        h[20:52] = self.context
        challenge = secrets.token_bytes(16)
        h[156:172] = challenge
        h[148:152] = bytes([0, 96, 48, 1])
        struct.pack_into("<I", h, 172, 7)
        h[176] = 1
        struct.pack_into("<HIIII", h, 178, 128, 702, 0, 0, 0)
        h[196:200] = bytes([1, 2, 1, 0])
        struct.pack_into("<10I", h, 200, 1, 10, 4, 4, 4, 0, 0, 8, 2, 1)
        raw = self.signed(bytes(h) + hashlib.sha256(b"").digest())
        decoded = client.decode_snapshot(raw, self.info, challenge, self.context.hex(), b"")
        self.assertTrue(decoded["rf_probe"]["test_build"])
        self.assertEqual(decoded["rf_probe"]["completed"], 4)
        changed = bytearray(raw)
        changed[197] = 0
        with self.assertRaises(InvalidSignature):
            client.decode_snapshot(bytes(changed), self.info, challenge, self.context.hex(), b"")
        h[196] = 0
        with self.assertRaisesRegex(ValueError, "RF faults in normal build"):
            client.decode_snapshot(
                self.signed(bytes(h) + hashlib.sha256(b"").digest()),
                self.info,
                challenge,
                self.context.hex(),
                b"",
            )

    def test_recovery_preserves_reserved_regions(self):
        flash = bytearray(b"\xff" * (512 * 1024))
        struct.pack_into("<II", flash, 0, 0x20020000, 9)
        flash[8] = 0
        text = recovery_hex(bytes(flash))
        from image_format import parse_hex

        self.assertEqual(parse_hex(text), [(0, bytes(flash[:0x7E000]))])
        with self.assertRaises(ValueError):
            recovery_hex(bytes(flash[:-1]))


if __name__ == "__main__":
    unittest.main()
