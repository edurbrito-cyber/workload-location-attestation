import hashlib
import struct
import unittest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cir import HEADER, DIAG_SIZE, decode_cir, decode_environment, iq24


class CirTests(unittest.TestCase):
    def fixture(self, guards=None):
        key = ec.generate_private_key(ec.SECP256R1())
        info = dict(
            public=key.public_key()
            .public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
            .hex(),
            boot="01" * 16,
            factory_id="02" * 8,
            build_id="03" * 8,
        )
        context = "04" * 32
        challenge = b"Q" * 16
        session = 123
        header = HEADER.pack(
            1,
            10,
            12,
            20,
            35,
            987654,
            1,
            -100,
            -12,
            0,
            80,
            0,
            0,
            4,
            1,
            0,
            0,
            0,
            512,
            0,
            DIAG_SIZE,
            0,
        )
        iq = (
            (-1).to_bytes(3, "little", signed=True)
            + (131071).to_bytes(3, "little", signed=True)
            + b"\0" * (511 * 6)
        )
        data = (
            header
            + (struct.pack("<QQ", *guards) if guards is not None else b"")
            + b"\0" * DIAG_SIZE
            + iq
        )
        body = (
            b"ERC1"
            + bytes.fromhex(info["boot"])
            + bytes.fromhex(context)
            + bytes.fromhex(info["factory_id"])
            + bytes.fromhex(info["build_id"])
            + struct.pack("<I", session)
            + challenge
            + struct.pack("<6I", 5, 1, len(data), DIAG_SIZE, 512, 6)
            + hashlib.sha256(data).digest()
        )
        r, s = utils.decode_dss_signature(key.sign(body, ec.ECDSA(hashes.SHA256())))
        return (
            b"\0" + body + r.to_bytes(32, "big") + s.to_bytes(32, "big"),
            data,
            info,
            challenge,
            context,
            session,
        )

    def test_full_resolution_signed_samples_and_identity(self):
        args = self.fixture()
        result = decode_cir(*args)
        self.assertEqual(result["records"][0]["iq_int24"][0], [-1, 131071])
        self.assertEqual(len(result["records"][0]["iq_int24"]), 512)
        self.assertEqual(result["uncaptured"], 4)
        self.assertEqual(result["records"][0]["capture_elapsed_cycles_mod32"], 15)

    def test_tampered_samples_and_wrong_session_are_rejected(self):
        args = list(self.fixture())
        args[1] = args[1][:-1] + b"\1"
        with self.assertRaisesRegex(ValueError, "digest"):
            decode_cir(*args)
        args = list(self.fixture())
        args[-1] += 1
        with self.assertRaisesRegex(ValueError, "session"):
            decode_cir(*args)

    def test_integer_sign_boundaries_and_truncation(self):
        values = [-131072, -1, 0, 1, 131071]
        raw = b"".join(x.to_bytes(3, "little", signed=True) * 2 for x in values)
        self.assertEqual(iq24(raw), [[x, x] for x in values])
        with self.assertRaises(ValueError):
            iq24(raw[:-1])

    def test_post_callback_read_guards(self):
        value = decode_cir(*self.fixture(guards=(987654, 987654)))
        self.assertTrue(value["records"][0]["coherent_read"])
        self.assertEqual(len(value["records"][0]["iq_int24"]), 512)
        with self.assertRaisesRegex(ValueError, "coherence"):
            decode_cir(*self.fixture(guards=(987654, 987655)))

    def environment_fixture(self):
        key = ec.generate_private_key(ec.SECP256R1())
        info = dict(
            public=key.public_key()
            .public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
            .hex(),
            boot="01" * 16,
            factory_id="02" * 8,
            build_id="03" * 8,
        )
        context = "04" * 32
        nonce = b"N" * 16
        session = 123
        body = (
            b"ERV1"
            + bytes.fromhex(info["boot"])
            + bytes.fromhex(context)
            + bytes.fromhex(info["factory_id"])
            + bytes.fromhex(info["build_id"])
            + struct.pack("<I", session)
            + nonce
            + struct.pack("<I4BIiII", 10, 130, 145, 116, 133, 12, 34600, 3351372, 3)
        )
        r, s = utils.decode_dss_signature(key.sign(body, ec.ECDSA(hashes.SHA256())))
        return [
            b"\0" + body + r.to_bytes(32, "big") + s.to_bytes(32, "big"),
            info,
            nonce,
            context,
            session,
        ]

    def test_environment_retains_source_time_and_conversion(self):
        value = decode_environment(*self.environment_fixture())
        self.assertEqual(value["tick_begin"], 10)
        self.assertEqual(value["tick_end"], 12)
        self.assertTrue(value["conversion_complete"])
        self.assertEqual(value["temperature_millicelsius"], 34600)
        self.assertEqual(value["voltage_microvolts"], 3351372)

    def test_environment_substitution_and_nonce_replay_are_rejected(self):
        args = self.environment_fixture()
        args[2] = b"X" * 16
        with self.assertRaisesRegex(ValueError, "freshness"):
            decode_environment(*args)
        args = self.environment_fixture()
        raw = bytearray(args[0])
        raw[104] ^= 1
        args[0] = bytes(raw)
        with self.assertRaises(InvalidSignature):
            decode_environment(*args)


if __name__ == "__main__":
    unittest.main()
