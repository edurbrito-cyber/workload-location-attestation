"""Qualification evidence must retain source, attempt and bounded-record scope."""

import ctypes as C
import hashlib
from pathlib import Path
import secrets
import struct
import subprocess
import tempfile
import unittest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from qualification import REGISTERS, SAMPLE, decode_qualification

HERE = Path(__file__).resolve().parent
SDK = HERE / "test_headers"


class QualificationWireTests(unittest.TestCase):
    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.info = dict(
            boot=secrets.token_hex(16),
            factory_id="1122334455667788",
            build_id="aabbccddeeff0011",
            public=self.key.public_key()
            .public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
            .hex(),
        )
        self.context = secrets.token_hex(32)
        self.challenge = secrets.token_bytes(16)
        self.body = bytearray(144)
        b = self.body
        b[:4] = b"ERQ1"
        b[4:20] = bytes.fromhex(self.info["boot"])
        b[20:52] = bytes.fromhex(self.context)
        b[52:60] = bytes.fromhex(self.info["factory_id"])
        b[60:68] = bytes.fromhex(self.info["build_id"])
        struct.pack_into("<I", b, 68, 42)
        b[72:88] = self.challenge
        b[88:90] = bytes([1, 2])
        struct.pack_into("<4IHH", b, 92, 702, 1, 1, 0, len(REGISTERS), 24)
        vals = {0x10: 3 << 12, 0x10014: 1, 0x20000: 15}
        self.data = b"".join(struct.pack("<II", r, vals.get(r, 0)) for r in REGISTERS)
        self.data += SAMPLE.pack(1, 500, -1234, -300, 4, 0, 123456789)

    def signed(self):
        self.body[112:144] = hashlib.sha256(self.data).digest()
        r, s = utils.decode_dss_signature(self.key.sign(self.body, ec.ECDSA(hashes.SHA256())))
        return b"\0" + self.body + r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def decode(self, raw=None, data=None, challenge=None):
        return decode_qualification(
            raw or self.signed(),
            self.data if data is None else data,
            self.info,
            self.challenge if challenge is None else challenge,
            self.context,
            42,
        )

    def test_signed_clock_units_and_receiver_configuration(self):
        d = self.decode()
        self.assertEqual(d["samples"][0]["clock_offset_raw"], -300)
        self.assertAlmostEqual(d["samples"][0]["relative_clock_estimate_ppm"], -4.470348358154297)
        self.assertEqual(d["registers"]["STS_CFG0"], 15)

    def test_tampering_and_attempt_reassociation_fail(self):
        raw = bytearray(self.signed())
        raw[93] ^= 1
        with self.assertRaises(InvalidSignature):
            self.decode(bytes(raw))
        with self.assertRaisesRegex(ValueError, "challenge"):
            self.decode(challenge=b"x" * 16)
        with self.assertRaisesRegex(ValueError, "digest"):
            self.decode(data=self.data[:-1] + b"x")

    def test_bad_dimensions_and_radio_profile_fail(self):
        struct.pack_into("<I", self.body, 100, 33)
        with self.assertRaisesRegex(ValueError, "dimensions"):
            self.decode()
        struct.pack_into("<I", self.body, 100, 1)
        d = bytearray(self.data)
        struct.pack_into("<I", d, 4, 0)
        self.data = bytes(d)
        with self.assertRaisesRegex(ValueError, "SP3"):
            self.decode()

    def test_private_register_substitution_fails(self):
        d = bytearray(self.data)
        struct.pack_into("<I", d, 0, 0x2000C)
        self.data = bytes(d)
        with self.assertRaisesRegex(ValueError, "register"):
            self.decode()

    def test_no_reception_retains_an_explicit_empty_configuration(self):
        struct.pack_into("<III", self.body, 96, 0, 0, 0)
        self.data = b"\0" * (len(REGISTERS) * 8)
        d = self.decode()
        self.assertEqual(d["samples"], [])
        self.assertEqual(d["registers"], {})


class QualificationNativeTests(unittest.TestCase):
    def test_bounded_capture_does_not_read_keys_or_write_radio(self):
        mock = r"""
#include <stdint.h>
#include <string.h>
#include "qualification_capture.h"
int forbidden;
int16_t dwt_readclockoffset(void){return -100;}
int32_t dwt_readcarrierintegrator(void){return -2000;}
void dwt_readfromdevice(uint32_t id,uint16_t off,uint16_t len,uint8_t *p){
 (void)off;if(id>=0x2000c && id<0x2002c)forbidden++;
 uint32_t v=id==0x30060?0x50000000:id;memcpy(p,&v,len);
}
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "mock.c").write_text(mock)
            out = root / "capture.so"
            subprocess.run(
                [
                    "cc",
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-shared",
                    "-fPIC",
                    "-I",
                    str(HERE),
                    "-I",
                    str(SDK),
                    str(HERE / "qualification_capture.c"),
                    str(root / "mock.c"),
                    "-o",
                    str(out),
                ],
                check=True,
            )
            lib = C.CDLL(str(out))
            lib.era_qual_record.argtypes = [C.c_uint32, C.c_uint64, C.c_uint8]
            lib.era_qual_reset()
            for i in range(50):
                lib.era_qual_record(i, 12345 + i, i % 2)
            self.assertEqual(C.c_uint32.in_dll(lib, "era_qual_seen").value, 50)
            self.assertEqual(C.c_uint32.in_dll(lib, "era_qual_kept").value, 32)
            self.assertEqual(C.c_int.in_dll(lib, "forbidden").value, 0)
            raw = bytes((C.c_ubyte * (24 * 8 + 32 * 24)).in_dll(lib, "era_qual"))
            row = SAMPLE.unpack_from(raw, 24 * 8 + 31 * 24)
            self.assertEqual(row, (32, 31, -2000, -100, 5, 1, 12376))
            lib.era_qual_reset()
            self.assertEqual(C.c_uint32.in_dll(lib, "era_qual_seen").value, 0)


if __name__ == "__main__":
    unittest.main()
