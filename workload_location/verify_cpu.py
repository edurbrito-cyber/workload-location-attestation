#!/usr/bin/env python3
"""Appraise the measured diskless CPU smoke agent's attempt binding and output.

AMD chain and TCB validation is performed separately using pinned snpguest.
This module also checks the report signature against the accepted VCEK.
"""

import hashlib
import json
from pathlib import Path
import struct
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_report(report, measurement_hex, vcek_path):
    require(len(report) == 1184, "unexpected report size")
    require(struct.unpack_from("<I", report, 0)[0] in (3, 4, 5), "unsupported report version")
    require(struct.unpack_from("<I", report, 48)[0] == 0, "unexpected VMPL")
    require(struct.unpack_from("<I", report, 52)[0] == 1, "unexpected signature algorithm")
    require(struct.unpack_from("<Q", report, 8)[0] == 0x30000, "unexpected guest policy")
    require(report[144:192].hex() == measurement_hex, "unexpected launch measurement")
    public = x509.load_pem_x509_certificate(Path(vcek_path).read_bytes()).public_key()
    r = int.from_bytes(report[672:744], "little")
    s = int.from_bytes(report[744:816], "little")
    public.verify(utils.encode_dss_signature(r, s), report[:672], ec.ECDSA(hashes.SHA384()))


def verify(evidence, challenge_hex, measurement_hex, vcek_path):
    report = bytes.fromhex(evidence["report_hex"])
    verify_report(report, measurement_hex, vcek_path)
    manifest_bytes = bytes.fromhex(evidence["manifest_bytes_hex"])
    manifest = json.loads(manifest_bytes)
    require(manifest == evidence["manifest"], "manifest representation mismatch")
    require(manifest["schema"] == "era.cpu-smoke.v1", "unexpected schema")
    require(manifest["challenge_hex"] == challenge_hex, "challenge mismatch")
    require(
        manifest["job"] == "uint32-add-one" and manifest["count"] == 4103, "unexpected workload"
    )
    key = bytes.fromhex(manifest["instance_public_key_hex"])
    ed25519.Ed25519PublicKey.from_public_bytes(key).verify(
        bytes.fromhex(evidence["manifest_signature_hex"]), manifest_bytes
    )
    binding = hashlib.sha512(
        b"ERA_CVM_BINDING_V1"
        + bytes.fromhex(challenge_hex)
        + key
        + hashlib.sha256(manifest_bytes).digest()
    ).digest()
    require(binding == report[80:144], "report binding mismatch")
    require(
        binding.hex() == evidence["report_data_hex"], "reported binding representation mismatch"
    )
    seed = int.from_bytes(bytes.fromhex(challenge_hex)[:4], "little")
    inputs = [((i * 2654435761) & 0xFFFFFFFF) ^ seed for i in range(4103)]
    outputs = [(i + 1) & 0xFFFFFFFF for i in inputs]
    require(
        hashlib.sha256(struct.pack("<4103I", *inputs)).hexdigest() == manifest["input_sha256"],
        "input mismatch",
    )
    require(
        hashlib.sha256(struct.pack("<4103I", *outputs)).hexdigest() == manifest["output_sha256"],
        "output mismatch",
    )
    return {
        "finding": "supported",
        "scope": "measured diskless CPU smoke computation",
        "instance_public_key_hex": key.hex(),
        "measurement": measurement_hex,
        "challenge_hex": challenge_hex,
        "report_version": struct.unpack_from("<I", report, 0)[0],
        "location": "unestablished",
        "gpu_execution": "outside this evidence scope",
    }
