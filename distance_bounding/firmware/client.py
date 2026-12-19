"""Radio wire formats and signature checks. Supply your own test signing key."""

import hashlib
import struct
from pathlib import Path
import os


def verify_signature(public, body, signature):
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    from cryptography.hazmat.primitives import hashes

    if len(signature) != 64:
        raise ValueError("Signature length")
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public)
    der = utils.encode_dss_signature(
        int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    )
    key.verify(der, body, ec.ECDSA(hashes.SHA256()))


def decode_info(response, challenge):
    if len(response) != 247 or response[0] != 0:
        raise ValueError("INFO failed or malformed")
    body = response[1:183]
    signature = response[183:]
    if body[:4] != b"ERA1" or body[166:182] != challenge:
        raise ValueError("INFO context mismatch")
    verify_signature(body[28:93], body, signature)
    return dict(
        boot=body[4:20].hex(),
        factory_id=body[20:28].hex(),
        public=body[28:93].hex(),
        dh_public=body[93:158].hex(),
        build_id=body[158:166].hex(),
        signed_info=response.hex(),
        challenge=challenge.hex(),
        signature_verified=True,
        identity_scope="Volatile lab key. Public-key enrollment needs an accepted commissioning reference.",
    )


def authorise(domain, info, body):
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    from cryptography.hazmat.primitives import hashes, serialization

    keyfile = Path(os.environ["WLA_AUTHORITY_KEY"])
    key = serialization.load_pem_private_key(keyfile.read_bytes(), password=None)
    der = key.sign(domain.encode() + bytes.fromhex(info["boot"]) + body, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    return body + r.to_bytes(32, "big") + s.to_bytes(32, "big")


def setup_message(
    info,
    peer,
    context,
    role,
    session,
    sequence=1,
    sts_length=1,
    receiver_profile=0,
    receiver_threshold=0,
    rf_fault=0,
):
    body = bytes.fromhex(context) + bytes.fromhex(peer["public"]) + bytes.fromhex(peer["dh_public"])
    if not (
        (receiver_profile == 0 and receiver_threshold == 0)
        or (receiver_profile == 1 and 0 <= receiver_threshold <= 1048576)
    ):
        raise ValueError("Unsupported receiver profile/threshold")
    if rf_fault not in (0, 1, 2, 3, 4):
        raise ValueError("Unsupported RF fault mode")
    body += struct.pack(
        "<BII BIBB",
        role,
        session,
        sequence,
        sts_length,
        receiver_threshold,
        receiver_profile,
        rf_fault,
    )
    assert len(body) == 178
    return authorise("ERA-SETUP1", info, body)


def decode_setup(response, info, context):
    if len(response) != 149 or response[0]:
        raise ValueError("SETUP rejected")
    body = response[1:85]
    if body[:16] != bytes.fromhex(info["boot"]) or body[16:48] != bytes.fromhex(context):
        raise ValueError("SETUP context mismatch")
    verify_signature(bytes.fromhex(info["public"]), body, response[85:])
    return dict(
        sequence=int.from_bytes(body[48:52], "little"),
        key_commitment=body[52:84].hex(),
        signature_verified=True,
    )


EVENT = struct.Struct("<IBBHIHHQQQQIIIhHH24sHI")
assert EVENT.size == 96


def decode_snapshot(response, info, challenge, context, event_bytes=None):
    if not response or response[0]:
        raise ValueError("SNAPSHOT rejected")
    body = response[1:-64]
    if len(body) < 172 or body[:4] not in (b"ERS1", b"ERS2", b"ERS3", b"ERS4", b"ERS5"):
        raise ValueError("Snapshot header")
    if (
        body[4:20] != bytes.fromhex(info["boot"])
        or body[20:52] != bytes.fromhex(context)
        or body[156:172] != challenge
    ):
        raise ValueError("Snapshot context mismatch")
    verify_signature(bytes.fromhex(info["public"]), body, response[-64:])
    actual_handle = None
    receiver = None
    rf_probe = None
    if body[:4] in (b"ERS2", b"ERS3", b"ERS4", b"ERS5"):
        prefix = {b"ERS2": 172, b"ERS3": 176, b"ERS4": 196, b"ERS5": 240}[body[:4]]
        if len(body) != prefix + 32 or event_bytes is None:
            raise ValueError("Paged snapshot requires event bytes")
        if body[:4] in (b"ERS3", b"ERS4", b"ERS5"):
            actual_handle = int.from_bytes(body[172:176], "little")
        if body[:4] in (b"ERS4", b"ERS5"):
            profile = body[176]
            threshold = int.from_bytes(body[180:184], "little")
            if (
                body[177]
                or profile not in (0, 1)
                or threshold > 1048576
                or (profile == 0 and threshold)
            ):
                raise ValueError("Receiver profile manifest")
            receiver = dict(
                profile=profile,
                threshold=threshold,
                expected_accumulation=int.from_bytes(body[178:180], "little"),
                seen=int.from_bytes(body[184:188], "little"),
                accepted=int.from_bytes(body[188:192], "little"),
                rejected=int.from_bytes(body[192:196], "little"),
            )
            if receiver["seen"] != receiver["accepted"] + receiver["rejected"]:
                raise ValueError("Receiver counter consistency")
        if body[:4] == b"ERS5":
            if (
                body[196] not in (0, 1)
                or body[197] > 4
                or body[198] not in (0, 1)
                or body[199] not in (0, 1)
            ):
                raise ValueError("RF probe manifest flags")
            if not body[196] and body[197]:
                raise ValueError("RF faults in normal build")
            rf_probe = dict(
                test_build=bool(body[196]),
                mode=body[197],
                key_seen=bool(body[198]),
                active=bool(body[199]),
            )
            fields = [
                "key_loads",
                "tx_calls",
                "sp3_calls",
                "attempted",
                "completed",
                "cancelled",
                "restore_errors",
                "rx_ok",
                "rx_error",
                "rx_timeout",
            ]
            rf_probe.update(
                {
                    k: int.from_bytes(body[200 + 4 * i : 204 + 4 * i], "little")
                    for i, k in enumerate(fields)
                }
            )
        if hashlib.sha256(event_bytes).digest() != body[prefix : prefix + 32]:
            raise ValueError("Signed event digest mismatch")
        body = body[:172] + event_bytes
    count = body[148]
    if body[149] != 96 or len(body) != 172 + 96 * count:
        raise ValueError("Snapshot layout")
    events = []
    for index in range(count):
        v = EVENT.unpack_from(body, 172 + index * 96)
        if v[1] == 5:
            raw = body[172 + index * 96 + 16 : 172 + index * 96 + 90][: min(v[3], 74)]
            events.append(
                dict(
                    sequence=v[0],
                    kind=5,
                    length=v[3],
                    raw_mac_notification=raw.hex(),
                    diagnostic_errors=v[18],
                    tick_ms=v[19],
                )
            )
            continue
        events.append(
            dict(
                sequence=v[0],
                kind=v[1],
                rx_flags=v[2],
                length=v[3],
                status=v[4],
                status_hi=v[5],
                sts_status=v[6],
                tx=v[7],
                adjusted=v[8],
                sts=v[9],
                ipatov=v[10],
                f1=v[11],
                f2=v[12],
                f3=v[13],
                quality=v[14],
                accumulation=v[15],
                first_path=v[16],
                frame_header=v[17].hex(),
                diagnostic_errors=v[18],
                tick_ms=v[19],
            )
        )
        if v[1] == 6:
            events[-1]["receiver_rejection_reasons"] = v[18] >> 8
        if v[1] == 1:
            events[-1].update(
                software_antenna_delay=v[11],
                hardware_tx_delay=v[12],
                hardware_rx_delay=v[13],
                calibration_seen=v[14],
                injected_sts_fault=bool(v[18] & 0x8000),
            )
            if v[18] & 0x4000:
                events[-1].update(
                    injected_schedule_advance_ticks=v[10],
                    original_schedule_ticks=v[8],
                    advanced_schedule_ticks=v[9],
                )
    return dict(
        signature_verified=True,
        session=int.from_bytes(body[72:76], "little"),
        actual_session_handle=actual_handle,
        receiver=receiver,
        rf_probe=rf_probe,
        factory_id=body[52:60].hex(),
        build_id=body[60:68].hex(),
        peer_digest=body[76:108].hex(),
        command_sequence=int.from_bytes(body[68:72], "little"),
        key_commitment=body[108:140].hex(),
        role=body[140],
        sts_length=body[141],
        configured=body[142],
        started=body[143],
        key_installs=int.from_bytes(body[144:148], "little"),
        closed=body[151],
        discarded=int.from_bytes(body[152:156], "little"),
        events=events,
        source_scope="Signed MCU radio-event capture. RF upper-bound validity remains unestablished.",
    )
