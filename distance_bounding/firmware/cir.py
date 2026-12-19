"""Lossless, source-authenticated DW3110 accumulator diagnostics.

The I/Q words are the compact full-resolution API output, without its SPI
dummy byte. Decoding preserves all bytes and signs the 24-bit containers.
Sample indices have no independently calibrated time or distance scale.
"""

import hashlib
import struct
from client import verify_signature

HEADER = struct.Struct("<5IQIi3h2H2BI6H")
DIAG_HEAD = struct.Struct("<5sBH5sHH5sHH6shhI")
DIAG_BLOCK = struct.Struct("<5I2H")
DIAG_SIZE = DIAG_HEAD.size + 3 * DIAG_BLOCK.size


def iq24(raw):
    if len(raw) % 6:
        raise ValueError("Incomplete complex sample")
    return [
        [
            int.from_bytes(raw[i : i + 3], "little", signed=True),
            int.from_bytes(raw[i + 3 : i + 6], "little", signed=True),
        ]
        for i in range(0, len(raw), 6)
    ]


def diagnostics(raw):
    if len(raw) != DIAG_SIZE:
        raise ValueError("Unknown vendor diagnostic structure")
    v = DIAG_HEAD.unpack_from(raw)
    d = dict(
        ipatov_rx_timestamp=int.from_bytes(v[0], "little"),
        ipatov_rx_status=v[1],
        ipatov_poa=v[2],
        sts_rx_timestamp=int.from_bytes(v[3], "little"),
        sts_rx_status=v[4],
        sts_poa=v[5],
        sts2_rx_timestamp=int.from_bytes(v[6], "little"),
        sts2_rx_status=v[7],
        sts2_poa=v[8],
        tdoa_raw_hex=v[9].hex(),
        pdoa_raw=v[10],
        xtal_offset_raw=v[11],
        cia_diag1=v[12],
    )
    for i, prefix in enumerate(("ipatov", "sts", "sts2")):
        values = DIAG_BLOCK.unpack_from(raw, DIAG_HEAD.size + i * DIAG_BLOCK.size)
        d[prefix] = dict(
            zip(
                (
                    "peak_raw",
                    "power_raw",
                    "f1",
                    "f2",
                    "f3",
                    "first_path_index_raw",
                    "accumulation_count",
                ),
                values,
            )
        )
    return d


def decode_cir(raw, data, info, challenge, context, session):
    if len(raw) != 209 or raw[0] or raw[1:5] != b"ERC1":
        raise ValueError("CIR manifest framing")
    body = raw[1:145]
    verify_signature(bytes.fromhex(info["public"]), body, raw[145:])
    if (
        body[4:20].hex() != info["boot"]
        or body[20:52].hex() != context
        or body[52:60].hex() != info["factory_id"]
        or body[60:68].hex() != info["build_id"]
        or int.from_bytes(body[68:72], "little") != session
        or body[72:88] != challenge
    ):
        raise ValueError("CIR identity, context, session or challenge differs")
    seen, kept, size, diag_bytes, samples, sample_bytes = struct.unpack_from("<6I", body, 88)
    header_bytes = size - diag_bytes - samples * sample_bytes
    if (
        kept > 2
        or seen < kept
        or samples != 512
        or sample_bytes != 6
        or diag_bytes != DIAG_SIZE
        or header_bytes not in (HEADER.size, HEADER.size + 16)
        or len(data) != size * kept
    ):
        raise ValueError("CIR dimensions or counters")
    if hashlib.sha256(data).digest() != body[112:144]:
        raise ValueError("CIR data digest differs")
    records = []
    keys = (
        "sequence",
        "tick_begin",
        "tick_end",
        "cycles_begin",
        "cycles_end",
        "sts_timestamp",
        "event_sequence",
        "carrier_integrator_raw",
        "clock_offset_raw",
        "read_result",
        "quality",
        "sts_status",
        "receiver_reason",
        "dgc_decision",
        "accumulator",
        "sys_status",
        "sys_status_hi",
        "rx_flags",
        "samples",
        "sample_offset",
        "diag_bytes",
        "reserved",
    )
    for i in range(kept):
        record = data[i * size : (i + 1) * size]
        row = dict(zip(keys, HEADER.unpack_from(record)))
        if (
            row["sequence"] != i + 1
            or row["samples"] != samples
            or row["diag_bytes"] != diag_bytes
            or row["reserved"]
        ):
            raise ValueError("CIR record declaration")
        if header_bytes == HEADER.size + 16:
            row["sts_before_read"], row["sts_after_read"] = struct.unpack_from(
                "<QQ", record, HEADER.size
            )
            row["coherent_read"] = (
                row["sts_before_read"] == row["sts_timestamp"] == row["sts_after_read"]
            )
            if row["read_result"] == 0 and not row["coherent_read"]:
                raise ValueError("CIR coherence guards disagree")
        row["diagnostics"] = diagnostics(record[header_bytes : header_bytes + diag_bytes])
        row["iq_int24"] = iq24(record[header_bytes + diag_bytes :])
        row["raw_record_sha256"] = hashlib.sha256(record).hexdigest()
        row["capture_elapsed_ticks"] = (row["tick_end"] - row["tick_begin"]) & 0xFFFFFFFF
        row["capture_elapsed_cycles_mod32"] = (row["cycles_end"] - row["cycles_begin"]) & 0xFFFFFFFF
        records.append(row)
    return dict(
        signature_verified=True,
        boot=info["boot"],
        context=context,
        session=session,
        factory_id=info["factory_id"],
        build_id=info["build_id"],
        seen=seen,
        kept=kept,
        uncaptured=seen - kept,
        records=records,
        raw_data_sha256=hashlib.sha256(data).hexdigest(),
        scope="Diagnostic firmware snapshots of up to two STS receptions, selected by the identified build. Full 512-sample STS1 I/Q arrays and vendor diagnostics. Accumulator reads perturb callback latency. No calibrated error, coherent inter-packet phase or adversarial ranging guarantee.",
    )


def decode_environment(env, info, nonce, context, session):
    if len(env) != 177 or env[0] or env[1:5] != b"ERV1":
        raise ValueError("Environment framing")
    body = env[1:113]
    verify_signature(bytes.fromhex(info["public"]), body, env[113:])
    if (
        body[4:20].hex() != info["boot"]
        or body[20:52].hex() != context
        or body[52:60].hex() != info["factory_id"]
        or body[60:68].hex() != info["build_id"]
        or int.from_bytes(body[68:72], "little") != session
        or body[72:88] != nonce
    ):
        raise ValueError("Environment identity/freshness")
    return dict(
        challenge=nonce.hex(),
        tick_begin=int.from_bytes(body[88:92], "little"),
        vbat_raw=body[92],
        temperature_raw=body[93],
        otp_voltage_reference=body[94],
        otp_temperature_reference=body[95],
        tick_end=int.from_bytes(body[96:100], "little"),
        temperature_millicelsius=struct.unpack_from("<i", body, 100)[0],
        voltage_microvolts=int.from_bytes(body[104:108], "little"),
        flags=int.from_bytes(body[108:112], "little"),
        conversion_complete=bool(int.from_bytes(body[108:112], "little") & 1),
        scope=(
            "ADC sampling omitted to avoid supply changes while awaiting follow-up packets."
            if int.from_bytes(body[108:112], "little") & 8
            else "Bounded on-chip ADC sampling during the first retained STS reception, reported later with a fresh nonce. Cached factory references and SDK conversions. No independent temperature or voltage calibration."
        ),
    )
