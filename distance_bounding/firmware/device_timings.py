"""Authenticate MCU elapsed ticks and separately labelled CPU-cycle diagnostics."""

import hashlib
import struct
from client import verify_signature

KINDS = {
    1: "RX callback capture and gate",
    2: "Capture manifest preparation and signing",
    3: "Witness observation preparation and signing",
    4: "Responder receipt verification and signing",
    5: "Authorised pair setup and key derivation",
    6: "Last accepted RX callback to capture seal",
    7: "Last accepted RX callback to observation",
    8: "RX timestamp registers and header",
    9: "RX diagnostics registers",
    10: "STS acceptance predicate",
    11: "RX qualification capture",
    12: "RX evidence append",
}
RECORD = struct.Struct("<IHHIIIIII")


def decode_timings(raw, records, info, challenge, context, snapshot):
    if len(raw) != 233 or raw[0] or raw[1:5] != b"ERL1":
        raise ValueError("Timing manifest dimensions or status")
    body = raw[1:-64]
    verify_signature(bytes.fromhex(info["public"]), body, raw[-64:])
    if (
        body[4:20] != bytes.fromhex(info["boot"])
        or body[20:52] != bytes.fromhex(context)
        or body[52:60] != bytes.fromhex(info["factory_id"])
        or body[60:68] != bytes.fromhex(info["build_id"])
        or body[68:84] != challenge
    ):
        raise ValueError("Timing manifest identity or fresh context differs")
    count, size, tick_hz, cpu_hz, dropped, enabled = struct.unpack_from("<HHIIII", body, 84)
    if count > 128 or size != RECORD.size or len(records) != count * size:
        raise ValueError("Timing record dimensions")
    if not 1 <= tick_hz <= 1000000 or not 1 <= cpu_hz <= 500000000 or enabled not in (0, 1):
        raise ValueError("Unrecognised device clock declaration")
    if hashlib.sha256(snapshot[1:-64]).digest() != body[104:136]:
        raise ValueError("Timing manifest refers to another source capture")
    if hashlib.sha256(records).digest() != body[136:168]:
        raise ValueError("Timing record digest differs")
    result = []
    for index in range(count):
        sequence, kind, flags, a, b, ac, bc, event_sequence, reference = RECORD.unpack_from(
            records, index * size
        )
        if sequence != index + 1 or kind not in KINDS or flags not in (0, 1):
            raise ValueError("Timing sequence or record tag")
        ticks = (b - a) & 0xFFFFFFFF
        if ticks >= 0x80000000:
            raise ValueError("Ambiguous elapsed tick interval")
        cycles = (bc - ac) & 0xFFFFFFFF
        result.append(
            dict(
                sequence=sequence,
                kind=kind,
                component=KINDS[kind],
                start_tick=a,
                end_tick=b,
                elapsed_ticks=ticks,
                reported_elapsed_ms=1000 * ticks / tick_hz,
                elapsed_cycles_mod32=cycles,
                cycle_counter_enabled=bool(flags),
                nominal_active_cycle_us=(
                    cycles * 1e6 / cpu_hz if flags and ticks / tick_hz < 60 else None
                ),
                radio_event_sequence=event_sequence,
                reference_prefix_u32=reference,
                scope=(
                    "Includes external laboratory waiting between acquisition and command."
                    if kind in (6, 7)
                    else "Device-local instrumented operation before response transmission."
                ),
            )
        )
    return dict(
        signature_verified=True,
        boot=info["boot"],
        context=context,
        factory_id=info["factory_id"],
        build_id=info["build_id"],
        tick_hz=tick_hz,
        cpu_hz=cpu_hz,
        dropped=dropped,
        records=result,
        capture_manifest_sha256=body[104:136].hex(),
        timer_scope="RTOS-reported elapsed ticks with nominal resolution 1000/tick_hz ms. "
        "DWT cycles are a separate nominal CPU-clock diagnostic. No independent clock calibration.",
    )
