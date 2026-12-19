#!/usr/bin/env python3
"""Decode source-signed receiver configuration and clock diagnostics.

These records identify an experimental receiver. They supply no calibrated RF
advance allowance, absolute clock reference or physical ground truth.
"""

import hashlib
import struct
from client import verify_signature

REGISTERS = {
    0x10: "SYS_CFG",
    0x10014: "CHAN_CTRL",
    0x20000: "STS_CFG0",
    0xE0012: "STS_CONFIG_LO",
    0xE0016: "STS_CONFIG_HI",
    0xE0000: "CIA_CONF",
    0x30018: "DGC_CFG",
    0x3001C: "DGC_CFG0",
    0x30020: "DGC_CFG1",
    0x30038: "DGC_LUT_0",
    0x3003C: "DGC_LUT_1",
    0x30040: "DGC_LUT_2",
    0x30044: "DGC_LUT_3",
    0x30048: "DGC_LUT_4",
    0x3004C: "DGC_LUT_5",
    0x30050: "DGC_LUT_6",
    0x60000: "DTUNE0",
    0x6000C: "DTUNE3",
    0xE000C: "IP_CONFIG_LO",
    0x1000C: "TX_POWER",
    0x90000: "PLL_CFG",
    0x90014: "XTAL",
    0x70018: "TX_CTRL_LO",
    0x7001C: "TX_CTRL_HI",
}
SAMPLE = struct.Struct("<IIihBBQ")


def decode_qualification(raw, data, info, challenge, context, session):
    if len(raw) != 209 or raw[0] or raw[1:5] != b"ERQ1":
        raise ValueError("Qualification manifest framing")
    body = raw[1:145]
    verify_signature(bytes.fromhex(info["public"]), body, raw[145:])
    if body[4:20].hex() != info["boot"] or body[20:52].hex() != context or body[72:88] != challenge:
        raise ValueError("Qualification boot, context or challenge mismatch")
    if (
        body[52:60].hex() != info["factory_id"]
        or body[60:68].hex() != info["build_id"]
        or int.from_bytes(body[68:72], "little") != session
    ):
        raise ValueError("Qualification source/session mismatch")
    profile, sts = body[88:90]
    threshold, seen, kept, discarded = struct.unpack_from("<4I", body, 92)
    nr, ns = struct.unpack_from("<HH", body, 108)
    if (
        body[90:92] != b"\0\0"
        or profile not in (0, 1)
        or sts > 2
        or threshold > 1048576
        or (not profile and threshold)
    ):
        raise ValueError("Qualification receiver profile")
    if (
        nr != len(REGISTERS)
        or ns != SAMPLE.size
        or kept > 32
        or seen != kept + discarded
        or len(data) != nr * 8 + kept * ns
    ):
        raise ValueError("Qualification dimensions/counters")
    if hashlib.sha256(data).digest() != body[112:144]:
        raise ValueError("Qualification data digest mismatch")
    regs = {}
    for offset in range(0, nr * 8, 8):
        address, value = struct.unpack_from("<II", data, offset)
        if not kept:
            if address or value:
                raise ValueError("Uninitialised register table contains data")
            continue
        if address not in REGISTERS or REGISTERS[address] in regs:
            raise ValueError("Unexpected or duplicate receiver register")
        regs[REGISTERS[address]] = value
    samples = []
    for i in range(kept):
        seq, tick, carrier, clock, dgc, rejected, ts = SAMPLE.unpack_from(data, nr * 8 + i * ns)
        if seq != i + 1 or dgc > 7 or rejected > 1 or ts >= 1 << 40:
            raise ValueError("Qualification sample fields")
        samples.append(
            dict(
                observation=seq,
                tick_ms=tick,
                carrier_integrator_raw=carrier,
                clock_offset_raw=clock,
                relative_clock_estimate_ppm=clock * 1e6 / (1 << 26),
                dgc_decision=dgc,
                rejected=bool(rejected),
                sts_timestamp=ts,
            )
        )
    # The table is populated on the first STS reception, never at idle reset.
    if kept:
        if regs["STS_CFG0"] & 0xFF != (4 << sts) - 1:
            raise ValueError("STS register disagrees with signed setup")
        if (regs["SYS_CFG"] >> 12) & 3 != 3:
            raise ValueError("Receiver was not in SP3 mode")
        if regs["CHAN_CTRL"] & 1 != 1:
            raise ValueError("Receiver was not on channel 9")
    return dict(
        signature_verified=True,
        boot=info["boot"],
        context=context,
        session=session,
        factory_id=info["factory_id"],
        build_id=info["build_id"],
        receiver_profile=profile,
        threshold=threshold,
        sts_length=sts,
        seen=seen,
        kept=kept,
        discarded=discarded,
        registers=regs,
        samples=samples,
        scope="First-STS configuration and bounded per-reception diagnostics. RF-derived clock estimates are not an absolute or attack-resistant clock reference.",
    )
