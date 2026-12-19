"""Appraisal of a fixed laboratory PHY profile and conditional timing bounds.

A successful sanity check is not RF security qualification. Neither source
signatures nor the numerical functions create a receiver error guarantee.
"""

from fractions import Fraction as F
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ratio_bounds import constant_clock_error_upper

EXPECTED = {
    0x03: (1, 0),
    0x01: (1, 2),
    0x04: (1, 9),
    0x22: (1, 1),
    0x02: (1, 3),
    0x12: (1, 3),
    0x2E: (1, 11),
    0x27: (2, 1800),
    0x28: (6, 6618611909121),
    0x0D: (1, 1),
    0x2B: (8, 0),
    0x14: (1, 10),
    0x15: (1, 2),
    0x08: (2, 2400),
    0x09: (4, 200),
    0x1B: (1, 25),
    0x32: (2, 0),
    0x2C: (1, 0),
    0x13: (1, 0),
    0x2D: (1, 0),
    0x05: (1, 1),
    0x24: (1, 0),
    0x35: (1, 2),
}


def verify_receiver_capture(snapshot, allow_rf_test=False):
    """Check source-bound enforcement parameters and recorded MCU decisions.

    This establishes consistency of the logged predicate, never its RF security.
    The counters cover the running session. Captures contain a bounded prefix.
    """
    if (snapshot.get("rf_probe") or {}).get("test_build") and not allow_rf_test:
        raise ValueError("RF test firmware is excluded from distance-bound appraisal")
    gate = snapshot.get("receiver")
    if gate is None:
        return dict(profile="legacy, no enforced predicate recorded")
    if gate["expected_accumulation"] != 32 << snapshot["sts_length"]:
        raise ValueError("Receiver accumulation profile mismatch")
    seen = accepted = rejected = 0
    for e in snapshot["events"]:
        if e["kind"] not in (2, 6) or (e["length"] and not e["rx_flags"] & 2):
            continue
        seen += 1
        reason = 0
        if gate["profile"]:
            if e["length"] or e["rx_flags"] & 0x1E != 6:
                reason |= 2
            if e["quality"] <= 0 or e["sts_status"] or e["diagnostic_errors"] & 0xFF:
                reason |= 4
            if e["accumulation"] != gate["expected_accumulation"]:
                reason |= 8
            if e["first_path"] >= 511 * 64:
                reason |= 16
            if max(e["f1"], e["f2"], e["f3"]) <= 4 * gate["threshold"]:
                reason |= 32
            if max(e["f1"], e["f2"], e["f3"]) > 0x3FFFFF:
                reason |= 64
        if e["kind"] == 6:
            if not reason or e["diagnostic_errors"] >> 8 != reason:
                raise ValueError("Receiver rejection reason mismatch")
            rejected += 1
        else:
            if reason:
                raise ValueError("Accepted RX violates source-bound receiver predicate")
            accepted += 1
    if seen > gate["seen"] or accepted > gate["accepted"] or rejected > gate["rejected"]:
        raise ValueError("Receiver log exceeds signed counters")
    return dict(
        gate,
        captured_seen=seen,
        captured_accepted=accepted,
        captured_rejected=rejected,
        qualification="Predicate consistency checked, RF attack bounds unqualified",
    )


def validate_configuration(data, role, handle):
    if role not in (0, 1):
        raise ValueError("Unknown radio role")
    if len(data) < 11:
        raise ValueError("Missing configuration")
    n = int.from_bytes(data[:2], "little")
    packet = data[2:]
    if (
        n != len(packet)
        or packet[:3] != b"\x21\x03\0"
        or packet[3] != n - 4
        or int.from_bytes(packet[4:8], "little") != handle
    ):
        raise ValueError("Configuration command framing/handle")
    fields = {}
    pos = 9
    for _ in range(packet[8]):
        if pos + 2 > n:
            raise ValueError("Truncated configuration TLV")
        tag, size = packet[pos : pos + 2]
        pos += 2
        if tag in fields or pos + size > n:
            raise ValueError("Duplicate or truncated configuration")
        fields[tag] = packet[pos : pos + size]
        pos += size
    expected = dict(EXPECTED)
    expected.update({0: (1, 1 - role), 0x11: (1, 1 - role), 0x06: (2, role), 0x07: (2, 1 - role)})
    if set(fields) != set(expected) | {0x45}:
        raise ValueError("Unexpected PHY parameters")
    if len(fields[0x45]) != 16:
        raise ValueError("Wrong placeholder key size")
    for tag, (size, value) in expected.items():
        if len(fields[tag]) != size or int.from_bytes(fields[tag], "little") != value:
            raise ValueError("PHY parameter mismatch " + hex(tag))
    return dict(
        channel=9,
        frame="SP3",
        sts_symbols=128,
        mode="provisioned DS-TWR",
        key_scope="Host value replaced by endpoint-derived key under accepted firmware",
        rf_qualification="pending",
    )


def conditional_upper_mm(intervals, ppm, allowance_ps, model="independent"):
    if (
        type(ppm) is not int
        or not 0 <= ppm <= 10000
        or type(allowance_ps) is not int
        or not 0 <= allowance_ps <= 10**9
    ):
        raise ValueError("Unsupported clock/error allowance")
    if set(intervals) != {"round_a", "round_b", "reply_a", "reply_b"} or any(
        type(x) is not int or x <= 0 for x in intervals.values()
    ):
        raise ValueError("Positive exact radio intervals required")
    tick_ps = F(10**12, 63897600000)
    low = F(1000000 - ppm, 1000000)
    high = F(1000000 + ppm, 1000000)
    ra, rb, da, db = [intervals[k] * tick_ps for k in ["round_a", "round_b", "reply_a", "reply_b"]]
    if model == "independent":
        # Monotonic product-over-sum with independent duration enclosures.
        from ratio_bounds import estimate

        t = estimate(
            ra / low + allowance_ps,
            rb / low + allowance_ps,
            max(F(0), da / high - allowance_ps),
            max(F(0), db / high - allowance_ps),
        )
    elif model == "constant":
        t = constant_clock_error_upper(ra, rb, da, db, low, high, allowance_ps)
    else:
        raise ValueError("Unknown clock model")
    millimetres = t * F(299792458000, 10**12)
    return -(-millimetres.numerator // millimetres.denominator)
