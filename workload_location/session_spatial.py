"""Exact spatial and time contracts for the conditional laboratory profile.

References and error allowances are explicit assumptions. No probability is
assigned to unqualified RF security, calibration or coordinate accuracy.
"""

from fractions import Fraction as Q
import math
from pathlib import Path
import sys

try:
    from ratio_bounds import estimate, constant_clock_error_upper, correlated_clock_error_upper
    from containment_certificate import (
        enclosure,
        uniform_certificate as uniform_certificate,
        verify_containment,
    )
except ModuleNotFoundError:
    sys.path.append(str(Path(__file__).resolve().parent.parent / "distance_bounding"))
    from ratio_bounds import estimate, constant_clock_error_upper, correlated_clock_error_upper
    from containment_certificate import (
        enclosure,
        uniform_certificate as uniform_certificate,
        verify_containment,
    )
from comet_finality import require

TICK_PS = Q(10**12, 63897600000)
C_MM_PS = Q(299792458000, 10**12)


def ceilq(x):
    x = Q(x)
    return -(-x.numerator // x.denominator)


def bound_mm(intervals, contract):
    require(set(intervals) == {"round_a", "round_b", "reply_a", "reply_b"}, "Radio interval fields")
    require(
        all(type(v) is int and v > 0 for v in intervals.values()), "Positive exact radio intervals"
    )
    ppm, ppb, error = [
        contract[k]
        for k in (
            "absolute_rate_ppm",
            "within_exchange_variation_ppb",
            "interval_marker_allowance_ps",
        )
    ]
    require(
        all(type(v) is int and v >= 0 for v in (ppm, ppb, error))
        and ppm <= 10000
        and ppb <= 10000000
        and error <= 10**9,
        "Clock/error budget",
    )
    low, high = Q(10**6 - ppm, 10**6), Q(10**6 + ppm, 10**6)
    ra, rb, da, db = [intervals[k] * TICK_PS for k in ("round_a", "round_b", "reply_a", "reply_b")]
    model = contract["clock_model"]
    if model == "independent":
        tof = estimate(
            ra / low + error,
            rb / low + error,
            max(Q(0), da / high - error),
            max(Q(0), db / high - error),
        )
    elif model == "constant":
        tof = constant_clock_error_upper(ra, rb, da, db, low, high, error)
    elif model == "bounded-variation":
        tof = correlated_clock_error_upper(ra, rb, da, db, low, high, error, Q(ppb, 10**9))
    else:
        raise ValueError("Unknown clock contract")
    return ceilq(tof * C_MM_PS)


def map_time(mapping, lo, hi):
    """Outward reference-time interval from accepted runtime-origin brackets."""
    require(type(lo) is int and type(hi) is int and lo <= hi, "Runtime interval")
    origin = mapping["runtime_origin_ns"]
    rate = Q(mapping["maximum_relative_rate_ppb"], 10**9)
    require(0 <= rate < Q(1), "Clock-map rate uncertainty")
    offsets = [Q(t - origin) * r for t in (lo, hi) for r in (1 - rate, 1 + rate)]
    return [
        mapping["reference_low_ns"] + math.floor(min(offsets)),
        mapping["reference_high_ns"] + ceilq(max(offsets)),
    ]


def clock_map(prepared, send_ns, receipt_ns, uncertainty_ns, rate_ppb):
    require(send_ns <= receipt_ns and uncertainty_ns >= 0, "Opening clock custody bracket")
    return dict(
        schema="era.runtime-reference-map.v1",
        runtime_origin_ns=prepared["body"]["guest_monotonic_ns"],
        reference_low_ns=send_ns - uncertainty_ns,
        reference_high_ns=receipt_ns + uncertainty_ns,
        maximum_relative_rate_ppb=rate_ppb,
        reference_domain="appraiser-unix-nanoseconds",
        status="accepted laboratory time and recorder contract",
    )


def nominal_mm(intervals):
    return ceilq(
        estimate(*[intervals[k] * TICK_PS for k in ("round_a", "round_b", "reply_a", "reply_b")])
        * C_MM_PS
    )


def constraints(radio, progress, profile):
    contract = profile["spatial_contract"]
    order = profile["witness_order"]
    require(len(radio["steps"]) == 4 and len(progress) == 8, "Incomplete spatial observations")
    out = []
    for i, step in enumerate(radio["steps"]):
        witness = step["witness"]
        require(
            witness == order[i] and step["outcome"] == 0 and step["source_handles_verified"],
            "Spatial source identity or closure",
        )
        lo = progress[2 * i]["body"]["guest_monotonic_ns"]
        hi = progress[2 * i + 1]["body"]["guest_monotonic_ns"]
        require(lo <= hi, "Inverted observation bracket")
        candidates = []
        for sample in step["qualified_inputs"]:
            if any(
                d["status"] or d["errors"] or d["quality"] <= 0
                for d in sample["receiver_diagnostics"]
            ):
                continue
            require(
                not any(sample["hardware_tx_delays"]) and not any(sample["hardware_rx_delays"]),
                "Unaccepted radio marker adjustment",
            )
            delays = contract["software_antenna_delays"]
            require(
                sample["software_delays"]
                == [delays[witness], delays[witness], delays[profile["responder"]]],
                "Unaccepted software antenna-delay profile",
            )
            candidates.append(
                (
                    bound_mm(sample["intervals_ticks"], contract),
                    sample["witness_sequence"],
                    sample["responder_sequence"],
                )
            )
        require(candidates, "No accepted interval tuple")
        b, wa, rb = min(candidates)
        out.append(
            dict(
                witness=witness,
                base_upper_mm=b,
                observation_runtime_ns=[lo, hi],
                anchor_mm=profile["anchors_mm"][witness],
                anchor_uncertainty_mm=contract["anchor_uncertainty_mm"],
                witness_sequence=wa,
                responder_sequence=rb,
            )
        )
    return out


def geometric(records, interval, profile, certificate):
    contract = profile["spatial_contract"]
    lo, hi = interval
    require(lo <= hi, "Coverage interval order")
    speed = contract["maximum_speed_mm_s"]
    delta = contract["attachment_radius_mm"]
    require(
        type(speed) is int and speed >= 0 and type(delta) is int and delta >= 0,
        "Motion and attachment bounds",
    )
    bounds = []
    max_age = 0
    for r in records:
        a, b = r["observation_runtime_ns"]
        elapsed = max(abs(lo - a), abs(lo - b), abs(hi - a), abs(hi - b))
        age = (
            ceilq(Q(elapsed) * (1 + Q(profile["policy"]["maximum_relative_rate_ppb"], 10**9)))
            + 2 * profile["policy"]["runtime_clock_uncertainty_ns"]
        )
        max_age = max(max_age, age)
        bounds.append(
            r["base_upper_mm"] + r["anchor_uncertainty_mm"] + ceilq(Q(speed * age, 10**9))
        )
    anchors = [r["anchor_mm"] for r in records]
    weights = certificate["weights"][0]
    centre, r2 = enclosure(anchors, bounds, weights, tuple(range(4)))
    feasible = certificate["nonempty_point"]
    nonempty = (
        len(feasible) == 3
        and all(type(x) is int for x in feasible)
        and all(
            sum((x - y) ** 2 for x, y in zip(feasible, p)) <= b * b for p, b in zip(anchors, bounds)
        )
    )
    inside = verify_containment(anchors, bounds, profile["zone_mm"], delta, certificate)
    # Enclose R expanded by attachment delta in a conservative integer-radius ball.
    radius = math.isqrt(max(0, ceilq(r2)))
    if Q(radius * radius) < r2:
        radius += 1
    expanded = radius + delta
    distance2 = sum(
        max(Q(a) - c, Q(0), c - Q(b)) ** 2 for c, (a, b) in zip(centre, profile["zone_mm"])
    )
    outside = nonempty and r2 >= 0 and distance2 > expanded * expanded
    status = "supported" if inside else ("contradicted" if outside else "inconclusive")
    return dict(
        finding=status,
        nonempty_certificate_valid=nonempty,
        bounds_mm=bounds,
        maximum_observation_age_ns=max_age,
        interval_runtime_ns=interval,
        outer_centre_mm=[dict(numerator=c.numerator, denominator=c.denominator) for c in centre],
        outer_radius_squared_mm=dict(numerator=r2.numerator, denominator=r2.denominator),
        processor_enclosure_radius_upper_mm=expanded,
        inside_certificate_valid=inside,
        disjoint_from_zone_certificate_valid=outside,
        zone_id=profile["zone_id"],
        contract_scope="Conditional on the fixed, explicitly assumed laboratory RF, geometry, attachment and time contracts",
    )


def permit(records, hardware_time, after_time, profile, certificate):
    p = profile["policy"]
    age_limit = p["maximum_observation_age_ns"]
    rate = 1 + Q(p["maximum_relative_rate_ppb"], 10**9)
    unc = 2 * p["runtime_clock_uncertainty_ns"]
    end = min(
        hardware_time + math.floor(Q(p["maximum_hardware_age_ns"] - unc) / rate),
        min(
            r["observation_runtime_ns"][0] + math.floor(Q(age_limit - unc) / rate) for r in records
        ),
    )
    if end < after_time:
        return 0
    # Motion expansion and fixed weights yield a monotone sufficient horizon.
    low, high = after_time, end
    if geometric(records, [after_time, after_time], profile, certificate)["finding"] != "supported":
        return 0
    while low < high:
        mid = (low + high + 1) // 2
        geometry = geometric(records, [after_time, mid], profile, certificate)
        if (
            geometry["finding"] == "supported"
            and geometry["maximum_observation_age_ns"] <= age_limit
        ):
            low = mid
        else:
            high = mid - 1
    return low
