#!/usr/bin/env python3
"""Audit retained radio times and conditional sensitivity in nanoseconds.

The inputs are reduced numerical exports. This analysis does not verify
the original signed histories. Nominal timestamp resolution, observed variation
and assumed security margins retain separate meanings throughout this report.
"""

import argparse
from collections import defaultdict
import csv
from fractions import Fraction as Q
import hashlib
import json
import math
import os
from pathlib import Path
from statistics import median

PAPER = Path(__file__).resolve().parents[1]
HZ = 63_897_600_000
C = 299_792_458
TICK_NS = Q(10**9, HZ)
M_PER_NS = Q(C, 10**9)
INTERVALS = ("round_a", "round_b", "reply_a", "reply_b")
MARKERS = {
    "A poll TX": (-1, 0, 0, 0),
    "B poll RX": (0, 0, 0, -1),
    "B response TX": (0, -1, 0, 1),
    "A response RX": (1, 0, -1, 0),
    "A final TX": (0, 0, 1, 0),
    "B final RX": (0, 1, 0, 0),
}


def ratio(values):
    a, b, c, d = map(Q, values)
    if min(a, b) <= 0 or min(c, d) < 0 or a * b < c * d:
        raise ValueError("Inconsistent elapsed intervals")
    return (a * b - c * d) / (a + b + c + d)


def perturbed(values, marker, delta_ns):
    return [v + k * Q(delta_ns) for v, k in zip(values, MARKERS[marker])]


def ceiling(values, ppm, marker_ns, variation_ppb=0, independent=False):
    """Same interval-error convention as Appendix C and ratio_bounds.py."""
    lo, hi = 1 - Q(ppm, 10**6), 1 + Q(ppm, 10**6)
    nu, error = Q(variation_ppb, 10**9), Q(marker_ns)
    if independent:
        a, b, c, d = values
        return ratio(
            (a / lo + error, b / lo + error, max(Q(0), c / hi - error), max(Q(0), d / hi - error))
        )
    additive = (hi + nu) * error
    duration = max((v + additive) / (lo - nu) for v in values)
    discrepancy = nu * duration + additive
    a, b, c, d = values
    return (
        ratio(
            (
                a + discrepancy,
                b + discrepancy,
                max(Q(0), c - discrepancy),
                max(Q(0), d - discrepancy),
            )
        )
        / lo
    )


def quantile(values, p):
    values = sorted(values)
    j = (len(values) - 1) * p
    lo, hi = math.floor(j), math.ceil(j)
    return values[lo] + (values[hi] - values[lo]) * (j - lo)


def stats(values):
    values = list(values)
    if not values:
        return {"n": 0}
    return dict(
        n=len(values),
        minimum=min(values),
        median=median(values),
        p05=quantile(values, 0.05),
        p90=quantile(values, 0.90),
        p95=quantile(values, 0.95),
        maximum=max(values),
    )


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def checks():
    # Independently constructed stationary propagation and unequal replies.
    flight, da, db = Q(6), Q(1_999_500), Q(2_000_500)
    intervals = [2 * flight + db, 2 * flight + da, da, db]
    assert ratio(intervals) == flight
    a, b = 1 + Q(20, 10**6), 1 - Q(10, 10**6)
    measured = [a * intervals[0], b * intervals[1], a * da, b * db]
    assert ratio(measured) == flight * 2 * a * b / (a + b)
    assert ceiling(measured, 40, 0) >= flight
    # Recover the four intervals from six independently written event times.
    # Endpoint B has an arbitrary additive epoch offset of 17,000 ns.
    events = {
        "A poll TX": Q(0),
        "B poll RX": flight + 17000,
        "B response TX": flight + 17000 + db,
        "A response RX": 2 * flight + db,
        "A final TX": 2 * flight + db + da,
        "B final RX": 3 * flight + db + da + 17000,
    }

    def from_events(e):
        return [
            e["A response RX"] - e["A poll TX"],
            e["B final RX"] - e["B response TX"],
            e["A final TX"] - e["A response RX"],
            e["B response TX"] - e["B poll RX"],
        ]

    assert from_events(events) == intervals
    for marker in MARKERS:
        changed = dict(events)
        changed[marker] += 1
        assert from_events(changed) == perturbed(intervals, marker, 1)
    # Moving all three timestamps on one endpoint together changes no interval.
    for names in [
        ("A poll TX", "A response RX", "A final TX"),
        ("B poll RX", "B response TX", "B final RX"),
    ]:
        moved = intervals[:]
        for name in names:
            moved = perturbed(moved, name, 100)
        assert moved == intervals
    for ppm in [0, 10, 40]:
        assert ceiling(intervals, ppm, 0) == flight / (1 - Q(ppm, 10**6))
        assert ceiling(intervals, ppm, 1) > ceiling(intervals, ppm, Q(1, 10))
    try:
        ratio([1, 1, 2, 2])
    except ValueError:
        pass
    else:
        raise AssertionError("Invalid radio intervals accepted")


def analyse(production, diagnostics, endpoints, receivers):
    exchanges, groups = [], defaultdict(list)
    for row in production["exchanges"]:
        iv = [Q(row["intervals_ticks"][k]) * TICK_NS for k in INTERVALS]
        tof = ratio(iv)
        assert math.isclose(float(tof), row["nominal_tof_ns"], abs_tol=1e-12)
        assert math.isclose(float(tof * M_PER_NS), row["aligned_nominal_m"], abs_tol=1e-12)
        assert abs(float(tof * M_PER_NS) - row["vendor_m"]) < 0.01
        slopes = {}
        for marker in MARKERS:
            slopes[marker] = float((ratio(perturbed(iv, marker, 1)) - tof) * M_PER_NS * 1000)
        x = dict(
            source=row["source"],
            pair=row["pair"],
            round=row["round"],
            sequence=row["sequence"],
            peer_sequence=row["peer_sequence"],
            intervals_ticks=row["intervals_ticks"],
            intervals_ns={k: float(v) for k, v in zip(INTERVALS, iv)},
            tof_ns=float(tof),
            nominal_distance_m=float(tof * M_PER_NS),
            vendor_difference_mm=1000 * (row["vendor_m"] - float(tof * M_PER_NS)),
            driver_delay_ns=[float(v * TICK_NS) for v in row["software_delays"]],
            marker_plus_1ns_change_mm=slopes,
        )
        exchanges.append(x)
        groups[row["pair"][0]].append(x)
    summaries = []
    acquisition_rows = []
    for board, rows in sorted(groups.items()):
        by_source = defaultdict(list)
        for row in rows:
            by_source[row["source"]].append(row["tof_ns"])
        for source, values in sorted(by_source.items()):
            acquisition_rows.append(dict(witness=board, source=source, **stats(values)))
        summaries.append(
            dict(
                witness=board,
                exchanges=len(rows),
                acquisitions=len(by_source),
                tof_ns=stats(r["tof_ns"] for r in rows),
                acquisition_median_ns=stats(median(v) for v in by_source.values()),
                within_acquisition_absolute_residual_ns=stats(
                    abs(v - median(values)) for values in by_source.values() for v in values
                ),
            )
        )
    sample = exchanges[0]
    iv = [Q(sample["intervals_ticks"][k]) * TICK_NS for k in INTERVALS]
    profiles = []
    for name, nu, independent in [
        ("Constant endpoint rates", 0, False),
        ("100 ppb intra-exchange variation", 100, False),
        ("Independent interval rates", 0, True),
    ]:
        for epsilon in [Q(0), Q(1, 10), Q(1), Q(5)]:
            upper = ceiling(iv, 40, epsilon, nu, independent)
            profiles.append(
                dict(
                    clock_model=name,
                    rate_envelope_ppm=40,
                    variation_ppb=nu,
                    interval_marker_allowance_ns=float(epsilon),
                    conditional_upper_ns=float(upper),
                    conditional_upper_m=float(upper * M_PER_NS),
                )
            )
    for row in diagnostics["exchanges"]:
        t = ratio([Q(row["intervals_ticks"][k]) * TICK_NS for k in INTERVALS])
        assert math.isclose(float(t * M_PER_NS), row["aligned_nominal_m"], abs_tol=1e-12)
    diagnostic_rows = [
        dict(
            cohort=r["cohort"],
            witness=r["witness"],
            board=r["board"],
            source=r["source"],
            retained_rx_events=r["recorded_sts_rx"],
            ipatov_minus_sts_ns=(
                float(Q(str(r["ipatov_minus_sts_ticks"])) * TICK_NS)
                if r["ipatov_minus_sts_ticks"] is not None
                else None
            ),
        )
        for r in diagnostics["endpoint_diagnostics"]
    ]
    shifts = [
        dict(
            witness=r["witness"],
            cycle=r["cycle"],
            gpu_minus_idle_ns=r["gpu_minus_idle_mm"] / float(M_PER_NS * 1000),
        )
        for r in diagnostics["fixed_shifts"]
    ]
    callbacks = stats(
        r["nominal_active_cycle_us"] * 1000
        for t in endpoints["device_trials"]
        for r in t["records"]
        if r["kind"] == 1 and r["nominal_active_cycle_us"] is not None
    )
    assert len(receivers["exchanges"]) == len(exchanges) + len(diagnostics["exchanges"]) == 316
    receiver_clock_counts = {
        cohort: sum(
            r["responder_poll_final_clock_change_ppb"] is not None
            for r in receivers["exchanges"]
            if r["cohort"] == cohort
        )
        for cohort in ["production", "fixed-role", "cir-load"]
    }
    return dict(
        schema="era.radio-nanoseconds.v1",
        scope="Descriptive timing audit and conditional numerical sensitivity. No new hardware experiment, independent clock calibration, absolute ranging accuracy or adversarial receiver bound.",
        constants=dict(
            ticks_per_second=HZ,
            timestamp_unit_ps=float(TICK_NS * 1000),
            one_way_distance_per_timestamp_unit_mm=float(TICK_NS * M_PER_NS * 1000),
            cir_nominal_bin_ns=float(64 * TICK_NS),
            nominal_64MHz_cpu_cycle_ns=15.625,
            c_m_per_ns=float(M_PER_NS),
        ),
        production_counts=dict(
            exchanges=len(exchanges),
            four_witness_rounds=len(production["source_manifests"]),
            pair_acquisitions=len(acquisition_rows),
            parent_sessions=1,
            source_session=production["source_session"],
            scope="Ordinary-firmware radio rounds. This history later failed closing and is separate from the two optimized renewals.",
        ),
        production_links=summaries,
        acquisitions=acquisition_rows,
        exchanges=exchanges,
        example=dict(
            source=sample["source"],
            pair=sample["pair"],
            intervals_ns=sample["intervals_ns"],
            tof_ns=sample["tof_ns"],
            nominal_distance_m=sample["nominal_distance_m"],
            driver_delay_ns=sample["driver_delay_ns"],
            marker_plus_1ns_change_mm=sample["marker_plus_1ns_change_mm"],
        ),
        conditional_profiles=profiles,
        diagnostic_counts=diagnostics["counts"],
        diagnostic_markers=diagnostic_rows,
        fixed_role_condition_shifts=shifts,
        receiver_clock_counts=receiver_clock_counts,
        receiver_clock_estimate_quantum_ppb=receivers["clock_estimate_quantum_ppb"],
        receiver_clock_change_ppb=receivers["absolute_responder_poll_final_clock_change_ppb"],
        receiver_callback_nominal_ns=callbacks,
        required_one_way_tof_error_budget_ns={
            str(mm) + "mm": float(Q(mm, 1000) / M_PER_NS) for mm in [10, 50, 100, 300, 1000]
        },
        interpretation=dict(
            resolution="Nominal representation unit. The DS-TWR quotient is fractional and this is no achieved ranging-error guarantee.",
            variation="Quantiles describe dependent records and acquisitions on one fixed installation. Spread is not absolute error or a security margin.",
            markers="Each 1 ns perturbation changes one hardware event, with its two adjacent elapsed intervals updated together. Hypothetical numerical sensitivity.",
            profiles="Assumed rate and interval-marker error contracts on one retained exchange. No fitted oscillator or receiver guarantee.",
            diagnostics="Acquisition medians of retained Ipatov minus STS timestamps. Different receive-marker paths and cohorts. Their disagreement does not identify absolute error.",
            cir="Vendor nominal bin spacing and firmware Q6 first-path representation allow an excess-delay display. The zero is the reported first path, not an independently measured physical arrival.",
            callback="Separate diagnostic firmware and nominal CPU rate. Callback instrumentation begins after reception and excludes IRQ entry.",
        ),
    )


def render(data, diagnostic, output):
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.lines import Line2D

    palette = json.loads((PAPER / "data/palette.json").read_text())
    teal = palette["base"]["researchteal"]["hex"]
    dark = palette["derived"]["teal_dark"]["hex"]
    grey = palette["base"]["researchgrey"]["hex"]
    ink = palette["derived"]["grey_dark"]["hex"]
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 9,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.edgecolor": grey,
            "text.color": ink,
            "axes.labelcolor": ink,
            "xtick.color": grey,
            "ytick.color": grey,
            "pdf.fonttype": 42,
            "svg.fonttype": "none",
            "svg.hashsalt": "era-radio-nanoseconds",
            "figure.facecolor": "white",
            "savefig.facecolor": "white",
        }
    )
    outputs = {}

    def save(fig, stem):
        for ext in ["pdf", "svg", "png"]:
            path = output / f"{stem}.{ext}"
            metadata = (
                {"CreationDate": None, "ModDate": None}
                if ext == "pdf"
                else {"Date": None}
                if ext == "svg"
                else None
            )
            fig.savefig(path, dpi=220, bbox_inches="tight", pad_inches=0.10, metadata=metadata)
            if ext == "svg":
                path.write_text(
                    "\n".join(line.rstrip() for line in path.read_text().splitlines()) + "\n"
                )
            outputs[path.name] = digest(path)
        plt.close(fig)

    # Keep all exchanges and round medians, with distance and time on linked axes.
    fig, axes = plt.subplots(1, 2, figsize=(9.6, 3.65), gridspec_kw={"width_ratios": [1.35, 1]})
    colors = [grey, teal, dark, "#89939D"]
    shapes = ["o", "D", "s", "^"]
    speed = data["constants"]["c_m_per_ns"]
    for i, (board, color, shape) in enumerate(zip(["B01", "B03", "B04", "B05"], colors, shapes)):
        rows = sorted(
            [r for r in data["acquisitions"] if r["witness"] == board], key=lambda r: r["source"]
        )
        medians = []
        for j, acq in enumerate(rows):
            values = [
                r["nominal_distance_m"]
                for r in data["exchanges"]
                if r["source"] == acq["source"] and r["pair"][0] == board
            ]
            jitter = [(k - (len(values) - 1) / 2) * 0.028 for k in range(len(values))]
            axes[0].scatter(
                [j + 1 + (i - 1.5) * 0.14 + x for x in jitter],
                values,
                s=13,
                marker=shape,
                color=color,
                alpha=0.42,
                linewidth=0,
            )
            medians.append(acq["median"] * speed)
        axes[0].plot(
            [j + 1 + (i - 1.5) * 0.14 for j in range(len(rows))],
            medians,
            color=color,
            marker=shape,
            ms=4,
            lw=1.1,
            label=board,
        )
    axes[0].set(
        xlabel="Measurement round",
        ylabel="Estimated antenna distance (m)",
        xticks=range(1, 7),
        ylim=(1.51, 2.60),
        yticks=[1.6, 1.8, 2.0, 2.2, 2.4, 2.6],
    )
    time_axis = axes[0].secondary_yaxis(
        "right", functions=(lambda d: d / speed, lambda t: t * speed)
    )
    time_axis.set_ylabel("Radio travel time (ns)", fontsize=9)
    time_axis.set_yticks([5.5, 6, 6.5, 7, 7.5, 8, 8.5])
    time_axis.tick_params(labelsize=8)
    time_axis.spines["right"].set_color(grey)
    axes[0].grid(axis="y", color="#E4E7EB", lw=0.6)
    axes[0].legend(
        frameon=False, ncol=4, loc="upper center", bbox_to_anchor=(0.5, 1.14), fontsize=8
    )
    labels = [
        "Witness sends poll",
        "Server radio receives poll",
        "Server radio sends reply",
        "Witness receives reply",
        "Witness sends final",
        "Server radio receives final",
    ]
    changes = data["example"]["marker_plus_1ns_change_mm"]
    values = [changes[key] / 10 for key in MARKERS]
    axes[1].barh(range(6), values, color=[grey, teal, grey, teal, grey, teal], height=0.6)
    axes[1].set(
        yticks=range(6),
        yticklabels=labels,
        xlabel="Effect of +1 ns on distance (cm)",
        xlim=(-19, 19),
        xticks=[-15, 0, 15],
    )
    axes[1].tick_params(axis="y", labelsize=8.5)
    axes[1].invert_yaxis()
    axes[1].axvline(0, color=grey, lw=0.7)
    for i, value in enumerate(values):
        axes[1].text(
            value + 0.6,
            i,
            f"{value:+.1f}",
            va="center",
            ha="left",
            fontsize=8.5,
            color=ink if value > 0 else "white",
        )
    fig.subplots_adjust(wspace=0.98, left=0.075, right=0.985, bottom=0.17, top=0.86)
    save(fig, "radio-flight-time-and-marker-sensitivity")
    # Highlight the first saved complete reception per link, with every other
    # waveform retained as context. Colours no longer imply a load comparison.
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.45), sharey=True)
    frames = {r["array_index"]: r for r in diagnostic["frames"]}
    for ax, board in zip(axes, ["B01", "B03"]):
        traces = [
            t for t in diagnostic["waveforms"] if frames[t["array_index"]]["witness"] == board
        ]
        chosen = min(
            (
                frames[t["array_index"]]
                for t in traces
                if frames[t["array_index"]]["complete_exchange"]
            ),
            key=lambda f: (f["source"], f["event_sequence"], f["array_index"]),
        )
        example_x = example_y = None
        for trace in traces:
            f = frames[trace["array_index"]]
            x = [
                (j - 40 + f["peak_bin"] - f["first_path_raw"] / 64)
                * data["constants"]["cir_nominal_bin_ns"]
                for j in range(101)
            ]
            highlighted = f["array_index"] == chosen["array_index"]
            ax.plot(
                x,
                trace["magnitude_db"],
                color=teal if highlighted else grey,
                alpha=1 if highlighted else 0.24,
                lw=1.65 if highlighted else 0.8,
                zorder=3 if highlighted else 1,
            )
            if highlighted:
                example_x, example_y = x, trace["magnitude_db"]
        ax.axvline(0, color=ink, lw=0.9, ls="--", zorder=2)
        ax.text(
            0,
            1.025,
            "Chosen arrival",
            transform=ax.get_xaxis_transform(),
            ha="center",
            va="bottom",
            fontsize=8,
            color=ink,
        )
        ax.set(xlabel="Time from chosen arrival (ns)", xlim=(-12, 45), ylim=(-55, 2))
        ax.text(
            0.98,
            0.055,
            f"{board}: {len(traces)} saved receptions",
            transform=ax.transAxes,
            ha="right",
            fontsize=8,
            color=ink,
        )
        ax.grid(axis="y", color="#E4E7EB", lw=0.6)
        if board == "B01":
            peak_index = max(
                (j for j, y in enumerate(example_y) if y is not None), key=lambda j: example_y[j]
            )
            peak_x = example_x[peak_index]
            ax.scatter([peak_x], [0], s=18, color=dark, zorder=4)
            ax.annotate(
                "Strongest peak",
                xy=(peak_x, 0),
                xytext=(peak_x + 8, -8),
                fontsize=8,
                color=ink,
                arrowprops={"arrowstyle": "->", "color": grey, "lw": 0.75},
                bbox={"facecolor": "white", "edgecolor": "none", "alpha": 0.85, "pad": 1},
            )
    axes[0].set_ylabel("Relative signal strength (dB)")
    fig.legend(
        handles=[
            Line2D([], [], color=teal, lw=1.65, label="Example reception"),
            Line2D([], [], color=grey, alpha=0.5, label="Other saved receptions"),
        ],
        frameon=False,
        ncol=2,
        loc="lower center",
        bbox_to_anchor=(0.5, 0.005),
        fontsize=8,
    )
    fig.subplots_adjust(wspace=0.14, left=0.075, right=0.99, bottom=0.23, top=0.90)
    save(fig, "radio-cir-first-path-nanoseconds")
    return outputs


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--no-figures", action="store_true")
    args = p.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    inputs = {
        key: PAPER / "data" / name
        for key, name in {
            "production": "radio-timing-blueprint.json",
            "diagnostics": "b03-radio-diagnostics.json",
            "endpoints": "endpoint-metrics.json",
            "receivers": "receiver-event-nanoseconds.json",
        }.items()
    }
    loaded = {k: json.loads(path.read_text()) for k, path in inputs.items()}
    checks()
    data = analyse(**loaded)
    data["provenance"] = {str(p.relative_to(PAPER)): digest(p) for p in inputs.values()}
    data["script_sha256"] = digest(Path(__file__))
    data["primary_references"] = [
        {
            "title": "Qorvo DW3xxx API Guide, antenna-delay units and diagnostic APIs",
            "url": "https://forum.qorvo.com/uploads/short-url/xD3TlXKvkujjdUaJWXv2b4E7GQN.pdf",
            "sections": ["5.2.11", "5.2.13", "5.4.1", "5.4.2", "5.4.3"],
        },
        {
            "title": "Qorvo APS013, asymmetric double-sided TWR",
            "url": "https://forum.qorvo.com/uploads/short-url/5yIaZ3A99NNf2uPHsUPjoBLr2Ua.pdf",
        },
    ]
    (args.output / "radio-nanoseconds.json").write_text(
        json.dumps(data, indent=2, allow_nan=False) + "\n"
    )
    for stem, rows in [
        ("acquisition-nanoseconds", data["acquisitions"]),
        ("assumption-sensitivity", data["conditional_profiles"]),
        ("receiver-marker-nanoseconds", data["diagnostic_markers"]),
    ]:
        with (args.output / f"{stem}.csv").open("w") as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
    if not args.no_figures:
        outputs = render(data, loaded["diagnostics"], args.output)
        (args.output / "figure-hashes.json").write_text(json.dumps(outputs, indent=2) + "\n")
    print(
        json.dumps(
            {
                "production": data["production_counts"],
                "links": data["production_links"],
                "example": data["example"],
                "conditional_profiles": data["conditional_profiles"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
