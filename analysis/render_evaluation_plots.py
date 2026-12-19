#!/usr/bin/env python3
"""Plot distributions, time-weighted continuity and conditional assurance.

Only retained measurements and explicitly labelled assumption sweeps are used.
Run-level curves are shown individually. Their mean has equal run weights and
does not imply independent samples or a confidence interval.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.ticker import NullFormatter, PercentFormatter
import numpy as np

PAPER = Path(__file__).resolve().parents[1]


def load(path):
    return json.loads(path.read_text())


def weighted_survival(values, thresholds):
    """Fraction of observed interval time contained in gaps >= threshold."""
    values = np.sort(np.asarray(values, dtype=float))
    prefix = np.r_[0.0, np.cumsum(values)]
    return (prefix[-1] - prefix[np.searchsorted(values, thresholds, side="left")]) / prefix[-1]


def render(paper=PAPER, output=PAPER):
    folder = output / "figures"
    folder.mkdir(parents=True, exist_ok=True)
    (output / "data").mkdir(parents=True, exist_ok=True)
    palette = load(paper / "data/palette.json")
    teal = palette["base"]["researchteal"]["hex"]
    dark = palette["derived"]["teal_dark"]["hex"]
    grey = palette["base"]["researchgrey"]["hex"]
    ink = palette["derived"]["grey_dark"]["hex"]
    grid = "#E4E7EB"
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 8,
            "axes.labelsize": 8,
            "xtick.labelsize": 7,
            "ytick.labelsize": 7,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.edgecolor": grey,
            "axes.labelcolor": ink,
            "text.color": ink,
            "xtick.color": grey,
            "ytick.color": grey,
            "axes.linewidth": 0.65,
            "pdf.fonttype": 42,
            "svg.fonttype": "none",
            "svg.hashsalt": "era-evaluation-v2",
            "savefig.facecolor": "white",
            "figure.facecolor": "white",
        }
    )
    sources = [
        "measured-qwen-checkpoint-pipeline.json",
        "checkpoint-continuity.json",
        "assurance-conclusions.json",
        "evaluation-latency.json",
    ]
    records = load(paper / "data" / sources[0])
    continuity = load(paper / "data" / sources[1])
    sensitivity = load(paper / "data" / sources[2])["sensitivity"]
    costs = load(paper / "data" / sources[3])
    assert continuity["signatures_rechecked"] and len(continuity["windows"]) == 12
    markers = [r for r in records if r["phase"] == "token-checkpoint"]
    assert len(markers) == 2604
    summary = dict(
        schema="era.evaluation-plot-summary.v1",
        source_sha256={
            name: hashlib.sha256((paper / "data" / name).read_bytes()).hexdigest()
            for name in sources
        },
        source_scope="Retained signed timing exports and fixed-certificate assumption sweeps. No new hardware experiment.",
        continuity=dict(
            aggregation="Equally weighted mean of six within-run time-weighted survivor functions per condition.",
            leading_and_trailing_window_fragments_excluded=True,
        ),
        figures={},
    )

    def save(fig, name):
        for suffix in ["pdf", "svg", "png"]:
            target = folder / f"{name}.{suffix}"
            metadata = (
                {"CreationDate": None, "ModDate": None}
                if suffix == "pdf"
                else {"Date": None}
                if suffix == "svg"
                else None
            )
            fig.savefig(target, dpi=260, bbox_inches="tight", pad_inches=0.03, metadata=metadata)
            if suffix == "svg":
                target.write_text(
                    "\n".join(line.rstrip() for line in target.read_text().splitlines()) + "\n"
                )
        plt.close(fig)
        summary["figures"][name] = {
            suffix: hashlib.sha256((folder / f"{name}.{suffix}").read_bytes()).hexdigest()
            for suffix in ["pdf", "svg", "png"]
        }

    # Local progress evidence and the full paired-window continuity distribution.
    fig = plt.figure(figsize=(7.1, 3.05))
    left = fig.add_axes([0.085, 0.19, 0.365, 0.65])
    right = fig.add_axes([0.63, 0.19, 0.355, 0.65])
    tail = left.inset_axes([0.58, 0.14, 0.39, 0.42])
    latency_series = [
        ("construction_and_signing_ms", "Construction + signature", grey, "--"),
        ("marker_to_signed_ms", "Complete signed checkpoint", dark, "-"),
    ]
    for field, label, color, style in latency_series:
        values = np.sort([r[field] for r in markers])
        x, n = np.unique(values, return_counts=True)
        y = np.cumsum(n) / len(values)
        for ax in [left, tail]:
            ax.step(
                np.r_[values[0], x],
                np.r_[0, y],
                where="post",
                color=color,
                ls=style,
                lw=1.35 if ax is left else 0.9,
                label=label,
            )
    left.set(
        xlim=(0.08, 0.65),
        ylim=(0, 1.025),
        xlabel="Progress-marker latency (ms)",
        ylabel="Cumulative share of checkpoints",
    )
    left.set_xticks([0.1, 0.2, 0.3, 0.4, 0.5, 0.6])
    left.set_yticks([0, 0.5, 0.9, 1])
    left.yaxis.set_major_formatter(PercentFormatter(1, decimals=0))
    for q in [0.9, 0.95]:
        left.axhline(q, color=grey, lw=0.55, ls=":", alpha=0.6, zorder=0)
    p95 = float(np.quantile([r["marker_to_signed_ms"] for r in markers], 0.95))
    left.plot(p95, 0.95, "o", color=dark, ms=3.2)
    left.annotate(
        f"p95 {p95:.3f} ms",
        xy=(p95, 0.95),
        xytext=(0.62, 0.77),
        ha="right",
        fontsize=7,
        color=dark,
        arrowprops=dict(arrowstyle="-", color=dark, lw=0.7),
    )
    tail.set_xscale("log")
    tail.set(xlim=(0.25, 15), ylim=(0.979, 1.002))
    tail.set_xticks([0.3, 1, 10], ["0.3", "1", "10"])
    tail.set_yticks([0.98, 0.99, 1], ["98%", "99%", "100%"])
    tail.tick_params(labelsize=5.8, length=2, pad=2)
    tail.xaxis.set_minor_formatter(NullFormatter())
    tail.grid(axis="y", color=grid, lw=0.45)
    left.legend(
        loc="lower left",
        bbox_to_anchor=(-0.03, 1.025),
        frameon=False,
        fontsize=7.1,
        handlelength=2.5,
        borderaxespad=0,
    )
    left.grid(axis="x", color=grid, lw=0.5)

    all_gaps = [np.asarray(w["gaps_ns"], dtype=float) / 1e6 for w in continuity["windows"]]
    thresholds = np.unique(np.r_[45.0, np.concatenate(all_gaps), 1000.0, 11000.0])
    thresholds = thresholds[(thresholds >= 45) & (thresholds <= 11000)]
    for condition, label, color, style in [
        ("baseline", "Checkpoint baseline", grey, "--"),
        ("enabled", "Renewal enabled", dark, "-"),
    ]:
        windows = [w for w in continuity["windows"] if w["condition"] == condition]
        assert len(windows) == 6
        curves = []
        for w in windows:
            gaps = np.asarray(w["gaps_ns"], dtype=float) / 1e6
            assert (
                len(gaps) == w["n_intervals"]
                and int(np.sum(w["gaps_ns"])) == w["observed_duration_ns"]
            )
            curve = weighted_survival(gaps, thresholds)
            assert np.all(np.diff(curve) <= 1e-12)
            curves.append(curve)
            right.step(
                thresholds,
                np.where(curve > 0, curve, np.nan),
                where="pre",
                color=color,
                lw=0.6,
                alpha=0.24,
            )
        mean = np.mean(curves, axis=0)
        count = sum(w["n_intervals"] for w in windows)
        right.step(
            thresholds,
            np.where(mean > 0, mean, np.nan),
            where="pre",
            color=color,
            ls=style,
            lw=1.6,
            label=f"{label} ({count:,} intervals)",
        )
        fractions = [w["fraction_time_in_gaps_over_1s"] for w in windows]
        summary["continuity"][condition] = dict(
            intervals=count,
            runs=6,
            mean_time_fraction_in_gaps_over_1s=float(np.mean(fractions)),
            per_run_time_fractions_in_gaps_over_1s=fractions,
            maximum_gap_ms=max(w["maximum_gap_ms"] for w in windows),
        )
    fraction = summary["continuity"]["enabled"]["mean_time_fraction_in_gaps_over_1s"]
    right.annotate(
        f"{fraction * 100:.2f}% of observed time\nin gaps longer than 1 s",
        xy=(1000, fraction),
        xytext=(160, 0.16),
        fontsize=7.1,
        color=dark,
        arrowprops=dict(arrowstyle="-", color=dark, lw=0.7),
    )
    right.set_xscale("log")
    right.set_yscale("log")
    right.set(
        xlim=(45, 11000),
        ylim=(0.00005, 1.15),
        xlabel="Checkpoint gap threshold (ms)",
        ylabel="Observed time in gaps ≥ threshold",
    )
    right.set_xticks([70, 200, 1000, 7000], ["70", "200", "1,000", "7,000"])
    right.set_yticks([0.0001, 0.001, 0.01, 0.1, 1], ["0.01%", "0.1%", "1%", "10%", "100%"])
    right.xaxis.set_minor_formatter(NullFormatter())
    right.yaxis.set_minor_formatter(NullFormatter())
    right.grid(which="major", color=grid, lw=0.5)
    right.legend(
        loc="lower left",
        bbox_to_anchor=(-0.025, 1.025),
        frameon=False,
        fontsize=7.1,
        handlelength=2.5,
        borderaxespad=0,
    )
    save(fig, "evidence-latency-and-continuity")

    # Sensitivity is a counterfactual parameter sweep on one fixed certificate.
    fig, axes = plt.subplots(1, 2, figsize=(7.1, 2.95))
    a, b = axes
    for model, color, marker, style, label in [
        ("constant", dark, "o", "-", "Constant endpoint rates"),
        ("bounded-variation", teal, "s", "--", "Bounded rate variation"),
        ("independent", grey, "^", "-.", "Independent interval rates"),
    ]:
        rows = [r for r in sensitivity["marker_sweep"] if r["clock_model"] == model]
        assert len(rows) == 11
        a.plot(
            [r["marker_allowance_ps"] / 1000 for r in rows],
            [r["geometry"]["processor_enclosure_radius_upper_mm"] / 1000 for r in rows],
            color=color,
            marker=marker,
            ls=style,
            ms=3.4,
            lw=1.15,
            label=label,
        )
    clearance = sensitivity["nearest_zone_face_mm"] / 1000
    a.axhline(clearance, color=ink, ls=":", lw=0.9)
    a.text(9.7, clearance * 0.92, "Containment limit", ha="right", va="top", fontsize=7, color=grey)
    a.set(
        xlim=(-0.12, 10.2),
        ylim=(1.4, 40),
        xlabel="Assumed interval-marker allowance (ns)",
        ylabel="Processor outer-enclosure radius (m)",
    )
    a.set_yscale("log")
    a.set_yticks([2, 4, 10, 30], ["2", "4", "10", "30"])
    a.yaxis.set_minor_formatter(NullFormatter())
    a.set_xticks([0, 2, 4, 6, 8, 10])
    a.grid(color=grid, lw=0.5)
    supported = [r for r in sensitivity["speed_sweep"] if r["geometry"]["finding"] == "supported"]
    invalid = [r for r in sensitivity["speed_sweep"] if r["geometry"]["finding"] != "supported"]
    assert min(r["speed_mm_s"] for r in invalid) == 20
    b.plot(
        [r["speed_mm_s"] for r in supported],
        [r["additional_horizon_ns"] / 1e9 for r in supported],
        color=dark,
        marker="o",
        ms=4,
        lw=1.3,
    )
    b.axvspan(20, 22, facecolor="#F3F4F6", edgecolor="#B0B2BA", hatch="///", lw=0.5)
    b.text(
        20.85,
        90,
        "Inconclusive",
        rotation=90,
        va="center",
        ha="center",
        fontsize=7,
        color=grey,
        bbox=dict(facecolor="white", edgecolor="none", pad=1),
    )
    b.annotate(
        "162.3 s",
        xy=(5, supported[0]["additional_horizon_ns"] / 1e9),
        xytext=(5.5, 174),
        fontsize=7,
        color=dark,
        arrowprops=dict(arrowstyle="-", color=dark, lw=0.6),
    )
    b.annotate(
        "82.6 s",
        xy=(10, supported[-1]["additional_horizon_ns"] / 1e9),
        xytext=(11.6, 91),
        fontsize=7,
        color=dark,
        arrowprops=dict(arrowstyle="-", color=dark, lw=0.6),
    )
    b.set(
        xlim=(-0.35, 22),
        ylim=(0, 185),
        xlabel="Assumed maximum movement speed (mm/s)",
        ylabel="Additional supported time (s)",
    )
    b.set_xticks([0, 5, 10, 15, 20])
    b.set_yticks([0, 60, 120, 180])
    b.grid(color=grid, lw=0.5)
    handles, labels = a.get_legend_handles_labels()
    fig.legend(
        handles,
        labels,
        loc="upper center",
        bbox_to_anchor=(0.5, 1.0),
        frameon=False,
        fontsize=7.2,
        ncol=3,
        handlelength=2.6,
        columnspacing=1.5,
    )
    fig.subplots_adjust(left=0.085, right=0.99, bottom=0.20, top=0.84, wspace=0.37)
    summary["sensitivity"] = dict(
        clock_settings=33,
        displayed_supported_motion_settings=[r["speed_mm_s"] for r in supported],
        displayed_inconclusive_motion_setting=20,
        inconclusive_plotted_as_numeric_zero=False,
        scope="Offline assumed-parameter changes on the same observations and fixed certificate. No measured-motion or accuracy claim.",
    )
    save(fig, "assurance-assumption-sensitivity")

    # Actual host-stage observations and the nested acquisition operation costs.
    fig = plt.figure(figsize=(7.1, 3.25))
    a = fig.add_axes([0.255, 0.18, 0.25, 0.77])
    b = fig.add_axes([0.755, 0.18, 0.23, 0.77])
    names = ["Complete renewal"] + [r["label"] for r in costs["renewal"]["stages"]]
    values = [costs["renewal"]["total_s"]] + [r["values_s"] for r in costs["renewal"]["stages"]]
    shorter = {
        "CPU/GPU source appraisal": "Source appraisal",
        "Agreement and proof check": "Agreement + proof",
        "Renewal delivery and admission": "Delivery + admission",
        "Other controls and policy": "Other controls",
    }
    for i, (label, samples) in enumerate(zip(names, values)):
        color = ink if i == 0 else dark if i == 1 else grey
        a.plot([min(samples), max(samples)], [i, i], color=color, lw=1)
        a.scatter(
            samples,
            [i - 0.06, i + 0.06],
            s=21,
            color=color,
            marker="D" if i == 0 else "o",
            zorder=3,
        )
    a.set_yticks(range(len(names)), [shorter.get(n, n) for n in names])
    a.invert_yaxis()
    a.set_xscale("log")
    a.set_xlim(0.025, 120)
    a.set_xticks([0.05, 0.5, 5, 50], ["0.05", "0.5", "5", "50"])
    a.xaxis.set_minor_formatter(NullFormatter())
    a.set_xlabel("Host-stage duration (s)")
    a.grid(axis="x", color=grid, lw=0.5)
    acquisition = costs["acquisition"]["command_median_s"]
    operation_names = [
        "Pair setup and arming",
        "Chained receipt operations",
        "RF capture tool",
        "Signed logs and configuration",
        "Initialisation and cleanup",
    ]
    operation_labels = [
        "Setup + arming",
        "Chained receipts",
        "Capture tool",
        "Signed logs + config",
        "Startup + cleanup",
    ]
    for i, (name, label) in enumerate(zip(operation_names, operation_labels)):
        value = acquisition[name]
        b.barh(
            i,
            value,
            height=0.46,
            color=dark if i < 2 else teal,
            alpha=1 if i < 2 else 0.65,
            zorder=2,
        )
        b.text(value + 0.4, i, f"{value:.2f}", va="center", fontsize=7, color=ink)
    b.set_yticks(range(5), operation_labels)
    b.invert_yaxis()
    b.set_xlim(0, 28)
    b.set_xticks([0, 10, 20])
    b.set_xlabel("Acquisition command time (s)")
    b.grid(axis="x", color=grid, lw=0.5, zorder=0)
    summary["costs"] = dict(
        renewal_observations=2,
        costs_are_nested_not_additive_across_panels=True,
        acquisition_components_shown=5,
        omitted_minor_acquisition_s=costs["acquisition"]["unattributed_median_s"]
        + acquisition["Other commands"]
        + acquisition["Execution brackets"],
    )
    save(fig, "renewal-cost-anatomy")
    (output / "data/evaluation-plot-summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n"
    )
    print(
        json.dumps(
            dict(
                status="rendered",
                checkpoint_intervals=continuity["interval_count"],
                long_gap_time_fraction=fraction,
                figures=list(summary["figures"]),
            )
        )
    )
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=PAPER)
    args = parser.parse_args()
    render(PAPER, args.output)


if __name__ == "__main__":
    main()
