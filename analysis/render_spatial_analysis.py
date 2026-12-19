#!/usr/bin/env python3
"""Render three complementary 3D analyses from bundled, scoped evidence.

Geometry uses intersections of balls. Dropping a constraint is a sensitivity
analysis and changes no protocol acceptance rule. Space-time uses physical x/y
and execution time. The joint surface is an offline exact-model sweep.
"""

import argparse
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap, Normalize
from matplotlib.lines import Line2D
from matplotlib.patches import Patch
from mpl_toolkits.mplot3d.art3d import Poly3DCollection
import numpy as np

PAPER = Path(__file__).resolve().parents[1]


def load(path):
    return json.loads(path.read_text())


def radial_surface(anchors, bounds, origin, latitude=48, longitude=96):
    """Analytic ray exit from a convex ball intersection, in metres."""
    a, b, p = map(lambda v: np.asarray(v, dtype=float) / 1000, [anchors, bounds, origin])
    offsets = p - a
    slack = b * b - np.sum(offsets * offsets, axis=1)
    if np.any(slack < 0):
        raise ValueError("Ray origin must be feasible")
    theta = np.linspace(0, np.pi, latitude + 1)
    phi = np.arange(longitude) * (2 * np.pi / longitude)
    t, f = np.meshgrid(theta, phi, indexing="ij")
    directions = np.stack([np.sin(t) * np.cos(f), np.sin(t) * np.sin(f), np.cos(t)], axis=-1)
    dot = directions @ offsets.T
    radii = np.min(-dot + np.sqrt(dot * dot + slack), axis=-1)
    vertices = p + directions * radii[..., None] * (1 - 1e-10)
    residual = np.max(np.linalg.norm(vertices[..., None, :] - a, axis=-1) - b)
    assert residual <= 1e-8
    faces = []
    for i in range(latitude):
        for j in range(longitude):
            k = (j + 1) % longitude
            v0, v1, v2, v3 = (
                i * longitude + j,
                i * longitude + k,
                (i + 1) * longitude + j,
                (i + 1) * longitude + k,
            )
            faces.extend([(v0, v2, v1), (v1, v2, v3)])
    return vertices, np.asarray(faces), float(residual)


@lru_cache(maxsize=8)
def angular_grid(order):
    u, weights = np.polynomial.legendre.leggauss(order)
    phi = np.arange(2 * order) * (np.pi / order)
    u, phi = np.meshgrid(u, phi, indexing="ij")
    d = np.stack([np.sqrt(1 - u * u) * np.cos(phi), np.sqrt(1 - u * u) * np.sin(phi), u], axis=-1)
    return weights, d


def radial_volume(anchors, bounds, origin, order):
    """Numerical sphere integral (1/3) integral r(direction)^3 dOmega."""
    a, b, p = map(lambda v: np.asarray(v, dtype=float) / 1000, [anchors, bounds, origin])
    offsets = p - a
    slack = b * b - np.sum(offsets * offsets, axis=1)
    weights, d = angular_grid(order)
    dot = d @ offsets.T
    r = np.min(-dot + np.sqrt(dot * dot + slack), axis=-1)
    return float(np.sum(weights[:, None] * r**3) * (np.pi / order) / 3)


def hull2d(points):
    """Convex outline of projected mesh vertices, not of witness positions."""
    points = sorted(set(map(tuple, points)))

    def cross(a, b, c):
        return (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0])

    lower, upper = [], []
    for p in points:
        while len(lower) >= 2 and cross(lower[-2], lower[-1], p) <= 0:
            lower.pop()
        lower.append(p)
    for p in reversed(points):
        while len(upper) >= 2 and cross(upper[-2], upper[-1], p) <= 0:
            upper.pop()
        upper.append(p)
    return np.asarray(lower[:-1] + upper[:-1])


def prepare(paper):
    spatial = load(paper / "data/measured-spatial-region.json")
    inputs = load(paper / "data/spatial-analysis.json")
    item = spatial["rounds"][1]
    assert item["round"] == 2
    assert inputs["coverage"]["acquisitions"][1]["bounds_mm"] == item["responder_bounds_mm"]
    a, b, p = (
        np.asarray(item["anchors_mm"]),
        np.asarray(item["responder_bounds_mm"]),
        np.asarray(item["reference_point_mm"]),
    )
    cases = []
    for omitted in [None, 0, 1, 2, 3]:
        keep = [k for k in range(4) if k != omitted]
        v, faces, residual = radial_surface(a[keep], b[keep], p)
        fine = radial_volume(a[keep], b[keep], p, 256)
        coarse = radial_volume(a[keep], b[keep], p, 128)
        assert abs(fine - coarse) / fine < 0.001
        cases.append(
            dict(
                omitted_index=omitted,
                keep=keep,
                vertices=v,
                faces=faces,
                volume_m3=fine,
                coarser_volume_m3=coarse,
                max_ball_residual_m=residual,
                omitted=None if omitted is None else item["witnesses"][omitted],
            )
        )
    assert all(c["volume_m3"] >= cases[0]["volume_m3"] for c in cases)
    outlines = {}
    for acq in inputs["coverage"]["acquisitions"]:
        v, _, _ = radial_surface(a, acq["bounds_mm"], p)
        outlines[acq["round"]] = hull2d(v.reshape(-1, 3)[:, :2])
    sweep = inputs["sweep"]
    x = np.asarray(sweep["marker_values_ps"]) / 1000
    y = np.asarray(sweep["speed_values_mm_s"])
    h = np.full((len(y), len(x)), np.nan)
    for c in sweep["cells"]:
        i = sweep["marker_values_ps"].index(c["marker_allowance_ps"])
        j = sweep["speed_values_mm_s"].index(c["speed_mm_s"])
        if c["additional_horizon_ns"] is not None:
            assert c["finding"] == "supported"
            h[j, i] = c["additional_horizon_ns"] / 1e9
        else:
            assert c["finding"] == "inconclusive"
    return item, inputs, cases, outlines, (x, y, h)


def render(paper=PAPER, output=PAPER):
    folder = output / "figures"
    folder.mkdir(parents=True, exist_ok=True)
    (output / "data").mkdir(parents=True, exist_ok=True)
    item, inputs, cases, outlines, grid = prepare(paper)
    pal = load(paper / "data/palette.json")
    teal = pal["base"]["researchteal"]["hex"]
    dark = pal["derived"]["teal_dark"]["hex"]
    grey = pal["base"]["researchgrey"]["hex"]
    ink = pal["derived"]["grey_dark"]["hex"]
    pale = pal["base"]["pale_cyan"]["hex"]
    border = pal["derived"]["panel_border"]["hex"]
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 9,
            "text.color": ink,
            "axes.labelcolor": ink,
            "axes.edgecolor": border,
            "xtick.color": grey,
            "ytick.color": grey,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.linewidth": 0.7,
            "pdf.fonttype": 42,
            "svg.fonttype": "none",
            "svg.hashsalt": "era-spatial-20261109",
            "figure.facecolor": "white",
            "savefig.facecolor": "white",
        }
    )
    summary = dict(
        schema="era.spatial-analysis-render.v1",
        new_hardware_experiments=False,
        source_sha256={
            name: hashlib.sha256((paper / "data" / name).read_bytes()).hexdigest()
            for name in ["spatial-analysis.json", "measured-spatial-region.json"]
        },
        witnesses=dict(
            round=2,
            quantities="Responder possible-set volumes from numerical angular integration, in cubic metres. No calibrated accuracy or confidence regions.",
            quadrature_orders=[128, 256],
            keep_measurement_contracts_separate_from_consensus=True,
            cases=[{k: v for k, v in c.items() if k not in ["vertices", "faces"]} for c in cases],
        ),
        spacetime=dict(
            axes=["physical x (m)", "physical y (m)", "execution time (s)"],
            stationarity_assumed=True,
            continuous_position_trajectory_measured=False,
            gaps_in_recorded_primary_coverage=0,
            final_coverage_reuses_acquisition=2,
            outline="Convex projection of an inscribed responder-set mesh. No attachment dilation.",
        ),
        surface=dict(
            scenarios=len(inputs["sweep"]["cells"]),
            supported=int(np.isfinite(grid[2]).sum()),
            inconclusive=int(np.isnan(grid[2]).sum()),
            inconclusive_plotted_as_zero_horizon=False,
            scope="Fixed-certificate joint marker/movement counterfactuals. Surface cells require four supported corners.",
        ),
        figures={},
    )

    def save(fig, name, formats=("pdf", "svg", "png")):
        for suffix in formats:
            metadata = (
                {"CreationDate": None, "ModDate": None}
                if suffix == "pdf"
                else {"Date": None}
                if suffix == "svg"
                else None
            )
            path = folder / f"{name}.{suffix}"
            fig.savefig(path, dpi=230, bbox_inches="tight", pad_inches=0.05, metadata=metadata)
            if suffix == "svg":
                path.write_text(
                    "\n".join(line.rstrip() for line in path.read_text().splitlines()) + "\n"
                )
        plt.close(fig)
        summary["figures"][name] = {
            ext: hashlib.sha256((folder / f"{name}.{ext}").read_bytes()).hexdigest()
            for ext in formats
        }

    def clean3d(ax, limits, ticks, labels, box=None, azim=-55, elev=24):
        ax.set_proj_type("ortho")
        ax.view_init(elev=elev, azim=azim)
        for dim, lim, tick, label in zip("xyz", limits, ticks, labels):
            getattr(ax, f"set_{dim}lim")(*lim)
            getattr(ax, f"set_{dim}ticks")(tick)
            getattr(ax, f"set_{dim}label")(label, fontsize=8, labelpad=1)
            axis = getattr(ax, f"{dim}axis")
            axis.pane.set_facecolor((1, 1, 1, 0))
            axis.pane.set_edgecolor((0.85, 0.87, 0.89, 0.3))
            axis.line.set_color(border)
            axis._axinfo["grid"]["color"] = (0.85, 0.87, 0.89, 0.45)
        ax.set_box_aspect(box or tuple(hi - lo for lo, hi in limits))
        ax.tick_params(labelsize=7, pad=0, colors=grey)

    def label3d(ax, point, label, color=dark, size=6.5):
        # Text keeps the final 3D projection and draws above the region surface.
        ax.text(
            *point,
            label,
            fontsize=size,
            color=color,
            zorder=1000,
            bbox=dict(facecolor="white", edgecolor="none", alpha=0.9, pad=0.3),
        )

    # All panels retain physical units, frame, camera and display limits.
    fig = plt.figure(figsize=(9.2, 6.25))
    axes = [
        fig.add_axes(
            [0.005 + 0.333 * (i % 3), 0.56 if i < 3 else 0.10, 0.318, 0.36], projection="3d"
        )
        for i in range(5)
    ]
    base = cases[0]["vertices"]
    a = np.asarray(item["anchors_mm"]) / 1000
    for ax, case in zip(axes, cases):
        if case["omitted"] is not None:
            v = np.concatenate([case["vertices"], case["vertices"][:, :1]], axis=1)
            ax.plot_wireframe(
                v[..., 0],
                v[..., 1],
                v[..., 2],
                rstride=5,
                cstride=8,
                color=grey,
                alpha=0.38,
                lw=0.45,
            )
        v = np.concatenate([base, base[:, :1]], axis=1)
        ax.plot_surface(
            v[..., 0],
            v[..., 1],
            v[..., 2],
            color=teal,
            alpha=1,
            rstride=1,
            cstride=1,
            linewidth=0,
            edgecolor="none",
            rasterized=True,
            antialiased=False,
            shade=True,
        )
        for k, point in enumerate(a):
            if k == case["omitted_index"]:
                ax.scatter(*point, marker="x", s=32, color=grey, depthshade=False)
            else:
                ax.scatter(*point, marker="o", s=12, color=dark, depthshade=False)
        clean3d(
            ax,
            [(-2.2, 2.2), (-2.2, 2.2), (-1.6, 3.6)],
            [[-2, 0, 2], [-2, 0, 2], [-1, 1, 3]],
            ["x (m)", "y (m)", "z (m)"],
        )
        for k, point in enumerate(a):
            label3d(
                ax,
                point + [0.04, 0.05, 0.12],
                item["witnesses"][k],
                color=grey if k == case["omitted_index"] else dark,
            )
        label = "All four" if case["omitted"] is None else f"Omit {case['omitted']}"
        ax.text2D(
            0.04,
            1.04,
            f"{label} · ≈ {case['volume_m3']:.2f} m³",
            transform=ax.transAxes,
            fontsize=9,
            color=dark,
        )
    bar = fig.add_axes([0.735, 0.235, 0.24, 0.23])
    labels = [f"Without {c['omitted']}" for c in cases[1:]]
    ratios = [c["volume_m3"] / cases[0]["volume_m3"] for c in cases[1:]]
    bar.barh(range(4), ratios, color=pale, edgecolor=grey, height=0.52, linewidth=0.65)
    bar.axvline(1, ls=":", color=dark, lw=1)
    bar.set_yticks(range(4), labels, fontsize=8)
    bar.set(xlim=(0, 2.7), xlabel="Volume / all-four volume")
    bar.set_xticks([0, 1, 2])
    bar.xaxis.label.set_size(8)
    bar.invert_yaxis()
    bar.spines["left"].set_visible(False)
    bar.tick_params(axis="y", length=0)
    for i, ratio in enumerate(ratios):
        bar.text(ratio + 0.07, i, f"{ratio:.2f}×", va="center", fontsize=8, color=dark)
    fig.legend(
        handles=[
            Patch(facecolor=teal, label="All-four responder region"),
            Line2D([], [], color=grey, lw=0.7, label="Region with one constraint omitted"),
            Line2D([], [], color=grey, marker="x", ls="", label="Omitted constraint source"),
        ],
        loc="lower center",
        bbox_to_anchor=(0.5, 0.008),
        ncol=3,
        frameon=False,
        fontsize=8,
    )
    save(fig, "witness-contribution-3d")

    # Project actual ball intersections and extrude only their accepted intervals.
    coverage = inputs["coverage"]
    start = coverage["execution_interval_runtime_ns"][0]
    duration = coverage["duration_ns"] / 1e9
    fig = plt.figure(figsize=(9.2, 4.2))
    ax = fig.add_axes([0.0, 0.13, 0.49, 0.83], projection="3d")
    for segment in coverage["segments"]:
        outline = outlines[segment["round"]]
        lo, hi = (np.asarray(segment["interval_runtime_ns"]) - start) / 1e9
        color = teal if segment["round"] == 1 else dark
        faces = []
        for p, q in zip(outline, np.roll(outline, -1, axis=0)):
            faces.append([[*p, lo], [*q, lo], [*q, hi], [*p, hi]])
        ax.add_collection3d(
            Poly3DCollection(faces, facecolor=color, alpha=0.12, edgecolor="none", rasterized=True)
        )
        closed = np.vstack([outline, outline[0]])
        for t in [lo, hi]:
            ax.plot(closed[:, 0], closed[:, 1], np.full(len(closed), t), color=color, lw=0.9)
    clean3d(
        ax,
        [(-1.8, 1.8), (-1.8, 1.8), (0, duration)],
        [[-1, 0, 1], [-1, 0, 1], [0, 50, 100, 150, 200]],
        ["x (m)", "y (m)", "Execution time (s)"],
        box=(1, 1, 1.2),
    )
    timeline = fig.add_axes([0.60, 0.25, 0.38, 0.61])
    timeline.text(0, 3.68, "Observation collection brackets", fontsize=8, color=grey)
    for acquisition in coverage["acquisitions"]:
        color = teal if acquisition["round"] == 1 else dark
        for j, rec in enumerate(acquisition["records"]):
            lo, hi = (np.asarray(rec["observation_runtime_ns"]) - start) / 1e9
            timeline.barh(
                3 - j,
                hi - lo,
                left=lo,
                height=0.35,
                facecolor=color,
                edgecolor=color,
                linewidth=0.5,
            )
    timeline.barh(-1, duration, left=0, height=0.24, color=pale, edgecolor=dark, lw=0.7)
    timeline.text(
        duration / 2,
        -1.56,
        "Retrospectively supported interval",
        ha="center",
        fontsize=8,
        color=dark,
    )
    timeline.set_yticks([3, 2, 1, 0, -1], item["witnesses"] + ["Coverage"])
    timeline.set(xlim=(-2, 207), ylim=(-1.95, 3.9), xlabel="Time since execution start (s)")
    timeline.set_xticks([0, 50, 100, 150, 200])
    timeline.spines["left"].set_visible(False)
    timeline.tick_params(axis="y", length=0, labelsize=8)
    timeline.grid(axis="x", color="#E4E7EB", lw=0.5)
    for s in coverage["segments"][:-1]:
        time = (s["interval_runtime_ns"][1] - start) / 1e9
        timeline.axvline(time, color=border, ls=":", lw=0.8)
    fig.legend(
        handles=[
            Patch(facecolor=teal, label="Acquisition 1"),
            Patch(facecolor=dark, label="Acquisition 2"),
        ],
        loc="lower center",
        bbox_to_anchor=(0.5, 0.025),
        ncol=2,
        frameon=False,
        fontsize=8,
    )
    save(fig, "location-coverage-spacetime")

    # Joint grid is recomputed, not inferred by multiplying one-dimensional sweeps.
    x, y, heights = grid
    xx, yy = np.meshgrid(x, y)
    cmap = LinearSegmentedColormap.from_list("thesis-horizon", [pale, teal, dark])
    norm = Normalize(0, 165)
    fig = plt.figure(figsize=(9.2, 3.75))
    ax = fig.add_axes([0.01, 0.09, 0.49, 0.86], projection="3d", computed_zorder=False)
    faces, colors, unsupported = [], [], []
    for j in range(len(y) - 1):
        for i in range(len(x) - 1):
            indices = [(j, i), (j, i + 1), (j + 1, i + 1), (j + 1, i)]
            h = [heights[k] for k in indices]
            if np.all(np.isfinite(h)):
                for triangle in [(0, 1, 2), (0, 2, 3)]:
                    faces.append(
                        [[xx[indices[k]], yy[indices[k]], heights[indices[k]]] for k in triangle]
                    )
                    colors.append(cmap(norm(np.mean([h[k] for k in triangle]))))
            else:
                unsupported.append([[xx[k], yy[k], 0] for k in indices])
    # Sort floor and supported faces together. Separate 3D collections can put
    # the entire floor in front of the surface and create spurious "teeth".
    ax.add_collection3d(
        Poly3DCollection(
            faces + unsupported,
            facecolors=colors + ["#F0F1F3"] * len(unsupported),
            edgecolors=(1, 1, 1, 0.17),
            linewidths=0.25,
            alpha=1,
        ),
        autolim=False,
    )
    clean3d(
        ax,
        [(0, 6), (0, 20), (0, 175)],
        [[0, 2, 4, 6], [0, 5, 10, 15, 20], [0, 60, 120, 160]],
        ["Marker allowance (ns)", "Speed bound (mm/s)", "Additional supported time (s)"],
        box=(1, 1, 0.8),
        azim=-125,
        elev=32,
    )
    baseline = heights[np.where(y == 0)[0][0], np.where(x == 1)[0][0]]
    ax.scatter(
        [1], [0], [baseline], s=26, facecolor="white", edgecolor=dark, depthshade=False, zorder=100
    )
    label3d(ax, [1, 0, baseline + 9], f"Lab profile\n{baseline:.1f} s", size=7.5)
    heat = fig.add_axes([0.61, 0.20, 0.31, 0.67])
    xedges = np.r_[x - 0.1, x[-1] + 0.1]
    yedges = np.r_[y - 0.5, y[-1] + 0.5]
    heat.set_facecolor("#F0F1F3")
    image = heat.pcolormesh(
        xedges,
        yedges,
        np.ma.masked_invalid(heights),
        cmap=cmap,
        norm=norm,
        rasterized=True,
        shading="flat",
    )
    heat.plot([1], [0], "o", ms=5, mfc="white", mec=dark)
    heat.text(
        3.8,
        13.8,
        "Inconclusive\nacquired interval",
        ha="center",
        va="center",
        color=grey,
        fontsize=8,
        bbox=dict(facecolor="#F0F1F3", edgecolor="none", pad=2),
    )
    heat.set(
        xlabel="Marker allowance (ns)",
        ylabel="Speed bound (mm/s)",
        xlim=(-0.1, 6.1),
        ylim=(-0.5, 20.5),
    )
    heat.set_xticks([0, 1, 2, 3, 4, 5, 6])
    heat.set_yticks([0, 5, 10, 15, 20])
    cb = fig.colorbar(image, cax=fig.add_axes([0.947, 0.20, 0.014, 0.67]))
    cb.set_ticks([0, 60, 120, 160])
    cb.ax.tick_params(labelsize=7, length=2)
    cb.set_label("Additional supported time (s)", fontsize=8, labelpad=5)
    save(fig, "joint-assurance-surface")

    # Show the largest evaluated speed bound that meets each coverage target.
    motion_file = paper / "data/movement-counterfactual.json"
    motion = load(motion_file)
    summary["source_sha256"][motion_file.name] = hashlib.sha256(
        motion_file.read_bytes()
    ).hexdigest()
    fig, (limits, path) = plt.subplots(1, 2, figsize=(7.1, 2.45), layout="constrained")
    targets = [
        (0, "Through acquisition", grey, "o"),
        (60, "+60 s", teal, "s"),
        (120, "+120 s", dark, "D"),
    ]
    for seconds, label, color, marker in targets:
        speeds = [max(y[column >= seconds], default=np.nan) for column in heights.T]
        limits.plot(
            x, speeds, color=color, marker=marker, markersize=2.7, linewidth=1.1, label=label
        )
    limits.set(
        xlim=(-0.12, 6),
        ylim=(-0.7, 21),
        xticks=range(7),
        yticks=range(0, 21, 5),
        xlabel="Timestamp allowance (ns)",
        ylabel="Largest supported speed bound (mm/s)",
    )
    limits.legend(loc="upper right", frameon=False, fontsize=8)
    limits.grid(axis="y", color=border, alpha=0.34, linewidth=0.55)
    limits.set_axisbelow(True)

    # Zoom in on the two recorded windows that bracket the synthetic path.
    start = motion["execution_interval_runtime_ns"][0]
    gap_start, gap_end = [
        (motion["gap"][key] - start) / 1e9 for key in ("start_runtime_ns", "end_runtime_ns")
    ]
    left, right = gap_start - 6, gap_end + 6
    for begin, end in motion["observation_windows_runtime_ns"]:
        lower = max(left, (begin - start) / 1e9)
        upper = min(right, (end - start) / 1e9)
        if lower < upper:
            path.axvspan(lower, upper, color=grey, alpha=0.14, linewidth=0)
    boundary = motion["approved_region_mm"][0][1] / 1000
    path.axhline(boundary, color=grey, linestyle="--", linewidth=0.85)
    knots = motion["escape_and_return"]["knots"]
    path.plot(
        [(knot["runtime_ns"] - start) / 1e9 for knot in knots],
        [knot["position_mm"][0] / 1000 for knot in knots],
        color=dark,
        linewidth=1.8,
    )
    path.set(
        xlim=(left, right),
        ylim=(-0.35, 5.85),
        xticks=[85, 95, 105, 115],
        yticks=[0, 2, 4],
        xlabel="Time since execution start (s)",
        ylabel="Hypothetical $x$ position (m)",
    )
    path.text(
        right - 0.9,
        boundary - 0.18,
        "Zone boundary",
        ha="right",
        va="top",
        fontsize=7.8,
        color=grey,
    )
    path.annotate(
        "",
        (gap_start, 5.3),
        (gap_end, 5.3),
        arrowprops=dict(arrowstyle="|-|", color=grey, linewidth=0.8, shrinkA=0, shrinkB=0),
    )
    gap_seconds = motion["gap"]["duration_ns"] / 1e9
    path.text(
        (gap_start + gap_end) / 2,
        5.4,
        f"{gap_seconds:.1f} s between windows",
        ha="center",
        va="bottom",
        color=grey,
        fontsize=8,
    )
    save(fig, "coverage-limits-and-observation-gap", formats=("pdf",))

    largest = max(cases[1:], key=lambda case: case["volume_m3"])
    omitted_name = largest["omitted"]
    fig = plt.figure(figsize=(7.1, 3.0))
    ax = fig.add_axes([0.00, 0.18, 0.56, 0.82], projection="3d", computed_zorder=False)
    region = np.concatenate([base, base[:, :1]], axis=1)
    ax.plot_surface(
        *np.moveaxis(region, -1, 0),
        color=teal,
        alpha=0.45,
        rstride=2,
        cstride=2,
        linewidth=0,
        antialiased=True,
        rasterized=True,
        zorder=2,
    )

    # Slice the larger ball intersection through the same feasible point.
    # The equator gives the horizontal section. Opposite meridians give each
    # vertical section, sharing the two poles.
    expanded = largest["vertices"]
    latitude_count, longitude_count, _ = expanded.shape
    equator = expanded[latitude_count // 2]
    sections = [np.vstack([equator, equator[0]])]
    for longitude in (0, longitude_count // 4):
        sections.append(
            np.vstack(
                [
                    expanded[:, longitude],
                    expanded[-2:0:-1, longitude + longitude_count // 2],
                    expanded[0, longitude],
                ]
            )
        )
    for section in sections:
        ax.plot(*section.T, color=grey, ls="--", lw=0.8, alpha=0.85, zorder=3)

    clean3d(
        ax,
        [(-2.4, 2.4), (-2.4, 2.4), (-1.4, 3.4)],
        [[-2, 0, 2], [-2, 0, 2], [-1, 0, 1, 2]],
        ["x (m)", "y (m)", "z (m)"],
        elev=23,
    )
    for name, point in zip(item["witnesses"], a):
        if name == omitted_name:
            ax.scatter(
                *point, marker="x", s=28, color=grey, linewidths=1.2, depthshade=False, zorder=4
            )
        else:
            ax.scatter(
                *point,
                s=24,
                color=dark,
                edgecolors="white",
                linewidths=0.55,
                depthshade=False,
                zorder=4,
            )
        label3d(ax, point + [0.07, 0.07, 0.08], name, color=ink, size=7.1)

    volume = fig.add_axes([0.69, 0.29, 0.295, 0.60])
    names = ["All four"] + [f"Without {case['omitted']}" for case in cases[1:]]
    values = [case["volume_m3"] for case in cases]
    for i, case in enumerate(cases):
        is_expanded = case is largest
        outline = grey if is_expanded else dark
        volume.barh(
            i,
            values[i],
            color="#F0F1F3" if is_expanded else pale,
            edgecolor=outline,
            linewidth=0.8,
            linestyle="--" if is_expanded else "-",
            height=0.36,
        )
        volume.text(
            values[i] + 0.37, i, f"{values[i]:.2f}", va="center", color=outline, fontsize=7.1
        )
    volume.set(xlim=(0, 18.5), xlabel="Responder volume (m³)", xticks=[0, 5, 10, 15])
    volume.set_yticks(range(len(names)), labels=names, fontsize=7.2)
    volume.tick_params(axis="x", labelsize=7.2)
    volume.tick_params(axis="y", length=0)
    volume.xaxis.label.set_size(7.5)
    volume.axvline(values[0], color=grey, linestyle=":", linewidth=0.65)
    volume.grid(axis="x", color="#E5E7EB", lw=0.5)
    volume.set_axisbelow(True)
    volume.spines["left"].set_visible(False)
    volume.invert_yaxis()
    fig.legend(
        handles=[
            Line2D([], [], color=teal, lw=6, alpha=0.45, label="All four bounds"),
            Line2D([], [], color=grey, ls="--", lw=0.8, label=f"Sections without {omitted_name}"),
            Line2D([], [], color=dark, marker="o", ls="", ms=4, label="Witness"),
            Line2D([], [], color=grey, marker="x", ls="", ms=4, label="Omitted witness"),
        ],
        loc="lower center",
        ncol=4,
        frameon=False,
        fontsize=7.4,
        bbox_to_anchor=(0.50, -0.01),
    )
    save(fig, "witness-constraint-comparison", formats=("pdf",))

    (output / "data/spatial-analysis-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


def interactive(paper=PAPER, output=PAPER):
    """Self-contained local HTML, with no external fonts, scripts or network."""
    import plotly.graph_objects as go
    import plotly.io as pio
    from plotly.offline import get_plotlyjs

    item, inputs, cases, outlines, grid = prepare(paper)
    teal, dark, grey = "#009CA6", "#00565B", "#606575"
    a = np.asarray(item["anchors_mm"]) / 1000
    scene = dict(
        xaxis_title="x (m)",
        yaxis_title="y (m)",
        zaxis_title="z (m)",
        xaxis=dict(range=[-2.2, 2.2]),
        yaxis=dict(range=[-2.2, 2.2]),
        zaxis=dict(range=[-1.6, 3.6]),
        aspectmode="data",
        camera=dict(projection=dict(type="orthographic"), eye=dict(x=1.45, y=-1.9, z=1.1)),
    )
    f = go.Figure()
    for case in cases:
        v, faces = case["vertices"].reshape(-1, 3), case["faces"]
        label = (
            "All four constraints"
            if case["omitted"] is None
            else f"Without {case['omitted']} constraint"
        )
        f.add_trace(
            go.Mesh3d(
                x=v[:, 0],
                y=v[:, 1],
                z=v[:, 2],
                i=faces[:, 0],
                j=faces[:, 1],
                k=faces[:, 2],
                color=teal if case["omitted"] is None else grey,
                opacity=0.40,
                name=label,
                visible=case["omitted"] is None,
                hovertemplate=label
                + "<br>x %{x:.2f} m<br>y %{y:.2f} m<br>z %{z:.2f} m<extra></extra>",
            )
        )
    f.add_trace(
        go.Scatter3d(
            x=a[:, 0],
            y=a[:, 1],
            z=a[:, 2],
            mode="markers+text",
            marker=dict(size=4, color=dark),
            text=item["witnesses"],
            textposition="top center",
            name="Witness references",
        )
    )
    buttons = []
    for k, case in enumerate(cases):
        visible = [i == 0 or i == k for i in range(5)] + [True]
        label = "All four" if k == 0 else f"Omit {case['omitted']}"
        buttons.append(dict(label=label, method="update", args=[dict(visible=visible)]))
    f.update_layout(
        scene=scene,
        updatemenus=[dict(buttons=buttons, direction="down", x=0, y=1.08)],
        margin=dict(l=0, r=0, t=45, b=0),
        height=520,
        showlegend=True,
    )

    start = inputs["coverage"]["execution_interval_runtime_ns"][0]
    t = go.Figure()
    for segment in inputs["coverage"]["segments"]:
        shape = outlines[segment["round"]]
        low, high = (np.asarray(segment["interval_runtime_ns"]) - start) / 1e9
        n = len(shape)
        v = np.c_[np.tile(shape, (2, 1)), np.r_[np.full(n, low), np.full(n, high)]]
        faces = []
        for j in range(n):
            k = (j + 1) % n
            faces.extend([(j, k, j + n), (k, k + n, j + n)])
        faces = np.asarray(faces)
        color = teal if segment["round"] == 1 else dark
        t.add_trace(
            go.Mesh3d(
                x=v[:, 0],
                y=v[:, 1],
                z=v[:, 2],
                i=faces[:, 0],
                j=faces[:, 1],
                k=faces[:, 2],
                color=color,
                opacity=0.22,
                name=f"{segment['kind']} {segment['round']}",
                showlegend=True,
            )
        )
        for level in [low, high]:
            closed = np.vstack([shape, shape[0]])
            t.add_trace(
                go.Scatter3d(
                    x=closed[:, 0],
                    y=closed[:, 1],
                    z=np.full(len(closed), level),
                    mode="lines",
                    line=dict(color=color, width=3),
                    showlegend=False,
                    hoverinfo="skip",
                )
            )
    t.update_layout(
        scene=dict(
            xaxis_title="x (m)",
            yaxis_title="y (m)",
            zaxis_title="Execution time (s)",
            aspectmode="manual",
            aspectratio=dict(x=1, y=1, z=1.2),
            camera=dict(projection=dict(type="orthographic"), eye=dict(x=1.45, y=-1.9, z=1.1)),
        ),
        height=520,
        margin=dict(l=0, r=0, t=15, b=0),
    )

    x, y, h = grid
    xx, yy = np.meshgrid(x, y)
    triangles = []
    for j in range(len(y) - 1):
        for i in range(len(x) - 1):
            chosen = [(j, i), (j, i + 1), (j + 1, i + 1), (j + 1, i)]
            if all(np.isfinite(h[k]) for k in chosen):
                indices = [r * len(x) + c for r, c in chosen]
                triangles.extend(
                    [(indices[0], indices[1], indices[2]), (indices[0], indices[2], indices[3])]
                )
    triangles = np.asarray(triangles)
    s = go.Figure(
        go.Mesh3d(
            x=xx.ravel(),
            y=yy.ravel(),
            z=h.ravel(),
            i=triangles[:, 0],
            j=triangles[:, 1],
            k=triangles[:, 2],
            intensity=h.ravel(),
            colorscale=[[0, "#D8F5F5"], [0.5, teal], [1, dark]],
            cmin=0,
            cmax=165,
            showscale=True,
            colorbar=dict(title="Supported<br>time (s)"),
            hovertemplate="Marker %{x:.1f} ns<br>Speed %{y:.0f} mm/s<br>Horizon %{z:.1f} s<extra></extra>",
        )
    )
    invalid = ~np.isfinite(h)
    s.add_trace(
        go.Scatter3d(
            x=xx[invalid],
            y=yy[invalid],
            z=np.zeros(invalid.sum()),
            mode="markers",
            marker=dict(size=2, color="#B0B2BA"),
            name="Inconclusive acquired interval",
            hovertemplate="Marker %{x:.1f} ns<br>Speed %{y:.0f} mm/s<br>Inconclusive acquired interval<extra></extra>",
        )
    )
    s.update_layout(
        scene=dict(
            xaxis_title="Marker allowance (ns)",
            yaxis_title="Speed bound (mm/s)",
            zaxis_title="Additional supported time (s)",
            aspectmode="manual",
            aspectratio=dict(x=1, y=1, z=0.8),
            camera=dict(projection=dict(type="orthographic"), eye=dict(x=1.6, y=-1.9, z=1.3)),
        ),
        height=520,
        margin=dict(l=0, r=0, t=15, b=0),
    )
    entries = [
        (
            "Witness contribution",
            f,
            "All views use acquisition 2. The teal set retains every constraint. The grey set omits the selected constraint. "
            "This geometric comparison changes no protocol acceptance or corruption threshold.",
        ),
        (
            "Space and time",
            t,
            "The vertical axis is execution time, not physical height. These are retrospective supported x–y sets under stationarity. "
            "CLOSE reuses acquisition 2. No trajectory or intervening position samples were measured.",
        ),
        (
            "Joint assumption sensitivity",
            s,
            "651 exact-model scenarios reuse one acquisition and certificate. Marker error and permitted speed are assumed parameters. "
            "Grey floor markers denote inconclusive acquired intervals, with no numeric horizon assigned.",
        ),
    ]
    content = []
    for i, (title, plot, note) in enumerate(entries):
        plot.update_layout(
            template="plotly_white",
            font=dict(family="Arial", color="#3E424C"),
            paper_bgcolor="white",
        )
        content.append(
            f"<section><h2>{title}</h2><p>{note}</p>"
            + pio.to_html(
                plot,
                include_plotlyjs=False,
                full_html=False,
                div_id=f"era-spatial-{i}",
                config=dict(responsive=True, displaylogo=False),
            )
            + "</section>"
        )
    body = (
        """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Workload location: spatial analyses</title><style>
body{font:16px/1.5 system-ui,sans-serif;color:#3E424C;background:white;margin:0 auto;max-width:1120px;padding:24px}
h1{font-size:28px;color:#00565B}h2{font-size:21px;color:#00565B}p{max-width:900px}section{border-top:1px solid #D8DEE3;padding-top:12px;margin-top:28px}
</style><h1>Workload location: spatial analyses</h1><p>Retained evidence and explicitly scoped model analyses. Drag to rotate. The witness menu changes the omitted constraint. All scripts and data are embedded for offline use.</p><script>"""
        + get_plotlyjs()
        + "</script>"
        + "".join(content)
        + "</html>"
    )
    target = output / "data/spatial-analysis.html"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("\n".join(line.rstrip() for line in body.splitlines()) + "\n")
    return target


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=PAPER)
    parser.add_argument("--interactive", action="store_true")
    args = parser.parse_args()
    summary = render(PAPER, args.output)
    if args.interactive:
        print(interactive(PAPER, args.output))
    print(json.dumps(dict(figures=list(summary["figures"]), surface=summary["surface"])))


if __name__ == "__main__":
    main()
