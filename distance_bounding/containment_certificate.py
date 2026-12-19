"""Exact rational enclosure checks for four-witness ball constraints.

An untrusted certificate producer supplies nonnegative integer weights. The
checker recomputes the weighted enclosing ball and its containment in a box.
This consumes valid physical bounds. It cannot establish their RF validity.
"""

from fractions import Fraction as Q
from itertools import combinations


def subsets(max_bad):
    if max_bad not in (0, 1):
        raise ValueError("Only four-honest and at-most-one-bad profiles are implemented")
    return list(combinations(range(4), 4 - max_bad))


def enclosure(anchors, bounds, weights, selected):
    if len(anchors) != 4 or len(bounds) != 4 or len(weights) != 4:
        raise ValueError("Four constraints required")
    if any(type(w) is not int or w < 0 for w in weights) or not sum(weights):
        raise ValueError("Nonnegative weights with positive sum required")
    if any(weights[i] for i in range(4) if i not in selected):
        raise ValueError("Weight refers to an excluded witness")
    if any(len(p) != 3 or any(type(x) is not int for x in p) for p in anchors):
        raise ValueError("Integer 3D references required")
    if any(type(b) is not int or b < 0 for b in bounds):
        raise ValueError("Nonnegative integer upper bounds required")
    total = sum(weights)
    centre = [sum(Q(w) * p[k] for w, p in zip(weights, anchors)) / total for k in range(3)]
    r2 = sum(
        Q(w) * (b * b - sum(x * x for x in p)) for w, p, b in zip(weights, anchors, bounds)
    ) / total + sum(x * x for x in centre)
    return centre, r2


def verify_containment(anchors, bounds, zone, delta, certificate, max_bad=0):
    """Return geometry-only support. All inputs are retained evidence/references.

    Robust appraisal checks an enclosure for EVERY candidate honest subset.
    A single convenient triple or majority vote is insufficient.
    """
    try:
        selected_sets = subsets(max_bad)
        if len(zone) != 3 or any(
            len(edge) != 2 or any(type(x) is not int for x in edge) or edge[0] > edge[1]
            for edge in zone
        ):
            return False
        if type(delta) is not int or delta < 0 or len(certificate["weights"]) != len(selected_sets):
            return False
        feasible = certificate["nonempty_point"]
        if len(feasible) != 3 or any(type(x) is not int for x in feasible):
            return False
        nonempty = False
        for chosen, weights in zip(selected_sets, certificate["weights"]):
            centre, r2 = enclosure(anchors, bounds, weights, chosen)
            if all(
                sum((x - y) ** 2 for x, y in zip(feasible, anchors[i])) <= bounds[i] ** 2
                for i in chosen
            ):
                nonempty = True
            if r2 < 0:
                continue  # Weighted inequality proves this component empty.
            margins = [min(q - lo - delta, hi - delta - q) for q, (lo, hi) in zip(centre, zone)]
            if any(m < 0 or r2 > m * m for m in margins):
                return False
        return nonempty
    except (KeyError, ValueError, TypeError, ZeroDivisionError):
        return False


def uniform_certificate(point, max_bad=0):
    return {
        "nonempty_point": point,
        "weights": [[int(i in subset) for i in range(4)] for subset in subsets(max_bad)],
    }
