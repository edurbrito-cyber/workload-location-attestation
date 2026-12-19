"""Exact conditional DS-TWR ratio arithmetic, evaluated by the assessor.

No radio profile is accepted by these functions. Marker, clock, receiver and
common-frame assumptions must be established separately.
"""

from fractions import Fraction


def estimate(ra, rb, da, db):
    ra, rb, da, db = map(Fraction, (ra, rb, da, db))
    if min(ra, rb) <= 0 or min(da, db) < 0:
        raise ValueError("Invalid elapsed intervals")
    n = ra * rb - da * db
    if n < 0:
        raise ValueError("Negative ratio numerator")
    return n / (ra + rb + da + db)


def constant_clock_upper(ra, rb, da, db, minimum_rate):
    lower = Fraction(minimum_rate)
    if not 0 < lower <= 1:
        raise ValueError("Clock floor must be in (0,1]")
    return estimate(ra, rb, da, db) / lower


def interval_clock_upper(ra, rb, da, db, a_lower, a_upper, b_lower, b_upper):
    al, au, bl, bu = map(Fraction, (a_lower, a_upper, b_lower, b_upper))
    if not 0 < al <= au or not 0 < bl <= bu:
        raise ValueError("Invalid rate intervals")
    # The ratio increases in both round intervals and decreases in both reply
    # intervals on the nonnegative domain. This permits independent rates.
    return estimate(Fraction(ra) / al, Fraction(rb) / bl, Fraction(da) / au, Fraction(db) / bu)


def constant_clock_error_upper(ra, rb, da, db, minimum_rate, maximum_rate, allowance):
    """Conditional bound with constant endpoint rates and one-sided errors.

    `allowance` is a reference-time allowance for round understatement and
    reply overstatement, including receiver advance and TX-marker uncertainty.
    Clock-normalised timestamp error is bounded by maximum_rate * allowance.
    The two endpoint rates can differ. Each must remain constant during this
    exchange. Their harmonic factor has the stated common lower bound.
    """
    lower, upper, error = map(Fraction, (minimum_rate, maximum_rate, allowance))
    if not 0 < lower <= upper or error < 0:
        raise ValueError("Invalid rate/error profile")
    ra, rb, da, db = map(Fraction, (ra, rb, da, db))
    if min(ra, rb) <= 0 or min(da, db) < 0:
        raise ValueError("Invalid elapsed intervals")
    e = upper * error
    # Preserve the exact outward enclosure when a lower reply clips at zero.
    return estimate(ra + e, rb + e, max(Fraction(0), da - e), max(Fraction(0), db - e)) / lower


def correlated_clock_error_upper(ra, rb, da, db, minimum_rate, maximum_rate, allowance, variation):
    """Bounded departure from one reference rate per endpoint in one exchange.

    Each endpoint has a reference rate k in [lower, upper]. Each measured
    interval has an average rate within absolute nominal-rate variation nu
    of that endpoint's k. Additive marker error is at most (upper+nu)*allowance
    in nominal time units. These are conditional premises, never estimated
    from a small nominal range or agreement of endpoint clocks.
    """
    lower, upper, error, nu = map(Fraction, (minimum_rate, maximum_rate, allowance, variation))
    values = tuple(map(Fraction, (ra, rb, da, db)))
    if not 0 < lower <= upper or not 0 <= nu < lower or error < 0 or min(values) <= 0:
        raise ValueError("Invalid correlated clock/error profile")
    marker = (upper + nu) * error
    # d >= (lower-nu)*T-marker implies this bound on every true duration.
    duration = max((d + marker) / (lower - nu) for d in values)
    discrepancy = nu * duration + marker
    a, b, c, d = values
    return (
        estimate(
            a + discrepancy,
            b + discrepancy,
            max(Fraction(0), c - discrepancy),
            max(Fraction(0), d - discrepancy),
        )
        / lower
    )
