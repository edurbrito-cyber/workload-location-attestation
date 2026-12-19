"""Reappraise a single synthetic location round under three spatial policies."""

import sys
from pathlib import Path

root = Path(__file__).resolve().parent
sys.path[:0] = [
    str(root / name)
    for name in ("workload_location", "distance_bounding", "distance_bounding/firmware")
]
from location_session_model import validate_location_envelope
from synthetic import fixture


def main():
    print("Synthetic round with four witnesses and simulated hardware evidence")
    for zone, expected, description in [
        ("installation", "supported", "The feasible region fits inside the approved zone."),
        ("room", "inconclusive", "The evidence leaves containment unresolved."),
        ("outside", "contradicted", "The feasible region and approved zone are disjoint."),
    ]:
        example = fixture(zone=zone)
        profile = example["profile"]
        opening = validate_location_envelope(example["opening"], profile)
        state = dict(sequence=opening["sequence"], anchor=opening["anchor"], last_value=opening)
        decision = validate_location_envelope(example["rounded"], profile, state)
        finding = decision["finding"]
        if finding != expected:
            raise RuntimeError(f"Unexpected result for {zone}: {finding}")
        print(f"{finding:14} {description}")


if __name__ == "__main__":
    main()
