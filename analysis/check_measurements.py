"""Check the reduced exports and report the scope of each measurement."""

import json
from pathlib import Path
from statistics import median

DATA = Path(__file__).resolve().parents[1] / "data"


def load(name):
    return json.loads((DATA / (name + ".json")).read_text())


def check(name, observed, expected):
    if observed != expected:
        raise ValueError(f"{name}: expected {expected}, found {observed}")
    print(f"{name}: {observed}")


def main():
    checks = load("measured-qwen-checkpoint-pipeline")
    markers = [record for record in checks if record["phase"] == "token-checkpoint"]
    latency = [(record["ready_ns"] - record["event_ns"]) / 1e6 for record in markers]
    check("Inference phase records", len(load("measured-qwen-inference-phases")), 434)
    check("Progress checkpoints", len(latency), 2604)
    check("Median time to signed checkpoint (ms)", round(median(latency), 3), 0.377)
    check(
        "Radio exchanges in the timing series",
        len(load("radio-timing-blueprint")["exchanges"]),
        121,
    )
    check("Separate B03 diagnostic exchanges", len(load("b03-radio-diagnostics")["exchanges"]), 195)
    renewal = load("evaluation-latency")["renewal"]
    check("Complete evidence renewals", len(renewal["total_s"]), 2)
    check(
        "Median renewal time including collection (s)", round(median(renewal["total_s"]), 2), 77.35
    )
    spatial = load("spatial-analysis")
    start, end = spatial["coverage"]["execution_interval_runtime_ns"]
    check("Separate spatial analysis interval (ns)", end - start, 203429418242)
    check("Model sensitivity cases", len(spatial["sweep"]["cells"]), 651)


if __name__ == "__main__":
    main()
