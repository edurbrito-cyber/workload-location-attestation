"""Authenticate a data-only model blob into private guest RAM before loading."""

import hashlib, time
from pathlib import Path


def load_model(policy, output=Path("/run/era-model"), source=None):
    data = policy["model_data"]
    workload = policy["workload"]
    if (
        data["device"] != "/dev/vda"
        or data["name"] != "model.gguf"
        or data["sha256"] != workload["model_sha256"]
        or workload["assets"].get("model.gguf") != data["sha256"]
        or type(data["bytes"]) is not int
        or not 1 <= data["bytes"] <= 4 * 1024**3
    ):
        raise ValueError("Unapproved model-data reference")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    temporary = output / "unverified"
    target = output / "model.gguf"
    h = hashlib.sha256()
    remaining = data["bytes"]
    started = time.monotonic_ns()
    try:
        with (
            Path(source or data["device"]).open("rb", buffering=0) as incoming,
            temporary.open("xb") as outgoing,
        ):
            while remaining:
                block = incoming.read(min(8 * 1024 * 1024, remaining))
                if not block:
                    raise ValueError("Truncated model data")
                outgoing.write(block)
                h.update(block)
                remaining -= len(block)
        if h.hexdigest() != data["sha256"]:
            raise ValueError("Model-data authentication failed")
        temporary.chmod(0o400)
        temporary.rename(target)
        return target, dict(
            schema="era.authenticated-model-load.v1",
            sha256=h.hexdigest(),
            bytes=data["bytes"],
            start_monotonic_ns=started,
            ready_monotonic_ns=time.monotonic_ns(),
            scope="Hash-verified private RAM copy of a data-only model. No external code or filesystem is loaded.",
        )
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
