"""Signed inference-rate windows for matched resident protocol controls."""

import secrets
import time
from protocol import check_record
from comet_finality import require


def progress_window(before_record, after_record, public, attempt):
    before = check_record(public, before_record)
    after = check_record(public, after_record)
    for record in [before, after]:
        require(
            record["attempt"] == attempt
            and record["runtime_state"] == "running"
            and record["worker_returncode"] is None,
            "Performance window lost its worker",
        )
    a, b = before["progress"], after["progress"]
    ea, eb = a["engine_event"], b["engine_event"]
    duration = eb["engine_monotonic_ns"] - ea["engine_monotonic_ns"]
    tokens = b["generated_tokens_total"] - a["generated_tokens_total"]
    count_a = a["completed_requests"] + int(ea["phase"] == "request-complete")
    count_b = b["completed_requests"] + int(eb["phase"] == "request-complete")
    require(duration > 0 and tokens > 0 and count_b >= count_a, "Invalid inference-rate window")
    return dict(
        engine_interval_ns=[ea["engine_monotonic_ns"], eb["engine_monotonic_ns"]],
        status_interval_ns=[before["guest_monotonic_ns"], after["guest_monotonic_ns"]],
        generated_tokens=tokens,
        completed_requests=count_b - count_a,
        tokens_per_second=tokens * 1e9 / duration,
        requests_per_second=(count_b - count_a) * 1e9 / duration,
        scope="Native engine-marker interval and signed progress counters. Both conditions retain the measured runtime and token-checkpoint signing.",
    )


def start_window(rpc, run, attempt, public):
    time.sleep(2)
    nonce = secrets.token_hex(32)
    response = rpc(
        dict(op="session-status", attempt=attempt, nonce=nonce, collect_hardware=False),
        run,
        "performance-start",
    )
    body = check_record(public, response["record"])
    require(body["nonce"] == nonce and body["attempt"] == attempt, "Window-start association")
    return response["record"], time.monotonic_ns()


def end_window(rpc, run, attempt, public, before, began, seconds):
    deadline = began + int(seconds * 1e9)
    overrun = time.monotonic_ns() > deadline
    while time.monotonic_ns() < deadline:
        time.sleep(min(1, (deadline - time.monotonic_ns()) / 1e9))
    nonce = secrets.token_hex(32)
    response = rpc(
        dict(op="session-status", attempt=attempt, nonce=nonce, collect_hardware=False),
        run,
        "performance-end",
    )
    body = check_record(public, response["record"])
    require(body["nonce"] == nonce, "Window-end freshness")
    return dict(
        progress_window(before, response["record"], public, attempt),
        target_seconds=seconds,
        cycle_overran_window=overrun,
    )
