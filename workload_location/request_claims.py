"""Request statements derived from an authenticated completed parent session."""

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path

from protocol import canonical, digest
from comet_finality import require, verify_final
from location_session_model import validate_location_envelope
from session_spatial import map_time
from verify_session import verify_manifest
from qwen.checkpoint_verify import check_artifacts, inflate


@dataclass
class Parent:
    source: Path
    result: dict
    profile: dict
    value: dict
    evidence: dict
    events: list
    checkpoints: list
    requests: dict
    proof_sha256: str


def load_parent(source):
    """Recheck committed history and trace. Raw vendor appraisal is a prerequisite."""
    source = Path(source).resolve()
    verify_manifest(source)
    result = json.loads((source / "result.json").read_text())
    profile = json.loads((source / "session-profile.json").read_text())
    transactions = sorted(
        (json.loads(path.read_text())["value"]["sequence"], path)
        for path in source.rglob("transaction.json")
        if (path.parent / "finality.json").exists() and not path.parent.name.startswith("node")
    )
    state = dict(sequence=0, anchor="", closed=False)
    final = None
    for _, path in transactions:
        tx = json.loads(path.read_text())
        proof = json.loads((path.parent / "finality.json").read_text())
        require(bytes.fromhex(proof["transaction_hex"]) == canonical(tx), "Parent proof inclusion")
        value = validate_location_envelope(tx, profile, state)
        require(verify_final(profile["committee"], proof) == value, "Parent finality value")
        state = dict(
            sequence=value["sequence"],
            anchor=value["anchor"],
            closed=value["kind"] == "CLOSE" or value["finding"] != "supported",
            last_value=value,
        )
        final = tx
    require(
        final is not None
        and final["value"]["kind"] == "CLOSE"
        and final["value"]["finding"] == "supported",
        "Supported completed parent required",
    )
    value, evidence = final["value"], final["evidence"]
    require(
        value["attempt"] == result["attempt"]
        and value["instance_public_key_hex"] == result["instance_public_key_hex"],
        "Parent metadata subject",
    )
    completion = evidence["completion"]
    facts = check_artifacts(
        completion,
        evidence["registration"],
        evidence["challenge"],
        evidence["instance_public_key_hex"],
        evidence["attempt"],
    )
    events = [
        json.loads(line)
        for line in inflate(completion["checkpoint_artifacts"]["events_gzip_base64"]).splitlines()
    ]
    checkpoints = json.loads(inflate(completion["checkpoint_artifacts"]["checkpoints_gzip_base64"]))
    requests = {}
    for index, entry in enumerate(events):
        request, event = entry["body"]["request"], entry["body"]["event"]
        rid = event["request_id"]
        if event["phase"] == "request-start":
            requests[rid] = dict(request=request, start_checkpoint_index=index)
        if event["phase"] == "request-complete":
            require(
                event["request_start_monotonic_ns"]
                <= events[requests[rid]["start_checkpoint_index"]]["body"]["event"][
                    "engine_monotonic_ns"
                ]
                <= event["engine_monotonic_ns"],
                "Request interval contradicts event ordering",
            )
            requests[rid].update(
                end_checkpoint_index=index,
                event=event,
                interval_ns=[event["request_start_monotonic_ns"], event["engine_monotonic_ns"]],
            )
    require(len(requests) == facts["completed_requests"], "Derived request count")
    return Parent(
        source,
        result,
        profile,
        value,
        evidence,
        events,
        checkpoints,
        requests,
        hashlib.sha256((source / "close/finality.json").read_bytes()).hexdigest(),
    )


def statement(parent, request_id):
    require(request_id in parent.requests, "Unknown request")
    row = parent.requests[request_id]
    event = row["event"]
    return dict(
        schema="era.derived-request-location.v1",
        scope="A request generated under the registered parent procedure. Shared parent evidence is required.",
        parent_attempt=parent.value["attempt"],
        parent_sid=parent.value["sid"],
        parent_anchor=parent.value["anchor"],
        parent_proof_sha256=parent.proof_sha256,
        registration_digest=digest(parent.evidence["registration"]),
        instance_public_key_hex=parent.evidence["instance_public_key_hex"],
        hardware=parent.evidence["registration"]["hardware"],
        region=dict(identifier=parent.profile["zone_id"], bounds_mm=parent.profile["zone_mm"]),
        model_sha256=parent.evidence["registration"]["workload"]["model_sha256"],
        request_id=request_id,
        request_sha256=row["request"]["request_sha256"],
        prompt_sha256=event["prompt_sha256"],
        output_sha256=event["output_sha256"],
        start_checkpoint_index=row["start_checkpoint_index"],
        end_checkpoint_index=row["end_checkpoint_index"],
        interval_runtime_ns=row["interval_ns"],
        interval_reference_ns=map_time(parent.evidence["clock_map"], *row["interval_ns"]),
        assurance_scope=parent.value["assurance_scope"],
    )


def verify_request(claim, parent, expected_request, returned_output=None):
    """Validate a child statement against the caller's expected request and parent."""
    require(claim["schema"] == "era.derived-request-location.v1", "Request statement schema")
    require(
        claim["request_id"] == expected_request["request_id"]
        and claim["request_sha256"] == expected_request["request_sha256"],
        "Expected request differs",
    )
    rid = claim["request_id"]
    require(type(rid) is int and rid in parent.requests, "Unknown request")
    row = parent.requests[rid]
    require(expected_request == row["request"], "Expected input differs from registered procedure")
    expected = statement(parent, rid)
    for key in [
        "parent_attempt",
        "parent_sid",
        "parent_anchor",
        "parent_proof_sha256",
        "registration_digest",
        "instance_public_key_hex",
        "hardware",
        "region",
        "model_sha256",
        "request_sha256",
        "prompt_sha256",
        "assurance_scope",
    ]:
        require(claim[key] == expected[key], "Request parent/input binding differs: " + key)
    first, last = claim["start_checkpoint_index"], claim["end_checkpoint_index"]
    require(
        type(first) is int and type(last) is int and 0 <= first <= last < len(parent.checkpoints),
        "Request checkpoint range",
    )
    end_event = parent.events[last]["body"]["event"]
    require(end_event["phase"] == "request-complete", "End checkpoint is not a completed request")
    require(
        first == row["start_checkpoint_index"] and last == row["end_checkpoint_index"],
        "Request checkpoint selection differs",
    )
    require(claim["output_sha256"] == expected["output_sha256"], "Committed request output differs")
    if returned_output is not None:
        require(
            hashlib.sha256(returned_output).hexdigest() == claim["output_sha256"],
            "Returned request output differs",
        )
    interval = claim["interval_runtime_ns"]
    require(
        len(interval) == 2
        and all(type(x) is int for x in interval)
        and interval[0] <= row["interval_ns"][0] <= row["interval_ns"][1] <= interval[1],
        "Claimed interval omits request execution",
    )
    require(
        claim["interval_reference_ns"] == map_time(parent.evidence["clock_map"], *interval),
        "Request reference-time interval differs",
    )
    coverage = parent.value["coverage_runtime_ns"]
    if interval[0] < coverage[0] or interval[1] > coverage[1]:
        return dict(
            finding="inconclusive",
            reason="Requested interval exceeds verified parent coverage",
            request_id=rid,
            supported_parent_interval_ns=coverage,
        )
    return dict(
        finding="supported",
        request_id=rid,
        interval_runtime_ns=interval,
        interval_reference_ns=claim["interval_reference_ns"],
        parent_anchor=parent.value["anchor"],
        output_sha256=claim["output_sha256"],
    )
