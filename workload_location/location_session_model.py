"""Three-valued workload-location appraisal with explicit laboratory contracts."""

import json
from pathlib import Path
import sys

sys.path.append(str(Path(__file__).resolve().parent / "qwen"))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from protocol import (
    canonical,
    digest,
    check_record,
    check_control,
    attempt_id,
    cpu_binding,
    gpu_challenge,
    validate_registration,
)
from comet_finality import require, anchor, verify_final
from session_spatial import constraints, geometric, permit, map_time
from model import infer

SCHEMA = "era.location-session-value.v3-lab"
CUT_DOMAIN = b"ERA-CLOCK-CUT1\0"


def signed(record, e, stage=None):
    b = check_record(e["instance_public_key_hex"], record)
    require(
        b["attempt"] == e["attempt"]
        and b["registration_digest"] == digest(e["registration"])
        and b["instance_public_key_hex"] == e["instance_public_key_hex"],
        "Execution subject association",
    )
    if stage is not None:
        require(b["stage"] == stage, "Execution stage")
    return b


def sample(value, e):
    if e["registration"]["workload"]["kind"] == "registered-qwen-checkpoint-stream":
        from checkpoint_verify import check_sample

        check_sample(value, e)
        return
    ref = infer(e["challenge"], value["last_counter"])
    require(
        all(value[k] == ref[k] for k in ("input_sha256", "output_sha256")),
        "GPU sample differs from CPU oracle",
    )
    require(
        value["completed_batches"] == value["last_counter"] + 1, "GPU progress counter relationship"
    )


def progress_count(value, e):
    return value[
        "generated_tokens_total"
        if e["registration"]["workload"]["kind"] == "registered-qwen-checkpoint-stream"
        else "completed_batches"
    ]


def hardware(e, sid, round_index, checkpoint):
    h = e["hardware"]
    b = signed(h["record"], e, "refresh")
    require(
        b["session_id"] == sid
        and b["session_round"] == round_index
        and b["checkpoint_digest"] == checkpoint,
        "Hardware refresh scope",
    )
    raw = bytes.fromhex(h["gpu_evidence_bytes_hex"])
    import hashlib

    require(
        json.loads(raw) == h["gpu_evidence"]
        and hashlib.sha256(raw).hexdigest() == b["gpu_evidence_sha256"],
        "GPU evidence bytes",
    )
    require(
        b["gpu_nonce_hex"]
        == gpu_challenge("refresh", e["attempt"], e["instance_public_key_hex"], b["nonce"]),
        "GPU challenge scope",
    )
    report = bytes.fromhex(h["cpu_report_hex"])
    require(len(report) == 1184 and report[80:144] == cpu_binding(b), "CPU report-data binding")
    f = e["hardware_appraisal"]
    require(
        f["cpu_signature_and_tcb_valid"] is True
        and f["gpu_signature_and_references_valid"] is True,
        "Accepted hardware appraisal",
    )
    return b


def cut_request(sid, j, parent, before, profile, mapping):
    deadline = before["body"]["guest_monotonic_ns"] + profile["policy"]["round_deadline_ns"]
    return dict(
        chain_id=profile["committee"]["chain_id"],
        sid=sid,
        round=j,
        parent=parent,
        before_digest=digest(before),
        profile_digest=digest(profile),
        deadline_runtime_ns=deadline,
        deadline_reference_ns=map_time(mapping, deadline, deadline)[1],
    )


def verify_cut(certificates, expected, committee):
    require(len(certificates) >= 3, "Quorum cutoff statements required")
    members = {m["address_hex"]: m["clock_public_key_hex"] for m in committee["members"]}
    seen = set()
    for c in certificates:
        b = c["body"]
        address = b["address_hex"]
        require(
            address in members and address not in seen, "Distinct registered clock signers required"
        )
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(members[address])).verify(
            bytes.fromhex(c["signature_hex"]), CUT_DOMAIN + canonical(b)
        )
        require(
            set(b)
            == set(expected)
            | {"schema", "address_hex", "reference_time_lower_ns", "reference_time_upper_ns"},
            "Clock statement fields",
        )
        require(
            b["schema"] == "era.appraiser-clock-cut.v1"
            and all(b[k] == v for k, v in expected.items()),
            "Clock cutoff context",
        )
        lo, hi = b["reference_time_lower_ns"], b["reference_time_upper_ns"]
        require(
            type(lo) is int
            and type(hi) is int
            and lo >= expected["deadline_reference_ns"]
            and hi - lo == 2 * committee["clock_uncertainty_ns"],
            "Clock cutoff has not passed",
        )
        seen.add(address)
    return True


def base_result(previous):
    return dict(
        finding="inconclusive",
        physical_location_finding="inconclusive",
        coverage_runtime_ns=(previous or {}).get("coverage_runtime_ns", []),
        valid_until_runtime_ns=0,
        reasons=[],
        spatial=None,
        spatial_constraints=[],
        assurance_scope="Conditional on the fixed laboratory contracts",
        gap_interval_runtime_ns=[],
        complete_workload_credential=None,
    )


def appraise(v, e, profile, previous):
    r = base_result(previous)
    kind = v["kind"]
    sid = v["sid"]
    j = v["round"]
    prepared = signed(e["prepared_record"], e, "prepared")
    require(digest(prepared) == e["prepared_digest"], "Prepared checkpoint commitment")
    mapping = e["clock_map"]
    require(
        mapping["runtime_origin_ns"] == prepared["guest_monotonic_ns"]
        and mapping["reference_high_ns"] >= mapping["reference_low_ns"]
        and mapping["maximum_relative_rate_ppb"] == profile["policy"]["maximum_relative_rate_ppb"],
        "Accepted clock mapping",
    )
    require(v["clock_map_digest"] == digest(mapping), "Clock mapping digest")
    if previous:
        require(
            previous["clock_map_digest"] == v["clock_map_digest"],
            "Clock-map replacement requires a new session",
        )
    if kind == "OPEN":
        h = hardware(e, sid, 0, e["prepared_digest"])
        require(j == 0 and v["sequence"] == 1 and not previous, "Opening sequence")
        r.update(
            finding="supported",
            valid_until_runtime_ns=h["guest_monotonic_ns"]
            + profile["policy"]["bootstrap_limit_ns"],
            reasons=[
                "Opening authenticates the context and permits bootstrap. No completed location interval is asserted."
            ],
        )
        return r
    require(
        previous and previous["finding"] == "supported" and previous["kind"] != "CLOSE",
        "Supported live predecessor required",
    )
    start = signed(e["started"], e, "started")
    require(
        start["process_running"] and start["prepared_digest"] == e["prepared_digest"],
        "Registered start",
    )
    first = (
        start["execution_start_monotonic_ns"]
        if profile["policy"].get("coverage_start") == "before-worker-launch"
        else start["guest_monotonic_ns"]
    )
    require(
        prepared["guest_monotonic_ns"] <= first <= start["guest_monotonic_ns"],
        "Procedure start boundary",
    )
    covered = previous["coverage_runtime_ns"]
    left = covered[1] if covered else first
    if covered:
        require(covered[0] == first, "Coverage start changed")
    if kind == "FAIL":
        if e.get("status_record") is None:
            before = signed(e["before"], e, "session-before")
            require(
                before["session_id"] == sid
                and before["session_round"] == j
                and before["parent_anchor"] == v["parent"],
                "Unavailable-runtime cutoff context",
            )
            req = cut_request(sid, j, v["parent"], e["before"], profile, mapping)
            verify_cut(e["cut_statements"], req, profile["committee"])
            r.update(
                gap_interval_runtime_ns=[left, req["deadline_runtime_ns"]],
                reasons=[
                    "Required runtime/evidence records are unavailable after a quorum-authenticated deadline."
                ],
            )
            return r
        status = signed(e["status_record"], e, "session-status")
        require(
            status["session_id"] == sid
            and status["session_round"] == j
            and status["parent_anchor"] == v["parent"],
            "Failure status scope",
        )
        if e.get("hardware") is not None:
            h = hardware(e, sid, j, digest(e["status_record"]))
            require(status["guest_monotonic_ns"] <= h["guest_monotonic_ns"], "Status/refresh order")
        r["gap_interval_runtime_ns"] = [left, status["guest_monotonic_ns"]]
        if status["worker_returncode"] is not None and status["runtime_state"] == "running":
            r.update(
                finding="contradicted",
                reasons=["The approved GPU procedure terminated before authorized completion."],
            )
        else:
            before = signed(e["before"], e, "session-before")
            require(
                before["session_id"] == sid
                and before["parent_anchor"] == v["parent"]
                and before["session_round"] == j,
                "Cutoff checkpoint scope",
            )
            req = cut_request(sid, j, v["parent"], e["before"], profile, mapping)
            verify_cut(e["cut_statements"], req, profile["committee"])
            r["gap_interval_runtime_ns"][1] = max(
                status["guest_monotonic_ns"], req["deadline_runtime_ns"]
            )
            r["reasons"] = [
                "Required acquisition evidence is incomplete after a quorum-authenticated deadline."
            ]
        return r
    if kind == "CLOSE":
        close = signed(e["closing"], e, "session-completed")
        final = signed(e["completion"]["record"], e, "complete")
        computation = final["computation"]
        require(
            close["session_id"] == sid
            and close["session_round"] == j
            and close["parent_anchor"] == v["parent"],
            "Closing scope",
        )
        require(
            close["completion_digest"] == digest(e["completion"]["record"])
            and close["output_digest"] == computation["output_sha256"],
            "Completion commitment",
        )
        require(
            computation["termination"] == "authorised_stop"
            and computation["gpu_uuid_hex"] == e["registration"]["hardware"]["gpu_uuid_hex"],
            "Registered successful completion",
        )
        if e["registration"]["workload"]["kind"] == "registered-qwen-checkpoint-stream":
            from checkpoint_verify import check_artifacts

            facts = check_artifacts(
                e["completion"],
                e["registration"],
                e["challenge"],
                e["instance_public_key_hex"],
                e["attempt"],
            )
            require(
                all(
                    first
                    <= q["interval_monotonic_ns"][0]
                    <= q["interval_monotonic_ns"][1]
                    <= close["guest_monotonic_ns"]
                    for q in facts["reports"]
                ),
                "Request outside the claimed execution interval",
            )
        else:
            sample(computation, e)
        require(
            j == profile["policy"]["rounds"]
            and previous["kind"] == "ROUND"
            and previous["round"] == j,
            "Complete round history required",
        )
        h = hardware(e, sid, j, digest(e["closing"]))
        end = close["guest_monotonic_ns"]
        records = previous["spatial_constraints"]
    else:
        require(kind == "ROUND" and j == previous["round"] + 1, "Acquisition index")
        before = signed(e["before"], e, "session-before")
        after = signed(e["after"], e, "session-after")
        for x in (before, after):
            require(
                x["session_id"] == sid
                and x["session_round"] == j
                and x["parent_anchor"] == v["parent"],
                "Checkpoint context",
            )
            require(x["process_running"], "Stopped GPU worker")
            sample(x["progress"], e)
        require(
            before["start_digest"] == digest(start)
            and after["before_digest"] == digest(e["before"]),
            "Execution checkpoint chain",
        )
        require(
            before["guest_monotonic_ns"] >= left
            and before["guest_monotonic_ns"] + profile["policy"]["runtime_clock_uncertainty_ns"]
            <= previous["valid_until_runtime_ns"],
            "Round admission deadline",
        )
        require(
            progress_count(after["progress"], e) > progress_count(before["progress"], e),
            "No registered execution progress",
        )
        radio = e["radio"]
        progress = e["progress"]
        binding = radio["execution_binding"]
        require(
            all(
                binding[k] == expected
                for k, expected in dict(
                    attempt=e["attempt"],
                    registration_digest=digest(e["registration"]),
                    instance_public_key_hex=e["instance_public_key_hex"],
                    prepared_digest=e["prepared_digest"],
                    start_digest=digest(start),
                    session_id=sid,
                    session_round=j,
                    parent_anchor=v["parent"],
                    before_digest=digest(e["before"]),
                ).items()
            ),
            "Radio opening binding",
        )
        require(
            radio["context"] == after["radio_context"]
            and radio["final_head"] == after["radio_head"],
            "Radio return binding",
        )
        require(
            radio["responder_factory_id"] == e["registration"]["hardware"]["responder_factory_id"],
            "Responder identity",
        )
        require(
            radio["acquisition_policy"]["receiver_enforcement"]
            == dict(profile=1, threshold=profile["policy"]["receiver_gate_threshold"]),
            "Receiver policy",
        )
        require(
            len(progress) == 8 and digest(progress) == after["progress_records_digest"],
            "Progress history commitment",
        )
        count = progress_count(before["progress"], e)
        last = before["guest_monotonic_ns"]
        for i, record in enumerate(progress):
            p = signed(record, e, "progress")
            b = p["radio_binding"]
            step = radio["steps"][i // 2]
            require(
                p["process_running"] and p["worker_error"] is None, "Registered worker interruption"
            )
            require(
                b["round_context"] == radio["context"]
                and b["index"] == i // 2
                and b["phase"] == ("after" if i % 2 else "before"),
                "Progress ordering",
            )
            require(
                b["step_context"] == step["step_context"]
                and b["head"] == step["head" if i % 2 else "previous_head"],
                "Progress radio head",
            )
            require(
                last <= p["guest_monotonic_ns"] <= after["guest_monotonic_ns"],
                "Execution time ordering",
            )
            n = progress_count(p["progress"], e)
            require(n >= count and (not i % 2 or n > count), "GPU progress counter rollback")
            sample(p["progress"], e)
            last = p["guest_monotonic_ns"]
            count = n
        require(progress_count(after["progress"], e) >= count, "Post-acquisition counter rollback")
        h = hardware(e, sid, j, digest(e["after"]))
        require(
            after["guest_monotonic_ns"] <= h["guest_monotonic_ns"],
            "Refresh precedes acquisition completion",
        )
        end = after["guest_monotonic_ns"]
        try:
            records = constraints(radio, progress, profile)
        except ValueError as error:
            r.update(
                reasons=[
                    "Source observations do not instantiate the accepted spatial contract: "
                    + str(error)
                ],
                gap_interval_runtime_ns=[left, end],
            )
            return r
        if end + profile["policy"]["runtime_clock_uncertainty_ns"] > min(
            previous["valid_until_runtime_ns"],
            before["guest_monotonic_ns"] + profile["policy"]["round_deadline_ns"],
        ):
            r.update(
                reasons=["Acquisition completed after its admitted deadline."],
                gap_interval_runtime_ns=[left, end],
            )
            return r
    require(end >= left, "Coverage cannot run backwards")
    spatial = geometric(records, [left, end], profile, e["geometry_certificate"])
    r.update(
        spatial=spatial, spatial_constraints=records, physical_location_finding=spatial["finding"]
    )
    if spatial["maximum_observation_age_ns"] > profile["policy"]["maximum_observation_age_ns"]:
        r.update(
            reasons=["Observation age exceeds the accepted coverage contract."],
            gap_interval_runtime_ns=[left, end],
        )
        return r
    if not spatial["nonempty_certificate_valid"]:
        r.update(
            physical_location_finding="inconclusive",
            reasons=["No accepted nonempty region certificate."],
            gap_interval_runtime_ns=[left, end],
        )
        return r
    if spatial["finding"] != "supported":
        reason = (
            "The entire attachment-expanded possible region is disjoint from the claimed zone."
            if spatial["finding"] == "contradicted"
            else "The entire attachment-expanded possible region is not certified inside the claimed zone."
        )
        r.update(finding=spatial["finding"], reasons=[reason], gap_interval_runtime_ns=[left, end])
        return r
    r.update(
        finding="supported",
        coverage_runtime_ns=[first, end],
        reasons=[
            "Execution and full-space spatial/temporal contracts pass under the fixed laboratory premises."
        ],
    )
    if kind == "CLOSE":
        require(
            end <= previous["valid_until_runtime_ns"], "Completion after the last supported horizon"
        )
        r["complete_workload_credential"] = dict(
            attempt=e["attempt"],
            registration_digest=digest(e["registration"]),
            hardware=e["registration"]["hardware"],
            zone_id=profile["zone_id"],
            zone_mm=profile["zone_mm"],
            interval_runtime_ns=[first, end],
            interval_reference_ns=map_time(mapping, first, end),
            output_sha256=e["completion"]["record"]["body"]["computation"]["output_sha256"],
            assurance_scope="Conditional laboratory credential with explicit fixed assumptions",
        )
    else:
        r["valid_until_runtime_ns"] = permit(
            records, h["guest_monotonic_ns"], end, profile, e["geometry_certificate"]
        )
    return r


def validate_location_envelope(envelope, profile, state=None):
    require(set(envelope) == {"value", "evidence", "appraisal"}, "Envelope fields")
    v, e = envelope["value"], envelope["evidence"]
    require(v["schema"] == SCHEMA, "Location value schema")
    require(
        v["profile_digest"] == digest(profile) and v["evidence_digest"] == digest(e),
        "Profile/evidence commitments",
    )
    require(v["anchor"] == anchor(v, profile["committee"]["chain_id"]), "Stable value anchor")
    require(
        profile["policy"]["laboratory_assumptions_accepted"] is True,
        "Explicit laboratory assumption acceptance required",
    )
    receipt = check_control(profile["appraisal_authority"], envelope["appraisal"])
    require(
        receipt
        == dict(
            op="appraise-session-evidence",
            evidence_digest=digest(e),
            value_digest=digest(v),
            profile_digest=digest(profile),
        ),
        "Accepted delegated appraisal scope",
    )
    validate_registration(e["registration"])
    import hashlib
    from model import model_bytes

    if e["registration"]["workload"]["kind"] == "registered-int32-mlp-stream":
        require(
            e["registration"]["workload"]["model_sha256"]
            == hashlib.sha256(model_bytes()).hexdigest(),
            "No enrolled independent oracle for this workload",
        )
    else:
        require(
            e["registration"]["workload"]["kind"] == "registered-qwen-checkpoint-stream",
            "Unenrolled workload semantics",
        )
    require(
        e["registration"]["region"]["identifier"] == profile["zone_id"],
        "Registered region differs from accepted spatial profile",
    )
    require(
        attempt_id(e["registration"], e["challenge"]) == e["attempt"] == v["attempt"],
        "Fresh registered attempt",
    )
    from session_model import sid_for

    require(
        v["sid"]
        == sid_for(e["attempt"], e["instance_public_key_hex"], e["prepared_digest"], profile)
        and v["instance_public_key_hex"] == e["instance_public_key_hex"],
        "Session/instance association",
    )
    previous = (state or {}).get("last_value")
    if state is not None:
        require(
            v["sequence"] == state.get("sequence", 0) + 1
            and v["parent"] == state.get("anchor", "")
            and not state.get("closed", False),
            "Application history",
        )
    require(v["kind"] in ("OPEN", "ROUND", "CLOSE", "FAIL"), "Decision kind")
    if previous:
        require(
            v["sid"] == previous["sid"] and v["parent"] == previous["anchor"], "Predecessor session"
        )
    expected = appraise(v, e, profile, previous)
    require(
        all(v.get(k) == x for k, x in expected.items()),
        "Proposed finding differs from deterministic appraisal",
    )
    return v


class LocationAdmission:
    def __init__(self, profile, sid):
        self.profile, self.sid = profile, sid
        self.sequence, self.parent, self.last_height = 0, "", 0
        self.valid_until, self.failed, self.closed = 0, False, False
        self.coverage = []

    def accept(self, proof, now_upper_ns):
        require(not self.closed, "Closed session")
        v = verify_final(self.profile["committee"], proof)
        require(
            v["schema"] == SCHEMA
            and v["sid"] == self.sid
            and v["profile_digest"] == digest(self.profile),
            "Location admission context",
        )
        require(
            v["sequence"] == self.sequence + 1
            and v["parent"] == self.parent
            and proof["height"] > self.last_height,
            "Location admission order",
        )
        if v["finding"] == "supported" and v["kind"] != "CLOSE":
            require(
                not self.failed and now_upper_ns <= v["valid_until_runtime_ns"],
                "Supported permit expired or invalidated",
            )
            if self.sequence:
                require(
                    now_upper_ns <= self.valid_until, "Predecessor permit expired before renewal"
                )
        if v["finding"] != "supported":
            require(v["valid_until_runtime_ns"] == 0, "Negative finding must not carry a permit")
            self.failed = True
        if v["kind"] == "CLOSE":
            require(
                not self.failed
                and v["finding"] == "supported"
                and v["complete_workload_credential"] is not None,
                "Complete supported closure required",
            )
            self.closed = True
        if self.coverage:
            require(
                v["coverage_runtime_ns"]
                and v["coverage_runtime_ns"][0] == self.coverage[0]
                and v["coverage_runtime_ns"][1] >= self.coverage[1],
                "Coverage prefix cannot be erased",
            )
        self.sequence, self.parent, self.last_height = v["sequence"], v["anchor"], proof["height"]
        self.valid_until, self.coverage = v["valid_until_runtime_ns"], v["coverage_runtime_ns"]
        return v

    def may_open(self, now_upper_ns):
        require(
            self.sequence > 0 and not self.closed and not self.failed, "No live supported permit"
        )
        if now_upper_ns > self.valid_until:
            self.failed = True
            raise ValueError("Location-session permit expired")
