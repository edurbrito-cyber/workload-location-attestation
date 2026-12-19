"""Deterministic session appraisal and runtime admission under a named lab profile.

Vendor verification is performed outside consensus and authenticated by an
accepted evidence-appraisal authority. Validators verify the immutable receipt,
runtime signatures and all session associations. This delegation is explicit.
"""

import argparse
import json
from pathlib import Path
import sys
from protocol import digest, check_control, check_record
from comet_finality import anchor, require, verify_final


def sid_for(attempt, public, prepared_digest, profile):
    return digest(
        dict(
            domain="session/v2-lab",
            attempt=attempt,
            instance_public_key_hex=public,
            prepared_digest=prepared_digest,
            profile_digest=digest(profile),
        )
    )


def validate_envelope(envelope, profile, state=None):
    if envelope.get("value", {}).get("schema") == "era.location-session-value.v3-lab":
        from location_session_model import validate_location_envelope

        return validate_location_envelope(envelope, profile, state)
    require(set(envelope) == {"value", "evidence", "appraisal"}, "Envelope fields")
    v, e = envelope["value"], envelope["evidence"]
    require(v["schema"] == "era.session-value.v2-lab", "Value schema")
    require(v["profile_digest"] == digest(profile), "Accepted profile changed")
    require(v["evidence_digest"] == digest(e), "Evidence digest mismatch")
    require(v["anchor"] == anchor(v, profile["committee"]["chain_id"]), "Value anchor")
    require(v["finding"] == "supported", "Pilot accepts supported progress decisions only")
    require(type(v["sequence"]) is int and v["sequence"] >= 1, "Application sequence")
    receipt = check_control(profile["appraisal_authority"], envelope["appraisal"])
    require(
        receipt
        == dict(
            op="appraise-session-evidence",
            evidence_digest=digest(e),
            value_digest=digest(v),
            profile_digest=digest(profile),
        ),
        "Appraisal receipt scope",
    )
    require(v["kind"] in ("OPEN", "ROUND", "CLOSE"), "Application decision kind")
    require(
        v["sid"]
        == sid_for(e["attempt"], e["instance_public_key_hex"], e["prepared_digest"], profile),
        "Session ID",
    )
    require(
        v["attempt"] == e["attempt"]
        and v["instance_public_key_hex"] == e["instance_public_key_hex"],
        "Subject association",
    )
    pub = e["instance_public_key_hex"]
    registration = None
    if profile["policy"].get("require_registration"):
        from protocol import validate_registration, attempt_id

        registration = validate_registration(e["registration"])
        require(
            attempt_id(registration, e["challenge"]) == v["attempt"],
            "Registered attempt association",
        )
    if state:
        require(
            v["sequence"] == state.get("sequence", 0) + 1
            and v["parent"] == state.get("anchor", ""),
            "Sequence or predecessor",
        )
        if state.get("sequence", 0):
            require(
                v["sid"] == state["sid"] and v["kind"] != "OPEN" and not state.get("closed", False),
                "Session lifecycle",
            )
        else:
            require(v["kind"] == "OPEN", "Opening required")
    hw = e["hardware"]
    body = check_record(pub, hw["record"])
    require(
        body["attempt"] == v["attempt"] and body["instance_public_key_hex"] == pub,
        "Hardware subject",
    )
    if registration:
        require(
            body["registration_digest"] == digest(registration), "Hardware registration association"
        )
    require(
        body.get("session_id") == v["sid"] and body.get("session_round") == v["round"],
        "Hardware session context",
    )
    require(body["stage"] == "refresh", "Fresh hardware envelope required")
    from protocol import cpu_binding, gpu_challenge

    report = bytes.fromhex(hw["cpu_report_hex"])
    require(
        len(report) == 1184 and report[80:144] == cpu_binding(body), "CPU report-data association"
    )
    import hashlib

    raw = bytes.fromhex(hw["gpu_evidence_bytes_hex"])
    require(
        hashlib.sha256(raw).hexdigest() == body["gpu_evidence_sha256"]
        and json.loads(raw) == hw["gpu_evidence"],
        "GPU evidence digest",
    )
    require(
        body["gpu_nonce_hex"] == gpu_challenge("refresh", v["attempt"], pub, body["nonce"]),
        "GPU nonce association",
    )
    require(
        e["hardware_appraisal"]["cpu_signature_and_tcb_valid"]
        and e["hardware_appraisal"]["gpu_signature_and_references_valid"],
        "Accepted hardware appraisal",
    )
    require(
        v["valid_until_runtime_ns"] == body["guest_monotonic_ns"] + profile["policy"]["permit_ns"],
        "Fixed permit derivation",
    )
    if v["kind"] == "OPEN":
        require(v["round"] == 0 and v["sequence"] == 1 and v["parent"] == "", "Opening order")
        require(body["checkpoint_digest"] == e["prepared_digest"], "Opening hardware checkpoint")
    elif v["kind"] == "CLOSE":
        closing = check_record(pub, e["closing"])
        final = check_record(pub, e["completion"]["record"])
        require(
            closing["stage"] == "session-completed"
            and closing["session_id"] == v["sid"]
            and closing["session_round"] == v["round"]
            and closing["parent_anchor"] == v["parent"],
            "Closing checkpoint",
        )
        require(
            closing["completion_digest"] == digest(e["completion"]["record"]),
            "Closing output association",
        )
        require(body["checkpoint_digest"] == digest(e["closing"]), "Closing hardware association")
        require(
            final["stage"] == "complete"
            and final["attempt"] == v["attempt"]
            and final["computation"]["termination"] == "authorised_stop",
            "Successful registered completion",
        )
        require(
            v["output_digest"] == closing["output_digest"] == final["computation"]["output_sha256"],
            "Returned output digest",
        )
        from model import infer

        expected = infer(e["challenge"], final["computation"]["last_counter"])
        require(
            all(final["computation"][k] == expected[k] for k in ("input_sha256", "output_sha256")),
            "Completed GPU output differs from CPU oracle",
        )
        require(
            final["computation"]["gpu_uuid_hex"] == registration["hardware"]["gpu_uuid_hex"],
            "Completion GPU identity",
        )
        require(
            v["sequence"] == v["round"] + 2 and v["round"] == profile["policy"]["rounds"],
            "Closing sequence",
        )
        require(
            v["coverage_runtime_ns"] == [e["start_runtime_ns"], closing["guest_monotonic_ns"]],
            "Closure coverage",
        )
    else:
        before = check_record(pub, e["before"])
        after = check_record(pub, e["after"])
        for item in (before, after):
            require(
                item["attempt"] == v["attempt"]
                and item["session_id"] == v["sid"]
                and item["session_round"] == v["round"],
                "Checkpoint session",
            )
            require(item["parent_anchor"] == v["parent"], "Checkpoint parent")
        require(
            before["stage"] == "session-before" and after["stage"] == "session-after",
            "Checkpoint stages",
        )
        require(after["before_digest"] == digest(e["before"]), "Before/after association")
        require(body["checkpoint_digest"] == digest(e["after"]), "Refresh after association")
        require(
            after["progress"]["completed_batches"] > before["progress"]["completed_batches"],
            "No covered GPU progress",
        )
        require(before["process_running"] and after["process_running"], "Stopped workload")
        require(
            e["radio"]["context"] == after["radio_context"]
            and e["radio"]["final_head"] == after["radio_head"],
            "Radio return binding",
        )
        binding = e["radio"]["execution_binding"]
        require(
            binding["session_id"] == v["sid"]
            and binding["session_round"] == v["round"]
            and binding["parent_anchor"] == v["parent"]
            and binding["before_digest"] == digest(e["before"]),
            "Radio opening binding",
        )
        require(
            len(e["radio"]["steps"]) == 4
            and all(
                x["outcome"] == 0 and x["complete_matched_exchanges"] > 0
                for x in e["radio"]["steps"]
            ),
            "Incomplete radio acquisition",
        )
        progress = e["progress"]
        require(len(progress) == 8, "Four execution brackets required")
        require(
            after["progress_records_digest"] == digest(progress),
            "After checkpoint history commitment",
        )
        previous = before["progress"]["completed_batches"]
        for i, signed in enumerate(progress):
            p = check_record(pub, signed)
            require(
                p["attempt"] == v["attempt"] and p["process_running"] and p["worker_error"] is None,
                "Progress execution identity or status",
            )
            rb = p["radio_binding"]
            step = e["radio"]["steps"][i // 2]
            require(
                rb["round_context"] == e["radio"]["context"]
                and rb["index"] == i // 2
                and rb["phase"] == ("after" if i % 2 else "before"),
                "Progress ordering",
            )
            require(
                rb["step_context"] == step["step_context"]
                and rb["head"] == step["head" if i % 2 else "previous_head"],
                "Progress receipt binding",
            )
            count = p["progress"]["completed_batches"]
            require(
                count >= previous and (not i % 2 or count > previous), "GPU counter did not advance"
            )
            previous = count
            from model import infer

            expected = infer(e["challenge"], p["progress"]["last_counter"])
            require(
                all(p["progress"][k] == expected[k] for k in ("input_sha256", "output_sha256")),
                "Registered GPU sample differs from CPU oracle",
            )
        require(
            after["progress"]["completed_batches"] >= previous, "Post-acquisition progress rollback"
        )
        require(v["round"] >= 1 and v["sequence"] == v["round"] + 1, "Acquisition sequence")
        require(
            v["coverage_runtime_ns"] == [e["start_runtime_ns"], after["guest_monotonic_ns"]],
            "Coverage interval",
        )
        require(
            profile["policy"]["stationary_installation_assumed"] is True,
            "This pilot requires the declared continuity premise",
        )
    return v


class Admission:
    def __init__(self, profile, sid):
        self.profile, self.sid = profile, sid
        self.sequence, self.parent, self.last_height = 0, "", 0
        self.valid_until, self.failed, self.closed = 0, False, False

    def accept(self, proof, now_upper_ns):
        require(not self.failed and not self.closed, "Session is terminal")
        v = verify_final(self.profile["committee"], proof)
        require(
            v["sid"] == self.sid and v["profile_digest"] == digest(self.profile),
            "Admission context",
        )
        require(
            v["sequence"] == self.sequence + 1
            and v["parent"] == self.parent
            and proof["height"] > self.last_height,
            "Admission order",
        )
        require(v["finding"] == "supported", "Unsupported decision cannot renew")
        require(
            now_upper_ns <= v["valid_until_runtime_ns"], "Delivered finality permit has expired"
        )
        if self.sequence:
            if now_upper_ns > self.valid_until:
                self.failed = True
                raise ValueError("Previous permit expired before renewal")
        self.sequence, self.parent = v["sequence"], v["anchor"]
        self.last_height, self.valid_until = proof["height"], v["valid_until_runtime_ns"]
        self.closed = v["kind"] == "CLOSE"
        return v

    def may_open(self, now_upper_ns):
        require(self.sequence > 0 and not self.failed and not self.closed, "No live permit")
        if now_upper_ns > self.valid_until:
            self.failed = True
            raise ValueError("Session permit expired")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--profile", required=True, type=Path)
    p.add_argument("--state", required=True)
    a = p.parse_args()
    validate_envelope(json.load(sys.stdin), json.loads(a.profile.read_text()), json.loads(a.state))


if __name__ == "__main__":
    main()
