"""Verify CPU bindings and execution history with accepted external appraisals."""

import hashlib
import json
from protocol import (
    validate_registration,
    digest,
    attempt_id,
    check_record,
    cpu_binding,
    gpu_challenge,
)
from verify_cpu import verify_report, require
from model import infer, model_bytes


def check_envelope(bundle, registration, challenge, stage, nonce, certs):
    validate_registration(registration)
    r = registration
    body = bundle["record"]["body"]
    require(
        body["schema"] == "era.workload-record.v1" and body["stage"] == stage,
        "Execution phase mismatch",
    )
    require(
        body["attempt"] == attempt_id(r, challenge) and body["registration_digest"] == digest(r),
        "Execution registration/attempt mismatch",
    )
    public = body["instance_public_key_hex"]
    check_record(public, bundle["record"])
    require(len(bytes.fromhex(public)) == 32, "Instance public key length")
    require(
        hashlib.sha256((certs / "vcek.pem").read_bytes()).hexdigest()
        == r["hardware"]["cpu_vcek_sha256"],
        "Unregistered CPU endorsement",
    )
    report = bytes.fromhex(bundle["cpu_report_hex"])
    verify_report(report, r["hardware"]["cpu_launch_measurement"], certs / "vcek.pem")
    require(report[80:144] == cpu_binding(body), "CPU report does not bind execution record")
    gpu = bytes.fromhex(bundle["gpu_evidence_bytes_hex"])
    require(json.loads(gpu) == bundle["gpu_evidence"], "GPU evidence representation mismatch")
    require(
        hashlib.sha256(gpu).hexdigest() == body["gpu_evidence_sha256"], "GPU evidence hash mismatch"
    )
    expected = gpu_challenge(stage, body["attempt"], public, nonce)
    require(body["gpu_nonce_hex"] == expected, "GPU attestation nonce binding mismatch")
    if stage == "prepared":
        require(body["challenge_hex"] == challenge, "Preparation challenge mismatch")
        require(
            body["execution_integrity_profile"] == r["policy"]["execution_integrity_profile"],
            "Execution trust profile mismatch",
        )
        if r["policy"]["execution_integrity_profile"] == "measured-image-v1":
            require(
                body["execution_image_policy_sha256"] == r["execution_image"]["policy_sha256"],
                "Execution image policy differs from accepted registration",
            )
    else:
        require(body["nonce"] == nonce, "Completion challenge mismatch")
    return body


def check_execution_history(
    registration, challenge, prepared, start, complete, round_facts, controls, progress
):
    """Pure binding/state checks after vendor quote and source-record appraisal."""
    qwen = registration["workload"]["kind"] == "registered-qwen-triage-stream"
    if not qwen:
        require(
            hashlib.sha256(model_bytes()).hexdigest() == registration["workload"]["model_sha256"],
            "No independent oracle for this registered model",
        )
    p = prepared["record"]["body"]
    public = p["instance_public_key_hex"]
    s = check_record(public, start)
    f = check_record(public, complete["record"])
    attempt = attempt_id(registration, challenge)
    expected = dict(
        schema="era.execution-radio-binding.v1",
        attempt=attempt,
        registration_digest=digest(registration),
        instance_public_key_hex=public,
        prepared_digest=digest(p),
        start_digest=digest(s),
    )
    require(
        round_facts.get("execution_binding") == expected,
        "Witness acquisition is not bound to this execution",
    )
    require(
        round_facts["responder_factory_id"] == registration["hardware"]["responder_factory_id"],
        "Witnessed responder differs from registered hardware",
    )
    require(
        round_facts["acquisition_policy"]["receiver_enforcement"]
        == dict(profile=1, threshold=registration["policy"]["receiver_gate_threshold"]),
        "Receiver acquisition policy differs from registration",
    )
    failed = [
        dict(
            index=step["index"],
            witness=step.get("witness"),
            outcome=step["outcome"],
            matched=step["complete_matched_exchanges"],
        )
        for step in round_facts["steps"]
        if step["outcome"] != 0 or step["complete_matched_exchanges"] <= 0
    ]
    require(
        len(round_facts["steps"]) == 4 and not failed,
        "Incomplete successful ranging coverage: " + str(failed),
    )
    require(
        s["stage"] == "started" and s["attempt"] == attempt and s["prepared_digest"] == digest(p),
        "Start association mismatch",
    )
    require(
        s["registration_digest"] == digest(registration)
        and s["instance_public_key_hex"] == public
        and f["instance_public_key_hex"] == public,
        "Start/completion instance identity mismatch",
    )
    require(
        s["nonce"] == controls["start"]["body"]["nonce"] and s["process_running"],
        "Start authorisation mismatch",
    )
    require(
        controls["start"]["body"]["op"] == "start"
        and controls["start"]["body"]["attempt"] == attempt
        and controls["start"]["body"]["prepared_digest"] == digest(p),
        "Start control scope mismatch",
    )
    require(
        f["stage"] == "complete"
        and f["attempt"] == attempt
        and f["registration_digest"] == digest(registration),
        "Completion attempt mismatch",
    )
    require(
        f["start_digest"] == digest(s) and f["prepared_digest"] == digest(p),
        "Completion predecessor mismatch",
    )
    require(f["nonce"] == controls["finish"]["body"]["nonce"], "Completion authorisation mismatch")
    require(
        controls["finish"]["body"]["op"] == "finish"
        and controls["finish"]["body"]["attempt"] == attempt
        and controls["finish"]["body"]["start_digest"] == digest(s)
        and controls["finish"]["body"]["witness_round_context"] == round_facts["context"]
        and controls["finish"]["body"]["witness_final_head"] == round_facts["final_head"],
        "Completion control scope mismatch",
    )
    require(
        f["witness_round_context"] == round_facts["context"]
        and f["witness_final_head"] == round_facts["final_head"],
        "Completion witness history mismatch",
    )
    require(
        digest(progress) == f["progress_records_digest"]
        and progress == complete["progress_records"],
        "Progress history mismatch",
    )
    require(
        len(progress) == 8 and len(controls["progress"]) == 8,
        "Incomplete execution/acquisition coverage",
    )
    require(
        p["guest_monotonic_ns"] <= s["guest_monotonic_ns"], "Preparation/start clock order mismatch"
    )
    counter = "generated_chunks" if qwen else "completed_batches"
    previous = s["first_progress"][counter]
    observed = []
    last_time = s["guest_monotonic_ns"]
    nonces = [challenge, controls["start"]["body"]["nonce"], controls["finish"]["body"]["nonce"]]
    for i, record in enumerate(progress):
        b = check_record(public, record)
        radio = b["radio_binding"]
        step = round_facts["steps"][i // 2]
        require(
            b["stage"] == "progress" and b["attempt"] == attempt and b["start_digest"] == digest(s),
            "Progress execution mismatch",
        )
        require(
            b["instance_public_key_hex"] == public
            and b["registration_digest"] == digest(registration),
            "Progress instance mismatch",
        )
        require(b["guest_monotonic_ns"] >= last_time, "Execution clock went backwards")
        last_time = b["guest_monotonic_ns"]
        require(
            b["process_running"] and b["worker_error"] is None,
            "Registered workload stopped during acquisition",
        )
        request = controls["progress"][i]["body"]
        require(
            request["op"] == "progress"
            and request["attempt"] == attempt
            and request["nonce"] == b["nonce"]
            and request["radio_binding"] == radio,
            "Progress authorisation mismatch",
        )
        nonces.append(b["nonce"])
        require(
            radio["index"] == i // 2
            and radio["phase"] == ("after" if i % 2 else "before")
            and radio["round_context"] == round_facts["context"],
            "Progress radio ordering mismatch",
        )
        require(
            radio["step_context"] == step["step_context"], "Progress names another radio session"
        )
        if i % 2:
            require(
                radio["head"] == step["head"],
                "Progress does not follow the measured witness receipt",
            )
        else:
            require(
                radio["head"] == step["previous_head"], "Progress acquisition predecessor mismatch"
            )
        count = b["progress"][counter]
        require(type(count) is int and count >= previous, "Workload progress counter rollback")
        if i % 2:
            require(count > previous, "No inference progress during this witness acquisition")
        if not qwen:
            require(b["progress"]["last_counter"] == count - 1, "Progress batch/counter mismatch")
            ref = infer(challenge, b["progress"]["last_counter"])
            require(
                all(ref[k] == b["progress"][k] for k in ["input_sha256", "output_sha256"]),
                "Progress inference output mismatch",
            )
        previous = count
        observed.append(count)
    require(f["guest_monotonic_ns"] >= last_time, "Completion precedes acquisition progress")
    job = f["computation"]
    require(
        job["job"] == registration["workload"]["kind"] and job["challenge_hex"] == challenge,
        "Completed workload identity mismatch",
    )
    require(
        job["model_sha256"] == registration["workload"]["model_sha256"]
        and job["gpu_uuid_hex"] == registration["hardware"]["gpu_uuid_hex"],
        "Completed model/GPU mismatch",
    )
    require(
        job["termination"] == "authorised_stop" and job[counter] >= previous,
        "Workload completion/counter mismatch",
    )
    if not qwen:
        require(
            job["last_counter"] == job["completed_batches"] - 1, "Workload batch/counter mismatch"
        )
    require(observed[-1] > observed[0], "No inference progress across acquisitions")
    require(
        len(set(nonces)) == len(nonces) and all(len(bytes.fromhex(n)) == 32 for n in nonces),
        "Reused/invalid phase challenge",
    )
    qwen_facts = None
    if qwen:
        from qwen_verify import check_qwen_artifacts

        qwen_facts = check_qwen_artifacts(complete, registration, challenge, progress)
    else:
        ref = infer(challenge, job["last_counter"])
        require(
            all(ref[k] == job[k] for k in ["input_sha256", "output_sha256"]),
            "Final inference output mismatch",
        )
    return dict(
        attempt=attempt,
        registration_digest=digest(registration),
        instance_public_key_hex=public,
        registered_output_verified=not qwen,
        progress_counters=observed,
        completed_inference_batches=job.get("completed_batches"),
        qwen_execution=qwen_facts,
        execution_coverage_scope="Fresh signed samples bracket each witness acquisition, with observed inference progress. Continuous execution and residence require separate arguments.",
        evidence_association_finding="supported under accepted laboratory execution/endpoint assumptions",
        execution_integrity_profile=registration["policy"]["execution_integrity_profile"],
        physical_location_finding=round_facts["physical_location_finding"],
        workload_location_finding="inconclusive",
        missing_contracts=[
            "qualified physical ranging and spatial/temporal coverage",
            "protected responder-to-processor attachment",
            "operator-independent controller protection",
            "measured execution-agent/runtime integrity"
            if registration["policy"]["execution_integrity_profile"] == "trusted-provisioning-v1"
            else "execution-to-processor composition qualification",
        ],
    )
