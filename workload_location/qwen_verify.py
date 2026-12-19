"""Independently check committed Qwen tool transcripts and output associations."""

import base64
import hashlib
import json
import re
import zlib
from protocol import canonical
from qwen.triage_agent import check_action


def require(value, message):
    if not value:
        raise ValueError(message)


def unpack_gzip(value, maximum_bytes):
    packed = base64.b64decode(value, validate=True)
    require(len(packed) <= 8 * 1024**2, "Compressed Qwen artifact limit")
    decoder = zlib.decompressobj(31)
    raw = decoder.decompress(packed, maximum_bytes + 1)
    require(
        len(raw) <= maximum_bytes
        and decoder.eof
        and not decoder.unused_data
        and not decoder.unconsumed_tail,
        "Incomplete, oversized or concatenated Qwen artifact",
    )
    return raw


def check_qwen_artifacts(bundle, registration, challenge, progress):
    w = registration["workload"]
    job = bundle["record"]["body"]["computation"]
    artifacts = bundle["qwen_artifacts"]
    task_raw = bytes.fromhex(artifacts["task_bytes_hex"])
    require(
        len(task_raw) <= 128 * 1024 and hashlib.sha256(task_raw).hexdigest() == w["task_sha256"],
        "Qwen task commitment mismatch",
    )
    task = json.loads(task_raw)
    raw = unpack_gzip(artifacts["transcript_gzip_base64"], 64 * 1024**2)
    require(
        hashlib.sha256(raw).hexdigest() == job["transcript_sha256"],
        "Qwen transcript commitment mismatch",
    )
    log = (
        unpack_gzip(artifacts["server_log_gzip_base64"], 32 * 1024**2)
        if "server_log_gzip_base64" in artifacts
        else bytes.fromhex(artifacts["server_log_bytes_hex"])
    )
    require(
        hashlib.sha256(log).hexdigest() == job["server_log_sha256"], "Qwen runtime log mismatch"
    )
    telemetry = bytes.fromhex(artifacts["gpu_telemetry_bytes_hex"])
    require(
        len(telemetry) <= 1024**2
        and hashlib.sha256(telemetry).hexdigest() == job["gpu_telemetry_sha256"],
        "Qwen GPU telemetry commitment mismatch",
    )
    offloads = re.findall(r"offloaded (\d+)/(\d+) layers to GPU", log.decode(errors="replace"))
    require(
        any(int(a) == int(b) and int(a) > 0 for a, b in offloads),
        "No complete GPU layer offload recorded",
    )
    head = "00" * 32
    count = 0
    chunks = 0
    reports = []
    checkpoints = {}
    last_time = 0
    active = None
    read_names = set()
    current = ""
    response = None
    case_index = -1
    turn = -1
    complete_seen = False
    for line in raw.splitlines():
        item = json.loads(line)
        body = item["body"]
        require(
            set(item) == {"body", "sha256"}
            and body["sequence"] == count
            and body["previous"] == head,
            "Qwen transcript chain/order mismatch",
        )
        head = hashlib.sha256(canonical(body)).hexdigest()
        require(head == item["sha256"], "Qwen transcript event hash mismatch")
        require(
            type(body["guest_monotonic_ns"]) is int and body["guest_monotonic_ns"] >= last_time,
            "Qwen transcript clock order",
        )
        last_time = body["guest_monotonic_ns"]
        kind, data = body["kind"], body["data"]
        require(not complete_seen, "Qwen events after completion")
        if count == 0:
            require(kind == "registered_start", "Qwen trace lacks registered start")
        if kind == "registered_start":
            require(
                count == 0
                and data["challenge"] == challenge
                and data["model_sha256"] == w["model_sha256"]
                and data["task_sha256"] == w["task_sha256"]
                and data["runtime_sha256"] == w["binary_sha256"]
                and data["gpu_uuid_hex"] == registration["hardware"]["gpu_uuid_hex"],
                "Qwen registered start mismatch",
            )
            require(
                data["runtime_configuration"]
                == dict(context=8192, gpu_layers=99, threads=8, parallel=1),
                "Qwen runtime configuration mismatch",
            )
        elif kind == "case_start":
            require(active is None, "Qwen case restarted before report")
            case_index += 1
            case = task["cases"][case_index % len(task["cases"])]
            active = case["case_id"] + "/" + str(case_index)
            require(data["case_instance"] == active, "Qwen case identity mismatch")
            read_names = set()
            turn = -1
        elif kind == "model_request":
            require(
                active == data["case_instance"] and data["turn"] == turn + 1,
                "Qwen request order mismatch",
            )
            turn += 1
            require(
                turn < task["tool_policy"]["maximum_turns_per_case"], "Qwen tool budget exceeded"
            )
            request = json.loads(data["request_json"])
            first_input = json.loads(request["messages"][1]["content"])
            require(
                first_input
                == dict(case=active, alert=case["alert"], fresh_attempt_challenge=challenge),
                "Qwen inference input association mismatch",
            )
            require(
                request["temperature"] == 0
                and request["max_tokens"] == 512
                and request["seed"] == (int(challenge[:8], 16) & 0x7FFFFFFF)
                and request["chat_template_kwargs"] == dict(enable_thinking=False),
                "Qwen decoding profile mismatch",
            )
            current = ""
            response = None
        elif kind == "model_chunk":
            require(
                data["case_instance"] == active and data["turn"] == turn and response is None,
                "Qwen chunk association mismatch",
            )
            require(
                isinstance(data["text"], str) and len(data["text"]) > 0, "Invalid Qwen text chunk"
            )
            current += data["text"]
            chunks += 1
        elif kind == "model_response":
            require(
                data["case_instance"] == active
                and data["turn"] == turn
                and data["text"] == current,
                "Qwen response/chunk mismatch",
            )
            response = data["text"]
        elif kind in ("tool_result", "case_report", "rejected_action"):
            require(
                data["case_instance"] == active and response is not None,
                "Qwen action without model response",
            )
            try:
                action = check_action(json.loads(response), case, read_names, task["tool_policy"])
            except (ValueError, TypeError, KeyError):
                require(kind == "rejected_action", "Invalid Qwen action executed")
            else:
                require(kind != "rejected_action", "Valid Qwen action recorded as rejected")
                if kind == "tool_result":
                    require(
                        action["action"] == "read_artifact" and action["name"] == data["name"],
                        "Qwen tool differs from generated action",
                    )
                    require(
                        data["records"] == case["artifacts"][data["name"]],
                        "Qwen tool returned unregistered input",
                    )
                    read_names.add(data["name"])
                else:
                    require(
                        action["action"] == "report" and action == data["report"],
                        "Qwen report differs from generated action",
                    )
                    reports.append(dict(case_instance=active, report=action))
                    active = None
            response = None
        elif kind == "registered_complete":
            require(
                active is None
                and data["completed_cases"] == len(reports)
                and data["generated_chunks"] == chunks,
                "Qwen completion counters mismatch",
            )
            require(
                data["output_sha256"] == hashlib.sha256(canonical(reports)).hexdigest(),
                "Qwen completion output mismatch",
            )
            complete_seen = True
        else:
            raise ValueError("Unknown Qwen event")
        count += 1
        checkpoints[head] = dict(
            events=count, chunks=chunks, reports=len(reports), guest_time=last_time
        )
    submitted_reports = (
        json.loads(unpack_gzip(artifacts["reports_gzip_base64"], 2 * 1024**2))
        if "reports_gzip_base64" in artifacts
        else job["reports"]
    )
    require(
        complete_seen and len(reports) >= 1 and submitted_reports == reports,
        "Qwen output missing or substituted",
    )
    require(
        job["transcript_events"] == count
        and job["transcript_head"] == head
        and job["generated_chunks"] == chunks
        and job["completed_cases"] == len(reports),
        "Qwen final transcript association mismatch",
    )
    require(
        job["task_sha256"] == w["task_sha256"]
        and job["output_sha256"] == hashlib.sha256(canonical(reports)).hexdigest(),
        "Qwen registered task/output mismatch",
    )
    for record in progress:
        b = record["body"]
        value = b["progress"]
        point = checkpoints.get(value["transcript_head"])
        require(
            point is not None
            and point["events"] == value["transcript_events"]
            and point["chunks"] == value["generated_chunks"]
            and point["reports"] == value["completed_cases"],
            "Qwen progress not a committed trace prefix",
        )
        require(point["guest_time"] <= b["guest_monotonic_ns"], "Qwen progress predates its event")
    expected = {"AL-017": "authorisation_violation", "AL-018": "approved_activity"}
    correct = sum(
        r["report"]["finding"] == expected[r["case_instance"].split("/")[0]] for r in reports
    )
    return dict(
        output_commitment_verified=True,
        tool_transcript_verified=True,
        complete_gpu_layer_offload_recorded=True,
        completed_cases=len(reports),
        generated_content_chunks=chunks,
        expected_label_agreement_count=correct,
        semantic_correctness_guarantee=False,
        independent_llm_arithmetic_oracle=False,
        gpu_telemetry_samples=len(telemetry.splitlines()),
        telemetry_scope="Guest-collected diagnostics under the execution-runtime trust contract",
        scope="Transcript and GPU execution rely on the accepted execution-agent/runtime contract. Task quality is reported separately.",
    )
