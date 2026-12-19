"""Replay synchronized event and protected checkpoint chains from raw artifacts."""

import base64, hashlib, json, zlib
from protocol import digest, check_record


def require(x, reason):
    if not x:
        raise ValueError(reason)


def inflate(value, maximum_bytes=128 * 1024 * 1024):
    require(len(value) <= 16 * 1024 * 1024, "Compressed artifact limit")
    raw = base64.b64decode(value, validate=True)
    decoder = zlib.decompressobj(31)
    result = decoder.decompress(raw, maximum_bytes + 1)
    require(
        len(result) <= maximum_bytes
        and not decoder.unconsumed_tail
        and decoder.eof
        and not decoder.unused_data,
        "Compressed artifact expansion, truncation or trailing data",
    )
    return result


def check_sample(value, e):
    b = check_record(e["instance_public_key_hex"], value["checkpoint_record"])
    require(
        b["stage"] == "execution-checkpoint"
        and b["attempt"] == e["attempt"]
        and b["registration_digest"] == digest(e["registration"]),
        "Checkpoint subject",
    )
    require(
        digest(value["checkpoint_record"]) == value["checkpoint_digest"]
        and b["checkpoint_index"] == value["checkpoint_index"],
        "Checkpoint commitment",
    )
    require(all(value[k] == v for k, v in b["progress"].items()), "Checkpoint progress differs")
    event = value["engine_event"]
    require(event["generated_tokens"] == len(event["token_ids"]), "Token count")
    require(
        hashlib.sha256(bytes.fromhex(event["output_bytes_hex"])).hexdigest()
        == event["output_sha256"],
        "Output bytes differ",
    )
    require(
        type(value["generated_tokens_total"]) is int and value["generated_tokens_total"] >= 0,
        "Invalid token total",
    )


def check_artifacts(completion, registration, challenge, instance, attempt):
    art = completion["checkpoint_artifacts"]
    job = completion["record"]["body"]["computation"]
    w = registration["workload"]
    raw = inflate(art["events_gzip_base64"])
    log = inflate(art["engine_log_gzip_base64"])
    task_raw = bytes.fromhex(art["task_bytes_hex"])
    task = json.loads(task_raw)
    require(hashlib.sha256(raw).hexdigest() == job["events_sha256"], "Event trace commitment")
    require(hashlib.sha256(log).hexdigest() == job["engine_log_sha256"], "Engine log commitment")
    require(hashlib.sha256(task_raw).hexdigest() == w["task_sha256"], "Registered task bytes")
    require(
        b"offloaded 37/37 layers to GPU" in log and b"CUDA0" in log,
        "Full GPU offload not documented",
    )
    checkpoints = json.loads(inflate(art["checkpoints_gzip_base64"]))
    events = [json.loads(x) for x in raw.splitlines()]
    require(len(events) == len(checkpoints) == job["event_index"], "Trace/checkpoint count")
    previous = "00" * 32
    cp_previous = "00" * 32
    last_time = 0
    last_cp_time = 0
    last_request = -1
    tokens = 0
    completed = 0
    prior = None
    reports = []
    for index, (entry, checkpoint) in enumerate(zip(events, checkpoints)):
        body = entry["body"]
        request = body["request"]
        ev = body["event"]
        phase = ev["phase"]
        rid = ev["request_id"]
        require(
            body["event_index"] == index
            and body["previous_head"] == previous
            and entry["head"] == digest(body),
            "Event chain",
        )
        previous = entry["head"]
        require(
            request["challenge"] == challenge
            and request["request_sha256"]
            == digest({k: v for k, v in request.items() if k != "request_sha256"}),
            "Fresh request commitment",
        )
        require(
            ev["request_sha256"] == request["request_sha256"] and request["request_id"] == rid,
            "Event request association",
        )
        case = task["cases"][rid % len(task["cases"])]
        public = {k: v for k, v in case.items() if k != "expected_finding"}
        prompt = task["prompt_prefix"] + json.dumps(public, sort_keys=True) + task["prompt_suffix"]
        require(
            request["prompt"] == prompt
            and request["max_tokens"] == task["maximum_tokens"]
            and request["checkpoint_tokens"] == task["checkpoint_tokens"],
            "Task request differs",
        )
        require(
            hashlib.sha256(prompt.encode()).hexdigest() == ev["prompt_sha256"], "Prompt commitment"
        )
        if phase == "request-start":
            require(
                rid == last_request + 1 and (prior is None or prior["phase"] == "request-complete"),
                "Request ordering",
            )
            last_request = rid
            prior = None
        require(rid == last_request, "Mixed request")
        require(
            ev["engine_monotonic_ns"] >= last_time
            and ev["generated_tokens"] == len(ev["token_ids"]),
            "Event counter/time",
        )
        require(0 <= ev["generated_tokens"] <= task["maximum_tokens"], "Bounded generation")
        require(
            hashlib.sha256(bytes.fromhex(ev["output_bytes_hex"])).hexdigest()
            == ev["output_sha256"],
            "Output hash",
        )
        if prior is None:
            require(
                phase == "request-start" and ev["generated_tokens"] == 0, "Missing request start"
            )
        else:
            require(
                ev["token_ids"][: len(prior["token_ids"])] == prior["token_ids"]
                and ev["output_bytes_hex"].startswith(prior["output_bytes_hex"]),
                "Output prefix differs",
            )
            if phase == "prefill-complete":
                require(
                    prior["phase"] == "request-start" and ev["generated_tokens"] == 0,
                    "Prefill sequence",
                )
            elif phase in ("token-checkpoint", "request-complete"):
                require(
                    prior["phase"] in ("prefill-complete", "token-checkpoint")
                    and ev["prefill_complete_monotonic_ns"] > 0,
                    "Missing synchronized prefill",
                )
                if phase == "token-checkpoint":
                    require(
                        ev["generated_tokens"] > prior["generated_tokens"]
                        and ev["generated_tokens"] % task["checkpoint_tokens"] == 0,
                        "Checkpoint stride",
                    )
            else:
                raise ValueError("Unexpected event phase")
        cp = check_record(instance, checkpoint)
        require(
            cp["stage"] == "execution-checkpoint"
            and cp["attempt"] == attempt
            and cp["registration_digest"] == digest(registration),
            "Protected checkpoint subject",
        )
        require(
            cp["checkpoint_index"] == index and cp["previous_checkpoint"] == cp_previous,
            "Protected checkpoint chain",
        )
        cp_previous = digest(checkpoint)
        require(
            cp["guest_monotonic_ns"] >= max(last_cp_time, ev["engine_monotonic_ns"]),
            "Checkpoint time precedes completed engine work",
        )
        last_cp_time = cp["guest_monotonic_ns"]
        progress = cp["progress"]
        require(
            progress["trace_head"] == previous
            and progress["engine_event"] == ev
            and progress["event_index"] == index + 1,
            "Engine/checkpoint association",
        )
        require(
            progress["completed_requests"] == completed
            and progress["generated_tokens_total"] == tokens + ev["generated_tokens"],
            "Cumulative progress counters",
        )
        if phase == "request-complete":
            tokens += ev["generated_tokens"]
            completed += 1
            text = bytes.fromhex(ev["output_bytes_hex"]).decode(errors="replace")
            try:
                report = json.loads(text)
            except ValueError:
                report = {}
            reports.append(
                dict(
                    request_id=rid,
                    case_id=case["case_id"],
                    output=text,
                    expected=case["expected_finding"],
                    label_agreement=report.get("finding") == case["expected_finding"],
                    interval_monotonic_ns=[
                        ev["request_start_monotonic_ns"],
                        ev["engine_monotonic_ns"],
                    ],
                    output_sha256=ev["output_sha256"],
                )
            )
        prior = ev
        last_time = ev["engine_monotonic_ns"]
    require(
        prior and prior["phase"] == "request-complete" and job["trace_head"] == previous,
        "Incomplete final request",
    )
    require(
        job["generated_tokens_total"] == tokens and job["completed_requests"] == completed,
        "Completion counters",
    )
    require(
        job["output_sha256"] == prior["output_sha256"],
        "Final output differs from the committed request",
    )
    return dict(
        checkpoints=len(checkpoints),
        completed_requests=completed,
        generated_tokens=tokens,
        label_agreement=sum(x["label_agreement"] for x in reports),
        reports=reports,
        scope="Protected runtime event-chain replay and recorded GPU offload. No independent mathematical LLM inference oracle.",
    )
