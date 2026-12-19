#!/usr/bin/env python3
"""Bounded Qwen incident-triage agent with registered, read-only artifact tools.

The model chooses artifact reads and reports. The scaffold executes only those
allowlisted operations. Transcript commitments report observed model output,
with no claim of an independent arithmetic oracle for LLM inference.
"""

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request


def encoded(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode()


def file_hash(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(8 * 1024**2), b""):
            h.update(block)
    return h.hexdigest()


def gpu_uuid():
    library = ctypes.CDLL("libcuda.so.1")
    if library.cuInit(0):
        raise ValueError("CUDA initialisation failed")
    device = ctypes.c_int()
    if library.cuDeviceGet(ctypes.byref(device), 0):
        raise ValueError("CUDA device unavailable")
    raw = (ctypes.c_ubyte * 16)()
    if library.cuDeviceGetUuid(raw, device):
        raise ValueError("CUDA device UUID unavailable")
    return bytes(raw).hex()


def check_action(value, case, read_names, policy):
    if not isinstance(value, dict):
        raise ValueError("Expected one JSON action")
    if value.get("action") == "read_artifact":
        if set(value) != {"action", "name"} or value["name"] not in case["artifacts"]:
            raise ValueError("Artifact outside the registered tool policy")
    elif value.get("action") == "report":
        if set(value) != {
            "action",
            "finding",
            "summary",
            "evidence_ids",
            "recommended_actions",
            "location_evidence",
        }:
            raise ValueError("Report schema mismatch")
        if value["finding"] not in ["authorisation_violation", "approved_activity", "inconclusive"]:
            raise ValueError("Unknown finding")
        if len(read_names) < policy["minimum_distinct_artifacts"]:
            raise ValueError("Insufficient distinct artifact reads")
        known_ids = {item["id"] for name in read_names for item in case["artifacts"][name]}
        if not isinstance(value["evidence_ids"], list) or not 2 <= len(value["evidence_ids"]) <= 20:
            raise ValueError("Report needs bounded evidence references")
        if any(item not in known_ids for item in value["evidence_ids"]):
            raise ValueError("Report cites unseen evidence")
        if value["location_evidence"] != "provider_declared_only":
            raise ValueError("Task records do not independently establish physical location")
        if not isinstance(value["summary"], str) or not 1 <= len(value["summary"]) <= 4000:
            raise ValueError("Bounded report summary required")
        if (
            not isinstance(value["recommended_actions"], list)
            or not 1 <= len(value["recommended_actions"]) <= 8
        ):
            raise ValueError("Bounded recommendations required")
        if any(
            not isinstance(item, str) or len(item) > 1000 for item in value["recommended_actions"]
        ):
            raise ValueError("Invalid recommendation")
    else:
        raise ValueError("Operation outside the registered tool policy")
    return value


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--runtime", type=Path, required=True)
    p.add_argument("--model", type=Path, required=True)
    p.add_argument("--task", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--challenge", required=True)
    p.add_argument("--gpu-uuid", required=True)
    p.add_argument("--maximum-ms", type=int, default=600000)
    p.add_argument("--cases", type=int, default=1)
    p.add_argument("--stream-until-stop", action="store_true")
    a = p.parse_args()
    if len(bytes.fromhex(a.challenge)) != 32 or not 1 <= a.cases <= 20:
        p.error("Invalid challenge or case count")
    os.umask(0o077)
    a.output.mkdir(parents=True, exist_ok=False)
    task_raw = a.task.read_bytes()
    task = json.loads(task_raw)
    if task["schema"] != "era.qwen-triage-task.v1" or not task["synthetic"]:
        raise ValueError("Unimplemented task profile")
    start = time.monotonic_ns()
    actual_gpu = gpu_uuid()
    if actual_gpu != a.gpu_uuid:
        raise ValueError("Unregistered CUDA device")
    model_sha = file_hash(a.model)
    stop = threading.Event()

    def stop_reader():
        for line in sys.stdin:
            if line.strip() == "STOP":
                stop.set()
                break

    if a.stream_until_stop:
        threading.Thread(target=stop_reader, daemon=True).start()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    temporary = socket.socket()
    temporary.bind(("127.0.0.1", 0))
    port = temporary.getsockname()[1]
    temporary.close()
    key = os.urandom(32).hex()
    command = [
        str(a.runtime),
        "--model",
        str(a.model),
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--api-key",
        key,
        "--ctx-size",
        "8192",
        "--n-gpu-layers",
        "99",
        "--threads",
        "8",
        "--parallel",
        "1",
        "--log-verbosity",
        "4",
    ]
    server_log = (a.output / "server.stderr").open("wb")
    server = subprocess.Popen(command, stdout=server_log, stderr=server_log)
    head = "00" * 32
    sequence = 0
    chunks = 0
    reports = []
    last_output = ""
    last_progress_ns = 0
    transcript = (a.output / "transcript.jsonl").open("wb", buffering=0)
    telemetry_stop = threading.Event()
    telemetry = (a.output / "gpu-telemetry.jsonl").open("wb", buffering=0)

    def sample_gpu():
        while not telemetry_stop.is_set():
            stamp = time.monotonic_ns()
            try:
                measured = subprocess.run(
                    [
                        "nvidia-smi",
                        "--query-gpu=uuid,utilization.gpu,memory.used,power.draw",
                        "--format=csv,noheader,nounits",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=3,
                )
                value = dict(
                    guest_monotonic_ns=stamp,
                    code=measured.returncode,
                    stdout=measured.stdout,
                    stderr=measured.stderr,
                )
            except Exception as error:
                value = dict(guest_monotonic_ns=stamp, error=str(error))
            telemetry.write(encoded(value) + b"\n")
            telemetry_stop.wait(1)

    sampler = threading.Thread(target=sample_gpu, daemon=True)
    sampler.start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def event(kind, **data):
        nonlocal head, sequence
        body = dict(
            sequence=sequence,
            kind=kind,
            guest_monotonic_ns=time.monotonic_ns(),
            previous=head,
            data=data,
        )
        head = hashlib.sha256(encoded(body)).hexdigest()
        transcript.write(encoded(dict(body=body, sha256=head)) + b"\n")
        sequence += 1
        if transcript.tell() > 64 * 1024**2:
            raise ValueError("Transcript budget exceeded")

    def progress():
        print(
            json.dumps(
                dict(
                    type="progress",
                    generated_chunks=chunks,
                    completed_cases=len(reports),
                    transcript_events=sequence,
                    transcript_head=head,
                    latest_text_sha256=hashlib.sha256(last_output.encode()).hexdigest(),
                    guest_elapsed_ns=time.monotonic_ns() - start,
                )
            ),
            flush=True,
        )

    def request(endpoint, payload=None, timeout=90):
        raw = None if payload is None else encoded(payload)
        return opener.open(
            urllib.request.Request(
                f"http://127.0.0.1:{port}" + endpoint,
                data=raw,
                headers={"Content-Type": "application/json", "Authorization": "Bearer " + key},
            ),
            timeout=timeout,
        )

    try:
        until = time.monotonic() + 90
        while True:
            if server.poll() is not None:
                raise ValueError("LLM server exited before readiness")
            try:
                with request("/health", timeout=2) as response:
                    if response.status == 200:
                        break
            except (OSError, urllib.error.HTTPError):
                if time.monotonic() > until:
                    raise ValueError("LLM server readiness timeout")
                time.sleep(0.2)
        event(
            "registered_start",
            challenge=a.challenge,
            task_sha256=hashlib.sha256(task_raw).hexdigest(),
            model_sha256=model_sha,
            runtime_sha256=file_hash(a.runtime),
            gpu_uuid_hex=actual_gpu,
            runtime_configuration=dict(context=8192, gpu_layers=99, threads=8, parallel=1),
        )
        case_index = 0
        while True:
            if time.monotonic_ns() - start > a.maximum_ms * 1000000:
                raise ValueError("Registered workload lifetime exceeded")
            case = task["cases"][case_index % len(task["cases"])]
            case_instance = case["case_id"] + "/" + str(case_index)
            read_names = set()
            system = task["instructions"] + (
                "\nReply with exactly one JSON object per turn. To read evidence use "
                '{"action":"read_artifact","name":"FILE"}. To finish use '
                '{"action":"report","finding":"authorisation_violation|approved_activity|inconclusive",'
                '"summary":"...","evidence_ids":["ID", "ID"],"recommended_actions":["..."],'
                '"location_evidence":"provider_declared_only"}. '
                "Use an allowed finding value. Available files: "
                + ", ".join(case["artifacts"])
                + "\n/no_think"
            )
            messages = [
                dict(role="system", content=system),
                dict(
                    role="user",
                    content=encoded(
                        dict(
                            case=case_instance,
                            alert=case["alert"],
                            fresh_attempt_challenge=a.challenge,
                        )
                    ).decode(),
                ),
            ]
            event("case_start", case_instance=case_instance)
            finished_case = False
            for turn in range(task["tool_policy"]["maximum_turns_per_case"]):
                payload = dict(
                    messages=messages,
                    stream=True,
                    temperature=0,
                    seed=int(a.challenge[:8], 16) & 0x7FFFFFFF,
                    max_tokens=512,
                    response_format={"type": "json_object"},
                    chat_template_kwargs={"enable_thinking": False},
                    cache_prompt=False,
                )
                event(
                    "model_request",
                    case_instance=case_instance,
                    turn=turn,
                    request_json=encoded(payload).decode(),
                )
                content = ""
                with request("/v1/chat/completions", payload) as response:
                    for raw in response:
                        if not raw.startswith(b"data: "):
                            continue
                        data = raw[6:].strip()
                        if data == b"[DONE]":
                            break
                        value = json.loads(data)
                        delta = (
                            value.get("choices", [{}])[0].get("delta", {})
                            if value.get("choices")
                            else {}
                        )
                        text = delta.get("content") or ""
                        if text:
                            content += text
                            last_output = content
                            chunks += 1
                            event("model_chunk", case_instance=case_instance, turn=turn, text=text)
                            now = time.monotonic_ns()
                            if chunks == 1 or now - last_progress_ns >= 250000000:
                                progress()
                                last_progress_ns = now
                        if len(content) > 16000:
                            raise ValueError("Model response budget exceeded")
                        if time.monotonic_ns() - start > a.maximum_ms * 1000000:
                            raise ValueError("Registered workload lifetime exceeded")
                event("model_response", case_instance=case_instance, turn=turn, text=content)
                messages.append(dict(role="assistant", content=content))
                try:
                    action = check_action(
                        json.loads(content), case, read_names, task["tool_policy"]
                    )
                except (ValueError, TypeError, KeyError) as error:
                    event("rejected_action", case_instance=case_instance, reason=str(error))
                    messages.append(
                        dict(
                            role="user",
                            content="Action rejected: "
                            + str(error)
                            + ". Return a valid JSON action.",
                        )
                    )
                    continue
                if action["action"] == "read_artifact":
                    name = action["name"]
                    result = case["artifacts"][name]
                    read_names.add(name)
                    event("tool_result", case_instance=case_instance, name=name, records=result)
                    messages.append(
                        dict(
                            role="user",
                            content=encoded(
                                dict(tool="read_artifact", name=name, records=result)
                            ).decode(),
                        )
                    )
                else:
                    report = dict(case_instance=case_instance, report=action)
                    reports.append(report)
                    event("case_report", **report)
                    finished_case = True
                    break
            if not finished_case:
                raise ValueError("Agent exhausted its bounded tool/action budget")
            case_index += 1
            progress()
            if (a.stream_until_stop and stop.is_set()) or (
                not a.stream_until_stop and case_index >= a.cases
            ):
                break
        output = encoded(reports)
        (a.output / "reports.json").write_bytes(output + b"\n")
        event(
            "registered_complete",
            completed_cases=len(reports),
            generated_chunks=chunks,
            output_sha256=hashlib.sha256(output).hexdigest(),
        )
        transcript.close()
        server.terminate()
        server.wait(timeout=15)
        server_log.close()
        telemetry_stop.set()
        sampler.join(5)
        if sampler.is_alive():
            raise ValueError("GPU telemetry sampler did not stop")
        telemetry.close()
        result = dict(
            type="complete",
            job="registered-qwen-triage-stream",
            challenge_hex=a.challenge,
            model_sha256=model_sha,
            task_sha256=hashlib.sha256(task_raw).hexdigest(),
            gpu_uuid_hex=actual_gpu,
            termination="authorised_stop" if a.stream_until_stop else "task_complete",
            generated_chunks=chunks,
            completed_cases=len(reports),
            transcript_events=sequence,
            transcript_head=head,
            transcript_sha256=file_hash(a.output / "transcript.jsonl"),
            output_sha256=hashlib.sha256(output).hexdigest(),
            gpu_telemetry_sha256=file_hash(a.output / "gpu-telemetry.jsonl"),
            server_log_sha256=file_hash(a.output / "server.stderr"),
            elapsed_ns=time.monotonic_ns() - start,
        )
        (a.output / "result.json").write_bytes(encoded(result) + b"\n")
        print(json.dumps(result), flush=True)
    finally:
        telemetry_stop.set()
        sampler.join(5)
        if not telemetry.closed:
            telemetry.close()
        if not transcript.closed:
            transcript.close()
        if server.poll() is None:
            server.terminate()
            server.wait(timeout=15)
        if not server_log.closed:
            server_log.close()


if __name__ == "__main__":
    main()
