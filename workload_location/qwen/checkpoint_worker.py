#!/usr/bin/env python3
"""Resident, bounded inference requests with synchronized token event records."""

import argparse, ctypes, hashlib, json, os, subprocess, sys, threading, time
from pathlib import Path


def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def digest(x):
    return hashlib.sha256(canonical(x)).hexdigest()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--root", type=Path, required=True)
    p.add_argument("--challenge", required=True)
    p.add_argument("--gpu-uuid", required=True)
    p.add_argument("--maximum-ms", type=int, required=True)
    a = p.parse_args()
    task = json.loads((a.root / "task.json").read_text())
    out = a.root / "task-output"
    out.mkdir()
    lib = ctypes.CDLL("libcuda.so.1")
    device = ctypes.c_int()
    uuid = (ctypes.c_ubyte * 16)()
    if (
        lib.cuInit(0)
        or lib.cuDeviceGet(ctypes.byref(device), 0)
        or lib.cuDeviceGetUuid(uuid, device)
    ):
        raise ValueError("CUDA identity")
    if bytes(uuid).hex() != a.gpu_uuid:
        raise ValueError("Unregistered GPU")
    stop = threading.Event()

    def controls():
        for line in sys.stdin:
            if line.strip() == "STOP":
                stop.set()
                return

    threading.Thread(target=controls, daemon=True).start()
    environment = dict(
        os.environ, LD_LIBRARY_PATH=str(a.root) + ":" + os.environ.get("LD_LIBRARY_PATH", "")
    )
    log = (out / "engine.stderr").open("w")
    engine = subprocess.Popen(
        [str(a.root / "checkpoint-infer"), str(a.root / "model.gguf"), str(a.root)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=log,
        text=True,
        bufsize=1,
        env=environment,
    )
    start = time.monotonic_ns()
    requests = 0
    tokens = 0
    events = 0
    chain = "00" * 32
    last = None
    trace = (out / "events.jsonl").open("wb")
    try:
        ready = json.loads(engine.stdout.readline())
        if ready["phase"] != "model-ready":
            raise ValueError("Model did not start")
        while not stop.is_set() and time.monotonic_ns() - start < a.maximum_ms * 1000000:
            case = task["cases"][requests % len(task["cases"])]
            public_case = {k: v for k, v in case.items() if k != "expected_finding"}
            request = dict(
                request_id=requests,
                challenge=a.challenge,
                case_id=case["case_id"],
                max_tokens=task["maximum_tokens"],
                checkpoint_tokens=task["checkpoint_tokens"],
                prompt=task["prompt_prefix"]
                + json.dumps(public_case, sort_keys=True)
                + task["prompt_suffix"],
            )
            request["request_sha256"] = digest(request)
            engine.stdin.write(json.dumps(request) + "\n")
            engine.stdin.flush()
            while True:
                line = engine.stdout.readline()
                if not line:
                    raise ValueError("Inference engine ended")
                event = json.loads(line)
                if (
                    event["request_sha256"] != request["request_sha256"]
                    or event["request_id"] != requests
                ):
                    raise ValueError("Request association")
                if (
                    hashlib.sha256(bytes.fromhex(event["output_bytes_hex"])).hexdigest()
                    != event["output_sha256"]
                ):
                    raise ValueError("Output commitment")
                body = dict(request=request, event=event, previous_head=chain, event_index=events)
                chain = digest(body)
                trace.write(canonical(dict(body=body, head=chain)) + b"\n")
                trace.flush()
                events += 1
                last = dict(
                    type="progress",
                    workload_kind="registered-qwen-checkpoint-stream",
                    generated_tokens_total=tokens + event["generated_tokens"],
                    completed_requests=requests,
                    event_index=events,
                    trace_head=chain,
                    engine_event=event,
                    worker_monotonic_ns=time.monotonic_ns(),
                )
                print(json.dumps(last, separators=(",", ":")), flush=True)
                if event["phase"] == "request-complete":
                    break
            tokens += event["generated_tokens"]
            requests += 1
            if events >= 12000:
                raise ValueError("Trace budget")
        engine.stdin.write('{"op":"stop"}\n')
        engine.stdin.flush()
        engine.stdin.close()
        engine.wait(timeout=30)
        trace.close()
        log.close()
        if engine.returncode or not last:
            raise ValueError("Engine did not complete")
        raw = (out / "events.jsonl").read_bytes()
        stderr = (out / "engine.stderr").read_bytes()
        result = dict(
            last,
            type="complete",
            generated_tokens_total=tokens,
            completed_requests=requests,
            output_sha256=last["engine_event"]["output_sha256"],
            gpu_uuid_hex=a.gpu_uuid,
            elapsed_ns=time.monotonic_ns() - start,
            events_sha256=hashlib.sha256(raw).hexdigest(),
            engine_log_sha256=hashlib.sha256(stderr).hexdigest(),
            termination="authorised_stop" if stop.is_set() else "lifetime_limit",
        )
        print(json.dumps(result, separators=(",", ":")), flush=True)
    finally:
        if engine.poll() is None:
            engine.terminate()
            engine.wait(timeout=15)


if __name__ == "__main__":
    main()
