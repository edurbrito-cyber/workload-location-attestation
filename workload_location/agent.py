#!/usr/bin/env python3
"""Resident CVM protocol endpoint. Keys live in memory, one attempt per process.

The initial installation uses explicitly trusted provisioning on a mutable root.
The same agent must enter the measured image for the operator-adversarial profile.
"""

import argparse
import base64
import ctypes
import fcntl
import hashlib
import gzip
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import threading
import time
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from protocol import (
    canonical,
    digest,
    attempt_id,
    check_control,
    sign_record,
    cpu_binding,
    gpu_challenge,
    validate_registration,
    registered_assets,
)


def file_hash(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(8 * 1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def report(data):
    class Issue(ctypes.Structure):
        _fields_ = [
            ("msg_version", ctypes.c_uint8),
            ("req_data", ctypes.c_uint64),
            ("resp_data", ctypes.c_uint64),
            ("exitinfo2", ctypes.c_uint64),
        ]

    request = ctypes.create_string_buffer(data + struct.pack("<I", 0) + b"\0" * 28, 96)
    response = ctypes.create_string_buffer(4000)
    issue = Issue(1, ctypes.addressof(request), ctypes.addressof(response), 0)
    fd = os.open("/dev/sev-guest", os.O_RDWR)
    try:
        fcntl.ioctl(fd, 0xC0205300, issue, True)
    finally:
        os.close(fd)
    status, size = struct.unpack_from("<II", response.raw)
    if status or size != 1184:
        raise ValueError("SNP report failed")
    value = response.raw[32 : 32 + size]
    if value[80:144] != data:
        raise ValueError("SNP report-data mismatch")
    return value


class Agent:
    def __init__(self, root, authority, image_policy=None):
        self.root = root
        self.authority = authority
        self.state = "new"
        self.worker = None
        self.key = Ed25519PrivateKey.generate()
        self.public = (
            self.key.public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            .hex()
        )
        self.progress = []
        self.latest = None
        self.computation = None
        self.worker_error = None
        self.lock = threading.Lock()
        self.started_ns = None
        self.image_policy = image_policy
        self.local_timings = []
        self.checkpoints = []
        self.checkpoint_head = "00" * 32
        self.current_radio_binding = None

    def record(self, stage, **fields):
        begun = time.monotonic_ns()
        record = sign_record(
            self.key,
            dict(
                schema="era.workload-record.v1",
                stage=stage,
                attempt=self.attempt,
                registration_digest=digest(self.registration),
                instance_public_key_hex=self.public,
                guest_monotonic_ns=time.monotonic_ns(),
                **fields,
            ),
        )
        committed = digest(record)
        ended = time.monotonic_ns()
        self.local_timings.append(
            dict(
                component="runtime-record",
                stage=stage,
                start_monotonic_ns=begun,
                record_ready_monotonic_ns=ended,
                duration_ns=ended - begun,
                record_digest=committed,
                clock="guest monotonic",
                scope="Record construction, registration commitment, Ed25519 signing and record digest. External transport excluded.",
            )
        )
        return record

    def timing_snapshot(self, nonce):
        if len(bytes.fromhex(nonce)) != 32:
            raise ValueError("Timing request freshness")
        return sign_record(
            self.key,
            dict(
                schema="era.local-protocol-timings.v1",
                attempt=self.attempt,
                registration_digest=digest(self.registration),
                instance_public_key_hex=self.public,
                nonce=nonce,
                guest_monotonic_ns=time.monotonic_ns(),
                measurements=list(self.local_timings),
                scope="Authenticated local components. Snapshot signing and external transport are outside each recorded component.",
            ),
        )

    def gpu(self, stage, nonce):
        challenge = gpu_challenge(stage, self.attempt, self.public, nonce)
        t = time.monotonic_ns()
        p = subprocess.run(
            [
                "nvattest",
                "collect-evidence",
                "--device",
                "gpu",
                "--nonce",
                challenge,
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=90,
        )
        value = json.loads(p.stdout)
        if value.get("result_code") != 0:
            raise ValueError("GPU evidence collection failed")
        raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
        ended = time.monotonic_ns()
        self.local_timings.append(
            dict(
                component="gpu-evidence",
                stage=stage,
                start_monotonic_ns=t,
                record_ready_monotonic_ns=ended,
                duration_ns=ended - t,
                nonce=challenge,
                clock="guest monotonic",
                scope="Local vendor collector execution and evidence serialisation. External transport excluded.",
            )
        )
        return value, raw, challenge, ended - t

    def seal_cpu(self, record):
        t = time.monotonic_ns()
        value = report(cpu_binding(record["body"]))
        raw = value.hex()
        ended = time.monotonic_ns()
        self.local_timings.append(
            dict(
                component="cpu-evidence",
                stage=record["body"]["stage"],
                start_monotonic_ns=t,
                record_ready_monotonic_ns=ended,
                duration_ns=ended - t,
                record_digest=digest(record),
                clock="guest monotonic",
                scope="Report-data hashing, SNP report ioctl and hex encoding. External transport excluded.",
            )
        )
        return dict(record=record, cpu_report_hex=raw, cpu_report_generation_ns=ended - t)

    def reader(self):
        try:
            for line in self.worker.stdout:
                if len(line) > 65536:
                    raise ValueError("Oversize worker record")
                value = json.loads(line)
                with self.lock:
                    if value["type"] == "progress":
                        if (
                            self.registration["workload"]["kind"]
                            == "registered-qwen-checkpoint-stream"
                        ):
                            if len(self.checkpoints) >= 15000:
                                raise ValueError("Checkpoint history limit")
                            checkpoint = self.record(
                                "execution-checkpoint",
                                checkpoint_index=len(self.checkpoints),
                                previous_checkpoint=self.checkpoint_head,
                                radio_binding=self.current_radio_binding,
                                progress=value,
                            )
                            self.checkpoint_head = digest(checkpoint)
                            self.checkpoints.append(checkpoint)
                            value = dict(
                                value,
                                checkpoint_digest=self.checkpoint_head,
                                checkpoint_index=len(self.checkpoints) - 1,
                                checkpoint_record=checkpoint,
                            )
                        self.latest = value
                    elif value["type"] == "complete":
                        self.computation = value
                    else:
                        raise ValueError("Unknown worker record")
            rc = self.worker.wait()
            if rc:
                raise ValueError("Registered worker failed " + str(rc))
        except Exception as e:
            self.worker_error = str(e)

    def handle(self, request):
        c = check_control(self.authority, request)
        op = c["op"]
        if op == "prepare":
            if self.state != "new":
                raise ValueError("Attempt already prepared")
            r = validate_registration(c["registration"])
            w = r["workload"]
            profile = r["policy"]["execution_integrity_profile"]
            if self.image_policy is None:
                if profile != "trusted-provisioning-v1":
                    raise ValueError("This launch has no measured-agent enrolment")
            else:
                policy = json.loads(self.image_policy)
                if profile != "measured-image-v1":
                    raise ValueError("Measured image requires its registered integrity profile")
                if (
                    hashlib.sha256(self.image_policy).hexdigest()
                    != r["execution_image"]["policy_sha256"]
                ):
                    raise ValueError("Unregistered execution image policy")
                if policy["workload"] != w or policy["authority_public"] != self.authority:
                    raise ValueError("Registration differs from measured image policy")
            paths = [
                (self.root / name, expected) for name, expected in registered_assets(w).items()
            ]
            paths.extend(
                [
                    (Path(__file__), w["agent_sha256"]),
                    (self.root / "protocol.py", w["protocol_sha256"]),
                ]
            )
            for path, expected in paths:
                if file_hash(path) != expected:
                    raise ValueError("Registration artifact differs: " + path.name)
            self.registration = r
            self.challenge = c["challenge_hex"]
            self.attempt = attempt_id(r, self.challenge)
            gpu, raw, nonce, elapsed = self.gpu("prepared", self.challenge)
            self.prepared = self.record(
                "prepared",
                challenge_hex=self.challenge,
                gpu_nonce_hex=nonce,
                gpu_evidence_sha256=hashlib.sha256(raw).hexdigest(),
                gpu_evidence_generation_ns=elapsed,
                execution_integrity_profile=profile,
                execution_image_policy_sha256=hashlib.sha256(self.image_policy).hexdigest()
                if self.image_policy is not None
                else None,
            )
            result = self.seal_cpu(self.prepared)
            result.update(gpu_evidence=gpu, gpu_evidence_bytes_hex=raw.hex())
            self.state = "prepared"
            return result
        if self.state == "new" or c["attempt"] != self.attempt:
            raise ValueError("Attempt mismatch")
        if op == "local-metrics":
            return dict(record=self.timing_snapshot(c["nonce"]))
        if op == "diagnostics":
            logs = {}
            for name in ["worker.stderr", "task-output/engine.stderr"]:
                path = self.root / name
                if path.exists():
                    logs[name] = path.read_bytes()[-65536:].decode(errors="replace")
            return dict(
                record=self.record(
                    "diagnostics",
                    nonce=c["nonce"],
                    logs=logs,
                    worker_error=self.worker_error,
                    runtime_state=self.state,
                )
            )
        if op == "start":
            if self.state != "prepared" or c["prepared_digest"] != digest(self.prepared["body"]):
                raise ValueError("Start state mismatch")
            if len(bytes.fromhex(c["nonce"])) != 32:
                raise ValueError("Start freshness")
            self.started_ns = time.monotonic_ns()
            qwen = self.registration["workload"]["kind"] in (
                "registered-qwen-triage-stream",
                "registered-qwen-checkpoint-stream",
            )
            if self.image_policy is not None or qwen:
                ready = subprocess.run(
                    ["/usr/bin/nvidia-smi", "conf-compute", "-srs", "1"],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if ready.returncode:
                    raise ValueError("GPU ready-state authorisation failed: " + ready.stderr[-300:])
            error = open(self.root / "worker.stderr", "w")
            command = [
                str(self.root / "mlp_infer"),
                self.challenge,
                str(self.root / "model.bin"),
                str(self.registration["policy"]["maximum_job_ms"]),
            ]
            if self.registration["workload"]["kind"] == "registered-qwen-checkpoint-stream":
                command = [
                    "python3",
                    "-I",
                    "-B",
                    str(self.root / "checkpoint_worker.py"),
                    "--root",
                    str(self.root),
                    "--challenge",
                    self.challenge,
                    "--gpu-uuid",
                    self.registration["hardware"]["gpu_uuid_hex"],
                    "--maximum-ms",
                    str(self.registration["policy"]["maximum_job_ms"]),
                ]
            elif qwen:
                command = [
                    "python3",
                    "-I",
                    "-B",
                    str(self.root / "triage_agent.py"),
                    "--runtime",
                    str(self.root / "llama-server"),
                    "--model",
                    str(self.root / "model.gguf"),
                    "--task",
                    str(self.root / "task.json"),
                    "--output",
                    str(self.root / "task-output"),
                    "--challenge",
                    self.challenge,
                    "--gpu-uuid",
                    self.registration["hardware"]["gpu_uuid_hex"],
                    "--maximum-ms",
                    str(self.registration["policy"]["maximum_job_ms"]),
                    "--stream-until-stop",
                ]
            environment = dict(
                os.environ,
                LD_LIBRARY_PATH=str(self.root) + ":" + os.environ.get("LD_LIBRARY_PATH", ""),
            )
            self.worker = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=error,
                text=True,
                bufsize=1,
                env=environment,
            )
            self.thread = threading.Thread(target=self.reader, daemon=True)
            self.thread.start()
            until = time.monotonic() + (120 if qwen else 30)
            while self.latest is None and self.worker_error is None and time.monotonic() < until:
                time.sleep(0.01)
            if not self.latest or self.worker_error or self.worker.poll() is not None:
                details = []
                for name in ["worker.stderr", "task-output/engine.stderr"]:
                    path = self.root / name
                    if path.exists():
                        details.append(name + ": " + path.read_text(errors="replace")[-2500:])
                raise ValueError(
                    "Worker did not enter running state: "
                    + str(self.worker_error)
                    + "\n"
                    + "\n".join(details)
                )
            self.start = self.record(
                "started",
                nonce=c["nonce"],
                prepared_digest=c["prepared_digest"],
                first_progress=self.latest,
                process_running=True,
                startup_elapsed_ns=time.monotonic_ns() - self.started_ns,
            )
            self.state = "running"
            return dict(record=self.start)
        if op == "progress":
            if self.state != "running":
                raise ValueError("No running workload")
            binding = c["radio_binding"]
            index = len(self.progress) // 2
            phase = "before" if len(self.progress) % 2 == 0 else "after"
            if index >= 4 or binding["index"] != index or binding["phase"] != phase:
                raise ValueError("Progress order mismatch")
            for field in ["round_context", "step_context", "head"]:
                if len(bytes.fromhex(binding[field])) != 32:
                    raise ValueError("Progress radio context")
            if self.progress:
                previous = self.progress[-1]["body"]["radio_binding"]
                if binding["round_context"] != previous["round_context"]:
                    raise ValueError("Changed witness round")
                if phase == "before" and binding["head"] != previous["head"]:
                    raise ValueError("Changed acquisition predecessor")
                if phase == "after" and (
                    binding["step_context"] != previous["step_context"]
                    or binding["head"] == previous["head"]
                ):
                    raise ValueError("Missing acquisition advance")
            with self.lock:
                self.current_radio_binding = dict(binding)
                value = dict(self.latest or {})
            record = self.record(
                "progress",
                nonce=c["nonce"],
                start_digest=digest(self.start["body"]),
                process_running=self.worker.poll() is None,
                worker_error=self.worker_error,
                progress=value,
                radio_binding=binding,
            )
            self.progress.append(record)
            if len(self.progress) > 64:
                raise ValueError("Progress budget exceeded")
            return dict(record=record)
        if op == "finish":
            if self.state != "running" or c["start_digest"] != digest(self.start["body"]):
                raise ValueError("Completion state mismatch")
            for field in ["nonce", "witness_round_context", "witness_final_head"]:
                if len(bytes.fromhex(c[field])) != 32:
                    raise ValueError("Completion binding")
            if len(self.progress) != 8:
                raise ValueError("Incomplete acquisition/progress history")
            last = self.progress[-1]["body"]["radio_binding"]
            if (
                c["witness_round_context"] != last["round_context"]
                or c["witness_final_head"] != last["head"]
            ):
                raise ValueError("Completion refers to another acquisition history")
            self.worker.stdin.write("STOP\n")
            self.worker.stdin.flush()
            self.worker.stdin.close()
            self.thread.join(
                60 if self.registration["workload"]["kind"].startswith("registered-qwen-") else 30
            )
            if (
                self.thread.is_alive()
                or self.worker_error
                or self.computation is None
                or self.worker.returncode
            ):
                raise ValueError("Worker completion failed " + str(self.worker_error))
            if self.computation["termination"] != "authorised_stop":
                raise ValueError("Workload ended before authorised completion")
            if self.computation["gpu_uuid_hex"] != self.registration["hardware"]["gpu_uuid_hex"]:
                raise ValueError("Unregistered GPU executed the workload")
            gpu, raw, nonce, elapsed = self.gpu("complete", c["nonce"])
            complete = self.record(
                "complete",
                nonce=c["nonce"],
                start_digest=c["start_digest"],
                prepared_digest=digest(self.prepared["body"]),
                witness_round_context=c["witness_round_context"],
                witness_final_head=c["witness_final_head"],
                progress_records_digest=digest(self.progress),
                computation=self.computation,
                gpu_nonce_hex=nonce,
                gpu_evidence_sha256=hashlib.sha256(raw).hexdigest(),
                gpu_evidence_generation_ns=elapsed,
            )
            result = self.seal_cpu(complete)
            result.update(
                gpu_evidence=gpu, gpu_evidence_bytes_hex=raw.hex(), progress_records=self.progress
            )
            if self.registration["workload"]["kind"] == "registered-qwen-checkpoint-stream":
                folder = self.root / "task-output"
                result["checkpoint_artifacts"] = dict(
                    checkpoints_gzip_base64=base64.b64encode(
                        gzip.compress(canonical(self.checkpoints), mtime=0)
                    ).decode(),
                    events_gzip_base64=base64.b64encode(
                        gzip.compress((folder / "events.jsonl").read_bytes(), mtime=0)
                    ).decode(),
                    engine_log_gzip_base64=base64.b64encode(
                        gzip.compress((folder / "engine.stderr").read_bytes(), mtime=0)
                    ).decode(),
                    task_bytes_hex=(self.root / "task.json").read_bytes().hex(),
                )
            if self.registration["workload"]["kind"] == "registered-qwen-triage-stream":
                folder = self.root / "task-output"
                raw_trace = (folder / "transcript.jsonl").read_bytes()
                if len(raw_trace) > 64 * 1024 * 1024:
                    raise ValueError("Qwen transcript budget exceeded")
                result["qwen_artifacts"] = dict(
                    task_bytes_hex=(self.root / "task.json").read_bytes().hex(),
                    transcript_gzip_base64=base64.b64encode(
                        gzip.compress(raw_trace, mtime=0)
                    ).decode(),
                    gpu_telemetry_bytes_hex=(folder / "gpu-telemetry.jsonl").read_bytes().hex(),
                    reports_gzip_base64=base64.b64encode(
                        gzip.compress((folder / "reports.json").read_bytes(), mtime=0)
                    ).decode(),
                    server_log_gzip_base64=base64.b64encode(
                        gzip.compress((folder / "server.stderr").read_bytes(), mtime=0)
                    ).decode(),
                )
            self.state = "complete"
            return result
        if op == "abort":
            if self.worker and self.worker.poll() is None:
                self.worker.terminate()
                self.worker.wait(timeout=15)
            self.state = "aborted"
            return dict(state=self.state)
        raise ValueError("Unknown operation")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--root", required=True, type=Path)
    p.add_argument("--authority", required=True)
    a = p.parse_args()
    os.umask(0o077)
    agent = Agent(a.root, a.authority)
    sock = socket.socket(socket.AF_UNIX)
    path = a.root / "agent.sock"
    if path.exists():
        raise ValueError("Existing agent socket")
    sock.bind(str(path))
    sock.listen(4)
    sock.settimeout(900)
    (a.root / "agent.pid").write_text(str(os.getpid()))
    try:
        while agent.state not in ("complete", "aborted"):
            connection, _ = sock.accept()
            connection.settimeout(150)
            with connection:
                stream = connection.makefile("rwb")
                line = stream.readline(1024 * 1024)
                try:
                    result = agent.handle(json.loads(line))
                except Exception as e:
                    result = dict(error=type(e).__name__ + ": " + str(e))
                stream.write(json.dumps(result, separators=(",", ":")).encode() + b"\n")
                stream.flush()
    finally:
        if agent.worker and agent.worker.poll() is None:
            agent.worker.terminate()
            agent.worker.wait(timeout=15)
        sock.close()
        path.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
