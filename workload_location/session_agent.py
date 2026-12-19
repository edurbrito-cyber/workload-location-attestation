#!/usr/bin/env python3
"""Repeated acquisition endpoint with explicit provisioning or measured loading."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import threading
import time
from agent import Agent, file_hash
from protocol import check_control, digest, canonical
from session_model import Admission, sid_for
from comet_finality import require


class SessionAgent(Agent):
    def record(self, stage, **fields):
        if (
            stage == "started"
            and self.profile["policy"].get("coverage_start") == "before-worker-launch"
        ):
            fields["execution_start_monotonic_ns"] = self.started_ns
        return super().record(stage, **fields)

    def monitor(self):
        while not self.monitor_stop.is_set():
            begin = time.monotonic_ns()
            sample = dict(
                guest_monotonic_start_ns=begin, state=self.state, progress=dict(self.latest or {})
            )
            try:
                p = subprocess.run(
                    [
                        "/usr/bin/nvidia-smi",
                        "--query-gpu=uuid,utilization.gpu,utilization.memory,memory.used,memory.total,power.draw,temperature.gpu,clocks.sm",
                        "--format=csv,noheader,nounits",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=4,
                )
                sample.update(
                    gpu_csv=p.stdout.strip(),
                    gpu_returncode=p.returncode,
                    gpu_stderr=p.stderr[-300:],
                    proc_stat=(Path("/proc/stat").read_text().splitlines()[0]),
                    memory_info=[
                        line
                        for line in Path("/proc/meminfo").read_text().splitlines()
                        if line.startswith(("MemTotal:", "MemAvailable:"))
                    ],
                )
            except Exception as error:
                sample["error"] = str(error)
            sample["guest_monotonic_end_ns"] = time.monotonic_ns()
            self.telemetry.append(sample)
            with (self.root / "telemetry.jsonl").open("a") as stream:
                stream.write(json.dumps(sample, separators=(",", ":")) + "\n")
            self.monitor_stop.wait(max(0, 1 - (time.monotonic_ns() - begin) / 10**9))

    def now_upper(self):
        return time.monotonic_ns() + self.profile["policy"]["runtime_clock_uncertainty_ns"]

    def refresh(self, checkpoint, round_index, nonce):
        nonce = digest(
            dict(
                domain="hardware-refresh/v2-lab",
                sid=self.sid,
                round=round_index,
                checkpoint_digest=checkpoint,
                challenge=nonce,
            )
        )
        gpu, raw, gpu_nonce, elapsed = self.gpu("refresh", nonce)
        record = self.record(
            "refresh",
            nonce=nonce,
            session_id=self.sid,
            session_round=round_index,
            checkpoint_digest=checkpoint,
            gpu_nonce_hex=gpu_nonce,
            gpu_evidence_sha256=hashlib.sha256(raw).hexdigest(),
            gpu_evidence_generation_ns=elapsed,
        )
        result = self.seal_cpu(record)
        result.update(gpu_evidence=gpu, gpu_evidence_bytes_hex=raw.hex())
        return result

    def handle(self, request):
        c = check_control(self.authority, request)
        op = c["op"]
        if op == "prepare":
            require(self.state == "new", "Session is already prepared")
            r = c["registration"]
            names = {
                "session_agent.py",
                "session_model.py",
                "comet_finality.py",
                "model.py",
                "session-profile.json",
            }
            if r["workload"]["kind"] == "registered-qwen-checkpoint-stream":
                names.add("checkpoint_verify.py")
            if self.image_policy is not None:
                image = json.loads(self.image_policy)
                require(
                    image.get("runtime_kind") == "session",
                    "Measured image does not admit repeated sessions",
                )
                require("session_profile" in r, "Authenticated session configuration required")
                raw_profile = canonical(r["session_profile"])
                require(
                    r["session_assets"].get("session-profile.json")
                    == hashlib.sha256(raw_profile).hexdigest(),
                    "Session configuration commitment mismatch",
                )
                require(
                    r["session_profile"]["appraisal_authority"] == self.authority,
                    "Session authority differs from measured policy",
                )
                for name, expected in r["session_assets"].items():
                    if name != "session-profile.json":
                        require(
                            image["files"].get(name) == expected,
                            "Session code differs from measured policy: " + name,
                        )
                (self.root / "session-profile.json").write_bytes(raw_profile)
            profile_preview = json.loads((self.root / "session-profile.json").read_text())
            location_profile = (
                profile_preview["policy"]["decision_scope"] == "conditional-workload-location"
            )
            if location_profile:
                names.update(
                    {
                        "location_session_model.py",
                        "session_spatial.py",
                        "ratio_bounds.py",
                        "containment_certificate.py",
                    }
                )
            require(set(r["session_assets"]) == names, "Session code enrolment")
            for name, expected in r["session_assets"].items():
                require(file_hash(self.root / name) == expected, "Session asset changed: " + name)
            self.profile = json.loads((self.root / "session-profile.json").read_text())
            self.telemetry = []
            self.monitor_stop = threading.Event()
            self.monitor_thread = threading.Thread(target=self.monitor, daemon=True)
            self.monitor_thread.start()
            result = super().handle(request)
            self.sid = sid_for(
                self.attempt, self.public, digest(self.prepared["body"]), self.profile
            )
            if location_profile:
                from location_session_model import LocationAdmission

                self.admission = LocationAdmission(self.profile, self.sid)
            else:
                self.admission = Admission(self.profile, self.sid)
            self.session_round = 0
            self.round_active = False
            self.session_records = []
            result["session_id"] = self.sid
            return result
        require(c.get("attempt") == self.attempt, "Session attempt mismatch")
        if op == "session-open-evidence":
            require(self.state == "prepared" and self.admission.sequence == 0, "Opening state")
            return self.refresh(digest(self.prepared["body"]), 0, c["nonce"])
        if op == "session-admit":
            validation_started = time.monotonic_ns()
            proof_digest = digest(c["proof"])
            envelope_ready = time.monotonic_ns()
            location_profile = (
                self.profile["policy"]["decision_scope"] == "conditional-workload-location"
            )
            if location_profile:
                from comet_finality import verify_final

                proposed = verify_final(self.profile["committee"], c["proof"])
                require(
                    not self.round_active or proposed["finding"] != "supported",
                    "Unfinished acquisition cannot receive support",
                )
            else:
                require(not self.round_active, "Cannot finalize an unfinished acquisition")
            value = self.admission.accept(c["proof"], self.now_upper())
            require(
                value["attempt"] == self.attempt
                and value["instance_public_key_hex"] == self.public,
                "Finality subject",
            )
            validation_ready = time.monotonic_ns()
            self.local_timings.append(
                dict(
                    component="runtime-finality-validation",
                    stage=value["kind"],
                    clock="guest monotonic",
                    start_monotonic_ns=validation_started,
                    record_ready_monotonic_ns=validation_ready,
                    duration_ns=validation_ready - validation_started,
                    proof_digest=proof_digest,
                    proof_commitment_ready_monotonic_ns=envelope_ready,
                    finality_height=c["proof"]["height"],
                    sequence=value["sequence"],
                    scope="Accepted request proof commitment, committee proof checks, admission policy and subject association. Request parsing, control authentication and external transport precede this boundary.",
                )
            )
            if value["kind"] == "CLOSE":
                require(self.state == "awaiting-close", "Completion must precede CLOSE")
                self.state = "session-closed"
            response = dict(
                record=self.record(
                    "session-admitted",
                    session_id=self.sid,
                    session_round=self.session_round,
                    anchor=value["anchor"],
                    sequence=value["sequence"],
                    valid_until_runtime_ns=value["valid_until_runtime_ns"],
                    finality_height=c["proof"]["height"],
                )
            )
            response["finding"] = value["finding"]
            if value["finding"] != "supported":
                self.round_active = False
            if self.state == "session-closed":
                self.monitor_stop.set()
                self.monitor_thread.join(5)
                response["telemetry"] = self.telemetry
                response["local_metrics"] = self.timing_snapshot(c.get("nonce", digest(c["proof"])))
            return response
        if op == "session-status":
            require(
                self.profile["policy"]["decision_scope"] == "conditional-workload-location",
                "Status interface belongs to the location profile",
            )
            status = self.record(
                "session-status",
                session_id=self.sid,
                session_round=self.session_round,
                parent_anchor=self.admission.parent,
                runtime_state=self.state,
                worker_returncode=self.worker.poll() if self.worker else None,
                worker_error=self.worker_error,
                progress=dict(self.latest or {}),
                observed_expiry=self.admission.failed,
                nonce=c["nonce"],
            )
            return dict(
                record=status,
                hardware=(
                    self.refresh(digest(status), self.session_round, c["nonce"])
                    if c.get("collect_hardware", True)
                    else None
                ),
            )
        if op == "start":
            self.admission.may_open(self.now_upper())
            require(self.admission.sequence == 1, "Final OPEN required")
            ready = subprocess.run(
                ["/usr/bin/nvidia-smi", "conf-compute", "-srs", "1"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            require(
                ready.returncode == 0,
                "GPU ready-state authorization failed: " + ready.stderr[-300:],
            )
            return super().handle(request)
        if op == "session-before":
            require(self.state == "running" and not self.round_active, "Acquisition state")
            self.admission.may_open(self.now_upper())
            require(
                self.admission.sequence == self.session_round + 1,
                "Previous round finality required",
            )
            require(self.worker.poll() is None and self.worker_error is None, "GPU worker stopped")
            require(self.session_round < self.profile["policy"]["rounds"], "Round budget")
            self.session_round += 1
            self.progress = []
            with self.lock:
                progress = dict(self.latest)
            self.before = self.record(
                "session-before",
                session_id=self.sid,
                session_round=self.session_round,
                parent_anchor=self.admission.parent,
                nonce=secrets.token_hex(32),
                progress=progress,
                process_running=True,
                start_digest=digest(self.start["body"]),
            )
            self.round_active = True
            return dict(record=self.before)
        if op == "progress":
            require(self.round_active, "Acquisition was not admitted")
            self.admission.may_open(self.now_upper())
            return super().handle(request)
        if op == "session-after":
            require(
                self.round_active and len(self.progress) == 8,
                "Four completed execution brackets required",
            )
            self.admission.may_open(self.now_upper())
            last = self.progress[-1]["body"]["radio_binding"]
            require(
                c["radio_context"] == last["round_context"] and c["radio_head"] == last["head"],
                "Acquisition return mismatch",
            )
            require(self.worker.poll() is None and self.worker_error is None, "GPU worker stopped")
            with self.lock:
                progress = dict(self.latest)
            self.after = self.record(
                "session-after",
                session_id=self.sid,
                session_round=self.session_round,
                parent_anchor=self.admission.parent,
                before_digest=digest(self.before),
                radio_context=c["radio_context"],
                radio_head=c["radio_head"],
                progress=progress,
                process_running=True,
                progress_records_digest=digest(self.progress),
            )
            self.session_records.append(
                dict(before=self.before, after=self.after, progress=self.progress[:])
            )
            result = dict(
                record=self.after,
                hardware=self.refresh(digest(self.after), self.session_round, c["nonce"]),
            )
            self.round_active = False
            return result
        if op == "finish":
            require(
                not self.round_active and self.session_round == self.profile["policy"]["rounds"],
                "Session round budget incomplete",
            )
            self.admission.may_open(self.now_upper())
            require(
                self.admission.sequence == self.session_round + 1,
                "Final acquisition must be finalized",
            )
            result = super().handle(request)
            self.state = "awaiting-close"
            self.closing = self.record(
                "session-completed",
                session_id=self.sid,
                session_round=self.session_round,
                parent_anchor=self.admission.parent,
                completion_digest=digest(result["record"]),
                output_digest=result["record"]["body"]["computation"]["output_sha256"],
            )
            result["closing"] = self.closing
            result["session_records"] = self.session_records
            return result
        if op == "session-close-evidence":
            require(self.state == "awaiting-close", "Closure state")
            self.admission.may_open(self.now_upper())
            return self.refresh(digest(self.closing), self.session_round, c["nonce"])
        if op == "abort":
            result = super().handle(request)
            self.monitor_stop.set()
            self.monitor_thread.join(5)
            result["telemetry"] = self.telemetry
            return result
        return super().handle(request)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--root", type=Path, required=True)
    p.add_argument("--authority", required=True)
    a = p.parse_args()
    os.umask(0o077)
    agent = SessionAgent(a.root, a.authority)
    sock = socket.socket(socket.AF_UNIX)
    path = a.root / "agent.sock"
    require(not path.exists(), "Existing session endpoint")
    sock.bind(str(path))
    sock.listen(4)
    sock.settimeout(900)
    (a.root / "agent.pid").write_text(str(os.getpid()))
    try:
        while agent.state not in ("session-closed", "aborted"):
            connection, _ = sock.accept()
            connection.settimeout(180)
            with connection:
                stream = connection.makefile("rwb")
                line = stream.readline(4 * 1024 * 1024)
                try:
                    result = agent.handle(json.loads(line))
                except Exception as error:
                    result = dict(error=type(error).__name__ + ": " + str(error))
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
