"""Synthetic transcript rejection tests, with no GPU or inference claims."""

import base64
import copy
import gzip
import hashlib
import json
from pathlib import Path
import unittest

from protocol import canonical
from qwen_verify import check_qwen_artifacts
from qwen.triage_agent import check_action

HERE = Path(__file__).resolve().parent


def fixture(mutation=None):
    task_raw = (HERE / "qwen/task.json").read_bytes()
    task = json.loads(task_raw)
    case = task["cases"][0]
    challenge = "12" * 32
    registration = dict(
        workload=dict(
            task_sha256=hashlib.sha256(task_raw).hexdigest(),
            model_sha256="ab" * 32,
            binary_sha256="bc" * 32,
        ),
        hardware=dict(gpu_uuid_hex="cd" * 16),
    )
    events = []

    def event(kind, **data):
        events.append(dict(kind=kind, data=data))

    w = registration["workload"]
    event(
        "registered_start",
        challenge=challenge,
        task_sha256=w["task_sha256"],
        model_sha256=w["model_sha256"],
        runtime_sha256=w["binary_sha256"],
        gpu_uuid_hex=registration["hardware"]["gpu_uuid_hex"],
        runtime_configuration=dict(context=8192, gpu_layers=99, threads=8, parallel=1),
    )
    event("case_start", case_instance="AL-017/0")
    requests = ["identity_events.json", "inference_requests.json", "policy.json"]
    report = dict(
        action="report",
        finding="authorisation_violation",
        summary="The records show accepted requests after revocation.",
        evidence_ids=["I-017", "R-017", "P-017"],
        recommended_actions=["Investigate the revocation enforcement path."],
        location_evidence="provider_declared_only",
    )
    reports = [dict(case_instance="AL-017/0", report=report)]
    for turn in range(4):
        request = dict(
            messages=[
                dict(role="system", content="Synthetic fixture"),
                dict(
                    role="user",
                    content=canonical(
                        dict(
                            case="AL-017/0", alert=case["alert"], fresh_attempt_challenge=challenge
                        )
                    ).decode(),
                ),
            ],
            temperature=0,
            max_tokens=512,
            seed=int(challenge[:8], 16) & 0x7FFFFFFF,
            chat_template_kwargs=dict(enable_thinking=False),
        )
        action = dict(action="read_artifact", name=requests[turn]) if turn < 3 else report
        text = canonical(action).decode()
        event(
            "model_request",
            case_instance="AL-017/0",
            turn=turn,
            request_json=canonical(request).decode(),
        )
        event("model_chunk", case_instance="AL-017/0", turn=turn, text=text)
        event("model_response", case_instance="AL-017/0", turn=turn, text=text)
        if turn < 3:
            event(
                "tool_result",
                case_instance="AL-017/0",
                name=requests[turn],
                records=copy.deepcopy(case["artifacts"][requests[turn]]),
            )
        else:
            event("case_report", **reports[0])
    output_sha = hashlib.sha256(canonical(reports)).hexdigest()
    event("registered_complete", completed_cases=1, generated_chunks=4, output_sha256=output_sha)
    if mutation:
        mutation(events)
    lines = []
    head = "00" * 32
    checkpoints = []
    chunk_count = 0
    report_count = 0
    for i, item in enumerate(events):
        body = dict(sequence=i, guest_monotonic_ns=i + 1, previous=head, **item)
        head = hashlib.sha256(canonical(body)).hexdigest()
        lines.append(canonical(dict(body=body, sha256=head)) + b"\n")
        chunk_count += item["kind"] == "model_chunk"
        report_count += item["kind"] == "case_report"
        checkpoints.append(
            dict(
                body=dict(
                    guest_monotonic_ns=10000,
                    progress=dict(
                        transcript_head=head,
                        transcript_events=i + 1,
                        generated_chunks=chunk_count,
                        completed_cases=report_count,
                    ),
                )
            )
        )
    raw = b"".join(lines)
    log = b"load_tensors: offloaded 37/37 layers to GPU\n"
    telemetry = b'{"fixture":true}\n'
    computation = dict(
        transcript_sha256=hashlib.sha256(raw).hexdigest(),
        server_log_sha256=hashlib.sha256(log).hexdigest(),
        gpu_telemetry_sha256=hashlib.sha256(telemetry).hexdigest(),
        reports=reports,
        transcript_events=len(events),
        transcript_head=head,
        generated_chunks=4,
        completed_cases=1,
        task_sha256=w["task_sha256"],
        output_sha256=output_sha,
    )
    bundle = dict(
        record=dict(body=dict(computation=computation)),
        qwen_artifacts=dict(
            task_bytes_hex=task_raw.hex(),
            transcript_gzip_base64=base64.b64encode(gzip.compress(raw, mtime=0)).decode(),
            server_log_bytes_hex=log.hex(),
            gpu_telemetry_bytes_hex=telemetry.hex(),
        ),
    )
    return bundle, registration, challenge, checkpoints[3:4]


class QwenTranscriptTests(unittest.TestCase):
    def test_valid_synthetic_trace_checks_binding_without_claiming_arithmetic_oracle(self):
        facts = check_qwen_artifacts(*fixture())
        self.assertTrue(facts["output_commitment_verified"])
        self.assertFalse(facts["independent_llm_arithmetic_oracle"])
        self.assertFalse(facts["semantic_correctness_guarantee"])

    def test_changed_task_is_rejected(self):
        bundle, registration, challenge, progress = fixture()
        bundle["qwen_artifacts"]["task_bytes_hex"] = b"{}".hex()
        with self.assertRaisesRegex(ValueError, "task commitment"):
            check_qwen_artifacts(bundle, registration, challenge, progress)

    def test_forged_tool_result_is_rejected_even_with_recomputed_unsigned_hashes(self):
        def mutate(events):
            next(e for e in events if e["kind"] == "tool_result")["data"]["records"][0]["event"] = (
                "authorised"
            )

        with self.assertRaisesRegex(ValueError, "unregistered input"):
            check_qwen_artifacts(*fixture(mutate))

    def test_modified_generated_report_does_not_match_committed_model_response(self):
        def mutate(events):
            target = next(e for e in events if e["kind"] == "case_report")
            target["data"]["report"] = {**target["data"]["report"], "finding": "approved_activity"}

        with self.assertRaisesRegex(ValueError, "differs from generated action"):
            check_qwen_artifacts(*fixture(mutate))

    def test_cpu_layer_fallback_log_is_not_accepted_as_full_gpu_offload(self):
        bundle, registration, challenge, progress = fixture()
        raw = b"offloaded 0/37 layers to GPU\n"
        bundle["qwen_artifacts"]["server_log_bytes_hex"] = raw.hex()
        bundle["record"]["body"]["computation"]["server_log_sha256"] = hashlib.sha256(
            raw
        ).hexdigest()
        with self.assertRaisesRegex(ValueError, "GPU layer offload"):
            check_qwen_artifacts(bundle, registration, challenge, progress)

    def test_progress_must_name_a_committed_prefix(self):
        bundle, registration, challenge, progress = fixture()
        progress[0]["body"]["progress"]["transcript_head"] = "77" * 32
        with self.assertRaisesRegex(ValueError, "committed trace prefix"):
            check_qwen_artifacts(bundle, registration, challenge, progress)

    def test_agent_tool_policy_rejects_paths_and_unseen_citations(self):
        task = json.loads((HERE / "qwen/task.json").read_text())
        case = task["cases"][0]
        with self.assertRaisesRegex(ValueError, "outside"):
            check_action(
                dict(action="read_artifact", name="/etc/passwd"), case, set(), task["tool_policy"]
            )
        report = dict(
            action="report",
            finding="inconclusive",
            summary="Test",
            evidence_ids=["R-019", "I-018"],
            recommended_actions=["Review"],
            location_evidence="provider_declared_only",
        )
        with self.assertRaisesRegex(ValueError, "unseen"):
            check_action(report, case, set(list(case["artifacts"])[:3]), task["tool_policy"])


if __name__ == "__main__":
    unittest.main()
