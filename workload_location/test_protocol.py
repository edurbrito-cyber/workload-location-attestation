"""Composition/state tests. Synthetic records are never physical qualifications."""

import copy
import hashlib
import unittest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from protocol import (
    canonical,
    digest,
    authorise,
    check_control,
    sign_record,
    check_record,
    attempt_id,
)
from verifier import check_execution_history
from model import model_bytes, infer


class PrimitiveTests(unittest.TestCase):
    def test_control_and_instance_signatures_have_separate_domains(self):
        authority = ec.generate_private_key(ec.SECP256R1())
        key = ed25519.Ed25519PrivateKey.generate()
        public = (
            authority.public_key()
            .public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
            .hex()
        )
        record = authorise(authority, dict(op="start", attempt="01" * 32))
        self.assertEqual(check_control(public, record)["op"], "start")
        record["body"]["op"] = "finish"
        with self.assertRaises(InvalidSignature):
            check_control(public, record)
        pub = (
            key.public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            .hex()
        )
        signed = sign_record(key, dict(op="start"))
        self.assertEqual(check_record(pub, signed)["op"], "start")
        signed["body"]["op"] = "finish"
        with self.assertRaises(InvalidSignature):
            check_record(pub, signed)

    def test_registered_model_oracle_and_counter_inputs(self):
        r = infer("0123456789abcdef" * 4, 0)
        self.assertEqual(
            r["input_sha256"], "c03abf7dae1d31c2d7a3adfce9a0b70ebf12cd8f8f93e9d95109ebd316e5ee74"
        )
        self.assertEqual(
            r["output_sha256"], "e7d355d3a44f3449d346c095cc3ab2d06977ef779ed12612732ef82be9afca2c"
        )
        self.assertNotEqual(r["output_sha256"], infer("0123456789abcdef" * 4, 1)["output_sha256"])
        with self.assertRaises(ValueError):
            infer("00" * 32, 0, model_bytes()[:-1])

    def test_protocol_records_require_exact_values(self):
        with self.assertRaises(ValueError):
            canonical(dict(latency=1.1))


class CompositionTests(unittest.TestCase):
    def setUp(self):
        self.key = ed25519.Ed25519PrivateKey.generate()
        self.public = (
            self.key.public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            .hex()
        )
        self.registration = dict(
            workload=dict(
                kind="registered-int32-mlp-stream",
                model_sha256=hashlib.sha256(model_bytes()).hexdigest(),
            ),
            hardware=dict(gpu_uuid_hex="ab" * 16, responder_factory_id="cd" * 8),
            policy=dict(
                execution_integrity_profile="trusted-provisioning-v1", receiver_gate_threshold=702
            ),
            region=dict(identifier="synthetic-zone"),
        )
        self.challenge = "12" * 32
        self.attempt = attempt_id(self.registration, self.challenge)
        self.time = 1

        def record(stage, **fields):
            self.time += 1
            return sign_record(
                self.key,
                dict(
                    schema="era.workload-record.v1",
                    stage=stage,
                    attempt=self.attempt,
                    registration_digest=digest(self.registration),
                    instance_public_key_hex=self.public,
                    guest_monotonic_ns=self.time,
                    **fields,
                ),
            )

        self.record = record
        self.prepared = dict(record=record("prepared"))
        self.start = record(
            "started",
            prepared_digest=digest(self.prepared["record"]["body"]),
            nonce="01" * 32,
            process_running=True,
            first_progress=dict(completed_batches=1),
        )
        p = self.prepared["record"]["body"]
        s = self.start["body"]
        binding = dict(
            schema="era.execution-radio-binding.v1",
            attempt=self.attempt,
            registration_digest=digest(self.registration),
            instance_public_key_hex=self.public,
            prepared_digest=digest(p),
            start_digest=digest(s),
        )
        self.facts = dict(
            execution_binding=binding,
            context="03" * 32,
            final_head="24" * 32,
            physical_location_finding="inconclusive",
            steps=[],
            responder_factory_id="cd" * 8,
            acquisition_policy=dict(receiver_enforcement=dict(profile=1, threshold=702)),
        )
        self.progress = []
        self.controls = dict(
            start=dict(
                body=dict(
                    op="start", attempt=self.attempt, nonce="01" * 32, prepared_digest=digest(p)
                )
            ),
            finish=dict(
                body=dict(
                    op="finish",
                    attempt=self.attempt,
                    nonce="02" * 32,
                    start_digest=digest(s),
                    witness_round_context=self.facts["context"],
                    witness_final_head=self.facts["final_head"],
                )
            ),
            progress=[],
        )
        previous = "20" * 32
        for i in range(4):
            head = f"{0x21 + i:02x}" * 32
            ctx = f"{0x40 + i:02x}" * 32
            self.facts["steps"].append(
                dict(
                    index=i,
                    head=head,
                    previous_head=previous,
                    step_context=ctx,
                    outcome=0,
                    complete_matched_exchanges=6,
                )
            )
            for phase in ["before", "after"]:
                count = len(self.progress) + 1
                nonce = f"{0x50 + count:02x}" * 32
                radio = dict(
                    round_context=self.facts["context"],
                    step_context=ctx,
                    index=i,
                    phase=phase,
                    head=previous if phase == "before" else head,
                )
                ref = infer(self.challenge, count - 1)
                value = dict(
                    completed_batches=count,
                    last_counter=count - 1,
                    **{k: ref[k] for k in ["input_sha256", "output_sha256"]},
                )
                self.progress.append(
                    record(
                        "progress",
                        nonce=nonce,
                        start_digest=digest(s),
                        process_running=True,
                        worker_error=None,
                        progress=value,
                        radio_binding=radio,
                    )
                )
                self.controls["progress"].append(
                    dict(
                        body=dict(
                            op="progress", attempt=self.attempt, nonce=nonce, radio_binding=radio
                        )
                    )
                )
            previous = head
        ref = infer(self.challenge, 9)
        job = dict(
            job=self.registration["workload"]["kind"],
            challenge_hex=self.challenge,
            model_sha256=self.registration["workload"]["model_sha256"],
            gpu_uuid_hex=self.registration["hardware"]["gpu_uuid_hex"],
            completed_batches=10,
            last_counter=9,
            termination="authorised_stop",
            **{k: ref[k] for k in ["input_sha256", "output_sha256"]},
        )
        self.complete = dict(
            record=record(
                "complete",
                nonce="02" * 32,
                start_digest=digest(s),
                prepared_digest=digest(p),
                witness_round_context=self.facts["context"],
                witness_final_head=self.facts["final_head"],
                progress_records_digest=digest(self.progress),
                computation=job,
            ),
            progress_records=self.progress,
        )

    def verify(self):
        return check_execution_history(
            self.registration,
            self.challenge,
            self.prepared,
            self.start,
            self.complete,
            self.facts,
            self.controls,
            self.progress,
        )

    def resign_progress(self, index, **updates):
        b = copy.deepcopy(self.progress[index]["body"])
        b.update(updates)
        self.progress[index] = sign_record(self.key, b)
        c = copy.deepcopy(self.complete["record"]["body"])
        c["progress_records_digest"] = digest(self.progress)
        self.complete["record"] = sign_record(self.key, c)
        self.complete["progress_records"] = self.progress

    def test_associated_execution_does_not_grant_physical_location(self):
        result = self.verify()
        self.assertTrue(result["registered_output_verified"])
        self.assertEqual(result["workload_location_finding"], "inconclusive")

    def test_valid_signatures_do_not_hide_a_stopped_workload(self):
        self.resign_progress(3, process_running=False)
        with self.assertRaisesRegex(ValueError, "stopped"):
            self.verify()

    def test_other_witness_head_and_other_workload_are_rejected(self):
        self.facts["final_head"] = "99" * 32
        with self.assertRaisesRegex(ValueError, "witness history|Completion control scope"):
            self.verify()
        self.facts["final_head"] = "24" * 32
        self.registration["workload"]["model_sha256"] = "00" * 32
        with self.assertRaises(ValueError):
            self.verify()

    def test_signed_wrong_result_is_rejected(self):
        value = copy.deepcopy(self.progress[2]["body"]["progress"])
        value["output_sha256"] = "00" * 32
        self.resign_progress(2, progress=value)
        with self.assertRaisesRegex(ValueError, "output"):
            self.verify()

    def test_progress_reordering_is_rejected(self):
        self.progress[0], self.progress[1] = self.progress[1], self.progress[0]
        c = copy.deepcopy(self.complete["record"]["body"])
        c["progress_records_digest"] = digest(self.progress)
        self.complete["record"] = sign_record(self.key, c)
        with self.assertRaises(ValueError):
            self.verify()

    def test_signed_wrong_radio_phase_is_rejected(self):
        radio = copy.deepcopy(self.progress[2]["body"]["radio_binding"])
        radio["phase"] = "after"
        self.resign_progress(2, radio_binding=radio)
        with self.assertRaisesRegex(ValueError, "authorisation|ordering"):
            self.verify()

    def test_missing_progress_with_a_matching_signed_digest_is_rejected(self):
        self.progress.pop()
        c = copy.deepcopy(self.complete["record"]["body"])
        c["progress_records_digest"] = digest(self.progress)
        self.complete["record"] = sign_record(self.key, c)
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            self.verify()

    def test_genuine_but_wrong_responder_and_receiver_policy_are_rejected(self):
        self.facts["responder_factory_id"] = "ef" * 8
        with self.assertRaisesRegex(ValueError, "responder"):
            self.verify()
        self.facts["responder_factory_id"] = "cd" * 8
        self.facts["acquisition_policy"]["receiver_enforcement"]["threshold"] = 0
        with self.assertRaisesRegex(ValueError, "Receiver"):
            self.verify()

    def test_chain_without_valid_ranges_is_rejected(self):
        self.facts["steps"][2]["complete_matched_exchanges"] = 0
        with self.assertRaisesRegex(ValueError, "ranging coverage"):
            self.verify()

    def test_completion_timestamp_before_progress_is_rejected(self):
        c = copy.deepcopy(self.complete["record"]["body"])
        c["guest_monotonic_ns"] = 1
        self.complete["record"] = sign_record(self.key, c)
        with self.assertRaisesRegex(ValueError, "precedes"):
            self.verify()

    def test_wrong_start_control_scope_is_rejected(self):
        self.controls["start"]["body"]["op"] = "finish"
        with self.assertRaisesRegex(ValueError, "Start control scope"):
            self.verify()

    def test_counter_rollback_with_valid_signatures_is_rejected(self):
        value = copy.deepcopy(self.progress[3]["body"]["progress"])
        value["completed_batches"] = 1
        value["last_counter"] = 0
        self.resign_progress(3, progress=value)
        with self.assertRaisesRegex(ValueError, "rollback"):
            self.verify()

    def test_one_stalled_acquisition_is_not_hidden_by_overall_progress(self):
        self.resign_progress(3, progress=copy.deepcopy(self.progress[2]["body"]["progress"]))
        with self.assertRaisesRegex(ValueError, "No inference progress during"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
