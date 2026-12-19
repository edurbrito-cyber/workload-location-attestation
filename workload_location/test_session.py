"""Protocol rejection tests. The hardware fixtures here are explicitly synthetic."""

import copy
import hashlib
import json
import time
import unittest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from comet_finality import anchor
from protocol import authorise, sign_record, digest, canonical, cpu_binding, gpu_challenge
from session_model import Admission, sid_for, validate_envelope


def fixture(committee):
    authority = ec.generate_private_key(ec.SECP256R1())
    instance = ed25519.Ed25519PrivateKey.generate()
    public = (
        instance.public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        .hex()
    )
    ap = (
        authority.public_key()
        .public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        .hex()
    )
    profile = dict(
        schema="era.session-profile.v2-lab",
        committee=committee,
        appraisal_authority=ap,
        policy=dict(
            permit_ns=240000000000,
            runtime_clock_uncertainty_ns=1000000,
            rounds=3,
            stationary_installation_assumed=True,
        ),
        scope="SYNTHETIC HARDWARE FIXTURE. Actual CometBFT processes only.",
    )
    attempt, prepared = "11" * 32, "22" * 32
    sid = sid_for(attempt, public, prepared, profile)
    nonce = "33" * 32
    raw = canonical(dict(evidences=[], result_code=0))
    body = dict(
        schema="era.workload-record.v1",
        stage="refresh",
        attempt=attempt,
        instance_public_key_hex=public,
        session_id=sid,
        session_round=0,
        guest_monotonic_ns=time.monotonic_ns(),
        checkpoint_digest=prepared,
        nonce=nonce,
        gpu_nonce_hex=gpu_challenge("refresh", attempt, public, nonce),
        gpu_evidence_sha256=hashlib.sha256(raw).hexdigest(),
    )
    report = bytearray(1184)
    report[80:144] = cpu_binding(body)
    e = dict(
        attempt=attempt,
        instance_public_key_hex=public,
        prepared_digest=prepared,
        hardware=dict(
            record=sign_record(instance, body),
            cpu_report_hex=report.hex(),
            gpu_evidence=json.loads(raw),
            gpu_evidence_bytes_hex=raw.hex(),
        ),
        hardware_appraisal=dict(
            cpu_signature_and_tcb_valid=True, gpu_signature_and_references_valid=True
        ),
    )
    v = dict(
        schema="era.session-value.v2-lab",
        kind="OPEN",
        sequence=1,
        round=0,
        sid=sid,
        parent="",
        profile_digest=digest(profile),
        evidence_digest=digest(e),
        attempt=attempt,
        instance_public_key_hex=public,
        finding="supported",
        valid_until_runtime_ns=body["guest_monotonic_ns"] + profile["policy"]["permit_ns"],
    )
    return authority, profile, envelope(authority, profile, v, e)


def envelope(authority, profile, value, evidence):
    v = copy.deepcopy(value)
    v["anchor"] = anchor(v, profile["committee"]["chain_id"])
    return dict(
        value=v,
        evidence=evidence,
        appraisal=authorise(
            authority,
            dict(
                op="appraise-session-evidence",
                evidence_digest=digest(evidence),
                value_digest=digest(v),
                profile_digest=digest(profile),
            ),
        ),
    )


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.committee = dict(chain_id="fixture-chain", members=[], quorum=3)
        self.key, self.profile, self.env = fixture(self.committee)

    def test_valid_open_and_deterministic_recheck(self):
        self.assertEqual(validate_envelope(self.env, self.profile), self.env["value"])
        self.assertEqual(canonical(self.env), canonical(json.loads(canonical(self.env))))

    def test_signed_receipt_does_not_allow_wrong_cpu_binding(self):
        e = copy.deepcopy(self.env["evidence"])
        e["hardware"]["cpu_report_hex"] = "00" * 1184
        v = copy.deepcopy(self.env["value"])
        v["evidence_digest"] = digest(e)
        bad = envelope(self.key, self.profile, v, e)
        with self.assertRaisesRegex(ValueError, "CPU report"):
            validate_envelope(bad, self.profile)

    def test_freshness_context_mixing_rejected(self):
        for field in ("attempt", "sid", "profile_digest", "evidence_digest", "anchor"):
            bad = copy.deepcopy(self.env)
            bad["value"][field] = "99" * 32
            with self.assertRaises(Exception):
                validate_envelope(bad, self.profile)

    def test_next_value_must_follow_committed_parent(self):
        with self.assertRaisesRegex(ValueError, "Sequence or predecessor"):
            validate_envelope(
                self.env, self.profile, dict(sequence=1, anchor=self.env["value"]["anchor"])
            )

    def test_expiry_latches_and_no_permit_without_finality(self):
        a = Admission(self.profile, self.env["value"]["sid"])
        with self.assertRaisesRegex(ValueError, "No live permit"):
            a.may_open(0)
        a.sequence, a.valid_until = 1, 50
        a.may_open(50)
        with self.assertRaisesRegex(ValueError, "expired"):
            a.may_open(51)
        with self.assertRaisesRegex(ValueError, "No live permit"):
            a.may_open(1)

    def test_anchor_excludes_finality_proof(self):
        self.assertEqual(anchor(self.env["value"], "fixture-chain"), self.env["value"]["anchor"])
        v = copy.deepcopy(self.env["value"])
        v["evidence_digest"] = "99" * 32
        self.assertNotEqual(anchor(v, "fixture-chain"), self.env["value"]["anchor"])


if __name__ == "__main__":
    unittest.main()
