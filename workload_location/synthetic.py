"""Synthetic unit fixtures for spatial/time/failure decisions, distinct from lab evidence."""

import hashlib
import json
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from protocol import (
    digest,
    canonical,
    sign_record,
    authorise,
    attempt_id,
    cpu_binding,
    gpu_challenge,
)
from session_model import sid_for
from location_session_model import appraise, SCHEMA
from location_profile import profile_for
from session_spatial import clock_map, uniform_certificate
from model import infer, model_bytes


def fixture(committee=None, zone="installation"):
    authority = ec.generate_private_key(ec.SECP256R1())
    instance = ed25519.Ed25519PrivateKey.generate()
    pub = (
        instance.public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        .hex()
    )
    authority_pub = (
        authority.public_key()
        .public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        .hex()
    )
    clock_keys = []
    if committee is None:
        members = []
        for i in range(4):
            key = ed25519.Ed25519PrivateKey.generate()
            raw = key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            clock_keys.append(key)
            members.append(
                dict(
                    address_hex=hashlib.sha256(raw).digest()[:20].hex(),
                    public_key_hex=raw.hex(),
                    clock_public_key_hex=raw.hex(),
                    power=1,
                )
            )
        committee = dict(
            chain_id="synthetic-location-test",
            members=members,
            clock_uncertainty_ns=1000000,
            quorum=3,
        )
    profile = profile_for(committee, authority_pub, 1, zone)
    # Small synthetic geometry makes both support and deliberate disjointness checkable.
    profile["anchors_mm"] = dict(
        zip(
            profile["witness_order"],
            [[-500, -500, 0], [-500, 500, 0], [500, -500, 0], [500, 500, 0]],
        )
    )
    registration = dict(
        schema="era.registered-workload.v1",
        workload=dict(
            kind="registered-int32-mlp-stream",
            binary_sha256="00" * 32,
            model_sha256=hashlib.sha256(model_bytes()).hexdigest(),
            agent_sha256="00" * 32,
            protocol_sha256="00" * 32,
            model_format="era-int32-mlp-v1",
            dimensions=[32, 64, 8],
            batch_size=128,
            input_derivation="challenge-counter-v1",
        ),
        hardware=dict(
            gpu_uuid_hex="ab" * 16,
            cpu_vcek_sha256="00" * 32,
            cpu_launch_measurement="00" * 48,
            gpu_ueid="1",
            responder_factory_id="cd" * 8,
        ),
        region=dict(identifier=profile["zone_id"], installation_epoch="synthetic"),
        policy=dict(
            maximum_job_ms=600000,
            execution_integrity_profile="trusted-provisioning-v1",
            receiver_gate_threshold=702,
        ),
    )
    challenge = "11" * 32
    attempt = attempt_id(registration, challenge)

    def signed(stage, t, **fields):
        return sign_record(
            instance,
            dict(
                schema="era.workload-record.v1",
                stage=stage,
                attempt=attempt,
                registration_digest=digest(registration),
                instance_public_key_hex=pub,
                guest_monotonic_ns=t,
                **fields,
            ),
        )

    prepared = signed("prepared", 10**9)
    common = dict(
        registration=registration,
        attempt=attempt,
        challenge=challenge,
        instance_public_key_hex=pub,
        prepared_record=prepared,
        prepared_digest=digest(prepared["body"]),
    )
    sid = sid_for(attempt, pub, common["prepared_digest"], profile)
    common["clock_map"] = clock_map(prepared, 10**18, 10**18 + 100000000, 1000000, 100000)

    def hardware(checkpoint, t, j):
        nonce = digest(dict(checkpoint=checkpoint, time=t))
        raw = canonical(dict(evidences=[], result_code=0))
        b = signed(
            "refresh",
            t,
            session_id=sid,
            session_round=j,
            checkpoint_digest=checkpoint,
            nonce=nonce,
            gpu_nonce_hex=gpu_challenge("refresh", attempt, pub, nonce),
            gpu_evidence_sha256=hashlib.sha256(raw).hexdigest(),
        )
        report = bytearray(1184)
        report[80:144] = cpu_binding(b["body"])
        return dict(
            record=b,
            cpu_report_hex=report.hex(),
            gpu_evidence=json.loads(raw),
            gpu_evidence_bytes_hex=raw.hex(),
        )

    def propose(kind, j, evidence, hw, previous=None):
        e = dict(
            common,
            **evidence,
            hardware=hw,
            hardware_appraisal=dict(
                cpu_signature_and_tcb_valid=True, gpu_signature_and_references_valid=True
            ),
        )
        v = dict(
            schema=SCHEMA,
            kind=kind,
            round=j,
            sequence=previous["sequence"] + 1 if previous else 1,
            parent=previous["anchor"] if previous else "",
            sid=sid,
            attempt=attempt,
            instance_public_key_hex=pub,
            profile_digest=digest(profile),
            evidence_digest=digest(e),
            clock_map_digest=digest(common["clock_map"]),
        )
        v.update(appraise(v, e, profile, previous))
        v["anchor"] = __import__("comet_finality").anchor(v, committee["chain_id"])
        env = dict(
            value=v,
            evidence=e,
            appraisal=authorise(
                authority,
                dict(
                    op="appraise-session-evidence",
                    evidence_digest=digest(e),
                    value_digest=digest(v),
                    profile_digest=digest(profile),
                ),
            ),
        )
        return env

    opening = propose("OPEN", 0, {}, hardware(common["prepared_digest"], 2 * 10**9, 0))
    start = signed(
        "started",
        3 * 10**9,
        execution_start_monotonic_ns=2500000000,
        process_running=True,
        prepared_digest=common["prepared_digest"],
    )
    count = 0

    def progress(n):
        return dict(
            completed_batches=n + 1,
            last_counter=n,
            **{k: infer(challenge, n)[k] for k in ("input_sha256", "output_sha256")},
        )

    before = signed(
        "session-before",
        4 * 10**9,
        session_id=sid,
        session_round=1,
        parent_anchor=opening["value"]["anchor"],
        process_running=True,
        progress=progress(0),
        start_digest=digest(start["body"]),
    )
    binding = dict(
        attempt=attempt,
        registration_digest=digest(registration),
        instance_public_key_hex=pub,
        prepared_digest=common["prepared_digest"],
        start_digest=digest(start["body"]),
        session_id=sid,
        session_round=1,
        parent_anchor=opening["value"]["anchor"],
        before_digest=digest(before),
    )
    radio = dict(
        context="33" * 32,
        final_head="44" * 32,
        execution_binding=binding,
        responder_factory_id="cd" * 8,
        acquisition_policy=dict(receiver_enforcement=dict(profile=1, threshold=702)),
        steps=[],
    )
    records = []
    for i, w in enumerate(profile["witness_order"]):
        previous_head = f"{80 + i:02x}" * 32
        head = f"{90 + i:02x}" * 32
        ctx = f"{100 + i:02x}" * 32
        sample_data = dict(
            intervals_ticks=dict(
                round_a=10000400, round_b=10000400, reply_a=10000000, reply_b=10000000
            ),
            receiver_diagnostics=[dict(status=0, errors=0, quality=100)] * 3,
            hardware_tx_delays=[0] * 3,
            hardware_rx_delays=[0] * 3,
            software_delays=[profile["spatial_contract"]["software_antenna_delays"][w]] * 2
            + [profile["spatial_contract"]["software_antenna_delays"]["B02"]],
            witness_sequence=0,
            responder_sequence=1,
        )
        radio["steps"].append(
            dict(
                index=i,
                witness=w,
                outcome=0,
                source_handles_verified=True,
                step_context=ctx,
                head=head,
                previous_head=previous_head,
                qualified_inputs=[sample_data],
            )
        )
        for phase in ("before", "after"):
            count += 1
            records.append(
                signed(
                    "progress",
                    (4 + count) * 10**9,
                    process_running=True,
                    worker_error=None,
                    progress=progress(count),
                    radio_binding=dict(
                        round_context=radio["context"],
                        index=i,
                        phase=phase,
                        step_context=ctx,
                        head=previous_head if phase == "before" else head,
                    ),
                )
            )
    after = signed(
        "session-after",
        13 * 10**9,
        session_id=sid,
        session_round=1,
        parent_anchor=opening["value"]["anchor"],
        before_digest=digest(before),
        process_running=True,
        progress=progress(9),
        progress_records_digest=digest(records),
        radio_context=radio["context"],
        radio_head=radio["final_head"],
    )
    evidence = dict(
        started=start,
        before=before,
        after=after,
        radio=radio,
        progress=records,
        geometry_certificate=uniform_certificate([0, 0, 0]),
    )
    rounded = propose(
        "ROUND", 1, evidence, hardware(digest(after), 14 * 10**9, 1), opening["value"]
    )
    return dict(
        key=authority,
        instance=instance,
        profile=profile,
        common=common,
        sid=sid,
        signed=signed,
        hardware=hardware,
        propose=propose,
        opening=opening,
        rounded=rounded,
        start=start,
        before=before,
        clock_keys=clock_keys,
    )
