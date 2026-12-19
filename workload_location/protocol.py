"""Domain-separated records for one registered workload/location attempt."""

import hashlib
import json
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils

DOMAIN = b"ERA-WORKLOAD-LOCATION1\0"


def canonical(value):
    def check(v):
        if isinstance(v, float):
            raise ValueError("Floating point excluded from protocol records")
        if isinstance(v, dict):
            if any(not isinstance(k, str) for k in v):
                raise ValueError("String keys required")
            for x in v.values():
                check(x)
        elif isinstance(v, list):
            for x in v:
                check(x)
        elif type(v) not in (str, int, bool, type(None)):
            raise ValueError("Unsupported record value")

    check(value)
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def attempt_id(registration, challenge):
    if len(bytes.fromhex(challenge)) != 32:
        raise ValueError("Fresh 32-byte challenge required")
    return hashlib.sha256(
        DOMAIN + b"attempt" + bytes.fromhex(digest(registration)) + bytes.fromhex(challenge)
    ).hexdigest()


def authorise(key, body):
    r, s = utils.decode_dss_signature(
        key.sign(DOMAIN + b"control" + canonical(body), ec.ECDSA(hashes.SHA256()))
    )
    return dict(body=body, signature=(r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex())


def check_control(public, record):
    if set(record) != {"body", "signature"}:
        raise ValueError("Control schema")
    raw = bytes.fromhex(record["signature"])
    if len(raw) != 64:
        raise ValueError("Control signature length")
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(public))
    signature = utils.encode_dss_signature(
        int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
    )
    key.verify(
        signature, DOMAIN + b"control" + canonical(record["body"]), ec.ECDSA(hashes.SHA256())
    )
    return record["body"]


def sign_record(key, body):
    return dict(body=body, signature=key.sign(DOMAIN + b"instance" + canonical(body)).hex())


def check_record(public, record):
    if set(record) != {"body", "signature"}:
        raise ValueError("Instance record schema")
    ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)).verify(
        bytes.fromhex(record["signature"]), DOMAIN + b"instance" + canonical(record["body"])
    )
    return record["body"]


def cpu_binding(body):
    return hashlib.sha512(DOMAIN + b"cpu" + canonical(body)).digest()


def gpu_challenge(stage, attempt, public, nonce):
    if stage not in ("prepared", "complete", "refresh") or len(bytes.fromhex(nonce)) != 32:
        raise ValueError("GPU challenge scope")
    return hashlib.sha256(
        DOMAIN
        + b"gpu/"
        + stage.encode()
        + b"\0"
        + bytes.fromhex(attempt)
        + bytes.fromhex(public)
        + bytes.fromhex(nonce)
    ).hexdigest()


def registered_assets(w):
    if w["kind"] == "registered-int32-mlp-stream":
        return {"mlp_infer": w["binary_sha256"], "model.bin": w["model_sha256"]}
    if w["kind"] in ("registered-qwen-triage-stream", "registered-qwen-checkpoint-stream"):
        return dict(w["assets"])
    raise ValueError("Unimplemented workload profile")


def validate_registration(r):
    if r.get("schema") != "era.registered-workload.v1":
        raise ValueError("Registration schema")
    w = r["workload"]
    hw = r["hardware"]
    policy = r["policy"]
    for name in ["binary_sha256", "model_sha256", "agent_sha256", "protocol_sha256"]:
        if len(bytes.fromhex(w[name])) != 32:
            raise ValueError("Registration artifact hash")
    if w["kind"] == "registered-int32-mlp-stream":
        if (
            w["model_format"] != "era-int32-mlp-v1"
            or w["dimensions"] != [32, 64, 8]
            or w["batch_size"] != 128
        ):
            raise ValueError("Unimplemented workload profile")
        if w["input_derivation"] != "challenge-counter-v1":
            raise ValueError("Unknown input derivation")
    elif w["kind"] == "registered-qwen-checkpoint-stream":
        if (
            w["model_format"] != "gguf-q4-k-m"
            or w["input_derivation"] != "registered-checkpoint-task-v1"
        ):
            raise ValueError("Unknown checkpoint workload")
        if w.get("checkpoint_semantics") != "synchronized-prefill-and-output-token-v1":
            raise ValueError("Unqualified token semantics")
        for name, expected in w["assets"].items():
            if (
                not name
                or "/" in name
                or "\\" in name
                or name in [".", "..", "agent.py", "protocol.py"]
                or len(bytes.fromhex(expected)) != 32
            ):
                raise ValueError("Unsafe Qwen asset registration")
        for name, field in [
            ("checkpoint-infer", "binary_sha256"),
            ("model.gguf", "model_sha256"),
            ("checkpoint_worker.py", "runner_sha256"),
            ("task.json", "task_sha256"),
        ]:
            if w["assets"].get(name) != w[field]:
                raise ValueError("Qwen checkpoint asset mismatch")
    elif w["kind"] == "registered-qwen-triage-stream":
        if (
            w["model_format"] != "gguf-q4-k-m"
            or w["input_derivation"] != "registered-task-challenge-v1"
        ):
            raise ValueError("Unknown Qwen model/input profile")
        if (
            w["model_repository"] != "Qwen/Qwen3-4B-GGUF"
            or len(bytes.fromhex(w["model_revision"])) != 20
        ):
            raise ValueError("Unknown Qwen provenance profile")
        if w["tool_policy"] != "artifact-read-only-v1":
            raise ValueError("Unknown Qwen tool policy")
        for name, expected in w["assets"].items():
            if (
                not name
                or "/" in name
                or "\\" in name
                or name in [".", "..", "agent.py", "protocol.py"]
                or len(bytes.fromhex(expected)) != 32
            ):
                raise ValueError("Unsafe Qwen asset registration")
        for name, field in [
            ("llama-server", "binary_sha256"),
            ("model.gguf", "model_sha256"),
            ("triage_agent.py", "runner_sha256"),
            ("task.json", "task_sha256"),
        ]:
            if w["assets"].get(name) != w[field]:
                raise ValueError("Qwen asset identity mismatch")
    else:
        raise ValueError("Unimplemented workload profile")
    if (
        len(bytes.fromhex(hw["gpu_uuid_hex"])) != 16
        or len(bytes.fromhex(hw["cpu_launch_measurement"])) != 48
    ):
        raise ValueError("Hardware identity profile")
    if len(bytes.fromhex(hw["cpu_vcek_sha256"])) != 32 or not hw["gpu_ueid"].isdigit():
        raise ValueError("Hardware endorsement identity")
    if type(policy["maximum_job_ms"]) is not int or not 1000 <= policy["maximum_job_ms"] <= 1200000:
        raise ValueError("Bounded job lifetime required")
    if policy["execution_integrity_profile"] not in (
        "trusted-provisioning-v1",
        "measured-image-v1",
    ):
        raise ValueError("Execution integrity profile")
    if policy["execution_integrity_profile"] == "measured-image-v1":
        image = r["execution_image"]
        if image["format"] not in ("diskless-initramfs-v1", "diskless-initramfs-model-data-v1"):
            raise ValueError("Unsupported measured runtime image")
        if (
            image["format"] == "diskless-initramfs-model-data-v1"
            and image.get("model_data_sha256") != w["model_sha256"]
        ):
            raise ValueError("Unbound model-data reference")
        for field in ["policy_sha256", "initramfs_sha256", "kernel_sha256", "ovmf_sha256"]:
            if len(bytes.fromhex(image[field])) != 32:
                raise ValueError("Execution image artifact hash")
    if not r["region"]["identifier"] or not r["region"]["installation_epoch"]:
        raise ValueError("Physical claim scope")
    return r
