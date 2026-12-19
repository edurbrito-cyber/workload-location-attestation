"""Inspect the actual initramfs without extracting or trusting its file list."""

import gzip
import hashlib
import json
from pathlib import Path
import stat


def inspect_cpio(path, maximum_bytes=8 * 1024**3):
    files = {}
    retained = {}
    offset = 0
    keep = {
        "init",
        "opt/era/image-policy.json",
        "opt/era/agent.py",
        "opt/era/protocol.py",
        "opt/era/image_agent.py",
        "opt/era/bootstrap.py",
        "opt/era/crypto_selftest.py",
        "opt/era/modules.list",
    }
    keep.update(
        "opt/era/" + n
        for n in [
            "session_agent.py",
            "session_model.py",
            "comet_finality.py",
            "model.py",
            "location_session_model.py",
            "session_spatial.py",
            "ratio_bounds.py",
            "containment_certificate.py",
            "checkpoint_worker.py",
            "checkpoint_verify.py",
            "model_data.py",
        ]
    )
    with gzip.open(path, "rb") as stream:
        while True:
            header = stream.read(110)
            offset += len(header)
            if len(header) != 110 or header[:6] != b"070701":
                raise ValueError("Unsupported or incomplete initramfs")
            fields = [int(header[6 + 8 * i : 14 + 8 * i], 16) for i in range(13)]
            mode, size, namesize = fields[1], fields[6], fields[11]
            if not 0 < namesize <= 4096 or size > maximum_bytes:
                raise ValueError("CPIO object limit")
            raw = stream.read(namesize)
            offset += len(raw)
            if len(raw) != namesize or raw[-1:] != b"\0":
                raise ValueError("CPIO name")
            name = raw[:-1].decode()
            p = Path(name)
            if p.is_absolute() or ".." in p.parts or name in files:
                raise ValueError("Unsafe or duplicate CPIO object")
            padding = (-offset) % 4
            if len(stream.read(padding)) != padding:
                raise ValueError("CPIO name padding")
            offset += padding
            remaining = size
            h = hashlib.sha256()
            chunks = []
            if offset + size > maximum_bytes:
                raise ValueError("Uncompressed image limit")
            while remaining:
                data = stream.read(min(1024 * 1024, remaining))
                if not data:
                    raise ValueError("Truncated image object")
                h.update(data)
                remaining -= len(data)
                offset += len(data)
                if name in keep:
                    chunks.append(data)
            padding = (-offset) % 4
            if len(stream.read(padding)) != padding:
                raise ValueError("CPIO data padding")
            offset += padding
            if name == "TRAILER!!!":
                if size or stream.read(1):
                    raise ValueError("Unexpected data after CPIO trailer")
                break
            files[name] = dict(mode=mode, sha256=h.hexdigest(), bytes=size)
            if name in keep:
                retained[name] = b"".join(chunks)
    return files, retained


def audit(path, build):
    files, raw = inspect_cpio(path)
    policy = json.loads(raw["opt/era/image-policy.json"])
    if hashlib.sha256(raw["opt/era/image-policy.json"]).hexdigest() != build["policy_sha256"]:
        raise ValueError("Image policy differs from accepted build inputs")
    for name, expected in policy["files"].items():
        if Path(name).name != name or files["opt/era/" + name]["sha256"] != expected:
            raise ValueError("Image policy artifact mismatch")
    if (
        policy["workload"] != build["workload"]
        or policy["authority_public"] != build["authority_public"]
    ):
        raise ValueError("Image workload/control authority mismatch")
    code = ["agent.py", "protocol.py", "image_agent.py"]
    if policy.get("runtime_kind") == "session":
        code.extend(
            [
                "session_agent.py",
                "session_model.py",
                "comet_finality.py",
                "model.py",
                "location_session_model.py",
                "session_spatial.py",
                "ratio_bounds.py",
                "containment_certificate.py",
            ]
        )
    for extra in ["bootstrap.py", "crypto_selftest.py"]:
        if (Path(build["local_build"]) / extra).exists():
            code.append(extra)
    if "model_data" in policy:
        code.append("model_data.py")
    for name in code:
        source = (Path(build["local_build"]) / name).read_bytes()
        if source != raw["opt/era/" + name]:
            raise ValueError("Image code differs from independently retained source")
    if raw["init"] != (Path(build["local_build"]) / "init.sh").read_bytes():
        raise ValueError("Unapproved init entrypoint")
    from protocol import registered_assets

    for name, expected in dict(
        registered_assets(build["workload"]),
        **{
            "agent.py": build["workload"]["agent_sha256"],
            "protocol.py": build["workload"]["protocol_sha256"],
        },
    ).items():
        if name == "model.gguf" and "model_data" in policy:
            if policy["model_data"]["sha256"] != expected or name in policy["files"]:
                raise ValueError("Unbound external model data")
            continue
        if files["opt/era/" + name]["sha256"] != expected:
            raise ValueError("Unregistered measured workload")
    for module in raw["opt/era/modules.list"].decode().splitlines():
        item = files[module.lstrip("/")]
        if not stat.S_ISREG(item["mode"]) or item["bytes"] <= 0:
            raise ValueError("Missing measured module")
    return dict(
        files=len(files),
        uncompressed_object_bytes=sum(f["bytes"] for f in files.values()),
        policy_sha256=build["policy_sha256"],
        workload=policy["workload"],
        authority_public=policy["authority_public"],
        scope="Accepted boot bytes and selected entrypoint/workload checks. Initial dependency provisioning remains a commissioning trust premise.",
    )
