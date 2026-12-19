"""Minimal fixed-committee CometBFT v0.38 commit verifier for the runtime.

One application transaction per block. No dynamic validator sets or light-client
trust updates. Header leaf encodings and canonical precommit bytes follow the
pinned CometBFT source. The four keys are accepted commissioning references.
"""

import hashlib
import json
import struct
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from protocol import canonical, digest


def require(condition, message):
    if not condition:
        raise ValueError(message)


def uvarint(value):
    require(type(value) is int and value >= 0, "Unsigned protobuf integer")
    out = bytearray()
    while value > 127:
        out.append((value & 127) | 128)
        value >>= 7
    return bytes(out) + bytes([value])


def blob(tag, value):
    return uvarint((tag << 3) | 2) + uvarint(len(value)) + value


def merkle(leaves):
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return hashlib.sha256(b"\x00" + leaves[0]).digest()
    split = 1 << ((len(leaves) - 1).bit_length() - 1)
    return hashlib.sha256(b"\x01" + merkle(leaves[:split]) + merkle(leaves[split:])).digest()


def vote_bytes(proof, signature):
    """Length-delimited CanonicalVote, precommit for a non-nil BlockID."""
    block = blob(1, bytes.fromhex(proof["block_hash_hex"]))
    parts = (
        b"\x08"
        + uvarint(proof["part_set_total"])
        + blob(2, bytes.fromhex(proof["part_set_hash_hex"]))
    )
    block += blob(2, parts)
    seconds, nanos = signature["timestamp_seconds"], signature["timestamp_nanos"]
    require(
        type(seconds) is int and seconds > 0 and type(nanos) is int and 0 <= nanos < 10**9,
        "Vote timestamp",
    )
    stamp = b"\x08" + uvarint(seconds)
    if nanos:
        stamp += b"\x10" + uvarint(nanos)
    msg = b"\x08\x02" + b"\x11" + struct.pack("<q", proof["height"])
    if proof["round"]:
        msg += b"\x19" + struct.pack("<q", proof["round"])
    msg += blob(4, block) + blob(5, stamp) + blob(6, proof["chain_id"].encode())
    return uvarint(len(msg)) + msg


def anchor(value, chain_id):
    unsigned = {k: v for k, v in value.items() if k != "anchor"}
    return digest(
        dict(
            domain="accepted-value/v2",
            chain_id=chain_id,
            sequence=value["sequence"],
            sid=value["sid"],
            value_digest=digest(unsigned),
        )
    )


def verify_final(committee, proof):
    require(proof["schema"] == "era.comet-finality.v1", "Finality schema")
    require(proof["chain_id"] == committee["chain_id"], "Finality chain mismatch")
    require(
        type(proof["height"]) is int
        and proof["height"] > 0
        and type(proof["round"]) is int
        and 0 <= proof["round"] < 2**31,
        "Finality height or round",
    )
    require(
        type(proof["part_set_total"]) is int and 0 < proof["part_set_total"] < 2**32,
        "Block part count",
    )
    for field in ["block_hash_hex", "part_set_hash_hex"]:
        require(len(bytes.fromhex(proof[field])) == 32, "Block hash length")
    leaves = [bytes.fromhex(x) for x in proof["header_leaves_hex"]]
    require(len(leaves) == 14, "Header leaf count")
    require(merkle(leaves).hex() == proof["block_hash_hex"], "Header hash mismatch")
    require(leaves[1] == blob(1, committee["chain_id"].encode()), "Header chain mismatch")
    require(leaves[2] == b"\x08" + uvarint(proof["height"]), "Header height mismatch")
    tx = bytes.fromhex(proof["transaction_hex"])
    require(len(tx) <= 8 * 1024 * 1024, "Transaction budget")
    require(
        leaves[6] == blob(1, merkle([hashlib.sha256(tx).digest()])),
        "Transaction inclusion mismatch",
    )
    require(
        leaves[7] == blob(1, bytes.fromhex(committee["validator_hash_hex"])),
        "Validator set mismatch",
    )
    require(leaves[8] == leaves[7], "Validator set transition excluded")
    members = committee["members"]
    require(
        len(members) == 4 and committee["quorum"] == 3 and all(m["power"] == 1 for m in members),
        "Fixed committee profile",
    )
    registered = {m["address_hex"]: m["public_key_hex"] for m in members}
    require(len(registered) == 4, "Duplicate committee identity")
    voters = set()
    for sig in proof["signatures"]:
        address = sig["address_hex"]
        require(address in registered and address not in voters, "Unknown or duplicate precommit")
        key = bytes.fromhex(registered[address])
        require(hashlib.sha256(key).digest()[:20].hex() == address, "Validator address mismatch")
        Ed25519PublicKey.from_public_bytes(key).verify(
            bytes.fromhex(sig["signature_hex"]), vote_bytes(proof, sig)
        )
        voters.add(address)
    require(len(voters) >= 3, "Insufficient distinct precommits")
    envelope = json.loads(tx)
    require(canonical(envelope) == tx, "Non-canonical application transaction")
    value = envelope["value"]
    require(value["anchor"] == anchor(value, committee["chain_id"]), "Stable anchor mismatch")
    return value
