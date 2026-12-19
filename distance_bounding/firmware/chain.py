"""Wire definitions and independent verifier for the MCU four-witness chain."""

import hashlib
import struct
from client import verify_signature

H = lambda x: hashlib.sha256(x).digest()


def begin_body(context, roster, responder, policy, sequence, ttl):
    if (
        len(context) != 32
        or len(roster) != 128
        or len(responder) != 65
        or len(policy) != 32
        or not 0 < ttl <= 600000
    ):
        raise ValueError("Malformed round references")
    return context + H(roster) + responder + policy + struct.pack("<II", sequence, ttl)


def initial_head(body):
    if len(body) != 169:
        raise ValueError("BEGIN layout")
    return H(b"ERA-ROUND1" + body[:161] + body[165:169])


def step_context(context, roster, step, head):
    if not 0 <= step < 4:
        raise ValueError("Round complete")
    return H(b"ERA-STEP1" + context + H(roster) + bytes([step]) + head)


def next_head(receipt):
    if len(receipt) != 214:
        raise ValueError("Receipt length")
    return H(b"ERA-HEAD1" + receipt[:150])


def decode_observation(raw, public, step, context, manifest, configuration):
    if len(raw) != 192 or raw[:4] != b"ERO1" or raw[20] != step or raw[21:53] != context:
        raise ValueError("Observation context")
    verify_signature(public, raw[:128], raw[128:])
    if raw[53:85] != H(manifest[1:-64]):
        raise ValueError("Observation manifest digest")
    if raw[96:128] != H(configuration) or int.from_bytes(raw[86:88], "little") != len(
        configuration
    ):
        raise ValueError("Observation configuration digest")
    if raw[85] > 2:
        raise ValueError("Observation outcome")
    return dict(
        digest=H(raw[:128]), outcome=raw[85], boot=raw[4:20], configuration_digest=raw[96:128]
    )


def decode_receipt(raw, public, step, context, observation, manifest, configuration):
    if len(raw) != 214 or raw[:4] != b"ERR1" or raw[20] != step or raw[21:53] != context:
        raise ValueError("Receipt context")
    verify_signature(public, raw[:150], raw[150:])
    if raw[53:85] != H(observation[:128]) or raw[85:117] != H(manifest[1:-64]):
        raise ValueError("Receipt source digest")
    if raw[117:149] != H(configuration):
        raise ValueError("Responder configuration digest")
    if raw[149] > 2:
        raise ValueError("Receipt outcome")
    return dict(head=next_head(raw), outcome=raw[149], boot=raw[4:20])


def decode_state(raw, public, challenge, context, head, index):
    if (
        len(raw) != 186
        or raw[:4] != b"ERH1"
        or raw[20:52] != context
        or raw[52:84] != head
        or raw[84] != index
        or raw[90:106] != challenge
    ):
        raise ValueError("Checkpoint context")
    verify_signature(public, raw[:122], raw[122:])
    if raw[85] & 7 != 7:
        raise ValueError("Inactive or expired round checkpoint")
    elapsed = int.from_bytes(raw[86:90], "little")
    ttl = int.from_bytes(raw[118:122], "little")
    if not 0 < ttl <= 600000 or elapsed >= ttl:
        raise ValueError("Expired checkpoint")
    return dict(
        index=index,
        head=head.hex(),
        elapsed_ms=elapsed,
        ttl_ms=ttl,
        boot=raw[4:20].hex(),
        build_id=raw[106:114].hex(),
    )
