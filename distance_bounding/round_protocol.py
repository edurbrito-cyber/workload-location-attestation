"""Executable four-witness evidence protocol, independent of the radio backend.

Ed25519 here authenticates records. Physical bounds require a separately
accepted backend. Host-side lab signatures are never board attestations.
"""

from dataclasses import dataclass
from fractions import Fraction
import hashlib
import json
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

DOMAIN = "era-location-round-v0"


def encode(value):
    def check(v):
        if isinstance(v, float):
            raise ValueError("Floating point is excluded from signed protocol records")
        if isinstance(v, dict):
            if any(not isinstance(k, str) for k in v):
                raise ValueError("String map keys required")
            for x in v.values():
                check(x)
        elif isinstance(v, list):
            for x in v:
                check(x)
        elif not isinstance(v, (str, int, bool, type(None))):
            raise ValueError("Unsupported signed value")

    check(value)
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode()


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


def derive_radio_key(accepted_exporter, context, witness, responder, previous):
    """Domain-separated experiment key derivation, not an implementation of TLS.

    Production input must come from the accepted endpoint-terminated channel.
    The preceding jointly authenticated receipt gates the next exchange context.
    """
    if len(accepted_exporter) < 32:
        raise ValueError("Insufficient exporter material")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=16,
        salt=bytes.fromhex(context),
        info=encode([DOMAIN, "radio-key", witness, responder, previous]),
    ).derive(accepted_exporter)


def sign(key, payload):
    frozen = json.loads(encode(payload))
    return {"payload": frozen, "signature": key.sign(encode([DOMAIN, frozen])).hex()}


def verify(key, record):
    try:
        if set(record) != {"payload", "signature"}:
            return False
        key.verify(bytes.fromhex(record["signature"]), encode([DOMAIN, record["payload"]]))
        return True
    except (InvalidSignature, ValueError, TypeError, KeyError):
        return False


def sign_assessment(assessor_key, manifest, result):
    """Issue an authenticated finding with the exact evidence and scope.

    Version 0 has no integrated execution/attachment/coverage verifier, so
    this issuer cannot promote a result to a supported workload credential.
    """
    context = digest([DOMAIN, "manifest", manifest])
    if (
        result.get("context") != context
        or result.get("workload_location_finding") != "inconclusive"
    ):
        raise ValueError("Context mismatch or unsupported credential scope")
    return sign(
        assessor_key,
        {
            "type": "assessment-receipt",
            "context": context,
            "claim_digest": manifest["claim_digest"],
            "references_digest": manifest["references_digest"],
            "policy": manifest["policy"],
            "result": json.loads(encode(result)),
        },
    )


def ceil_fraction(value):
    return -(-value.numerator // value.denominator)


def leg_upper_ps(round_ps, reply_ps, round_ppm, reply_ppm, allowance_ps):
    if any(
        type(v) is not int or v < 0
        for v in [round_ps, reply_ps, round_ppm, reply_ppm, allowance_ps]
    ):
        raise ValueError("Nonnegative integer timing fields required")
    if (
        not round_ps
        or round_ppm > 10000
        or reply_ppm > 10000
        or max(round_ps, reply_ps, allowance_ps) > 100000000000
    ):
        raise ValueError("Timing outside the accepted arithmetic domain")
    hi = ceil_fraction(Fraction(round_ps * 1000000, 1000000 - round_ppm)) + allowance_ps
    lo = max(0, (reply_ps * 1000000) // (1000000 + reply_ppm) - allowance_ps)
    if hi < lo:
        raise ValueError("Inconsistent timing")
    return (hi - lo + 1) // 2


def paired_upper_ps(timing, ppm_a, ppm_b, allowance_ps):
    a = leg_upper_ps(timing["round_a"], timing["reply_b"], ppm_a, ppm_b, allowance_ps)
    b = leg_upper_ps(timing["round_b"], timing["reply_a"], ppm_b, ppm_a, allowance_ps)
    return min(a, b)


def passive_difference_interval(active, passive, between, speed=Fraction(299792458, 1000000000)):
    """Conditional interval for d(passive,S)-d(active,S), in millimetres.

    Duration endpoints are integer picoseconds and between is an accepted
    inter-witness distance interval in millimetres. Valid common-frame,
    direct-path and marker assumptions must be established separately.
    """
    for interval in (active, passive, between):
        if (
            len(interval) != 2
            or any(type(v) is not int for v in interval)
            or interval[0] < 0
            or interval[1] < interval[0]
        ):
            raise ValueError("Invalid duration or reference interval")
    low = between[0] + speed * (passive[0] - active[1])
    high = between[1] + speed * (passive[1] - active[0])
    return low.numerator // low.denominator, ceil_fraction(high)


@dataclass(frozen=True)
class Profile:
    identifier: str
    measurement_keys_on_endpoints: bool = False
    radio_bound_justified: bool = False
    clock_and_calibration_justified: bool = False
    causal_radio_binding_justified: bool = False
    ppm: int = 40
    timing_allowance_ps: int = 0


class FourWitnessRound:
    """Single-use assessor state. References and keys are trusted inputs.

    Four distinct registered witnesses and the same responder must sign the
    exact committed round. Incomplete or unqualified evidence stays inconclusive.
    A durable deployment must persist this state across process recovery.
    """

    def __init__(self, manifest, assessor_key, witness_keys, responder_key, profile):
        required = {
            "session",
            "nonce",
            "epoch",
            "policy",
            "claim_digest",
            "references_digest",
            "responder",
            "witnesses",
            "profile",
            "deadline_ns",
        }
        if (
            set(manifest) != required
            or len(manifest["witnesses"]) != 4
            or len(set(manifest["witnesses"])) != 4
        ):
            raise ValueError("Four distinct witnesses and exact manifest schema required")
        if (
            set(witness_keys) != set(manifest["witnesses"])
            or profile.identifier != manifest["profile"]
        ):
            raise ValueError("Reference mismatch")
        self.manifest = json.loads(encode(manifest))
        self.context = digest([DOMAIN, "manifest", self.manifest])
        self.start = sign(
            assessor_key, {"type": "start", "context": self.context, "manifest": self.manifest}
        )
        self.head = digest(self.start)
        self.keys = witness_keys.copy()
        self.responder_key = responder_key
        self.profile = profile
        self.records = {}
        self.sealed = False

    def add(self, witness_record, responder_record, received_ns):
        if self.sealed:
            raise ValueError("Round already closed")
        if (
            not isinstance(witness_record, dict)
            or not isinstance(responder_record, dict)
            or not isinstance(witness_record.get("payload"), dict)
        ):
            raise ValueError("Malformed source record")
        p = witness_record.get("payload", {})
        witness = p.get("witness")
        if type(witness) is not str or witness not in self.keys or witness in self.records:
            raise ValueError("Unknown or duplicated witness")
        if witness != self.manifest["witnesses"][len(self.records)]:
            raise ValueError("Witness outside the committed schedule")
        expected = {
            "type",
            "context",
            "previous",
            "witness",
            "responder",
            "exchange",
            "boot",
            "sequence",
            "outcome",
            "timing",
            "diagnostics_digest",
        }
        if (
            set(p) != expected
            or p["type"] != "observation"
            or p["context"] != self.context
            or p["responder"] != self.manifest["responder"]
        ):
            raise ValueError("Observation context or schema mismatch")
        if p["previous"] != self.head:
            raise ValueError("Causal predecessor mismatch")
        if (
            type(p["outcome"]) is not str
            or p["outcome"] not in {"ok", "timeout", "rejected"}
            or type(p["sequence"]) is not int
            or p["sequence"] < 1
            or any(
                type(p[k]) is not str or not p[k]
                for k in ["boot", "exchange", "diagnostics_digest"]
            )
            or (p["timing"] is None and p["outcome"] == "ok")
            or (
                p["timing"] is not None
                and (
                    not isinstance(p["timing"], dict)
                    or set(p["timing"]) != {"round_a", "reply_b", "round_b", "reply_a"}
                )
            )
        ):
            raise ValueError("Observation fields invalid")
        if (
            type(received_ns) is not int
            or received_ns < 0
            or received_ns > self.manifest["deadline_ns"]
        ):
            raise ValueError("Observation deadline missed")
        if not verify(self.keys[witness], witness_record):
            raise ValueError("Invalid witness signature")
        if not verify(self.responder_key, responder_record):
            raise ValueError("Invalid responder signature")
        expected_receipt = {
            "type": "exchange-receipt",
            "context": self.context,
            "witness": witness,
            "observation": digest(witness_record),
        }
        if responder_record["payload"] != expected_receipt:
            raise ValueError("Responder receipt mismatch")
        self.records[witness] = json.loads(encode([witness_record, responder_record]))
        self.head = digest(self.records[witness])

    def close(self):
        if self.sealed:
            raise ValueError("Round already closed")
        self.sealed = True
        missing = sorted(set(self.keys) - set(self.records))
        records = [self.records[w] for w in self.manifest["witnesses"] if w in self.records]
        reasons = []
        if missing:
            reasons.append("missing_witness_records")
        if not self.profile.measurement_keys_on_endpoints:
            reasons.append("measurement_signers_are_not_protected_endpoints")
        if not self.profile.radio_bound_justified:
            reasons.append("radio_upper_bound_unjustified")
        if not self.profile.clock_and_calibration_justified:
            reasons.append("clock_or_calibration_unjustified")
        if not self.profile.causal_radio_binding_justified:
            reasons.append("causal_context_not_enforced_in_radio_exchange")
        bounds = {}
        for w, (record, _) in self.records.items():
            p = record["payload"]
            if p["outcome"] != "ok":
                reasons.append("failed_exchange:" + w)
                continue
            try:
                tof = paired_upper_ps(
                    p["timing"],
                    self.profile.ppm,
                    self.profile.ppm,
                    self.profile.timing_allowance_ps,
                )
                bounds[w] = {
                    "upper_tof_ps": tof,
                    "upper_mm": ceil_fraction(Fraction(tof * 299792458, 1000000000)),
                }
            except (ValueError, KeyError, TypeError):
                reasons.append("invalid_timing:" + w)
        return {
            "context": self.context,
            "records_digest": digest(records),
            "closing_head": self.head,
            "missing": missing,
            "bounds": bounds,
            "ranging_finding": "eligible_for_spatial_appraisal" if not reasons else "inconclusive",
            "workload_location_finding": "inconclusive",
            "reasons": sorted(set(reasons)),
            "scope": "Authenticated round and conditional timing bounds. Spatial, attachment and execution contracts are separate.",
        }
