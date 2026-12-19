"""Offline, reference-time reappraisal of an already verified claim.

The caller accepts the base finding, policy, current journal head and recovery
references independently. Signatures authenticate their statements. Monitoring
completeness, clock meaning and physical delay bounds remain explicit premises.
This layer issues no runtime permit and changes no original consensus record.
"""

from dataclasses import dataclass
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from protocol import canonical, digest

DOMAIN = b"ERA-INTEGRITY-REAPPRAISAL1\0"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def integer(value, name):
    require(type(value) is int, name + " must be an integer")
    return value


def bracket(value, name):
    require(isinstance(value, list) and len(value) == 2, name + " needs two endpoints")
    lo, hi = (integer(v, name) for v in value)
    require(lo <= hi, name + " is reversed")
    return lo, hi


def hash_value(value, name):
    require(type(value) is str and len(value) == 64, name + " needs a SHA-256 value")
    require(bytes.fromhex(value).hex() == value, name + " must use canonical hex")
    return value


def sign(key, body):
    """Signing helper, also used for explicitly synthetic test journals."""
    return dict(body=body, signature_hex=key.sign(DOMAIN + canonical(body)).hex())


def authenticated(record, policy, operation):
    require(set(record) == {"body", "signature_hex"}, "Signed record fields")
    body = record["body"]
    authority = policy["authorities"].get(body.get("issuer"))
    require(
        authority is not None and operation in authority["operations"],
        "Issuer is not authorised for " + operation,
    )
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(authority["public_key_hex"])).verify(
        bytes.fromhex(record["signature_hex"]), DOMAIN + canonical(body)
    )
    require(body.get("operation") == operation, "Operation differs")
    return body


@dataclass(frozen=True)
class Interval:
    lo: int
    hi: int
    left_closed: bool = True
    right_closed: bool = True

    def nonempty(self):
        return self.lo < self.hi or (self.lo == self.hi and self.left_closed and self.right_closed)

    def intersect(self, other):
        lo, hi = max(self.lo, other.lo), min(self.hi, other.hi)
        left = (self.left_closed if lo == self.lo else True) and (
            other.left_closed if lo == other.lo else True
        )
        right = (self.right_closed if hi == self.hi else True) and (
            other.right_closed if hi == other.hi else True
        )
        result = Interval(lo, hi, left, right)
        return result if result.nonempty() else None

    def as_dict(self):
        return dict(
            lower_ns=self.lo,
            upper_ns=self.hi,
            lower_inclusive=self.left_closed,
            upper_inclusive=self.right_closed,
        )


def union_closed(intervals):
    """Union closed withdrawn intervals, retaining their endpoint semantics."""
    merged = []
    for lo, hi in sorted(intervals):
        if merged and lo <= merged[-1][1]:
            merged[-1][1] = max(hi, merged[-1][1])
        else:
            merged.append([lo, hi])
    return merged


def subtract_closed(whole, gaps):
    pieces = [Interval(*whole)]
    for gap in gaps:
        retained = []
        cut = Interval(*gap)
        for piece in pieces:
            overlap = piece.intersect(cut)
            if overlap is None:
                retained.append(piece)
                continue
            for fragment in (
                Interval(piece.lo, overlap.lo, piece.left_closed, False),
                Interval(overlap.hi, piece.hi, False, piece.right_closed),
            ):
                if fragment.nonempty():
                    retained.append(fragment)
        pieces = retained
    return pieces


def reappraise(
    base, policy, events, view, accepted_view_digest, recovery_references=None, previous_result=None
):
    """Apply a complete accepted journal snapshot to one verified base claim.

    Malformed, forged, stale or mismatched evidence raises an exception. A valid
    report of lost integrity withdraws support, without proving relocation.
    Recovery conservatively excludes its upper time endpoint as well.
    """
    require(base["schema"] == "era.integrity-base.v1", "Base schema")
    require(policy["schema"] == "era.integrity-policy.v1", "Integrity policy schema")
    require(base["finding"] in ("supported", "inconclusive", "contradicted"), "Base finding")
    interval = bracket(base["interval_reference_ns"], "Base interval")
    context = base["context"]
    require(
        set(context)
        == {
            "sid",
            "attempt",
            "parent_anchor",
            "installation_epoch",
            "zone_id",
            "profile_digest",
            "component_ids",
        },
        "Context fields",
    )
    for name in ("sid", "attempt", "parent_anchor", "profile_digest"):
        hash_value(context[name], name)
    require(
        all(type(context[n]) is str and context[n] for n in ("installation_epoch", "zone_id")),
        "Installation and zone identity required",
    )
    components = context["component_ids"]
    require(
        isinstance(components, list)
        and components
        and all(type(v) is str and v for v in components)
        and components == sorted(set(components)),
        "Unique sorted components required",
    )
    require(type(policy["reference_clock"]) is str and policy["reference_clock"], "Reference clock")
    det = integer(policy["maximum_detection_delay_ns"], "Detection delay")
    rep = integer(policy["maximum_reporting_delay_ns"], "Reporting delay")
    uncertainty = integer(policy["maximum_receipt_uncertainty_ns"], "Receipt uncertainty")
    require(min(det, rep, uncertainty) >= 0, "Negative delay allowance")
    require(type(events) is list and len(events) <= 10000, "Bounded event list required")
    base_hash, policy_hash, context_hash = digest(base), digest(policy), digest(context)
    require(
        digest(view) == hash_value(accepted_view_digest, "Accepted journal head"),
        "Journal differs from independently accepted head",
    )
    snapshot = authenticated(view, policy, "snapshot")
    common = dict(
        base_digest=base_hash,
        policy_digest=policy_hash,
        context_digest=context_hash,
        reference_clock=policy["reference_clock"],
    )
    require(
        set(snapshot)
        == set(common)
        | {
            "schema",
            "operation",
            "issuer",
            "event_digests",
            "complete_through_reference_ns",
            "publication_reference_ns",
            "previous_view_digest",
        },
        "Snapshot fields",
    )
    require(
        snapshot["schema"] == "era.integrity-snapshot.v1"
        and all(snapshot.get(k) == v for k, v in common.items()),
        "Snapshot context",
    )
    published = bracket(snapshot["publication_reference_ns"], "Snapshot publication")
    cutoff = integer(snapshot["complete_through_reference_ns"], "Journal cutoff")
    require(cutoff <= published[0], "Journal cutoff exceeds publication lower bound")
    hashes = [digest(e) for e in events]
    require(
        hashes == sorted(set(hashes)) and snapshot["event_digests"] == hashes,
        "Snapshot event commitments, ordering or duplication",
    )
    if previous_result is None:
        require(snapshot["previous_view_digest"] == "", "Previous accepted appraisal is required")
    else:
        require(
            previous_result["base_digest"] == base_hash
            and previous_result["policy_digest"] == policy_hash,
            "Previous appraisal context",
        )
        require(
            snapshot["previous_view_digest"] == previous_result["accepted_view_digest"]
            and cutoff >= previous_result["journal_complete_through_reference_ns"],
            "Journal predecessor or cutoff rollback",
        )
        require(
            set(previous_result["event_digests"]) <= set(hashes),
            "Earlier integrity evidence was erased",
        )
    bodies, ids = {}, set()
    for record, event_hash in zip(events, hashes):
        operation = record["body"].get("operation")
        require(operation in ("invalidate", "recover"), "Unknown integrity operation")
        body = authenticated(record, policy, operation)
        fields = set(common) | {
            "schema",
            "operation",
            "issuer",
            "event_id",
            "component_id",
            "receipt_reference_ns",
        }
        if operation == "recover":
            fields |= {"invalidation_digest", "recovery_reference_digest"}
        require(set(body) == fields and body["schema"] == "era.integrity-event.v1", "Event fields")
        require(all(body.get(k) == v for k, v in common.items()), "Event context")
        require(body["component_id"] in components, "Event component is outside the claim")
        event_id = hash_value(body["event_id"], "Event identifier")
        require(event_id not in ids, "Duplicate event identifier")
        ids.add(event_id)
        receipt = bracket(body["receipt_reference_ns"], "Authenticated receipt")
        require(receipt[1] - receipt[0] <= uncertainty, "Receipt uncertainty exceeds policy")
        require(receipt[1] <= cutoff, "Event receipt exceeds journal cutoff")
        bodies[event_hash] = body
    recoveries = {}
    references = recovery_references or {}
    for body in bodies.values():
        if body["operation"] != "recover":
            continue
        target = hash_value(body["invalidation_digest"], "Invalidation reference")
        require(
            target in bodies and bodies[target]["operation"] == "invalidate",
            "Recovery lacks its invalidation",
        )
        lost = bodies[target]
        require(
            target not in recoveries and body["component_id"] == lost["component_id"],
            "Recovery target duplication or component mismatch",
        )
        reference_hash = hash_value(body["recovery_reference_digest"], "Recovery reference")
        require(reference_hash in references, "Recovery reference is not independently accepted")
        reference = references[reference_hash]
        require(
            digest(reference) == reference_hash
            and set(reference)
            == {
                "schema",
                "invalidation_digest",
                "component_id",
                "installation_epoch",
                "restores_profile_digest",
                "restored_reference_ns",
            },
            "Recovery reference fields/hash",
        )
        require(
            reference["schema"] == "era.integrity-recovery-reference.v1"
            and reference["invalidation_digest"] == target
            and reference["component_id"] == lost["component_id"]
            and reference["installation_epoch"] == context["installation_epoch"]
            and reference["restores_profile_digest"] == context["profile_digest"],
            "Recovery reference scope",
        )
        restored = bracket(reference["restored_reference_ns"], "Restoration time")
        require(
            lost["receipt_reference_ns"][1] <= restored[0]
            and restored[1] <= body["receipt_reference_ns"][0],
            "Recovery time ordering",
        )
        recoveries[target] = restored[1]
    gaps, effects = [], []
    whole = Interval(*interval)
    for event_hash, body in sorted(bodies.items()):
        if body["operation"] != "invalidate":
            continue
        earliest = body["receipt_reference_ns"][0] - rep - det
        end = recoveries.get(event_hash, interval[1])
        clipped = whole.intersect(Interval(earliest, end)) if earliest <= end else None
        if clipped is not None:
            gaps.append([clipped.lo, clipped.hi])
        effects.append(
            dict(
                invalidation_digest=event_hash,
                earliest_effect_reference_ns=earliest,
                recovery_upper_reference_ns=recoveries.get(event_hash),
                withdrawn_reference_ns=[clipped.lo, clipped.hi] if clipped else [],
            )
        )
    gaps = union_closed(gaps)
    # Receipt brackets have bounded width. Include that width in absence closure.
    horizon = interval[1] + det + rep + uncertainty
    closure_ready = cutoff >= horizon
    finding = base["finding"]
    if finding == "supported" and (gaps or not closure_ready):
        finding = "inconclusive"
    reasons = []
    if gaps:
        reasons.append("Authenticated integrity events withdraw affected reference-time coverage.")
    if not closure_ready:
        reasons.append("The accepted journal cutoff has not passed the closure horizon.")
    if base["finding"] != "supported":
        reasons.append("Reappraisal cannot upgrade the base finding.")
    retained = subtract_closed(interval, gaps) if base["finding"] == "supported" else []
    return dict(
        schema="era.integrity-reappraisal.v1",
        finding=finding,
        base_finding=base["finding"],
        base_digest=base_hash,
        policy_digest=policy_hash,
        event_digests=hashes,
        accepted_view_digest=accepted_view_digest,
        reference_clock=policy["reference_clock"],
        interval_reference_ns=list(interval),
        retained_coverage=[p.as_dict() for p in retained],
        withdrawn_reference_ns=gaps,
        effects=effects,
        closure_horizon_reference_ns=horizon,
        journal_complete_through_reference_ns=cutoff,
        closure_ready=closure_ready,
        reasons=reasons,
        runtime_permit_issued=False,
        scope="Offline assessor update under accepted monitoring, reference and clock contracts.",
    )


def interval_finding(result, requested):
    """A child claim needs full containment, including endpoint membership."""
    target = Interval(*bracket(requested, "Requested interval"))
    whole = Interval(*result["interval_reference_ns"])
    if result["base_finding"] != "supported" or not result["closure_ready"]:
        return "inconclusive"
    if whole.intersect(target) != target:
        return "inconclusive"
    for row in result["retained_coverage"]:
        piece = Interval(
            row["lower_ns"], row["upper_ns"], row["lower_inclusive"], row["upper_inclusive"]
        )
        if piece.intersect(target) == target:
            return "supported"
    return "inconclusive"
