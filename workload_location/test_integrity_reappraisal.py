"""Functional/adversarial controls for the offline integrity overlay."""

import copy
import itertools
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from protocol import digest
from integrity_reappraisal import reappraise, interval_finding, sign, Interval


def fixture(base=None):
    """Publicly reproducible keys for SYNTHETIC evidence only."""
    keys = {
        name: Ed25519PrivateKey.from_private_bytes(bytes([i]) * 32)
        for i, name in enumerate(("monitor", "commissioner", "journal"), 1)
    }
    base = (
        copy.deepcopy(base)
        if base
        else dict(
            schema="era.integrity-base.v1",
            finding="supported",
            interval_reference_ns=[100, 200],
            context=dict(
                sid="11" * 32,
                attempt="22" * 32,
                parent_anchor="33" * 32,
                installation_epoch="synthetic-epoch",
                zone_id="synthetic-zone",
                profile_digest="44" * 32,
                component_ids=["assembly", "witness-1", "witness-2"],
            ),
        )
    )
    policy = dict(
        schema="era.integrity-policy.v1",
        reference_clock="accepted-reference",
        maximum_detection_delay_ns=20,
        maximum_reporting_delay_ns=10,
        maximum_receipt_uncertainty_ns=4,
        authorities={
            name: dict(public_key_hex=key.public_key().public_bytes_raw().hex(), operations=[op])
            for (name, key), op in zip(keys.items(), ("invalidate", "recover", "snapshot"))
        },
    )

    def event(operation="invalidate", receipt=None, component=None, index=1, **fields):
        issuer = "monitor" if operation == "invalidate" else "commissioner"
        body = dict(
            schema="era.integrity-event.v1",
            operation=operation,
            issuer=issuer,
            base_digest=digest(base),
            policy_digest=digest(policy),
            context_digest=digest(base["context"]),
            reference_clock=policy["reference_clock"],
            event_id=digest(dict(synthetic_event=index, **fields)),
            component_id=component or base["context"]["component_ids"][0],
            receipt_reference_ns=receipt or [220, 224],
            **fields,
        )
        return sign(keys[issuer], body)

    def view(events, cutoff=300, previous=None):
        ordered = sorted(events, key=digest)
        body = dict(
            schema="era.integrity-snapshot.v1",
            operation="snapshot",
            issuer="journal",
            base_digest=digest(base),
            policy_digest=digest(policy),
            context_digest=digest(base["context"]),
            reference_clock=policy["reference_clock"],
            event_digests=[digest(e) for e in ordered],
            previous_view_digest=previous["accepted_view_digest"] if previous else "",
            complete_through_reference_ns=cutoff,
            publication_reference_ns=[cutoff, cutoff + 1],
        )
        record = sign(keys["journal"], body)
        return ordered, record, digest(record)

    def app(events=(), cutoff=300, references=None, previous=None):
        ordered, snapshot, accepted = view(events, cutoff, previous)
        return reappraise(base, policy, ordered, snapshot, accepted, references, previous)

    return dict(base=base, policy=policy, keys=keys, event=event, view=view, app=app)


class IntegrityReappraisalTests(unittest.TestCase):
    def test_empty_complete_journal_preserves_support(self):
        x = fixture()
        r = x["app"]()
        self.assertEqual(r["finding"], "supported")
        self.assertEqual(interval_finding(r, [100, 200]), "supported")
        self.assertFalse(r["runtime_permit_issued"])

    def test_no_report_before_closure_horizon_is_inconclusive(self):
        x = fixture()
        r = x["app"](cutoff=233)
        self.assertEqual(r["closure_horizon_reference_ns"], 234)
        self.assertEqual(r["finding"], "inconclusive")
        self.assertEqual(interval_finding(r, [100, 101]), "inconclusive")
        self.assertEqual(x["app"](cutoff=234)["finding"], "supported")

    def test_report_after_completion_withdraws_past_coverage(self):
        x = fixture()
        r = x["app"]([x["event"]()])
        self.assertEqual(r["withdrawn_reference_ns"], [[190, 200]])
        self.assertEqual(r["finding"], "inconclusive")
        self.assertEqual(interval_finding(r, [100, 189]), "supported")
        self.assertEqual(interval_finding(r, [190, 190]), "inconclusive")
        self.assertEqual(interval_finding(r, [199, 200]), "inconclusive")

    def test_report_safely_after_interval_preserves_support(self):
        x = fixture()
        self.assertEqual(x["app"]([x["event"](receipt=[231, 234])])["finding"], "supported")

    def test_change_bound_before_start_withdraws_whole_interval(self):
        x = fixture()
        r = x["app"]([x["event"](receipt=[120, 123])])
        self.assertEqual(r["withdrawn_reference_ns"], [[100, 200]])
        self.assertEqual(r["retained_coverage"], [])

    def test_unknown_actual_event_time_does_not_contradict_location(self):
        x = fixture()
        self.assertEqual(x["app"]([x["event"]()])["finding"], "inconclusive")

    def test_forged_receipt_is_rejected(self):
        x = fixture()
        e = x["event"]()
        e["body"]["receipt_reference_ns"][0] -= 1
        with self.assertRaises(Exception):
            x["app"]([e])

    def test_wrong_signer_is_rejected(self):
        x = fixture()
        e = sign(x["keys"]["commissioner"], x["event"]()["body"])
        with self.assertRaises(Exception):
            x["app"]([e])

    def test_foreign_attempt_epoch_component_and_policy_are_rejected(self):
        for field in (
            "base_digest",
            "context_digest",
            "policy_digest",
            "reference_clock",
            "component_id",
        ):
            x = fixture()
            body = x["event"]()["body"]
            body[field] = "foreign"
            with self.subTest(field=field), self.assertRaises(ValueError):
                x["app"]([sign(x["keys"]["monitor"], body)])

    def test_changed_base_and_epoch_are_rejected(self):
        x = fixture()
        ordered, v, h = x["view"]([x["event"]()])
        for field in (
            "sid",
            "attempt",
            "parent_anchor",
            "installation_epoch",
            "zone_id",
            "profile_digest",
        ):
            bad = copy.deepcopy(x["base"])
            bad["context"][field] = (
                "aa" * 32
                if field in ("sid", "attempt", "parent_anchor", "profile_digest")
                else "other"
            )
            with self.subTest(field=field), self.assertRaises(ValueError):
                reappraise(bad, x["policy"], ordered, v, h)

    def test_event_omission_and_duplicate_are_rejected(self):
        x = fixture()
        e = x["event"]()
        ordered, v, h = x["view"]([e])
        with self.assertRaises(ValueError):
            reappraise(x["base"], x["policy"], [], v, h)
        ordered, v, h = x["view"]([e, e])
        with self.assertRaises(ValueError):
            reappraise(x["base"], x["policy"], ordered, v, h)

    def test_stale_authentic_view_is_rejected(self):
        x = fixture()
        events, old, _ = x["view"]([])
        _, current, h = x["view"]([x["event"]()])
        with self.assertRaises(ValueError):
            reappraise(x["base"], x["policy"], events, old, h)

    def test_receipt_uncertainty_and_cutoff_are_enforced(self):
        x = fixture()
        for receipt in ([220, 225], [301, 301], [224, 220], [True, 224]):
            with self.subTest(receipt=receipt), self.assertRaises(ValueError):
                x["app"]([x["event"](receipt=receipt)])

    def recovery(self, x, lost, restored=(180, 182), index=2):
        reference = dict(
            schema="era.integrity-recovery-reference.v1",
            invalidation_digest=digest(lost),
            component_id=lost["body"]["component_id"],
            installation_epoch=x["base"]["context"]["installation_epoch"],
            restores_profile_digest=x["base"]["context"]["profile_digest"],
            restored_reference_ns=list(restored),
        )
        recovery = x["event"](
            "recover",
            receipt=[185, 188],
            index=index,
            invalidation_digest=digest(lost),
            recovery_reference_digest=digest(reference),
        )
        return recovery, {digest(reference): reference}

    def test_accepted_recovery_preserves_historical_gap(self):
        x = fixture()
        lost = x["event"](receipt=[150, 154])
        recovery, refs = self.recovery(x, lost)
        r = x["app"]([recovery, lost], references=refs)
        self.assertEqual(r["withdrawn_reference_ns"], [[120, 182]])
        self.assertEqual(r["finding"], "inconclusive")
        self.assertEqual(interval_finding(r, [100, 119]), "supported")
        self.assertEqual(interval_finding(r, [183, 200]), "supported")
        self.assertEqual(interval_finding(r, [182, 182]), "inconclusive")

    def test_recovery_requires_independently_accepted_reference(self):
        x = fixture()
        lost = x["event"](receipt=[150, 154])
        recovery, refs = self.recovery(x, lost)
        with self.assertRaises(ValueError):
            x["app"]([lost, recovery])
        bad = copy.deepcopy(refs)
        next(iter(bad.values()))["installation_epoch"] = "different"
        with self.assertRaises(ValueError):
            x["app"]([lost, recovery], references=bad)

    def test_recovery_order_and_target_are_enforced(self):
        x = fixture()
        lost = x["event"](receipt=[150, 154])
        for restored in ((140, 142), (180, 186)):
            r, refs = self.recovery(x, lost, restored)
            with self.assertRaises(ValueError):
                x["app"]([lost, r], references=refs)
        r, refs = self.recovery(x, lost)
        with self.assertRaises(ValueError):
            x["app"]([r], references=refs)

    def test_another_component_or_later_loss_keeps_coverage_withdrawn(self):
        x = fixture()
        lost = x["event"](receipt=[150, 154])
        r, refs = self.recovery(x, lost)
        other = x["event"](receipt=[180, 184], component="witness-1", index=3)
        out = x["app"]([lost, r, other], references=refs)
        self.assertEqual(out["withdrawn_reference_ns"], [[120, 200]])

    def test_successor_cannot_erase_old_events_or_roll_back_cutoff(self):
        x = fixture()
        lost = x["event"](receipt=[150, 154])
        old = x["app"]([lost])
        with self.assertRaises(ValueError):
            x["app"]([], previous=old)
        with self.assertRaises(ValueError):
            x["app"]([lost], cutoff=299, previous=old)
        recovery, refs = self.recovery(x, lost)
        new = x["app"]([lost, recovery], references=refs, previous=old)
        self.assertEqual(new["withdrawn_reference_ns"], [[120, 182]])
        events, view, h = x["view"]([lost, recovery], previous=old)
        with self.assertRaises(ValueError):
            reappraise(x["base"], x["policy"], events, view, h, refs)

    def test_evidence_order_is_canonical_and_cannot_change_finding(self):
        x = fixture()
        events = [x["event"](index=i) for i in range(1, 4)]
        expected = x["app"](events)
        for permutation in itertools.permutations(events):
            self.assertEqual(x["app"](permutation), expected)
        ordered, v, h = x["view"](events)
        with self.assertRaises(ValueError):
            reappraise(x["base"], x["policy"], ordered[::-1], v, h)

    def test_no_base_finding_upgrade(self):
        for finding in ("inconclusive", "contradicted"):
            x = fixture()
            x["base"]["finding"] = finding
            out = x["app"]()
            self.assertEqual(out["finding"], finding)
            self.assertEqual(out["retained_coverage"], [])

    def test_closed_invalidation_endpoint_and_out_of_scope_child(self):
        x = fixture()
        r = x["app"]([x["event"](receipt=[230, 234])])
        self.assertEqual(r["withdrawn_reference_ns"], [[200, 200]])
        self.assertEqual(interval_finding(r, [199, 200]), "inconclusive")
        self.assertEqual(interval_finding(r, [99, 100]), "inconclusive")

    def test_integer_bounds_enclose_actual_change_in_4032_delay_chains(self):
        checked = 0
        for det, rep, uncertainty, actual_change in itertools.product(
            (0, 2, 5, 20), (0, 3, 10), (0, 1, 4), (80, 100, 150, 199, 200, 201, 220)
        ):
            for det_step, rep_step in itertools.product(range(4), repeat=2):
                actual_det, actual_rep = det * det_step // 3, rep * rep_step // 3
                x = fixture()
                x["policy"].update(
                    maximum_detection_delay_ns=det,
                    maximum_reporting_delay_ns=rep,
                    maximum_receipt_uncertainty_ns=uncertainty,
                )
                actual_receipt = actual_change + actual_det + actual_rep
                e = x["event"](receipt=[actual_receipt - uncertainty, actual_receipt])
                out = x["app"]([e], cutoff=400)
                self.assertLessEqual(
                    out["effects"][0]["earliest_effect_reference_ns"], actual_change
                )
                if 100 <= actual_change <= 200:
                    self.assertEqual(
                        interval_finding(out, [actual_change, actual_change]), "inconclusive"
                    )
                checked += 1
        self.assertEqual(checked, 4032)

    def test_interval_endpoint_algebra(self):
        a = Interval(1, 2, True, False)
        self.assertIsNone(a.intersect(Interval(2, 3)))
        self.assertEqual(Interval(1, 2).intersect(Interval(2, 3)), Interval(2, 2))


if __name__ == "__main__":
    unittest.main()
