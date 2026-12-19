"""Offline finality checks with temporary keys and a synthetic header."""

import copy
import hashlib
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from protocol import canonical
from comet_finality import anchor, blob, merkle, uvarint, vote_bytes, verify_final


def signed_commit():
    chain = "synthetic-committee"
    keys = [Ed25519PrivateKey.generate() for _ in range(4)]
    members = []
    for key in keys:
        raw = key.public_key().public_bytes_raw()
        members.append(
            dict(
                public_key_hex=raw.hex(),
                address_hex=hashlib.sha256(raw).digest()[:20].hex(),
                power=1,
            )
        )
    # Opaque test pin. Native validator set encoding is outside this unit test.
    validator_hash = hashlib.sha256(canonical(members)).digest()
    committee = dict(
        chain_id=chain, quorum=3, members=members, validator_hash_hex=validator_hash.hex()
    )
    value = dict(kind="OPEN", sid="example", sequence=1)
    value["anchor"] = anchor(value, chain)
    tx = canonical(dict(value=value))
    leaves = [b""] * 14
    leaves[1] = blob(1, chain.encode())
    leaves[2] = b"\x08" + uvarint(1)
    leaves[6] = blob(1, merkle([hashlib.sha256(tx).digest()]))
    leaves[7] = leaves[8] = blob(1, validator_hash)
    proof = dict(
        schema="era.comet-finality.v1",
        chain_id=chain,
        height=1,
        round=0,
        part_set_total=1,
        part_set_hash_hex="12" * 32,
        block_hash_hex=merkle(leaves).hex(),
        header_leaves_hex=[v.hex() for v in leaves],
        transaction_hex=tx.hex(),
        signatures=[],
    )
    for member, key in zip(members, keys[:3]):
        sig = dict(
            address_hex=member["address_hex"], timestamp_seconds=1700000000, timestamp_nanos=100
        )
        sig["signature_hex"] = key.sign(vote_bytes(proof, sig)).hex()
        proof["signatures"].append(sig)
    return committee, proof


class CometFinalityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.committee, cls.proof = signed_commit()

    def test_signed_open_commit(self):
        v = verify_final(self.committee, self.proof)
        self.assertEqual(v["kind"], "OPEN")
        self.assertEqual(v["sequence"], 1)
        self.assertEqual(len(self.proof["signatures"]), 3)

    def test_signer_order_has_no_effect_on_anchor(self):
        p = copy.deepcopy(self.proof)
        p["signatures"].reverse()
        self.assertEqual(verify_final(self.committee, p), verify_final(self.committee, self.proof))

    def test_changed_commit_fields_cannot_reuse_signatures(self):
        edits = [
            ("round", 1),
            ("height", self.proof["height"] + 1),
            ("chain_id", "other-chain"),
            ("part_set_total", self.proof["part_set_total"] + 1),
            ("part_set_hash_hex", "99" * 32),
            ("block_hash_hex", "99" * 32),
        ]
        for field, replacement in edits:
            with self.subTest(field=field):
                p = copy.deepcopy(self.proof)
                p[field] = replacement
                with self.assertRaises(Exception):
                    verify_final(self.committee, p)

    def test_changed_vote_timestamp_or_signature_rejected(self):
        for field, replacement in [
            ("timestamp_seconds", 1),
            ("timestamp_nanos", 1),
            ("signature_hex", "99" * 64),
        ]:
            with self.subTest(field=field):
                p = copy.deepcopy(self.proof)
                p["signatures"][0][field] = replacement
                with self.assertRaises(Exception):
                    verify_final(self.committee, p)

    def test_changed_transaction_or_header_leaf_rejected(self):
        for mode in ("transaction", "header", "validator-reference"):
            with self.subTest(mode=mode):
                p, c = copy.deepcopy(self.proof), copy.deepcopy(self.committee)
                if mode == "transaction":
                    p["transaction_hex"] = (bytes.fromhex(p["transaction_hex"]) + b" ").hex()
                elif mode == "header":
                    p["header_leaves_hex"][10] = "00"
                else:
                    c["validator_hash_hex"] = "00" * 32
                with self.assertRaises(Exception):
                    verify_final(c, p)

    def test_distinct_registered_quorum_required(self):
        for mode in ("two", "repeat", "unknown", "wrong-key"):
            with self.subTest(mode=mode):
                p, c = copy.deepcopy(self.proof), copy.deepcopy(self.committee)
                if mode == "two":
                    p["signatures"] = p["signatures"][:2]
                elif mode == "repeat":
                    p["signatures"] = [p["signatures"][0]] * 3
                elif mode == "unknown":
                    p["signatures"][0]["address_hex"] = "99" * 20
                else:
                    c["members"][0]["public_key_hex"] = "99" * 32
                with self.assertRaises(Exception):
                    verify_final(c, p)


if __name__ == "__main__":
    unittest.main()
