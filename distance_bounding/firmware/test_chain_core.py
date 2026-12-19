import ctypes as C
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
import chain

HERE = Path(__file__).resolve().parent


class State(C.Structure):
    _fields_ = (
        [
            (x, C.c_ubyte * n)
            for x, n in [
                ("context", 32),
                ("roster_digest", 32),
                ("responder", 65),
                ("policy", 32),
                ("roster", 128),
                ("head", 32),
                ("own_observation", 32),
            ]
        ]
        + [("began_ms", C.c_uint32), ("ttl_ms", C.c_uint32)]
        + [
            (x, C.c_ubyte)
            for x in ["active", "enrolled", "index", "own_index", "is_responder", "observed"]
        ]
    )


HASH = C.CFUNCTYPE(None, C.c_void_p, C.c_size_t, C.c_void_p)


@HASH
def hashfn(p, n, out):
    C.memmove(out, hashlib.sha256(C.string_at(p, n)).digest(), 32)


class CoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        output = Path(cls.temp.name) / "chain.so"
        subprocess.run(
            [
                "gcc",
                "-shared",
                "-fPIC",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                str(HERE / "chain_core.c"),
                "-o",
                str(output),
            ],
            check=True,
        )
        cls.lib = C.CDLL(str(output))
        cls.lib.era_chain_begin.argtypes = [
            C.POINTER(State),
            C.c_void_p,
            C.c_void_p,
            C.c_uint32,
            HASH,
        ]
        cls.lib.era_chain_roster.argtypes = [C.POINTER(State), C.c_void_p, C.c_void_p, HASH]
        cls.lib.era_chain_setup.argtypes = [
            C.POINTER(State),
            C.c_void_p,
            C.c_void_p,
            C.c_uint8,
            C.c_uint32,
            HASH,
        ]
        cls.lib.era_chain_observed.argtypes = [C.POINTER(State), C.c_void_p, C.c_uint32]
        cls.lib.era_chain_advance.argtypes = [C.POINTER(State), C.c_void_p, C.c_uint32, HASH]

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        self.roots = [bytes([4]) + bytes([i]) * 64 for i in range(1, 6)]
        self.roster = b"".join(hashlib.sha256(p).digest() for p in self.roots[:4])
        self.ctx = b"c" * 32
        self.body = chain.begin_body(self.ctx, self.roster, self.roots[4], b"p" * 32, 1, 1000)
        self.states = []
        for own in self.roots:
            s = State()
            self.assertEqual(self.lib.era_chain_begin(C.byref(s), self.body, own, 100, hashfn), 1)
            self.assertEqual(self.lib.era_chain_roster(C.byref(s), self.roster, own, hashfn), 1)
            self.states.append(s)
        self.head = chain.initial_head(self.body)

    def receipt(self, index, head, digest):
        step = chain.step_context(self.ctx, self.roster, index, head)
        return b"ERR1" + b"b" * 16 + bytes([index]) + step + digest + b"m" * 32 + b"f" * 32 + b"\0"

    def test_complete_four_steps_match_independent_hashes(self):
        for i in range(4):
            step = chain.step_context(self.ctx, self.roster, i, self.head)
            self.assertEqual(
                self.lib.era_chain_setup(
                    C.byref(self.states[4]), step, self.roots[i], 1, 200, hashfn
                ),
                1,
            )
            self.assertEqual(
                self.lib.era_chain_setup(
                    C.byref(self.states[i]), step, self.roots[4], 0, 200, hashfn
                ),
                1,
            )
            digest = bytes([i + 1]) * 32
            for k in [i, 4]:
                self.assertEqual(
                    self.lib.era_chain_observed(C.byref(self.states[k]), digest, 200), 1
                )
            receipt = self.receipt(i, self.head, digest)
            for s in self.states:
                self.assertEqual(self.lib.era_chain_advance(C.byref(s), receipt, 200, hashfn), 1)
            self.head = chain.next_head(receipt + b"\0" * 64)
            for s in self.states:
                self.assertEqual(bytes(s.head), self.head)
        self.assertEqual(self.states[4].index, 4)
        self.assertEqual(
            self.lib.era_chain_setup(
                C.byref(self.states[4]), b"x" * 32, self.roots[0], 1, 200, hashfn
            ),
            0,
        )

    def test_wrong_witness_and_predecessor_rejected(self):
        step = chain.step_context(self.ctx, self.roster, 0, self.head)
        self.assertEqual(
            self.lib.era_chain_setup(C.byref(self.states[4]), step, self.roots[1], 1, 200, hashfn),
            0,
        )
        self.assertEqual(
            self.lib.era_chain_setup(
                C.byref(self.states[4]), b"x" * 32, self.roots[0], 1, 200, hashfn
            ),
            0,
        )

    def test_advance_requires_own_observation_and_predecessor(self):
        receipt = self.receipt(0, self.head, b"o" * 32)
        self.assertEqual(
            self.lib.era_chain_advance(C.byref(self.states[0]), receipt, 200, hashfn), 0
        )
        self.assertEqual(
            self.lib.era_chain_advance(C.byref(self.states[4]), receipt, 200, hashfn), 0
        )
        self.assertEqual(
            self.lib.era_chain_advance(
                C.byref(self.states[1]), self.receipt(1, self.head, b"o" * 32), 200, hashfn
            ),
            0,
        )

    def test_replay_and_expiry(self):
        s = self.states[1]
        r = self.receipt(0, self.head, b"o" * 32)
        self.assertEqual(self.lib.era_chain_advance(C.byref(s), r, 200, hashfn), 1)
        self.assertEqual(self.lib.era_chain_advance(C.byref(s), r, 200, hashfn), 0)
        step = chain.step_context(self.ctx, self.roster, 1, bytes(s.head))
        self.assertEqual(
            self.lib.era_chain_setup(C.byref(s), step, self.roots[4], 0, 1100, hashfn), 0
        )

    def test_roster_commitment_and_duplicates(self):
        s = State()
        self.lib.era_chain_begin(C.byref(s), self.body, self.roots[0], 100, hashfn)
        self.assertEqual(
            self.lib.era_chain_roster(C.byref(s), b"?" * 128, self.roots[0], hashfn), 0
        )
        duplicate = self.roster[:32] * 4
        body = chain.begin_body(self.ctx, duplicate, self.roots[4], b"p" * 32, 1, 1000)
        self.lib.era_chain_begin(C.byref(s), body, self.roots[0], 100, hashfn)
        self.assertEqual(self.lib.era_chain_roster(C.byref(s), duplicate, self.roots[0], hashfn), 0)


if __name__ == "__main__":
    unittest.main()
