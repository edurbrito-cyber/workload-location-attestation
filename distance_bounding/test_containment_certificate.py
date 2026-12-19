import unittest
from containment_certificate import verify_containment, uniform_certificate


class CertificateTests(unittest.TestCase):
    def setUp(self):
        self.anchors = [
            [1000, 1000, 1000],
            [1000, -1000, -1000],
            [-1000, 1000, -1000],
            [-1000, -1000, 1000],
        ]
        self.bounds = [1733] * 4
        self.zone = [[-1000, 1000]] * 3

    def test_exact_four_honest_containment(self):
        self.assertTrue(
            verify_containment(
                self.anchors, self.bounds, self.zone, 50, uniform_certificate([0, 0, 0])
            )
        )

    def test_optional_one_bad_profile_checks_all_four_triples(self):
        self.assertTrue(
            verify_containment(
                self.anchors, self.bounds, self.zone, 50, uniform_certificate([0, 0, 0], 1), 1
            )
        )

    def test_missing_triple_rejected(self):
        cert = uniform_certificate([0, 0, 0], 1)
        cert["weights"].pop()
        self.assertFalse(verify_containment(self.anchors, self.bounds, self.zone, 50, cert, 1))

    def test_negative_weights_rejected(self):
        cert = uniform_certificate([0, 0, 0])
        cert["weights"][0][0] = -1
        self.assertFalse(verify_containment(self.anchors, self.bounds, self.zone, 0, cert))

    def test_assembly_extent_accounted_for(self):
        self.assertFalse(
            verify_containment(
                self.anchors, self.bounds, self.zone, 1100, uniform_certificate([0, 0, 0])
            )
        )

    def test_false_feasibility_point_rejected(self):
        self.assertFalse(
            verify_containment(
                self.anchors, self.bounds, self.zone, 0, uniform_certificate([100000, 0, 0])
            )
        )

    def test_enlarged_bounds_cannot_reuse_narrow_certificate(self):
        self.assertFalse(
            verify_containment(
                self.anchors, [4000] * 4, self.zone, 0, uniform_certificate([0, 0, 0])
            )
        )

    def test_zero_bound_false_witness_does_not_get_majority_repair(self):
        anchors = [[0, 0, 0], [0, 2000, 0], [0, 0, 2000], [-2000, 0, 0]]
        bounds = [100, 5386, 5386, 7000]
        # The actual outside point satisfies the three honest observations.
        actual = [5000, 0, 0]
        self.assertTrue(
            all(
                sum((a - b) ** 2 for a, b in zip(actual, anchors[i])) <= bounds[i] ** 2
                for i in [1, 2, 3]
            )
        )
        naive = {"nonempty_point": [0, 0, 0], "weights": [[1, 0, 0, 0]]}
        self.assertTrue(verify_containment(anchors, bounds, self.zone, 0, naive))
        self.assertFalse(
            verify_containment(anchors, bounds, self.zone, 0, uniform_certificate([0, 0, 0], 1), 1)
        )


if __name__ == "__main__":
    unittest.main()
