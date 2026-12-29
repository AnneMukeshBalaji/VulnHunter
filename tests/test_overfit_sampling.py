import unittest

from src.overfit_demo import balanced_reservoir


class OverfitSamplingTests(unittest.TestCase):
    def test_selects_balanced_deterministic_class_samples(self):
        rows = [{"function_code": f"f{i}", "vulnerable": str(i % 2)} for i in range(20)]
        first = balanced_reservoir(rows, per_class=3, seed=12)
        second = balanced_reservoir(rows, per_class=3, seed=12)
        self.assertEqual(first, second)
        self.assertEqual(sum(row["vulnerable"] == "0" for row in first), 3)
        self.assertEqual(sum(row["vulnerable"] == "1" for row in first), 3)

    def test_rejects_insufficient_examples_in_either_class(self):
        with self.assertRaises(ValueError):
            balanced_reservoir([{"function_code":"x","vulnerable":"0"}], per_class=2)


if __name__ == "__main__":
    unittest.main()
