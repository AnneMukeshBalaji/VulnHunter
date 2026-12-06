import unittest

from src.measure_token_lengths import summarize_token_lengths


class TokenLengthTests(unittest.TestCase):
    def test_summary_uses_nearest_rank_and_reports_over_limit(self):
        report = summarize_token_lengths([2, 128, 256, 510, 511, 513])
        self.assertEqual(report["sample_count"], 6)
        self.assertEqual(report["median"], 256)
        self.assertEqual(report["p90"], 513)
        self.assertEqual(report["over_512"], 1)
        self.assertEqual(report["histogram"]["1-128"], 2)
        self.assertEqual(report["histogram"][">512"], 1)

    def test_empty_lengths_are_rejected(self):
        with self.assertRaises(ValueError):
            summarize_token_lengths([])


if __name__ == "__main__":
    unittest.main()
