import unittest

import numpy as np

from src.frozen_baseline import evaluate_binary


class FrozenBaselineTests(unittest.TestCase):
    def test_reports_binary_metrics_and_confusion_matrix(self):
        report = evaluate_binary([0, 0, 1, 1], [0, 1, 1, 1], [0.1, 0.7, 0.6, 0.9])
        self.assertAlmostEqual(report["accuracy"], 0.75)
        self.assertAlmostEqual(report["precision"], 2 / 3)
        self.assertAlmostEqual(report["recall"], 1.0)
        self.assertEqual(report["confusion_matrix"], [[1, 1], [0, 2]])
        self.assertGreater(report["pr_auc"], 0.0)

    def test_roc_auc_is_null_for_single_class(self):
        report = evaluate_binary([1, 1], [1, 1], [0.4, 0.8])
        self.assertIsNone(report["roc_auc"])


if __name__ == "__main__":
    unittest.main()
