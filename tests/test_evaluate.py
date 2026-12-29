import unittest

from src.evaluate import (
    compute_detection_metrics,
    compute_line_metrics_for_function,
    spearman_corr,
    tune_threshold,
)


class EvaluateMetricsTests(unittest.TestCase):
    def test_line_ranking_metrics_and_random_baseline(self):
        scores = {1: 0.1, 2: 0.9, 3: 0.4, 4: 0.2, 5: 0.05}
        metrics = compute_line_metrics_for_function(scores, true_lines=[3], total_lines=5)
        assert metrics is not None
        self.assertEqual(metrics["top1"], 0.0)
        self.assertEqual(metrics["top3"], 1.0)
        self.assertAlmostEqual(metrics["mrr"], 0.5, places=4)
        self.assertEqual(metrics["ifa"], 1.0)
        self.assertAlmostEqual(metrics["random_expected"]["top1"], 0.2, places=4)
        self.assertAlmostEqual(metrics["random_expected"]["top3"], 0.6, places=4)

    def test_detection_metrics_include_majority_baseline_and_tuning(self):
        y_true = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1]
        y_prob = [0.05, 0.1, 0.1, 0.15, 0.2, 0.2, 0.25, 0.3, 0.35, 0.4]
        best_t, best_f1 = tune_threshold(y_true, y_prob)
        self.assertGreater(best_f1, 0.9)
        self.assertLessEqual(best_t, 0.35)
        det = compute_detection_metrics(y_true, y_prob, threshold=best_t)
        self.assertEqual(det["majority_all_zero_baseline"]["accuracy"], 0.8)
        self.assertEqual(det["majority_all_zero_baseline"]["f1"], 0.0)
        self.assertAlmostEqual(det["pr_auc"], 1.0, places=4)

    def test_spearman_corr_monotonic(self):
        self.assertAlmostEqual(spearman_corr({1: 0.1, 2: 0.2, 3: 0.9}, {1: 1.0, 2: 2.0, 3: 3.0}), 1.0, places=4)
        self.assertAlmostEqual(spearman_corr({1: 0.1, 2: 0.2, 3: 0.9}, {1: 9.0, 2: 2.0, 3: 1.0}), -1.0, places=4)


if __name__ == "__main__":
    unittest.main()
