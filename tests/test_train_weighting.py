import csv
import tempfile
import unittest
from pathlib import Path

import torch

from src.train import multitask_loss, train_epoch
from src.train_unified import _task_labels, compute_train_class_weights


class TrainWeightingTests(unittest.TestCase):
    def test_pos_weight_increases_loss_on_positive_examples(self):
        outputs = {
            "detection_logits": torch.tensor([-2.0, -2.0]),
            "line_logits": torch.tensor([[-2.0, -2.0], [-2.0, -2.0]]),
            "cwe_logits": torch.zeros((2, 4)),
            "severity_logits": torch.zeros((2, 4)),
        }
        batch = {
            "vulnerable": torch.tensor([1.0, 0.0]),
            "line_labels": torch.tensor([[1.0, 0.0], [0.0, 0.0]]),
            "line_mask": torch.ones((2, 2)),
            "cwe_targets": torch.zeros((2, 4)),
            "cwe_mask": torch.zeros(2),
            "severity_targets": torch.tensor([-100, -100]),
        }
        _, unweighted = multitask_loss(outputs, batch)
        _, weighted = multitask_loss(outputs, batch, detection_pos_weight=8.0, line_pos_weight=10.0)
        self.assertGreater(weighted["detection"].item(), unweighted["detection"].item())
        self.assertGreater(weighted["line"].item(), unweighted["line"].item())

    def test_exclude_approx_lines_masks_inserted_fix_anchor(self):
        approx_row = {
            "vulnerable": "1",
            "source": "BigVul",
            "vulnerable_lines": "3",
            "line_label_method": "inserted_fix_anchor",
        }
        exact_row = {
            "vulnerable": "1",
            "source": "BigVul",
            "vulnerable_lines": "3",
            "line_label_method": "deleted_or_replaced",
        }
        self.assertTrue(_task_labels(approx_row, exclude_approx_lines=False)[3])
        self.assertFalse(_task_labels(approx_row, exclude_approx_lines=True)[3])
        self.assertTrue(_task_labels(exact_row, exclude_approx_lines=True)[3])

    def test_compute_train_class_weights_and_grad_accum(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "train.csv"
            with path.open("w", encoding="utf-8", newline="") as f:
                w = csv.DictWriter(
                    f,
                    fieldnames=["sample_id", "source", "function_code", "vulnerable",
                                "vulnerable_lines", "cwe_id", "severity", "line_label_method"],
                )
                w.writeheader()
                for i in range(9):
                    w.writerow({
                        "sample_id": f"n{i}", "source": "BigVul",
                        "function_code": "int f() {\n return 0;\n}",
                        "vulnerable": "0", "vulnerable_lines": "",
                        "cwe_id": "CWE-119", "severity": "Medium", "line_label_method": "",
                    })
                w.writerow({
                    "sample_id": "p0", "source": "BigVul",
                    "function_code": "int g() {\n char b[4];\n b[5]=0;\n}",
                    "vulnerable": "1", "vulnerable_lines": "3",
                    "cwe_id": "CWE-787", "severity": "High", "line_label_method": "deleted_or_replaced",
                })
            stats = compute_train_class_weights(path, exclude_approx_lines=True)
            self.assertAlmostEqual(stats["detection_pos_weight"], 9.0, places=3)
            self.assertGreater(stats["line_pos_weight"], 1.0)
            self.assertEqual(stats["cwe_pos_counts"]["CWE-787"], 1)

        from tests.test_model_train import DummyEncoder
        from src.model import VulnHunterModel
        model = VulnHunterModel(DummyEncoder(), num_cwe=4, num_severity=4)
        opt = torch.optim.AdamW(model.parameters(), lr=0.01)
        b = {
            "input_ids": torch.tensor([[1, 2, 3]]),
            "attention_mask": torch.ones((1, 3), dtype=torch.long),
            "vulnerable": torch.tensor([1.0]),
            "line_labels": torch.tensor([[0.0, 1.0, 0.0]]),
            "line_mask": torch.ones((1, 3)),
            "cwe_targets": torch.tensor([[1.0, 0.0, 0.0, 0.0]]),
            "cwe_mask": torch.tensor([1.0]),
            "severity_targets": torch.tensor([2]),
        }
        before = model.detection_head.weight.detach().clone()
        metrics = train_epoch(model, [b, b, b], opt, grad_accum=2, detection_pos_weight=5.0, log_every=2)
        self.assertTrue(torch.isfinite(torch.tensor(metrics["total"])))
        self.assertFalse(torch.equal(before, model.detection_head.weight.detach()))

    def test_max_chunks_per_function_caps_long_functions(self):
        from src.train_unified import SharedFunctionChunks

        class _LongTok:
            cls_token_id = 0
            sep_token_id = 2

            def num_special_tokens_to_add(self, pair=False):
                return 2

            def __call__(self, code, add_special_tokens=False, truncation=False, return_offsets_mapping=True):
                return {"input_ids": list(range(1, 51)), "offset_mapping": [(0, 1)] * 50}

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "split.csv"
            with path.open("w", encoding="utf-8", newline="") as f:
                w = csv.DictWriter(f, fieldnames=["sample_id", "function_code", "vulnerable", "source"])
                w.writeheader()
                w.writerow({"sample_id": "s1", "function_code": "int f() {}", "vulnerable": "1", "source": "BigVul"})
            uncapped = list(SharedFunctionChunks(path, _LongTok(), max_length=12, overlap=2))
            capped = list(SharedFunctionChunks(path, _LongTok(), max_length=12, overlap=2, max_chunks_per_function=2))
            self.assertGreater(len(uncapped), 2)
            self.assertEqual(len(capped), 2)


if __name__ == "__main__":
    unittest.main()
