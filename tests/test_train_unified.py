import csv
import tempfile
import unittest
from pathlib import Path

import torch

from src.train_unified import CWE_CLASSES, SharedFunctionChunks, _collate, _task_labels, _wrap_special_tokens


class UnifiedTrainingDataTests(unittest.TestCase):
    def test_multilabel_targets_keep_other_and_mask_source_without_labels(self):
        targets, vulnerable, severity, line_supervised, lines = _task_labels({
            "vulnerable": "1", "cwe_id": "CWE-119;CWE-999", "severity": "High",
            "vulnerable_lines": "4;5", "source": "BigVul",
        })
        self.assertEqual(targets[CWE_CLASSES.index("CWE-119")], 1.0)
        self.assertEqual(targets[-1], 1.0)
        self.assertEqual((vulnerable, severity, line_supervised, lines), (1.0, 2, True, [4, 5]))

    def test_unlabeled_devign_localization_is_masked(self):
        targets, vulnerable, severity, line_supervised, lines = _task_labels({
            "vulnerable": "1", "cwe_id": "", "severity": "", "vulnerable_lines": "",
            "source": "Devign",
        })
        self.assertFalse(any(targets))
        self.assertEqual(severity, -100)
        self.assertFalse(line_supervised)
        self.assertEqual(lines, [])

    def test_collate_pads_inputs_and_line_masks(self):
        batch = _collate([
            {"sample_id": "a", "input_ids": [0, 2, 2], "vulnerable": 1.0,
             "line_labels": [0, 1, 0], "line_mask": [0.0, 1.0, 0.0],
             "cwe_targets": [1.0] + [0.0] * 15, "cwe_mask": 1.0, "severity_targets": 2},
            {"sample_id": "b", "input_ids": [0, 2], "vulnerable": 0.0,
             "line_labels": [0, 0], "line_mask": [0.0, 0.0],
             "cwe_targets": [0.0] * 16, "cwe_mask": 0.0, "severity_targets": -100},
        ], pad_id=1)
        self.assertEqual(batch["input_ids"].tolist(), [[0, 2, 2], [0, 2, 1]])
        self.assertEqual(batch["attention_mask"].tolist(), [[1, 1, 1], [1, 1, 0]])
        self.assertEqual(batch["line_mask"].tolist(), [[0.0, 1.0, 0.0], [0.0, 0.0, 0.0]])

    def test_wrap_special_tokens_without_build_method_and_reservoir_sampling(self):
        class _MinTokenizer:
            cls_token_id = 0
            sep_token_id = 2

            def num_special_tokens_to_add(self, pair=False):
                return 2

            def __call__(self, code, add_special_tokens=False, truncation=False, return_offsets_mapping=True):
                return {"input_ids": [10, 11], "offset_mapping": [(0, 3), (4, 5)]}

        tok = _MinTokenizer()
        self.assertEqual(_wrap_special_tokens(tok, [10, 11]), [0, 10, 11, 2])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "split.csv"
            with path.open("w", encoding="utf-8", newline="") as f:
                w = csv.DictWriter(f, fieldnames=["sample_id", "function_code", "vulnerable", "source"])
                w.writeheader()
                for i in range(40):
                    w.writerow({"sample_id": f"n{i}", "function_code": f"int f{i}() {{}}", "vulnerable": "0", "source": "BigVul"})
                for i in range(40):
                    w.writerow({"sample_id": f"p{i}", "function_code": f"int g{i}() {{}}", "vulnerable": "1", "source": "BigVul"})
            ds = SharedFunctionChunks(path, tok, max_length=16, overlap=0, max_functions=20, seed=42)
            labels = {item["vulnerable"] for item in ds}
            self.assertEqual(labels, {0.0, 1.0})


if __name__ == "__main__":
    unittest.main()
