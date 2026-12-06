import csv
import tempfile
import unittest
from pathlib import Path

from src.devign_prepare import SHARED_COLUMNS
from src.merge_data import merge_and_split


class MergeSplitTests(unittest.TestCase):
    def test_merge_deduplicates_and_removes_cross_source_label_conflicts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bigvul = root / "bigvul.csv"
            devign = root / "devign.csv"
            rows_a, rows_b = [], []
            for i in range(10):
                rows_a.append({"sample_id": f"a{i}", "source": "BigVul", "function_code": f"int negative_{i}() {{ return {i}; }}", "vulnerable": 0})
                rows_a.append({"sample_id": f"p{i}", "source": "BigVul", "function_code": f"int positive_{i}() {{ return {i}+1; }}", "vulnerable": 1})
            rows_b.append({"sample_id": "dup", "source": "Devign", "function_code": rows_a[1]["function_code"], "vulnerable": 1})
            rows_b.append({"sample_id": "conflict", "source": "Devign", "function_code": rows_a[0]["function_code"], "vulnerable": 1})
            for path, rows in ((bigvul, rows_a), (devign, rows_b)):
                with path.open("w", newline="", encoding="utf-8") as stream:
                    writer = csv.DictWriter(stream, fieldnames=SHARED_COLUMNS)
                    writer.writeheader()
                    writer.writerows(rows)

            report = merge_and_split([bigvul, devign], root / "merged.csv", root / "splits", root / "report.json", seed=7)
            self.assertEqual(report["output_rows"], 19)
            self.assertEqual(report["conflicting_functions_removed"], 1)
            self.assertEqual(report["duplicate_functions_merged"], 1)
            fingerprints = []
            split_ids = []
            for name in ("train", "validation", "test"):
                with (root / "splits" / f"{name}.csv").open(encoding="utf-8", newline="") as stream:
                    split_ids.extend(row["sample_id"] for row in csv.DictReader(stream))
            self.assertEqual(len(split_ids), 19)
            self.assertEqual(len(set(split_ids)), 19)


if __name__ == "__main__":
    unittest.main()
