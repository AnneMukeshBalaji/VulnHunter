import csv
import json
import tempfile
import unittest
from pathlib import Path

from src.line_labels import build_line_label_audit


class LineLabelAuditTests(unittest.TestCase):
    def test_audit_candidates_are_unreviewed_until_human_signoff(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, output = root / "bigvul.csv", root / "audit.json"
            with source.open("w", encoding="utf-8", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=["vul", "func_before", "func_after", "patch"])
                writer.writeheader()
                writer.writerow({"vul": "1", "func_before": "int f(){\nreturn 0;\n}", "func_after": "int f(){\nreturn 1;\n}", "patch": "diff"})
            result = build_line_label_audit(source, output, sample_size=1, review_size=1, seed=42)
            saved = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(result["sample_size_selected"], 1)
        self.assertFalse(saved["review_candidates"][0]["human_review"]["reviewed"])
        self.assertEqual(saved["review_candidates"][0]["derived_pre_fix_lines"], [2])


if __name__ == "__main__":
    unittest.main()
