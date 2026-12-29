import csv
import json
import tempfile
import unittest
from pathlib import Path

from src.bigvul_prepare import derive_vulnerable_lines, prepare_bigvul, severity_from_score


class BigVulPreparationTests(unittest.TestCase):
    def test_deleted_or_replaced_lines_map_to_pre_fix_line_numbers(self):
        before = "int f(){\n unsafe();\n return 0;\n}"
        after = "int f(){\n return 0;\n}"
        self.assertEqual(derive_vulnerable_lines(before, after), ([2], "deleted_or_replaced"))

    def test_insertion_only_fix_is_tagged_approximate(self):
        before = "int f(){\n int *p;\n return *p;\n}"
        after = "int f(){\n int *p;\n p = 0;\n return *p;\n}"
        self.assertEqual(derive_vulnerable_lines(before, after), ([2], "inserted_fix_anchor"))

    def test_unchanged_function_has_no_line_label(self):
        code = "int f(){return 0;}"
        self.assertEqual(derive_vulnerable_lines(code, code), ([], "unchanged"))

    def test_severity_boundaries_and_missing_scores(self):
        values = {"3.9": "Low", "4": "Medium", "7": "High", "9": "Critical", "0": "", "": ""}
        for score, expected in values.items():
            with self.subTest(score=score):
                self.assertEqual(severity_from_score(score), expected)

    def test_conflicting_duplicate_functions_are_removed(self):
        rows = [
            {"func_before": "int f(){return 0;}", "func_after": "int f(){return 0;}", "vul": "0", "CWE ID": "", "CVE ID": "", "Score": "0", "patch": "", "project": "p", "commit_id": "a", "lang": "C"},
            {"func_before": "int  f() { return 0; }", "func_after": "int f(){return 0;}", "vul": "1", "CWE ID": "CWE-1", "CVE ID": "CVE-1", "Score": "5", "patch": "", "project": "p", "commit_id": "b", "lang": "C"},
            {"func_before": "int g(){return 1;}", "func_after": "int g(){return 1;}", "vul": "0", "CWE ID": "", "CVE ID": "", "Score": "0", "patch": "", "project": "p", "commit_id": "c", "lang": "C"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            source, output, report = (Path(tmp) / n for n in ("in.csv", "out.csv", "report.json"))
            with source.open("w", encoding="utf-8", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=rows[0].keys())
                writer.writeheader()
                writer.writerows(rows)
            stats = prepare_bigvul(source, output, report)
            with output.open(encoding="utf-8", newline="") as stream:
                result = list(csv.DictReader(stream))
            report_data = json.loads(report.read_text(encoding="utf-8"))
        self.assertEqual(stats["conflicting_label_groups_removed"], 1)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["vulnerable"], "0")
        self.assertEqual(report_data["output_rows"], 1)


if __name__ == "__main__":
    unittest.main()
