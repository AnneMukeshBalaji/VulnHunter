import csv
import json
import tempfile
import unittest
from pathlib import Path

from src.devign_prepare import SHARED_COLUMNS, convert_devign_json, normalize_function


class DevignPreparationTests(unittest.TestCase):
    def test_normalization_preserves_string_literal_whitespace(self):
        self.assertNotEqual(normalize_function('f("a b");'), normalize_function('f("a  b");'))
        self.assertEqual(normalize_function('int  f ( ) { return 1; }'), normalize_function('int f(){return 1;}'))

    def test_duplicate_conflicting_labels_are_excluded_and_reported(self):
        records = [
            {"func": "int f(){return 0;}", "target": 0, "project": "qemu"},
            {"func": "int  f() { return 0; }", "target": 1, "project": "qemu"},
            {"func": "int g(){return 1;}", "target": 1, "project": "ffmpeg"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "devign.json"
            output = Path(tmp) / "devign.csv"
            report = Path(tmp) / "report.json"
            source.write_text(json.dumps(records), encoding="utf-8")
            count = convert_devign_json(source, output, report)
            with output.open(encoding="utf-8", newline="") as stream:
                rows = list(csv.DictReader(stream))
            stats = json.loads(report.read_text(encoding="utf-8"))
        self.assertEqual(count, 1)
        self.assertEqual([r["vulnerable"] for r in rows], ["1"])
        self.assertEqual(stats["conflicting_function_groups_removed"], 1)
        self.assertEqual(stats["output_rows"], 1)

    def test_emits_exact_shared_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, output, report = (Path(tmp) / n for n in ("in.json", "out.csv", "report.json"))
            source.write_text(json.dumps([{"func": "int f(){return 0;}", "target": 0}]), encoding="utf-8")
            convert_devign_json(source, output, report)
            with output.open(encoding="utf-8", newline="") as stream:
                reader = csv.DictReader(stream)
                self.assertEqual(reader.fieldnames, SHARED_COLUMNS)
                self.assertEqual(len(list(reader)), 1)


if __name__ == "__main__":
    unittest.main()
