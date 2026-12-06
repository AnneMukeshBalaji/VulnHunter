"""Convert the Devign JSON export into VulnHunter's shared CSV schema."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

SHARED_COLUMNS = [
    "sample_id", "source", "source_project", "source_commit_id", "cve_id",
    "function_code", "vulnerable", "vulnerable_lines", "cwe_id", "severity",
    "cvss_score", "fix_diff", "line_label_method",
]

# Keep string and character literals intact while ignoring layout whitespace.
_TOKEN = re.compile(r'''(?:u8|u|U|L)?"(?:\\.|[^"\\])*"|(?:u|U|L)?'(?:\\.|[^'\\])*'|[A-Za-z_][A-Za-z_0-9]*|(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?|>>=|<<=|->|\+\+|--|&&|\|\||==|!=|<=|>=|<<|>>|\+=|-=|\*=|/=|%=|&=|\|=|\^=|##|[^\s]''')


def normalize_function(code: str) -> str:
    """Canonicalize token spacing but preserve literal contents exactly."""
    return " ".join(_TOKEN.findall(code))


def _fingerprint(code: str) -> str:
    return hashlib.sha256(normalize_function(code).encode("utf-8")).hexdigest()


def convert_devign_json(input_path: str | Path, output_path: str | Path, report_path: str | Path | None = None) -> int:
    """Clean Devign records, exclude ambiguous duplicates, and emit shared CSV."""
    input_path, output_path = Path(input_path), Path(output_path)
    records: Any = json.loads(input_path.read_text(encoding="utf-8"))
    if not isinstance(records, list):
        raise ValueError("Devign input must be a JSON list of records")

    groups: dict[str, dict[str, Any]] = {}
    raw_classes: Counter[str] = Counter()
    empty = invalid = 0
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValueError(f"record {index} must be a JSON object")
        code, target = record.get("func"), str(record.get("target", ""))
        if not isinstance(code, str) or not code.strip():
            empty += 1
            continue
        if target not in {"0", "1"}:
            invalid += 1
            continue
        fp = _fingerprint(code)
        group = groups.setdefault(fp, {"label": target, "count": 0, "row": record})
        if group["label"] != target:
            group["label"] = "conflict"
        group["count"] += 1
        raw_classes[target] += 1

    duplicate_groups = sum(g["count"] > 1 for g in groups.values())
    duplicate_rows = sum(max(0, g["count"] - 1) for g in groups.values())
    conflicts = [fp for fp, g in groups.items() if g["label"] == "conflict"]
    conflict_rows = sum(groups[fp]["count"] for fp in conflicts)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    class_counts: Counter[str] = Counter()
    written: set[str] = set()
    with output_path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=SHARED_COLUMNS)
        writer.writeheader()
        for record in records:
            code = record.get("func") if isinstance(record, dict) else None
            if not isinstance(code, str) or not code.strip():
                continue
            fp = _fingerprint(code)
            group = groups[fp]
            if group["label"] == "conflict" or fp in written:
                continue
            written.add(fp)
            label = int(group["label"])
            writer.writerow({
                "sample_id": f"devign-{fp[:16]}", "source": "Devign",
                "source_project": record.get("project", ""),
                "source_commit_id": record.get("commit_id", ""), "cve_id": "",
                "function_code": code, "vulnerable": label, "vulnerable_lines": "",
                "cwe_id": "", "severity": "", "cvss_score": "", "fix_diff": "",
                "line_label_method": "",
            })
            class_counts[str(label)] += 1

    report = {
        "input_rows": len(records), "empty_function_rows": empty,
        "invalid_binary_label_rows": invalid, "raw_class_counts": dict(raw_classes),
        "duplicate_function_groups_removed": duplicate_groups,
        "duplicate_rows_removed": duplicate_rows,
        "conflicting_function_groups_removed": len(conflicts),
        "conflicting_rows_removed": conflict_rows,
        "output_rows": sum(class_counts.values()), "output_class_counts": dict(class_counts),
        "shared_columns": SHARED_COLUMNS,
    }
    if report_path is not None:
        path = Path(report_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report["output_rows"]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    count = convert_devign_json(args.input, args.output, args.report)
    print(f"wrote {count} rows to {args.output}")


if __name__ == "__main__":
    main()
