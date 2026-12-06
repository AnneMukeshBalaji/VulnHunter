"""Stream BigVul cleaning, line-label extraction, and descriptive statistics."""
from __future__ import annotations

import argparse
import csv
import difflib
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from src.devign_prepare import SHARED_COLUMNS, normalize_function


def derive_vulnerable_lines(before: str, after: str) -> tuple[list[int], str]:
    """Map deleted/replaced pre-fix lines; mark insertion-only anchors approximate."""
    old_lines, new_lines = before.splitlines(), after.splitlines()
    if old_lines == new_lines:
        return [], "unchanged"
    matcher = difflib.SequenceMatcher(a=old_lines, b=new_lines, autojunk=False)
    changed: set[int] = set()
    anchors: set[int] = set()
    for tag, i1, i2, _j1, _j2 in matcher.get_opcodes():
        if tag in {"delete", "replace"}:
            changed.update(range(i1 + 1, i2 + 1))
        elif tag == "insert":
            anchors.add(max(1, min(i1, len(old_lines))))
    if changed:
        return sorted(changed), "deleted_or_replaced"
    if anchors:
        return sorted(anchors), "inserted_fix_anchor"
    return [], "unchanged"


def severity_from_score(score: str) -> str:
    """Map score to project bins; zero and missing values remain unlabeled."""
    try:
        value = float(score)
    except (TypeError, ValueError):
        return ""
    if value <= 0:
        return ""
    if value < 4:
        return "Low"
    if value < 7:
        return "Medium"
    if value < 9:
        return "High"
    if value <= 10:
        return "Critical"
    return ""


def _iter_bigvul(path: Path):
    csv.field_size_limit(sys.maxsize)
    with path.open(encoding="utf-8-sig", newline="") as stream:
        yield from csv.DictReader(stream)


def prepare_bigvul(input_path: str | Path, output_path: str | Path, report_path: str | Path) -> dict[str, Any]:
    """Read BigVul twice, summarize, drop empty/invalid/conflicting duplicates, write CSV."""
    input_path, output_path, report_path = map(Path, (input_path, output_path, report_path))
    groups: dict[str, dict[str, Any]] = {}
    raw_rows = empty_rows = invalid_labels = 0
    language_counts: Counter[str] = Counter()
    raw_class_counts: Counter[str] = Counter()
    cwe_all: Counter[str] = Counter()
    cwe_vulnerable: Counter[str] = Counter()
    missing_values: Counter[str] = Counter()
    input_fields: list[str] = []

    for row in _iter_bigvul(input_path):
        raw_rows += 1
        code = (row.get("func_before") or "").strip()
        if not code:
            empty_rows += 1
            continue
        label = (row.get("vul") or "").strip()
        if label not in {"0", "1"}:
            invalid_labels += 1
            continue
        if not input_fields:
            input_fields = list(row.keys())
        fp = hashlib.sha256(normalize_function(code).encode("utf-8")).hexdigest()
        group = groups.setdefault(fp, {"label": label, "count": 0})
        if group["label"] != label:
            group["label"] = "conflict"
        group["count"] += 1
        raw_class_counts[label] += 1
        cwe = (row.get("CWE ID") or "").strip()
        if cwe:
            cwe_all[cwe] += 1
            if label == "1":
                cwe_vulnerable[cwe] += 1
        language_counts[(row.get("lang") or "unknown").strip() or "unknown"] += 1
        for field in ("CVE ID", "CWE ID", "Score", "patch", "func_before", "func_after"):
            if not (row.get(field) or "").strip():
                missing_values[field] += 1

    duplicate_groups = sum(g["count"] > 1 for g in groups.values())
    duplicate_rows = sum(g["count"] - 1 for g in groups.values() if g["count"] > 1 and g["label"] != "conflict")
    conflict_groups = sum(g["label"] == "conflict" for g in groups.values())
    conflict_rows = sum(g["count"] for g in groups.values() if g["label"] == "conflict")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    written: set[str] = set()
    output_class_counts: Counter[str] = Counter()
    line_label_methods: Counter[str] = Counter()
    line_label_failures: Counter[str] = Counter()
    vulnerable_labeled = 0
    output_rows = 0
    with output_path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=SHARED_COLUMNS)
        writer.writeheader()
        for row in _iter_bigvul(input_path):
            code = (row.get("func_before") or "").strip()
            label = (row.get("vul") or "").strip()
            if not code or label not in {"0", "1"}:
                continue
            fp = hashlib.sha256(normalize_function(code).encode("utf-8")).hexdigest()
            group = groups.get(fp)
            if group is None or group["label"] == "conflict" or fp in written:
                continue
            written.add(fp)
            after = (row.get("func_after") or "").strip()
            if label == "1":
                if after:
                    lines, method = derive_vulnerable_lines(code, after)
                    if lines:
                        vulnerable_labeled += 1
                    else:
                        line_label_failures[method] += 1
                else:
                    lines, method = [], "missing_after_code"
                    line_label_failures[method] += 1
            else:
                lines, method = [], "not_vulnerable"
            line_label_methods[method] += 1
            cwe = (row.get("CWE ID") or "").strip()
            score = (row.get("Score") or "").strip()
            writer.writerow({
                "sample_id": f"bigvul-{fp[:16]}", "source": "BigVul",
                "source_project": row.get("project", ""),
                "source_commit_id": row.get("commit_id", ""), "cve_id": row.get("CVE ID", ""),
                "function_code": code, "vulnerable": int(label),
                "vulnerable_lines": ";".join(map(str, lines)), "cwe_id": cwe,
                "severity": severity_from_score(score), "cvss_score": score,
                "fix_diff": row.get("patch", ""),
                "line_label_method": method if lines else "",
            })
            output_rows += 1
            output_class_counts[label] += 1

    result = {
        "input_rows": raw_rows, "input_columns": input_fields,
        "empty_function_rows": empty_rows, "invalid_binary_label_rows": invalid_labels,
        "raw_class_counts": dict(raw_class_counts), "language_counts": dict(language_counts),
        "top_20_cwe_all_rows": cwe_all.most_common(20),
        "top_20_cwe_vulnerable_rows": cwe_vulnerable.most_common(20),
        "missing_field_rows": dict(missing_values),
        "duplicate_function_groups_removed": duplicate_groups,
        "duplicate_rows_removed": duplicate_rows,
        "conflicting_label_groups_removed": conflict_groups,
        "conflicting_rows_removed": conflict_rows,
        "output_rows": output_rows, "output_class_counts": dict(output_class_counts),
        "vulnerable_rows_with_line_labels": vulnerable_labeled,
        "line_label_method_counts": dict(line_label_methods),
        "line_label_failure_reasons": dict(line_label_failures),
        "line_label_method_note": "Deletion/replacement labels are old function line numbers; insertion-only fixes use an approximate anchor.",
        "severity_mapping": {"0": "unlabeled", "(0,4)": "Low", "[4,7)": "Medium", "[7,9)": "High", "[9,10]": "Critical"},
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(prepare_bigvul(args.input, args.output, args.report), indent=2))


if __name__ == "__main__":
    main()
