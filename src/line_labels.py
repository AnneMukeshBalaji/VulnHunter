"""Create a reproducible BigVul line-label audit sample for human review."""
from __future__ import annotations

import argparse
import csv
import json
import random
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from src.bigvul_prepare import derive_vulnerable_lines


def build_line_label_audit(input_path: str | Path, output_path: str | Path,
                           sample_size: int = 100, review_size: int = 20,
                           seed: int = 42) -> dict[str, Any]:
    """Reservoir-sample vulnerable before/after functions and label review cases.

    This creates candidate cases and automated diff summaries only. The
    ``human_review`` fields remain blank until a person inspects each example.
    """
    input_path, output_path = Path(input_path), Path(output_path)
    if sample_size < 1 or review_size < 0 or review_size > sample_size:
        raise ValueError("require sample_size >= 1 and 0 <= review_size <= sample_size")
    csv.field_size_limit(sys.maxsize)
    rng = random.Random(seed)
    reservoir: list[dict[str, str]] = []
    eligible = 0
    with input_path.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            before = (row.get("func_before") or "").strip()
            after = (row.get("func_after") or "").strip()
            if (row.get("vul") or "").strip() != "1" or not before or not after:
                continue
            eligible += 1
            candidate = {
                "cve_id": (row.get("CVE ID") or "").strip(),
                "cwe_id": (row.get("CWE ID") or "").strip(),
                "project": (row.get("project") or "").strip(),
                "commit_id": (row.get("commit_id") or "").strip(),
                "file_name": (row.get("file_name") or "").strip(),
                "before_function": before,
                "after_function": after,
                "patch": (row.get("patch") or "").strip(),
            }
            if len(reservoir) < sample_size:
                reservoir.append(candidate)
            else:
                position = rng.randrange(eligible)
                if position < sample_size:
                    reservoir[position] = candidate

    method_counts: Counter[str] = Counter()
    examples = []
    for item in reservoir:
        lines, method = derive_vulnerable_lines(item["before_function"], item["after_function"])
        method_counts[method] += 1
        examples.append({
            **item,
            "derived_pre_fix_lines": lines,
            "label_method": method,
            "human_review": {"reviewed": False, "confidence": "", "notes": ""},
        })
    result = {
        "input": str(input_path), "seed": seed,
        "eligible_vulnerable_rows": eligible,
        "sample_size_requested": sample_size, "sample_size_selected": len(reservoir),
        "human_review_cases_requested": review_size,
        "method_counts_in_sample": dict(method_counts),
        "review_candidates": examples[:review_size],
        "interpretation": "Automated candidate generation only; no human correctness judgment is asserted.",
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", type=Path, default=Path("reports/bigvul_line_label_sample.json"))
    parser.add_argument("--sample-size", type=int, default=100)
    parser.add_argument("--review-size", type=int, default=20)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    print(json.dumps(build_line_label_audit(
        args.input, args.output, args.sample_size, args.review_size, args.seed
    ), indent=2))


if __name__ == "__main__":
    main()
