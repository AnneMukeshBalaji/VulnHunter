"""Measure actual CodeBERT token lengths in a large CSV without loading it all."""
from __future__ import annotations

import argparse
import csv
import json
import math
import sys
from pathlib import Path
from typing import Any, Iterable


def summarize_token_lengths(lengths: Iterable[int]) -> dict[str, Any]:
    values = sorted(int(value) for value in lengths)
    if not values:
        raise ValueError("no token lengths were measured")

    def percentile(p: float) -> int:
        return values[max(0, math.ceil(p * len(values)) - 1)]

    buckets = {
        "1-128": sum(value <= 128 for value in values),
        "129-256": sum(128 < value <= 256 for value in values),
        "257-384": sum(256 < value <= 384 for value in values),
        "385-510": sum(384 < value <= 510 for value in values),
        "511-512": sum(510 < value <= 512 for value in values),
        ">512": sum(value > 512 for value in values),
    }
    return {
        "sample_count": len(values), "mean": sum(values) / len(values),
        "median": percentile(0.50), "p90": percentile(0.90),
        "p95": percentile(0.95), "p99": percentile(0.99), "max": values[-1],
        "over_512": sum(value > 512 for value in values),
        "over_510_body_tokens": sum(value > 512 for value in values),
        "histogram": buckets,
        "percentile_method": "nearest-rank (ceil(p*n), 1-based)",
    }


def measure_csv(path: str | Path, tokenizer: Any, batch_size: int = 64, code_column: str = "function_code") -> dict[str, Any]:
    csv.field_size_limit(sys.maxsize)
    lengths: list[int] = []
    pending: list[str] = []

    def flush() -> None:
        if pending:
            encoded = tokenizer(pending, add_special_tokens=True, truncation=False, padding=False)
            lengths.extend(len(ids) for ids in encoded["input_ids"])
            pending.clear()

    with Path(path).open("r", encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if code_column not in (reader.fieldnames or []):
            raise ValueError(f"missing required column {code_column!r}")
        for row in reader:
            pending.append(row.get(code_column) or "")
            if len(pending) >= batch_size:
                flush()
        flush()
    return summarize_token_lengths(lengths)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", type=Path, default=Path("reports/token_length_report.json"))
    parser.add_argument("--model", default="microsoft/codebert-base")
    parser.add_argument("--batch-size", type=int, default=64)
    args = parser.parse_args()
    from transformers import AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(args.model, use_fast=True)
    report = {"model": args.model, "max_length_including_special_tokens": 512,
              "input": str(args.input), **measure_csv(args.input, tokenizer, args.batch_size)}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
