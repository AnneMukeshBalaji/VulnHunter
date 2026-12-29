"""Leakage-safe merge/deduplication and deterministic 80/10/10 splits."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import random
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

from sklearn.model_selection import train_test_split

from src.devign_prepare import SHARED_COLUMNS, normalize_function


def _fingerprint(code: str) -> str:
    return hashlib.sha256(normalize_function(code).encode("utf-8")).hexdigest()


def _iter_rows(path: Path):
    csv.field_size_limit(sys.maxsize)
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames is None or not set(SHARED_COLUMNS).issubset(reader.fieldnames):
            raise ValueError(f"{path} does not contain the shared VulnHunter columns")
        yield from reader


def shuffle_csv_rows(csv_path: Path, seed: int = 42) -> int:
    """Deterministically shuffle CSV data rows in place using csv.reader (safe for multi-line code)."""
    csv.field_size_limit(sys.maxsize)
    with csv_path.open("r", encoding="utf-8", newline="") as stream:
        reader = csv.reader(stream)
        header = next(reader)
        rows = list(reader)
    random.Random(seed).shuffle(rows)
    handle = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="",
        prefix=f".{csv_path.name}.", suffix=".tmp",
        dir=csv_path.parent, delete=False,
    )
    tmp_path = Path(handle.name)
    try:
        with handle:
            writer = csv.writer(handle)
            writer.writerow(header)
            writer.writerows(rows)
        os.replace(tmp_path, csv_path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return len(rows)


def merge_and_split(input_paths: list[str | Path], merged_path: str | Path,
                    split_dir: str | Path, report_path: str | Path,
                    seed: int = 42, shuffle_train: bool = True) -> dict[str, Any]:
    """Merge data, remove label conflicts, deduplicate, then stratify by label.

    Only compact fingerprint/label/source maps are retained in memory; function
    source text is streamed in a second pass to avoid loading giant CSVs at once.
    """
    paths = [Path(path) for path in input_paths]
    merged_path, split_dir, report_path = Path(merged_path), Path(split_dir), Path(report_path)
    metadata: dict[str, dict[str, Any]] = {}
    input_rows = 0
    input_classes: Counter[str] = Counter()
    skipped_rows = 0

    for path in paths:
        for row in _iter_rows(path):
            input_rows += 1
            code, label = (row.get("function_code") or "").strip(), (row.get("vulnerable") or "").strip()
            if not code or label not in {"0", "1"}:
                skipped_rows += 1
                continue
            input_classes[label] += 1
            fp = _fingerprint(code)
            source_names = {part for part in (row.get("source") or "unknown").split("|") if part}
            record = metadata.get(fp)
            if record is None:
                metadata[fp] = {"label": label, "sources": source_names, "count": 1, "conflict": False}
            else:
                record["count"] += 1
                record["sources"].update(source_names)
                if record["label"] != label:
                    record["conflict"] = True

    conflicting = {fp for fp, record in metadata.items() if record["conflict"]}
    eligible = sorted(fp for fp in metadata if fp not in conflicting)
    labels = [int(metadata[fp]["label"]) for fp in eligible]
    if len(eligible) < 10 or len(set(labels)) < 2:
        raise ValueError("need at least 10 eligible functions with both binary labels to create stratified splits")
    train_ids, held_ids, train_labels, held_labels = train_test_split(
        eligible, labels, test_size=0.2, random_state=seed, stratify=labels)
    validation_ids, test_ids = train_test_split(
        held_ids, test_size=0.5, random_state=seed, stratify=held_labels)
    assignments = {fp: "train" for fp in train_ids}
    assignments.update({fp: "validation" for fp in validation_ids})
    assignments.update({fp: "test" for fp in test_ids})

    merged_path.parent.mkdir(parents=True, exist_ok=True)
    split_dir.mkdir(parents=True, exist_ok=True)
    output_paths = {"merged": merged_path, "train": split_dir / "train.csv",
                    "validation": split_dir / "validation.csv", "test": split_dir / "test.csv"}
    streams = {name: path.open("w", encoding="utf-8", newline="") for name, path in output_paths.items()}
    writers = {name: csv.DictWriter(stream, fieldnames=SHARED_COLUMNS) for name, stream in streams.items()}
    for writer in writers.values():
        writer.writeheader()

    written: set[str] = set()
    output_classes: Counter[str] = Counter()
    output_sources: Counter[str] = Counter()
    split_classes: dict[str, Counter[str]] = {name: Counter() for name in ("train", "validation", "test")}
    try:
        for path in paths:
            for row in _iter_rows(path):
                code, label = (row.get("function_code") or "").strip(), (row.get("vulnerable") or "").strip()
                if not code or label not in {"0", "1"}:
                    continue
                fp = _fingerprint(code)
                if fp in conflicting or fp in written:
                    continue
                record = metadata[fp]
                row = {column: row.get(column, "") or "" for column in SHARED_COLUMNS}
                row["source"] = "|".join(sorted(record["sources"]))
                split = assignments[fp]
                writers["merged"].writerow(row)
                writers[split].writerow(row)
                written.add(fp)
                output_classes[label] += 1
                output_sources[row["source"]] += 1
                split_classes[split][label] += 1
    finally:
        for stream in streams.values():
            stream.close()

    if shuffle_train:
        shuffle_csv_rows(output_paths["train"], seed=seed)

    split_fingerprints = {name: {fp for fp, split in assignments.items() if split == name}
                          for name in ("train", "validation", "test")}
    overlaps = {
        "train_validation": len(split_fingerprints["train"] & split_fingerprints["validation"]),
        "train_test": len(split_fingerprints["train"] & split_fingerprints["test"]),
        "validation_test": len(split_fingerprints["validation"] & split_fingerprints["test"]),
    }
    report = {
        "input_files": [str(path) for path in paths], "input_rows": input_rows,
        "skipped_invalid_rows": skipped_rows, "input_class_counts": dict(input_classes),
        "unique_function_groups": len(metadata),
        "duplicate_functions_merged": sum(r["count"] > 1 and not r["conflict"] for r in metadata.values()),
        "conflicting_functions_removed": len(conflicting), "output_rows": len(written),
        "output_class_counts": dict(output_classes), "output_source_counts": dict(output_sources),
        "split_rows": {name: sum(counts.values()) for name, counts in split_classes.items()},
        "split_class_counts": {name: dict(counts) for name, counts in split_classes.items()},
        "split_seed": seed, "train_shuffled": shuffle_train, "fingerprint_overlap_counts": overlaps,
        "split_method": "stratified 80/10/10 after normalized-function deduplication/conflict removal",
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", nargs="+", type=Path)
    parser.add_argument("--merged", type=Path, default=Path("data/processed/unified.csv"))
    parser.add_argument("--split-dir", type=Path, default=Path("data/processed/splits"))
    parser.add_argument("--report", type=Path, default=Path("reports/merged_dataset_report.json"))
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    print(json.dumps(merge_and_split(args.inputs, args.merged, args.split_dir, args.report, args.seed), indent=2))


if __name__ == "__main__":
    main()
