"""Frozen CodeBERT CLS embeddings with Logistic Regression and Random Forest."""
from __future__ import annotations

import argparse
import csv
import json
import random
import sys
from pathlib import Path
from typing import Any, Iterator

import numpy as np
import torch
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, average_precision_score,
                             confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)


def evaluate_binary(y_true: Any, y_pred: Any, y_score: Any) -> dict[str, Any]:
    y_true = np.asarray(y_true, dtype=int)
    y_pred = np.asarray(y_pred, dtype=int)
    y_score = np.asarray(y_score, dtype=float)
    roc_auc = float(roc_auc_score(y_true, y_score)) if len(np.unique(y_true)) > 1 else None
    return {
        "sample_count": int(len(y_true)),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "pr_auc": float(average_precision_score(y_true, y_score)) if len(y_true) else None,
        "roc_auc": roc_auc,
        "confusion_matrix": confusion_matrix(y_true, y_pred, labels=[0, 1]).tolist(),
    }


def _row_batches(path: Path, batch_size: int, max_examples: int | None, seed: int) -> Iterator[list[dict[str, str]]]:
    csv.field_size_limit(sys.maxsize)
    rng = random.Random(seed)
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if not {"function_code", "vulnerable"}.issubset(reader.fieldnames or []):
            raise ValueError(f"{path} must contain function_code and vulnerable columns")
        if max_examples is None:
            batch = []
            for row in reader:
                if row.get("function_code") and row.get("vulnerable") in {"0", "1"}:
                    batch.append(row)
                    if len(batch) == batch_size:
                        yield batch
                        batch = []
            if batch:
                yield batch
            return
        reservoir: list[dict[str, str]] = []
        seen = 0
        for row in reader:
            if not row.get("function_code") or row.get("vulnerable") not in {"0", "1"}:
                continue
            seen += 1
            if len(reservoir) < max_examples:
                reservoir.append(row)
            else:
                index = rng.randrange(seen)
                if index < max_examples:
                    reservoir[index] = row
        rng.shuffle(reservoir)
        for start in range(0, len(reservoir), batch_size):
            yield reservoir[start:start + batch_size]


def embed_csv(path: str | Path, tokenizer: Any, encoder: torch.nn.Module, device: str | torch.device = "cpu",
              batch_size: int = 16, max_examples: int | None = None, seed: int = 42) -> tuple[np.ndarray, np.ndarray, dict[str, int]]:
    """Build frozen CLS embeddings; sequences longer than 512 are truncated."""
    device = torch.device(device)
    encoder.to(device).eval()
    features: list[np.ndarray] = []
    labels: list[int] = []
    truncated = 0
    for rows in _row_batches(Path(path), batch_size, max_examples, seed):
        codes = [row["function_code"] for row in rows]
        raw = tokenizer(codes, add_special_tokens=True, truncation=False, padding=False)
        truncated += sum(len(ids) > 512 for ids in raw["input_ids"])
        encoded = tokenizer(codes, add_special_tokens=True, truncation=True, max_length=512,
                            padding=True, return_tensors="pt")
        encoded = {key: value.to(device) for key, value in encoded.items() if key in {"input_ids", "attention_mask"}}
        with torch.no_grad():
            output = encoder(**encoded, return_dict=True)
        features.append(output.last_hidden_state[:, 0, :].float().cpu().numpy())
        labels.extend(int(row["vulnerable"]) for row in rows)
    if not features:
        raise ValueError(f"no valid examples found in {path}")
    return np.concatenate(features), np.asarray(labels, dtype=int), {
        "sample_count": len(labels), "truncated_over_512": truncated,
    }


def run_baselines(train_x: np.ndarray, train_y: np.ndarray, eval_x: np.ndarray,
                  eval_y: np.ndarray, seed: int = 42) -> dict[str, Any]:
    if len(np.unique(train_y)) < 2:
        raise ValueError("training split must contain both classes")
    models = {
        "logistic_regression": LogisticRegression(max_iter=1000, class_weight="balanced", random_state=seed),
        "random_forest": RandomForestClassifier(n_estimators=100, class_weight="balanced_subsample",
                                                 min_samples_leaf=2, n_jobs=-1, random_state=seed),
    }
    reports = {}
    for name, model in models.items():
        model.fit(train_x, train_y)
        prediction = model.predict(eval_x)
        score = model.predict_proba(eval_x)[:, 1]
        reports[name] = evaluate_binary(eval_y, prediction, score)
    return reports


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", type=Path, default=Path("data/processed/splits/train.csv"))
    parser.add_argument("--validation", type=Path, default=Path("data/processed/splits/validation.csv"))
    parser.add_argument("--test", type=Path, default=Path("data/processed/splits/test.csv"))
    parser.add_argument("--model", default="microsoft/codebert-base")
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--max-examples", type=int, help="deterministic reservoir sample per split (smoke run only)")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--output", type=Path, default=Path("reports/bigvul_baseline_report.json"))
    args = parser.parse_args()
    from transformers import AutoModel, AutoTokenizer

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    tokenizer = AutoTokenizer.from_pretrained(args.model, use_fast=True)
    encoder = AutoModel.from_pretrained(args.model).to(device).eval()
    for parameter in encoder.parameters():
        parameter.requires_grad_(False)
    split_paths = {"train": args.train, "validation": args.validation, "test": args.test}
    embedded, counts = {}, {}
    for name, path in split_paths.items():
        embedded[name] = embed_csv(path, tokenizer, encoder, device, args.batch_size, args.max_examples, args.seed)
        counts[name] = embedded[name][2]
    train_x, train_y, _ = embedded["train"]
    val_x, val_y, _ = embedded["validation"]
    test_x, test_y, _ = embedded["test"]
    report = {
        "model": args.model, "device": str(device), "encoder_frozen": True,
        "representation": "last_hidden_state CLS vector; long functions truncated to first 512 tokens",
        "sampled_subset": args.max_examples is not None, "max_examples_per_split": args.max_examples,
        "seed": args.seed, "split_counts": counts,
        "validation_metrics": run_baselines(train_x, train_y, val_x, val_y, args.seed),
        "test_metrics": run_baselines(train_x, train_y, test_x, test_y, args.seed),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
