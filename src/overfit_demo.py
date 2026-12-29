"""Small balanced CPU/GPU overfit diagnostic using real CodeBERT."""
from __future__ import annotations

import argparse
import csv
import json
import random
import sys
from pathlib import Path
from typing import Any, Iterable

import torch
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

from src.model import VulnHunterModel


def balanced_reservoir(rows: Iterable[dict[str, Any]], per_class: int = 100, seed: int = 42) -> list[dict[str, Any]]:
    """Return deterministic reservoir sample with ``per_class`` rows per label."""
    if per_class < 1:
        raise ValueError("per_class must be positive")
    rng = random.Random(seed)
    selected: dict[str, list[dict[str, Any]]] = {"0": [], "1": []}
    seen = {"0": 0, "1": 0}
    for row in rows:
        label = str(row.get("vulnerable", ""))
        code = row.get("function_code")
        if label not in selected or not isinstance(code, str) or not code.strip():
            continue
        seen[label] += 1
        bucket = selected[label]
        if len(bucket) < per_class:
            bucket.append(row)
        else:
            index = rng.randrange(seen[label])
            if index < per_class:
                bucket[index] = row
    if any(len(bucket) != per_class for bucket in selected.values()):
        raise ValueError(f"need {per_class} rows per class; found { {k: len(v) for k, v in selected.items()} }")
    result = selected["0"] + selected["1"]
    rng.shuffle(result)
    return result


def read_csv_rows(path: Path, per_class: int, seed: int) -> list[dict[str, str]]:
    csv.field_size_limit(sys.maxsize)
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        return balanced_reservoir(csv.DictReader(stream), per_class, seed)


def run_overfit(input_path: Path, model_name: str, per_class: int, epochs: int,
                max_length: int, batch_size: int, seed: int, checkpoint: Path,
                report_path: Path) -> dict[str, Any]:
    from transformers import AutoModel, AutoTokenizer

    random.seed(seed)
    torch.manual_seed(seed)
    torch.set_num_threads(min(4, torch.get_num_threads()))
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    rows = read_csv_rows(input_path, per_class, seed)
    tokenizer = AutoTokenizer.from_pretrained(model_name, use_fast=True)
    encoded = tokenizer([row["function_code"] for row in rows], add_special_tokens=True,
                        truncation=True, max_length=max_length, padding="max_length", return_tensors="pt")
    labels = torch.tensor([int(row["vulnerable"]) for row in rows], dtype=torch.float32)
    dataset = TensorDataset(encoded["input_ids"], encoded["attention_mask"], labels)
    generator = torch.Generator().manual_seed(seed)
    loader = DataLoader(dataset, batch_size=batch_size, shuffle=True, generator=generator)
    encoder = AutoModel.from_pretrained(model_name)
    model = VulnHunterModel(encoder, dropout=0.1).to(device)
    optimizer = torch.optim.AdamW(model.parameters(), lr=5e-5)
    pos_weight = torch.tensor([per_class / per_class], device=device)
    criterion = nn.BCEWithLogitsLoss(pos_weight=pos_weight)

    def evaluate() -> dict[str, float]:
        model.eval()
        with torch.no_grad():
            logits = model(encoded["input_ids"].to(device), encoded["attention_mask"].to(device))["detection_logits"].cpu()
            loss = criterion(logits, labels)
            accuracy = ((logits >= 0).to(labels.dtype) == labels).float().mean()
        model.train()
        return {"loss": float(loss), "accuracy": float(accuracy)}

    initial = evaluate()
    history = []
    model.train()
    for epoch in range(1, epochs + 1):
        total_loss = 0.0
        batches = 0
        for input_ids, attention_mask, target in loader:
            input_ids, attention_mask, target = input_ids.to(device), attention_mask.to(device), target.to(device)
            logits = model(input_ids, attention_mask)["detection_logits"]
            loss = criterion(logits, target)
            optimizer.zero_grad(set_to_none=True)
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            total_loss += float(loss.detach().cpu())
            batches += 1
        train_metrics = evaluate()
        history.append({"epoch": epoch, "mean_batch_loss": total_loss / batches, **train_metrics})
    checkpoint.parent.mkdir(parents=True, exist_ok=True)
    torch.save({"state_dict": model.state_dict(), "model_name": model_name,
                "sample_count": len(rows), "max_length": max_length, "seed": seed}, checkpoint)
    report = {
        "model": model_name, "device": str(device), "cuda_available": torch.cuda.is_available(),
        "experiment": "balanced 200-function binary-detection overfit diagnostic",
        "sample_count": len(rows), "class_counts": {"0": per_class, "1": per_class},
        "max_length": max_length, "epochs": epochs, "batch_size": batch_size,
        "seed": seed, "initial_train_metrics": initial, "history": history,
        "checkpoint": str(checkpoint),
        "scope_note": "Tiny diagnostic on a balanced subset, not a validation/test metric or final checkpoint; only detection loss is trained.",
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=Path("data/processed/bigvul.csv"))
    parser.add_argument("--model", default="microsoft/codebert-base")
    parser.add_argument("--per-class", type=int, default=100)
    parser.add_argument("--epochs", type=int, default=5)
    parser.add_argument("--max-length", type=int, default=128)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--checkpoint", type=Path, default=Path("models/overfit_200.pt"))
    parser.add_argument("--report", type=Path, default=Path("reports/overfit_200_report.json"))
    args = parser.parse_args()
    report = run_overfit(args.input, args.model, args.per_class, args.epochs,
                         args.max_length, args.batch_size, args.seed,
                         args.checkpoint, args.report)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
