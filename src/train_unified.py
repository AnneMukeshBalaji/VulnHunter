"""Chunk-aware multi-task CodeBERT training on a shared-schema CSV split.

The script intentionally reports validation detection metrics only. Keep the
held-out test split untouched until model/configuration choices are frozen.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import random
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterator

import torch
from torch.utils.data import DataLoader, IterableDataset
from transformers import AutoModel, AutoTokenizer

from src.line_mapping import map_offsets_to_lines
from src.model import VulnHunterModel
from src.train import DEFAULT_LOSS_WEIGHTS, train_epoch

CWE_CLASSES = (
    "CWE-119", "CWE-20", "CWE-399", "CWE-125", "CWE-264", "CWE-200",
    "CWE-189", "CWE-416", "CWE-190", "CWE-362", "CWE-476", "CWE-787",
    "CWE-284", "CWE-254", "CWE-310", "Other",
)
SEVERITY_TO_ID = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def _task_labels(row: dict[str, str]) -> tuple[list[float], float, int, bool, list[int]]:
    vulnerable = float(row.get("vulnerable", "0"))
    cwe_targets = [0.0] * len(CWE_CLASSES)
    cwe_value = (row.get("cwe_id") or "").strip()
    cwe_mask = False
    for value in cwe_value.replace(",", ";").split(";"):
        value = value.strip().upper()
        if not value:
            continue
        cwe_mask = True
        cwe_targets[CWE_CLASSES.index(value) if value in CWE_CLASSES else -1] = 1.0
    severity_value = (row.get("severity") or "").strip().upper()
    severity_target = SEVERITY_TO_ID.get(severity_value, -100)
    raw_lines = (row.get("vulnerable_lines") or "").strip()
    vulnerable_lines = sorted({int(item) for item in raw_lines.split(";") if item.isdigit() and int(item) > 0})
    source_names = {name.strip().lower() for name in (row.get("source") or "").split("|")}
    line_supervised = "bigvul" in source_names and (vulnerable == 0 or bool(vulnerable_lines))
    return cwe_targets, vulnerable, severity_target, line_supervised, vulnerable_lines


def _wrap_special_tokens(tokenizer: Any, body_ids: list[int]) -> list[int]:
    """Wrap body token IDs with the tokenizer's single-sequence special tokens."""
    if hasattr(tokenizer, "build_inputs_with_special_tokens"):
        return list(tokenizer.build_inputs_with_special_tokens(body_ids))
    cls_id = tokenizer.cls_token_id if getattr(tokenizer, "cls_token_id", None) is not None else tokenizer.bos_token_id
    sep_id = tokenizer.sep_token_id if getattr(tokenizer, "sep_token_id", None) is not None else tokenizer.eos_token_id
    prefix = [cls_id] if cls_id is not None else []
    suffix = [sep_id] if sep_id is not None else []
    return prefix + list(body_ids) + suffix


class SharedFunctionChunks(IterableDataset):
    """Read a shared-schema CSV lazily and yield one record per token chunk."""

    def __init__(self, csv_path: str | Path, tokenizer: Any, max_length: int = 512,
                 overlap: int = 128, max_functions: int | None = None,
                 shuffle_buffer_size: int = 0, seed: int = 42):
        super().__init__()
        self.csv_path = Path(csv_path)
        self.tokenizer = tokenizer
        self.max_length = max_length
        self.overlap = overlap
        self.max_functions = max_functions
        self.shuffle_buffer_size = shuffle_buffer_size
        self.seed = seed
        self.epoch = 0
        if shuffle_buffer_size < 0:
            raise ValueError("shuffle_buffer_size cannot be negative")
        self.body_length = max_length - tokenizer.num_special_tokens_to_add(pair=False)
        if self.body_length <= 0 or overlap < 0 or overlap >= self.body_length:
            raise ValueError("overlap must be non-negative and smaller than the chunk body")

    def _iter_rows(self) -> Iterator[tuple[int, dict[str, str]]]:
        csv.field_size_limit(2**31 - 1)
        with self.csv_path.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            required = {"sample_id", "function_code", "vulnerable"}
            if reader.fieldnames is None or not required.issubset(reader.fieldnames):
                raise ValueError(f"{self.csv_path} is missing required shared-schema fields")
            if self.max_functions is None:
                for row_index, row in enumerate(reader):
                    code = (row.get("function_code") or "").strip()
                    if code and row.get("vulnerable") in {"0", "1"}:
                        yield row_index, row
                return
            rng = random.Random(self.seed)
            reservoir: list[tuple[int, dict[str, str]]] = []
            seen = 0
            for row_index, row in enumerate(reader):
                code = (row.get("function_code") or "").strip()
                if not code or row.get("vulnerable") not in {"0", "1"}:
                    continue
                seen += 1
                if len(reservoir) < self.max_functions:
                    reservoir.append((row_index, row))
                else:
                    slot = rng.randrange(seen)
                    if slot < self.max_functions:
                        reservoir[slot] = (row_index, row)
            yield from reservoir

    def _iter_chunks(self) -> Iterator[dict[str, Any]]:
        for row_index, row in self._iter_rows():
            code = (row.get("function_code") or "").strip()
            encoded = self.tokenizer(
                code, add_special_tokens=False, truncation=False,
                return_offsets_mapping=True,
            )
            body_ids = encoded["input_ids"]
            offsets = encoded["offset_mapping"]
            cwe_targets, vulnerable, severity, line_supervised, vulnerable_lines = _task_labels(row)
            step = self.body_length - self.overlap
            starts = range(0, max(len(body_ids), 1), step)
            for chunk_index, start in enumerate(starts):
                end = min(start + self.body_length, len(body_ids))
                ids = _wrap_special_tokens(self.tokenizer, body_ids[start:end])
                chunk_offsets = [(0, 0)] + list(offsets[start:end]) + [(0, 0)]
                mapped = map_offsets_to_lines(code, chunk_offsets, vulnerable_lines)
                line_mask = [0.0] * len(ids)
                if line_supervised:
                    for position, (left, right) in enumerate(chunk_offsets):
                        if right > left:
                            line_mask[position] = 1.0
                yield {
                    "sample_id": row.get("sample_id") or f"row-{row_index}",
                    "chunk_index": chunk_index,
                    "input_ids": ids,
                    "vulnerable": vulnerable,
                    "line_labels": mapped["line_labels"],
                    "line_mask": line_mask,
                    "cwe_targets": cwe_targets,
                    "cwe_mask": float(any(cwe_targets)),
                    "severity_targets": severity,
                }
                if end >= len(body_ids):
                    break

    def __iter__(self) -> Iterator[dict[str, Any]]:
        if self.shuffle_buffer_size <= 1:
            yield from self._iter_chunks()
            return
        rng = random.Random(self.seed + self.epoch)
        self.epoch += 1
        buffer: list[dict[str, Any]] = []
        for item in self._iter_chunks():
            if len(buffer) < self.shuffle_buffer_size:
                buffer.append(item)
                continue
            index = rng.randrange(len(buffer))
            yield buffer[index]
            buffer[index] = item
        rng.shuffle(buffer)
        yield from buffer


def _collate(items: list[dict[str, Any]], pad_id: int) -> dict[str, Any]:
    width = max(len(item["input_ids"]) for item in items)
    input_ids, attention, lines, line_masks = [], [], [], []
    for item in items:
        size = len(item["input_ids"])
        padding = width - size
        input_ids.append(item["input_ids"] + [pad_id] * padding)
        attention.append([1] * size + [0] * padding)
        lines.append(item["line_labels"] + [0] * padding)
        line_masks.append(item["line_mask"] + [0.0] * padding)
    return {
        "sample_ids": [item["sample_id"] for item in items],
        "input_ids": torch.tensor(input_ids, dtype=torch.long),
        "attention_mask": torch.tensor(attention, dtype=torch.long),
        "vulnerable": torch.tensor([item["vulnerable"] for item in items], dtype=torch.float32),
        "line_labels": torch.tensor(lines, dtype=torch.float32),
        "line_mask": torch.tensor(line_masks, dtype=torch.float32),
        "cwe_targets": torch.tensor([item["cwe_targets"] for item in items], dtype=torch.float32),
        "cwe_mask": torch.tensor([item["cwe_mask"] for item in items], dtype=torch.float32),
        "severity_targets": torch.tensor([item["severity_targets"] for item in items], dtype=torch.long),
    }


def _loader(path: Path, tokenizer: Any, batch_size: int, max_length: int,
            overlap: int, max_functions: int | None = None,
            shuffle_buffer_size: int = 0, seed: int = 42) -> DataLoader:
    dataset = SharedFunctionChunks(path, tokenizer, max_length, overlap, max_functions,
                                   shuffle_buffer_size, seed)
    return DataLoader(dataset, batch_size=batch_size, num_workers=0,
                      collate_fn=lambda batch: _collate(batch, tokenizer.pad_token_id))


@torch.no_grad()
def evaluate_validation(model: torch.nn.Module, batches: DataLoader,
                        device: torch.device) -> dict[str, Any]:
    from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score

    model.eval()
    per_function: dict[str, list[float]] = {}
    for batch in batches:
        ids = batch["input_ids"].to(device)
        mask = batch["attention_mask"].to(device)
        probabilities = torch.sigmoid(model(ids, mask)["detection_logits"]).cpu().tolist()
        for sample_id, probability, label in zip(batch["sample_ids"], probabilities, batch["vulnerable"].tolist()):
            record = per_function.setdefault(sample_id, [float(label), 0.0])
            record[1] = max(record[1], float(probability))
    if not per_function:
        raise ValueError("validation split produced no function chunks")
    labels = [int(item[0]) for item in per_function.values()]
    predictions = [int(item[1] >= 0.5) for item in per_function.values()]
    return {
        "function_count": len(labels),
        "accuracy": float(accuracy_score(labels, predictions)),
        "precision": float(precision_score(labels, predictions, zero_division=0)),
        "recall": float(recall_score(labels, predictions, zero_division=0)),
        "f1": float(f1_score(labels, predictions, zero_division=0)),
        "aggregation": "maximum vulnerable probability across chunks of each sample",
        "threshold": 0.5,
    }


def _save_checkpoint(path: Path, model: torch.nn.Module, metadata: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = tempfile.NamedTemporaryFile(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent, delete=False)
    temp_path = Path(handle.name)
    handle.close()
    try:
        torch.save({"state_dict": model.state_dict(), "metadata": metadata}, temp_path)
        os.replace(temp_path, path)
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise


def train_unified(train_csv: str | Path, validation_csv: str | Path,
                  checkpoint_path: str | Path, report_path: str | Path,
                  model_name: str = "microsoft/codebert-base", epochs: int = 1,
                  batch_size: int = 4, learning_rate: float = 2e-5,
                  max_length: int = 512, overlap: int = 128,
                  max_train_functions: int | None = None,
                  max_validation_functions: int | None = None,
                  loss_weights: dict[str, float] | None = None,
                  require_cuda: bool = False, seed: int = 42) -> dict[str, Any]:
    random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    if require_cuda and device.type != "cuda":
        raise RuntimeError("CUDA was required but torch.cuda.is_available() is false")
    effective_loss_weights = {**DEFAULT_LOSS_WEIGHTS, **(loss_weights or {})}
    tokenizer = AutoTokenizer.from_pretrained(model_name, use_fast=True)
    encoder = AutoModel.from_pretrained(model_name)
    if device.type == "cuda" and hasattr(encoder, "gradient_checkpointing_enable"):
        encoder.gradient_checkpointing_enable()
    model = VulnHunterModel(encoder, num_cwe=len(CWE_CLASSES), num_severity=len(SEVERITY_TO_ID)).to(device)
    optimizer = torch.optim.AdamW(model.parameters(), lr=learning_rate)
    train_batches = _loader(Path(train_csv), tokenizer, batch_size, max_length, overlap,
                            max_train_functions, shuffle_buffer_size=2048, seed=seed)
    validation_batches = _loader(
        Path(validation_csv), tokenizer, batch_size, max_length, overlap,
        max_validation_functions,
    )
    history = []
    best_f1 = -1.0
    for epoch in range(1, epochs + 1):
        train_metrics = train_epoch(
            model, train_batches, optimizer, device=device, loss_weights=effective_loss_weights,
        )
        validation_metrics = evaluate_validation(model, validation_batches, device)
        record = {"epoch": epoch, "train_chunk_losses": train_metrics,
                  "validation_function_metrics": validation_metrics}
        history.append(record)
        if validation_metrics["f1"] > best_f1:
            best_f1 = validation_metrics["f1"]
            _save_checkpoint(Path(checkpoint_path), model, {
                "model_name": model_name, "epoch": epoch, "seed": seed,
                "max_length": max_length, "overlap": overlap,
                "loss_weights": effective_loss_weights,
                "cwe_classes": list(CWE_CLASSES),
                "severity_classes": list(SEVERITY_TO_ID),
                "validation_metrics": validation_metrics,
            })
    result = {
        "train_csv": str(train_csv), "validation_csv": str(validation_csv),
        "device": str(device), "cuda_available": torch.cuda.is_available(),
        "model_name": model_name, "epochs": epochs, "batch_size": batch_size,
        "learning_rate": learning_rate, "max_length": max_length, "overlap": overlap,
        "max_train_functions": max_train_functions,
        "max_validation_functions": max_validation_functions,
        "loss_weights": effective_loss_weights,
        "history": history,
        "checkpoint": str(checkpoint_path),
        "test_split_used": False,
        "scope_note": "Initial training utility; inspect validation and label coverage before treating results as project metrics.",
    }
    report_path = Path(report_path)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", type=Path, default=Path("data/processed/splits/train.csv"))
    parser.add_argument("--validation", type=Path, default=Path("data/processed/splits/validation.csv"))
    parser.add_argument("--checkpoint", type=Path, default=Path("models/unified_codebert.pt"))
    parser.add_argument("--report", type=Path, default=Path("docs/unified_training_report.json"))
    parser.add_argument("--model", default="microsoft/codebert-base")
    parser.add_argument("--epochs", type=int, default=1)
    parser.add_argument("--batch-size", type=int, default=4)
    parser.add_argument("--learning-rate", type=float, default=2e-5)
    parser.add_argument("--max-length", type=int, default=512)
    parser.add_argument("--overlap", type=int, default=128)
    parser.add_argument("--max-train-functions", type=int)
    parser.add_argument("--max-validation-functions", type=int)
    parser.add_argument("--detection-weight", type=float, default=1.0)
    parser.add_argument("--line-weight", type=float, default=1.0)
    parser.add_argument("--cwe-weight", type=float, default=1.0)
    parser.add_argument("--severity-weight", type=float, default=1.0)
    parser.add_argument("--require-cuda", action="store_true")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    result = train_unified(
        train_csv=args.train,
        validation_csv=args.validation,
        checkpoint_path=args.checkpoint,
        report_path=args.report,
        model_name=args.model,
        epochs=args.epochs,
        batch_size=args.batch_size,
        learning_rate=args.learning_rate,
        max_length=args.max_length,
        overlap=args.overlap,
        max_train_functions=args.max_train_functions,
        max_validation_functions=args.max_validation_functions,
        loss_weights={
            "detection": args.detection_weight,
            "line": args.line_weight,
            "cwe": args.cwe_weight,
            "severity": args.severity_weight,
        },
        require_cuda=args.require_cuda,
        seed=args.seed,
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
