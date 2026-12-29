"""Chunk-aware multi-task CodeBERT training on a shared-schema CSV split.

The script intentionally reports validation detection metrics only. Keep the
held-out test split untouched until model/configuration choices are frozen.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import random
import subprocess
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterator

import torch
from torch.utils.data import DataLoader, IterableDataset
from transformers import AutoModel, AutoTokenizer

from src.cwe_catalog import CWE_CLASSES, SEVERITY_TO_ID
from src.line_mapping import map_offsets_to_lines
from src.model import VulnHunterModel
from src.train import DEFAULT_LOSS_WEIGHTS, train_epoch


def _task_labels(row: dict[str, str], exclude_approx_lines: bool = False) -> tuple[list[float], float, int, bool, list[int]]:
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
    line_method = (row.get("line_label_method") or "").strip().lower()
    line_supervised = "bigvul" in source_names and (vulnerable == 0 or bool(vulnerable_lines))
    if exclude_approx_lines and vulnerable == 1 and line_method != "deleted_or_replaced":
        line_supervised = False
    return cwe_targets, vulnerable, severity_target, line_supervised, vulnerable_lines


def compute_train_class_weights(
    train_csv: str | Path,
    exclude_approx_lines: bool = False,
    max_pos_weight: float = 20.0,
    max_severity_weight: float = 10.0,
) -> dict[str, Any]:
    """Compute imbalance weights strictly from the training split."""
    csv.field_size_limit(2**31 - 1)
    det_pos = det_neg = 0
    line_pos = line_neg = 0
    sev_counts: Counter[int] = Counter()
    cwe_pos = [0] * len(CWE_CLASSES)
    cwe_rows = 0
    total_rows = 0
    with Path(train_csv).open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            code = (row.get("function_code") or "").strip()
            vul_raw = row.get("vulnerable")
            if not code or vul_raw not in {"0", "1"}:
                continue
            total_rows += 1
            cwe_targets, vulnerable, severity, line_sup, vuln_lines = _task_labels(
                row, exclude_approx_lines=exclude_approx_lines
            )
            if vulnerable == 1.0:
                det_pos += 1
            else:
                det_neg += 1
            if line_sup:
                n_lines = max(len(code.splitlines()), 1)
                n_pos = min(len(vuln_lines), n_lines)
                line_pos += n_pos
                line_neg += max(0, n_lines - n_pos)
            if any(cwe_targets):
                cwe_rows += 1
                for i, flag in enumerate(cwe_targets):
                    if flag:
                        cwe_pos[i] += 1
            if severity >= 0:
                sev_counts[severity] += 1

    det_pw = min(det_neg / max(det_pos, 1), max_pos_weight) if det_pos else 1.0
    line_pw = min(line_neg / max(line_pos, 1), max_pos_weight) if line_pos else 1.0
    cwe_pw = [
        round(min((cwe_rows - p) / max(p, 1), max_pos_weight), 4) if (cwe_rows and p) else 1.0
        for p in cwe_pos
    ]
    sev_total = sum(sev_counts.values())
    raw_sev = [
        min(sev_total / (len(SEVERITY_TO_ID) * sev_counts[i]), max_severity_weight) if sev_counts[i] else 1.0
        for i in range(len(SEVERITY_TO_ID))
    ]
    sev_mean = sum(raw_sev) / len(raw_sev) if raw_sev else 1.0
    sev_w = [round(w / sev_mean, 4) for w in raw_sev]
    return {
        "train_rows": total_rows,
        "detection_counts": {"0": det_neg, "1": det_pos},
        "detection_pos_weight": round(det_pw, 4),
        "line_counts_approx": {"clean_lines": line_neg, "vulnerable_lines": line_pos},
        "line_pos_weight": round(line_pw, 4),
        "cwe_labeled_rows": cwe_rows,
        "cwe_pos_counts": dict(zip(CWE_CLASSES, cwe_pos)),
        "cwe_pos_weight": cwe_pw,
        "severity_counts": {str(i): sev_counts[i] for i in range(len(SEVERITY_TO_ID))},
        "severity_weights": sev_w,
        "weight_note": "Computed strictly from train split only; line_pos_weight uses line-level counts capped at max_pos_weight.",
    }


def check_train_label_order(train_csv: str | Path, window: int = 2000) -> dict[str, Any]:
    """Detect sorted/grouped training CSVs where the leading window lacks one class."""
    csv.field_size_limit(2**31 - 1)
    seen = 0
    positives = 0
    with Path(train_csv).open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            label = (row.get("vulnerable") or "").strip()
            if label not in {"0", "1"}:
                continue
            seen += 1
            positives += int(label == "1")
            if seen >= window:
                break
    negatives = seen - positives
    looks_sorted = seen >= 200 and (positives == 0 or negatives == 0)
    return {
        "rows_checked": seen,
        "positives": positives,
        "negatives": negatives,
        "looks_sorted": looks_sorted,
    }


def _git_commit_short() -> str | None:
    try:
        out = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], stderr=subprocess.DEVNULL, text=True)
        return out.strip() or None
    except Exception:
        return None


def _file_sha256_prefix(path: Path, bytes_to_read: int = 4 * 1024 * 1024) -> dict[str, Any]:
    h = hashlib.sha256()
    with path.open("rb") as f:
        h.update(f.read(bytes_to_read))
    return {"bytes": path.stat().st_size, "sha256_head4mb": h.hexdigest()}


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
                 shuffle_buffer_size: int = 0, seed: int = 42,
                 exclude_approx_lines: bool = False,
                 max_chunks_per_function: int | None = None):
        super().__init__()
        self.csv_path = Path(csv_path)
        self.tokenizer = tokenizer
        self.max_length = max_length
        self.overlap = overlap
        self.max_functions = max_functions
        self.shuffle_buffer_size = shuffle_buffer_size
        self.seed = seed
        self.exclude_approx_lines = exclude_approx_lines
        self.max_chunks_per_function = max_chunks_per_function
        self.epoch = 0
        if max_chunks_per_function is not None and max_chunks_per_function < 1:
            raise ValueError("max_chunks_per_function must be >= 1 when provided")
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
            cwe_targets, vulnerable, severity, line_supervised, vulnerable_lines = _task_labels(
                row, exclude_approx_lines=self.exclude_approx_lines
            )
            step = self.body_length - self.overlap
            starts = list(range(0, max(len(body_ids), 1), step))
            if self.max_chunks_per_function is not None:
                starts = starts[:self.max_chunks_per_function]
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
            shuffle_buffer_size: int = 0, seed: int = 42,
            exclude_approx_lines: bool = False,
            max_chunks_per_function: int | None = None) -> DataLoader:
    dataset = SharedFunctionChunks(path, tokenizer, max_length, overlap, max_functions,
                                   shuffle_buffer_size, seed,
                                   exclude_approx_lines=exclude_approx_lines,
                                   max_chunks_per_function=max_chunks_per_function)
    return DataLoader(dataset, batch_size=batch_size, num_workers=0,
                      collate_fn=lambda batch: _collate(batch, tokenizer.pad_token_id))


@torch.no_grad()
def evaluate_validation(model: torch.nn.Module, batches: DataLoader,
                        device: torch.device) -> dict[str, Any]:
    from sklearn.metrics import (accuracy_score, average_precision_score, f1_score,
                                 precision_score, recall_score, roc_auc_score)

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
    probs = [float(item[1]) for item in per_function.values()]
    predictions = [int(p >= 0.5) for p in probs]
    both_classes = len(set(labels)) > 1
    prevalence = sum(labels) / len(labels)
    return {
        "function_count": len(labels),
        "positive_count": sum(labels),
        "prevalence": float(round(prevalence, 4)),
        "majority_all_zero_accuracy": float(round(1.0 - prevalence, 4)),
        "accuracy": float(accuracy_score(labels, predictions)),
        "precision": float(precision_score(labels, predictions, zero_division=0)),
        "recall": float(recall_score(labels, predictions, zero_division=0)),
        "f1": float(f1_score(labels, predictions, zero_division=0)),
        "pr_auc": float(average_precision_score(labels, probs)) if both_classes else None,
        "roc_auc": float(roc_auc_score(labels, probs)) if both_classes else None,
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
                  weight_decay: float = 0.01, grad_accum: int = 1,
                  use_amp: bool = False,
                  max_length: int = 512, overlap: int = 128,
                  max_chunks_per_function: int | None = None,
                  max_train_functions: int | None = None,
                  max_validation_functions: int | None = None,
                  loss_weights: dict[str, float] | None = None,
                  auto_pos_weight: bool = True,
                  exclude_approx_lines: bool = True,
                  grad_checkpointing: bool = True,
                  log_every: int = 0,
                  best_metric: str = "pr_auc",
                  resume_from: str | Path | None = None,
                  require_cuda: bool = False, seed: int = 42) -> dict[str, Any]:
    if best_metric not in {"f1", "pr_auc"}:
        raise ValueError("best_metric must be 'f1' or 'pr_auc'")
    random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    if require_cuda and device.type != "cuda":
        raise RuntimeError("CUDA was required but torch.cuda.is_available() is false")
    if max_train_functions is None:
        order_info = check_train_label_order(train_csv)
        if order_info["looks_sorted"]:
            raise ValueError(
                f"Training CSV {train_csv} appears sorted/grouped by label "
                f"(first {order_info['rows_checked']} rows: {order_info['positives']} pos, "
                f"{order_info['negatives']} neg). Shuffle train.csv with csv.reader before full training!"
            )
    effective_loss_weights = {**DEFAULT_LOSS_WEIGHTS, **(loss_weights or {})}

    weight_stats: dict[str, Any] | None = None
    det_pw: float | None = None
    line_pw: float | None = None
    cwe_pw: torch.Tensor | None = None
    sev_w: torch.Tensor | None = None
    if auto_pos_weight:
        weight_stats = compute_train_class_weights(train_csv, exclude_approx_lines=exclude_approx_lines)
        det_pw = float(weight_stats["detection_pos_weight"])
        line_pw = float(weight_stats["line_pos_weight"])
        cwe_pw = torch.tensor(weight_stats["cwe_pos_weight"], dtype=torch.float32)
        sev_w = torch.tensor(weight_stats["severity_weights"], dtype=torch.float32)

    tokenizer = AutoTokenizer.from_pretrained(model_name, use_fast=True)
    encoder = AutoModel.from_pretrained(model_name)
    if grad_checkpointing and device.type == "cuda" and hasattr(encoder, "gradient_checkpointing_enable"):
        encoder.gradient_checkpointing_enable()
    model = VulnHunterModel(encoder, num_cwe=len(CWE_CLASSES), num_severity=len(SEVERITY_TO_ID)).to(device)
    if resume_from is not None:
        ckpt = torch.load(resume_from, map_location=device, weights_only=True)
        model.load_state_dict(ckpt["state_dict"] if isinstance(ckpt, dict) and "state_dict" in ckpt else ckpt)

    optimizer = torch.optim.AdamW(model.parameters(), lr=learning_rate, weight_decay=weight_decay)
    train_batches = _loader(Path(train_csv), tokenizer, batch_size, max_length, overlap,
                            max_train_functions, shuffle_buffer_size=2048, seed=seed,
                            exclude_approx_lines=exclude_approx_lines,
                            max_chunks_per_function=max_chunks_per_function)
    validation_batches = _loader(
        Path(validation_csv), tokenizer, batch_size, max_length, overlap,
        max_validation_functions, exclude_approx_lines=exclude_approx_lines,
        max_chunks_per_function=max_chunks_per_function,
    )
    if log_every > 0:
        print(
            f"[start] device={device} epochs={epochs} batch_size={batch_size} grad_accum={grad_accum} "
            f"amp={use_amp} grad_checkpointing={grad_checkpointing and device.type == 'cuda'} "
            f"max_chunks_per_function={max_chunks_per_function} exclude_approx_lines={exclude_approx_lines} "
            f"det_pos_weight={det_pw} line_pos_weight={line_pw}",
            flush=True,
        )
    history = []
    best_score = -1.0
    git_commit = _git_commit_short()
    train_meta = _file_sha256_prefix(Path(train_csv)) if Path(train_csv).exists() else None
    for epoch in range(1, epochs + 1):
        epoch_start = time.monotonic()
        train_metrics = train_epoch(
            model, train_batches, optimizer, device=device, loss_weights=effective_loss_weights,
            grad_accum=grad_accum, use_amp=use_amp,
            detection_pos_weight=det_pw, line_pos_weight=line_pw,
            cwe_pos_weight=cwe_pw, severity_weights=sev_w,
            log_every=log_every,
        )
        validation_metrics = evaluate_validation(model, validation_batches, device)
        epoch_elapsed = time.monotonic() - epoch_start
        record = {"epoch": epoch, "elapsed_seconds": round(epoch_elapsed, 2),
                  "train_chunk_losses": train_metrics,
                  "validation_function_metrics": validation_metrics}
        history.append(record)
        score = validation_metrics.get(best_metric)
        if score is None:
            score = validation_metrics["f1"]
        saved = False
        if float(score) > best_score:
            best_score = float(score)
            saved = True
            _save_checkpoint(Path(checkpoint_path), model, {
                "model_name": model_name, "epoch": epoch, "seed": seed,
                "max_length": max_length, "overlap": overlap,
                "max_chunks_per_function": max_chunks_per_function,
                "learning_rate": learning_rate, "weight_decay": weight_decay,
                "batch_size": batch_size, "grad_accum": grad_accum, "amp": use_amp,
                "loss_weights": effective_loss_weights,
                "auto_pos_weight": auto_pos_weight,
                "train_class_weights": weight_stats,
                "exclude_approx_lines": exclude_approx_lines,
                "best_metric": best_metric, "best_score": best_score,
                "git_commit": git_commit, "train_csv_info": train_meta,
                "cwe_classes": list(CWE_CLASSES),
                "severity_classes": list(SEVERITY_TO_ID),
                "validation_metrics": validation_metrics,
            })
        if log_every > 0:
            print(
                f"[epoch {epoch}/{epochs}] elapsed={epoch_elapsed:.1f}s "
                f"loss={train_metrics['total']:.4f} "
                f"val_pr_auc={validation_metrics['pr_auc']} "
                f"val_f1={validation_metrics['f1']:.4f} "
                f"val_prec={validation_metrics['precision']:.4f} "
                f"val_rec={validation_metrics['recall']:.4f} saved={saved}",
                flush=True,
            )
    result = {
        "train_csv": str(train_csv), "validation_csv": str(validation_csv),
        "device": str(device), "cuda_available": torch.cuda.is_available(),
        "model_name": model_name, "epochs": epochs, "batch_size": batch_size,
        "grad_accum": grad_accum, "effective_batch_size": batch_size * grad_accum,
        "learning_rate": learning_rate, "weight_decay": weight_decay, "amp": use_amp,
        "grad_checkpointing": grad_checkpointing and device.type == "cuda",
        "max_length": max_length, "overlap": overlap,
        "max_chunks_per_function": max_chunks_per_function,
        "max_train_functions": max_train_functions,
        "max_validation_functions": max_validation_functions,
        "loss_weights": effective_loss_weights,
        "auto_pos_weight": auto_pos_weight,
        "train_class_weights": weight_stats,
        "exclude_approx_lines": exclude_approx_lines,
        "best_metric": best_metric, "best_score": best_score,
        "git_commit": git_commit,
        "history": history,
        "checkpoint": str(checkpoint_path),
        "test_split_used": False,
        "scope_note": "Validation-only training run; run src.evaluate on test.csv once configuration is frozen.",
    }
    report_path = Path(report_path)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", type=Path, default=Path("data/processed/splits/train.csv"))
    parser.add_argument("--validation", type=Path, default=Path("data/processed/splits/validation.csv"))
    parser.add_argument("--checkpoint", type=Path, default=Path("models/vulnhunter_codebert_v1.pt"))
    parser.add_argument("--report", type=Path, default=Path("reports/unified_training_report.json"))
    parser.add_argument("--model", default="microsoft/codebert-base")
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--batch-size", type=int, default=4)
    parser.add_argument("--grad-accum", type=int, default=4)
    parser.add_argument("--learning-rate", type=float, default=2e-5)
    parser.add_argument("--weight-decay", type=float, default=0.01)
    parser.add_argument("--amp", action="store_true", help="Enable CUDA mixed precision (fp16)")
    parser.add_argument("--max-length", type=int, default=512)
    parser.add_argument("--overlap", type=int, default=128)
    parser.add_argument("--max-chunks-per-function", type=int,
                        help="Optional cap on chunks per very long function (e.g. 16)")
    parser.add_argument("--no-grad-checkpointing", action="store_true",
                        help="Disable gradient checkpointing for faster training on 16GB+ GPUs")
    parser.add_argument("--log-every", type=int, default=500,
                        help="Print training progress every N batches (0 to silence)")
    parser.add_argument("--max-train-functions", type=int)
    parser.add_argument("--max-validation-functions", type=int)
    parser.add_argument("--detection-weight", type=float, default=1.0)
    parser.add_argument("--line-weight", type=float, default=1.0)
    parser.add_argument("--cwe-weight", type=float, default=1.0)
    parser.add_argument("--severity-weight", type=float, default=1.0)
    parser.add_argument("--no-auto-pos-weight", action="store_true")
    parser.add_argument("--include-approx-lines", action="store_true",
                        help="Include inserted_fix_anchor rows in line-head loss (default: excluded)")
    parser.add_argument("--best-metric", choices=["pr_auc", "f1"], default="pr_auc")
    parser.add_argument("--resume-from", type=Path)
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
        weight_decay=args.weight_decay,
        grad_accum=args.grad_accum,
        use_amp=args.amp,
        max_length=args.max_length,
        overlap=args.overlap,
        max_chunks_per_function=args.max_chunks_per_function,
        max_train_functions=args.max_train_functions,
        max_validation_functions=args.max_validation_functions,
        loss_weights={
            "detection": args.detection_weight,
            "line": args.line_weight,
            "cwe": args.cwe_weight,
            "severity": args.severity_weight,
        },
        auto_pos_weight=not args.no_auto_pos_weight,
        exclude_approx_lines=not args.include_approx_lines,
        grad_checkpointing=not args.no_grad_checkpointing,
        log_every=args.log_every,
        best_metric=args.best_metric,
        resume_from=args.resume_from,
        require_cuda=args.require_cuda,
        seed=args.seed,
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
