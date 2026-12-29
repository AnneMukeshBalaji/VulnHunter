"""Honest multi-head evaluation for VulnHunter checkpoints.

Evaluates:
1. Function-level detection (P/R/F1/PR-AUC/ROC-AUC, confusion matrix, majority baseline,
   optional validation-only threshold tuning).
2. Line-level localization (Top-1/3/5/10, MRR, IFA, Recall@20% LOC), reported separately
   for exact ``deleted_or_replaced`` targets vs approximate ``inserted_fix_anchor`` targets,
   compared against attention-weight line ranking (LineVul-style heuristic baseline) and
   expected random ranking. Also measures line-head vs attention agreement.
3. Multi-label CWE classification (16 classes, labeled subset only; Devign masked).
4. Severity classification (4 bins, labeled subset only; Devign masked).
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import random
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

import numpy as np
import torch
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from transformers import AutoConfig, AutoModel, AutoTokenizer

from src.cwe_catalog import CWE_CLASSES, ID_TO_SEVERITY, SEVERITY_CLASSES, SEVERITY_TO_ID
from src.explain import attention_to_line_scores
from src.line_mapping import map_offsets_to_lines
from src.model import VulnHunterModel
from src.train_unified import _task_labels, _wrap_special_tokens


def _rankdata(values: list[float]) -> np.ndarray:
    order = np.argsort(values)
    ranks = np.empty(len(values), dtype=float)
    i = 0
    while i < len(values):
        j = i
        while j + 1 < len(values) and values[order[j + 1]] == values[order[i]]:
            j += 1
        avg_rank = 0.5 * (i + j) + 1.0
        for k in range(i, j + 1):
            ranks[order[k]] = avg_rank
        i = j + 1
    return ranks


def spearman_corr(a: dict[int, float], b: dict[int, float]) -> float | None:
    keys = sorted(set(a) | set(b))
    if len(keys) < 2:
        return None
    va = [a.get(k, 0.0) for k in keys]
    vb = [b.get(k, 0.0) for k in keys]
    if len(set(va)) < 2 or len(set(vb)) < 2:
        return None
    ra = _rankdata(va)
    rb = _rankdata(vb)
    ra -= ra.mean()
    rb -= rb.mean()
    denom = float(np.linalg.norm(ra) * np.linalg.norm(rb))
    return float(np.dot(ra, rb) / denom) if denom > 0 else None


def compute_line_metrics_for_function(
    scores: dict[int, float],
    true_lines: list[int],
    total_lines: int,
    ks: tuple[int, ...] = (1, 3, 5, 10),
) -> dict[str, Any] | None:
    """Compute ranking localization metrics for a single vulnerable function."""
    valid_true = {ln for ln in true_lines if 1 <= ln <= max(total_lines, 1)}
    if not valid_true or total_lines < 1:
        return None
    # Rank all lines 1..total_lines descending by score (tie-break deterministically by line number).
    ranked = sorted(range(1, total_lines + 1), key=lambda ln: (-scores.get(ln, 0.0), ln))
    first_hit_rank = next((idx + 1 for idx, ln in enumerate(ranked) if ln in valid_true), total_lines)
    top_hits = {f"top{k}": float(any(ln in valid_true for ln in ranked[:k])) for k in ks}
    effort_budget = max(1, math.ceil(0.20 * total_lines))
    recall_20 = sum(1 for ln in ranked[:effort_budget] if ln in valid_true) / len(valid_true)
    # Random expectation without replacement for hitting >=1 true line in top k.
    n = total_lines
    m = len(valid_true)
    rand_top = {}
    for k in ks:
        kk = min(k, n)
        if n - m < kk:
            p_hit = 1.0
        else:
            p_miss = math.comb(n - m, kk) / math.comb(n, kk)
            p_hit = 1.0 - p_miss
        rand_top[f"top{k}"] = p_hit
    return {
        **top_hits,
        "mrr": 1.0 / first_hit_rank,
        "ifa": float(first_hit_rank - 1),
        "recall_at_20pct_loc": float(recall_20),
        "total_lines": total_lines,
        "true_line_count": len(valid_true),
        "random_expected": {**rand_top, "recall_at_20pct_loc": min(1.0, effort_budget / n)},
    }


def _aggregate_line_metrics(items: list[dict[str, Any]], ks: tuple[int, ...] = (1, 3, 5, 10)) -> dict[str, Any]:
    if not items:
        return {"function_count": 0}
    n = len(items)
    out: dict[str, Any] = {"function_count": n}
    for k in ks:
        out[f"top{k}_accuracy"] = round(sum(x[f"top{k}"] for x in items) / n, 4)
    out["mrr"] = round(sum(x["mrr"] for x in items) / n, 4)
    out["mean_ifa"] = round(sum(x["ifa"] for x in items) / n, 4)
    out["median_ifa"] = round(float(np.median([x["ifa"] for x in items])), 4)
    out["recall_at_20pct_loc"] = round(sum(x["recall_at_20pct_loc"] for x in items) / n, 4)
    out["random_baseline"] = {
        **{f"top{k}_accuracy": round(sum(x["random_expected"][f"top{k}"] for x in items) / n, 4) for k in ks},
        "recall_at_20pct_loc": round(sum(x["random_expected"]["recall_at_20pct_loc"] for x in items) / n, 4),
    }
    return out


def tune_threshold(y_true: list[int], y_prob: list[float]) -> tuple[float, float]:
    """Select the F1-maximizing threshold on validation predictions only."""
    best_t, best_f1 = 0.5, -1.0
    yt = np.asarray(y_true, dtype=int)
    yp = np.asarray(y_prob, dtype=float)
    for t in np.linspace(0.05, 0.95, 91):
        preds = (yp >= t).astype(int)
        score = float(f1_score(yt, preds, zero_division=0))
        if score > best_f1:
            best_f1 = score
            best_t = float(round(t, 3))
    return best_t, best_f1


def compute_detection_metrics(y_true: list[int], y_prob: list[float], threshold: float = 0.5) -> dict[str, Any]:
    yt = np.asarray(y_true, dtype=int)
    yp = np.asarray(y_prob, dtype=float)
    pred = (yp >= threshold).astype(int)
    prevalence = float(yt.mean()) if len(yt) else 0.0
    both_classes = len(np.unique(yt)) > 1
    return {
        "function_count": int(len(yt)),
        "positive_count": int(yt.sum()),
        "negative_count": int(len(yt) - yt.sum()),
        "prevalence": round(prevalence, 4),
        "threshold": float(threshold),
        "accuracy": round(float(accuracy_score(yt, pred)), 4),
        "precision": round(float(precision_score(yt, pred, zero_division=0)), 4),
        "recall": round(float(recall_score(yt, pred, zero_division=0)), 4),
        "f1": round(float(f1_score(yt, pred, zero_division=0)), 4),
        "pr_auc": round(float(average_precision_score(yt, yp)), 4) if both_classes else None,
        "roc_auc": round(float(roc_auc_score(yt, yp)), 4) if both_classes else None,
        "confusion_matrix": confusion_matrix(yt, pred, labels=[0, 1]).tolist(),
        "majority_all_zero_baseline": {
            "accuracy": round(1.0 - prevalence, 4),
            "precision": 0.0,
            "recall": 0.0,
            "f1": 0.0,
            "pr_auc_random_baseline": round(prevalence, 4),
        },
    }


def _sample_rows(csv_path: Path, max_functions: int | None, seed: int) -> list[dict[str, str]]:
    csv.field_size_limit(2**31 - 1)
    with csv_path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if max_functions is None:
            return [r for r in reader if (r.get("function_code") or "").strip() and r.get("vulnerable") in {"0", "1"}]
        rng = random.Random(seed)
        reservoir: list[dict[str, str]] = []
        seen = 0
        for row in reader:
            if not (row.get("function_code") or "").strip() or row.get("vulnerable") not in {"0", "1"}:
                continue
            seen += 1
            if len(reservoir) < max_functions:
                reservoir.append(row)
            else:
                slot = rng.randrange(seen)
                if slot < max_functions:
                    reservoir[slot] = row
        return reservoir


def load_checkpoint(
    checkpoint_path: str | Path,
    device: torch.device,
    for_attention: bool = False,
    fallback_model: str = "microsoft/codebert-base",
) -> tuple[VulnHunterModel, Any, dict[str, Any]]:
    """Instantiate VulnHunterModel from config (no redundant base-weight download) and load weights."""
    payload = torch.load(checkpoint_path, map_location=device, weights_only=True)
    metadata = payload.get("metadata", {}) if isinstance(payload, dict) else {}
    state_dict = payload["state_dict"] if isinstance(payload, dict) and "state_dict" in payload else payload
    model_name = metadata.get("model_name", fallback_model)
    config = AutoConfig.from_pretrained(model_name)
    if for_attention:
        config._attn_implementation = "eager"
        encoder = AutoModel.from_config(config, attn_implementation="eager")
    else:
        encoder = AutoModel.from_config(config)
    num_cwe = len(metadata.get("cwe_classes", CWE_CLASSES))
    num_sev = len(metadata.get("severity_classes", SEVERITY_CLASSES))
    model = VulnHunterModel(encoder, num_cwe=num_cwe, num_severity=num_sev)
    model.load_state_dict(state_dict, strict=True)
    model.to(device).eval()
    tokenizer = AutoTokenizer.from_pretrained(model_name, use_fast=True)
    return model, tokenizer, metadata


@torch.no_grad()
def evaluate_split(
    model: VulnHunterModel,
    tokenizer: Any,
    csv_path: Path,
    device: torch.device,
    max_length: int = 512,
    overlap: int = 128,
    max_functions: int | None = None,
    seed: int = 42,
    compute_attention_baseline: bool = True,
    max_chunks_per_function: int = 16,
) -> dict[str, Any]:
    rows = _sample_rows(csv_path, max_functions, seed)
    body_length = max_length - tokenizer.num_special_tokens_to_add(pair=False)
    step = body_length - overlap

    y_true: list[int] = []
    y_prob: list[float] = []
    exact_line_head: list[dict[str, Any]] = []
    exact_attn: list[dict[str, Any]] = []
    approx_line_head: list[dict[str, Any]] = []
    approx_attn: list[dict[str, Any]] = []
    align_corrs: list[float] = []
    align_top3_overlap: list[float] = []

    cwe_true: list[list[float]] = []
    cwe_prob: list[list[float]] = []
    sev_true: list[int] = []
    sev_pred: list[int] = []
    chunks_evaluated = 0
    truncated_functions = 0

    for row in rows:
        code = (row.get("function_code") or "").strip()
        cwe_targets, vulnerable, severity_target, _line_sup, vuln_lines = _task_labels(row)
        line_method = (row.get("line_label_method") or "").strip().lower()
        total_lines = max(len(code.splitlines()), 1)
        encoded = tokenizer(code, add_special_tokens=False, truncation=False, return_offsets_mapping=True)
        body_ids = encoded["input_ids"]
        offsets = encoded["offset_mapping"]
        starts = list(range(0, max(len(body_ids), 1), step))
        if len(starts) > max_chunks_per_function:
            starts = starts[:max_chunks_per_function]
            truncated_functions += 1

        max_det_prob = 0.0
        best_sev_logits: list[float] | None = None
        cwe_max_probs = [0.0] * len(CWE_CLASSES)
        line_scores: dict[int, float] = {}
        attn_scores: dict[int, float] = {}
        need_attn = bool(compute_attention_baseline and vulnerable == 1.0 and vuln_lines)

        for start in starts:
            end = min(start + body_length, len(body_ids))
            ids = _wrap_special_tokens(tokenizer, body_ids[start:end])
            chunk_offsets = [(0, 0)] + list(offsets[start:end]) + [(0, 0)]
            token_lines = map_offsets_to_lines(code, chunk_offsets, ())["token_lines"]
            input_tensor = torch.tensor([ids], dtype=torch.long, device=device)
            mask_tensor = torch.ones_like(input_tensor)
            out = model(input_tensor, mask_tensor, output_attentions=need_attn)
            chunks_evaluated += 1
            prob = float(torch.sigmoid(out["detection_logits"][0]).cpu())
            if prob >= max_det_prob:
                max_det_prob = prob
                best_sev_logits = out["severity_logits"][0].float().cpu().tolist()
            chunk_cwe = torch.sigmoid(out["cwe_logits"][0]).float().cpu().tolist()
            for i, p in enumerate(chunk_cwe):
                if p > cwe_max_probs[i]:
                    cwe_max_probs[i] = p
            if vulnerable == 1.0 and vuln_lines:
                tok_probs = torch.sigmoid(out["line_logits"][0]).float().cpu().tolist()
                for ln, score in zip(token_lines, tok_probs):
                    if ln > 0 and score > line_scores.get(ln, 0.0):
                        line_scores[ln] = score
                if need_attn and out.get("attentions"):
                    chunk_attn = attention_to_line_scores(out["attentions"], token_lines, attention_mask=[1] * len(token_lines))
                    for ln, score in chunk_attn.items():
                        if score > attn_scores.get(ln, 0.0):
                            attn_scores[ln] = score
            if end >= len(body_ids):
                break

        y_true.append(int(vulnerable))
        y_prob.append(max_det_prob)
        if any(cwe_targets):
            cwe_true.append(cwe_targets)
            cwe_prob.append(cwe_max_probs)
        if severity_target >= 0 and best_sev_logits is not None:
            sev_true.append(severity_target)
            sev_pred.append(int(np.argmax(best_sev_logits)))

        if vulnerable == 1.0 and vuln_lines:
            lh_m = compute_line_metrics_for_function(line_scores, vuln_lines, total_lines)
            if lh_m is not None:
                if line_method == "deleted_or_replaced":
                    exact_line_head.append(lh_m)
                elif line_method == "inserted_fix_anchor":
                    approx_line_head.append(lh_m)
            if need_attn and attn_scores:
                at_m = compute_line_metrics_for_function(attn_scores, vuln_lines, total_lines)
                if at_m is not None:
                    if line_method == "deleted_or_replaced":
                        exact_attn.append(at_m)
                    elif line_method == "inserted_fix_anchor":
                        approx_attn.append(at_m)
                corr = spearman_corr(line_scores, attn_scores)
                if corr is not None:
                    align_corrs.append(corr)
                top_lh = set(sorted(line_scores, key=lambda k: (-line_scores[k], k))[:3])
                top_at = set(sorted(attn_scores, key=lambda k: (-attn_scores[k], k))[:3])
                if top_lh or top_at:
                    align_top3_overlap.append(len(top_lh & top_at) / max(len(top_lh | top_at), 1))

    # CWE metrics (labeled rows only)
    cwe_report: dict[str, Any] = {"sample_count": len(cwe_true)}
    if cwe_true:
        ct = np.asarray(cwe_true, dtype=int)
        cp = np.asarray(cwe_prob, dtype=float)
        cpred = (cp >= 0.5).astype(int)
        top1 = sum(1 for t, p in zip(ct, cp) if t[int(np.argmax(p))] == 1) / len(ct)
        top3 = sum(1 for t, p in zip(ct, cp) if any(t[i] == 1 for i in np.argsort(p)[-3:])) / len(ct)
        per_class = {}
        for i, name in enumerate(CWE_CLASSES):
            support = int(ct[:, i].sum())
            per_class[name] = {
                "support": support,
                "precision": round(float(precision_score(ct[:, i], cpred[:, i], zero_division=0)), 4),
                "recall": round(float(recall_score(ct[:, i], cpred[:, i], zero_division=0)), 4),
                "f1": round(float(f1_score(ct[:, i], cpred[:, i], zero_division=0)), 4),
            }
        cwe_report.update({
            "micro_f1": round(float(f1_score(ct, cpred, average="micro", zero_division=0)), 4),
            "macro_f1": round(float(f1_score(ct, cpred, average="macro", zero_division=0)), 4),
            "weighted_f1": round(float(f1_score(ct, cpred, average="weighted", zero_division=0)), 4),
            "top1_accuracy": round(top1, 4),
            "top3_accuracy": round(top3, 4),
            "per_class": per_class,
        })

    # Severity metrics (labeled rows only)
    sev_report: dict[str, Any] = {"sample_count": len(sev_true)}
    if sev_true:
        labels_idx = list(range(len(SEVERITY_CLASSES)))
        st = np.asarray(sev_true, dtype=int)
        sp = np.asarray(sev_pred, dtype=int)
        sev_report.update({
            "accuracy": round(float(accuracy_score(st, sp)), 4),
            "macro_f1": round(float(f1_score(st, sp, average="macro", zero_division=0)), 4),
            "weighted_f1": round(float(f1_score(st, sp, average="weighted", zero_division=0)), 4),
            "labels": list(SEVERITY_CLASSES),
            "confusion_matrix": confusion_matrix(st, sp, labels=labels_idx).tolist(),
            "per_class_support": {ID_TO_SEVERITY[i]: int((st == i).sum()) for i in labels_idx},
        })

    return {
        "split_csv": str(csv_path),
        "functions_evaluated": len(rows),
        "chunks_evaluated": chunks_evaluated,
        "truncated_functions_over_max_chunks": truncated_functions,
        "y_true": y_true,
        "y_prob": y_prob,
        "localization": {
            "exact_deleted_or_replaced": {
                "line_head": _aggregate_line_metrics(exact_line_head),
                "attention_baseline": _aggregate_line_metrics(exact_attn),
            },
            "approximate_inserted_fix_anchor": {
                "note": "Approximate anchors only — excluded from exact localization claims.",
                "line_head": _aggregate_line_metrics(approx_line_head),
                "attention_baseline": _aggregate_line_metrics(approx_attn),
            },
            "line_head_vs_attention_alignment": {
                "pairs_compared": len(align_corrs),
                "mean_spearman": round(float(np.mean(align_corrs)), 4) if align_corrs else None,
                "mean_top3_jaccard": round(float(np.mean(align_top3_overlap)), 4) if align_top3_overlap else None,
                "caveat": "Attention weights are heuristic visualizations, not causal explanations (see arXiv:2510.11202v1).",
            },
        },
        "cwe": cwe_report,
        "severity": sev_report,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkpoint", type=Path, required=True)
    parser.add_argument("--split", type=Path, required=True, help="CSV split to evaluate")
    parser.add_argument("--tune-val", type=Path, help="Optional validation CSV to tune detection threshold before scoring --split")
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--max-length", type=int, default=512)
    parser.add_argument("--overlap", type=int, default=128)
    parser.add_argument("--max-functions", type=int)
    parser.add_argument("--max-chunks-per-function", type=int, default=16)
    parser.add_argument("--no-attention-baseline", action="store_true")
    parser.add_argument("--baseline-json", type=Path)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--output", type=Path, default=Path("reports/evaluation_report.json"))
    args = parser.parse_args()

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    model, tokenizer, metadata = load_checkpoint(
        args.checkpoint, device=device, for_attention=not args.no_attention_baseline
    )

    threshold = args.threshold
    tuned_info: dict[str, Any] | None = None
    if args.tune_val is not None:
        val_raw = evaluate_split(
            model, tokenizer, args.tune_val, device,
            max_length=args.max_length, overlap=args.overlap,
            max_functions=args.max_functions, seed=args.seed,
            compute_attention_baseline=False,
            max_chunks_per_function=args.max_chunks_per_function,
        )
        threshold, best_val_f1 = tune_threshold(val_raw["y_true"], val_raw["y_prob"])
        tuned_info = {
            "tuned_on": str(args.tune_val),
            "selected_threshold": threshold,
            "val_f1_at_threshold": round(best_val_f1, 4),
        }

    eval_raw = evaluate_split(
        model, tokenizer, args.split, device,
        max_length=args.max_length, overlap=args.overlap,
        max_functions=args.max_functions, seed=args.seed,
        compute_attention_baseline=not args.no_attention_baseline,
        max_chunks_per_function=args.max_chunks_per_function,
    )
    report: dict[str, Any] = {
        "checkpoint": str(args.checkpoint),
        "checkpoint_metadata": metadata,
        "device": str(device),
        "split_csv": eval_raw["split_csv"],
        "sampled_subset": args.max_functions is not None,
        "max_functions": args.max_functions,
        "functions_evaluated": eval_raw["functions_evaluated"],
        "chunks_evaluated": eval_raw["chunks_evaluated"],
        "truncated_functions_over_max_chunks": eval_raw["truncated_functions_over_max_chunks"],
        "threshold_tuning": tuned_info,
        "detection": compute_detection_metrics(eval_raw["y_true"], eval_raw["y_prob"], threshold),
        "localization": eval_raw["localization"],
        "cwe": eval_raw["cwe"],
        "severity": eval_raw["severity"],
    }
    if args.baseline_json is not None and args.baseline_json.exists():
        base = json.loads(args.baseline_json.read_text(encoding="utf-8"))
        report["reference_baseline"] = {
            "source_file": str(args.baseline_json),
            "sampled_subset": base.get("sampled_subset"),
            "max_examples_per_split": base.get("max_examples_per_split"),
            "test_metrics": base.get("test_metrics"),
            "validation_metrics": base.get("validation_metrics"),
        }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
