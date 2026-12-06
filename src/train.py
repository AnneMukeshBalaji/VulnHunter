"""Masked multi-task losses and a small reusable PyTorch training loop."""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable

import torch
from torch import nn

DEFAULT_LOSS_WEIGHTS = {"detection": 1.0, "line": 1.0, "cwe": 1.0, "severity": 1.0}


def _masked_mean(losses: torch.Tensor, mask: torch.Tensor | None) -> torch.Tensor:
    if mask is None:
        return losses.mean() if losses.numel() else losses.new_zeros(())
    mask = mask.to(device=losses.device, dtype=losses.dtype)
    if mask.shape != losses.shape:
        mask = torch.broadcast_to(mask, losses.shape)
    denom = mask.sum()
    return (losses * mask).sum() / denom.clamp_min(1.0)


def multitask_loss(outputs: dict[str, torch.Tensor], batch: dict[str, Any],
                   weights: dict[str, float] | None = None) -> tuple[torch.Tensor, dict[str, torch.Tensor]]:
    """Compute task losses, masking missing labels and padded line positions."""
    weights = {**DEFAULT_LOSS_WEIGHTS, **(weights or {})}
    reference = outputs["detection_logits"]
    zero = reference.new_zeros(())
    parts: dict[str, torch.Tensor] = {}

    if "vulnerable" in batch:
        detection = nn.functional.binary_cross_entropy_with_logits(
            outputs["detection_logits"], batch["vulnerable"].to(reference.dtype), reduction="none")
        parts["detection"] = _masked_mean(detection, batch.get("vulnerability_mask"))
    else:
        parts["detection"] = zero

    if "line_labels" in batch:
        line_logits = outputs["line_logits"]
        labels = batch["line_labels"].to(line_logits.dtype)
        line_losses = nn.functional.binary_cross_entropy_with_logits(line_logits, labels, reduction="none")
        line_mask = batch.get("line_mask")
        if "attention_mask" in batch:
            attention = batch["attention_mask"].to(line_losses.dtype)
            line_mask = attention if line_mask is None else line_mask.to(line_losses.dtype) * attention
        parts["line"] = _masked_mean(line_losses, line_mask)
    else:
        parts["line"] = zero

    if "cwe_targets" in batch:
        cwe_logits = outputs["cwe_logits"]
        cwe_losses = nn.functional.binary_cross_entropy_with_logits(
            cwe_logits, batch["cwe_targets"].to(cwe_logits.dtype), reduction="none")
        sample_mask = batch.get("cwe_mask")
        if sample_mask is not None:
            sample_mask = sample_mask.to(cwe_losses.dtype).unsqueeze(-1)
        parts["cwe"] = _masked_mean(cwe_losses, sample_mask)
    else:
        parts["cwe"] = zero

    if "severity_targets" in batch:
        severity_logits = outputs["severity_logits"]
        labels = batch["severity_targets"].to(torch.long)
        severity_losses = nn.functional.cross_entropy(severity_logits, labels, reduction="none", ignore_index=-100)
        valid = labels.ne(-100)
        if "severity_mask" in batch:
            valid = valid & batch["severity_mask"].to(torch.bool)
        parts["severity"] = _masked_mean(severity_losses, valid)
    else:
        parts["severity"] = zero

    total = sum((parts[name] * weights[name] for name in DEFAULT_LOSS_WEIGHTS), zero)
    parts["total"] = total
    return total, parts


def train_epoch(model: nn.Module, batches: Iterable[dict[str, Any]], optimizer: torch.optim.Optimizer,
                device: str | torch.device = "cpu", loss_weights: dict[str, float] | None = None,
                grad_clip: float | None = 1.0) -> dict[str, float]:
    """Run one training epoch and return mean total/per-task losses."""
    device = torch.device(device)
    model.to(device)
    model.train()
    sums: defaultdict[str, float] = defaultdict(float)
    steps = 0
    for batch in batches:
        moved = {key: value.to(device) if isinstance(value, torch.Tensor) else value
                 for key, value in batch.items()}
        outputs = model(moved["input_ids"], moved.get("attention_mask"))
        loss, parts = multitask_loss(outputs, moved, loss_weights)
        optimizer.zero_grad(set_to_none=True)
        loss.backward()
        if grad_clip is not None:
            nn.utils.clip_grad_norm_(model.parameters(), grad_clip)
        optimizer.step()
        for name, value in parts.items():
            sums[name] += float(value.detach().cpu())
        steps += 1
    if not steps:
        raise ValueError("training batches are empty")
    return {name: value / steps for name, value in sums.items()}
