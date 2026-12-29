"""Masked multi-task losses and a small reusable PyTorch training loop."""
from __future__ import annotations

import time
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
                   weights: dict[str, float] | None = None,
                   detection_pos_weight: float | torch.Tensor | None = None,
                   line_pos_weight: float | torch.Tensor | None = None,
                   cwe_pos_weight: torch.Tensor | None = None,
                   severity_weights: torch.Tensor | None = None) -> tuple[torch.Tensor, dict[str, torch.Tensor]]:
    """Compute task losses, masking missing labels and padded line positions.

    Optional positive/class weights counteract severe class imbalance (computed
    strictly from the training split — never from validation or test splits).
    """
    weights = {**DEFAULT_LOSS_WEIGHTS, **(weights or {})}
    reference = outputs["detection_logits"]
    zero = reference.new_zeros(())
    parts: dict[str, torch.Tensor] = {}

    def _as_tensor(val: float | torch.Tensor | None, dtype: torch.dtype, device: torch.device) -> torch.Tensor | None:
        if val is None:
            return None
        return val.to(device=device, dtype=dtype) if isinstance(val, torch.Tensor) else torch.tensor(float(val), dtype=dtype, device=device)

    if "vulnerable" in batch:
        det_pw = _as_tensor(detection_pos_weight, reference.dtype, reference.device)
        detection = nn.functional.binary_cross_entropy_with_logits(
            outputs["detection_logits"], batch["vulnerable"].to(reference.dtype),
            pos_weight=det_pw, reduction="none")
        parts["detection"] = _masked_mean(detection, batch.get("vulnerability_mask"))
    else:
        parts["detection"] = zero

    if "line_labels" in batch:
        line_logits = outputs["line_logits"]
        labels = batch["line_labels"].to(line_logits.dtype)
        line_pw = _as_tensor(line_pos_weight, line_logits.dtype, line_logits.device)
        line_losses = nn.functional.binary_cross_entropy_with_logits(
            line_logits, labels, pos_weight=line_pw, reduction="none")
        line_mask = batch.get("line_mask")
        if "attention_mask" in batch:
            attention = batch["attention_mask"].to(line_losses.dtype)
            line_mask = attention if line_mask is None else line_mask.to(line_losses.dtype) * attention
        parts["line"] = _masked_mean(line_losses, line_mask)
    else:
        parts["line"] = zero

    if "cwe_targets" in batch:
        cwe_logits = outputs["cwe_logits"]
        cwe_pw = cwe_pos_weight.to(device=cwe_logits.device, dtype=cwe_logits.dtype) if cwe_pos_weight is not None else None
        cwe_losses = nn.functional.binary_cross_entropy_with_logits(
            cwe_logits, batch["cwe_targets"].to(cwe_logits.dtype),
            pos_weight=cwe_pw, reduction="none")
        sample_mask = batch.get("cwe_mask")
        if sample_mask is not None:
            sample_mask = sample_mask.to(cwe_losses.dtype).unsqueeze(-1)
        parts["cwe"] = _masked_mean(cwe_losses, sample_mask)
    else:
        parts["cwe"] = zero

    if "severity_targets" in batch:
        severity_logits = outputs["severity_logits"]
        labels = batch["severity_targets"].to(torch.long)
        sev_w = severity_weights.to(device=severity_logits.device, dtype=severity_logits.dtype) if severity_weights is not None else None
        severity_losses = nn.functional.cross_entropy(
            severity_logits, labels, weight=sev_w, reduction="none", ignore_index=-100)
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
                grad_clip: float | None = 1.0, grad_accum: int = 1,
                use_amp: bool = False, scheduler: Any = None,
                detection_pos_weight: float | torch.Tensor | None = None,
                line_pos_weight: float | torch.Tensor | None = None,
                cwe_pos_weight: torch.Tensor | None = None,
                severity_weights: torch.Tensor | None = None,
                log_every: int = 0) -> dict[str, float]:
    """Run one training epoch and return mean total/per-task losses."""
    if grad_accum < 1:
        raise ValueError("grad_accum must be >= 1")
    device = torch.device(device)
    model.to(device)
    model.train()
    amp_enabled = bool(use_amp and device.type == "cuda")
    scaler = torch.amp.GradScaler("cuda", enabled=amp_enabled) if amp_enabled else None
    sums: defaultdict[str, float] = defaultdict(float)
    steps = 0
    started = time.monotonic()
    optimizer.zero_grad(set_to_none=True)
    for batch in batches:
        moved = {key: value.to(device) if isinstance(value, torch.Tensor) else value
                 for key, value in batch.items()}
        with torch.amp.autocast("cuda", enabled=amp_enabled):
            outputs = model(moved["input_ids"], moved.get("attention_mask"))
            loss, parts = multitask_loss(
                outputs, moved, loss_weights,
                detection_pos_weight=detection_pos_weight,
                line_pos_weight=line_pos_weight,
                cwe_pos_weight=cwe_pos_weight,
                severity_weights=severity_weights,
            )
            scaled_loss = loss / grad_accum
        if scaler is not None:
            scaler.scale(scaled_loss).backward()
        else:
            scaled_loss.backward()
        steps += 1
        if steps % grad_accum == 0:
            if scaler is not None:
                scaler.unscale_(optimizer)
            if grad_clip is not None:
                nn.utils.clip_grad_norm_(model.parameters(), grad_clip)
            if scaler is not None:
                scaler.step(optimizer)
                scaler.update()
            else:
                optimizer.step()
            optimizer.zero_grad(set_to_none=True)
            if scheduler is not None:
                scheduler.step()
        for name, value in parts.items():
            sums[name] += float(value.detach().cpu())
        if log_every > 0 and steps % log_every == 0:
            elapsed = time.monotonic() - started
            rate = steps / max(elapsed, 1e-6)
            print(
                f"[train] step={steps} elapsed={elapsed:.1f}s ({rate:.2f} batch/s) "
                f"total={sums['total']/steps:.4f} det={sums['detection']/steps:.4f} "
                f"line={sums['line']/steps:.4f} cwe={sums['cwe']/steps:.4f} sev={sums['severity']/steps:.4f}",
                flush=True,
            )
    if not steps:
        raise ValueError("training batches are empty")
    if steps % grad_accum != 0:
        if scaler is not None:
            scaler.unscale_(optimizer)
        if grad_clip is not None:
            nn.utils.clip_grad_norm_(model.parameters(), grad_clip)
        if scaler is not None:
            scaler.step(optimizer)
            scaler.update()
        else:
            optimizer.step()
        optimizer.zero_grad(set_to_none=True)
        if scheduler is not None:
            scheduler.step()
    return {name: value / steps for name, value in sums.items()}
