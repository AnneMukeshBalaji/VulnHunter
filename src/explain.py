"""Attention-to-line aggregation helpers for visualization."""
from __future__ import annotations

from typing import Any, Iterable


def attention_to_line_scores(attentions: Any, token_lines: Iterable[int], sample_index: int = 0,
                             query_token_index: int = 0, attention_mask: Iterable[int] | None = None) -> dict[int, float]:
    """Average final-layer attention heads for a query token, then sum by line.

    The returned scores are visualization summaries, not causal explanations.
    ``attentions`` may be the tuple of per-layer [batch, heads, seq, seq]
    tensors returned by a Hugging Face transformer, or a single attention tensor.
    """
    import torch

    layer = attentions[-1] if isinstance(attentions, (tuple, list)) else attentions
    matrix = torch.as_tensor(layer)
    if matrix.ndim == 4:  # [batch, heads, sequence, sequence]
        matrix = matrix[sample_index]
    elif matrix.ndim == 3:  # [heads, sequence, sequence] for one sample
        if sample_index != 0:
            raise IndexError("sample_index must be 0 when attentions have no batch dimension")
    elif matrix.ndim == 2:  # one attention matrix
        matrix = matrix.unsqueeze(0)
    else:
        raise ValueError("attention layer must have 2, 3 or 4 dimensions")
    row = matrix.float().mean(dim=0)[query_token_index].detach().cpu().tolist()
    lines = list(token_lines)
    if len(lines) != len(row):
        raise ValueError(f"token_lines length {len(lines)} != attention sequence length {len(row)}")
    mask = list(attention_mask) if attention_mask is not None else [1] * len(lines)
    if len(mask) != len(lines):
        raise ValueError("attention_mask and token_lines lengths differ")
    scores: dict[int, float] = {}
    for line, score, valid in zip(lines, row, mask):
        if line > 0 and valid:
            scores[line] = scores.get(line, 0.0) + float(score)
    return dict(sorted(scores.items()))
