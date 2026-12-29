"""Shared CodeBERT encoder with detection, line, CWE and severity heads."""
from __future__ import annotations

from typing import Any

import torch
from torch import nn


class VulnHunterModel(nn.Module):
    """Multi-task heads over a supplied transformer encoder.

    Pass an encoder such as ``RobertaModel.from_pretrained('microsoft/codebert-base')``.
    Each row in the batch represents one 512-token chunk. Function-level max
    aggregation across chunks is performed by the dataset/evaluation layer.
    """

    def __init__(self, encoder: nn.Module, num_cwe: int = 16, num_severity: int = 4, dropout: float = 0.1):
        super().__init__()
        self.encoder = encoder
        hidden_size = getattr(getattr(encoder, "config", None), "hidden_size", None)
        if hidden_size is None:
            raise ValueError("encoder.config.hidden_size is required")
        self.dropout = nn.Dropout(dropout)
        self.detection_head = nn.Linear(hidden_size, 1)
        self.line_head = nn.Linear(hidden_size, 1)
        self.cwe_head = nn.Linear(hidden_size, num_cwe)
        self.severity_head = nn.Linear(hidden_size, num_severity)

    def forward(self, input_ids: torch.Tensor, attention_mask: torch.Tensor | None = None,
                output_attentions: bool = False) -> dict[str, Any]:
        encoded = self.encoder(input_ids=input_ids, attention_mask=attention_mask,
                               output_attentions=output_attentions, return_dict=True)
        hidden = encoded.last_hidden_state
        pooled = self.dropout(hidden[:, 0])
        token_hidden = self.dropout(hidden)
        result: dict[str, Any] = {
            "detection_logits": self.detection_head(pooled).squeeze(-1),
            "line_logits": self.line_head(token_hidden).squeeze(-1),
            "cwe_logits": self.cwe_head(pooled),
            "severity_logits": self.severity_head(pooled),
        }
        if output_attentions:
            result["attentions"] = getattr(encoded, "attentions", None)
        return result
