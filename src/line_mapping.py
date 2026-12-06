"""Map tokenizer character offsets to one-based source lines and line labels."""
from __future__ import annotations

from bisect import bisect_right
from typing import Any, Iterable


def map_offsets_to_lines(code: str, offsets: Iterable[tuple[int, int]], vulnerable_lines: Iterable[int] = ()) -> dict[str, list[int]]:
    """Map token character offsets to lines; (0,0) special tokens map to 0."""
    starts = [0]
    for index, char in enumerate(code):
        if char == "\n":
            starts.append(index + 1)
    targets = {int(line) for line in vulnerable_lines}
    token_lines: list[int] = []
    labels: list[int] = []
    for raw_start, raw_end in offsets:
        start, end = int(raw_start), int(raw_end)
        if (start, end) == (0, 0) or start < 0 or end <= start:
            line = 0
        else:
            start = min(start, max(0, len(code) - 1))
            line = bisect_right(starts, start)
        token_lines.append(line)
        labels.append(int(line != 0 and line in targets))
    return {"token_lines": token_lines, "line_labels": labels}


def tokenize_with_line_labels(code: str, tokenizer: Any, vulnerable_lines: Iterable[int] = ()) -> dict[str, Any]:
    """Tokenize without truncation and attach source-line IDs/labels to tokens.

    Requires a fast tokenizer that returns character ``offset_mapping``.
    """
    encoded = tokenizer(code, add_special_tokens=True, truncation=False, return_offsets_mapping=True)
    offsets = encoded.pop("offset_mapping")
    mapped = map_offsets_to_lines(code, offsets, vulnerable_lines)
    return {**encoded, **mapped}
