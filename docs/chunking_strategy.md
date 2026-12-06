# Chunking strategy

The submitted proposal requires long functions to fit CodeBERT's 512-token input limit. `src/chunking.py` uses 512 total tokens per chunk, including `<s>` and `</s>`, leaving 510 code tokens; chunks overlap by 128 tokens, so each new chunk advances 382 code tokens. The helper returns half-open offsets into the function token sequence for localization mapping.

For function-level detection, `aggregate_chunk_scores` uses maximum chunk score so high-risk code is not diluted by unrelated safe code. This is a design choice, not a measured calibration result.

Unit tests verify short, exact-limit, long/overlap, invalid-stride and max-score behavior with a deterministic tokenizer. A real CodeBERT tokenizer/model CPU forward pass also ran. The OS now detects the RTX 4060, but no PyTorch CUDA probe or GPU pass has been executed. The line-mapping helper uses tokenizer character offsets; actual localization quality remains unmeasured.
