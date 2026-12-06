# CodeBERT line-to-token mapping and attention demo

`src/line_mapping.py` maps CodeBERT fast-tokenizer character offsets to 1-based source lines and creates token labels from a set of vulnerable source lines. Special tokens have line `0` and are never labeled. BigVul line numbers are pre-fix function-relative; insertion-only anchors are approximate.

`src/explain.py` averages final-layer attention heads from the CLS query and sums token weights by source line. Treat the result as an attention visualization, not a causal explanation.

Run a real CodeBERT pass with `python scripts/smoke_codebert.py`. An attention example requires requesting `output_attentions=True` from a model instantiated with eager attention, then passing the returned attention layers and tokenizer-derived `token_lines` to `attention_to_line_scores`.

Unit tests use explicit offsets and synthetic attention arrays. They verify indexing/aggregation, not explanation quality or model performance.
