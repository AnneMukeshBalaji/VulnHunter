# BigVul token-length report

Measured with the fast tokenizer from `microsoft/codebert-base`, including special tokens, over all 184,325 cleaned BigVul functions. Full machine-readable output is `docs/token_length_report.json`.

- Mean: 415.21 tokens; median: 168.
- Nearest-rank p90: 848; p95: 1,399; p99: 3,822.
- Maximum observed: 146,722 tokens.
- 34,018 functions (18.46%) exceed CodeBERT's 512-token total limit; 162 are 511–512 tokens.

Long functions should use the existing 510-body-token chunks with 128-token overlap (382-token step), rather than truncation, for the proposed end-to-end pipeline. The baseline smoke script currently truncates to 512 and documents that limitation.
