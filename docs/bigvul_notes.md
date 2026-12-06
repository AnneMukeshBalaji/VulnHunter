# BigVul exploration and cleaning note

The input `data/raw/MSR_data_cleaned.csv` was extracted from the verified archive. Exact preprocessing counts are in `docs/bigvul_cleaning_report.json`; raw and processed datasets are ignored by Git.

## Latest cleaning run

The input had 188,636 rows: 185,997 `C`, 2,636 `CPP`, and 3 `C++`. Raw labels were 177,736 non-vulnerable and 10,900 vulnerable. After normalized-function deduplication and excluding conflicting labels, the cleaner wrote 184,325 rows: 174,754 label 0 and 9,571 label 1. It records 9,556 vulnerable rows with derived line targets: 7,270 deleted/replaced pre-fix lines and 2,286 approximate insertion anchors; 15 vulnerable rows were unchanged by the selected before/after comparison.

## CodeBERT token lengths

The fast CodeBERT tokenizer measured all cleaned functions (including special tokens): mean 415.21, median 168, p90 848, p95 1,399, p99 3,822, maximum 146,722. 34,018 (18.46%) exceed 512 tokens. See `docs/token_length_report.json`; long functions must be chunked for the end-to-end path.

## Line-label limitations and spot-check

Severity bins map positive source `Score` values to project categories: `(0,4)` Low, `[4,7)` Medium, `[7,9)` High, `[9,10]` Critical. Zero, missing, and out-of-range values remain unlabeled. These are not asserted canonical CVSS labels without score-version confirmation.

A reviewer-side diagnostic examined 10 deletion/replacement and 10 insertion-only examples; 8/10 deletion/replacement samples visually aligned, while 2 function-boundary cases were low-confidence. All 10 insertion anchors were approximate (not exact vulnerable lines). See `docs/bigvul_line_label_audit.md`. This is not a teammate/guide sign-off or a ground-truth accuracy estimate.

## Remaining

A full frozen-embedding baseline has not completed. The unified split is generated and verified separately in `docs/merged_dataset_report.json`.
