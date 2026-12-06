# Class imbalance analysis

## Observed label distributions

| Dataset | Label 0 | Label 1 | Positive share |
|---|---:|---:|---:|
| BigVul raw | 177,736 | 10,900 | 5.78% |
| BigVul cleaned | 174,754 | 9,571 | 5.19% |
| Devign raw | 14,858 | 12,460 | 45.58% |
| Devign cleaned | 14,772 | 12,370 | 45.58% |
| BigVul + Devign merged/deduplicated | 189,185 | 21,733 | 10.30% |

Merged output has 210,918 functions after 177 repeated normalized functions were merged and 186 conflicting-label functions removed. Deterministic seed-42 stratified splits preserve the combined class ratio approximately: train 151,348/17,386; validation 18,918/2,174; test 18,919/2,173 (label 0/1). See `docs/merged_dataset_report.json` for source counts and zero fingerprint overlap.

## CWE and severity coverage

`notebooks/04_label_imbalance.ipynb` was executed on the current two-source splits (`train`: 168,734; `validation`: 21,092; `test`: 21,092). Observed training-only binary counts are `{0: 151,348, 1: 17,386}` (train-only inverse-frequency weights `{0: 0.5574, 1: 4.8526}`). CWE-labeled row counts are `train`: 118,760, `validation`: 14,893, `test`: 14,755. Severity counts (train / validation / test): Low 10,838 / 1,336 / 1,349; Medium 80,808 / 10,093 / 10,068; High 34,967 / 4,350 / 4,341; Critical 8,357 / 1,106 / 1,036; missing severity rows: 33,764 / 4,207 / 4,298. CVEfixes is blocked on Zenodo (`403 Forbidden`/timeout), so three-source CWE/severity counts remain pending. Missing labels remain excluded rather than imputed.

## Recommendation

Use class weights or a weighted sampler only on the training split; preserve natural validation/test distributions. For a single-label task, use `w_c = N / (K * n_c)` from training counts. For each multi-label CWE class, use `pos_weight_c = n_negative_c / n_positive_c`, computed only among rows with CWE labels; for severity use the single-label formula over rows with known severity. Cap or smooth extreme weights after inspecting the training-only counts. Report per-class precision/recall/F1, PR-AUC, and confusion matrices, not accuracy alone. Keep source-specific evaluation because BigVul and Devign have different label priors and coverage. For CWE/severity/line tasks, report target availability separately and mask missing labels; do not invent labels for Devign.

No full-model performance claim follows from these distributions. The 5,000-example-per-split frozen baseline (`docs/baseline_5000_report.json`) and 200-function multi-task GPU pilot (`docs/anne_gpu_pilot_report.json`) are diagnostic references; full unified-split model training and held-out test evaluation remain pending.
