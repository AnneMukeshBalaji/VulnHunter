# Weekly status and Week 2 plan

## Recovery

After the system update, the active repository was recovered at `/home/luffy/Documents/Obsidian_Vault/Final_Year_Project/VulnHunter`, on local branch `mukesh/model-setup`. The submitted 10-slide deck and four original member task sheets remain the scope baseline. Changes are local; no push or PR is claimed. `gh` is unavailable, so remote access/collaborator status was not verified.

## Verified deliverables

- BigVul archive checksum and ZIP integrity verified; extracted and cleaned to 184,325 rows (174,754 label 0; 9,571 label 1), including 9,556 vulnerable rows with diff-derived line targets (`docs/bigvul_cleaning_report.json`). Executed `notebooks/02_bigvul_exploration.ipynb` and generated `docs/bigvul_line_label_sample.json` (100 deterministic candidates, 20 unreviewed human-review cases).
- Devign conversion wrote 27,142 shared-schema rows (14,772 label 0; 12,370 label 1). Missing CWE, severity, CVSS, and line labels remain missing.
- CodeBERT tokenization of all BigVul functions: 34,018/184,325 (18.46%) exceed 512 tokens; median 168, p90 848, p99 3,822, maximum 146,722 (`docs/token_length_report.json`). Chunking is implemented and unit tested.
- BigVul+Devign merge produced 210,918 records and seed-42 stratified 80/10/10 splits of 168,734/21,092/21,092 with zero fingerprint overlap (`docs/merged_dataset_report.json`). Executed `notebooks/04_label_imbalance.ipynb` (train-only binary weights `{0: 0.5574, 1: 4.8526}`, CWE/severity split plots).
- Verified RTX 4060 CUDA in `.venv`: `torch 2.14.1+cu132`, `torch.cuda.is_available() == True` (`NVIDIA GeForce RTX 4060 Laptop GPU`, 8,188 MiB), and `scripts/smoke_codebert.py` GPU forward pass (`[1, 18, 768]`).
- Installed missing requirements (`tree-sitter-cpp`, `matplotlib`, `datasets`), fixed C++ method-name extraction in `src/extract_functions.py` and `transformers` v5 / reservoir-sampling compatibility in `src/train_unified.py`; `compileall` and all **35 tests** (+ 6 subtests) pass (`pytest -v` and `unittest discover -s tests -v`).
- Frozen CodeBERT CLS-embedding LR/RF 5,000-per-split diagnostic baseline ran on `cuda` (`docs/baseline_5000_report.json`): Test LR F1/PR-AUC/Recall `0.472 / 0.404 / 0.750`; RF `0.162 / 0.369 / 0.097` (earlier 512-sample smoke run preserved in `docs/baseline_smoke_512_report.json`).
- Anne's 5-epoch multi-task GPU pilot (`max_train_functions=200`, `max_validation_functions=200`, `test_split_used=false`) ran on `cuda`, saving `models/anne_gpu_pilot.pt` and `docs/anne_gpu_pilot_report.json` (epoch losses decreased across all 4 heads; best validation F1 `0.222` at epoch 4; charted in `notebooks/07_training_curves.ipynb`). Diagnostic pilot only.
- Public repository C/C++ scan rerun: cloned `antirez/kilo`, `benhoyt/inih`, `rxi/lite` into `data/repos/` and extracted **1,118 functions** (`inih` 55 including 20 `.cpp`, `kilo` 36, `lite` 1,027; 0 failures) into `data/sample_functions.json`; ran `scripts/attention_demo.py`.

## In progress / blocked

- **CVEfixes v1.0.8 blocked externally:** Zenodo (`zenodo.org`) returned HTTP `403 Forbidden` ("unusual traffic from your network") and timed out from this IP, so re-downloading CVEfixes, SQLite import, C/C++ export, `notebooks/03_devign_cvefixes_exploration.ipynb`, and the three-source BigVul+Devign+CVEfixes merge remain pending.
- Full-split multi-task training (`docs/unified_training_report.json`) and fresh GitHub-clone setup verification await CVEfixes/GitHub integration.
- BigVul line labels received an assistant-side 20-example review (8/10 aligned, 2 low-confidence, 10 approximate insertion anchors); teammate/guide review of `docs/bigvul_line_label_sample.json` remains pending.
- GitHub remote access/push/PR review, license review, and Sunday guide/team demo remain external actions.

## Next steps

1. Reacquire `CVEfixes_v1.0.8.zip` once Zenodo access is available from another network/browser download, import into SQLite (`src.import_cvefixes_dump`), export C/C++ methods (`src.cvefixes_export`), run `notebooks/03_devign_cvefixes_exploration.ipynb`, and regenerate the three-source merge/splits (`src.merge_data`).
2. Run full-split multi-task training (`src.train_unified`) on the final dataset, keeping the test split untouched until model choices are frozen.
3. Review uncertain BigVul line labels (`docs/bigvul_line_label_sample.json`), CWE/severity mappings, and dataset/model licenses with the guide/team.
4. Confirm remote GitHub access, push reviewed branch changes (`mukesh/model-setup`), open PRs, and hold the team demo.
