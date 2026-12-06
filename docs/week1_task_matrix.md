# Week 1 task matrix — artifact status and remaining actions

**Scope:** 7 daily deliverables in each of 4 member sheets = 28 day-level tasks. The submitted PPT remains authoritative. This matrix distinguishes written artifacts from executed/externally completed work.

**Run status:** Execution flow completed for all locally runnable phases on the current tree (`torch 2.14.1+cu132`, `cuda: True` on RTX 4060; **35 tests** + 6 subtests passing). **External blocker:** `zenodo.org` returned HTTP `403 Forbidden`/timeout for this IP, blocking CVEfixes v1.0.8 re-download and the three-source merge. Remote GitHub push/PR and human/guide reviews also remain external.

| Member | Day | Deliverable / evidence | Status |
|---|---:|---|---|
| Anne | 1 | `notebooks/01_codebert_setup.ipynb`, `scripts/smoke_codebert.py`, `src/chunking.py`. | **Verified locally:** RTX 4060 CUDA (`torch 2.14.1+cu132`) and GPU CodeBERT `[1, 18, 768]` pass; push/PR remains external. |
| Anne | 2 | Chunking tests and `docs/chunking_strategy.md`. | **Verified:** `tests/test_chunking.py` passes (5/5). |
| Anne | 3 | `src/model.py`, model-head unit tests. | **Verified:** `tests/test_model_train.py` passes (3/3). |
| Anne | 4 | `src/train.py`, `src/train_unified.py`, 5-epoch multi-task GPU pilot curves. | **Verified:** All 4 head losses decreased in 5-epoch pilot; charted in `notebooks/07_training_curves.ipynb`. |
| Anne | 5 | `src/line_mapping.py`, `src/explain.py`, `scripts/attention_demo.py`. | **Verified:** `tests/test_line_mapping.py` passes (2/2) and `attention_demo.py` ran. |
| Anne | 6 | `src/train_unified.py`, `models/anne_gpu_pilot.pt`, `docs/anne_gpu_pilot_report.json`. | **Verified (pilot):** Capped 200/200 5-epoch RTX 4060 run completed (`cuda_available: true`, best val F1 `0.222`, `test_split_used: false`). Full-split training awaits CVEfixes. |
| Anne | 7 | `docs/model_design.md`, `docs/anne_mukesh_status.md`, `docs/week2_plan.md`, `docs/team_demo_script.md`. | Docs updated with pilot evidence; live demo and guide/team review remain external. |
| Siva | 1 | `docs/bigvul_notes.md`, `notebooks/02_bigvul_exploration.ipynb`. | **Verified:** Exploration notebook executed and saved with outputs and CWE/class plots. |
| Siva | 2 | `src/bigvul_prepare.py`, `docs/token_length_report.json`. | **Verified:** 184,325 rows cleaned; token-length report and tests pass. |
| Siva | 3 | `src/line_labels.py`, `docs/bigvul_line_label_sample.json`, `docs/bigvul_line_label_audit.md`. | **Generated locally:** 100 candidates (75 deleted/replaced, 25 insertion anchors) + 20 review entries saved; independent teammate/guide review remains external. |
| Siva | 4 | `docs/bigvul_cleaning_report.json` coverage and failure reasons. | **Verified:** 9,556/9,571 vulnerable rows with line labels; 15 unchanged. |
| Siva | 5 | `src/merge_data.py`, `data/processed/splits/`, `docs/merged_dataset_report.json`. | **Verified (2-source):** 210,918 rows (`168,734 / 21,092 / 21,092`), 0 fingerprint overlap; 3-source merge blocked pending CVEfixes. |
| Siva | 6 | `src/frozen_baseline.py`, `docs/baseline_5000_report.json`. | **Verified:** 5,000-per-split run on `cuda` (Test LR F1 `0.472` / PR-AUC `0.404`; RF F1 `0.162` / PR-AUC `0.369`). |
| Siva | 7 | `docs/bigvul_baseline_report.md`. | **Updated** with 5,000-per-split results; Sunday presentation remains external. |
| Jada | 1 | `docs/devign_cvefixes_notes.md`, `notebooks/03_devign_cvefixes_exploration.ipynb`. | Devign verified; CVEfixes notebook execution blocked pending CVEfixes archive. |
| Jada | 2 | `src/import_cvefixes_dump.py`, `src/cvefixes_export.py`. | Unit tests pass; **blocked externally** (`zenodo.org` HTTP `403 Forbidden`/timeout on this IP). |
| Jada | 3 | `docs/label_scheme.md`. | Draft CWE/severity mapping documented; team/guide confirmation remains external. |
| Jada | 4 | `src/devign_prepare.py`, `data/processed/devign.csv`. | **Verified:** 27,142 rows; missing CWE/severity/CVSS/line fields kept blank. |
| Jada | 5 | `src/merge_data.py`, shared output and splits. | Two-source merge verified; three-source BigVul+Devign+CVEfixes merge blocked pending CVEfixes. |
| Jada | 6 | `notebooks/04_label_imbalance.ipynb`, `docs/class_imbalance.md`. | **Verified (2-source):** Notebook executed with CWE/severity plots and train-only weights; 3-source update awaits CVEfixes. |
| Jada | 7 | `docs/data_card.md`. | **Updated** with current counts and CVEfixes blocker; Sunday presentation remains external. |
| Dasi | 1 | `README.md`, `.gitignore`, `requirements.txt`, local branch `mukesh/model-setup`. | Local files verified; GitHub collaborator access and remote push remain external. |
| Dasi | 2 | `docs/linevul_summary.md`, `docs/glossary.md`. | Written. |
| Dasi | 3 | `src/clone_repo.py`, `data/repos/{kilo,inih,lite}`. | **Verified:** All 3 repos cloned cleanly (`kilo` 1 file, `inih` 14 files, `lite` 300 source files). |
| Dasi | 4 | `src/extract_functions.py`, `tree-sitter-c` + `tree-sitter-cpp`. | **Verified:** Fixed C++ method-name extraction; `tests/test_extract_functions.py` passes (3/3). |
| Dasi | 5 | `data/sample_functions.json`, `docs/repo_extraction_demo.md`. | **Verified:** 1,118 functions (`inih` 55 incl. 20 `.cpp`, `kilo` 36, `lite` 1,027), 0 failures. |
| Dasi | 6 | `requirements.txt` install, `compileall`, full `pytest` / `unittest`. | **Verified on current tree:** 35 tests (+ 6 subtests) pass; fresh GitHub-clone check awaits remote push. |
| Dasi | 7 | `docs/weekly_report.md`, `docs/week1_task_matrix.md`, `docs/week2_plan.md`, `docs/team_demo_script.md`. | Reports updated with actual results; collecting team/guide sign-off and Sunday review are external. |

## Remaining external / blocked actions

1. Reacquire `CVEfixes_v1.0.8.zip` once Zenodo allows download from this network (or via browser/mirror), then run `src.import_cvefixes_dump`, `src.cvefixes_export`, `notebooks/03_devign_cvefixes_exploration.ipynb`, and three-source `src.merge_data`.
2. Run full-split multi-task training (`src.train_unified`) on the final dataset after CVEfixes integration.
3. Complete teammate/guide review (`docs/bigvul_line_label_sample.json`, CWE/severity mapping, licenses), GitHub push/PR review, and Sunday team demo.
