---
title: "VulnHunter — Master Task Checklist"
tags: [FYP, VulnHunter, Checklist, Week1, Week2]
updated: 2026-12-06
---

# VulnHunter — Master Task Checklist

> Tracks every task across the Week 1 execution flow, all four member sheets (28 daily tasks + Done-by-Sunday items), and remaining Week 2 / external actions.
> **Rule:** Only tasks verified by actual local execution on the current tree are ticked `[x]`. Blocked, partial, or external team/GitHub tasks remain `[ ]`.

Related notes: [[VulnHunter_Week2_Day1_Tasks]] · [[week1_execution_flow]] · [[week1_completion_status]] · [[week1_task_matrix]] · [[weekly_report]] · [[week2_plan]] · [[evidence_log]]

---

## Execution Flow (Phases 1–9)

- [x] **Phase 1 — GPU & CodeBERT setup:** Verified `torch 2.14.1+cu132`, `torch.cuda.is_available() == True` (`NVIDIA GeForce RTX 4060 Laptop GPU`, 8,188 MiB), and `scripts/smoke_codebert.py` GPU forward pass (`[1, 18, 768]`).
- [x] **Phase 2 — Dependencies & test suite:** Installed `tree-sitter-cpp`, `matplotlib`, `datasets`; verified `/usr/bin/sqlite3`; fixed C++ method-name extraction (`src/extract_functions.py`); `compileall` and all **35 tests** (+ 6 subtests) pass (`pytest -v`, `unittest discover -s tests -v`).
- [x] **Phase 3 — Audit BigVul & Devign:** Verified `data/processed/bigvul.csv` (184,325 rows) and `data/processed/devign.csv` (27,142 rows), generated `docs/bigvul_line_label_sample.json` (100 candidates, 20 review cases), and executed `notebooks/02_bigvul_exploration.ipynb`.
- [ ] **Phase 4 — Restore CVEfixes v1.0.8 & export C/C++ subset:** Blocked externally (`zenodo.org` returned `HTTP 403 Forbidden` / timeout on this network). Still need `CVEfixes_v1.0.8.zip` → `src.import_cvefixes_dump` → `src.cvefixes_export` → `notebooks/03_devign_cvefixes_exploration.ipynb`.
- [ ] **Phase 5 — Three-source merge & splits:** Existing 2-source `BigVul + Devign` splits verified (`168,734 / 21,092 / 21,092`, 0 fingerprint overlap); 3-source `BigVul + Devign + CVEfixes` merge pending Phase 4.
- [x] **Phase 6 — 3-repo C/C++ scanner:** Cloned `antirez/kilo`, `benhoyt/inih`, and `rxi/lite` into `data/repos/`; extracted **1,118 functions** (`inih` 55 incl. 20 `.cpp`, `kilo` 36, `lite` 1,027; 0 failures) to `data/sample_functions.json`; ran `scripts/attention_demo.py`.
- [x] **Phase 7 — Imbalance & 5,000-per-split baseline:** Executed `notebooks/04_label_imbalance.ipynb` (train-only weights + CWE/severity plots) and `src.frozen_baseline --max-examples 5000` on `cuda` (`docs/baseline_5000_report.json`: Test LR F1 `0.472` / PR-AUC `0.404`; RF F1 `0.162` / PR-AUC `0.369`).
- [x] **Phase 8 — Anne's multi-task GPU pilot & curves:** Fixed `transformers` v5 special-token / reservoir-sampling handling in `src/train_unified.py`; ran 5-epoch RTX 4060 pilot (`200` train / `200` val, `test_split_used=false`), saving `models/anne_gpu_pilot.pt` & `docs/anne_gpu_pilot_report.json` (best val F1 `0.222` at epoch 4); charted curves in `notebooks/07_training_curves.ipynb`.
- [x] **Phase 9 (local reports) — Verify final tests & update docs:** Verified 35 tests passing after final edits and updated `docs/weekly_report.md`, `docs/week1_task_matrix.md`, `docs/week1_completion_status.md`, `docs/data_card.md`, `docs/bigvul_baseline_report.md`, `docs/class_imbalance.md`, `docs/repo_extraction_demo.md`, `docs/anne_mukesh_status.md`, `docs/setup_verification.md`, and `docs/evidence_log.md`.

---

## Member 1 — Anne Mukesh Balaji (Model Core)

### Daily Deliverables
- [x] **Day 1:** GPU setup, PyTorch CUDA verified (`torch 2.14.1+cu132`, RTX 4060), CodeBERT GPU forward pass (`[1, 18, 768]`), `notebooks/01_codebert_setup.ipynb`, `src/chunking.py`.
- [x] **Day 2:** Overlapping chunking + max-aggregation (`src/chunking.py`), edge-case unit tests passing (`tests/test_chunking.py`, 5/5), `docs/chunking_strategy.md`.
- [x] **Day 3:** Multi-head PyTorch module (`src/model.py` — detection, line localization, CWE, severity heads) and shape/update unit tests passing (`tests/test_model_train.py`, 3/3).
- [x] **Day 4:** Weighted masked joint loss (`src/train.py`, `src/train_unified.py`), 5-epoch 200-function multi-task GPU pilot, and per-head loss curves charted in `notebooks/07_training_curves.ipynb`.
- [x] **Day 5:** Token-offset line mapping (`src/line_mapping.py`), attention explanation (`src/explain.py`, `scripts/attention_demo.py`), unit tests passing (`tests/test_line_mapping.py`, 2/2).
- [x] **Day 6 (Pilot):** Unified chunked training (`src/train_unified.py`), saved `models/anne_gpu_pilot.pt` & `docs/anne_gpu_pilot_report.json` (best val F1 `0.222`, accuracy `0.895`). *(Full-split training remains under Week 2 below.)*
- [ ] **Day 7:** `docs/model_design.md`, `docs/anne_mukesh_status.md`, and `docs/week2_plan.md` are written; **live team demo and guide feedback** remain pending.

### Done by Sunday (Sheet Summary)
- [x] Chunking function tested
- [x] Multi-head model code complete
- [x] Joint loss and training loop working
- [x] Line-to-token mapping and attention extraction done
- [x] First training run logged on real data *(200-function GPU pilot)*
- [x] Model design note written
- [ ] Push `mukesh/model-setup` branch to GitHub and open PR for teammate review

---

## Member 2 — Cheepurapalli Siva Panduranga (BigVul & Baseline)

### Daily Deliverables
- [x] **Day 1:** BigVul exploration (`notebooks/02_bigvul_exploration.ipynb` executed with outputs/plots) and `docs/bigvul_notes.md`.
- [x] **Day 2:** BigVul cleaning (`src/bigvul_prepare.py`, 184,325 cleaned rows) and CodeBERT token-length measurement (`src/measure_token_lengths.py`, `docs/token_length_report.json`: 34,018 > 512 tokens).
- [ ] **Day 3:** Line-label candidate generator (`src/line_labels.py`) ran and saved 100 samples + 20 cases in `docs/bigvul_line_label_sample.json`; **independent human/teammate review of the 20 cases** remains uncompleted (`human_review.reviewed == false`).
- [x] **Day 4:** Full BigVul line-label coverage & failure-reason report (`docs/bigvul_cleaning_report.json`: 9,556 labeled, 15 unchanged).
- [x] **Day 5 (2-source):** Shared schema and leakage-safe 80/10/10 splits (`data/processed/splits/`, 0 overlap). *(3-source split regeneration awaits CVEfixes.)*
- [x] **Day 6:** Frozen CodeBERT CLS-embedding LR/RF baseline on 5,000 examples per split (`docs/baseline_5000_report.json` on `cuda`).
- [ ] **Day 7:** `docs/bigvul_baseline_report.md` updated with 5,000-sample results; **Sunday presentation and remote push** remain pending.

### Done by Sunday (Sheet Summary)
- [x] BigVul explored and documented
- [x] Dataset cleaned and long-function share measured
- [x] Line labels extracted with a coverage report *(20-case human sign-off pending)*
- [x] Train/validation/test splits saved *(2-source; 3-source pending CVEfixes)*
- [x] Baseline results recorded *(5,000-per-split diagnostic)*
- [ ] Final report pushed to GitHub (`siva/...` branch / PR)

---

## Member 3 — Jada Bhanusri (Devign, CVEfixes & Unified Dataset)

### Daily Deliverables
- [ ] **Day 1:** `docs/devign_cvefixes_notes.md` written and Devign counts verified; **executing `notebooks/03_devign_cvefixes_exploration.ipynb`** is blocked until CVEfixes SQLite DB is restored.
- [ ] **Day 2:** `src/import_cvefixes_dump.py` and `src/cvefixes_export.py` pass unit tests, but **real CVEfixes v1.0.8 download/SQLite import/CSV export** are blocked (`zenodo.org` 403/timeout).
- [ ] **Day 3:** Draft CWE vocabulary & CVSS severity mapping written (`docs/label_scheme.md`); **team/guide confirmation** remains pending.
- [x] **Day 4:** Devign cleaned and converted to shared schema (`src/devign_prepare.py`, `data/processed/devign.csv`: 27,142 rows, missing CWE/severity/line labels left blank).
- [ ] **Day 5:** 2-source merge (`BigVul + Devign`, 210,918 rows) verified; **3-source merge (`BigVul + Devign + CVEfixes`)** blocked pending Day 2 export.
- [x] **Day 6 (2-source):** Executed `notebooks/04_label_imbalance.ipynb` and updated `docs/class_imbalance.md` with train-only weights and CWE/severity plots. *(Re-run after CVEfixes merge.)*
- [ ] **Day 7:** `docs/data_card.md` updated with current counts and blocker; **3-source final counts and Sunday presentation** remain pending.

### Done by Sunday (Sheet Summary)
- [ ] Devign and CVEfixes explored and documented *(Devign done; CVEfixes DB pending)*
- [ ] CVEfixes subset exported
- [x] Label scheme for CWE and severity written *(draft; guide review pending)*
- [x] Devign cleaned and converted
- [ ] Unified dataset created and counted *(2-source done; 3-source pending CVEfixes)*
- [x] Imbalance analysis and data card done *(2-source; update after CVEfixes)*

---

## Member 4 — Dasi Suryaprakashkumar (Repo, Docs & Scanner)

### Daily Deliverables
- [ ] **Day 1:** Local folder structure, `README.md`, `.gitignore`, `requirements.txt`, and local branch `mukesh/model-setup` exist; **shared GitHub repo creation, collaborator permissions, and test pushes by all 4 members** remain unverified externally.
- [x] **Day 2:** LineVul summary (`docs/linevul_summary.md`) and 10-term glossary (`docs/glossary.md`) written.
- [x] **Day 3:** `src/clone_repo.py` cloned `antirez/kilo`, `benhoyt/inih`, and `rxi/lite` into `data/repos/` with C/C++ file enumeration.
- [x] **Day 4:** Tree-sitter C and C++ extraction (`src/extract_functions.py` with `tree-sitter-c` + `tree-sitter-cpp`), C++ method bug fixed, `tests/test_extract_functions.py` passes (3/3).
- [x] **Day 5:** Generated `data/sample_functions.json` (1,118 functions, 0 failures) and updated `docs/repo_extraction_demo.md`.
- [ ] **Day 6:** Current-tree `.venv` install and all 35 tests pass (`docs/setup_verification.md`); **fresh GitHub-clone verification** awaits remote repo push.
- [ ] **Day 7:** `docs/weekly_report.md`, `docs/week1_task_matrix.md`, and `docs/week2_plan.md` updated; **collecting team sign-off and holding Sunday review** are external.

### Done by Sunday (Sheet Summary)
- [x] Repo organized locally *(GitHub collaborator setup/push pending)*
- [x] LineVul summary and glossary written
- [x] Clone script works on 3 repos
- [x] Function extraction works with tree-sitter (C & C++)
- [ ] README setup instructions tested on fresh GitHub clone *(tested locally on current tree)*
- [x] Weekly report compiled

---

## Remaining Tasks (Next Up / Week 2 / External)

### Data & Training
- [ ] Acquire `CVEfixes_v1.0.8.zip` (MD5 `4586a358977acfa4c60b1a2cdd096221`) from browser / another network and place in `data/raw/CVEfixes_v1.0.8.zip`.
- [ ] Run `src.import_cvefixes_dump` → `src.cvefixes_export` → `notebooks/03_devign_cvefixes_exploration.ipynb`.
- [ ] Run 3-source `src.merge_data` (`BigVul + Devign + CVEfixes`), re-run `notebooks/04_label_imbalance.ipynb`, and update `docs/data_card.md`.
- [ ] Run full-split multi-task training (`src.train_unified` via `notebooks/06_unified_training.ipynb`) and chart results with `notebooks/07_training_curves.ipynb`.
- [ ] Optional: run `src.frozen_baseline` across the full splits (beyond the 5,000-per-split diagnostic).
- [ ] Run single final evaluation on `data/processed/splits/test.csv` only after model choices are frozen.

### Human Review, GitHub & Presentation
- [ ] Complete independent human review of the 20 candidates in `docs/bigvul_line_label_sample.json`.
- [ ] Review and approve `docs/label_scheme.md` (CWE classes & CVSS severity bins) and dataset/model licenses with the guide.
- [ ] Verify GitHub remote/collaborator permissions, commit & push member branches (keeping `data/` and `models/` ignored), open PRs for teammate review, and test fresh clone setup.
- [ ] Deliver live team demo (`docs/team_demo_script.md`), record guide feedback in `docs/weekly_report.md`, and confirm Week 2 tasks (`docs/week2_plan.md`).

### Week 2 Analysis & Design Phase (1st Review: Tue 15 Dec 2026)
- [ ] See [[VulnHunter_Week2_Day1_Tasks]] for each member's Day 1 (Mon 7 Dec) and daily Week 2 tasks.
- [ ] Complete Flowcharts, DFDs (Level 0/1/2), UML Diagrams (Use Case, Class, Sequence, Activity), Database Design (ER + schemas), and 4 UI Screen Designs.
- [ ] Compile Master Analysis & Design Document and obtain **guide signature** before Tuesday, 15 Dec 2026.
