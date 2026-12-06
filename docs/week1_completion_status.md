# Week 1 — completed and remaining tasks

> Status note for the VulnHunter project in this Obsidian vault. It separates prepared artifacts and historical runs from tasks that still need current verification, generated outputs, or team action. A file being written does not mean its run/acceptance criteria are complete.

Related notes: [[week1_task_matrix]] · [[week1_execution_flow]] · [[weekly_report]] · [[evidence_log]] · [[week2_plan]]

## Completed / evidence available

### Anne Mukesh Balaji — model core
- `.venv` verified with `torch 2.14.1+cu132`, `torch.cuda.is_available() == True` (`NVIDIA GeForce RTX 4060 Laptop GPU`, 8,188 MiB), and `scripts/smoke_codebert.py` GPU forward pass (`[1, 18, 768]`).
- Fixed `transformers` v5 `build_inputs_with_special_tokens` compatibility and pilot reservoir sampling in `src/train_unified.py`; all **35 tests** (+ 6 subtests) pass via `pytest -v` and `unittest discover -s tests -v`.
- Ran Anne's capped 5-epoch RTX 4060 GPU pilot (`max_train_functions=200`, `max_validation_functions=200`, `test_split_used=false`), saving `models/anne_gpu_pilot.pt` and `docs/anne_gpu_pilot_report.json` (best validation F1 `0.222` at epoch 4; all 4 head losses tracked) and charting curves in `notebooks/07_training_curves.ipynb`.
- Ran `scripts/attention_demo.py`. Design note, pilot report, Week 2 plan, and demo run card are prepared.

### Cheepurapalli Siva Panduranga — BigVul and baseline
- BigVul archive integrity and preprocessing verified (`184,325` rows: `174,754` non-vulnerable; `9,571` vulnerable; `9,556` with diff-derived line labels) and `notebooks/02_bigvul_exploration.ipynb` executed with outputs/plots.
- Token-length report covers all cleaned functions: `34,018` exceed 512 tokens; median 168, p90 848, p99 3,822, maximum 146,722.
- Generated `docs/bigvul_line_label_sample.json` (`100` deterministic candidates, `20` human-review entries). Assistant-side 20-case spot check is documented; independent teammate/guide sign-off remains pending.
- Ran the 5,000-example-per-split frozen CodeBERT LR/RF baseline on `cuda` (`docs/baseline_5000_report.json`): Test LR F1 `0.472`, PR-AUC `0.404`, Recall `0.750`; Test RF F1 `0.162`, PR-AUC `0.369`, Recall `0.097`.

### Jada Bhanusri — Devign, CVEfixes, unified dataset
- Devign conversion verified: `27,142` rows (`14,772` label 0; `12,370` label 1); missing CWE/severity/CVSS/line labels kept blank.
- BigVul+Devign merge/splits verified: `210,918` rows, stratified 80/10/10 (`168,734 / 21,092 / 21,092`), zero cross-split fingerprint overlap.
- Executed `notebooks/04_label_imbalance.ipynb` with split counts, train-only binary weights (`{0: 0.5574, 1: 4.8526}`), and CWE/severity plots.
- CVEfixes importer/exporter code and tests pass synthetically, but **CVEfixes v1.0.8 re-download is blocked externally** (`zenodo.org` returned HTTP `403 Forbidden` / timeout for this IP), so SQLite import, real C/C++ export, `notebooks/03_devign_cvefixes_exploration.ipynb`, and the three-source merge remain pending.

### Dasi Suryaprakashkumar — repository/scanner/docs
- Installed `tree-sitter-cpp`, fixed C++ method declarator extraction (`field_identifier`, `destructor_name`, `operator_name`) in `src/extract_functions.py`, and verified all C/C++ extraction tests.
- Cloned `antirez/kilo`, `benhoyt/inih`, and `rxi/lite` into `data/repos/` and generated `data/sample_functions.json` (**1,118 functions**: `inih` 55 including 20 `.cpp`, `kilo` 36, `lite` 1,027; **0 failures**).
- README, `.gitignore`, `requirements.txt`, LineVul summary, glossary, weekly report, task matrix, and Week 2 plan are updated with verified outputs.

## Still to complete (blocked or external)

1. **CVEfixes v1.0.8 restore & 3-source merge (Jada + Siva):** Reacquire `CVEfixes_v1.0.8.zip` once Zenodo allows download (currently blocked with HTTP `403 Forbidden`/timeout on this IP), run `src.import_cvefixes_dump`, `src.cvefixes_export`, `notebooks/03_devign_cvefixes_exploration.ipynb`, three-source `src.merge_data`, and rerun `04_label_imbalance.ipynb`.
2. **Full unified training (Anne):** Run full-split multi-task training (`src.train_unified`) after dataset finalization; keep pilot numbers labeled diagnostic only.
3. **Human/team/GitHub actions (all members):** Obtain teammate/guide review of the 20 BigVul line-label cases and CWE/severity/license choices; verify GitHub collaborator permissions, push/PRs, and clean GitHub-clone setup; hold the team demo.

See [[week1_task_matrix]] for the day-by-day 28-task tracker. No unrun metrics, generated CSV/JSON outputs, human approvals, PRs, or meeting outcomes are claimed here.
