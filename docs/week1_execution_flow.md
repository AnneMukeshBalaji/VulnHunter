# Week 1 execution flow — what to do first, next, and last

This is the dependency-ordered run plan for finishing the four members' Week 1 acceptance criteria. It is a plan, not evidence that the steps have run. Current known blockers: the RTX 4060 is visible to Linux, but the project venv last reported CPU-only PyTorch; the CUDA-wheel install was interrupted; the previously verified CVEfixes archive is not in the latest scratch listing.

Related notes: [[week1_completion_status]] · [[week1_task_matrix]] · [[weekly_report]]

## Run order

### 1. Make the project environment usable — Anne + Dasi

- Preserve the existing working tree and use the repository's `.venv`.
- Install the project requirements without leaving a CPU-only Torch build in place; choose a CUDA-enabled PyTorch wheel compatible with the installed NVIDIA driver and this Python version.
- Verify `nvidia-smi`, `torch.cuda.is_available()`, Torch/CUDA versions, GPU name, and available VRAM from the project venv.
- Run a single CodeBERT GPU forward pass and verify hidden size 768 before any training.

**Gate:** do not start GPU training until the framework sees the GPU. The OS-level GPU check alone is insufficient.

### 2. Check the current code before processing data — all members

- Run the full test suite against the current tree.
- Fix failures one at a time and rerun the affected tests, then the full suite.
- Confirm `tree-sitter-cpp`, tokenizer, plotting, database, and GitPython dependencies import in the project venv.

**Gate:** record the exact test count/result; historical test passes do not verify newer edits.

### 3. Refresh and audit the local source data — Siva + Jada

- Siva: run BigVul exploration/cleaning, token-length report, line-label coverage report, deterministic 100-row sample, and prepare 20 candidates for human review.
- Jada: confirm Devign shared-schema output and keep its missing CWE/severity/CVSS/line fields blank.
- Preserve existing BigVul/Devign reports as historical until regenerated; compare counts rather than silently overwriting discrepancies.

**Gate:** confirm schemas, class counts, valid line-label coverage, and missing-label masks before merging.

### 4. Restore CVEfixes and export its C/C++ subset — Jada

- Re-download the official v1.0.8 archive because it was absent from the latest scratch listing.
- Verify the archive checksum and ZIP integrity before import.
- Import the SQL dump into SQLite; verify required tables and record import/database sizes.
- Export vulnerable C/C++ methods with CVE, CWE, score/severity, fix commit, and provenance; keep exact vulnerable-line labels blank unless supported by source data.

**Gate:** inspect actual export row counts, language counts, missing-label coverage, and sample rows. Do not infer labels from unverified joins.

### 5. Build the final shared dataset and splits — Jada + Siva

- Merge cleaned BigVul, Devign, and exported CVEfixes using the shared schema.
- Deduplicate by normalized function fingerprint and exclude conflicting binary-label groups.
- Create deterministic stratified 80/10/10 splits; verify sample/fingerprint disjointness and write updated source/class counts.

**Gate:** training, validation, and test files all exist; source counts add up; no leakage is detected.

### 6. Run scanner/extractor evidence — Dasi

- Clone the three sample repositories into fresh destinations.
- Run C/C++ extraction with the matching Tree-sitter grammars.
- Save `data/sample_functions.json`; record source file counts, extracted function counts, and file failures.

**Gate:** inspect representative C and C++ records and failure list. Existing historical scan counts do not validate the newly added C++ grammar path.

### 7. Run the analysis and baseline notebooks — Siva + Jada

- Run BigVul and Devign/CVEfixes exploration notebooks and retain actual outputs.
- Run class-imbalance analysis on the final splits; calculate weights from training labels only, leave validation/test distributions natural, and save CWE/severity plots.
- Run frozen CodeBERT LR/RF baseline with the requested 5,000 examples per split; report precision, recall, F1, PR-AUC, confusion matrices, and truncation counts.

**Gate:** label the baseline as a diagnostic comparison, keep test tuning disabled, and do not confuse the earlier 512-example smoke result with the 5,000-example run.

### 8. Run Anne's multi-task GPU pilot — Anne

- Run the capped pilot on up to 200 training and 200 validation functions for five epochs.
- Save per-task loss history, validation function metrics, and checkpoint metadata; chart losses with `notebooks/07_training_curves.ipynb`.
- Verify detection, line, CWE, and severity masks/coverage in the report. The pilot is not final performance and must not use the held-out test split.

**Gate:** require a successful CUDA probe and verify the report/checkpoint files exist before calling the pilot complete.

### 9. Final verification and team actions — all members

- Run the complete current test suite, current-tree clean setup, and final C/C++ scan checks.
- Update `docs/weekly_report.md`, `docs/data_card.md`, `docs/bigvul_baseline_report.md`, and `docs/week1_task_matrix.md` with actual results only.
- Review BigVul line-label uncertainties, CWE/severity mapping, and dataset/model licenses with the guide/team.
- Confirm GitHub collaborators, push/PR/reviewer, and hold the demo through the actual team channels. Local files cannot verify these actions.

## Stop conditions

- If PyTorch cannot access CUDA, stop GPU training and record the environment error; do not claim a GPU run.
- If CVEfixes cannot be restored or required tables/joins fail, keep the three-source merge pending and do not invent counts.
- If a test, scan, or report fails, preserve its real error and fix it before marking that item complete.

No code was run while preparing this execution flow.
